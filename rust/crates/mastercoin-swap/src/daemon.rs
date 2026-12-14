//! Issue #30 Stage D — Interactive Maker/Taker Atomic Swap Coordination Daemon.
//!
//! Zero-dependency HTTP/1.1 (+ optional RFC 1928 SOCKS5/Tor) negotiation protocol
//! orchestrating cross-curve (`secp256k1 <-> Ed25519`) Taproot adaptor swaps:
//!
//! 1. `GET  /swap/quote`   — Maker advertises pair-agnostic swap terms, Taproot keys,
//!                           Monero view pubkey, and `protocol_fee_msc: 0`.
//! 2. `POST /swap/propose` — Taker submits `(T_secp, T_ed)` + 128-round
//!                           `Mastercoin:CrossCurveDLEQ:v2` proof + Taproot sighash.
//!                           Maker verifies `swap_id == SHA256(T_secp || T_ed || sighash)`
//!                           and DLEQ (outside the state lock), derives deterministic P2TR
//!                           + Monero lock descriptors, and returns a BIP-340 adaptor
//!                           pre-signature.
//! 3. `POST /swap/settle`  — Taker independently re-derives the quoted P2TR + Monero lock
//!                           addresses, verifies the Maker's pre-signature, completes the
//!                           64-byte BIP-340 claim signature with secret `t`, and submits it;
//!                           Maker verifies the BIP-340 signature and extracts the verified
//!                           cross-curve Ed25519 adaptor scalar `t_ed` (`t_ed * G_ed == T_ed`).
//! 4. `GET  /swap/status/<swap_id>` — Inspect swap session state (`proposed` / `claimed`).

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;

use crate::btc_rpc::{connect_tcp_or_socks5, BitcoinRpcClient};
use crate::dleq::{
    extract_cross_curve_scalar, fill_os_random, generate_adaptor_secret, prove_cross_curve_dleq,
    verify_cross_curve_dleq, CrossCurveDLEQProof, DEFAULT_DLEQ_ROUNDS, REQUIRED_DLEQ_ROUNDS, U256,
};
use crate::journal::{SwapJournal, SwapJournalRecord, SwapJournalSecrets, SwapPhase, SwapRole};
use crate::live::sweep_monero_lock_with_secret;
use crate::monero_leg::{encode_monero_standard_address, MoneroNetwork, MoneroWalletRpcClient};
use crate::secp340::{
    bip340_adaptor_complete, bip340_adaptor_extract, bip340_adaptor_presign,
    bip340_adaptor_preverify, bip340_verify, mul_g_ct, taproot_tweak_seckey, AffinePoint,
    Bip340AdaptorPreSig, Scalar,
};
use crate::swap_leg::SwapError;
use crate::taproot_leg::{TaprootLockDescriptor, TaprootNetwork};

const MAX_HTTP_HEADER_BYTES: usize = 16_384;
const MAX_HTTP_BODY_BYTES: usize = 128_000;
const MAX_ACTIVE_SWAPS: usize = 256;
const MAX_CONCURRENT_CONNS: usize = 16;
const REQUEST_DEADLINE: Duration = Duration::from_secs(15);

#[inline(never)]
fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    core::sync::atomic::compiler_fence(Ordering::SeqCst);
}

/// Deterministic swap identifier binding `(t_secp, t_ed, claim_sighash)` so a single
/// DLEQ proof cannot be replayed under fresh `swap_id`s to exhaust Maker memory.
pub fn compute_swap_id(t_secp: &[u8; 33], t_ed: &[u8; 32], claim_sighash: &[u8; 32]) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(97);
    preimage.extend_from_slice(t_secp);
    preimage.extend_from_slice(t_ed);
    preimage.extend_from_slice(claim_sighash);
    sha256(&preimage)
}

/// Escape a string for safe embedding inside a JSON string literal.
fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

/// Strict binary encoder for `CrossCurveDLEQProof`:
/// `[rounds: u32 BE] || r_secp[rounds * 33] || r_ed[rounds * 32] || responses[rounds * 32]`.
pub fn encode_dleq_proof(proof: &CrossCurveDLEQProof) -> Result<Vec<u8>, SwapError> {
    let r = proof.rounds as usize;
    if proof.rounds != REQUIRED_DLEQ_ROUNDS
        || proof.r_secp.len() != r
        || proof.r_ed.len() != r
        || proof.responses.len() != r
    {
        return Err(SwapError::Crypto("invalid DLEQ proof dimensions".to_string()));
    }
    let mut out = Vec::with_capacity(4 + r * 97);
    out.extend_from_slice(&proof.rounds.to_be_bytes());
    for pt in &proof.r_secp {
        out.extend_from_slice(pt);
    }
    for pt in &proof.r_ed {
        out.extend_from_slice(pt);
    }
    for resp in &proof.responses {
        out.extend_from_slice(&resp.to_be_bytes());
    }
    Ok(out)
}

/// Strict binary decoder for `CrossCurveDLEQProof` (rejects wrong round count or trailing bytes).
pub fn decode_dleq_proof(bytes: &[u8]) -> Result<CrossCurveDLEQProof, SwapError> {
    if bytes.len() < 4 {
        return Err(SwapError::Crypto("DLEQ proof truncated".to_string()));
    }
    let rounds = u32::from_be_bytes(bytes[0..4].try_into().unwrap());
    if rounds != REQUIRED_DLEQ_ROUNDS {
        return Err(SwapError::Crypto(format!(
            "DLEQ rounds must be {REQUIRED_DLEQ_ROUNDS}, got {rounds}"
        )));
    }
    let r = rounds as usize;
    let expected_len = 4 + r * 97;
    if bytes.len() != expected_len {
        return Err(SwapError::Crypto(format!(
            "DLEQ proof length mismatch: expected {expected_len}, got {}",
            bytes.len()
        )));
    }
    let mut off = 4;
    let mut r_secp = Vec::with_capacity(r);
    for _ in 0..r {
        r_secp.push(bytes[off..off + 33].try_into().unwrap());
        off += 33;
    }
    let mut r_ed = Vec::with_capacity(r);
    for _ in 0..r {
        r_ed.push(bytes[off..off + 32].try_into().unwrap());
        off += 32;
    }
    let mut responses = Vec::with_capacity(r);
    for _ in 0..r {
        let arr: [u8; 32] = bytes[off..off + 32].try_into().unwrap();
        responses.push(U256::from_be_bytes(&arr));
        off += 32;
    }
    Ok(CrossCurveDLEQProof {
        rounds,
        r_secp,
        r_ed,
        responses,
    })
}

fn parse_secp_compressed(bytes: &[u8]) -> Option<AffinePoint> {
    if bytes.len() != 33 {
        return None;
    }
    let rx: [u8; 32] = bytes[1..33].try_into().ok()?;
    let pt = AffinePoint::lift_x(&rx)?;
    match bytes[0] {
        0x02 => Some(pt),
        0x03 => Some(pt.neg()),
        _ => None,
    }
}

fn btc_net_str(net: TaprootNetwork) -> &'static str {
    match net {
        TaprootNetwork::Mainnet => "mainnet",
        TaprootNetwork::Testnet => "testnet",
        TaprootNetwork::Signet => "signet",
        TaprootNetwork::Regtest => "regtest",
    }
}

fn parse_btc_net_str(s: &str) -> Result<TaprootNetwork, SwapError> {
    match s {
        "mainnet" => Ok(TaprootNetwork::Mainnet),
        "testnet" => Ok(TaprootNetwork::Testnet),
        "signet" => Ok(TaprootNetwork::Signet),
        "regtest" => Ok(TaprootNetwork::Regtest),
        other => Err(SwapError::Rpc(format!("unknown btc_network '{other}'"))),
    }
}

fn xmr_net_str(net: MoneroNetwork) -> &'static str {
    match net {
        MoneroNetwork::Mainnet => "mainnet",
        MoneroNetwork::Testnet => "testnet",
        MoneroNetwork::Stagenet => "stagenet",
    }
}

fn parse_xmr_net_str(s: &str) -> Result<MoneroNetwork, SwapError> {
    match s {
        "mainnet" => Ok(MoneroNetwork::Mainnet),
        "testnet" => Ok(MoneroNetwork::Testnet),
        "stagenet" => Ok(MoneroNetwork::Stagenet),
        other => Err(SwapError::Rpc(format!("unknown xmr_network '{other}'"))),
    }
}

/// Configuration for a Stage D Atomic Swap Maker daemon.
/// Zeroizes `internal_sk` on drop.
#[derive(Clone)]
pub struct MakerConfig {
    pub internal_sk: Scalar,
    pub refund_xonly: [u8; 32],
    pub xmr_view_pk: [u8; 32],
    pub btc_network: TaprootNetwork,
    pub xmr_network: MoneroNetwork,
    pub btc_amount_sats: u64,
    pub xmr_amount_piconero: u64,
    pub csv_refund_blocks: u32,
    pub context: String,
}

impl Drop for MakerConfig {
    fn drop(&mut self) {
        self.internal_sk.zeroize();
    }
}

impl MakerConfig {
    pub fn internal_xonly(&self) -> [u8; 32] {
        mul_g_ct(self.internal_sk).x_only_bytes()
    }
}

/// Public quote returned by `GET /swap/quote`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MakerQuote {
    pub maker_internal_xonly: [u8; 32],
    pub maker_refund_xonly: [u8; 32],
    pub maker_xmr_view_pk: [u8; 32],
    pub btc_network: TaprootNetwork,
    pub xmr_network: MoneroNetwork,
    pub btc_amount_sats: u64,
    pub xmr_amount_piconero: u64,
    pub csv_refund_blocks: u32,
    pub context: String,
}

/// Response returned by `POST /swap/propose`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwapProposalResponse {
    pub swap_id: [u8; 32],
    pub btc_p2tr_address: String,
    pub btc_output_xonly: [u8; 32],
    pub xmr_lock_address: String,
    pub presig: Bip340AdaptorPreSig,
}

/// Settlement confirmation returned by `POST /swap/settle`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwapSettlementResponse {
    pub swap_id: [u8; 32],
    pub status: String,
    pub cross_curve_secret_verified: bool,
}

/// Optional Stage E live on-chain backend for [`MakerSwapServer`]:
/// crash-safe atomic journal persistence, live `bitcoind`/`omnicored` RPC,
/// and live `monero-wallet-rpc` automatic lock sweeping.
#[derive(Clone)]
pub struct MakerLiveBackend {
    pub journal: Option<SwapJournal>,
    pub btc_rpc: Option<BitcoinRpcClient>,
    pub xmr_rpc: Option<MoneroWalletRpcClient>,
    pub refund_sk: Option<Scalar>,
    pub xmr_view_sk_le: Option<[u8; 32]>,
    pub xmr_claim_dest_address: Option<String>,
    pub btc_min_confs: u64,
    pub xmr_min_confs: u64,
    pub btc_fee_sats: u64,
}

impl Drop for MakerLiveBackend {
    fn drop(&mut self) {
        if let Some(sk) = self.refund_sk.as_mut() {
            sk.zeroize();
        }
        if let Some(vk) = self.xmr_view_sk_le.as_mut() {
            zeroize_bytes(vk);
        }
    }
}

#[derive(Clone)]
struct MakerSwapRecord {
    t_secp: [u8; 33],
    t_ed: [u8; 32],
    claim_sighash: [u8; 32],
    btc_p2tr_address: String,
    btc_output_xonly: [u8; 32],
    xmr_lock_address: String,
    presig: Bip340AdaptorPreSig,
    claimed: bool,
    extracted_ed_verified: bool,
    btc_funding_txid: Option<String>,
    btc_funding_vout: Option<u32>,
    btc_funding_height: Option<u64>,
    btc_claim_txid: Option<String>,
    xmr_lock_txid: Option<String>,
    xmr_restore_height: Option<u64>,
    xmr_sweep_txid: Option<String>,
    adaptor_secret_be: Option<[u8; 32]>,
}

impl Drop for MakerSwapRecord {
    fn drop(&mut self) {
        if let Some(sec) = self.adaptor_secret_be.as_mut() {
            zeroize_bytes(sec);
        }
    }
}

/// Shared state for a running `MakerSwapServer`.
pub struct MakerSwapState {
    pub config: MakerConfig,
    pub live: Option<MakerLiveBackend>,
    xmr_sweep_lock: Arc<Mutex<()>>,
    records: HashMap<[u8; 32], MakerSwapRecord>,
}

impl MakerSwapState {
    pub fn new(config: MakerConfig) -> Self {
        Self {
            config,
            live: None,
            xmr_sweep_lock: Arc::new(Mutex::new(())),
            records: HashMap::new(),
        }
    }

    pub fn new_with_live(config: MakerConfig, live: MakerLiveBackend) -> Self {
        Self {
            config,
            live: Some(live),
            xmr_sweep_lock: Arc::new(Mutex::new(())),
            records: HashMap::new(),
        }
    }

    pub fn active_swap_count(&self) -> usize {
        self.records.len()
    }

    pub fn is_claimed(&self, swap_id: &[u8; 32]) -> bool {
        self.records
            .get(swap_id)
            .map(|r| r.claimed && r.extracted_ed_verified)
            .unwrap_or(false)
    }

    fn persist_record(
        &self,
        swap_id: &[u8; 32],
        rec: &MakerSwapRecord,
        phase: SwapPhase,
    ) -> Result<(), SwapError> {
        let Some(live) = &self.live else {
            return Ok(());
        };
        let Some(journal) = &live.journal else {
            return Ok(());
        };
        let secrets = if phase.is_terminal() {
            SwapJournalSecrets::default()
        } else {
            SwapJournalSecrets {
                adaptor_secret_be: rec.adaptor_secret_be,
                btc_internal_sk_be: Some(self.config.internal_sk.to_be_bytes()),
                btc_refund_sk_be: live.refund_sk.map(|s| s.to_be_bytes()),
                xmr_view_sk_le: live.xmr_view_sk_le,
                xmr_spend_share_le: None,
            }
        };
        let jr = SwapJournalRecord {
            version: crate::journal::JOURNAL_SCHEMA_VERSION,
            role: SwapRole::Maker,
            swap_id: *swap_id,
            phase,
            btc_network: self.config.btc_network,
            xmr_network: self.config.xmr_network,
            btc_amount_sats: self.config.btc_amount_sats,
            xmr_amount_piconero: self.config.xmr_amount_piconero,
            csv_refund_blocks: self.config.csv_refund_blocks,
            btc_min_confs: live.btc_min_confs,
            xmr_min_confs: live.xmr_min_confs,
            btc_internal_xonly: self.config.internal_xonly(),
            btc_refund_xonly: self.config.refund_xonly,
            btc_p2tr_address: rec.btc_p2tr_address.clone(),
            btc_output_xonly: rec.btc_output_xonly,
            xmr_lock_spend_pk: rec.t_ed,
            xmr_lock_view_pk: self.config.xmr_view_pk,
            xmr_lock_address: rec.xmr_lock_address.clone(),
            t_secp: rec.t_secp,
            t_ed: rec.t_ed,
            claim_sighash: rec.claim_sighash,
            presig: Some(rec.presig.clone()),
            btc_funding_txid: rec.btc_funding_txid.clone(),
            btc_funding_vout: rec.btc_funding_vout,
            btc_funding_sats: Some(self.config.btc_amount_sats),
            btc_funding_height: rec.btc_funding_height,
            btc_fee_sats: live.btc_fee_sats,
            btc_claim_dest_spk: None,
            btc_refund_dest_spk: None,
            btc_claim_txid: rec.btc_claim_txid.clone(),
            btc_refund_txid: None,
            xmr_lock_txid: rec.xmr_lock_txid.clone(),
            xmr_restore_height: rec.xmr_restore_height,
            xmr_claim_dest_address: live.xmr_claim_dest_address.clone(),
            xmr_sweep_txid: rec.xmr_sweep_txid.clone(),
            secrets,
        };
        journal.save(&jr).map(|_| ())
    }
}

struct ConnGuard(Arc<AtomicUsize>);
impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Running Stage D Maker HTTP/1.1 swap coordination daemon.
pub struct MakerSwapServer {
    pub bind_addr: String,
    pub state: Arc<Mutex<MakerSwapState>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MakerSwapServer {
    pub fn start(bind_addr: &str, config: MakerConfig) -> Result<Self, SwapError> {
        Self::start_inner(bind_addr, MakerSwapState::new(config))
    }

    pub fn start_with_live(
        bind_addr: &str,
        config: MakerConfig,
        live: MakerLiveBackend,
    ) -> Result<Self, SwapError> {
        Self::start_inner(bind_addr, MakerSwapState::new_with_live(config, live))
    }

    fn start_inner(bind_addr: &str, initial_state: MakerSwapState) -> Result<Self, SwapError> {
        let listener = TcpListener::bind(bind_addr)
            .map_err(|e| SwapError::Rpc(format!("bind {bind_addr}: {e}")))?;
        let actual_addr = listener
            .local_addr()
            .map_err(|e| SwapError::Rpc(format!("local_addr: {e}")))?
            .to_string();
        listener
            .set_nonblocking(true)
            .map_err(|e| SwapError::Rpc(format!("set_nonblocking: {e}")))?;

        let state = Arc::new(Mutex::new(initial_state));
        let bg_state = state.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let active_conns = Arc::new(AtomicUsize::new(0));

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_write_timeout(Some(REQUEST_DEADLINE));
                        if active_conns.fetch_add(1, Ordering::AcqRel) >= MAX_CONCURRENT_CONNS {
                            active_conns.fetch_sub(1, Ordering::AcqRel);
                            write_json(
                                &mut stream,
                                "503 Service Unavailable",
                                r#"{"error":"too many concurrent connections"}"#,
                            );
                            continue;
                        }
                        let st_clone = bg_state.clone();
                        let guard = ConnGuard(active_conns.clone());
                        thread::spawn(move || {
                            let _guard = guard;
                            handle_maker_http(&mut stream, &st_clone);
                        });
                    }
                    Err(ref e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::Interrupted =>
                    {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            bind_addr: actual_addr,
            state,
            stop,
            handle: Some(handle),
        })
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for MakerSwapServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn write_json(stream: &mut TcpStream, status: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
}

fn write_error(stream: &mut TcpStream, status: &str, msg: &str) {
    write_json(stream, status, &format!(r#"{{"error":"{}"}}"#, json_escape(msg)));
}

fn handle_maker_http(stream: &mut TcpStream, state: &Arc<Mutex<MakerSwapState>>) {
    let deadline = Instant::now() + REQUEST_DEADLINE;
    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end;
    loop {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            write_error(stream, "408 Request Timeout", "header read timed out");
            return;
        };
        let _ = stream.set_read_timeout(Some(rem));
        let Ok(n) = stream.read(&mut chunk) else {
            return;
        };
        if n == 0 {
            return;
        }
        raw.extend_from_slice(&chunk[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            if pos > MAX_HTTP_HEADER_BYTES {
                write_error(stream, "431 Request Header Fields Too Large", "headers too large");
                return;
            }
            header_end = pos;
            break;
        }
        if raw.len() > MAX_HTTP_HEADER_BYTES {
            write_error(stream, "431 Request Header Fields Too Large", "headers too large");
            return;
        }
    }
    let headers = String::from_utf8_lossy(&raw[..header_end]).to_string();

    // Strict Content-Length parsing: reject malformed or conflicting duplicate headers
    let mut parsed_cl: Option<usize> = None;
    for line in headers.lines().skip(1) {
        if line.to_ascii_lowercase().starts_with("content-length:") {
            let Some((_, v)) = line.split_once(':') else {
                write_error(stream, "400 Bad Request", "malformed Content-Length");
                return;
            };
            let Ok(cl) = v.trim().parse::<usize>() else {
                write_error(stream, "400 Bad Request", "invalid Content-Length");
                return;
            };
            if let Some(prev) = parsed_cl {
                if prev != cl {
                    write_error(stream, "400 Bad Request", "conflicting Content-Length");
                    return;
                }
            }
            parsed_cl = Some(cl);
        }
    }
    let content_len = parsed_cl.unwrap_or(0);
    if content_len > MAX_HTTP_BODY_BYTES {
        write_error(stream, "413 Payload Too Large", "body too large");
        return;
    }

    let body_start = header_end + 4;
    while raw.len() - body_start < content_len {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            write_error(stream, "408 Request Timeout", "body read timed out");
            return;
        };
        let _ = stream.set_read_timeout(Some(rem));
        let Ok(n) = stream.read(&mut chunk) else {
            write_error(stream, "400 Bad Request", "incomplete request body");
            return;
        };
        if n == 0 {
            write_error(stream, "400 Bad Request", "truncated request body");
            return;
        }
        raw.extend_from_slice(&chunk[..n]);
    }
    if raw.len() - body_start < content_len {
        write_error(stream, "400 Bad Request", "truncated request body");
        return;
    }
    let body = String::from_utf8_lossy(&raw[body_start..body_start + content_len]).to_string();
    let req_line = headers.lines().next().unwrap_or("");

    if req_line.starts_with("GET /swap/quote ") {
        let st = state.lock().unwrap_or_else(|e| e.into_inner());
        let cfg = &st.config;
        let resp = format!(
            r#"{{"maker_internal_xonly":"{}","maker_refund_xonly":"{}","maker_xmr_view_pk":"{}","btc_network":"{}","xmr_network":"{}","btc_amount_sats":{},"xmr_amount_piconero":{},"csv_refund_blocks":{},"context":"{}","protocol_fee_msc":0}}"#,
            hex::encode(&cfg.internal_xonly()),
            hex::encode(&cfg.refund_xonly),
            hex::encode(&cfg.xmr_view_pk),
            btc_net_str(cfg.btc_network),
            xmr_net_str(cfg.xmr_network),
            cfg.btc_amount_sats,
            cfg.xmr_amount_piconero,
            cfg.csv_refund_blocks,
            json_escape(&cfg.context)
        );
        write_json(stream, "200 OK", &resp);
        return;
    }

    if req_line.starts_with("POST /swap/propose ") {
        let (Some(id_hex), Some(ts_hex), Some(te_hex), Some(dleq_hex), Some(sh_hex)) = (
            extract_json_str(&body, "swap_id"),
            extract_json_str(&body, "t_secp"),
            extract_json_str(&body, "t_ed"),
            extract_json_str(&body, "dleq_hex"),
            extract_json_str(&body, "claim_sighash"),
        ) else {
            write_error(stream, "400 Bad Request", "missing propose fields");
            return;
        };

        let (Ok(id_v), Ok(ts_v), Ok(te_v), Ok(dleq_v), Ok(sh_v)) = (
            hex::decode(&id_hex),
            hex::decode(&ts_hex),
            hex::decode(&te_hex),
            hex::decode(&dleq_hex),
            hex::decode(&sh_hex),
        ) else {
            write_error(stream, "400 Bad Request", "invalid hex in propose");
            return;
        };
        if id_v.len() != 32 || ts_v.len() != 33 || te_v.len() != 32 || sh_v.len() != 32 {
            write_error(stream, "400 Bad Request", "invalid field lengths");
            return;
        }
        let swap_id: [u8; 32] = id_v.try_into().unwrap();
        let t_secp: [u8; 33] = ts_v.try_into().unwrap();
        let t_ed: [u8; 32] = te_v.try_into().unwrap();
        let claim_sighash: [u8; 32] = sh_v.try_into().unwrap();

        // Bind swap_id deterministically to (t_secp, t_ed, claim_sighash)
        if swap_id != compute_swap_id(&t_secp, &t_ed, &claim_sighash) {
            write_error(stream, "400 Bad Request", "swap_id does not match (t_secp, t_ed, claim_sighash)");
            return;
        }

        let proof = match decode_dleq_proof(&dleq_v) {
            Ok(p) => p,
            Err(e) => {
                write_error(stream, "400 Bad Request", &e.to_string());
                return;
            }
        };

        // Snapshot context and check capacity/duplicate BEFORE releasing lock for heavy DLEQ verification
        let context_bytes = {
            let st = state.lock().unwrap_or_else(|e| e.into_inner());
            if st.records.contains_key(&swap_id) {
                write_error(stream, "409 Conflict", "duplicate swap_id");
                return;
            }
            if st.records.len() >= MAX_ACTIVE_SWAPS {
                write_error(stream, "503 Service Unavailable", "maker active swap capacity reached");
                return;
            }
            st.config.context.as_bytes().to_vec()
        };

        // Verify 128-round Mastercoin:CrossCurveDLEQ:v2 proof OUTSIDE the state mutex!
        if !verify_cross_curve_dleq(&t_secp, &t_ed, &proof, &context_bytes) {
            write_error(stream, "400 Bad Request", "invalid cross-curve DLEQ proof");
            return;
        }

        let Some(t_secp_pt) = parse_secp_compressed(&t_secp) else {
            write_error(stream, "400 Bad Request", "invalid t_secp point");
            return;
        };

        let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
        if st.records.contains_key(&swap_id) {
            write_error(stream, "409 Conflict", "duplicate swap_id");
            return;
        }
        if st.records.len() >= MAX_ACTIVE_SWAPS {
            write_error(stream, "503 Service Unavailable", "maker active swap capacity reached");
            return;
        }

        let internal_x = st.config.internal_xonly();
        let desc = match TaprootLockDescriptor::derive(
            st.config.btc_network,
            internal_x,
            st.config.refund_xonly,
            st.config.csv_refund_blocks,
        ) {
            Ok(d) => d,
            Err(e) => {
                write_error(stream, "500 Internal Server Error", &e.to_string());
                return;
            }
        };
        let (mut tweaked_sk, tweaked_xonly) =
            match taproot_tweak_seckey(st.config.internal_sk, Some(&desc.merkle_root)) {
                Ok(pair) => pair,
                Err(e) => {
                    write_error(stream, "500 Internal Server Error", &e);
                    return;
                }
            };
        if tweaked_xonly != desc.output_xonly {
            tweaked_sk.zeroize();
            write_error(stream, "500 Internal Server Error", "taproot tweak mismatch");
            return;
        }

        let mut nonce_seed = [0u8; 32];
        fill_os_random(&mut nonce_seed);
        let presig_res = bip340_adaptor_presign(tweaked_sk, t_secp_pt, &claim_sighash, &nonce_seed);
        tweaked_sk.zeroize();
        zeroize_bytes(&mut nonce_seed);

        let presig = match presig_res {
            Ok(p) => p,
            Err(e) => {
                write_error(stream, "500 Internal Server Error", &e);
                return;
            }
        };
        let xmr_lock_addr =
            encode_monero_standard_address(st.config.xmr_network, &t_ed, &st.config.xmr_view_pk);

        let resp = format!(
            r#"{{"ok":true,"swap_id":"{}","btc_p2tr_address":"{}","btc_output_xonly":"{}","xmr_lock_address":"{}","presig_r":"{}","presig_s_hat":"{}","presig_negated_t":{}}}"#,
            hex::encode(&swap_id),
            desc.address,
            hex::encode(&desc.output_xonly),
            xmr_lock_addr,
            hex::encode(&presig.r_compressed),
            hex::encode(&presig.s_hat),
            presig.negated_t
        );

        let rec = MakerSwapRecord {
            t_secp,
            t_ed,
            claim_sighash,
            btc_p2tr_address: desc.address,
            btc_output_xonly: desc.output_xonly,
            xmr_lock_address: xmr_lock_addr,
            presig,
            claimed: false,
            extracted_ed_verified: false,
            btc_funding_txid: None,
            btc_funding_vout: None,
            btc_funding_height: None,
            btc_claim_txid: None,
            xmr_lock_txid: None,
            xmr_restore_height: None,
            xmr_sweep_txid: None,
            adaptor_secret_be: None,
        };
        if let Err(e) = st.persist_record(&swap_id, &rec, SwapPhase::Proposed) {
            write_error(
                stream,
                "500 Internal Server Error",
                &format!("journal save failed: {e}"),
            );
            return;
        }
        st.records.insert(swap_id, rec);
        write_json(stream, "200 OK", &resp);
        return;
    }

    if req_line.starts_with("POST /swap/fund ") {
        let Some(id_hex) = extract_json_str(&body, "swap_id") else {
            write_error(stream, "400 Bad Request", "missing swap_id in fund");
            return;
        };
        let Ok(id_v) = hex::decode(&id_hex) else {
            write_error(stream, "400 Bad Request", "invalid swap_id hex");
            return;
        };
        if id_v.len() != 32 {
            write_error(stream, "400 Bad Request", "swap_id must be 32 bytes");
            return;
        }
        let swap_id: [u8; 32] = id_v.try_into().unwrap();
        let btc_txid = match extract_json_str(&body, "btc_funding_txid") {
            Some(txid) => match validate_txid_hex(&txid) {
                Ok(v) => Some(v),
                Err(msg) => {
                    write_error(stream, "400 Bad Request", msg);
                    return;
                }
            },
            None => None,
        };
        let btc_vout = match extract_json_u64(&body, "btc_funding_vout") {
            Some(v) => match u32::try_from(v) {
                Ok(vout) => Some(vout),
                Err(_) => {
                    write_error(stream, "400 Bad Request", "btc_funding_vout overflow");
                    return;
                }
            },
            None => None,
        };
        let btc_height = extract_json_u64(&body, "btc_funding_height");
        let xmr_txid = match extract_json_str(&body, "xmr_lock_txid") {
            Some(txid) => match validate_txid_hex(&txid) {
                Ok(v) => Some(v),
                Err(msg) => {
                    write_error(stream, "400 Bad Request", msg);
                    return;
                }
            },
            None => None,
        };
        let xmr_height = extract_json_u64(&body, "xmr_restore_height");
        if btc_txid.is_none() && xmr_txid.is_none() {
            write_error(
                stream,
                "400 Bad Request",
                "at least one of btc_funding_txid or xmr_lock_txid is required",
            );
            return;
        }

        let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(rec) = st.records.get_mut(&swap_id) else {
            write_error(stream, "404 Not Found", "unknown swap_id");
            return;
        };
        if rec.claimed {
            write_error(
                stream,
                "409 Conflict",
                "swap already settled; cannot update funding",
            );
            return;
        }
        if let (Some(existing), Some(new_txid)) = (&rec.btc_funding_txid, &btc_txid) {
            if existing != new_txid {
                write_error(
                    stream,
                    "409 Conflict",
                    "btc_funding_txid already recorded for swap",
                );
                return;
            }
        }
        if let (Some(existing), Some(new_vout)) = (rec.btc_funding_vout, btc_vout) {
            if existing != new_vout {
                write_error(
                    stream,
                    "409 Conflict",
                    "btc_funding_vout already recorded for swap",
                );
                return;
            }
        }
        if let (Some(existing), Some(new_txid)) = (&rec.xmr_lock_txid, &xmr_txid) {
            if existing != new_txid {
                write_error(
                    stream,
                    "409 Conflict",
                    "xmr_lock_txid already recorded for swap",
                );
                return;
            }
        }
        if let Some(txid) = btc_txid {
            rec.btc_funding_txid = Some(txid);
        }
        if let Some(vout) = btc_vout {
            rec.btc_funding_vout = Some(vout);
        }
        if let Some(bh) = btc_height {
            rec.btc_funding_height = Some(bh);
        }
        if let Some(txid) = xmr_txid {
            rec.xmr_lock_txid = Some(txid);
        }
        if let Some(h) = xmr_height {
            rec.xmr_restore_height = Some(h);
        }
        let phase = if rec.xmr_lock_txid.is_some() {
            SwapPhase::XmrFunded
        } else {
            SwapPhase::BtcFunded
        };
        let rec_clone = rec.clone();
        if let Err(e) = st.persist_record(&swap_id, &rec_clone, phase) {
            write_error(
                stream,
                "500 Internal Server Error",
                &format!("journal save failed: {e}"),
            );
            return;
        }
        write_json(
            stream,
            "200 OK",
            &format!(
                r#"{{"ok":true,"swap_id":"{}","phase":"{}"}}"#,
                hex::encode(&swap_id),
                phase.as_str()
            ),
        );
        return;
    }

    if req_line.starts_with("POST /swap/settle ") {
        let (Some(id_hex), Some(sig_hex)) = (
            extract_json_str(&body, "swap_id"),
            extract_json_str(&body, "bip340_sig"),
        ) else {
            write_error(stream, "400 Bad Request", "missing settle fields");
            return;
        };
        let claim_txid_opt = match extract_json_str(&body, "btc_claim_txid") {
            Some(txid) => match validate_txid_hex(&txid) {
                Ok(v) => Some(v),
                Err(msg) => {
                    write_error(stream, "400 Bad Request", msg);
                    return;
                }
            },
            None => None,
        };
        let claim_bhash_opt = match extract_json_str(&body, "btc_claim_block_hash") {
            Some(bh) => match validate_txid_hex(&bh) {
                Ok(v) => Some(v),
                Err(msg) => {
                    write_error(stream, "400 Bad Request", msg);
                    return;
                }
            },
            None => None,
        };
        let (Ok(id_v), Ok(sig_v)) = (hex::decode(&id_hex), hex::decode(&sig_hex)) else {
            write_error(stream, "400 Bad Request", "invalid hex in settle");
            return;
        };
        if id_v.len() != 32 || sig_v.len() != 64 {
            write_error(stream, "400 Bad Request", "invalid settle field lengths");
            return;
        }
        let swap_id: [u8; 32] = id_v.try_into().unwrap();
        let sig: [u8; 64] = sig_v.try_into().unwrap();

        let (rec_snapshot, live_snapshot, xmr_net, sweep_lock) = {
            let st = state.lock().unwrap_or_else(|e| e.into_inner());
            let Some(rec) = st.records.get(&swap_id) else {
                write_error(stream, "404 Not Found", "unknown swap_id");
                return;
            };
            (
                rec.clone(),
                st.live.clone(),
                st.config.xmr_network,
                st.xmr_sweep_lock.clone(),
            )
        };

        if !bip340_verify(&rec_snapshot.btc_output_xonly, &rec_snapshot.claim_sighash, &sig) {
            write_error(stream, "400 Bad Request", "invalid BIP-340 claim signature");
            return;
        }
        let Ok(mut t_secp_scalar) = bip340_adaptor_extract(&rec_snapshot.presig, &sig) else {
            write_error(stream, "400 Bad Request", "adaptor extraction failed");
            return;
        };
        // Map revealed secp256k1 scalar across curves and verify BOTH T_secp and T_ed!
        let extracted_ok = extract_cross_curve_scalar(
            t_secp_scalar,
            &rec_snapshot.t_secp,
            &rec_snapshot.t_ed,
        )
        .is_some();
        let mut t_be = t_secp_scalar.to_be_bytes();
        t_secp_scalar.zeroize();
        if !extracted_ok {
            zeroize_bytes(&mut t_be);
            write_error(
                stream,
                "400 Bad Request",
                "extracted scalar failed cross-curve Ed25519 verification",
            );
            return;
        }

        let has_live_xmr_sweep = live_snapshot
            .as_ref()
            .map(|l| {
                l.xmr_rpc.is_some()
                    && l.xmr_view_sk_le.is_some()
                    && l.xmr_claim_dest_address.is_some()
            })
            .unwrap_or(false);

        // Idempotent short-circuit: never re-run live RPCs or Monero sweep on duplicate settle.
        if rec_snapshot.claimed && (!has_live_xmr_sweep || rec_snapshot.xmr_sweep_txid.is_some()) {
            zeroize_bytes(&mut t_be);
            let sweep_field = match &rec_snapshot.xmr_sweep_txid {
                Some(txid) => format!(r#","xmr_sweep_txid":"{}""#, json_escape(txid)),
                None => String::new(),
            };
            let resp = format!(
                r#"{{"ok":true,"swap_id":"{}","status":"claimed","cross_curve_secret_verified":true{sweep_field}}}"#,
                hex::encode(&swap_id)
            );
            write_json(stream, "200 OK", &resp);
            return;
        }

        // Optional Stage E live on-chain witness verification (supports `-txindex=0` via blockhash).
        if let Some(live) = &live_snapshot {
            if let (Some(claim_txid), Some(btc_rpc)) = (&claim_txid_opt, &live.btc_rpc) {
                let mut resolved_bhash = claim_bhash_opt;
                if resolved_bhash.is_none()
                    && btc_rpc.get_raw_transaction_confirmations(claim_txid).is_err()
                {
                    if let Some(ftxid) = &rec_snapshot.btc_funding_txid {
                        if let Ok(Some((found_txid, found_bh))) = btc_rpc
                            .find_spending_txid_with_block(
                                ftxid,
                                rec_snapshot.btc_funding_vout.unwrap_or(0),
                                rec_snapshot.btc_funding_height.unwrap_or(0),
                            )
                        {
                            if &found_txid == claim_txid {
                                resolved_bhash = found_bh;
                            }
                        }
                    }
                }
                if let Err(e) = crate::live::extract_secret_from_confirmed_taproot_tx_in_block(
                    btc_rpc,
                    claim_txid,
                    resolved_bhash.as_deref(),
                    &rec_snapshot.btc_output_xonly,
                    &rec_snapshot.claim_sighash,
                    &rec_snapshot.presig,
                    &rec_snapshot.t_secp,
                    &rec_snapshot.t_ed,
                    live.btc_min_confs,
                    Duration::from_millis(500),
                    Duration::from_secs(30),
                ) {
                    zeroize_bytes(&mut t_be);
                    write_error(stream, "400 Bad Request", &e.to_string());
                    return;
                }
            }
        }

        // CRITICAL DURABILITY STEP: Persist `SwapPhase::BtcClaimed` WITH `adaptor_secret_be` to the
        // atomic disk journal BEFORE invoking `monero-wallet-rpc` so an RPC failure or crash can
        // never lose the revealed adaptor secret `t`!
        {
            let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
            let Some(rec) = st.records.get_mut(&swap_id) else {
                zeroize_bytes(&mut t_be);
                write_error(stream, "404 Not Found", "unknown swap_id");
                return;
            };
            if rec.claimed && (!has_live_xmr_sweep || rec.xmr_sweep_txid.is_some()) {
                zeroize_bytes(&mut t_be);
                let sweep_field = match &rec.xmr_sweep_txid {
                    Some(txid) => format!(r#","xmr_sweep_txid":"{}""#, json_escape(txid)),
                    None => String::new(),
                };
                let resp = format!(
                    r#"{{"ok":true,"swap_id":"{}","status":"claimed","cross_curve_secret_verified":true{sweep_field}}}"#,
                    hex::encode(&swap_id)
                );
                write_json(stream, "200 OK", &resp);
                return;
            }
            rec.extracted_ed_verified = true;
            if claim_txid_opt.is_some() {
                rec.btc_claim_txid = claim_txid_opt.clone();
            }
            rec.adaptor_secret_be = Some(t_be);
            if !has_live_xmr_sweep {
                rec.claimed = true;
            }
            let rec_clone = rec.clone();
            if let Err(e) = st.persist_record(&swap_id, &rec_clone, SwapPhase::BtcClaimed) {
                zeroize_bytes(&mut t_be);
                write_error(
                    stream,
                    "500 Internal Server Error",
                    &format!("journal save failed: {e}"),
                );
                return;
            }
        }

        if !has_live_xmr_sweep {
            zeroize_bytes(&mut t_be);
            let resp = format!(
                r#"{{"ok":true,"swap_id":"{}","status":"claimed","cross_curve_secret_verified":true}}"#,
                hex::encode(&swap_id)
            );
            write_json(stream, "200 OK", &resp);
            return;
        }

        // Serialize `monero-wallet-rpc` sweeps across concurrent settle requests so wallet
        // open/generate + refresh + sweep_all can never race the single active RPC wallet slot.
        let _sweep_guard = sweep_lock.lock().unwrap_or_else(|e| e.into_inner());
        {
            let st = state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(rec) = st.records.get(&swap_id) {
                if rec.claimed && rec.xmr_sweep_txid.is_some() {
                    zeroize_bytes(&mut t_be);
                    let txid = rec.xmr_sweep_txid.as_deref().unwrap_or_default();
                    let resp = format!(
                        r#"{{"ok":true,"swap_id":"{}","status":"claimed","cross_curve_secret_verified":true,"xmr_sweep_txid":"{}"}}"#,
                        hex::encode(&swap_id),
                        json_escape(txid)
                    );
                    write_json(stream, "200 OK", &resp);
                    return;
                }
            }
        }

        let live = live_snapshot.as_ref().unwrap();
        let xmr_rpc = live.xmr_rpc.as_ref().unwrap();
        let view_sk_le = live.xmr_view_sk_le.unwrap();
        let dest_addr = live.xmr_claim_dest_address.as_ref().unwrap();
        let view_pk = crate::monero_leg::monero_public_from_secret_le(&view_sk_le);
        let wallet_name = format!("maker-sweep-{}", &hex::encode(&swap_id)[..16]);
        let sweep_res = sweep_monero_lock_with_secret(
            xmr_rpc,
            xmr_net,
            &rec_snapshot.t_ed,
            &view_pk,
            None,
            &view_sk_le,
            rec_snapshot.xmr_restore_height.unwrap_or(0),
            &wallet_name,
            "",
            dest_addr,
            &t_be,
            false,
            Duration::from_secs(2),
            Duration::from_secs(60),
        );
        zeroize_bytes(&mut t_be);

        let sweep_txid = match sweep_res {
            Ok(txid) => txid,
            Err(e) => {
                // Note: `SwapPhase::BtcClaimed` + `adaptor_secret_be` remain durably persisted in
                // `SwapJournal` so a retry of `/swap/settle` or `mastercoin-swap resume` recovers!
                write_error(stream, "502 Bad Gateway", &format!("xmr sweep failed: {e}"));
                return;
            }
        };

        let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(rec) = st.records.get_mut(&swap_id) else {
            write_error(stream, "404 Not Found", "unknown swap_id");
            return;
        };
        rec.claimed = true;
        rec.xmr_sweep_txid = Some(sweep_txid.clone());
        if let Some(sec) = rec.adaptor_secret_be.as_mut() {
            zeroize_bytes(sec);
        }
        rec.adaptor_secret_be = None;
        let rec_clone = rec.clone();
        if let Err(e) = st.persist_record(&swap_id, &rec_clone, SwapPhase::XmrSwept) {
            write_error(
                stream,
                "500 Internal Server Error",
                &format!("journal save failed: {e}"),
            );
            return;
        }

        let resp = format!(
            r#"{{"ok":true,"swap_id":"{}","status":"claimed","cross_curve_secret_verified":true,"xmr_sweep_txid":"{}"}}"#,
            hex::encode(&swap_id),
            json_escape(&sweep_txid)
        );
        write_json(stream, "200 OK", &resp);
        return;
    }

    if let Some(rest) = req_line.strip_prefix("GET /swap/status/") {
        let id_hex = rest.split_whitespace().next().unwrap_or("");
        let Ok(id_v) = hex::decode(id_hex) else {
            write_error(stream, "400 Bad Request", "invalid swap_id hex");
            return;
        };
        if id_v.len() != 32 {
            write_error(stream, "400 Bad Request", "swap_id must be 32 bytes");
            return;
        }
        let swap_id: [u8; 32] = id_v.try_into().unwrap();
        let st = state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(rec) = st.records.get(&swap_id) else {
            write_error(stream, "404 Not Found", "unknown swap_id");
            return;
        };
        let status = if rec.claimed { "claimed" } else { "proposed" };
        let resp = format!(
            r#"{{"swap_id":"{}","status":"{}","btc_p2tr_address":"{}","xmr_lock_address":"{}","cross_curve_secret_verified":{}}}"#,
            hex::encode(&swap_id),
            status,
            rec.btc_p2tr_address,
            rec.xmr_lock_address,
            rec.extracted_ed_verified
        );
        write_json(stream, "200 OK", &resp);
        return;
    }

    write_error(stream, "404 Not Found", "not found");
}

/// Zero-dependency HTTP/1.1 (+ optional SOCKS5/Tor) Taker client for `MakerSwapServer`.
#[derive(Clone, Debug)]
pub struct TakerSwapClient {
    pub maker_addr: String,
    pub socks5_proxy: Option<String>,
}

impl TakerSwapClient {
    pub fn new(maker_addr: impl Into<String>) -> Self {
        Self {
            maker_addr: maker_addr.into(),
            socks5_proxy: None,
        }
    }

    pub fn with_socks5_proxy(mut self, proxy: impl Into<String>) -> Self {
        self.socks5_proxy = Some(proxy.into());
        self
    }

    fn http_call(&self, method: &str, path: &str, body: Option<&str>) -> Result<(u16, String), SwapError> {
        let mut stream =
            connect_tcp_or_socks5(&self.maker_addr, self.socks5_proxy.as_deref(), 60_000)?;
        let payload = body.unwrap_or("");
        let req = if body.is_some() {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                self.maker_addr,
                payload.len()
            )
        } else {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                self.maker_addr
            )
        };
        stream
            .write_all(req.as_bytes())
            .map_err(|e| SwapError::Rpc(format!("http write: {e}")))?;

        let max_resp = (MAX_HTTP_HEADER_BYTES + MAX_HTTP_BODY_BYTES) as u64;
        let mut raw = Vec::new();
        stream
            .take(max_resp + 1)
            .read_to_end(&mut raw)
            .map_err(|e| SwapError::Rpc(format!("http read: {e}")))?;
        if (raw.len() as u64) > max_resp {
            return Err(SwapError::Rpc("HTTP response from maker exceeded size limit".to_string()));
        }
        let text = String::from_utf8_lossy(&raw).to_string();
        let Some((hdr, resp_body)) = text.split_once("\r\n\r\n") else {
            return Err(SwapError::Rpc("malformed HTTP response from maker".to_string()));
        };
        let status_code = hdr
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        Ok((status_code, resp_body.to_string()))
    }

    /// Fetch live swap quote from `GET /swap/quote`.
    pub fn fetch_quote(&self) -> Result<MakerQuote, SwapError> {
        let (code, body) = self.http_call("GET", "/swap/quote", None)?;
        if code != 200 {
            return Err(SwapError::Rpc(format!("quote HTTP {code}: {body}")));
        }
        let btc_net_s = extract_json_str(&body, "btc_network")
            .ok_or_else(|| SwapError::Rpc("missing btc_network".to_string()))?;
        let xmr_net_s = extract_json_str(&body, "xmr_network")
            .ok_or_else(|| SwapError::Rpc("missing xmr_network".to_string()))?;
        let csv_raw = extract_json_u64(&body, "csv_refund_blocks")
            .ok_or_else(|| SwapError::Rpc("missing csv_refund_blocks".to_string()))?;
        let csv_refund_blocks = u32::try_from(csv_raw)
            .map_err(|_| SwapError::Rpc("csv_refund_blocks exceeds u32::MAX".to_string()))?;
        Ok(MakerQuote {
            maker_internal_xonly: parse_json_hex32(&body, "maker_internal_xonly")?,
            maker_refund_xonly: parse_json_hex32(&body, "maker_refund_xonly")?,
            maker_xmr_view_pk: parse_json_hex32(&body, "maker_xmr_view_pk")?,
            btc_network: parse_btc_net_str(&btc_net_s)?,
            xmr_network: parse_xmr_net_str(&xmr_net_s)?,
            btc_amount_sats: extract_json_u64(&body, "btc_amount_sats")
                .ok_or_else(|| SwapError::Rpc("missing btc_amount_sats".to_string()))?,
            xmr_amount_piconero: extract_json_u64(&body, "xmr_amount_piconero")
                .ok_or_else(|| SwapError::Rpc("missing xmr_amount_piconero".to_string()))?,
            csv_refund_blocks,
            context: extract_json_str(&body, "context")
                .ok_or_else(|| SwapError::Rpc("missing context".to_string()))?,
        })
    }

    /// Submit `(T_secp, T_ed, dleq_proof, claim_sighash)` to `POST /swap/propose`.
    pub fn propose_swap(
        &self,
        swap_id: &[u8; 32],
        t_secp: &[u8; 33],
        t_ed: &[u8; 32],
        proof: &CrossCurveDLEQProof,
        claim_sighash: &[u8; 32],
    ) -> Result<SwapProposalResponse, SwapError> {
        let dleq_bytes = encode_dleq_proof(proof)?;
        let req_body = format!(
            r#"{{"swap_id":"{}","t_secp":"{}","t_ed":"{}","dleq_hex":"{}","claim_sighash":"{}"}}"#,
            hex::encode(swap_id),
            hex::encode(t_secp),
            hex::encode(t_ed),
            hex::encode(&dleq_bytes),
            hex::encode(claim_sighash)
        );
        let (code, body) = self.http_call("POST", "/swap/propose", Some(&req_body))?;
        if code != 200 {
            return Err(SwapError::Rpc(format!("propose HTTP {code}: {body}")));
        }
        let r_hex = extract_json_str(&body, "presig_r")
            .ok_or_else(|| SwapError::Rpc("missing presig_r".to_string()))?;
        let r_v = hex::decode(&r_hex).map_err(|e| SwapError::Rpc(e.to_string()))?;
        if r_v.len() != 33 {
            return Err(SwapError::Rpc("presig_r must be 33 bytes".to_string()));
        }
        let s_hat = parse_json_hex32(&body, "presig_s_hat")?;
        let negated_t = extract_json_bool(&body, "presig_negated_t")
            .ok_or_else(|| SwapError::Rpc("missing or invalid presig_negated_t".to_string()))?;
        Ok(SwapProposalResponse {
            swap_id: parse_json_hex32(&body, "swap_id")?,
            btc_p2tr_address: extract_json_str(&body, "btc_p2tr_address")
                .ok_or_else(|| SwapError::Rpc("missing btc_p2tr_address".to_string()))?,
            btc_output_xonly: parse_json_hex32(&body, "btc_output_xonly")?,
            xmr_lock_address: extract_json_str(&body, "xmr_lock_address")
                .ok_or_else(|| SwapError::Rpc("missing xmr_lock_address".to_string()))?,
            presig: Bip340AdaptorPreSig {
                r_compressed: r_v.try_into().unwrap(),
                s_hat,
                negated_t,
            },
        })
    }

    /// Submit completed 64-byte BIP-340 claim signature to `POST /swap/settle`.
    pub fn settle_swap(
        &self,
        swap_id: &[u8; 32],
        bip340_sig: &[u8; 64],
    ) -> Result<SwapSettlementResponse, SwapError> {
        let req_body = format!(
            r#"{{"swap_id":"{}","bip340_sig":"{}"}}"#,
            hex::encode(swap_id),
            hex::encode(bip340_sig)
        );
        let (code, body) = self.http_call("POST", "/swap/settle", Some(&req_body))?;
        if code != 200 {
            return Err(SwapError::Rpc(format!("settle HTTP {code}: {body}")));
        }
        let verified = extract_json_bool(&body, "cross_curve_secret_verified").ok_or_else(|| {
            SwapError::Rpc("missing or invalid cross_curve_secret_verified".to_string())
        })?;
        Ok(SwapSettlementResponse {
            swap_id: parse_json_hex32(&body, "swap_id")?,
            status: extract_json_str(&body, "status").unwrap_or_default(),
            cross_curve_secret_verified: verified,
        })
    }

    /// Execute a full Stage D atomic swap negotiation against the Maker:
    /// `GET /swap/quote` -> 128-round DLEQ prove -> `POST /swap/propose` ->
    /// independent Taproot + Monero lock descriptor re-derivation ->
    /// BIP-340 adaptor pre-signature verification -> adaptor completion -> `POST /swap/settle`.
    pub fn execute_full_negotiation(
        &self,
        claim_sighash: [u8; 32],
    ) -> Result<(MakerQuote, SwapProposalResponse, SwapSettlementResponse), SwapError> {
        let quote = self.fetch_quote()?;
        let (secret, t_secp, t_ed) = generate_adaptor_secret();
        let (p_secp, p_ed, proof) =
            prove_cross_curve_dleq(&secret, quote.context.as_bytes(), DEFAULT_DLEQ_ROUNDS)
                .map_err(|e| SwapError::Crypto(e.to_string()))?;
        assert_eq!(p_secp, t_secp);
        assert_eq!(p_ed, t_ed);

        let swap_id = compute_swap_id(&t_secp, &t_ed, &claim_sighash);
        let proposal = self.propose_swap(&swap_id, &t_secp, &t_ed, &proof, &claim_sighash)?;

        // Taker MUST independently re-derive BOTH lock descriptors from `quote` + `t_ed`
        // before verifying the pre-signature or revealing `t`!
        if proposal.swap_id != swap_id {
            return Err(SwapError::Crypto("maker returned mismatched swap_id".to_string()));
        }
        let expected_desc = TaprootLockDescriptor::derive(
            quote.btc_network,
            quote.maker_internal_xonly,
            quote.maker_refund_xonly,
            quote.csv_refund_blocks,
        )?;
        if proposal.btc_output_xonly != expected_desc.output_xonly
            || proposal.btc_p2tr_address != expected_desc.address
        {
            return Err(SwapError::Crypto(
                "maker P2TR lock descriptor does not match quoted Taproot parameters".to_string(),
            ));
        }
        let expected_xmr_addr = encode_monero_standard_address(
            quote.xmr_network,
            &t_ed,
            &quote.maker_xmr_view_pk,
        );
        if proposal.xmr_lock_address != expected_xmr_addr {
            return Err(SwapError::Crypto(
                "maker Monero lock address does not match quoted view key + T_ed".to_string(),
            ));
        }

        // Taker MUST independently verify Maker's BIP-340 adaptor pre-signature before completing!
        let t_secp_pt = parse_secp_compressed(&t_secp)
            .ok_or_else(|| SwapError::Crypto("invalid local t_secp".to_string()))?;
        if !bip340_adaptor_preverify(
            &expected_desc.output_xonly,
            t_secp_pt,
            &claim_sighash,
            &proposal.presig,
        ) {
            return Err(SwapError::Crypto(
                "maker BIP-340 adaptor pre-signature failed verification".to_string(),
            ));
        }

        let completed_sig =
            bip340_adaptor_complete(&proposal.presig, secret.to_secp_scalar(), t_secp_pt)
                .map_err(SwapError::Crypto)?;
        let settlement = self.settle_swap(&swap_id, &completed_sig)?;
        Ok((quote, proposal, settlement))
    }
}

fn extract_json_str(json: &str, key: &str) -> Option<String> {
    let needle = format!(r#""{key}""#);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let after_colon = rest.trim_start().strip_prefix(':')?;
    let after = after_colon.trim_start();
    if !after.starts_with('"') {
        return None;
    }
    let inner = &after[1..];
    let mut out = String::new();
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => {
                let esc = chars.next()?;
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    other => out.push(other),
                }
            }
            other => out.push(other),
        }
    }
    None
}

fn extract_json_u64(json: &str, key: &str) -> Option<u64> {
    let needle = format!(r#""{key}""#);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let after_colon = rest.trim_start().strip_prefix(':')?;
    let after = after_colon.trim_start();
    let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    if let Some(next_ch) = after[digits.len()..].chars().next() {
        if !matches!(next_ch, ',' | '}' | ']' | ' ' | '\t' | '\r' | '\n') {
            return None;
        }
    }
    digits.parse::<u64>().ok()
}

fn extract_json_bool(json: &str, key: &str) -> Option<bool> {
    let needle = format!(r#""{key}""#);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let after_colon = rest.trim_start().strip_prefix(':')?;
    let val = after_colon.trim_start();
    if val.starts_with("true") {
        let next = val[4..].chars().next();
        if next.map_or(true, |c| matches!(c, ',' | '}' | ']' | ' ' | '\t' | '\r' | '\n')) {
            return Some(true);
        }
    } else if val.starts_with("false") {
        let next = val[5..].chars().next();
        if next.map_or(true, |c| matches!(c, ',' | '}' | ']' | ' ' | '\t' | '\r' | '\n')) {
            return Some(false);
        }
    }
    None
}

fn parse_json_hex32(json: &str, key: &str) -> Result<[u8; 32], SwapError> {
    let h = extract_json_str(json, key)
        .ok_or_else(|| SwapError::Rpc(format!("missing JSON field '{key}'")))?;
    let v = hex::decode(&h).map_err(|e| SwapError::Rpc(format!("invalid hex for '{key}': {e}")))?;
    if v.len() != 32 {
        return Err(SwapError::Rpc(format!(
            "'{key}' must be 32 bytes, got {}",
            v.len()
        )));
    }
    Ok(v.try_into().unwrap())
}

fn validate_txid_hex(s: &str) -> Result<String, &'static str> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("txid must be 64-char hex");
    }
    Ok(s.to_ascii_lowercase())
}
