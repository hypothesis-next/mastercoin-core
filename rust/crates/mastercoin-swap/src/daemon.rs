//! Issue #30 Stage D — Interactive Maker/Taker Atomic Swap Coordination Daemon.
//!
//! Zero-dependency HTTP/1.1 (+ optional RFC 1928 SOCKS5/Tor) negotiation protocol
//! orchestrating cross-curve (`secp256k1 <-> Ed25519`) Taproot adaptor swaps:
//!
//! 1. `GET  /swap/quote`   — Maker advertises pair-agnostic swap terms, Taproot keys,
//!                           Monero view pubkey, and `protocol_fee_msc: 0`.
//! 2. `POST /swap/propose` — Taker submits `(T_secp, T_ed)` + 128-round
//!                           `Mastercoin:CrossCurveDLEQ:v2` proof + Taproot sighash.
//!                           Maker verifies DLEQ, derives deterministic P2TR + Monero
//!                           lock descriptors, and returns a BIP-340 adaptor pre-signature.
//! 3. `POST /swap/settle`  — Taker verifies pre-signature, completes the 64-byte BIP-340
//!                           claim signature with secret `t`, and submits it; Maker verifies
//!                           the BIP-340 signature and extracts the verified cross-curve
//!                           Ed25519 adaptor scalar `t_ed` (`t_ed * G_ed == T_ed`).
//! 4. `GET  /swap/status/<swap_id>` — Inspect swap session state (`proposed` / `claimed`).

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;

use crate::btc_rpc::connect_tcp_or_socks5;
use crate::dleq::{
    extract_cross_curve_scalar, fill_os_random, generate_adaptor_secret, prove_cross_curve_dleq,
    verify_cross_curve_dleq, CrossCurveDLEQProof, DEFAULT_DLEQ_ROUNDS, REQUIRED_DLEQ_ROUNDS, U256,
};
use crate::monero_leg::{encode_monero_standard_address, MoneroNetwork};
use crate::secp340::{
    bip340_adaptor_complete, bip340_adaptor_extract, bip340_adaptor_presign,
    bip340_adaptor_preverify, bip340_verify, mul_g_ct, taproot_tweak_seckey, AffinePoint,
    Bip340AdaptorPreSig, Scalar,
};
use crate::swap_leg::SwapError;
use crate::taproot_leg::{TaprootLockDescriptor, TaprootNetwork};

const MAX_HTTP_HEADER_BYTES: usize = 16_384;
const MAX_HTTP_BODY_BYTES: usize = 128_000;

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

fn parse_btc_net_str(s: &str) -> TaprootNetwork {
    match s {
        "mainnet" => TaprootNetwork::Mainnet,
        "testnet" => TaprootNetwork::Testnet,
        "regtest" => TaprootNetwork::Regtest,
        _ => TaprootNetwork::Signet,
    }
}

fn xmr_net_str(net: MoneroNetwork) -> &'static str {
    match net {
        MoneroNetwork::Mainnet => "mainnet",
        MoneroNetwork::Testnet => "testnet",
        MoneroNetwork::Stagenet => "stagenet",
    }
}

fn parse_xmr_net_str(s: &str) -> MoneroNetwork {
    match s {
        "mainnet" => MoneroNetwork::Mainnet,
        "testnet" => MoneroNetwork::Testnet,
        _ => MoneroNetwork::Stagenet,
    }
}

/// Configuration for a Stage D Atomic Swap Maker daemon.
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
}

/// Shared state for a running `MakerSwapServer`.
pub struct MakerSwapState {
    pub config: MakerConfig,
    records: HashMap<[u8; 32], MakerSwapRecord>,
}

impl MakerSwapState {
    pub fn new(config: MakerConfig) -> Self {
        Self {
            config,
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
        let listener = TcpListener::bind(bind_addr)
            .map_err(|e| SwapError::Rpc(format!("bind {bind_addr}: {e}")))?;
        let actual_addr = listener
            .local_addr()
            .map_err(|e| SwapError::Rpc(format!("local_addr: {e}")))?
            .to_string();
        listener
            .set_nonblocking(true)
            .map_err(|e| SwapError::Rpc(format!("set_nonblocking: {e}")))?;

        let state = Arc::new(Mutex::new(MakerSwapState::new(config)));
        let bg_state = state.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
                        handle_maker_http(&mut stream, &bg_state);
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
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

fn handle_maker_http(stream: &mut TcpStream, state: &Arc<Mutex<MakerSwapState>>) {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end;
    loop {
        let Ok(n) = stream.read(&mut chunk) else {
            return;
        };
        if n == 0 {
            return;
        }
        raw.extend_from_slice(&chunk[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos;
            break;
        }
        if raw.len() > MAX_HTTP_HEADER_BYTES {
            write_json(stream, "431 Request Header Fields Too Large", r#"{"error":"headers too large"}"#);
            return;
        }
    }
    let headers = String::from_utf8_lossy(&raw[..header_end]).to_string();
    let content_len = headers
        .lines()
        .find_map(|l| {
            if l.to_ascii_lowercase().starts_with("content-length:") {
                l.split_once(':')?.1.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    if content_len > MAX_HTTP_BODY_BYTES {
        write_json(stream, "413 Payload Too Large", r#"{"error":"body too large"}"#);
        return;
    }
    let body_start = header_end + 4;
    while raw.len() - body_start < content_len {
        let Ok(n) = stream.read(&mut chunk) else {
            break;
        };
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&chunk[..n]);
    }
    let body = String::from_utf8_lossy(&raw[body_start..raw.len().min(body_start + content_len)])
        .to_string();
    let req_line = headers.lines().next().unwrap_or("");

    if req_line.starts_with("GET /swap/quote ") {
        let st = state.lock().unwrap();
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
            cfg.context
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
            write_json(stream, "400 Bad Request", r#"{"error":"missing propose fields"}"#);
            return;
        };

        let (Ok(id_v), Ok(ts_v), Ok(te_v), Ok(dleq_v), Ok(sh_v)) = (
            hex::decode(&id_hex),
            hex::decode(&ts_hex),
            hex::decode(&te_hex),
            hex::decode(&dleq_hex),
            hex::decode(&sh_hex),
        ) else {
            write_json(stream, "400 Bad Request", r#"{"error":"invalid hex in propose"}"#);
            return;
        };
        if id_v.len() != 32 || ts_v.len() != 33 || te_v.len() != 32 || sh_v.len() != 32 {
            write_json(stream, "400 Bad Request", r#"{"error":"invalid field lengths"}"#);
            return;
        }
        let swap_id: [u8; 32] = id_v.try_into().unwrap();
        let t_secp: [u8; 33] = ts_v.try_into().unwrap();
        let t_ed: [u8; 32] = te_v.try_into().unwrap();
        let claim_sighash: [u8; 32] = sh_v.try_into().unwrap();

        let proof = match decode_dleq_proof(&dleq_v) {
            Ok(p) => p,
            Err(e) => {
                write_json(stream, "400 Bad Request", &format!(r#"{{"error":"{e}"}}"#));
                return;
            }
        };

        let mut st = state.lock().unwrap();
        if st.records.contains_key(&swap_id) {
            write_json(stream, "409 Conflict", r#"{"error":"duplicate swap_id"}"#);
            return;
        }

        // Verify 128-round Mastercoin:CrossCurveDLEQ:v2 proof BEFORE creating any adaptor pre-signature!
        if !verify_cross_curve_dleq(&t_secp, &t_ed, &proof, st.config.context.as_bytes()) {
            write_json(
                stream,
                "400 Bad Request",
                r#"{"error":"invalid cross-curve DLEQ proof"}"#,
            );
            return;
        }

        let Some(t_secp_pt) = parse_secp_compressed(&t_secp) else {
            write_json(stream, "400 Bad Request", r#"{"error":"invalid t_secp point"}"#);
            return;
        };

        let internal_x = st.config.internal_xonly();
        let desc = match TaprootLockDescriptor::derive(
            st.config.btc_network,
            internal_x,
            st.config.refund_xonly,
            st.config.csv_refund_blocks,
        ) {
            Ok(d) => d,
            Err(e) => {
                write_json(stream, "500 Internal Server Error", &format!(r#"{{"error":"{e}"}}"#));
                return;
            }
        };
        let (tweaked_sk, tweaked_xonly) =
            match taproot_tweak_seckey(st.config.internal_sk, Some(&desc.merkle_root)) {
                Ok(pair) => pair,
                Err(e) => {
                    write_json(stream, "500 Internal Server Error", &format!(r#"{{"error":"{e}"}}"#));
                    return;
                }
            };
        if tweaked_xonly != desc.output_xonly {
            write_json(stream, "500 Internal Server Error", r#"{"error":"taproot tweak mismatch"}"#);
            return;
        }

        let mut nonce_seed = [0u8; 32];
        fill_os_random(&mut nonce_seed);
        let presig = match bip340_adaptor_presign(tweaked_sk, t_secp_pt, &claim_sighash, &nonce_seed) {
            Ok(p) => p,
            Err(e) => {
                write_json(stream, "500 Internal Server Error", &format!(r#"{{"error":"{e}"}}"#));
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

        st.records.insert(
            swap_id,
            MakerSwapRecord {
                t_secp,
                t_ed,
                claim_sighash,
                btc_p2tr_address: desc.address,
                btc_output_xonly: desc.output_xonly,
                xmr_lock_address: xmr_lock_addr,
                presig,
                claimed: false,
                extracted_ed_verified: false,
            },
        );
        write_json(stream, "200 OK", &resp);
        return;
    }

    if req_line.starts_with("POST /swap/settle ") {
        let (Some(id_hex), Some(sig_hex)) = (
            extract_json_str(&body, "swap_id"),
            extract_json_str(&body, "bip340_sig"),
        ) else {
            write_json(stream, "400 Bad Request", r#"{"error":"missing settle fields"}"#);
            return;
        };
        let (Ok(id_v), Ok(sig_v)) = (hex::decode(&id_hex), hex::decode(&sig_hex)) else {
            write_json(stream, "400 Bad Request", r#"{"error":"invalid hex in settle"}"#);
            return;
        };
        if id_v.len() != 32 || sig_v.len() != 64 {
            write_json(stream, "400 Bad Request", r#"{"error":"invalid settle field lengths"}"#);
            return;
        }
        let swap_id: [u8; 32] = id_v.try_into().unwrap();
        let sig: [u8; 64] = sig_v.try_into().unwrap();

        let mut st = state.lock().unwrap();
        let Some(rec) = st.records.get_mut(&swap_id) else {
            write_json(stream, "404 Not Found", r#"{"error":"unknown swap_id"}"#);
            return;
        };
        if !bip340_verify(&rec.btc_output_xonly, &rec.claim_sighash, &sig) {
            write_json(stream, "400 Bad Request", r#"{"error":"invalid BIP-340 claim signature"}"#);
            return;
        }
        let Ok(t_secp_scalar) = bip340_adaptor_extract(&rec.presig, &sig) else {
            write_json(stream, "400 Bad Request", r#"{"error":"adaptor extraction failed"}"#);
            return;
        };
        // Map revealed secp256k1 scalar across curves and verify BOTH T_secp and T_ed!
        if extract_cross_curve_scalar(t_secp_scalar, &rec.t_secp, &rec.t_ed).is_none() {
            write_json(
                stream,
                "400 Bad Request",
                r#"{"error":"extracted scalar failed cross-curve Ed25519 verification"}"#,
            );
            return;
        }
        rec.claimed = true;
        rec.extracted_ed_verified = true;
        let resp = format!(
            r#"{{"ok":true,"swap_id":"{}","status":"claimed","cross_curve_secret_verified":true}}"#,
            hex::encode(&swap_id)
        );
        write_json(stream, "200 OK", &resp);
        return;
    }

    if let Some(rest) = req_line.strip_prefix("GET /swap/status/") {
        let id_hex = rest.split_whitespace().next().unwrap_or("");
        let Ok(id_v) = hex::decode(id_hex) else {
            write_json(stream, "400 Bad Request", r#"{"error":"invalid swap_id hex"}"#);
            return;
        };
        if id_v.len() != 32 {
            write_json(stream, "400 Bad Request", r#"{"error":"swap_id must be 32 bytes"}"#);
            return;
        }
        let swap_id: [u8; 32] = id_v.try_into().unwrap();
        let st = state.lock().unwrap();
        let Some(rec) = st.records.get(&swap_id) else {
            write_json(stream, "404 Not Found", r#"{"error":"unknown swap_id"}"#);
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

    write_json(stream, "404 Not Found", r#"{"error":"not found"}"#);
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
        let mut raw = Vec::new();
        stream
            .read_to_end(&mut raw)
            .map_err(|e| SwapError::Rpc(format!("http read: {e}")))?;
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
        Ok(MakerQuote {
            maker_internal_xonly: parse_json_hex32(&body, "maker_internal_xonly")?,
            maker_refund_xonly: parse_json_hex32(&body, "maker_refund_xonly")?,
            maker_xmr_view_pk: parse_json_hex32(&body, "maker_xmr_view_pk")?,
            btc_network: parse_btc_net_str(
                &extract_json_str(&body, "btc_network").unwrap_or_default(),
            ),
            xmr_network: parse_xmr_net_str(
                &extract_json_str(&body, "xmr_network").unwrap_or_default(),
            ),
            btc_amount_sats: extract_json_u64(&body, "btc_amount_sats")
                .ok_or_else(|| SwapError::Rpc("missing btc_amount_sats".to_string()))?,
            xmr_amount_piconero: extract_json_u64(&body, "xmr_amount_piconero")
                .ok_or_else(|| SwapError::Rpc("missing xmr_amount_piconero".to_string()))?,
            csv_refund_blocks: extract_json_u64(&body, "csv_refund_blocks")
                .ok_or_else(|| SwapError::Rpc("missing csv_refund_blocks".to_string()))?
                as u32,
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
        let negated_t = body.contains(r#""presig_negated_t":true"#);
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
        Ok(SwapSettlementResponse {
            swap_id: parse_json_hex32(&body, "swap_id")?,
            status: extract_json_str(&body, "status").unwrap_or_default(),
            cross_curve_secret_verified: body.contains(r#""cross_curve_secret_verified":true"#),
        })
    }

    /// Execute a full Stage D atomic swap negotiation against the Maker:
    /// `GET /swap/quote` -> 128-round DLEQ prove -> `POST /swap/propose` ->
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

        let mut id_preimage = Vec::with_capacity(97);
        id_preimage.extend_from_slice(&t_secp);
        id_preimage.extend_from_slice(&t_ed);
        id_preimage.extend_from_slice(&claim_sighash);
        let swap_id = sha256(&id_preimage);

        let proposal = self.propose_swap(&swap_id, &t_secp, &t_ed, &proof, &claim_sighash)?;

        // Taker MUST independently verify Maker's BIP-340 adaptor pre-signature before completing!
        let t_secp_pt = parse_secp_compressed(&t_secp)
            .ok_or_else(|| SwapError::Crypto("invalid local t_secp".to_string()))?;
        if !bip340_adaptor_preverify(
            &proposal.btc_output_xonly,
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
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    if !after.starts_with('"') {
        return None;
    }
    let inner = &after[1..];
    let end = inner.find('"')?;
    Some(inner[..end].to_string())
}

fn extract_json_u64(json: &str, key: &str) -> Option<u64> {
    let needle = format!(r#""{key}""#);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u64>().ok()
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
