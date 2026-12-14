//! Production Rust Federation Operator Signer Daemon & M-of-N Quorum Coordinator (P4-F8).
//!
//! Replaces the PoC Python `poc/operator_node.py` secret-handling daemon with a
//! zero-dependency, constant-time Rust HTTP/1.1 service:
//! - Operator signing keys are held in [`SecretScalar`] (volatile zeroization on `Drop`,
//!   redacted `Debug`).
//! - Checkpoint signing uses constant-time `mul_g_ct` Schnorr over the v2 domain context
//!   `b"Mastercoin:Checkpoint:v2" || pool_id || be32(epoch) || state_root`.
//! - HTTP Bearer token authentication uses constant-time [`ct_eq_bytes`].

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::thread;
use std::time::{Duration, Instant};

use mastercoin_wire::hex;

use crate::secp256k1::{mul_g_ct, AffinePoint, Scalar};
use crate::shielded::{prove_schnorr, verify_schnorr, SchnorrProof};
use crate::timing::{
    drain_and_shed_overload, read_http_request_with_deadline, write_http_json_graceful,
    ConcurrencyCap, HttpReadOutcome, OperatorTimingPolicy, ResponsePacer, WorkerTracker,
    DEFAULT_HTTP_BODY_READ_TIMEOUT, DEFAULT_HTTP_HEADER_READ_TIMEOUT,
    DEFAULT_MAX_CONCURRENT_HTTP_CONNS, DEFAULT_MAX_CONNS_PER_PEER, DEFAULT_MAX_HTTP_INTAKE_CONNS,
};
use crate::zeroize::{ct_eq_bytes, SecretBytes, SecretScalar};

/// Build the v2 checkpoint signing context matching `PRIVACY-FOUNDATION.md §2.3`.
pub fn checkpoint_signing_context(
    pool_id: &[u8; 32],
    epoch: u32,
    state_root: &[u8; 32],
) -> Vec<u8> {
    let mut ctx = Vec::with_capacity(24 + 32 + 4 + 32);
    ctx.extend_from_slice(b"Mastercoin:Checkpoint:v2");
    ctx.extend_from_slice(pool_id);
    ctx.extend_from_slice(&epoch.to_be_bytes());
    ctx.extend_from_slice(state_root);
    ctx
}

/// Quorum-signed shielded pool checkpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuorumCheckpoint {
    pub pool_id: [u8; 32],
    pub epoch: u32,
    pub state_root: [u8; 32],
    /// Map of `operator_id -> 65-byte serialized SchnorrProof`.
    pub attestations: BTreeMap<String, Vec<u8>>,
}

impl QuorumCheckpoint {
    /// Verify that at least `quorum` distinct authorized operators signed this checkpoint.
    pub fn verify_quorum(
        &self,
        operator_pubkeys: &BTreeMap<String, [u8; 33]>,
        quorum: usize,
    ) -> bool {
        if quorum == 0 {
            return false;
        }
        let ctx = checkpoint_signing_context(&self.pool_id, self.epoch, &self.state_root);
        let mut valid = 0usize;
        for (op_id, sig_bytes) in &self.attestations {
            let Some(pk_bytes) = operator_pubkeys.get(op_id) else {
                continue;
            };
            let Ok(pk) = AffinePoint::from_bytes(pk_bytes) else {
                continue;
            };
            let Ok(proof) = SchnorrProof::deserialize(sig_bytes) else {
                continue;
            };
            if verify_schnorr(pk, &proof, &ctx) {
                valid += 1;
            }
        }
        valid >= quorum
    }
}

/// Isolated single-operator signing key holder (zeroized on `Drop`).
pub struct OperatorSigner {
    pub operator_id: String,
    sk: SecretScalar,
    pub pubkey_bytes: [u8; 33],
    auth_token: SecretBytes<32>,
}

impl OperatorSigner {
    pub fn new(
        operator_id: impl Into<String>,
        sk: Scalar,
        auth_token: [u8; 32],
    ) -> Result<Self, String> {
        if sk.is_zero() {
            return Err("operator secret key must be non-zero".to_string());
        }
        let pubkey_bytes = mul_g_ct(sk).to_bytes();
        Ok(Self {
            operator_id: operator_id.into(),
            sk: SecretScalar::new(sk),
            pubkey_bytes,
            auth_token: SecretBytes::new(auth_token),
        })
    }

    pub fn verify_bearer_hex(&self, presented_hex: &str) -> bool {
        let Ok(bytes) = hex::decode(presented_hex) else {
            return false;
        };
        ct_eq_bytes(&bytes, self.auth_token.as_bytes())
    }

    /// Sign a v2 `PoolCheckpoint` using constant-time Schnorr (`mul_g_ct`).
    pub fn sign_checkpoint(
        &self,
        pool_id: &[u8; 32],
        epoch: u32,
        state_root: &[u8; 32],
    ) -> Vec<u8> {
        let ctx = checkpoint_signing_context(pool_id, epoch, state_root);
        let proof = prove_schnorr(*self.sk.expose_ref(), &ctx);
        proof.serialize()
    }
}

/// Running multi-threaded localhost HTTP/1.1 operator signing daemon.
pub struct OperatorSignerServer {
    pub bind_addr: String,
    pub operator_id: String,
    pub pubkey_bytes: [u8; 33],
    stop: Arc<AtomicBool>,
    workers: Arc<WorkerTracker>,
    handle: Option<thread::JoinHandle<()>>,
}

impl OperatorSignerServer {
    pub fn start(bind_addr: &str, signer: OperatorSigner) -> Result<Self, String> {
        Self::start_with_timing(bind_addr, signer, OperatorTimingPolicy::default())
    }

    pub fn start_with_timing(
        bind_addr: &str,
        signer: OperatorSigner,
        timing: OperatorTimingPolicy,
    ) -> Result<Self, String> {
        let listener =
            TcpListener::bind(bind_addr).map_err(|e| format!("bind {bind_addr}: {e}"))?;
        let actual_addr = listener
            .local_addr()
            .map_err(|e| format!("local_addr: {e}"))?
            .to_string();
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("set_nonblocking: {e}"))?;

        let operator_id = signer.operator_id.clone();
        let pubkey_bytes = signer.pubkey_bytes;
        let signer = Arc::new(signer);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let conn_cap = ConcurrencyCap::with_per_peer(
            DEFAULT_MAX_CONCURRENT_HTTP_CONNS,
            DEFAULT_MAX_CONNS_PER_PEER,
        );
        let intake_cap = ConcurrencyCap::new(DEFAULT_MAX_HTTP_INTAKE_CONNS);
        let workers = Arc::new(WorkerTracker::new());
        let workers_bg = workers.clone();

        let handle = thread::spawn(move || {
            let server_origin = Instant::now();
            while !stop_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, peer_addr)) => {
                        let _ = stream.set_nonblocking(false);
                        if let Some(intake_permit) = intake_cap.try_acquire() {
                            let signer_c = signer.clone();
                            let cap_c = conn_cap.clone();
                            let stop_w = stop_bg.clone();
                            let peer_ip = Some(peer_addr.ip());
                            let _ = workers_bg.spawn(move || {
                                let _intake = intake_permit;
                                handle_operator_http(
                                    &mut stream,
                                    peer_ip,
                                    &signer_c,
                                    timing,
                                    server_origin,
                                    &cap_c,
                                    &stop_w,
                                );
                            });
                        } else {
                            drain_and_shed_overload(&mut stream, "", timing.sign_pad_ms, &stop_bg);
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(1));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            bind_addr: actual_addr,
            operator_id,
            pubkey_bytes,
            stop,
            workers,
            handle: Some(handle),
        })
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        self.workers.join_all();
    }
}

impl Drop for OperatorSignerServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn write_http_json(stream: &mut TcpStream, status: &str, body: &str) {
    write_http_json_graceful(stream, status, "", body);
}

fn handle_operator_http(
    stream: &mut TcpStream,
    peer_ip: Option< std::net::IpAddr>,
    signer: &OperatorSigner,
    timing: OperatorTimingPolicy,
    server_origin: Instant,
    conn_cap: &ConcurrencyCap,
    stop: &AtomicBool,
) {
    let (headers, body) = match read_http_request_with_deadline(
        stream,
        DEFAULT_HTTP_HEADER_READ_TIMEOUT,
        DEFAULT_HTTP_BODY_READ_TIMEOUT,
        64 * 1024,
    ) {
        HttpReadOutcome::Ok { headers, body } => (headers, body),
        HttpReadOutcome::Timeout => {
            write_http_json(stream, "408 Request Timeout", r#"{"error":"request read timeout"}"#);
            return;
        }
        HttpReadOutcome::PayloadTooLarge => {
            write_http_json(stream, "413 Payload Too Large", r#"{"error":"body too large"}"#);
            return;
        }
        HttpReadOutcome::MalformedOrEof => {
            write_http_json(stream, "400 Bad Request", r#"{"error":"malformed http"}"#);
            return;
        }
    };
    let started_at = Instant::now();
    let request_line = headers.lines().next().unwrap_or("");
    if request_line.starts_with("GET /health ") {
        let resp = format!(
            r#"{{"ok":true,"operator_id":"{}","pubkey":"{}"}}"#,
            signer.operator_id,
            hex::encode(&signer.pubkey_bytes)
        );
        write_http_json(stream, "200 OK", &resp);
        return;
    }

    let pacer = ResponsePacer::new(server_origin, timing.sign_pad_ms, timing.tick_ms);
    let Some(_permit) = conn_cap.try_acquire_for_peer(peer_ip) else {
        pacer.wait_from_until_stopped(started_at, Duration::ZERO, stop);
        write_http_json_graceful(
            stream,
            "503 Service Unavailable",
            "Retry-After: 1\r\n",
            r#"{"error":"server busy"}"#,
        );
        return;
    };
    let (status, resp) = process_operator_auth_request(request_line, &headers, &body, signer);
    pacer.wait_from_until_stopped(started_at, Duration::ZERO, stop);
    write_http_json(stream, status, &resp);
}

fn process_operator_auth_request(
    request_line: &str,
    headers: &str,
    body: &str,
    signer: &OperatorSigner,
) -> (&'static str, String) {
    // Authenticate Bearer token in constant time
    let bearer = headers.lines().find_map(|line| {
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("authorization:") {
            let val = line.split_once(':')?.1.trim();
            val.strip_prefix("Bearer ").map(|t| t.trim().to_string())
        } else {
            None
        }
    });
    match bearer {
        Some(tok) if signer.verify_bearer_hex(&tok) => {}
        _ => {
            return ("401 Unauthorized", r#"{"error":"unauthorized"}"#.to_string());
        }
    }

    if !request_line.starts_with("POST /sign/checkpoint ") {
        return ("404 Not Found", r#"{"error":"not found"}"#.to_string());
    }

    let Some(pool_hex) = extract_json_str(body, "pool_id") else {
        return ("400 Bad Request", r#"{"error":"missing pool_id"}"#.to_string());
    };
    let Some(root_hex) = extract_json_str(body, "state_root") else {
        return ("400 Bad Request", r#"{"error":"missing state_root"}"#.to_string());
    };
    let Some(epoch) = extract_json_u32(body, "epoch") else {
        return ("400 Bad Request", r#"{"error":"missing epoch"}"#.to_string());
    };
    let (Ok(pool_v), Ok(root_v)) = (hex::decode(&pool_hex), hex::decode(&root_hex)) else {
        return ("400 Bad Request", r#"{"error":"invalid hex"}"#.to_string());
    };
    if pool_v.len() != 32 || root_v.len() != 32 {
        return (
            "400 Bad Request",
            r#"{"error":"expected 32-byte pool_id and state_root"}"#.to_string(),
        );
    }
    let pool_id: [u8; 32] = pool_v.try_into().unwrap();
    let state_root: [u8; 32] = root_v.try_into().unwrap();
    let sig = signer.sign_checkpoint(&pool_id, epoch, &state_root);
    let resp = format!(
        r#"{{"operator_id":"{}","signature":"{}"}}"#,
        signer.operator_id,
        hex::encode(&sig)
    );
    ("200 OK", resp)
}

/// Endpoint descriptor used by [`QuorumCoordinator`].
#[derive(Clone, Debug)]
pub struct OperatorEndpoint {
    pub operator_id: String,
    pub addr: String,
    pub pubkey_bytes: [u8; 33],
    pub bearer_token_hex: String,
}

/// Collects and verifies M-of-N checkpoint signatures from isolated Rust operator daemons
/// (optionally routed over an RFC 1928 SOCKS5/Tor proxy for `.onion` hidden operators).
pub struct QuorumCoordinator {
    pub endpoints: Vec<OperatorEndpoint>,
    pub quorum: usize,
    pub timeout_ms: u64,
    pub socks5_proxy: Option<String>,
}

impl QuorumCoordinator {
    pub fn new(endpoints: Vec<OperatorEndpoint>, quorum: usize) -> Self {
        Self {
            endpoints,
            quorum,
            timeout_ms: 3_000,
            socks5_proxy: None,
        }
    }

    pub fn with_socks5_proxy(mut self, proxy: impl Into<String>) -> Self {
        self.socks5_proxy = Some(proxy.into());
        self.timeout_ms = self.timeout_ms.max(15_000);
        self
    }

    pub fn collect_checkpoint(
        &self,
        pool_id: [u8; 32],
        epoch: u32,
        state_root: [u8; 32],
    ) -> Result<(QuorumCheckpoint, Vec<String>), String> {
        let mut attestations = BTreeMap::new();
        let mut pubkeys = BTreeMap::new();
        let mut errors = Vec::new();
        let body = format!(
            r#"{{"pool_id":"{}","epoch":{},"state_root":"{}"}}"#,
            hex::encode(&pool_id),
            epoch,
            hex::encode(&state_root)
        );

        for ep in &self.endpoints {
            pubkeys.insert(ep.operator_id.clone(), ep.pubkey_bytes);
            match post_sign_request(
                &ep.addr,
                self.socks5_proxy.as_deref(),
                &ep.bearer_token_hex,
                &body,
                self.timeout_ms,
            ) {
                Ok(sig_hex) => match hex::decode(&sig_hex) {
                    Ok(sig_bytes) => {
                        attestations.insert(ep.operator_id.clone(), sig_bytes);
                    }
                    Err(e) => errors.push(format!("{}: bad sig hex: {e}", ep.operator_id)),
                },
                Err(e) => errors.push(format!("{}: {e}", ep.operator_id)),
            }
        }

        let cp = QuorumCheckpoint {
            pool_id,
            epoch,
            state_root,
            attestations,
        };
        if !cp.verify_quorum(&pubkeys, self.quorum) {
            return Err(format!(
                "quorum {}/{} not reached (errors: {:?})",
                cp.attestations.len(),
                self.quorum,
                errors
            ));
        }
        Ok((cp, errors))
    }
}

fn post_sign_request(
    addr: &str,
    socks5_proxy: Option<&str>,
    bearer_hex: &str,
    body: &str,
    timeout_ms: u64,
) -> Result<String, String> {
    let timeout_secs = timeout_ms.div_ceil(1_000).max(1);
    let mut stream = crate::wallet_daemon::connect_tcp_or_socks5(addr, socks5_proxy, timeout_secs)?;
    let req = format!(
        "POST /sign/checkpoint HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {bearer_hex}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write: {e}"))?;
    const MAX_OP_RESP_BYTES: u64 = 65_536;
    let mut resp = Vec::new();
    stream
        .take(MAX_OP_RESP_BYTES + 1)
        .read_to_end(&mut resp)
        .map_err(|e| format!("read: {e}"))?;
    if (resp.len() as u64) > MAX_OP_RESP_BYTES {
        return Err("operator HTTP response exceeded 64 KiB limit".to_string());
    }
    let resp_str = String::from_utf8(resp).map_err(|e| format!("utf8: {e}"))?;
    let (headers, resp_body) = resp_str
        .split_once("\r\n\r\n")
        .ok_or_else(|| "malformed http response".to_string())?;
    let status = headers.lines().next().unwrap_or("");
    if !status.contains(" 200 ") {
        return Err(format!("HTTP {status}: {resp_body}"));
    }
    extract_json_str(resp_body, "signature")
        .ok_or_else(|| format!("missing signature in response: {resp_body}"))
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

fn extract_json_u32(json: &str, key: &str) -> Option<u32> {
    let needle = format!(r#""{key}""#);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u32>().ok()
}
