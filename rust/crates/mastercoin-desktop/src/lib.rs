//! Zero-dependency standalone desktop shell for Mastercoin Core.
//!
//! Unifies three local Mastercoin daemons into a single loopback-only modern desktop web UI:
//! - L1 Mastercoin (`mastercoin-proxy` / read-only `omnicored` JSON-RPC)
//! - Phase 4 Shielded Layer (`mastercoin-shielded-wallet` with server-side Bearer token)
//! - Commerce & Gasless Swap (`mastercoin-sponsor` fee relay, 128-bit MetaDEx quotes, 2-of-3 escrow)
//!
//! Security invariants:
//! - Refuses non-loopback `--listen` and non-loopback backend addresses so Bearer tokens
//!   and RPC credentials never leave localhost.
//! - Enforces a strict 64 KiB HTTP request body cap and read/write socket timeouts.
//! - Keeps daemon auth secrets server-side in memory; browser UI never receives raw tokens.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use mastercoin_escrow::{
    export_passport_bundle_json, ingest_bundle_or_artifact_json, load_or_new_mirror_cursors,
    load_or_new_wot_graph, random_trade_nonce, save_mirror_cursors, save_wot_graph,
    sync_mirrors_into_graph, AnonymousReview, AttestationKind, BlindReviewToken,
    BlindedTradeProof, IdentityCard, MirrorCursorBook, PrivateEscrowSession, ReceiptOutcome,
    WotAttestation, WotGraph, WotMirrorClient, WotRole, MAX_TRACKED_MIRRORS,
};
use mastercoin_wire::address::Network;
use mastercoin_wire::hex;

pub mod supervisor;
pub mod ux;
use crate::ux::{
    audit_qsb_wizard_bundle, compute_estimate, encode_b64_standard, extract_json_str,
    parse_and_validate_hors_indices, parse_contact_json, parse_estimate_json, ContactBook,
};

const UI_INDEX_HTML: &str = include_str!("../ui/index.html");
const UI_STYLES_CSS: &str = include_str!("../ui/styles.css");
const UI_APP_JS: &str = include_str!("../ui/app.js");

const MAX_HTTP_BODY_BYTES: usize = 65_536;
const BACKEND_TIMEOUT_SECS: u64 = 15;

/// Runtime configuration for `mastercoin-desktop`.
#[derive(Debug, Clone)]
pub struct DesktopConfig {
    pub listen_addr: SocketAddr,
    pub network: String,
    pub proxy_addr: SocketAddr,
    pub proxy_api_key: Option<String>,
    pub shielded_addr: SocketAddr,
    pub shielded_token_hex: Option<String>,
    pub shielded_wallet_file: Option<PathBuf>,
    pub shielded_wallet_passphrase: Option<String>,
    pub sponsor_addr: SocketAddr,
    pub socks5_proxy: Option<SocketAddr>,
    pub wot_store_path: Option<PathBuf>,
    pub wot_cursors_path: Option<PathBuf>,
    pub wot_mirrors: Vec<String>,
    pub qsb_rpc_addr: Option<SocketAddr>,
    pub qsb_rpc_wallet: Option<String>,
    pub qsb_rpc_user: Option<String>,
    pub qsb_rpc_pass: Option<String>,
}

impl Default for DesktopConfig {
    fn default() -> Self {
        Self {
            listen_addr: "127.0.0.1:8080".parse().unwrap(),
            network: "mainnet".to_string(),
            proxy_addr: "127.0.0.1:8338".parse().unwrap(),
            proxy_api_key: None,
            shielded_addr: "127.0.0.1:18710".parse().unwrap(),
            shielded_token_hex: None,
            shielded_wallet_file: None,
            shielded_wallet_passphrase: None,
            sponsor_addr: "127.0.0.1:8090".parse().unwrap(),
            socks5_proxy: None,
            wot_store_path: None,
            wot_cursors_path: None,
            wot_mirrors: Vec::new(),
            qsb_rpc_addr: None,
            qsb_rpc_wallet: None,
            qsb_rpc_user: None,
            qsb_rpc_pass: None,
        }
    }
}

/// Returns true iff `addr` is strictly a loopback IP (`127.0.0.0/8` or `::1`).
pub fn is_loopback_addr(addr: &SocketAddr) -> bool {
    match addr.ip() {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback(),
    }
}

impl DesktopConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !is_loopback_addr(&self.listen_addr) {
            return Err(format!(
                "refusing non-loopback --listen address {} (use 127.0.0.1 or [::1])",
                self.listen_addr
            ));
        }
        normalize_desktop_network(&self.network)?;
        if !is_loopback_addr(&self.proxy_addr) {
            return Err(format!(
                "refusing non-loopback --proxy-addr {}",
                self.proxy_addr
            ));
        }
        if !is_loopback_addr(&self.shielded_addr) {
            return Err(format!(
                "refusing non-loopback --shielded-addr {}",
                self.shielded_addr
            ));
        }
        if !is_loopback_addr(&self.sponsor_addr) {
            return Err(format!(
                "refusing non-loopback --sponsor-addr {}",
                self.sponsor_addr
            ));
        }
        if let Some(socks5) = self.socks5_proxy {
            if !is_loopback_addr(&socks5) {
                return Err(format!("refusing non-loopback --socks5 {}", socks5));
            }
        }
        if let Some(qsb_rpc) = self.qsb_rpc_addr {
            if !is_loopback_addr(&qsb_rpc) {
                return Err(format!(
                    "refusing non-loopback --qsb-rpc-addr {}",
                    qsb_rpc
                ));
            }
        }
        if self.wot_mirrors.len() > MAX_TRACKED_MIRRORS {
            return Err(format!(
                "--wot-mirrors count {} exceeds {} cap",
                self.wot_mirrors.len(),
                MAX_TRACKED_MIRRORS
            ));
        }
        if let (Some(store_p), Some(cur_p)) = (&self.wot_store_path, &self.wot_cursors_path) {
            if store_p == cur_p {
                return Err(
                    "--wot-store and --wot-cursors must point to different files".to_string(),
                );
            }
        }
        for m in &self.wot_mirrors {
            WotMirrorClient::new(m, self.socks5_proxy)
                .map_err(|e| format!("invalid --wot-mirrors entry '{}': {}", m, e))?;
        }
        Ok(())
    }
}

struct WotSharedState {
    graph: Mutex<WotGraph>,
    cursors: Mutex<MirrorCursorBook>,
    sync_lock: Mutex<()>,
}

/// Handle to a running `mastercoin-desktop` HTTP server.
pub struct RunningDesktopServer {
    pub listen_addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl RunningDesktopServer {
    pub fn stop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.listen_addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for RunningDesktopServer {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Spawns the loopback-only desktop shell server in a background thread.
pub fn spawn_desktop_server(cfg: DesktopConfig) -> Result<RunningDesktopServer, String> {
    cfg.validate()?;
    let listener = TcpListener::bind(cfg.listen_addr)
        .map_err(|e| format!("failed to bind {}: {}", cfg.listen_addr, e))?;
    let actual_addr = listener
        .local_addr()
        .map_err(|e| format!("local_addr failed: {}", e))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("set_nonblocking failed: {}", e))?;

    let initial_wot = match cfg.wot_store_path.as_deref() {
        Some(path) => load_or_new_wot_graph(path)
            .map_err(|e| format!("failed to load WOT store {}: {}", path.display(), e))?,
        None => WotGraph::new(),
    };
    let initial_cursors = match cfg.wot_cursors_path.as_deref() {
        Some(path) => load_or_new_mirror_cursors(path)
            .map_err(|e| format!("failed to load WOT cursors {}: {}", path.display(), e))?,
        None => MirrorCursorBook::new(),
    };
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_bg = Arc::clone(&shutdown);
    let shared_cfg = Arc::new(cfg);
    let shared_contacts = Arc::new(ContactBook::new());
    let shared_wot = Arc::new(WotSharedState {
        graph: Mutex::new(initial_wot),
        cursors: Mutex::new(initial_cursors),
        sync_lock: Mutex::new(()),
    });

    let handle = thread::spawn(move || {
        while !shutdown_bg.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _peer)) => {
                    // macOS/BSD inherit O_NONBLOCK from the listener; restore blocking mode
                    // so a request that arrives in pieces is waited for, not rejected.
                    let _ = stream.set_nonblocking(false);
                    if shutdown_bg.load(Ordering::SeqCst) {
                        break;
                    }
                    let cfg_conn = Arc::clone(&shared_cfg);
                    let contacts_conn = Arc::clone(&shared_contacts);
                    let wot_conn = Arc::clone(&shared_wot);
                    thread::spawn(move || {
                        let _ = handle_connection(stream, &cfg_conn, &contacts_conn, &wot_conn);
                    });
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => {
                    thread::sleep(Duration::from_millis(20));
                }
            }
        }
    });

    Ok(RunningDesktopServer {
        listen_addr: actual_addr,
        shutdown,
        handle: Some(handle),
    })
}

fn handle_connection(
    mut stream: TcpStream,
    cfg: &DesktopConfig,
    contacts: &ContactBook,
    wot_state: &WotSharedState,
) -> Result<(), String> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 2048];
    let header_end;
    loop {
        let n = stream.read(&mut chunk).map_err(|e| e.to_string())?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > MAX_HTTP_BODY_BYTES + 8192 {
            return write_json_error(&mut stream, 413, "request payload too large");
        }
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }

    let (method, target, content_length, host_hdr, origin_hdr, fetch_site_hdr, content_type_hdr) = {
        let header_str = std::str::from_utf8(&buf[..header_end])
            .map_err(|_| "non-UTF8 HTTP headers".to_string())?;
        let mut lines = header_str.lines();
        let req_line = lines.next().ok_or("empty request")?;
        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap_or("").to_string();
        let target = parts.next().unwrap_or("/").to_string();

        let mut content_length = 0usize;
        let mut host_hdr: Option<String> = None;
        let mut origin_hdr: Option<String> = None;
        let mut fetch_site_hdr: Option<String> = None;
        let mut content_type_hdr: Option<String> = None;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim();
                let val = v.trim();
                if key.eq_ignore_ascii_case("content-length") {
                    content_length = val.parse::<usize>().unwrap_or(0);
                } else if key.eq_ignore_ascii_case("host") {
                    host_hdr = Some(val.to_string());
                } else if key.eq_ignore_ascii_case("origin") {
                    origin_hdr = Some(val.to_string());
                } else if key.eq_ignore_ascii_case("sec-fetch-site") {
                    fetch_site_hdr = Some(val.to_string());
                } else if key.eq_ignore_ascii_case("content-type") {
                    content_type_hdr = Some(val.to_string());
                }
            }
        }
        (
            method,
            target,
            content_length,
            host_hdr,
            origin_hdr,
            fetch_site_hdr,
            content_type_hdr,
        )
    };
    if content_length > MAX_HTTP_BODY_BYTES {
        return write_json_error(&mut stream, 413, "Content-Length exceeds 64 KiB cap");
    }

    while buf.len() < header_end + content_length {
        let n = stream.read(&mut chunk).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let body = std::str::from_utf8(&buf[header_end..buf.len().min(header_end + content_length)])
        .unwrap_or("");

    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target.as_str(), ""),
    };

    // Enforce anti-CSRF and anti-DNS-rebinding guards on all API routes and preflights.
    if method == "OPTIONS" {
        return write_json_error(&mut stream, 403, "cross-origin preflight not permitted");
    }
    if let Some(ref host) = host_hdr {
        if !is_loopback_host_header(host) {
            return write_json_error(&mut stream, 403, "non-loopback Host header rejected");
        }
    }
    if path.starts_with("/api/") {
        if let Some(ref origin) = origin_hdr {
            if !is_loopback_origin(origin) {
                return write_json_error(&mut stream, 403, "cross-origin request rejected");
            }
        }
        if let Some(ref site) = fetch_site_hdr {
            if !site.eq_ignore_ascii_case("same-origin") && !site.eq_ignore_ascii_case("none") {
                return write_json_error(&mut stream, 403, "cross-site request rejected");
            }
        }
        if method == "POST" {
            let is_json = content_type_hdr
                .as_deref()
                .map(|ct| {
                    ct.split(';')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .eq_ignore_ascii_case("application/json")
                })
                .unwrap_or(false);
            if !is_json {
                return write_json_error(
                    &mut stream,
                    403,
                    "POST API endpoints require Content-Type: application/json",
                );
            }
        }
    }

    match (method.as_str(), path) {
        ("GET", "/") | ("GET", "/index.html") => {
            write_http(&mut stream, 200, "text/html; charset=utf-8", UI_INDEX_HTML.as_bytes())
        }
        ("GET", "/styles.css") => {
            write_http(&mut stream, 200, "text/css; charset=utf-8", UI_STYLES_CSS.as_bytes())
        }
        ("GET", "/app.js") => write_http(
            &mut stream,
            200,
            "application/javascript; charset=utf-8",
            UI_APP_JS.as_bytes(),
        ),
        ("GET", "/api/v1/health") => handle_health(&mut stream, cfg),

        // Unified Contact Book (L1 + Shielded PQ + QSB rails per contact)
        ("GET", "/api/v1/contacts") => {
            let j = contacts.to_json();
            write_http(&mut stream, 200, "application/json", j.as_bytes())
        }
        ("POST", "/api/v1/contacts") => {
            let c = parse_contact_json(body);
            match contacts.upsert(c) {
                Ok(_) => {
                    let j = contacts.to_json();
                    write_http(&mut stream, 200, "application/json", j.as_bytes())
                }
                Err(e) => write_json_error(&mut stream, 400, &e),
            }
        }
        ("POST", "/api/v1/contacts/delete") => {
            let id = extract_json_str(body, "id").unwrap_or_default();
            if id.is_empty() {
                write_json_error(&mut stream, 400, "missing contact id")
            } else {
                contacts.delete(&id);
                let j = contacts.to_json();
                write_http(&mut stream, 200, "application/json", j.as_bytes())
            }
        }

        // Live Pre-Send Security & Cost Receipt Estimator
        ("POST", "/api/v1/estimate") => {
            let req = parse_estimate_json(body);
            match compute_estimate(&req) {
                Ok(est) => {
                    let j = est.to_json();
                    write_http(&mut stream, 200, "application/json", j.as_bytes())
                }
                Err(e) => write_json_error(&mut stream, 400, &e),
            }
        }

        // Guided 4-Step Quantum-Safe (QSB) Spend Wizard bundle safety auditor
        ("POST", "/api/v1/qsb/wizard-audit") => {
            let provider = extract_json_str(body, "provider").unwrap_or_else(|| "colab".to_string());
            let bundle_json = extract_json_str(body, "bundle_json").unwrap_or_default();
            match audit_qsb_wizard_bundle(&bundle_json, &provider) {
                Ok(j) => write_http(&mut stream, 200, "application/json", j.as_bytes()),
                Err(e) => write_json_error(&mut stream, 400, &e),
            }
        }

        // Live 1-Click Quantum-Safe Bitcoin (QSB L1) wallet RPC bridge (loopback-only)
        ("GET", "/api/v1/qsb/status") => handle_qsb_status(&mut stream, cfg),
        ("POST", "/api/v1/qsb/create") => handle_qsb_create(&mut stream, cfg),
        ("POST", "/api/v1/qsb/fund") => handle_qsb_fund(&mut stream, cfg, body),
        ("POST", "/api/v1/qsb/export-grind") => handle_qsb_export_grind(&mut stream, cfg, body),
        ("POST", "/api/v1/qsb/spend") => handle_qsb_spend(&mut stream, cfg, body),
        ("POST", "/api/v1/qsb/backup") => handle_qsb_backup(&mut stream, cfg, body),

        // L1 Mastercoin read-only proxy bridge
        ("POST", "/api/v1/l1/rpc") => handle_l1_rpc(&mut stream, cfg, body),

        // Phase 4 Shielded Wallet daemon bridge (token kept server-side; universal msc1... + epoch batching + PQ subaddresses)
        ("GET", "/api/v1/shielded/status") => {
            proxy_shielded(&mut stream, cfg, "GET", "/wallet/status", None)
        }
        ("GET", "/api/v1/shielded/address") => handle_shielded_address(&mut stream, cfg),
        ("POST", "/api/v1/shielded/subaddress") => match validate_subaddress_body(body) {
            Ok(norm) => proxy_shielded(&mut stream, cfg, "POST", "/wallet/subaddress", Some(&norm)),
            Err(e) => write_json_error(&mut stream, 400, &e),
        },
        ("GET", "/api/v1/shielded/subaddresses") => {
            proxy_shielded(&mut stream, cfg, "GET", "/wallet/subaddresses", None)
        }
        ("GET", "/api/v1/shielded/balance") => {
            proxy_shielded(&mut stream, cfg, "GET", "/wallet/balance", None)
        }
        ("POST", "/api/v1/shielded/sync") => {
            proxy_shielded(&mut stream, cfg, "POST", "/wallet/sync", Some("{}"))
        }
        ("POST", "/api/v1/shielded/send") => {
            match normalize_shielded_send_body_for_network(body, &cfg.network) {
                Ok(patched) => {
                    proxy_shielded(&mut stream, cfg, "POST", "/wallet/send", Some(&patched))
                }
                Err(e) => write_json_error(&mut stream, 400, &e),
            }
        }
        ("POST", "/api/v1/shielded/cover") => match validate_cover_body(body) {
            Ok(norm) => proxy_shielded(&mut stream, cfg, "POST", "/wallet/cover", Some(&norm)),
            Err(e) => write_json_error(&mut stream, 400, &e),
        },
        ("GET", "/api/v1/shielded/audit-key") => {
            proxy_shielded(&mut stream, cfg, "GET", "/wallet/audit-key", None)
        }
        ("POST", "/api/v1/shielded/backup") => handle_shielded_backup(&mut stream, cfg, body),
        ("POST", "/api/v1/shielded/export-seed") => {
            handle_shielded_export_seed(&mut stream, cfg, body)
        }
        ("POST", "/api/v1/shielded/restore") => handle_shielded_restore(&mut stream, cfg, body),

        // Private-by-default Commerce, Ephemeral 2-of-3 Escrow & Private Web of Trust
        ("POST", "/api/v1/commerce/private-escrow") => handle_private_escrow(&mut stream, body),
        ("GET", "/api/v1/commerce/wot/summary") => {
            let j = match lock_wot(&wot_state.graph) {
                Ok(guard) => guard.summary_json(),
                Err(e) => return write_json_error(&mut stream, 500, &e),
            };
            write_http(&mut stream, 200, "application/json", j.as_bytes())
        }
        ("POST", "/api/v1/commerce/wot/seed") => {
            handle_wot_seed(&mut stream, cfg, &wot_state.graph, body)
        }
        ("POST", "/api/v1/commerce/wot/evaluate") => {
            handle_wot_evaluate(&mut stream, &wot_state.graph, body)
        }
        ("POST", "/api/v1/commerce/wot/export-passport") => {
            handle_wot_export_passport(&mut stream, &wot_state.graph, body)
        }
        ("POST", "/api/v1/commerce/wot/ingest") => {
            handle_wot_ingest(&mut stream, cfg, &wot_state.graph, body)
        }
        ("GET", "/api/v1/commerce/wot/mirrors") => handle_wot_mirrors(&mut stream, cfg, wot_state),
        ("POST", "/api/v1/commerce/wot/mirror-sync") => {
            handle_wot_mirror_sync(&mut stream, cfg, wot_state, body)
        }

        // Transparent L1 Sponsor & MetaDEx bridge (opt-in fallback)
        ("GET", "/api/v1/commerce/status") => {
            proxy_sponsor(&mut stream, cfg, "GET", "/api/v1/status", None)
        }
        ("GET", "/api/v1/commerce/quote") => {
            if query.bytes().any(|b| b <= b' ' || b == 0x7f) {
                return write_json_error(&mut stream, 400, "invalid query string");
            }
            let full = if query.is_empty() {
                "/api/v1/dex/quote".to_string()
            } else {
                format!("/api/v1/dex/quote?{}", query)
            };
            proxy_sponsor(&mut stream, cfg, "GET", &full, None)
        }
        ("GET", "/api/v1/commerce/operator-bond") => {
            if query.bytes().any(|b| b <= b' ' || b >= 0x7f) {
                return write_json_error(&mut stream, 400, "invalid query string");
            }
            let full = if query.is_empty() {
                "/api/v1/operator/bond".to_string()
            } else {
                format!("/api/v1/operator/bond?{}", query)
            };
            proxy_sponsor(&mut stream, cfg, "GET", &full, None)
        }
        ("GET", "/api/v1/commerce/balance") => {
            if query.bytes().any(|b| b <= b' ' || b >= 0x7f) {
                return write_json_error(&mut stream, 400, "invalid query string");
            }
            let full = if query.is_empty() {
                "/api/v1/balance".to_string()
            } else {
                format!("/api/v1/balance?{}", query)
            };
            proxy_sponsor(&mut stream, cfg, "GET", &full, None)
        }
        ("POST", "/api/v1/commerce/escrow-draft") => {
            proxy_sponsor(&mut stream, cfg, "POST", "/api/v1/escrow/draft", Some(body))
        }
        _ => write_json_error(&mut stream, 404, "not found"),
    }
}

fn canonical_configured_mirrors(cfg: &DesktopConfig) -> Vec<String> {
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for m in &cfg.wot_mirrors {
        let key = match WotMirrorClient::new(m, cfg.socks5_proxy) {
            Ok(c) => c.canonical_key(),
            Err(_) => m.trim().to_ascii_lowercase(),
        };
        if seen.insert(key.clone()) {
            out.push(key);
        }
    }
    out
}

fn handle_health(stream: &mut TcpStream, cfg: &DesktopConfig) -> Result<(), String> {
    let proxy_up = probe_tcp(cfg.proxy_addr);
    let shielded_up = probe_tcp(cfg.shielded_addr);
    let sponsor_up = probe_tcp(cfg.sponsor_addr);
    let (socks_configured, socks_addr_str, socks_up) = match cfg.socks5_proxy {
        Some(a) => (true, a.to_string(), probe_tcp(a)),
        None => (false, String::new(), false),
    };
    let (qsb_configured, qsb_addr_str, qsb_up) = match cfg.qsb_rpc_addr {
        Some(a) => (true, a.to_string(), probe_tcp(a)),
        None => (false, String::new(), false),
    };
    let wot_mirror_count = canonical_configured_mirrors(cfg).len();

    let json = format!(
        concat!(
            "{{\"ok\":true,\"desktop_version\":\"0.1.0\",",
            "\"commerce_default_privacy\":\"shielded_pq_epoch_batched\",",
            "\"services\":{{",
            "\"proxy\":{{\"addr\":\"{}\",\"reachable\":{}}},",
            "\"shielded_wallet\":{{\"addr\":\"{}\",\"reachable\":{},\"token_configured\":{}}},",
            "\"sponsor\":{{\"addr\":\"{}\",\"reachable\":{}}},",
            "\"qsb_wallet\":{{\"configured\":{},\"addr\":\"{}\",\"reachable\":{}}},",
            "\"tor_socks5\":{{\"configured\":{},\"addr\":\"{}\",\"reachable\":{}}},",
            "\"wot_mirrors\":{{\"configured\":{},\"tor_socks5_ready\":{}}}",
            "}}}}"
        ),
        cfg.proxy_addr,
        proxy_up,
        cfg.shielded_addr,
        shielded_up,
        cfg.shielded_token_hex.is_some(),
        cfg.sponsor_addr,
        sponsor_up,
        qsb_configured,
        qsb_addr_str,
        qsb_up,
        socks_configured,
        socks_addr_str,
        socks_up,
        wot_mirror_count,
        socks_configured && socks_up,
    );
    write_http(stream, 200, "application/json", json.as_bytes())
}

fn parse_pubkey_hex(hex_str: &str, label: &str) -> Result<[u8; 33], String> {
    let trimmed = hex_str.trim();
    if trimmed.len() != 66 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "{} must be a 33-byte compressed secp256k1 pubkey (66 hex chars)",
            label
        ));
    }
    let raw = hex::decode(trimmed).map_err(|_| format!("invalid hex for {}", label))?;
    raw.try_into()
        .map_err(|_| format!("{} decoded length mismatch", label))
}

fn handle_private_escrow(stream: &mut TcpStream, body: &str) -> Result<(), String> {
    let fields = match parse_top_level_json_object(body) {
        Ok(f) => f,
        Err(e) => return write_json_error(stream, 400, &e),
    };

    let buyer_hex = match take_unique_str(&fields, "buyer_pubkey") {
        Ok(Some(v)) => v,
        Ok(None) => return write_json_error(stream, 400, "missing buyer_pubkey"),
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let seller_hex = match take_unique_str(&fields, "seller_pubkey") {
        Ok(Some(v)) => v,
        Ok(None) => return write_json_error(stream, 400, "missing seller_pubkey"),
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let agent_hex = match take_unique_str(&fields, "agent_pubkey") {
        Ok(Some(v)) => v,
        Ok(None) => return write_json_error(stream, 400, "missing agent_pubkey"),
        Err(e) => return write_json_error(stream, 400, &e),
    };

    let buyer_pk = match parse_pubkey_hex(buyer_hex, "buyer_pubkey") {
        Ok(k) => k,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let seller_pk = match parse_pubkey_hex(seller_hex, "seller_pubkey") {
        Ok(k) => k,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let agent_pk = match parse_pubkey_hex(agent_hex, "agent_pubkey") {
        Ok(k) => k,
        Err(e) => return write_json_error(stream, 400, &e),
    };

    let trade_nonce = match take_unique_str(&fields, "trade_nonce") {
        Ok(Some(s)) if !s.trim().is_empty() => match parse_hex_32(s, "trade_nonce") {
            Ok(n) => n,
            Err(e) => return write_json_error(stream, 400, &e),
        },
        Ok(_) => match random_trade_nonce() {
            Ok(n) => n,
            Err(e) => return write_json_error(stream, 500, &e),
        },
        Err(e) => return write_json_error(stream, 400, &e),
    };

    let network_str = match take_unique_str(&fields, "network") {
        Ok(Some(v)) => v,
        Ok(None) => "regtest",
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let network = match network_str.to_ascii_lowercase().as_str() {
        "mainnet" | "main" => Network::Mainnet,
        "testnet" | "test" | "signet" => Network::Testnet,
        "regtest" => Network::Regtest,
        other => {
            return write_json_error(
                stream,
                400,
                &format!(
                    "unsupported network '{}' (use mainnet, testnet, or regtest)",
                    other
                ),
            );
        }
    };

    let property_id_u64 = match take_unique_u64(&fields, "property_id") {
        Ok(Some(v)) => v,
        Ok(None) => 1,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    if property_id_u64 == 0 || property_id_u64 > u32::MAX as u64 {
        return write_json_error(stream, 400, "property_id must be in 1..=u32::MAX");
    }
    let property_id = property_id_u64 as u32;

    let amount = match take_unique_u64(&fields, "amount") {
        Ok(Some(v)) => v,
        Ok(None) => 100_000_000,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    if amount == 0 || amount > i64::MAX as u64 {
        return write_json_error(stream, 400, "amount must be in 1..=i64::MAX");
    }

    let session = match PrivateEscrowSession::derive_2of3(
        buyer_pk,
        seller_pk,
        agent_pk,
        trade_nonce,
        network,
    ) {
        Ok(s) => s,
        Err(e) => return write_json_error(stream, 400, &e),
    };

    let receipt_salt = match random_trade_nonce() {
        Ok(s) => s,
        Err(e) => return write_json_error(stream, 500, &e),
    };
    let receipt_commitment = match session.blinded_receipt_commitment(
        property_id,
        amount,
        ReceiptOutcome::HappyPath,
        &receipt_salt,
    ) {
        Ok(c) => c,
        Err(e) => return write_json_error(stream, 400, &e),
    };

    let resp = format!(
        concat!(
            "{{\"ok\":true,",
            "\"privacy_mode\":\"ephemeral_2of3_zero_key_reuse\",",
            "\"trade_id\":\"{}\",",
            "\"trade_nonce\":\"{}\",",
            "\"p2sh_address\":\"{}\",",
            "\"script_hash\":\"{}\",",
            "\"redeem_script_hex\":\"{}\",",
            "\"buyer_ephemeral_pubkey\":\"{}\",",
            "\"seller_ephemeral_pubkey\":\"{}\",",
            "\"agent_ephemeral_pubkey\":\"{}\",",
            "\"property_id\":{},",
            "\"amount\":{},",
            "\"blinded_receipt_commitment\":\"{}\",",
            "\"receipt_salt\":\"{}\",",
            "\"static_keys_exposed_on_l1\":false,",
            "\"happy_path_agent_visible\":false}}"
        ),
        hex::encode(&session.trade_id),
        hex::encode(&session.trade_nonce),
        session.escrow_script.address.encode(),
        hex::encode(&session.escrow_script.script_hash),
        hex::encode(&session.escrow_script.redeem_script),
        hex::encode(&session.buyer_ephemeral_pubkey),
        hex::encode(&session.seller_ephemeral_pubkey),
        hex::encode(&session.agent_ephemeral_pubkey),
        property_id,
        amount,
        hex::encode(&receipt_commitment),
        hex::encode(&receipt_salt),
    );
    write_http(stream, 200, "application/json", resp.as_bytes())
}

/// Ensures `POST /api/v1/shielded/send` defaults to Shuffled Epoch Batching (`"batched":true`)
/// unless the caller explicitly provides a valid unique top-level boolean `"batched"` field.
///
/// Always places `"batched":<bool>` first in the JSON object so downstream flat parsers
/// (`mastercoin-shielded-wallet`) cannot be shadowed by nested `"batched"` keys or memos.
pub fn ensure_batched_default(body: &str) -> Result<String, String> {
    let fields = parse_top_level_json_object(body)?;
    let mut batched_val: Option<bool> = None;
    let mut other_entries: Vec<&str> = Vec::with_capacity(fields.len());

    for entry in &fields {
        if entry.key == "batched" {
            if batched_val.is_some() {
                return Err("duplicate 'batched' key in shielded send body".to_string());
            }
            match entry.value {
                JsonValue::Bool(b) => batched_val = Some(b),
                _ => return Err("'batched' must be a JSON boolean (true or false)".to_string()),
            }
        } else {
            other_entries.push(entry.raw_entry);
        }
    }

    let batched_bool = batched_val.unwrap_or(true);
    let mut out = String::with_capacity(body.len() + 18);
    out.push_str(if batched_bool {
        "{\"batched\":true"
    } else {
        "{\"batched\":false"
    });
    for raw in other_entries {
        out.push(',');
        out.push_str(raw);
    }
    out.push('}');
    Ok(out)
}

/// Validates `POST /api/v1/shielded/cover` and normalizes it to `{"asset_id":<u32>}`
/// (defaulting empty or omitted `asset_id` to `1` as required by `mastercoin-shielded-wallet`).
pub fn validate_cover_body(body: &str) -> Result<String, String> {
    if body.trim().is_empty() {
        return Ok("{\"asset_id\":1}".to_string());
    }
    let fields = parse_top_level_json_object(body)?;
    let asset_id = take_unique_u64(&fields, "asset_id")?.unwrap_or(1);
    if asset_id > u32::MAX as u64 {
        return Err("asset_id must be in 0..=u32::MAX".to_string());
    }
    Ok(format!("{{\"asset_id\":{}}}", asset_id))
}

/// Validates `POST /api/v1/shielded/subaddress` and normalizes optional `account` and `index`
/// (`u32`) fields, rejecting unknown keys, duplicate keys, wrong types, and out-of-range values.
pub fn validate_subaddress_body(body: &str) -> Result<String, String> {
    if body.trim().is_empty() {
        return Ok("{\"account\":0}".to_string());
    }
    let fields = parse_top_level_json_object(body)?;
    for entry in &fields {
        if entry.key != "account" && entry.key != "index" {
            return Err(format!(
                "unknown field '{}' in shielded subaddress request",
                truncate_err_token(&entry.key)
            ));
        }
    }
    let account = take_unique_u64(&fields, "account")?.unwrap_or(0);
    if account > u32::MAX as u64 {
        return Err("account must be in 0..=u32::MAX".to_string());
    }
    if let Some(index) = take_unique_u64(&fields, "index")? {
        if index > u32::MAX as u64 {
            return Err("index must be in 0..=u32::MAX".to_string());
        }
        Ok(format!("{{\"account\":{},\"index\":{}}}", account, index))
    } else {
        Ok(format!("{{\"account\":{}}}", account))
    }
}

fn lock_wot<'a>(wot: &'a Mutex<WotGraph>) -> Result<std::sync::MutexGuard<'a, WotGraph>, String> {
    wot.lock()
        .map_err(|_| "internal WOT store lock poisoned".to_string())
}

fn lock_cursors<'a>(
    cursors: &'a Mutex<MirrorCursorBook>,
) -> Result<std::sync::MutexGuard<'a, MirrorCursorBook>, String> {
    cursors
        .lock()
        .map_err(|_| "internal WOT cursor lock poisoned".to_string())
}

fn truncate_err_token(s: &str) -> String {
    let mut out = String::new();
    for ch in s.chars().take(48) {
        out.push(ch);
    }
    if s.chars().count() > 48 {
        out.push_str("...");
    }
    out
}

fn parse_hex_32(hex_str: &str, label: &str) -> Result<[u8; 32], String> {
    let trimmed = hex_str.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{} must be 32 bytes (64 hex chars)", label));
    }
    let raw = hex::decode(trimmed).map_err(|_| format!("invalid hex for {}", label))?;
    raw.try_into()
        .map_err(|_| format!("{} decoded length mismatch", label))
}

fn parse_der_sig_hex(hex_str: &str, label: &str) -> Result<Vec<u8>, String> {
    let trimmed = hex_str.trim();
    if trimmed.len() < 16
        || trimmed.len() > 144
        || trimmed.len() % 2 != 0
        || !trimmed.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(format!(
            "{} must be a BIP-66 DER signature (16..=144 hex chars)",
            label
        ));
    }
    hex::decode(trimmed).map_err(|_| format!("invalid hex for {}", label))
}

fn parse_receipt_outcome(s: &str) -> Result<ReceiptOutcome, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "happy_path" | "happy" => Ok(ReceiptOutcome::HappyPath),
        "dispute_buyer" => Ok(ReceiptOutcome::DisputeBuyer),
        "dispute_seller" => Ok(ReceiptOutcome::DisputeSeller),
        "dispute_split" => Ok(ReceiptOutcome::DisputeSplit),
        "timeout_refund" => Ok(ReceiptOutcome::TimeoutRefund),
        other => Err(format!("unsupported outcome '{}'", truncate_err_token(other))),
    }
}

fn persist_wot_if_configured(cfg: &DesktopConfig, graph: &WotGraph) -> Result<(), String> {
    if let Some(ref path) = cfg.wot_store_path {
        save_wot_graph(path, graph)?;
    }
    Ok(())
}

fn handle_wot_seed(
    stream: &mut TcpStream,
    cfg: &DesktopConfig,
    wot: &Mutex<WotGraph>,
    body: &str,
) -> Result<(), String> {
    let fields = match parse_top_level_json_object(body) {
        Ok(f) => f,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let pk_hex = match take_unique_str(&fields, "pubkey") {
        Ok(Some(v)) => v,
        Ok(None) => return write_json_error(stream, 400, "missing pubkey"),
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let pubkey = match parse_pubkey_hex(pk_hex, "pubkey") {
        Ok(k) => k,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let remove = match take_unique_bool(&fields, "remove") {
        Ok(Some(b)) => b,
        Ok(None) => false,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let weight_opt = if remove {
        None
    } else {
        let w = match take_unique_u64(&fields, "weight") {
            Ok(Some(w)) => w,
            Ok(None) => 100,
            Err(e) => return write_json_error(stream, 400, &e),
        };
        if w == 0 || w > 100 {
            return write_json_error(stream, 400, "weight must be in 1..=100");
        }
        Some(w as u8)
    };

    let result: Result<String, (u16, String)> = {
        let mut guard = match lock_wot(wot) {
            Ok(g) => g,
            Err(e) => return write_json_error(stream, 500, &e),
        };
        let mut_res = if remove {
            guard.remove_trusted_seed(&pubkey);
            Ok(())
        } else {
            guard.add_trusted_seed(pubkey, weight_opt.unwrap_or(100))
        };
        match mut_res {
            Ok(()) => match persist_wot_if_configured(cfg, &guard) {
                Ok(()) => Ok(guard.counts_json()),
                Err(e) => Err((500, format!("failed to persist WOT store: {}", e))),
            },
            Err(e) => Err((400, e)),
        }
    };
    match result {
        Ok(j) => write_http(stream, 200, "application/json", j.as_bytes()),
        Err((code, e)) => write_json_error(stream, code, &e),
    }
}

fn handle_wot_evaluate(
    stream: &mut TcpStream,
    wot: &Mutex<WotGraph>,
    body: &str,
) -> Result<(), String> {
    let fields = match parse_top_level_json_object(body) {
        Ok(f) => f,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let pk_hex = match take_unique_str(&fields, "pubkey") {
        Ok(Some(v)) => v,
        Ok(None) => return write_json_error(stream, 400, "missing pubkey"),
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let pubkey = match parse_pubkey_hex(pk_hex, "pubkey") {
        Ok(k) => k,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let role_str = match take_unique_str(&fields, "role") {
        Ok(Some(r)) => r,
        Ok(None) => "seller",
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let role = match WotRole::parse(role_str) {
        Ok(r) => r,
        Err(e) => return write_json_error(stream, 400, &e),
    };

    let eval_res = {
        let guard = match lock_wot(wot) {
            Ok(g) => g,
            Err(e) => return write_json_error(stream, 500, &e),
        };
        guard.evaluate(pubkey, role).map(|ev| ev.to_json())
    };
    match eval_res {
        Ok(j) => write_http(stream, 200, "application/json", j.as_bytes()),
        Err(e) => write_json_error(stream, 400, &e),
    }
}

fn handle_wot_export_passport(
    stream: &mut TcpStream,
    wot: &Mutex<WotGraph>,
    body: &str,
) -> Result<(), String> {
    let fields = match parse_top_level_json_object(body) {
        Ok(f) => f,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let pk_hex = match take_unique_str(&fields, "pubkey") {
        Ok(Some(v)) => v,
        Ok(None) => return write_json_error(stream, 400, "missing pubkey"),
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let pubkey = match parse_pubkey_hex(pk_hex, "pubkey") {
        Ok(k) => k,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let role_str = match take_unique_str(&fields, "role") {
        Ok(Some(r)) => r,
        Ok(None) => "seller",
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let role = match WotRole::parse(role_str) {
        Ok(r) => r,
        Err(e) => return write_json_error(stream, 400, &e),
    };

    let bundle_json = {
        let guard = match lock_wot(wot) {
            Ok(g) => g,
            Err(e) => return write_json_error(stream, 500, &e),
        };
        export_passport_bundle_json(&guard, &pubkey, role)
    };
    write_http(stream, 200, "application/json", bundle_json.as_bytes())
}

enum VerifiedWotArtifact {
    Card(IdentityCard),
    Attestation(WotAttestation),
    BlindedTrade(BlindedTradeProof),
    AnonymousReview(AnonymousReview),
}

fn handle_wot_ingest(
    stream: &mut TcpStream,
    cfg: &DesktopConfig,
    wot: &Mutex<WotGraph>,
    body: &str,
) -> Result<(), String> {
    let fields = match parse_top_level_json_object(body) {
        Ok(f) => f,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    // Support portable Passport Bundles (`schema: "mastercoin-wot-bundle-v1"`) directly.
    if let Ok(Some("mastercoin-wot-bundle-v1")) = take_unique_str(&fields, "schema") {
        let bundle_res: Result<String, (u16, String)> = {
            let mut guard = match lock_wot(wot) {
                Ok(g) => g,
                Err(e) => return write_json_error(stream, 500, &e),
            };
            match ingest_bundle_or_artifact_json(&mut guard, body) {
                Ok(report) => {
                    if report.accepted > 0 {
                        if let Err(e) = persist_wot_if_configured(cfg, &guard) {
                            return write_json_error(
                                stream,
                                500,
                                &format!("failed to persist WOT store: {}", e),
                            );
                        }
                    }
                    Ok(report.to_json())
                }
                Err(e) => Err((400, e)),
            }
        };
        return match bundle_res {
            Ok(j) => write_http(stream, 200, "application/json", j.as_bytes()),
            Err((code, e)) => write_json_error(stream, code, &e),
        };
    }
    let kind = match take_unique_str(&fields, "kind") {
        Ok(Some(k)) => k,
        Ok(None) => {
            return write_json_error(
                stream,
                400,
                "missing kind (card, attestation, blinded_trade, anonymous_review) or schema mastercoin-wot-bundle-v1",
            )
        }
        Err(e) => return write_json_error(stream, 400, &e),
    };

    // Parse and verify all cryptographic signatures BEFORE acquiring the global WOT Mutex.
    let parsed: Result<VerifiedWotArtifact, String> = match kind {
        "card" => (|| {
            let version = take_unique_u64(&fields, "version")?.unwrap_or(1);
            if version != 1 {
                return Err(format!("unsupported IdentityCard version {}", version));
            }
            let pk = parse_pubkey_hex(
                take_unique_str(&fields, "identity_pubkey")?.ok_or("missing identity_pubkey")?,
                "identity_pubkey",
            )?;
            let role = WotRole::parse(take_unique_str(&fields, "role")?.ok_or("missing role")?)?;
            let display_name = take_unique_str(&fields, "display_name")?
                .ok_or("missing display_name")?
                .to_string();
            let onion_endpoint = take_unique_nullable_str(&fields, "onion_endpoint")?
                .filter(|s| !s.trim().is_empty())
                .map(str::to_string);
            let shielded_address_hash =
                match take_unique_nullable_str(&fields, "shielded_address_hash")? {
                    Some(h) if !h.trim().is_empty() => {
                        Some(parse_hex_32(h, "shielded_address_hash")?)
                    }
                    _ => None,
                };
            let fee_bps_u64 = take_unique_u64(&fields, "fee_bps")?.unwrap_or(0);
            if fee_bps_u64 > 10_000 {
                return Err("fee_bps exceeds 10000".to_string());
            }
            let bond_address = take_unique_nullable_str(&fields, "bond_address")?
                .filter(|s| !s.trim().is_empty())
                .map(str::to_string);
            let created_at =
                take_unique_u64(&fields, "created_at")?.ok_or("missing created_at")?;
            let signature = parse_der_sig_hex(
                take_unique_str(&fields, "signature")?.ok_or("missing signature")?,
                "signature",
            )?;
            let card = IdentityCard {
                version: 1,
                identity_pubkey: pk,
                role,
                display_name,
                onion_endpoint,
                shielded_address_hash,
                fee_bps: fee_bps_u64 as u16,
                bond_address,
                created_at,
                signature,
            };
            if !card.verify()? {
                return Err("IdentityCard signature verification failed".to_string());
            }
            Ok(VerifiedWotArtifact::Card(card))
        })(),
        "attestation" => (|| {
            let version = take_unique_u64(&fields, "version")?.unwrap_or(1);
            if version != 1 {
                return Err(format!("unsupported WotAttestation version {}", version));
            }
            let issuer = parse_pubkey_hex(
                take_unique_str(&fields, "issuer_pubkey")?.ok_or("missing issuer_pubkey")?,
                "issuer_pubkey",
            )?;
            let subject = parse_pubkey_hex(
                take_unique_str(&fields, "subject_pubkey")?.ok_or("missing subject_pubkey")?,
                "subject_pubkey",
            )?;
            let role = WotRole::parse(take_unique_str(&fields, "role")?.ok_or("missing role")?)?;
            let action =
                take_unique_str(&fields, "action")?.ok_or("missing action (vouch or revoke)")?;
            let att_kind = match action.trim().to_ascii_lowercase().as_str() {
                "vouch" => {
                    let w =
                        take_unique_u64(&fields, "weight")?.ok_or("missing weight for vouch")?;
                    if w == 0 || w > 100 {
                        return Err("vouch weight must be in 1..=100".to_string());
                    }
                    AttestationKind::Vouch { weight: w as u8 }
                }
                "revoke" => {
                    let rh = match take_unique_nullable_str(&fields, "reason_hash")? {
                        Some(s) if !s.trim().is_empty() => parse_hex_32(s, "reason_hash")?,
                        _ => [0u8; 32],
                    };
                    AttestationKind::Revoke { reason_hash: rh }
                }
                other => {
                    return Err(format!(
                        "unsupported attestation action '{}'",
                        truncate_err_token(other)
                    ))
                }
            };
            let issued_at = take_unique_u64(&fields, "issued_at")?.ok_or("missing issued_at")?;
            let note_hash = match take_unique_nullable_str(&fields, "note_hash")? {
                Some(s) if !s.trim().is_empty() => parse_hex_32(s, "note_hash")?,
                _ => [0u8; 32],
            };
            let signature = parse_der_sig_hex(
                take_unique_str(&fields, "signature")?.ok_or("missing signature")?,
                "signature",
            )?;
            let att = WotAttestation {
                version: 1,
                issuer_pubkey: issuer,
                subject_pubkey: subject,
                role,
                kind: att_kind,
                issued_at,
                note_hash,
                signature,
            };
            if !att.verify()? {
                return Err("WotAttestation signature verification failed".to_string());
            }
            Ok(VerifiedWotArtifact::Attestation(att))
        })(),
        "blinded_trade" => (|| {
            let version = take_unique_u64(&fields, "version")?.unwrap_or(1);
            if version != 1 {
                return Err(format!("unsupported BlindedTradeProof version {}", version));
            }
            let subject = parse_pubkey_hex(
                take_unique_str(&fields, "subject_pubkey")?.ok_or("missing subject_pubkey")?,
                "subject_pubkey",
            )?;
            let subject_role = WotRole::parse(
                take_unique_str(&fields, "subject_role")?.ok_or("missing subject_role")?,
            )?;
            let counterparty = parse_pubkey_hex(
                take_unique_str(&fields, "counterparty_pubkey")?
                    .ok_or("missing counterparty_pubkey")?,
                "counterparty_pubkey",
            )?;
            let receipt_commitment = parse_hex_32(
                take_unique_str(&fields, "receipt_commitment")?
                    .ok_or("missing receipt_commitment")?,
                "receipt_commitment",
            )?;
            let amount_tier_u64 = take_unique_u64(&fields, "amount_tier")?.unwrap_or(0);
            if amount_tier_u64 > 4 {
                return Err("amount_tier must be in 0..=4".to_string());
            }
            let outcome = parse_receipt_outcome(
                take_unique_str(&fields, "outcome")?.unwrap_or("happy_path"),
            )?;
            let issued_at = take_unique_u64(&fields, "issued_at")?.ok_or("missing issued_at")?;
            let signature = parse_der_sig_hex(
                take_unique_str(&fields, "signature")?.ok_or("missing signature")?,
                "signature",
            )?;
            let proof = BlindedTradeProof {
                version: 1,
                subject_pubkey: subject,
                subject_role,
                counterparty_pubkey: counterparty,
                receipt_commitment,
                amount_tier: amount_tier_u64 as u8,
                outcome,
                issued_at,
                signature,
            };
            if !proof.verify()? {
                return Err("BlindedTradeProof signature verification failed".to_string());
            }
            Ok(VerifiedWotArtifact::BlindedTrade(proof))
        })(),
        "anonymous_review" => (|| {
            let version = take_unique_u64(&fields, "version")?.unwrap_or(1);
            if version != 1 {
                return Err(format!("unsupported AnonymousReview version {}", version));
            }
            let issuer = parse_pubkey_hex(
                take_unique_str(&fields, "issuer_pubkey")?.ok_or("missing issuer_pubkey")?,
                "issuer_pubkey",
            )?;
            let subject = parse_pubkey_hex(
                take_unique_str(&fields, "subject_pubkey")?.ok_or("missing subject_pubkey")?,
                "subject_pubkey",
            )?;
            let subject_role = WotRole::parse(
                take_unique_str(&fields, "subject_role")?.ok_or("missing subject_role")?,
            )?;
            let token_id = parse_hex_32(
                take_unique_str(&fields, "token_id")?.ok_or("missing token_id")?,
                "token_id",
            )?;
            let reviewer_eph = parse_pubkey_hex(
                take_unique_str(&fields, "reviewer_ephemeral_pubkey")?
                    .ok_or("missing reviewer_ephemeral_pubkey")?,
                "reviewer_ephemeral_pubkey",
            )?;
            let blind_r = parse_pubkey_hex(
                take_unique_str(&fields, "blind_r")?.ok_or("missing blind_r")?,
                "blind_r",
            )?;
            let blind_s = parse_hex_32(
                take_unique_str(&fields, "blind_s")?.ok_or("missing blind_s")?,
                "blind_s",
            )?;
            let rating_u64 = take_unique_u64(&fields, "rating")?.ok_or("missing rating")?;
            if rating_u64 < 1 || rating_u64 > 5 {
                return Err("rating must be in 1..=5".to_string());
            }
            let comment_hash = match take_unique_nullable_str(&fields, "comment_hash")? {
                Some(s) if !s.trim().is_empty() => parse_hex_32(s, "comment_hash")?,
                _ => [0u8; 32],
            };
            let issued_at = take_unique_u64(&fields, "issued_at")?.ok_or("missing issued_at")?;
            let review_signature = parse_der_sig_hex(
                take_unique_str(&fields, "review_signature")?.ok_or("missing review_signature")?,
                "review_signature",
            )?;
            let rev = AnonymousReview {
                version: 1,
                token: BlindReviewToken {
                    issuer_pubkey: issuer,
                    subject_pubkey: subject,
                    subject_role,
                    token_id,
                    reviewer_ephemeral_pubkey: reviewer_eph,
                    blind_r,
                    blind_s,
                },
                rating: rating_u64 as u8,
                comment_hash,
                issued_at,
                review_signature,
            };
            if !rev.verify()? {
                return Err("AnonymousReview verification failed".to_string());
            }
            Ok(VerifiedWotArtifact::AnonymousReview(rev))
        })(),
        other => Err(format!(
            "unsupported WOT artifact kind '{}' (use card, attestation, blinded_trade, or anonymous_review)",
            truncate_err_token(other)
        )),
    };

    let artifact = match parsed {
        Ok(a) => a,
        Err(e) => return write_json_error(stream, 400, &e),
    };

    let insert_res: Result<String, (u16, String)> = {
        let mut guard = match lock_wot(wot) {
            Ok(g) => g,
            Err(e) => return write_json_error(stream, 500, &e),
        };
        let r = match artifact {
            VerifiedWotArtifact::Card(c) => guard.insert_verified_card(c),
            VerifiedWotArtifact::Attestation(a) => guard.insert_verified_attestation(a),
            VerifiedWotArtifact::BlindedTrade(p) => guard.insert_verified_blinded_trade(p),
            VerifiedWotArtifact::AnonymousReview(r) => guard.insert_verified_anonymous_review(r),
        };
        match r {
            Ok(()) => match persist_wot_if_configured(cfg, &guard) {
                Ok(()) => Ok(guard.counts_json()),
                Err(e) => Err((500, format!("failed to persist WOT store: {}", e))),
            },
            Err(e) => Err((400, e)),
        }
    };
    match insert_res {
        Ok(j) => write_http(stream, 200, "application/json", j.as_bytes()),
        Err((code, e)) => write_json_error(stream, code, &e),
    }
}

fn handle_wot_mirrors(
    stream: &mut TcpStream,
    cfg: &DesktopConfig,
    wot_state: &WotSharedState,
) -> Result<(), String> {
    let mirrors = canonical_configured_mirrors(cfg);
    let items: Vec<String> = {
        let guard = match lock_cursors(&wot_state.cursors) {
            Ok(g) => g,
            Err(e) => return write_json_error(stream, 500, &e),
        };
        mirrors
            .iter()
            .map(|m| {
                format!(
                    "{{\"mirror\":\"{}\",\"since\":{}}}",
                    crate::ux::escape_json(m),
                    guard.get(m)
                )
            })
            .collect()
    };
    let json = format!(
        "{{\"ok\":true,\"socks5_configured\":{},\"store_persisted\":{},\"cursors_persisted\":{},\"mirrors_count\":{},\"mirrors\":[{}]}}",
        cfg.socks5_proxy.is_some(),
        cfg.wot_store_path.is_some(),
        cfg.wot_cursors_path.is_some(),
        mirrors.len(),
        items.join(",")
    );
    write_http(stream, 200, "application/json", json.as_bytes())
}

fn merge_verified_graph_delta(dst: &mut WotGraph, t0: &WotGraph, staged: &WotGraph) {
    let seed_keys: std::collections::BTreeSet<[u8; 33]> = dst
        .trusted_seeds()
        .into_iter()
        .map(|(pk, _)| pk)
        .collect();
    let t0_atts = t0.attestations();
    let t0_cards = t0.cards();
    let t0_receipts = t0.receipts();
    let t0_reviews = t0.reviews();

    for att in staged.attestations() {
        if !t0_atts.contains(&att) && seed_keys.contains(&att.issuer_pubkey) {
            let _ = dst.insert_verified_attestation(att);
        }
    }
    for att in staged.attestations() {
        if !t0_atts.contains(&att) && !seed_keys.contains(&att.issuer_pubkey) {
            let _ = dst.insert_verified_attestation(att);
        }
    }
    for card in staged.cards() {
        if !t0_cards.contains(&card) {
            let _ = dst.insert_verified_card(card);
        }
    }
    for proof in staged.receipts() {
        if !t0_receipts.contains(&proof) {
            let _ = dst.insert_verified_blinded_trade(proof);
        }
    }
    for rev in staged.reviews() {
        if !t0_reviews.contains(&rev) {
            let _ = dst.insert_verified_anonymous_review(rev);
        }
    }
}

fn handle_wot_mirror_sync(
    stream: &mut TcpStream,
    cfg: &DesktopConfig,
    wot_state: &WotSharedState,
    body: &str,
) -> Result<(), String> {
    let unique_mirrors = canonical_configured_mirrors(cfg);
    if unique_mirrors.is_empty() {
        return write_json_error(
            stream,
            400,
            "no WOT mirrors configured; start mastercoin-desktop with --wot-mirrors <host:port,...> (and --socks5 for .onion)",
        );
    }

    let min_mirrors: usize = if body.trim().is_empty() {
        1
    } else {
        let fields = match parse_top_level_json_object(body) {
            Ok(f) => f,
            Err(e) => return write_json_error(stream, 400, &e),
        };
        for f in &fields {
            if f.key != "min_mirrors" {
                return write_json_error(
                    stream,
                    400,
                    &format!(
                        "unsupported field '{}' (mirrors are operator-configured via --wot-mirrors)",
                        truncate_err_token(&f.key)
                    ),
                );
            }
        }
        match take_unique_u64(&fields, "min_mirrors") {
            Ok(None) => 1,
            Ok(Some(v)) if v >= 1 && v <= (unique_mirrors.len() as u64) => v as usize,
            Ok(Some(_)) => {
                return write_json_error(
                    stream,
                    400,
                    &format!("min_mirrors must be in 1..={}", unique_mirrors.len()),
                );
            }
            Err(e) => return write_json_error(stream, 400, &e),
        }
    };

    // Single-flight mirror sync; never holds graph/cursor locks across Tor/network I/O or socket writes.
    let sync_result: Result<String, (u16, String)> = (|| {
        let _sync_guard = wot_state
            .sync_lock
            .lock()
            .map_err(|_| (500u16, "internal WOT sync lock poisoned".to_string()))?;

        let (t0_graph, mut staged_cursors) = {
            let wg = lock_wot(&wot_state.graph).map_err(|e| (500u16, e))?;
            let cg = lock_cursors(&wot_state.cursors).map_err(|e| (500u16, e))?;
            (wg.clone(), cg.clone())
        };
        let mut staged_graph = t0_graph.clone();

        let report = sync_mirrors_into_graph(
            &cfg.wot_mirrors,
            cfg.socks5_proxy,
            &mut staged_graph,
            &mut staged_cursors,
            min_mirrors,
        )
        .map_err(|e| (502u16, format!("WOT mirror sync failed: {}", e)))?;

        // Commit only newly synced delta artifacts and changed cursors under locks.
        {
            let mut wg = lock_wot(&wot_state.graph).map_err(|e| (500u16, e))?;
            let mut cg = lock_cursors(&wot_state.cursors).map_err(|e| (500u16, e))?;
            if report.total_accepted > 0 {
                let mut candidate_graph = wg.clone();
                merge_verified_graph_delta(&mut candidate_graph, &t0_graph, &staged_graph);
                persist_wot_if_configured(cfg, &candidate_graph)
                    .map_err(|e| (500u16, format!("failed to persist WOT store after mirror sync: {}", e)))?;
                *wg = candidate_graph;
            }
            if *cg != staged_cursors {
                if let Some(ref cpath) = cfg.wot_cursors_path {
                    save_mirror_cursors(cpath, &staged_cursors)
                        .map_err(|e| (500u16, format!("failed to persist WOT mirror cursors: {}", e)))?;
                }
                *cg = staged_cursors;
            }
        }

        Ok(report.to_json())
    })();

    match sync_result {
        Ok(json) => write_http(stream, 200, "application/json", json.as_bytes()),
        Err((code, msg)) => write_json_error(stream, code, &msg),
    }
}

fn handle_l1_rpc(stream: &mut TcpStream, cfg: &DesktopConfig, body: &str) -> Result<(), String> {
    // Allowlist read-only Omni/Bitcoin info methods from the desktop shell.
    const ALLOWED: &[&str] = &[
        "omni_getinfo",
        "omni_getproperty",
        "omni_listproperties",
        "omni_getbalance",
        "omni_getallbalancesforaddress",
        "omni_gettransaction",
        "omni_getnonfungibletokens",
        "omni_getnonfungibletokendata",
        "omni_getpegstatus",
        "getblockchaininfo",
    ];
    let Some(method) = extract_top_level_json_string(body, "method") else {
        return write_json_error(stream, 400, "missing or invalid JSON-RPC method field");
    };
    if !ALLOWED.contains(&method.as_str()) {
        return write_json_error(
            stream,
            403,
            "method not in desktop shell read-only L1 allowlist",
        );
    }

    let mut extra_headers = Vec::new();
    if let Some(ref key) = cfg.proxy_api_key {
        extra_headers.push(("X-API-Key", key.as_str()));
    }
    match http_forward(cfg.proxy_addr, "POST", "/", &extra_headers, Some(body)) {
        Ok((status, resp_body)) => {
            write_http(stream, status, "application/json", resp_body.as_bytes())
        }
        Err(e) => write_json_error(stream, 502, &format!("L1 proxy unavailable: {}", e)),
    }
}

fn raw_field_value<'a>(fields: &'a [JsonField<'a>], key: &str) -> Option<&'a str> {
    fields
        .iter()
        .find(|f| f.key == key)
        .and_then(|f| f.raw_entry.split_once(':').map(|(_, v)| v.trim()))
}

pub fn normalize_desktop_network(raw: &str) -> Result<&'static str, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "mainnet" | "main" => Ok("mainnet"),
        "signet" => Ok("signet"),
        "testnet" | "test" | "testnet3" => Ok("testnet"),
        "regtest" => Ok("regtest"),
        other => Err(format!(
            "invalid --network '{}' (expected mainnet, signet, testnet, or regtest)",
            other
        )),
    }
}

fn expected_shielded_prefix_for_network(network: &str) -> &'static str {
    match network.trim().to_ascii_lowercase().as_str() {
        "signet" | "testnet" | "test" | "testnet3" => "tmsc1",
        "regtest" => "rmsc1",
        _ => "msc1",
    }
}

fn split_shielded_prefix(lower: &str) -> Option<(&'static str, &str)> {
    if let Some(rest) = lower.strip_prefix("msc1") {
        Some(("msc1", rest))
    } else if let Some(rest) = lower.strip_prefix("tmsc1") {
        Some(("tmsc1", rest))
    } else if let Some(rest) = lower.strip_prefix("rmsc1") {
        Some(("rmsc1", rest))
    } else {
        None
    }
}

fn is_shielded_unified_addr(raw: &str) -> bool {
    let s = raw.trim();
    if s.starts_with("msc1:") || s.starts_with("MSC1:") {
        return false;
    }
    let lower = s.to_ascii_lowercase();
    split_shielded_prefix(&lower).is_some()
}

fn validate_msc1_syntax(raw: &str) -> Result<&'static str, String> {
    let s = raw.trim();
    if s.starts_with("msc1:") || s.starts_with("MSC1:") {
        return Err(
            "legacy desktop 'msc1:' format is no longer supported; use the universal checksummed 'msc1...'/'tmsc1...'/'rmsc1...' unified address"
                .to_string(),
        );
    }
    if s.starts_with("mscs1") || s.starts_with("MSCS1") {
        return Err(
            "legacy 'mscs1...' prefix is deprecated; use the universal checksummed 'msc1...'/'tmsc1...'/'rmsc1...' unified address"
                .to_string(),
        );
    }
    if s.len() <= 5 || s.len() > 2200 {
        return Err("shielded address has invalid length".to_string());
    }
    let has_lower = s.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = s.bytes().any(|b| b.is_ascii_uppercase());
    if has_lower && has_upper {
        return Err("shielded address must not mix uppercase and lowercase".to_string());
    }
    let lower = s.to_ascii_lowercase();
    let Some((prefix, data)) = split_shielded_prefix(&lower) else {
        return Err(
            "shielded unified address must start with 'msc1' (mainnet), 'tmsc1' (signet/testnet), or 'rmsc1' (regtest)"
                .to_string(),
        );
    };
    if data.is_empty() {
        return Err("shielded address has empty payload".to_string());
    }
    const BECH32_CHARS: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    if !data.bytes().all(|b| BECH32_CHARS.contains(&b)) {
        return Err("shielded address contains invalid Bech32 characters".to_string());
    }
    Ok(prefix)
}

fn handle_shielded_address(stream: &mut TcpStream, cfg: &DesktopConfig) -> Result<(), String> {
    let Some(ref tok) = cfg.shielded_token_hex else {
        return write_json_error(
            stream,
            503,
            "shielded wallet token not configured (start with --shielded-token <64hex>)",
        );
    };
    let auth_val = format!("Bearer {}", tok);
    let headers = [("Authorization", auth_val.as_str())];
    match http_forward(cfg.shielded_addr, "GET", "/wallet/address", &headers, None) {
        Ok((status, resp_body)) => {
            if status == 200 {
                let existing_msc1 = extract_json_str(&resp_body, "address")
                    .filter(|a| is_shielded_unified_addr(a));
                if let (Some(addr), Some(prefix)) = (
                    existing_msc1.as_deref(),
                    resp_body.trim_end().strip_suffix('}'),
                ) {
                    let enriched = format!(
                        "{},\"unified_address\":\"{}\"}}",
                        prefix,
                        crate::ux::escape_json(addr)
                    );
                    return write_http(stream, status, "application/json", enriched.as_bytes());
                }
            }
            write_http(stream, status, "application/json", resp_body.as_bytes())
        }
        Err(e) => write_json_error(stream, 502, &format!("shielded wallet unavailable: {}", e)),
    }
}

/// Normalizes `POST /api/v1/shielded/send`: accepts the universal checksummed single-string
/// `"address":"msc1..."` (or `"recipient":"msc1..."`) OR direct `{spend_pk, x25519_pk, mlkem768_ek}`
/// fields, and preserves shuffled epoch batching (`batched: true`).
pub fn normalize_shielded_send_body(body: &str) -> Result<String, String> {
    normalize_shielded_send_body_for_network(body, "mainnet")
}

/// Network-scoped variant of [`normalize_shielded_send_body`] that rejects cross-network
/// recipient addresses (e.g. `msc1...` on Signet or `tmsc1...` on mainnet).
pub fn normalize_shielded_send_body_for_network(
    body: &str,
    network: &str,
) -> Result<String, String> {
    let fields = parse_top_level_json_object(body)?;
    let single_addr = take_unique_str(&fields, "address")?
        .or(take_unique_str(&fields, "recipient")?);
    if let Some(recip_raw) = single_addr {
        let trimmed = recip_raw.trim();
        let asset_id = take_unique_u64(&fields, "asset_id")?.unwrap_or(1);
        let amount = take_unique_u64(&fields, "amount")?
            .ok_or_else(|| "missing required 'amount'".to_string())?;
        if amount == 0 {
            return Err("amount must be > 0".to_string());
        }
        let memo = take_unique_str(&fields, "memo")?.unwrap_or("");
        let batched = match fields.iter().find(|f| f.key == "batched") {
            Some(f) => match f.value {
                JsonValue::Bool(b) => b,
                _ => return Err("batched must be a boolean".to_string()),
            },
            None => true,
        };
        let got_prefix = validate_msc1_syntax(trimmed)?;
        let expected_prefix = expected_shielded_prefix_for_network(network);
        if got_prefix != expected_prefix {
            return Err(format!(
                "shielded address network mismatch: active network '{}' expects '{}...' but got '{}...'",
                network, expected_prefix, got_prefix
            ));
        }
        return Ok(format!(
            "{{\"address\":\"{}\",\"asset_id\":{},\"amount\":{},\"memo\":\"{}\",\"batched\":{}}}",
            crate::ux::escape_json(trimmed),
            asset_id,
            amount,
            crate::ux::escape_json(memo),
            batched
        ));
    }
    ensure_batched_default(body)
}

fn qsb_rpc_call(
    cfg: &DesktopConfig,
    method: &str,
    params_json: &str,
) -> Result<(u16, String), String> {
    let Some(addr) = cfg.qsb_rpc_addr else {
        return Err(
            "QSB wallet RPC not configured (restart mastercoin-desktop with --qsb-rpc-addr 127.0.0.1:38332 --qsb-rpc-wallet qsb_signet)"
                .to_string(),
        );
    };
    let path = match cfg.qsb_rpc_wallet {
        Some(ref w) if !w.trim().is_empty() => format!("/wallet/{}", w.trim()),
        _ => "/".to_string(),
    };
    let rpc_body = format!(
        "{{\"jsonrpc\":\"1.0\",\"id\":\"desktop-qsb\",\"method\":\"{}\",\"params\":{}}}",
        crate::ux::escape_json(method),
        params_json
    );
    let auth_header = match (&cfg.qsb_rpc_user, &cfg.qsb_rpc_pass) {
        (Some(u), Some(p)) => Some(format!(
            "Basic {}",
            encode_b64_standard(format!("{}:{}", u, p).as_bytes())
        )),
        _ => None,
    };
    let mut headers: Vec<(&str, &str)> = Vec::new();
    if let Some(ref ah) = auth_header {
        headers.push(("Authorization", ah.as_str()));
    }
    http_forward(addr, "POST", &path, &headers, Some(&rpc_body))
}

fn handle_qsb_status(stream: &mut TcpStream, cfg: &DesktopConfig) -> Result<(), String> {
    match qsb_rpc_call(cfg, "qsbpoolstatus", "[]") {
        Ok((st, resp)) => write_http(stream, st, "application/json", resp.as_bytes()),
        Err(e) => write_json_error(stream, 503, &e),
    }
}

fn handle_qsb_create(stream: &mut TcpStream, cfg: &DesktopConfig) -> Result<(), String> {
    match qsb_rpc_call(cfg, "createqsbaddress", "[]") {
        Ok((st, resp)) => write_http(stream, st, "application/json", resp.as_bytes()),
        Err(e) => write_json_error(stream, 503, &e),
    }
}

fn handle_qsb_fund(stream: &mut TcpStream, cfg: &DesktopConfig, body: &str) -> Result<(), String> {
    let fields = match parse_top_level_json_object(body) {
        Ok(f) => f,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let qsb_id = match take_unique_str(&fields, "qsb_id") {
        Ok(Some(v)) if !v.trim().is_empty() => v.trim(),
        _ => return write_json_error(stream, 400, "missing required 'qsb_id'"),
    };
    let confirm = fields
        .iter()
        .find(|f| f.key == "confirm")
        .map(|f| matches!(f.value, JsonValue::Bool(true)))
        .unwrap_or(false);
    if !confirm {
        return write_json_error(
            stream,
            400,
            "funding requires explicit confirm=true after reviewing amount and destination",
        );
    }
    let amount_f64: f64 = match fields.iter().find(|f| f.key == "amount_btc") {
        Some(f) => match &f.value {
            JsonValue::Num(s) | JsonValue::Str(s) => match s.trim().parse::<f64>() {
                Ok(v) if v.is_finite() && v >= 0.0003 => v,
                _ => {
                    return write_json_error(
                        stream,
                        400,
                        "amount_btc must be >= 0.0003 BTC (safely above ~29,826 sat QSB dust threshold)",
                    );
                }
            },
            _ => return write_json_error(stream, 400, "amount_btc must be a number"),
        },
        None => return write_json_error(stream, 400, "missing required 'amount_btc'"),
    };
    let params = format!("[\"{}\",{:.8}]", crate::ux::escape_json(qsb_id), amount_f64);
    match qsb_rpc_call(cfg, "fundqsbaddress", &params) {
        Ok((st, resp)) => write_http(stream, st, "application/json", resp.as_bytes()),
        Err(e) => write_json_error(stream, 503, &e),
    }
}

fn handle_qsb_export_grind(
    stream: &mut TcpStream,
    cfg: &DesktopConfig,
    body: &str,
) -> Result<(), String> {
    let fields = match parse_top_level_json_object(body) {
        Ok(f) => f,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let txid = match take_unique_str(&fields, "txid") {
        Ok(Some(v)) if v.trim().len() == 64 && v.trim().bytes().all(|b| b.is_ascii_hexdigit()) => {
            v.trim()
        }
        _ => return write_json_error(stream, 400, "txid must be a 64-character hex string"),
    };
    let vout = match take_unique_u64(&fields, "vout") {
        Ok(Some(v)) if v <= u32::MAX as u64 => v,
        _ => return write_json_error(stream, 400, "vout must be a u32 integer"),
    };
    let dest = match take_unique_str(&fields, "destination") {
        Ok(Some(v)) if !v.trim().is_empty() => v.trim(),
        _ => return write_json_error(stream, 400, "missing required 'destination'"),
    };
    if is_shielded_unified_addr(dest) {
        let body = format!(
            "{{\"ok\":false,\"requires_shielded_bridge\":true,\"shielded_recipient\":\"{}\",\"error\":\"Bitcoin L1 QSB cannot pay a shielded msc1... address directly. Route Hop 1 to your Signet Shielded Bridge deposit address (tb1q.../qsbt1...), then execute Hop 2 (Shielded PQ send) to this msc1... recipient.\"}}",
            crate::ux::escape_json(dest)
        );
        return write_http(stream, 400, "application/json", body.as_bytes());
    }
    let fee_sat = take_unique_u64(&fields, "fee_sat")
        .ok()
        .flatten()
        .unwrap_or(31_000)
        .clamp(1_000, 10_000_000);
    let provider = take_unique_str(&fields, "provider")
        .ok()
        .flatten()
        .unwrap_or("colab");

    let params = format!(
        "[\"{}\",{},\"{}\",\"\",null,null,{}]",
        crate::ux::escape_json(txid),
        vout,
        crate::ux::escape_json(dest),
        fee_sat
    );
    let (st, resp) = match qsb_rpc_call(cfg, "exportqsbgrind", &params) {
        Ok(r) => r,
        Err(e) => return write_json_error(stream, 503, &e),
    };
    if st >= 400 {
        return write_http(stream, st, "application/json", resp.as_bytes());
    }
    let rpc_fields = match parse_top_level_json_object(&resp) {
        Ok(f) => f,
        Err(e) => return write_json_error(stream, 502, &format!("invalid RPC JSON: {}", e)),
    };
    let bundle_raw = match raw_field_value(&rpc_fields, "result") {
        Some(v) if v.starts_with('{') => v,
        _ => return write_http(stream, st, "application/json", resp.as_bytes()),
    };
    let audit_json = match audit_qsb_wizard_bundle(bundle_raw, provider) {
        Ok(j) => j,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let out = format!(
        "{{\"ok\":true,\"safe_public_only\":true,\"bundle\":{},\"audit\":{}}}",
        bundle_raw, audit_json
    );
    write_http(stream, 200, "application/json", out.as_bytes())
}

fn handle_qsb_spend(stream: &mut TcpStream, cfg: &DesktopConfig, body: &str) -> Result<(), String> {
    let fields = match parse_top_level_json_object(body) {
        Ok(f) => f,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let txid = match take_unique_str(&fields, "txid") {
        Ok(Some(v)) if v.trim().len() == 64 && v.trim().bytes().all(|b| b.is_ascii_hexdigit()) => {
            v.trim()
        }
        _ => return write_json_error(stream, 400, "txid must be a 64-character hex string"),
    };
    let vout = match take_unique_u64(&fields, "vout") {
        Ok(Some(v)) if v <= u32::MAX as u64 => v,
        _ => return write_json_error(stream, 400, "vout must be a u32 integer"),
    };
    let dest = match take_unique_str(&fields, "destination") {
        Ok(Some(v)) if !v.trim().is_empty() => v.trim(),
        _ => return write_json_error(stream, 400, "missing required 'destination'"),
    };
    if is_shielded_unified_addr(dest) {
        let body = format!(
            "{{\"ok\":false,\"requires_shielded_bridge\":true,\"shielded_recipient\":\"{}\",\"error\":\"Bitcoin L1 QSB cannot pay a shielded msc1... address directly. Route Hop 1 to your Signet Shielded Bridge deposit address (tb1q.../qsbt1...), then execute Hop 2 (Shielded PQ send) to this msc1... recipient.\"}}",
            crate::ux::escape_json(dest)
        );
        return write_http(stream, 400, "application/json", body.as_bytes());
    }
    let locktime = match take_unique_u64(&fields, "locktime") {
        Ok(Some(v)) if v <= u32::MAX as u64 => v,
        _ => return write_json_error(stream, 400, "locktime must be a u32 integer"),
    };
    let r1_raw = match fields.iter().find(|f| f.key == "round1_indices") {
        Some(f) => match &f.value {
            JsonValue::Str(s) => s.as_str(),
            JsonValue::Compound => raw_field_value(&fields, "round1_indices").unwrap_or(""),
            _ => "",
        },
        None => "",
    };
    let r2_raw = match fields.iter().find(|f| f.key == "round2_indices") {
        Some(f) => match &f.value {
            JsonValue::Str(s) => s.as_str(),
            JsonValue::Compound => raw_field_value(&fields, "round2_indices").unwrap_or(""),
            _ => "",
        },
        None => "",
    };
    let r1 = match parse_and_validate_hors_indices(r1_raw, "round1_indices") {
        Ok(v) => v,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let r2 = match parse_and_validate_hors_indices(r2_raw, "round2_indices") {
        Ok(v) => v,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let fmt_arr = |v: &[u32]| -> String {
        let s: Vec<String> = v.iter().map(|x| x.to_string()).collect();
        format!("[{}]", s.join(","))
    };
    let params = format!(
        "[\"{}\",{},\"{}\",{},{},{}]",
        crate::ux::escape_json(txid),
        vout,
        crate::ux::escape_json(dest),
        locktime,
        fmt_arr(&r1),
        fmt_arr(&r2)
    );
    match qsb_rpc_call(cfg, "createqsbspend", &params) {
        Ok((st, resp)) => write_http(stream, st, "application/json", resp.as_bytes()),
        Err(e) => write_json_error(stream, 503, &e),
    }
}

fn validate_backup_dest_path(dest: &str) -> Result<&str, String> {
    let trimmed = dest.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return Err("destination path must be 1..=512 characters".to_string());
    }
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("destination path contains invalid control characters".to_string());
    }
    let path = std::path::Path::new(trimmed);
    if !path.is_absolute() {
        return Err("destination path must be an absolute file path".to_string());
    }
    for comp in path.components() {
        if matches!(comp, std::path::Component::ParentDir) {
            return Err("destination path must not contain '..' traversal segments".to_string());
        }
    }
    Ok(trimmed)
}

fn handle_qsb_backup(
    stream: &mut TcpStream,
    cfg: &DesktopConfig,
    body: &str,
) -> Result<(), String> {
    let fields = match parse_top_level_json_object(body) {
        Ok(f) => f,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let confirmed = fields
        .iter()
        .find(|f| f.key == "confirm")
        .map(|f| matches!(f.value, JsonValue::Bool(true)))
        .unwrap_or(false);
    if !confirmed {
        return write_json_error(stream, 400, "wallet backup requires explicit confirm=true");
    }
    let dest_raw = match take_unique_str(&fields, "destination") {
        Ok(Some(v)) => v,
        _ => return write_json_error(stream, 400, "missing required 'destination' path"),
    };
    let dest = match validate_backup_dest_path(dest_raw) {
        Ok(d) => d,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let params = format!("[\"{}\"]", crate::ux::escape_json(dest));
    match qsb_rpc_call(cfg, "backupwallet", &params) {
        Ok((st, resp)) => {
            if st == 200 && resp.contains("\"error\":null") {
                let out = format!(
                    "{{\"ok\":true,\"destination\":\"{}\",\"rpc\":{}}}",
                    crate::ux::escape_json(dest),
                    resp
                );
                write_http(stream, 200, "application/json", out.as_bytes())
            } else {
                write_http(stream, st, "application/json", resp.as_bytes())
            }
        }
        Err(e) => write_json_error(stream, 503, &e),
    }
}

fn handle_shielded_backup(
    stream: &mut TcpStream,
    cfg: &DesktopConfig,
    body: &str,
) -> Result<(), String> {
    let fields = match parse_top_level_json_object(body) {
        Ok(f) => f,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let confirmed = fields
        .iter()
        .find(|f| f.key == "confirm")
        .map(|f| matches!(f.value, JsonValue::Bool(true)))
        .unwrap_or(false);
    if !confirmed {
        return write_json_error(stream, 400, "shielded backup requires explicit confirm=true");
    }
    let pass = match take_unique_str(&fields, "passphrase") {
        Ok(Some(p)) if p.len() >= 8 && p.len() <= 512 => p,
        Ok(Some(_)) => {
            return write_json_error(stream, 400, "passphrase must be 8..=512 characters");
        }
        _ => return write_json_error(stream, 400, "missing required 'passphrase'"),
    };
    let norm = format!(
        "{{\"passphrase\":\"{}\",\"confirm\":true}}",
        crate::ux::escape_json(pass)
    );
    proxy_shielded(stream, cfg, "POST", "/wallet/backup", Some(&norm))
}

fn handle_shielded_export_seed(
    stream: &mut TcpStream,
    cfg: &DesktopConfig,
    body: &str,
) -> Result<(), String> {
    let fields = match parse_top_level_json_object(body) {
        Ok(f) => f,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let confirmed = fields
        .iter()
        .find(|f| f.key == "confirm_reveal_secret")
        .map(|f| matches!(f.value, JsonValue::Bool(true)))
        .unwrap_or(false);
    if !confirmed {
        return write_json_error(
            stream,
            400,
            "export-seed requires explicit confirm_reveal_secret=true",
        );
    }
    proxy_shielded(
        stream,
        cfg,
        "POST",
        "/wallet/export-seed",
        Some(r#"{"confirm_reveal_secret":true}"#),
    )
}

fn handle_shielded_restore(
    stream: &mut TcpStream,
    cfg: &DesktopConfig,
    body: &str,
) -> Result<(), String> {
    let fields = match parse_top_level_json_object(body) {
        Ok(f) => f,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let confirmed = fields
        .iter()
        .find(|f| f.key == "confirm_overwrite")
        .map(|f| matches!(f.value, JsonValue::Bool(true)))
        .unwrap_or(false);
    if !confirmed {
        return write_json_error(
            stream,
            400,
            "restore requires explicit confirm_overwrite=true",
        );
    }
    let mcw_b64 = match take_unique_str(&fields, "mcw_base64") {
        Ok(v) => v.filter(|s| !s.trim().is_empty()),
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let rec_code = match take_unique_str(&fields, "recovery_code") {
        Ok(v) => v.filter(|s| !s.trim().is_empty()),
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let seed_hex = match take_unique_str(&fields, "seed_hex") {
        Ok(v) => v.filter(|s| !s.trim().is_empty()),
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let supplied = [mcw_b64.is_some(), rec_code.is_some(), seed_hex.is_some()]
        .iter()
        .filter(|&&b| b)
        .count();
    if supplied != 1 {
        return write_json_error(
            stream,
            400,
            "provide exactly one of 'mcw_base64', 'recovery_code', or 'seed_hex'",
        );
    }
    let mut parts = vec!["\"confirm_overwrite\":true".to_string()];
    if let Some(b64) = mcw_b64 {
        let pass = match take_unique_str(&fields, "passphrase") {
            Ok(Some(p)) if !p.is_empty() && p.len() <= 512 => p,
            _ => {
                return write_json_error(
                    stream,
                    400,
                    "restoring from mcw_base64 requires 'passphrase'",
                );
            }
        };
        parts.push(format!("\"mcw_base64\":\"{}\"", crate::ux::escape_json(b64)));
        parts.push(format!("\"passphrase\":\"{}\"", crate::ux::escape_json(pass)));
    } else if let Some(rc) = rec_code {
        parts.push(format!(
            "\"recovery_code\":\"{}\"",
            crate::ux::escape_json(rc.trim())
        ));
    } else if let Some(sh) = seed_hex {
        parts.push(format!(
            "\"seed_hex\":\"{}\"",
            crate::ux::escape_json(sh.trim())
        ));
    }
    if let Ok(Some(sp)) = take_unique_str(&fields, "save_passphrase") {
        if !sp.is_empty() && sp.len() <= 512 {
            parts.push(format!(
                "\"save_passphrase\":\"{}\"",
                crate::ux::escape_json(sp)
            ));
        }
    }
    let norm = format!("{{{}}}", parts.join(","));
    proxy_shielded(stream, cfg, "POST", "/wallet/restore", Some(&norm))
}

fn proxy_shielded(
    stream: &mut TcpStream,
    cfg: &DesktopConfig,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<(), String> {
    let Some(ref tok) = cfg.shielded_token_hex else {
        return write_json_error(
            stream,
            503,
            "shielded wallet token not configured (start with --shielded-token <64hex>)",
        );
    };
    let auth_val = format!("Bearer {}", tok);
    let headers = [("Authorization", auth_val.as_str())];
    match http_forward(cfg.shielded_addr, method, path, &headers, body) {
        Ok((status, resp_body)) => {
            write_http(stream, status, "application/json", resp_body.as_bytes())
        }
        Err(e) => write_json_error(stream, 502, &format!("shielded wallet unavailable: {}", e)),
    }
}

fn proxy_sponsor(
    stream: &mut TcpStream,
    cfg: &DesktopConfig,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<(), String> {
    match http_forward(cfg.sponsor_addr, method, path, &[], body) {
        Ok((status, resp_body)) => {
            write_http(stream, status, "application/json", resp_body.as_bytes())
        }
        Err(e) => write_json_error(stream, 502, &format!("sponsor relay unavailable: {}", e)),
    }
}

fn probe_tcp(addr: SocketAddr) -> bool {
    TcpStream::connect_timeout(&addr, Duration::from_millis(250)).is_ok()
}

fn http_forward(
    addr: SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: Option<&str>,
) -> Result<(u16, String), String> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3))
        .map_err(|e| format!("connect {}: {}", addr, e))?;
    let timeout = Duration::from_secs(BACKEND_TIMEOUT_SECS);
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let payload = body.unwrap_or("");
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        payload.len()
    );
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(payload);

    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write: {}", e))?;

    let mut resp = Vec::new();
    stream
        .read_to_end(&mut resp)
        .map_err(|e| format!("read: {}", e))?;
    let resp_str = String::from_utf8(resp).map_err(|e| format!("utf8: {}", e))?;
    let (headers, resp_body) = resp_str
        .split_once("\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response".to_string())?;
    let status = headers
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(502);
    Ok((status, resp_body.to_string()))
}

fn write_http(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
) -> Result<(), String> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        413 => "Payload Too Large",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        status,
        reason,
        content_type,
        body.len()
    );
    stream
        .write_all(header.as_bytes())
        .map_err(|e| e.to_string())?;
    stream.write_all(body).map_err(|e| e.to_string())
}

fn write_json_error(stream: &mut TcpStream, status: u16, msg: &str) -> Result<(), String> {
    let escaped = crate::ux::escape_json(msg);
    let body = format!("{{\"ok\":false,\"error\":\"{}\"}}", escaped);
    write_http(stream, status, "application/json", body.as_bytes())
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn is_loopback_host_header(host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b <= b' ' || b == b'/' || b == b'@') {
        return false;
    }
    let host_only = if let Some(rest) = trimmed.strip_prefix('[') {
        match rest.split_once(']') {
            Some((v6, after)) if after.is_empty() || after.starts_with(':') => v6,
            _ => return false,
        }
    } else {
        trimmed.split_once(':').map(|(h, _)| h).unwrap_or(trimmed)
    };
    if host_only.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match host_only.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.is_loopback(),
        Ok(IpAddr::V6(v6)) => v6.is_loopback(),
        Err(_) => false,
    }
}

fn is_loopback_origin(origin: &str) -> bool {
    let trimmed = origin.trim();
    if let Some(rest) = trimmed.strip_prefix("http://") {
        is_loopback_host_header(rest)
    } else if let Some(rest) = trimmed.strip_prefix("HTTP://") {
        is_loopback_host_header(rest)
    } else {
        false
    }
}

const MAX_JSON_NESTING_DEPTH: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
enum JsonValue {
    Str(String),
    Bool(bool),
    Num(String),
    Null,
    Compound,
}

#[derive(Debug, Clone)]
struct JsonField<'a> {
    key: String,
    value: JsonValue,
    raw_entry: &'a str,
}

struct StrictJsonCursor<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> StrictJsonCursor<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        if self.pos + 4 > self.bytes.len() {
            return Err("truncated \\uXXXX escape in JSON string".to_string());
        }
        let slice = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| "invalid UTF-8 in \\uXXXX escape".to_string())?;
        if !slice.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("non-hex digit in \\uXXXX escape".to_string());
        }
        let val = u16::from_str_radix(slice, 16)
            .map_err(|_| "invalid \\uXXXX escape".to_string())?;
        self.pos += 4;
        Ok(val)
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.pos >= self.bytes.len() || self.bytes[self.pos] != b'"' {
            return Err("expected JSON string".to_string());
        }
        self.pos += 1;
        let mut out: Vec<u8> = Vec::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return String::from_utf8(out)
                    .map_err(|_| "invalid UTF-8 in JSON string".to_string());
            }
            if b < 0x20 {
                return Err("unescaped control character in JSON string".to_string());
            }
            if b == b'\\' {
                self.pos += 1;
                if self.pos >= self.bytes.len() {
                    return Err("unterminated escape in JSON string".to_string());
                }
                let esc = self.bytes[self.pos];
                self.pos += 1;
                match esc {
                    b'"' => out.push(b'"'),
                    b'\\' => out.push(b'\\'),
                    b'/' => out.push(b'/'),
                    b'b' => out.push(0x08),
                    b'f' => out.push(0x0c),
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        let ch = if (0xD800..=0xDBFF).contains(&code) {
                            if self.pos + 2 > self.bytes.len()
                                || self.bytes[self.pos] != b'\\'
                                || self.bytes[self.pos + 1] != b'u'
                            {
                                return Err("unpaired high surrogate in JSON string".to_string());
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err("invalid low surrogate in JSON string".to_string());
                            }
                            let cp = 0x10000
                                + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                            char::from_u32(cp)
                                .ok_or_else(|| "invalid Unicode scalar".to_string())?
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err("unpaired low surrogate in JSON string".to_string());
                        } else {
                            char::from_u32(code as u32)
                                .ok_or_else(|| "invalid Unicode scalar".to_string())?
                        };
                        let mut utf8_buf = [0u8; 4];
                        out.extend_from_slice(ch.encode_utf8(&mut utf8_buf).as_bytes());
                    }
                    _ => return Err("invalid escape sequence in JSON string".to_string()),
                }
            } else {
                out.push(b);
                self.pos += 1;
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_number(&mut self) -> Result<String, String> {
        let start = self.pos;
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'-' {
            self.pos += 1;
        }
        if self.pos >= self.bytes.len() {
            return Err("truncated JSON number".to_string());
        }
        match self.bytes[self.pos] {
            b'0' => {
                self.pos += 1;
                if self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                    return Err("leading zero in JSON number".to_string());
                }
            }
            b'1'..=b'9' => {
                while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
            }
            _ => return Err("invalid JSON number".to_string()),
        }
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'.' {
            self.pos += 1;
            let frac_start = self.pos;
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
            if self.pos == frac_start {
                return Err("trailing decimal point in JSON number".to_string());
            }
        }
        if self.pos < self.bytes.len()
            && (self.bytes[self.pos] == b'e' || self.bytes[self.pos] == b'E')
        {
            self.pos += 1;
            if self.pos < self.bytes.len()
                && (self.bytes[self.pos] == b'+' || self.bytes[self.pos] == b'-')
            {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
            if self.pos == exp_start {
                return Err("missing exponent digits in JSON number".to_string());
            }
        }
        Ok(self.src[start..self.pos].to_string())
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, String> {
        if depth > MAX_JSON_NESTING_DEPTH {
            return Err("JSON nesting depth exceeds limit".to_string());
        }
        self.skip_ws();
        if self.pos >= self.bytes.len() {
            return Err("unexpected end of JSON value".to_string());
        }
        match self.bytes[self.pos] {
            b'"' => Ok(JsonValue::Str(self.parse_string()?)),
            b'{' => {
                self.skip_object(depth + 1)?;
                Ok(JsonValue::Compound)
            }
            b'[' => {
                self.skip_array(depth + 1)?;
                Ok(JsonValue::Compound)
            }
            b't' => {
                if self.src[self.pos..].starts_with("true") {
                    self.pos += 4;
                    Ok(JsonValue::Bool(true))
                } else {
                    Err("invalid JSON literal".to_string())
                }
            }
            b'f' => {
                if self.src[self.pos..].starts_with("false") {
                    self.pos += 5;
                    Ok(JsonValue::Bool(false))
                } else {
                    Err("invalid JSON literal".to_string())
                }
            }
            b'n' => {
                if self.src[self.pos..].starts_with("null") {
                    self.pos += 4;
                    Ok(JsonValue::Null)
                } else {
                    Err("invalid JSON literal".to_string())
                }
            }
            b'-' | b'0'..=b'9' => Ok(JsonValue::Num(self.parse_number()?)),
            _ => Err("unexpected token in JSON value".to_string()),
        }
    }

    fn skip_object(&mut self, depth: usize) -> Result<(), String> {
        if depth > MAX_JSON_NESTING_DEPTH {
            return Err("JSON nesting depth exceeds limit".to_string());
        }
        self.pos += 1; // '{'
        self.skip_ws();
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'}' {
            self.pos += 1;
            return Ok(());
        }
        loop {
            self.skip_ws();
            let _ = self.parse_string()?;
            self.skip_ws();
            if self.pos >= self.bytes.len() || self.bytes[self.pos] != b':' {
                return Err("expected ':' in nested JSON object".to_string());
            }
            self.pos += 1;
            let _ = self.parse_value(depth)?;
            self.skip_ws();
            if self.pos >= self.bytes.len() {
                return Err("unterminated nested JSON object".to_string());
            }
            match self.bytes[self.pos] {
                b',' => {
                    self.pos += 1;
                }
                b'}' => {
                    self.pos += 1;
                    return Ok(());
                }
                _ => return Err("expected ',' or '}' in nested JSON object".to_string()),
            }
        }
    }

    fn skip_array(&mut self, depth: usize) -> Result<(), String> {
        if depth > MAX_JSON_NESTING_DEPTH {
            return Err("JSON nesting depth exceeds limit".to_string());
        }
        self.pos += 1; // '['
        self.skip_ws();
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b']' {
            self.pos += 1;
            return Ok(());
        }
        loop {
            let _ = self.parse_value(depth)?;
            self.skip_ws();
            if self.pos >= self.bytes.len() {
                return Err("unterminated JSON array".to_string());
            }
            match self.bytes[self.pos] {
                b',' => {
                    self.pos += 1;
                }
                b']' => {
                    self.pos += 1;
                    return Ok(());
                }
                _ => return Err("expected ',' or ']' in JSON array".to_string()),
            }
        }
    }
}

/// Strictly parses a top-level RFC 8259 JSON object, rejecting trailing commas,
/// mismatched brackets, invalid escapes, garbage primitives, and trailing characters.
fn parse_top_level_json_object(json: &str) -> Result<Vec<JsonField<'_>>, String> {
    let mut cur = StrictJsonCursor::new(json);
    cur.skip_ws();
    if cur.pos >= cur.bytes.len() || cur.bytes[cur.pos] != b'{' {
        return Err("expected JSON object".to_string());
    }
    cur.pos += 1;
    cur.skip_ws();
    let mut fields = Vec::new();
    if cur.pos < cur.bytes.len() && cur.bytes[cur.pos] == b'}' {
        cur.pos += 1;
        cur.skip_ws();
        if cur.pos != cur.bytes.len() {
            return Err("trailing characters after JSON object".to_string());
        }
        return Ok(fields);
    }

    loop {
        cur.skip_ws();
        let entry_start = cur.pos;
        let key = cur.parse_string()?;
        cur.skip_ws();
        if cur.pos >= cur.bytes.len() || cur.bytes[cur.pos] != b':' {
            return Err("expected ':' after JSON object key".to_string());
        }
        cur.pos += 1;
        let value = cur.parse_value(1)?;
        let entry_end = cur.pos;
        fields.push(JsonField {
            key,
            value,
            raw_entry: &json[entry_start..entry_end],
        });
        cur.skip_ws();
        if cur.pos >= cur.bytes.len() {
            return Err("unterminated JSON object".to_string());
        }
        match cur.bytes[cur.pos] {
            b',' => {
                cur.pos += 1;
                // Strictly require another entry after ',' (rejects trailing comma).
            }
            b'}' => {
                cur.pos += 1;
                cur.skip_ws();
                if cur.pos != cur.bytes.len() {
                    return Err("trailing characters after JSON object".to_string());
                }
                return Ok(fields);
            }
            _ => return Err("expected ',' or '}' in JSON object".to_string()),
        }
    }
}

fn take_unique_str<'a>(fields: &'a [JsonField<'a>], key: &str) -> Result<Option<&'a str>, String> {
    let mut found: Option<&'a str> = None;
    for f in fields {
        if f.key == key {
            if found.is_some() {
                return Err(format!("duplicate '{}' field", key));
            }
            match &f.value {
                JsonValue::Str(s) => found = Some(s.as_str()),
                _ => return Err(format!("'{}' must be a JSON string", key)),
            }
        }
    }
    Ok(found)
}

fn take_unique_u64(fields: &[JsonField<'_>], key: &str) -> Result<Option<u64>, String> {
    let mut found: Option<u64> = None;
    for f in fields {
        if f.key == key {
            if found.is_some() {
                return Err(format!("duplicate '{}' field", key));
            }
            match &f.value {
                JsonValue::Num(raw) => {
                    if !raw.bytes().all(|b| b.is_ascii_digit()) {
                        return Err(format!("'{}' must be a non-negative integer", key));
                    }
                    let v = raw
                        .parse::<u64>()
                        .map_err(|_| format!("'{}' integer overflow", key))?;
                    found = Some(v);
                }
                _ => return Err(format!("'{}' must be an unsigned integer", key)),
            }
        }
    }
    Ok(found)
}

fn take_unique_nullable_str<'a>(
    fields: &'a [JsonField<'a>],
    key: &str,
) -> Result<Option<&'a str>, String> {
    let mut seen = false;
    let mut found: Option<&'a str> = None;
    for f in fields {
        if f.key == key {
            if seen {
                return Err(format!("duplicate '{}' field", key));
            }
            seen = true;
            match &f.value {
                JsonValue::Str(s) => found = Some(s.as_str()),
                JsonValue::Null => found = None,
                _ => return Err(format!("'{}' must be a JSON string or null", key)),
            }
        }
    }
    Ok(found)
}

fn take_unique_bool(fields: &[JsonField<'_>], key: &str) -> Result<Option<bool>, String> {
    let mut found: Option<bool> = None;
    for f in fields {
        if f.key == key {
            if found.is_some() {
                return Err(format!("duplicate '{}' field", key));
            }
            match f.value {
                JsonValue::Bool(b) => found = Some(b),
                _ => return Err(format!("'{}' must be a JSON boolean", key)),
            }
        }
    }
    Ok(found)
}

/// Zero-dependency top-level JSON object string extractor (rejects substring spoofing in params/id).
fn extract_top_level_json_string(json: &str, target_key: &str) -> Option<String> {
    let fields = parse_top_level_json_object(json).ok()?;
    take_unique_str(&fields, target_key).ok()?.map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spawn_mock_http(expected_auth: Option<&'static str>, resp_body: &'static str) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            for _ in 0..8 {
                if let Ok((mut s, _)) = listener.accept() {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let ok = match expected_auth {
                        Some(tok) => req.contains(&format!("Authorization: Bearer {}", tok)),
                        None => true,
                    };
                    let (status, body) = if ok {
                        ("200 OK", resp_body)
                    } else {
                        ("401 Unauthorized", r#"{"error":"unauthorized"}"#)
                    };
                    let raw = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(raw.as_bytes());
                }
            }
        });
        addr
    }

    fn spawn_echo_shielded_mock(expected_auth: &'static str) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            for _ in 0..8 {
                if let Ok((mut s, _)) = listener.accept() {
                    let mut buf = [0u8; 8192];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let ok = req.contains(&format!("Authorization: Bearer {}", expected_auth));
                    let req_line = req.lines().next().unwrap_or("");
                    let req_body = req.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
                    let (status, body) = if ok {
                        (
                            "200 OK",
                            format!(
                                "{{\"ok\":true,\"line\":\"{}\",\"received\":{}}}",
                                req_line,
                                if req_body.is_empty() { "{}" } else { req_body }
                            ),
                        )
                    } else {
                        ("401 Unauthorized", r#"{"error":"unauthorized"}"#.to_string())
                    };
                    let raw = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(raw.as_bytes());
                }
            }
        });
        addr
    }

    #[test]
    fn server_waits_for_a_request_that_arrives_in_pieces() {
        let cfg = DesktopConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            ..DesktopConfig::default()
        };
        let srv = spawn_desktop_server(cfg).unwrap();
        let mut s = TcpStream::connect(srv.listen_addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        // Let the server accept and start reading before each piece arrives.
        for piece in ["GET /styles.css HTTP/1.1\r\n", "Host: 127.0.0.1\r\n\r\n"] {
            thread::sleep(Duration::from_millis(200));
            s.write_all(piece.as_bytes()).unwrap();
        }
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 "), "got: {resp}");
    }

    #[test]
    fn rejects_non_loopback_addresses() {
        let mut cfg = DesktopConfig::default();
        assert!(cfg.validate().is_ok());

        cfg.listen_addr = "0.0.0.0:8080".parse().unwrap();
        assert!(cfg.validate().is_err());

        let mut cfg2 = DesktopConfig::default();
        cfg2.shielded_addr = "192.168.1.50:18710".parse().unwrap();
        assert!(cfg2.validate().is_err());

        let mut cfg3 = DesktopConfig::default();
        cfg3.sponsor_addr = "10.0.0.1:8090".parse().unwrap();
        assert!(cfg3.validate().is_err());

        let mut cfg4 = DesktopConfig::default();
        cfg4.socks5_proxy = Some("192.168.1.2:9050".parse().unwrap());
        assert!(cfg4.validate().is_err());

        cfg4.socks5_proxy = Some("127.0.0.1:9050".parse().unwrap());
        assert!(cfg4.validate().is_ok());
    }

    #[test]
    fn shielded_send_defaults_to_shuffled_epoch_batching() {
        // Missing batched key -> prepends "batched":true so downstream flat parsers see it first
        let patched = ensure_batched_default(r#"{"asset_id":1,"amount":100}"#).unwrap();
        assert_eq!(patched, r#"{"batched":true,"asset_id":1,"amount":100}"#);

        // Memo or nested object containing "batched":false MUST NOT shadow prepended top-level batched:true
        let memo_spoof =
            ensure_batched_default(r#"{"asset_id":1,"memo":"not \"batched\":false"}"#).unwrap();
        assert!(memo_spoof.starts_with(r#"{"batched":true,"#));
        let nested_spoof =
            ensure_batched_default(r#"{"meta":{"batched":false},"asset_id":1}"#).unwrap();
        assert!(nested_spoof.starts_with(r#"{"batched":true,"#));

        // Explicit top-level batched:false is respected and promoted to front
        let explicit =
            ensure_batched_default(r#"{"asset_id":1,"amount":100,"batched":false}"#).unwrap();
        assert_eq!(explicit, r#"{"batched":false,"asset_id":1,"amount":100}"#);

        // Escaped key \u0062atched is decoded properly as "batched"
        let escaped_key = ensure_batched_default(r#"{"\u0062atched":false,"asset_id":1}"#).unwrap();
        assert_eq!(escaped_key, r#"{"batched":false,"asset_id":1}"#);

        // Key with trailing unicode space is distinct from "batched" -> batched:true prepended!
        let spaced_key =
            ensure_batched_default(r#"{"batched\u0020":true,"asset_id":1}"#).unwrap();
        assert!(spaced_key.starts_with(r#"{"batched":true,"#));

        // Non-boolean batched values, duplicate batched keys, malformed JSON MUST be rejected
        assert!(ensure_batched_default(r#"{"asset_id":1,"batched":null}"#).is_err());
        assert!(ensure_batched_default(r#"{"asset_id":1,"batched":"true"}"#).is_err());
        assert!(ensure_batched_default(r#"{"asset_id":1,"batched":1}"#).is_err());
        assert!(ensure_batched_default(r#"{"batched":false,"batched":true}"#).is_err());
        assert!(ensure_batched_default(r#"{"asset_id":1,}"#).is_err());
        assert!(ensure_batched_default(r#"{,"asset_id":1}"#).is_err());
        assert!(ensure_batched_default(r#"{"a":[1}}"#).is_err());
        assert!(ensure_batched_default(r#"{"a":GARBAGE}"#).is_err());
        assert!(ensure_batched_default(r#"{"a":"\u12" ,"batched":false}"#).is_err());
        assert!(ensure_batched_default(r#"{"a":1}{}"#).is_err());
        assert!(ensure_batched_default("[]").is_err());
    }

    #[test]
    fn validate_cover_body_defaults_and_rejects_malformed_inputs() {
        assert_eq!(validate_cover_body("").unwrap(), r#"{"asset_id":1}"#);
        assert_eq!(validate_cover_body("{}").unwrap(), r#"{"asset_id":1}"#);
        assert_eq!(
            validate_cover_body(r#"{"asset_id":31}"#).unwrap(),
            r#"{"asset_id":31}"#
        );
        assert_eq!(
            validate_cover_body(r#"{"asset_id":0}"#).unwrap(),
            r#"{"asset_id":0}"#
        );
        assert!(validate_cover_body("not-json").is_err());
        assert!(validate_cover_body(r#"{"asset_id":-1}"#).is_err());
        assert!(validate_cover_body(r#"{"asset_id":"1"}"#).is_err());
        assert!(validate_cover_body(r#"{"asset_id":4294967296}"#).is_err());
        assert!(validate_cover_body(r#"{"asset_id":1,"asset_id":2}"#).is_err());
    }

    #[test]
    fn desktop_shell_private_commerce_routes_batched_send_cover_and_ephemeral_escrow() {
        let mock_proxy = spawn_mock_http(None, r#"{"result":{"omnicoreversion":"0.12.0.1"}}"#);
        let mock_shielded = spawn_echo_shielded_mock("cafebabe");
        let mock_sponsor = spawn_mock_http(None, r#"{"ok":true}"#);

        let cfg = DesktopConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            proxy_addr: mock_proxy,
            proxy_api_key: None,
            shielded_addr: mock_shielded,
            shielded_token_hex: Some("cafebabe".to_string()),
            sponsor_addr: mock_sponsor,
            socks5_proxy: Some("127.0.0.1:9050".parse().unwrap()),
            ..DesktopConfig::default()
        };
        let mut srv = spawn_desktop_server(cfg).unwrap();

        // 1. Health advertises private-by-default commerce and Tor SOCKS5 config
        let (st, health) = http_forward(srv.listen_addr, "GET", "/api/v1/health", &[], None).unwrap();
        assert_eq!(st, 200);
        assert!(health.contains("\"commerce_default_privacy\":\"shielded_pq_epoch_batched\""));
        assert!(health.contains("\"tor_socks5\":{\"configured\":true"));

        // 2. POST /api/v1/shielded/send automatically prepends "batched":true
        let (st, send_resp) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/shielded/send",
            &[],
            Some(r#"{"asset_id":1,"amount":500,"memo":"private invoice"}"#),
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(send_resp.contains(r#""received":{"batched":true,"#), "got: {send_resp}");

        // 3. POST /api/v1/shielded/cover normalizes missing asset_id to 1 and rejects garbage
        let (st, cover_resp) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/shielded/cover",
            &[],
            Some("{}"),
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(cover_resp.contains("POST /wallet/cover HTTP/1.1"), "got: {cover_resp}");
        assert!(cover_resp.contains(r#""received":{"asset_id":1}"#), "got: {cover_resp}");

        let (st_bad_cover, _) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/shielded/cover",
            &[],
            Some("not-json"),
        )
        .unwrap();
        assert_eq!(st_bad_cover, 400);

        // 4. POST /api/v1/commerce/private-escrow produces unlinkable per-trade P2SH sessions
        // Valid secp256k1 compressed pubkeys for private keys 1, 2, 3
        let pk1 = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        let pk2 = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
        let pk3 = "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";
        let req_body = format!(
            r#"{{"buyer_pubkey":"{}","seller_pubkey":"{}","agent_pubkey":"{}","property_id":1,"amount":25000000,"network":"regtest"}}"#,
            pk1, pk2, pk3
        );
        let (st1, esc1) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/commerce/private-escrow",
            &[],
            Some(&req_body),
        )
        .unwrap();
        assert_eq!(st1, 200, "esc1: {esc1}");
        assert!(esc1.contains("\"static_keys_exposed_on_l1\":false"));
        assert!(esc1.contains("\"blinded_receipt_commitment\":\""));
        assert!(!esc1.contains(pk1));
        assert!(!esc1.contains(pk2));
        assert!(!esc1.contains(pk3));

        let (st2, esc2) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/commerce/private-escrow",
            &[],
            Some(&req_body),
        )
        .unwrap();
        assert_eq!(st2, 200);
        // Fresh OS CSPRNG nonce makes every call produce a distinct P2SH address
        let addr1 = extract_top_level_json_string(&esc1, "p2sh_address").unwrap();
        let addr2 = extract_top_level_json_string(&esc2, "p2sh_address").unwrap();
        assert_ne!(addr1, addr2);

        // Zero trade_nonce, duplicate pubkeys, malformed property_id/amount/network -> 400
        let zero_nonce_req = format!(
            r#"{{"buyer_pubkey":"{}","seller_pubkey":"{}","agent_pubkey":"{}","trade_nonce":"{}"}}"#,
            pk1,
            pk2,
            pk3,
            "00".repeat(32)
        );
        let (st_zero, _) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/commerce/private-escrow",
            &[],
            Some(&zero_nonce_req),
        )
        .unwrap();
        assert_eq!(st_zero, 400);

        let dup_req = format!(
            r#"{{"buyer_pubkey":"{}","seller_pubkey":"{}","agent_pubkey":"{}"}}"#,
            pk1, pk1, pk3
        );
        let (st_dup, _) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/commerce/private-escrow",
            &[],
            Some(&dup_req),
        )
        .unwrap();
        assert_eq!(st_dup, 400);

        // Malformed optional fields MUST return 400 (never silently substitute defaults!)
        for bad_opt in [
            format!(r#"{{"buyer_pubkey":"{pk1}","seller_pubkey":"{pk2}","agent_pubkey":"{pk3}","property_id":-1}}"#),
            format!(r#"{{"buyer_pubkey":"{pk1}","seller_pubkey":"{pk2}","agent_pubkey":"{pk3}","amount":99999999999999999999999}}"#),
            format!(r#"{{"buyer_pubkey":"{pk1}","seller_pubkey":"{pk2}","agent_pubkey":"{pk3}","amount":"25000000"}}"#),
            format!(r#"{{"buyer_pubkey":"{pk1}","seller_pubkey":"{pk2}","agent_pubkey":"{pk3}","network":123}}"#),
            format!(r#"{{"buyer_pubkey":"{pk1}","seller_pubkey":"{pk2}","agent_pubkey":"{pk3}","trade_nonce":123}}"#),
        ] {
            let (st_bad, body_bad) = http_forward(
                srv.listen_addr,
                "POST",
                "/api/v1/commerce/private-escrow",
                &[],
                Some(&bad_opt),
            )
            .unwrap();
            assert_eq!(st_bad, 400, "expected 400 for {bad_opt}, got {body_bad}");
        }

        // Control chars in error messages MUST be RFC 8259 escaped
        let bad_net = format!(
            r#"{{"buyer_pubkey":"{pk1}","seller_pubkey":"{pk2}","agent_pubkey":"{pk3}","network":"bad\r\tnet"}}"#
        );
        let (st_ctrl, body_ctrl) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/commerce/private-escrow",
            &[],
            Some(&bad_net),
        )
        .unwrap();
        assert_eq!(st_ctrl, 400);
        assert!(parse_top_level_json_object(&body_ctrl).is_ok(), "invalid JSON error: {body_ctrl}");

        srv.stop();
    }

    #[test]
    fn desktop_shell_serves_ui_health_and_bridges_all_three_daemons() {
        let mock_proxy = spawn_mock_http(None, r#"{"result":{"omnicoreversion":"0.12.0.1"}}"#);
        let mock_shielded = spawn_mock_http(
            Some("deadbeef"),
            r#"{"balances":{"1":500000000},"owned_note_count":2}"#,
        );
        let mock_sponsor = spawn_mock_http(
            None,
            r#"{"ok":true,"available_utxos":4,"fee_rate_sat_vb":5}"#,
        );

        let cfg = DesktopConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            proxy_addr: mock_proxy,
            proxy_api_key: None,
            shielded_addr: mock_shielded,
            shielded_token_hex: Some("deadbeef".to_string()),
            sponsor_addr: mock_sponsor,
            socks5_proxy: None,
            ..DesktopConfig::default()
        };
        let mut srv = spawn_desktop_server(cfg).unwrap();

        // 1. Embedded UI assets
        let (st, html) = http_forward(srv.listen_addr, "GET", "/", &[], None).unwrap();
        assert_eq!(st, 200);
        assert!(html.contains("Mastercoin Desktop"));
        assert!(html.contains("cm-bond-addr"));
        assert!(html.contains("cm-bal-addr"));

        let (st, css) = http_forward(srv.listen_addr, "GET", "/styles.css", &[], None).unwrap();
        assert_eq!(st, 200);
        assert!(css.contains("--bg:"));

        let (st, js) = http_forward(srv.listen_addr, "GET", "/app.js", &[], None).unwrap();
        assert_eq!(st, 200);
        assert!(js.contains("/api/v1/health"));

        // 2. Unified health check
        let (st, health) = http_forward(srv.listen_addr, "GET", "/api/v1/health", &[], None).unwrap();
        assert_eq!(st, 200);
        assert!(health.contains("\"reachable\":true"));
        assert!(health.contains("\"token_configured\":true"));

        // 3. Shielded bridge attaches server-side Bearer token
        let (st, bal) =
            http_forward(srv.listen_addr, "GET", "/api/v1/shielded/balance", &[], None).unwrap();
        assert_eq!(st, 200);
        assert!(bal.contains("500000000"));

        // 4. Commerce bridge
        let (st, sp) =
            http_forward(srv.listen_addr, "GET", "/api/v1/commerce/status", &[], None).unwrap();
        assert_eq!(st, 200);
        assert!(sp.contains("\"available_utxos\":4"));

        // 4b. Opt-in MSC (#1) operator bond & live balance proxy routes
        let (st, js) = http_forward(srv.listen_addr, "GET", "/app.js", &[], None).unwrap();
        assert_eq!(st, 200);
        assert!(js.contains("/api/v1/commerce/operator-bond?address="));
        assert!(js.contains("/api/v1/commerce/balance?address="));
        assert!(js.contains("&property="), "balance lookup must use mastercoin-sponsor's property= param");
        assert!(!js.contains("&property_id="), "balance lookup must not send property_id=");

        let (st, bond_resp) = http_forward(
            srv.listen_addr,
            "GET",
            "/api/v1/commerce/operator-bond?address=1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P&capacity_bps=2500",
            &[],
            None,
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(bond_resp.contains("\"ok\":true"));

        let (st, bal_resp) = http_forward(
            srv.listen_addr,
            "GET",
            "/api/v1/commerce/balance?address=1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P&property=1",
            &[],
            None,
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(bal_resp.contains("\"ok\":true"));

        // Invalid query chars (DEL / non-ASCII) MUST be rejected with 400
        for bad_path in [
            "/api/v1/commerce/operator-bond?address=abc\x7fdef",
            "/api/v1/commerce/balance?address=abc\u{0080}def",
        ] {
            let (st_bad, _) = http_forward(srv.listen_addr, "GET", bad_path, &[], None).unwrap();
            assert_eq!(st_bad, 400, "expected 400 for invalid query in {bad_path}");
        }

        // 5. L1 read-only allowlist blocks wallet RPCs, allows omni_getinfo + Phase 3 read-only RPCs
        let (st, denied) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/l1/rpc",
            &[],
            Some(r#"{"jsonrpc":"1.0","id":1,"method":"omni_send","params":[]}"#),
        )
        .unwrap();
        assert_eq!(st, 403);
        assert!(denied.contains("allowlist"));

        for allowed_method in [
            "omni_getinfo",
            "omni_getbalance",
            "omni_getpegstatus",
            "omni_getnonfungibletokens",
            "omni_getnonfungibletokendata",
        ] {
            let rpc_body = format!(
                r#"{{"jsonrpc":"1.0","id":1,"method":"{}","params":[]}}"#,
                allowed_method
            );
            let (st, ok_rpc) = http_forward(
                srv.listen_addr,
                "POST",
                "/api/v1/l1/rpc",
                &[],
                Some(&rpc_body),
            )
            .unwrap();
            assert_eq!(st, 200, "expected 200 for {allowed_method}");
            assert!(ok_rpc.contains("0.12.0.1"));
        }

        // 6. Substring-spoofed L1 allowlist bypass MUST be rejected
        let (st, spoofed) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/l1/rpc",
            &[],
            Some(r#"{"jsonrpc":"1.0","id":"omni_getinfo","method":"omni_send","params":["omni_getinfo"]}"#),
        )
        .unwrap();
        assert_eq!(st, 403);
        assert!(spoofed.contains("allowlist"));

        // 7. Cross-origin CSRF & non-JSON POST on shielded spend MUST be rejected
        let (st, csrf_origin) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/shielded/send",
            &[("Origin", "https://evil.example")],
            Some(r#"{"asset_id":1,"amount":100}"#),
        )
        .unwrap();
        assert_eq!(st, 403);
        assert!(csrf_origin.contains("cross-origin"));

        let (st, csrf_site) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/shielded/send",
            &[("Sec-Fetch-Site", "cross-site")],
            Some(r#"{"asset_id":1,"amount":100}"#),
        )
        .unwrap();
        assert_eq!(st, 403);
        assert!(csrf_site.contains("cross-site"));

        // Raw non-JSON POST (simple CORS request without preflight) MUST be rejected
        {
            let mut raw_stream = TcpStream::connect(srv.listen_addr).unwrap();
            let raw_req = format!(
                "POST /api/v1/shielded/send HTTP/1.1\r\nHost: {}\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}",
                srv.listen_addr
            );
            raw_stream.write_all(raw_req.as_bytes()).unwrap();
            let mut raw_resp = String::new();
            raw_stream.read_to_string(&mut raw_resp).unwrap();
            assert!(raw_resp.starts_with("HTTP/1.1 403"), "got: {raw_resp}");
        }

        // DNS-rebinding non-loopback Host header MUST be rejected
        {
            let mut raw_stream = TcpStream::connect(srv.listen_addr).unwrap();
            let raw_req = "GET /api/v1/health HTTP/1.1\r\nHost: attacker.example:8080\r\nConnection: close\r\n\r\n";
            raw_stream.write_all(raw_req.as_bytes()).unwrap();
            let mut raw_resp = String::new();
            raw_stream.read_to_string(&mut raw_resp).unwrap();
            assert!(raw_resp.starts_with("HTTP/1.1 403"), "got: {raw_resp}");
        }

        srv.stop();
    }

    #[test]
    fn desktop_shell_private_wot_seeds_ingest_and_evaluate() {
        use mastercoin_escrow::private_receipt_commitment;
        use mastercoin_tx::crypto::SecretKey;
        use mastercoin_wire::hash::sha256;

        let make_sk = |seed: u8| {
            let mut b = [0u8; 32];
            b[31] = seed;
            SecretKey::from_bytes(b, Network::Regtest).unwrap()
        };

        let seed_sk = make_sk(51);
        let arbiter_sk = make_sk(52);
        let seller_sk = make_sk(53);
        let reviewer_eph_sk = make_sk(54);
        let nonce_sk = make_sk(55);

        let seed_hex = hex::encode(&seed_sk.compressed_pubkey());
        let arbiter_hex = hex::encode(&arbiter_sk.compressed_pubkey());
        let seller_hex = hex::encode(&seller_sk.compressed_pubkey());

        let mock = spawn_mock_http(None, r#"{"ok":true}"#);
        let cfg = DesktopConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            proxy_addr: mock,
            proxy_api_key: None,
            shielded_addr: mock,
            shielded_token_hex: None,
            sponsor_addr: mock,
            socks5_proxy: None,
            ..DesktopConfig::default()
        };
        let mut srv = spawn_desktop_server(cfg).unwrap();

        // 1. Add trusted root seed
        let (st, sum) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/commerce/wot/seed",
            &[],
            Some(&format!(r#"{{"pubkey":"{seed_hex}","weight":100}}"#)),
        )
        .unwrap();
        assert_eq!(st, 200, "seed: {sum}");
        assert!(sum.contains("\"trusted_seed_count\":1"), "got: {sum}");

        // 2. Ingest signed Seller IdentityCard
        let card = IdentityCard::create_signed(
            &seller_sk,
            WotRole::Seller,
            "Stealth Hardware".to_string(),
            Some("stealthhw99.onion:8080".to_string()),
            None,
            0,
            None,
            1_750_000_000,
        )
        .unwrap();
        let card_body = format!(
            r#"{{"kind":"card","version":1,"identity_pubkey":"{}","role":"seller","display_name":"Stealth Hardware","onion_endpoint":"stealthhw99.onion:8080","shielded_address_hash":null,"fee_bps":0,"bond_address":null,"created_at":1750000000,"signature":"{}"}}"#,
            seller_hex,
            hex::encode(&card.signature)
        );
        let (st, resp) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/commerce/wot/ingest",
            &[],
            Some(&card_body),
        )
        .unwrap();
        assert_eq!(st, 200, "card ingest: {resp}");
        assert!(resp.contains("\"identity_card_count\":1"), "got: {resp}");

        let (st, full_sum) =
            http_forward(srv.listen_addr, "GET", "/api/v1/commerce/wot/summary", &[], None)
                .unwrap();
        assert_eq!(st, 200);
        assert!(full_sum.contains(&seed_hex));
        assert!(full_sum.contains("Stealth Hardware"));

        // 3. Seed vouches for Arbiter (hop-1), Arbiter vouches for Seller (hop-2)
        let v_arb = WotAttestation::create_signed(
            &seed_sk,
            arbiter_sk.compressed_pubkey(),
            WotRole::Arbiter,
            AttestationKind::Vouch { weight: 100 },
            1_000,
            [0u8; 32],
        )
        .unwrap();
        let v_arb_body = format!(
            r#"{{"kind":"attestation","issuer_pubkey":"{seed_hex}","subject_pubkey":"{arbiter_hex}","role":"arbiter","action":"vouch","weight":100,"issued_at":1000,"signature":"{}"}}"#,
            hex::encode(&v_arb.signature)
        );
        let (st, _) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/commerce/wot/ingest",
            &[],
            Some(&v_arb_body),
        )
        .unwrap();
        assert_eq!(st, 200);

        let v_sel = WotAttestation::create_signed(
            &arbiter_sk,
            seller_sk.compressed_pubkey(),
            WotRole::Seller,
            AttestationKind::Vouch { weight: 100 },
            1_010,
            [0u8; 32],
        )
        .unwrap();
        let v_sel_body = format!(
            r#"{{"kind":"attestation","issuer_pubkey":"{arbiter_hex}","subject_pubkey":"{seller_hex}","role":"seller","action":"vouch","weight":100,"issued_at":1010,"signature":"{}"}}"#,
            hex::encode(&v_sel.signature)
        );
        let (st, _) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/commerce/wot/ingest",
            &[],
            Some(&v_sel_body),
        )
        .unwrap();
        assert_eq!(st, 200);

        // 4. Ingest 2 blinded happy-path trade proofs signed by trusted seed
        for i in 1u8..=2 {
            let comm = private_receipt_commitment(
                &[i; 32],
                1,
                100_000_000,
                ReceiptOutcome::HappyPath,
                &[i + 20; 32],
            )
            .unwrap();
            let proof = BlindedTradeProof::create_signed(
                &seed_sk,
                seller_sk.compressed_pubkey(),
                WotRole::Seller,
                comm,
                2,
                ReceiptOutcome::HappyPath,
                1_020 + i as u64,
            )
            .unwrap();
            let p_body = format!(
                r#"{{"kind":"blinded_trade","subject_pubkey":"{seller_hex}","subject_role":"seller","counterparty_pubkey":"{seed_hex}","receipt_commitment":"{}","amount_tier":2,"outcome":"happy_path","issued_at":{},"signature":"{}"}}"#,
                hex::encode(&comm),
                1_020 + i as u64,
                hex::encode(&proof.signature)
            );
            let (st, r) = http_forward(
                srv.listen_addr,
                "POST",
                "/api/v1/commerce/wot/ingest",
                &[],
                Some(&p_body),
            )
            .unwrap();
            assert_eq!(st, 200, "trade ingest: {r}");
        }

        // 5. Ingest a blind-signed 5-star AnonymousReview issued by Arbiter
        let token_id = sha256(b"http-e2e-blind-token-1");
        let mut alpha = [0u8; 32];
        alpha[31] = 37;
        let mut beta = [0u8; 32];
        beta[31] = 71;
        let issuer_r = nonce_sk.compressed_pubkey();
        let (r_prime, blinded_c) = BlindReviewToken::prepare_blind_request(
            &arbiter_sk.compressed_pubkey(),
            &seller_sk.compressed_pubkey(),
            WotRole::Seller,
            &token_id,
            &reviewer_eph_sk.compressed_pubkey(),
            &issuer_r,
            &alpha,
            &beta,
        )
        .unwrap();
        let blind_s =
            BlindReviewToken::issue_blind_signature(&arbiter_sk, nonce_sk, &blinded_c).unwrap();
        let tok = BlindReviewToken::finalize_unblinded(
            arbiter_sk.compressed_pubkey(),
            seller_sk.compressed_pubkey(),
            WotRole::Seller,
            token_id,
            reviewer_eph_sk.compressed_pubkey(),
            r_prime,
            &blind_s,
            &alpha,
        )
        .unwrap();
        let rev = AnonymousReview::create_signed(
            &reviewer_eph_sk,
            tok.clone(),
            5,
            sha256(b"fast and private"),
            1_030,
        )
        .unwrap();
        let rev_body = format!(
            r#"{{"kind":"anonymous_review","issuer_pubkey":"{arbiter_hex}","subject_pubkey":"{seller_hex}","subject_role":"seller","token_id":"{}","reviewer_ephemeral_pubkey":"{}","blind_r":"{}","blind_s":"{}","rating":5,"comment_hash":"{}","issued_at":1030,"review_signature":"{}"}}"#,
            hex::encode(&token_id),
            hex::encode(&reviewer_eph_sk.compressed_pubkey()),
            hex::encode(&tok.blind_r),
            hex::encode(&tok.blind_s),
            hex::encode(&rev.comment_hash),
            hex::encode(&rev.review_signature)
        );
        let (st, r) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/commerce/wot/ingest",
            &[],
            Some(&rev_body),
        )
        .unwrap();
        assert_eq!(st, 200, "anon review ingest: {r}");

        // Duplicate blind review token MUST be rejected with 400
        let (st_dup, _) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/commerce/wot/ingest",
            &[],
            Some(&rev_body),
        )
        .unwrap();
        assert_eq!(st_dup, 400);

        // 6. Evaluate Seller: TRUSTED (score 60 = 50 hop2 + 10 receipts), 5.0 avg anon rating
        let (st, eval_resp) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/commerce/wot/evaluate",
            &[],
            Some(&format!(r#"{{"pubkey":"{seller_hex}","role":"seller"}}"#)),
        )
        .unwrap();
        assert_eq!(st, 200, "eval: {eval_resp}");
        assert!(eval_resp.contains("\"verdict\":\"TRUSTED\""), "got: {eval_resp}");
        assert!(eval_resp.contains("\"score\":60"), "got: {eval_resp}");
        assert!(eval_resp.contains("\"wot_weighted_receipts\":2"), "got: {eval_resp}");
        assert!(eval_resp.contains("\"anon_rating_avg_tenths\":50"), "got: {eval_resp}");

        // 7. Forged signature card MUST return 400
        let forged_card = card_body.replace("Stealth Hardware", "Forged Shop");
        let (st_forged, _) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/commerce/wot/ingest",
            &[],
            Some(&forged_card),
        )
        .unwrap();
        assert_eq!(st_forged, 400);

        // 8. Seed revokes Seller -> verdict flips immediately to REVOKED (score 0)
        let revoke = WotAttestation::create_signed(
            &seed_sk,
            seller_sk.compressed_pubkey(),
            WotRole::Seller,
            AttestationKind::Revoke {
                reason_hash: sha256(b"fraud"),
            },
            2_000,
            [0u8; 32],
        )
        .unwrap();
        let revoke_body = format!(
            r#"{{"kind":"attestation","issuer_pubkey":"{seed_hex}","subject_pubkey":"{seller_hex}","role":"seller","action":"revoke","reason_hash":"{}","issued_at":2000,"signature":"{}"}}"#,
            hex::encode(&sha256(b"fraud")),
            hex::encode(&revoke.signature)
        );
        let (st, _) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/commerce/wot/ingest",
            &[],
            Some(&revoke_body),
        )
        .unwrap();
        assert_eq!(st, 200);

        let (st, rev_eval) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/commerce/wot/evaluate",
            &[],
            Some(&format!(r#"{{"pubkey":"{seller_hex}","role":"seller"}}"#)),
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(rev_eval.contains("\"verdict\":\"REVOKED\""), "got: {rev_eval}");
        assert!(rev_eval.contains("\"score\":0"), "got: {rev_eval}");

        srv.stop();
    }

    #[test]
    fn desktop_shell_persists_wot_store_and_roundtrips_passport_bundle() {
        use mastercoin_tx::crypto::SecretKey;
        use mastercoin_wire::hash::sha256;

        let make_sk = |seed: u8| {
            let mut b = [0u8; 32];
            b[31] = seed;
            SecretKey::from_bytes(b, Network::Regtest).unwrap()
        };
        let seed_sk = make_sk(31);
        let seller_sk = make_sk(32);
        let seed_pk = seed_sk.compressed_pubkey();
        let seller_pk = seller_sk.compressed_pubkey();
        let seed_hex = hex::encode(&seed_pk);
        let seller_hex = hex::encode(&seller_pk);

        let store_path = std::env::temp_dir().join(format!(
            "mastercoin-desktop-wot-persist-{}-{}.json",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_file(&store_path);

        let mock = spawn_mock_http(None, r#"{"ok":true}"#);
        let cfg1 = DesktopConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            proxy_addr: mock,
            proxy_api_key: None,
            shielded_addr: mock,
            shielded_token_hex: None,
            sponsor_addr: mock,
            socks5_proxy: None,
            wot_store_path: Some(store_path.clone()),
            ..DesktopConfig::default()
        };
        let mut srv1 = spawn_desktop_server(cfg1).unwrap();

        // 1. Add trusted seed, ingest seller card + vouch on server 1
        let (st, _) = http_forward(
            srv1.listen_addr,
            "POST",
            "/api/v1/commerce/wot/seed",
            &[],
            Some(&format!(r#"{{"pubkey":"{seed_hex}","weight":100}}"#)),
        )
        .unwrap();
        assert_eq!(st, 200);

        let card = IdentityCard::create_signed(
            &seller_sk,
            WotRole::Seller,
            "Persist Seller".to_string(),
            None,
            None,
            0,
            None,
            1_750_000_000,
        )
        .unwrap();
        let card_body = format!(
            r#"{{"kind":"card","version":1,"identity_pubkey":"{}","role":"seller","display_name":"Persist Seller","onion_endpoint":null,"shielded_address_hash":null,"fee_bps":0,"bond_address":null,"created_at":1750000000,"signature":"{}"}}"#,
            seller_hex,
            hex::encode(&card.signature)
        );
        let (st, _) = http_forward(
            srv1.listen_addr,
            "POST",
            "/api/v1/commerce/wot/ingest",
            &[],
            Some(&card_body),
        )
        .unwrap();
        assert_eq!(st, 200);

        let vouch = WotAttestation::create_signed(
            &seed_sk,
            seller_pk,
            WotRole::Seller,
            AttestationKind::Vouch { weight: 90 },
            1_750_000_010,
            sha256(b"trusted-seller"),
        )
        .unwrap();
        let vouch_body = format!(
            r#"{{"kind":"attestation","issuer_pubkey":"{}","subject_pubkey":"{}","role":"seller","action":"vouch","weight":90,"note_hash":"{}","issued_at":1750000010,"signature":"{}"}}"#,
            seed_hex,
            seller_hex,
            hex::encode(&sha256(b"trusted-seller")),
            hex::encode(&vouch.signature)
        );
        let (st, _) = http_forward(
            srv1.listen_addr,
            "POST",
            "/api/v1/commerce/wot/ingest",
            &[],
            Some(&vouch_body),
        )
        .unwrap();
        assert_eq!(st, 200);

        // 2. Export portable Passport Bundle from server 1
        let (st, passport_bundle) = http_forward(
            srv1.listen_addr,
            "POST",
            "/api/v1/commerce/wot/export-passport",
            &[],
            Some(&format!(r#"{{"pubkey":"{seller_hex}","role":"seller"}}"#)),
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(
            passport_bundle.contains("\"schema\":\"mastercoin-wot-bundle-v1\""),
            "got: {passport_bundle}"
        );
        assert!(passport_bundle.contains("Persist Seller"), "got: {passport_bundle}");

        // Stop server 1 and verify persistence across restart on server 2
        srv1.stop();
        assert!(store_path.is_file(), "WOT store file must be persisted on disk");

        let cfg2 = DesktopConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            proxy_addr: mock,
            proxy_api_key: None,
            shielded_addr: mock,
            shielded_token_hex: None,
            sponsor_addr: mock,
            socks5_proxy: None,
            wot_store_path: Some(store_path.clone()),
            ..DesktopConfig::default()
        };
        let mut srv2 = spawn_desktop_server(cfg2).unwrap();
        let (st, eval_restarted) = http_forward(
            srv2.listen_addr,
            "POST",
            "/api/v1/commerce/wot/evaluate",
            &[],
            Some(&format!(r#"{{"pubkey":"{seller_hex}","role":"seller"}}"#)),
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(
            eval_restarted.contains("\"verdict\":\"TRUSTED\""),
            "restarted desktop server must preserve WOT score, got: {eval_restarted}"
        );
        srv2.stop();

        // 3. Import exported Passport Bundle into a brand-new server 3 (with seed added)
        let cfg3 = DesktopConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            proxy_addr: mock,
            proxy_api_key: None,
            shielded_addr: mock,
            shielded_token_hex: None,
            sponsor_addr: mock,
            socks5_proxy: None,
            wot_store_path: None,
            ..DesktopConfig::default()
        };
        let mut srv3 = spawn_desktop_server(cfg3).unwrap();
        let (st, _) = http_forward(
            srv3.listen_addr,
            "POST",
            "/api/v1/commerce/wot/seed",
            &[],
            Some(&format!(r#"{{"pubkey":"{seed_hex}","weight":100}}"#)),
        )
        .unwrap();
        assert_eq!(st, 200);

        let (st, ingest_bundle_resp) = http_forward(
            srv3.listen_addr,
            "POST",
            "/api/v1/commerce/wot/ingest",
            &[],
            Some(&passport_bundle),
        )
        .unwrap();
        assert_eq!(st, 200, "got: {ingest_bundle_resp}");
        assert!(
            ingest_bundle_resp.contains("\"accepted\":2"),
            "expected card + vouch accepted from Passport Bundle, got: {ingest_bundle_resp}"
        );

        let (st, eval_imported) = http_forward(
            srv3.listen_addr,
            "POST",
            "/api/v1/commerce/wot/evaluate",
            &[],
            Some(&format!(r#"{{"pubkey":"{seller_hex}","role":"seller"}}"#)),
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(
            eval_imported.contains("\"verdict\":\"TRUSTED\""),
            "imported Passport Bundle must yield TRUSTED, got: {eval_imported}"
        );

        srv3.stop();
        let _ = std::fs::remove_file(&store_path);
    }

    #[test]
    fn shielded_msc1_single_string_address_and_send_bridge() {
        let sp = "02".to_string() + &"ab".repeat(32);
        let xp = "cd".repeat(32);
        let mk = "ef".repeat(64);
        let canonical_msc1 = "msc1qypzyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3";

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mock_addr = listener.local_addr().unwrap();
        let sp_c = sp.clone();
        let xp_c = xp.clone();
        let mk_c = mk.clone();
        thread::spawn(move || {
            for _ in 0..3 {
                if let Ok((mut s, _)) = listener.accept() {
                    let mut buf = [0u8; 8192];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let body = if req.starts_with("GET /wallet/address") {
                        format!(
                            "{{\"address\":\"{}\",\"spend_pk\":\"{}\",\"x25519_pk\":\"{}\",\"mlkem768_ek\":\"{}\"}}",
                            canonical_msc1, sp_c, xp_c, mk_c
                        )
                    } else if req.starts_with("POST /wallet/send") {
                        let ok_unified = req.contains(canonical_msc1)
                            && req.contains("\"address\":\"msc1")
                            && !req.contains("\"address\":\"msc1:")
                            && req.contains("\"batched\":true");
                        if ok_unified {
                            r#"{"ok":true,"tx_hash":"cafef00d"}"#.to_string()
                        } else {
                            r#"{"ok":false,"error":"decoded mismatch"}"#.to_string()
                        }
                    } else {
                        "{}".to_string()
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes());
                }
            }
        });

        let mut cfg = DesktopConfig::default();
        cfg.listen_addr = "127.0.0.1:0".parse().unwrap();
        cfg.shielded_addr = mock_addr;
        cfg.shielded_token_hex = Some("aa".repeat(32));
        let mut srv = spawn_desktop_server(cfg).unwrap();

        // GET /api/v1/shielded/address surfaces universal msc1... unified_address (Desktop <-> Qt parity)
        // and must NOT emit any desktop-only msc1_address format.
        let (st, addr_resp) =
            http_forward(srv.listen_addr, "GET", "/api/v1/shielded/address", &[], None).unwrap();
        assert_eq!(st, 200);
        assert!(
            addr_resp.contains(&format!("\"unified_address\":\"{}\"", canonical_msc1)),
            "got: {addr_resp}"
        );
        assert!(
            !addr_resp.contains("\"msc1_address\""),
            "desktop-only msc1_address must not be emitted: {addr_resp}"
        );

        // POST /api/v1/shielded/send forwards universal msc1... via "address" and preserves batched=true
        let msc1_send = format!(
            "{{\"address\":\"{}\",\"asset_id\":1,\"amount\":100000000,\"memo\":\"private\"}}",
            canonical_msc1
        );
        let (st, send_resp) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/shielded/send",
            &[],
            Some(&msc1_send),
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(send_resp.contains("cafef00d"), "got: {send_resp}");

        // Also works via "recipient" alias with universal msc1...
        let recip_send = format!(
            "{{\"recipient\":\"{}\",\"asset_id\":1,\"amount\":100000000,\"memo\":\"hi\"}}",
            canonical_msc1
        );
        let (st, send_resp) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/shielded/send",
            &[],
            Some(&recip_send),
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(send_resp.contains("cafef00d"), "got: {send_resp}");

        // Deprecated mscs1..., removed desktop-only msc1:..., mixed-case, and invalid-charset rejected with 400
        for bad in [
            r#"{"address":"mscs1qypzyg3zyg3zyg3zyg3zyg3","asset_id":1,"amount":100}"#,
            r#"{"address":"msc1:eyJzcGVuZF9wayI6IjAyIn0","asset_id":1,"amount":100}"#,
            r#"{"recipient":"msc1:eyJzcGVuZF9wayI6IjAyIn0","asset_id":1,"amount":100}"#,
            r#"{"address":"msc1AbCdEf","asset_id":1,"amount":100}"#,
            r#"{"address":"msc1notbech32!","asset_id":1,"amount":100}"#,
        ] {
            let (st, _) = http_forward(
                srv.listen_addr,
                "POST",
                "/api/v1/shielded/send",
                &[],
                Some(bad),
            )
            .unwrap();
            assert_eq!(st, 400, "expected 400 for {bad}");
        }

        srv.stop();
    }

    #[test]
    fn qsb_live_rpc_endpoints_enforce_loopback_guards_and_zero_secret_audit() {
        let mut bad_cfg = DesktopConfig::default();
        bad_cfg.qsb_rpc_addr = Some("192.168.1.50:38332".parse().unwrap());
        assert!(bad_cfg.validate().is_err());

        let txid = "a".repeat(64);
        let txid_c = txid.clone();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mock_rpc = listener.local_addr().unwrap();
        thread::spawn(move || {
            for _ in 0..5 {
                if let Ok((mut s, _)) = listener.accept() {
                    let mut buf = [0u8; 8192];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    assert!(req.contains("Authorization: Basic "));
                    assert!(req.contains("POST /wallet/qsb_signet "));
                    let body = if req.contains("qsbpoolstatus") {
                        r#"{"result":{"ready":3,"target":4,"running":true},"error":null}"#
                            .to_string()
                    } else if req.contains("createqsbaddress") {
                        r#"{"result":{"address":"qst1newtestaddr","status":"ready"},"error":null}"#
                            .to_string()
                    } else if req.contains("fundqsbaddress") {
                        format!(
                            r#"{{"result":{{"txid":"{}","vout":0,"status":"success"}},"error":null}}"#,
                            txid_c
                        )
                    } else if req.contains("exportqsbgrind") {
                        format!(
                            r#"{{"result":{{"funding_txid":"{}","funding_vout":0,"dest_address":"tb1qantony","pin_sig":"3006","sig_r1":"3006","sig_r2":"3006","txin0_preimage_hex":"0102","contains_preimages":false}},"error":null}}"#,
                            txid_c
                        )
                    } else if req.contains("createqsbspend") {
                        r#"{"result":{"rawtx":"02000000deadbeef","status":"success"},"error":null}"#
                            .to_string()
                    } else {
                        r#"{"result":null,"error":"unknown"}"#.to_string()
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes());
                }
            }
        });

        let mut cfg = DesktopConfig::default();
        cfg.listen_addr = "127.0.0.1:0".parse().unwrap();
        cfg.qsb_rpc_addr = Some(mock_rpc);
        cfg.qsb_rpc_wallet = Some("qsb_signet".to_string());
        cfg.qsb_rpc_user = Some("rpcu".to_string());
        cfg.qsb_rpc_pass = Some("rpcp".to_string());
        let mut srv = spawn_desktop_server(cfg).unwrap();

        let (st, s_body) =
            http_forward(srv.listen_addr, "GET", "/api/v1/qsb/status", &[], None).unwrap();
        assert_eq!(st, 200);
        assert!(s_body.contains("\"ready\":3"));

        let (st, c_body) =
            http_forward(srv.listen_addr, "POST", "/api/v1/qsb/create", &[], Some("{}")).unwrap();
        assert_eq!(st, 200);
        assert!(c_body.contains("qst1newtestaddr"));

        // Fund without confirm=true rejected
        let (st, _) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/qsb/fund",
            &[],
            Some(r#"{"qsb_id":"qst1newtestaddr","amount_btc":0.001}"#),
        )
        .unwrap();
        assert_eq!(st, 400);

        // Fund below dust floor rejected
        let (st, _) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/qsb/fund",
            &[],
            Some(r#"{"qsb_id":"qst1newtestaddr","amount_btc":0.0001,"confirm":true}"#),
        )
        .unwrap();
        assert_eq!(st, 400);

        // Valid fund passes
        let (st, f_body) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/qsb/fund",
            &[],
            Some(r#"{"qsb_id":"qst1newtestaddr","amount_btc":0.001,"confirm":true}"#),
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(f_body.contains(&txid));

        // Direct L1 QSB export-grind or spend to shielded msc1... MUST be blocked with bridge guidance
        let shielded_dest_exp = format!(
            r#"{{"txid":"{}","vout":0,"destination":"msc1qypzyg3zyg3zyg3zyg3zyg3","provider":"runpod"}}"#,
            txid
        );
        let (st, sh_exp_body) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/qsb/export-grind",
            &[],
            Some(&shielded_dest_exp),
        )
        .unwrap();
        assert_eq!(st, 400);
        assert!(sh_exp_body.contains("\"requires_shielded_bridge\":true"), "got: {sh_exp_body}");

        let shielded_dest_spend = format!(
            r#"{{"txid":"{}","vout":0,"destination":"msc1qypzyg3zyg3zyg3zyg3zyg3","locktime":500,"round1_indices":[0,1,2,3,4,5,6,7,8],"round2_indices":[10,11,12,13,14,15,16,17,18]}}"#,
            txid
        );
        let (st, sh_sp_body) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/qsb/spend",
            &[],
            Some(&shielded_dest_spend),
        )
        .unwrap();
        assert_eq!(st, 400);
        assert!(sh_sp_body.contains("\"requires_shielded_bridge\":true"), "got: {sh_sp_body}");

        // Export grind runs zero-secret audit
        let exp_req = format!(
            r#"{{"txid":"{}","vout":0,"destination":"tb1qantony","provider":"runpod"}}"#,
            txid
        );
        let (st, e_body) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/qsb/export-grind",
            &[],
            Some(&exp_req),
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(e_body.contains("\"safe_public_only\":true"));
        assert!(e_body.contains("RunPod"));

        // Spend rejects invalid HORS indices and accepts 9 distinct [0..149]
        let bad_spend = format!(
            r#"{{"txid":"{}","vout":0,"destination":"tb1qantony","locktime":500,"round1_indices":"[0,0,1]","round2_indices":"[0,1,2,3,4,5,6,7,8]"}}"#,
            txid
        );
        let (st, _) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/qsb/spend",
            &[],
            Some(&bad_spend),
        )
        .unwrap();
        assert_eq!(st, 400);

        let ok_spend = format!(
            r#"{{"txid":"{}","vout":0,"destination":"tb1qantony","locktime":500,"round1_indices":[0,1,2,3,4,5,6,7,8],"round2_indices":[10,11,12,13,14,15,16,17,18]}}"#,
            txid
        );
        let (st, sp_body) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/qsb/spend",
            &[],
            Some(&ok_spend),
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(sp_body.contains("02000000deadbeef"));
        // Credentials never leaked to browser
        assert!(!sp_body.contains("rpcp"));

        srv.stop();
    }

    #[test]
    fn desktop_wot_multi_mirror_sync_anti_censorship_and_restart_persistence() {
        use mastercoin_escrow::privacy::fill_os_random;
        use mastercoin_escrow::{WotArtifact, WotMirrorServer};
        use mastercoin_tx::crypto::SecretKey;
        use mastercoin_wire::hash::sha256;

        fn sk(seed: u8) -> SecretKey {
            let mut b = [0u8; 32];
            b[31] = seed;
            SecretKey::from_bytes(b, Network::Regtest).unwrap()
        }

        // 1. DesktopConfig::validate enforces RFC 7686 .onion fail-closed
        let mut bad_onion = DesktopConfig::default();
        bad_onion.wot_mirrors = vec!["revocation.onion:80".to_string()];
        assert!(bad_onion.validate().is_err());

        let mut ok_onion = DesktopConfig::default();
        ok_onion.socks5_proxy = Some("127.0.0.1:9050".parse().unwrap());
        ok_onion.wot_mirrors = vec!["revocation.onion:80".to_string()];
        assert!(ok_onion.validate().is_ok());

        let mut colliding = DesktopConfig::default();
        colliding.wot_store_path = Some(PathBuf::from("/tmp/same.json"));
        colliding.wot_cursors_path = Some(PathBuf::from("/tmp/same.json"));
        assert!(colliding.validate().is_err());

        // 2. Spin up 2 live loopback WOT mirrors
        let m1 = WotMirrorServer::bind_in_memory("127.0.0.1:0".parse().unwrap()).unwrap();
        let m2 = WotMirrorServer::bind_in_memory("127.0.0.1:0".parse().unwrap()).unwrap();
        let m1_addr = m1.local_addr().to_string();
        let m2_addr = m2.local_addr().to_string();

        let seed_sk = sk(51);
        let seller_sk = sk(52);
        let seed_pk_hex = hex::encode(&seed_sk.compressed_pubkey());
        let seller_pk_hex = hex::encode(&seller_sk.compressed_pubkey());

        let card = WotArtifact::Card(
            IdentityCard::create_signed(
                &seller_sk,
                WotRole::Seller,
                "Desktop Mirror Shop".to_string(),
                Some("desktopshop.onion:80".to_string()),
                None,
                0,
                None,
                1_750_000_000,
            )
            .unwrap(),
        );
        let vouch = WotArtifact::Attestation(
            WotAttestation::create_signed(
                &seed_sk,
                seller_sk.compressed_pubkey(),
                WotRole::Seller,
                AttestationKind::Vouch { weight: 100 },
                1_750_000_010,
                [0u8; 32],
            )
            .unwrap(),
        );
        let c1 = WotMirrorClient::new(&m1_addr, None).unwrap();
        c1.submit_artifact(&card).unwrap();
        c1.submit_artifact(&vouch).unwrap();

        let mut rnd = [0u8; 6];
        fill_os_random(&mut rnd).unwrap();
        let tag = hex::encode(&rnd);
        let store_path = std::env::temp_dir().join(format!("mc_desk_wot_{}.json", tag));
        let cursors_path = std::env::temp_dir().join(format!("mc_desk_cur_{}.json", tag));
        let mock: SocketAddr = "127.0.0.1:1".parse().unwrap();

        let cfg1 = DesktopConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            proxy_addr: mock,
            shielded_addr: mock,
            sponsor_addr: mock,
            wot_store_path: Some(store_path.clone()),
            wot_cursors_path: Some(cursors_path.clone()),
            wot_mirrors: vec![m1_addr.clone(), m2_addr.clone(), m1_addr.clone()],
            ..DesktopConfig::default()
        };
        let mut srv1 = spawn_desktop_server(cfg1).unwrap();

        // Embedded UI includes mirror sync controls & health reports deduplicated mirror count
        let (st, html) = http_forward(srv1.listen_addr, "GET", "/", &[], None).unwrap();
        assert_eq!(st, 200);
        assert!(html.contains("btn-wot-mirror-sync"));
        assert!(html.contains("btn-wot-mirrors"));

        let (st, health) =
            http_forward(srv1.listen_addr, "GET", "/api/v1/health", &[], None).unwrap();
        assert_eq!(st, 200);
        assert!(health.contains("\"wot_mirrors\":{\"configured\":2"), "health: {}", health);

        // GET /api/v1/commerce/wot/mirrors lists both mirrors at cursor 0
        let (st, mir_before) = http_forward(
            srv1.listen_addr,
            "GET",
            "/api/v1/commerce/wot/mirrors",
            &[],
            None,
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(mir_before.contains("\"mirrors_count\":2"), "got: {}", mir_before);
        assert!(mir_before.contains("\"cursors_persisted\":true"), "got: {}", mir_before);

        // Add trusted seed
        let seed_body = format!(r#"{{"pubkey":"{}","weight":100}}"#, seed_pk_hex);
        let (st, _) = http_forward(
            srv1.listen_addr,
            "POST",
            "/api/v1/commerce/wot/seed",
            &[],
            Some(&seed_body),
        )
        .unwrap();
        assert_eq!(st, 200);

        // Sync across both mirrors (min_mirrors = 2) -> seller becomes TRUSTED
        let (st, sync1) = http_forward(
            srv1.listen_addr,
            "POST",
            "/api/v1/commerce/wot/mirror-sync",
            &[],
            Some(r#"{"min_mirrors":2}"#),
        )
        .unwrap();
        assert_eq!(st, 200, "sync1: {}", sync1);
        assert!(sync1.contains("\"healthy_mirrors\":2"), "sync1: {}", sync1);
        assert!(sync1.contains("\"total_accepted\":2"), "sync1: {}", sync1);

        let eval_body = format!(r#"{{"pubkey":"{}","role":"seller"}}"#, seller_pk_hex);
        let (st, ev1) = http_forward(
            srv1.listen_addr,
            "POST",
            "/api/v1/commerce/wot/evaluate",
            &[],
            Some(&eval_body),
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(ev1.contains("\"verdict\":\"TRUSTED\""), "ev1: {}", ev1);

        // Anti-censorship: m1 censors emergency revocation, ONLY m2 receives it!
        let revoke = WotArtifact::Attestation(
            WotAttestation::create_signed(
                &seed_sk,
                seller_sk.compressed_pubkey(),
                WotRole::Seller,
                AttestationKind::Revoke {
                    reason_hash: sha256(b"desktop-revoked"),
                },
                1_750_000_050,
                [0u8; 32],
            )
            .unwrap(),
        );
        WotMirrorClient::new(&m2_addr, None)
            .unwrap()
            .submit_artifact(&revoke)
            .unwrap();

        let (st, sync2) = http_forward(
            srv1.listen_addr,
            "POST",
            "/api/v1/commerce/wot/mirror-sync",
            &[],
            Some(r#"{"min_mirrors":2}"#),
        )
        .unwrap();
        assert_eq!(st, 200, "sync2: {}", sync2);
        assert!(sync2.contains("\"total_fetched\":1"), "sync2: {}", sync2);

        let (st, ev2) = http_forward(
            srv1.listen_addr,
            "POST",
            "/api/v1/commerce/wot/evaluate",
            &[],
            Some(&eval_body),
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(ev2.contains("\"verdict\":\"REVOKED\""), "ev2: {}", ev2);

        // Negative security checks: SSRF field injection, invalid min_mirrors, "0x" pubkey
        for bad_sync in [
            r#"{"mirrors":["127.0.0.1:9999"]}"#,
            r#"{"min_mirrors":0}"#,
            r#"{"min_mirrors":3}"#,
            r#"{"min_mirrors":"bad"}"#,
        ] {
            let (st, _) = http_forward(
                srv1.listen_addr,
                "POST",
                "/api/v1/commerce/wot/mirror-sync",
                &[],
                Some(bad_sync),
            )
            .unwrap();
            assert_eq!(st, 400, "expected 400 for {}", bad_sync);
        }
        let bad_0x_seed = format!(r#"{{"pubkey":"0x{}","weight":100}}"#, "aa".repeat(32));
        let (st, _) = http_forward(
            srv1.listen_addr,
            "POST",
            "/api/v1/commerce/wot/seed",
            &[],
            Some(&bad_0x_seed),
        )
        .unwrap();
        assert_eq!(st, 400);

        srv1.stop();

        // 3. Restart desktop server on same store + cursors -> REVOKED and persisted cursors survive!
        let cfg2 = DesktopConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            proxy_addr: mock,
            shielded_addr: mock,
            sponsor_addr: mock,
            wot_store_path: Some(store_path.clone()),
            wot_cursors_path: Some(cursors_path.clone()),
            wot_mirrors: vec![m1_addr.clone(), m2_addr.clone()],
            ..DesktopConfig::default()
        };
        let mut srv2 = spawn_desktop_server(cfg2).unwrap();
        let (st, ev_restarted) = http_forward(
            srv2.listen_addr,
            "POST",
            "/api/v1/commerce/wot/evaluate",
            &[],
            Some(&eval_body),
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(ev_restarted.contains("\"verdict\":\"REVOKED\""), "ev_restarted: {}", ev_restarted);

        let (st, mir_after) = http_forward(
            srv2.listen_addr,
            "GET",
            "/api/v1/commerce/wot/mirrors",
            &[],
            None,
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(
            mir_after.contains(&format!("{{\"mirror\":\"{}\",\"since\":2}}", m1_addr)),
            "mir_after: {}",
            mir_after
        );
        assert!(
            mir_after.contains(&format!("{{\"mirror\":\"{}\",\"since\":1}}", m2_addr)),
            "mir_after: {}",
            mir_after
        );
        srv2.stop();

        // 4. Server with no mirrors configured returns 400 on /mirror-sync
        let cfg3 = DesktopConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            proxy_addr: mock,
            shielded_addr: mock,
            sponsor_addr: mock,
            ..DesktopConfig::default()
        };
        let mut srv3 = spawn_desktop_server(cfg3).unwrap();
        let (st, _) = http_forward(
            srv3.listen_addr,
            "POST",
            "/api/v1/commerce/wot/mirror-sync",
            &[],
            Some("{}"),
        )
        .unwrap();
        assert_eq!(st, 400);
        srv3.stop();

        m1.shutdown();
        m2.shutdown();
        let _ = std::fs::remove_file(&store_path);
        let _ = std::fs::remove_file(&cursors_path);
    }

    #[test]
    fn validate_subaddress_body_accepts_valid_and_rejects_malformed() {
        assert_eq!(validate_subaddress_body("").unwrap(), r#"{"account":0}"#);
        assert_eq!(validate_subaddress_body("{}").unwrap(), r#"{"account":0}"#);
        assert_eq!(
            validate_subaddress_body(r#"{"account":2}"#).unwrap(),
            r#"{"account":2}"#
        );
        assert_eq!(
            validate_subaddress_body(r#"{"account":1,"index":7}"#).unwrap(),
            r#"{"account":1,"index":7}"#
        );
        assert_eq!(
            validate_subaddress_body(r#"{"index":0}"#).unwrap(),
            r#"{"account":0,"index":0}"#
        );

        for bad in [
            r#"{"bogus":1}"#,
            r#"{"account":4294967296}"#,
            r#"{"index":4294967296}"#,
            r#"{"account":-1}"#,
            r#"{"account":"0"}"#,
            r#"{"account":0,"account":1}"#,
            r#"{"index":1,"index":2}"#,
            r#"[]"#,
        ] {
            assert!(
                validate_subaddress_body(bad).is_err(),
                "expected error for {}",
                bad
            );
        }
    }

    #[test]
    fn desktop_shielded_subaddress_proxy_live_bridge() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let mock_wallet = TcpListener::bind("127.0.0.1:0").unwrap();
        let mock_addr = mock_wallet.local_addr().unwrap();
        let expected_token = "ab".repeat(32);
        let tok_bg = expected_token.clone();

        let wallet_thread = thread::spawn(move || {
            for _ in 0..2 {
                let (mut s, _) = mock_wallet.accept().unwrap();
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).unwrap();
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let auth_ok = req.contains(&format!("Authorization: Bearer {}", tok_bg));
                let body = if !auth_ok {
                    r#"{"error":"unauthorized"}"#.to_string()
                } else if req.starts_with("POST /wallet/subaddress ") {
                    assert!(req.contains(r#"{"account":3,"index":4}"#), "req: {req}");
                    r#"{"ok":true,"version":2,"account":3,"index":4,"address":"msc1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"}"#.to_string()
                } else if req.starts_with("GET /wallet/subaddresses ") {
                    r#"{"ok":true,"registered_lookahead":200,"issued_subaddresses":[{"account":3,"index":4,"address":"msc1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"}],"account_balances":{"3":{"1":250}},"total_balances":{"1":250}}"#.to_string()
                } else {
                    r#"{"error":"unexpected route"}"#.to_string()
                };
                let status = if auth_ok { "200 OK" } else { "401 Unauthorized" };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes());
            }
        });

        let cfg = DesktopConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            proxy_addr: mock_addr,
            shielded_addr: mock_addr,
            shielded_token_hex: Some(expected_token),
            sponsor_addr: mock_addr,
            ..DesktopConfig::default()
        };
        let mut srv = spawn_desktop_server(cfg).unwrap();

        // 1. Valid POST /api/v1/shielded/subaddress forwards normalized JSON + server-side Bearer token
        let (st, created) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/shielded/subaddress",
            &[],
            Some(r#"{"account":3,"index":4}"#),
        )
        .unwrap();
        assert_eq!(st, 200, "created: {}", created);
        assert!(created.contains(r#""version":2"#), "created: {}", created);
        assert!(created.contains(r#""account":3,"index":4"#), "created: {}", created);

        // 2. Valid GET /api/v1/shielded/subaddresses forwards server-side Bearer token
        let (st, listed) = http_forward(
            srv.listen_addr,
            "GET",
            "/api/v1/shielded/subaddresses",
            &[],
            None,
        )
        .unwrap();
        assert_eq!(st, 200, "listed: {}", listed);
        assert!(listed.contains(r#""registered_lookahead":200"#), "listed: {}", listed);
        assert!(listed.contains(r#""account_balances":{"3":{"1":250}}"#), "listed: {}", listed);

        // 3. Invalid POST /api/v1/shielded/subaddress rejected locally with 400 before hitting wallet
        let (st_bad, err_body) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/shielded/subaddress",
            &[],
            Some(r#"{"account":4294967296}"#),
        )
        .unwrap();
        assert_eq!(st_bad, 400, "err_body: {}", err_body);

        // 4. HTML and JS include the new subaddress UI controls without innerHTML
        let (st_html, html) = http_forward(srv.listen_addr, "GET", "/", &[], None).unwrap();
        assert_eq!(st_html, 200);
        assert!(html.contains("btn-sh-new-subaddr"));
        assert!(html.contains("btn-sh-list-subaddrs"));

        let (st_js, js) = http_forward(srv.listen_addr, "GET", "/app.js", &[], None).unwrap();
        assert_eq!(st_js, 200);
        assert!(js.contains("/api/v1/shielded/subaddress"));
        assert!(js.contains("/api/v1/shielded/subaddresses"));
        assert!(!js.contains("innerHTML"), "app.js must never use innerHTML");

        srv.stop();
        wallet_thread.join().unwrap();
    }

    #[test]
    fn wallet_backup_recovery_and_qsb_backup_guards() {
        let sh_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let sh_addr = sh_listener.local_addr().unwrap();
        thread::spawn(move || {
            for _ in 0..5 {
                if let Ok((mut s, _)) = sh_listener.accept() {
                    let mut buf = [0u8; 8192];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let body = if req.starts_with("GET /wallet/status") {
                        r#"{"persistent":false,"wallet_file":"","pool_addr":"127.0.0.1:18700","address":"msc1qtest","seed_fingerprint":"0123456789abcdef","owned_note_count":0}"#.to_string()
                    } else if req.starts_with("POST /wallet/backup") {
                        assert!(req.contains("\"confirm\":true"));
                        r#"{"ok":true,"format":"MCW1","filename":"mastercoin-shielded-0123456789abcdef.mcw","mcw_base64":"TUNXMWR1bW15","bytes":9,"sha256":"aaaa","seed_fingerprint":"0123456789abcdef","persistent":false}"#.to_string()
                    } else if req.starts_with("POST /wallet/export-seed") {
                        assert!(req.contains("\"confirm_reveal_secret\":true"));
                        r#"{"ok":true,"recovery_code":"mscseed1qqqq","seed_hex":"00","seed_fingerprint":"0123456789abcdef","persistent":false}"#.to_string()
                    } else if req.starts_with("POST /wallet/restore") {
                        assert!(req.contains("\"confirm_overwrite\":true"));
                        r#"{"ok":true,"address":"msc1qrestored","seed_fingerprint":"fedcba9876543210","persistent":false,"persisted_to_disk":false}"#.to_string()
                    } else {
                        "{}".to_string()
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes());
                }
            }
        });

        let qsb_backup_path = std::env::temp_dir()
            .join("qsb-backup.dat")
            .to_string_lossy()
            .into_owned();
        let qsb_backup_json = crate::ux::escape_json(&qsb_backup_path);
        let qsb_expected = qsb_backup_json.clone();

        let qsb_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let qsb_addr = qsb_listener.local_addr().unwrap();
        thread::spawn(move || {
            if let Ok((mut s, _)) = qsb_listener.accept() {
                let mut buf = [0u8; 8192];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                assert!(req.contains("backupwallet"));
                assert!(req.contains(&qsb_expected), "expected {qsb_expected} in {req}");
                let body = r#"{"result":null,"error":null}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes());
            }
        });

        let mut cfg = DesktopConfig::default();
        cfg.listen_addr = "127.0.0.1:0".parse().unwrap();
        cfg.shielded_addr = sh_addr;
        cfg.shielded_token_hex = Some("bb".repeat(32));
        cfg.qsb_rpc_addr = Some(qsb_addr);
        cfg.qsb_rpc_wallet = Some("qsb_signet".to_string());
        cfg.qsb_rpc_user = Some("u".to_string());
        cfg.qsb_rpc_pass = Some("p".to_string());
        let mut srv = spawn_desktop_server(cfg).unwrap();

        // 1. Shielded status
        let (st, s_body) =
            http_forward(srv.listen_addr, "GET", "/api/v1/shielded/status", &[], None).unwrap();
        assert_eq!(st, 200);
        assert!(s_body.contains("\"persistent\":false"));

        // 2. Shielded backup guards (no confirm / short passphrase rejected) + happy path
        for bad in [
            r#"{"passphrase":"longenoughpass"}"#,
            r#"{"passphrase":"short","confirm":true}"#,
        ] {
            let (st, _) = http_forward(
                srv.listen_addr,
                "POST",
                "/api/v1/shielded/backup",
                &[],
                Some(bad),
            )
            .unwrap();
            assert_eq!(st, 400, "expected 400 for {bad}");
        }
        let (st, b_body) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/shielded/backup",
            &[],
            Some(r#"{"passphrase":"longenoughpass","confirm":true}"#),
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(b_body.contains("\"format\":\"MCW1\""));

        // 3. Shielded export-seed guard + happy path
        let (st, _) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/shielded/export-seed",
            &[],
            Some("{}"),
        )
        .unwrap();
        assert_eq!(st, 400);
        let (st, e_body) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/shielded/export-seed",
            &[],
            Some(r#"{"confirm_reveal_secret":true}"#),
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(e_body.contains("mscseed1"));

        // 4. Shielded restore guards + happy paths (.mcw and recovery_code)
        for bad in [
            r#"{"recovery_code":"mscseed1qqqq"}"#,
            r#"{"mcw_base64":"TUNXMWR1bW15","confirm_overwrite":true}"#,
            r#"{"mcw_base64":"TUNXMWR1bW15","recovery_code":"mscseed1qqqq","passphrase":"p","confirm_overwrite":true}"#,
        ] {
            let (st, _) = http_forward(
                srv.listen_addr,
                "POST",
                "/api/v1/shielded/restore",
                &[],
                Some(bad),
            )
            .unwrap();
            assert_eq!(st, 400, "expected 400 for {bad}");
        }
        let (st, r1) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/shielded/restore",
            &[],
            Some(r#"{"mcw_base64":"TUNXMWR1bW15","passphrase":"longenoughpass","confirm_overwrite":true}"#),
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(r1.contains("msc1qrestored"));
        let (st, r2) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/shielded/restore",
            &[],
            Some(r#"{"recovery_code":"mscseed1qqqq","confirm_overwrite":true}"#),
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(r2.contains("msc1qrestored"));

        // 5. QSB backupwallet guards (no confirm / relative / traversal rejected) + happy path
        for bad in [
            r#"{"destination":"/tmp/qsb-backup.dat"}"#,
            r#"{"destination":"relative.dat","confirm":true}"#,
            r#"{"destination":"/tmp/../etc/passwd","confirm":true}"#,
        ] {
            let (st, _) = http_forward(
                srv.listen_addr,
                "POST",
                "/api/v1/qsb/backup",
                &[],
                Some(bad),
            )
            .unwrap();
            assert_eq!(st, 400, "expected 400 for {bad}");
        }
        let happy_qsb_req = format!(
            r#"{{"destination":"{}","confirm":true}}"#,
            qsb_backup_json
        );
        let (st, q_body) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/qsb/backup",
            &[],
            Some(&happy_qsb_req),
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(q_body.contains("\"ok\":true"));

        srv.stop();
    }

    #[test]
    fn test_desktop_network_scoped_shielded_address_validation() {
        let main_addr = "msc1qypzyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3";
        let signet_addr = "tmsc1qypzyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3";
        let regtest_addr = "rmsc1qypzyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3";

        assert!(is_shielded_unified_addr(main_addr));
        assert!(is_shielded_unified_addr(signet_addr));
        assert!(is_shielded_unified_addr(regtest_addr));
        assert!(!is_shielded_unified_addr("msc1:legacy"));

        // Matching network passes
        assert!(normalize_shielded_send_body_for_network(
            &format!(r#"{{"address":"{main_addr}","asset_id":1,"amount":100}}"#),
            "mainnet"
        )
        .is_ok());
        assert!(normalize_shielded_send_body_for_network(
            &format!(r#"{{"address":"{signet_addr}","asset_id":1,"amount":100}}"#),
            "signet"
        )
        .is_ok());
        assert!(normalize_shielded_send_body_for_network(
            &format!(r#"{{"address":"{signet_addr}","asset_id":1,"amount":100}}"#),
            "testnet"
        )
        .is_ok());
        assert!(normalize_shielded_send_body_for_network(
            &format!(r#"{{"address":"{regtest_addr}","asset_id":1,"amount":100}}"#),
            "regtest"
        )
        .is_ok());

        // Cross-network MUST be rejected
        assert!(normalize_shielded_send_body_for_network(
            &format!(r#"{{"address":"{main_addr}","asset_id":1,"amount":100}}"#),
            "signet"
        )
        .unwrap_err()
        .contains("network mismatch"));
        assert!(normalize_shielded_send_body_for_network(
            &format!(r#"{{"address":"{signet_addr}","asset_id":1,"amount":100}}"#),
            "mainnet"
        )
        .unwrap_err()
        .contains("network mismatch"));
        assert!(normalize_shielded_send_body_for_network(
            &format!(r#"{{"address":"{regtest_addr}","asset_id":1,"amount":100}}"#),
            "signet"
        )
        .unwrap_err()
        .contains("network mismatch"));
    }
}

