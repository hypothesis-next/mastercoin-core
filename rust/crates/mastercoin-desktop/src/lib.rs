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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

pub mod supervisor;
pub mod ux;
use crate::ux::{
    audit_qsb_wizard_bundle, compute_estimate, extract_json_str, parse_contact_json,
    parse_estimate_json, ContactBook,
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
    pub proxy_addr: SocketAddr,
    pub proxy_api_key: Option<String>,
    pub shielded_addr: SocketAddr,
    pub shielded_token_hex: Option<String>,
    pub sponsor_addr: SocketAddr,
}

impl Default for DesktopConfig {
    fn default() -> Self {
        Self {
            listen_addr: "127.0.0.1:8080".parse().unwrap(),
            proxy_addr: "127.0.0.1:8338".parse().unwrap(),
            proxy_api_key: None,
            shielded_addr: "127.0.0.1:18710".parse().unwrap(),
            shielded_token_hex: None,
            sponsor_addr: "127.0.0.1:8090".parse().unwrap(),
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
        Ok(())
    }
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

    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_bg = Arc::clone(&shutdown);
    let shared_cfg = Arc::new(cfg);
    let shared_contacts = Arc::new(ContactBook::new());

    let handle = thread::spawn(move || {
        while !shutdown_bg.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _peer)) => {
                    if shutdown_bg.load(Ordering::SeqCst) {
                        break;
                    }
                    let cfg_conn = Arc::clone(&shared_cfg);
                    let contacts_conn = Arc::clone(&shared_contacts);
                    thread::spawn(move || {
                        let _ = handle_connection(stream, &cfg_conn, &contacts_conn);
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

        // L1 Mastercoin read-only proxy bridge
        ("POST", "/api/v1/l1/rpc") => handle_l1_rpc(&mut stream, cfg, body),

        // Phase 4 Shielded Wallet daemon bridge (token kept server-side)
        ("GET", "/api/v1/shielded/address") => {
            proxy_shielded(&mut stream, cfg, "GET", "/wallet/address", None)
        }
        ("GET", "/api/v1/shielded/balance") => {
            proxy_shielded(&mut stream, cfg, "GET", "/wallet/balance", None)
        }
        ("POST", "/api/v1/shielded/sync") => {
            proxy_shielded(&mut stream, cfg, "POST", "/wallet/sync", Some("{}"))
        }
        ("POST", "/api/v1/shielded/send") => {
            proxy_shielded(&mut stream, cfg, "POST", "/wallet/send", Some(body))
        }
        ("GET", "/api/v1/shielded/audit-key") => {
            proxy_shielded(&mut stream, cfg, "GET", "/wallet/audit-key", None)
        }

        // Commerce & Gasless Sponsor daemon bridge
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
        ("POST", "/api/v1/commerce/escrow-draft") => {
            proxy_sponsor(&mut stream, cfg, "POST", "/api/v1/escrow/draft", Some(body))
        }
        _ => write_json_error(&mut stream, 404, "not found"),
    }
}

fn handle_health(stream: &mut TcpStream, cfg: &DesktopConfig) -> Result<(), String> {
    let proxy_up = probe_tcp(cfg.proxy_addr);
    let shielded_up = probe_tcp(cfg.shielded_addr);
    let sponsor_up = probe_tcp(cfg.sponsor_addr);

    let json = format!(
        concat!(
            "{{\"ok\":true,\"desktop_version\":\"0.1.0\",",
            "\"services\":{{",
            "\"proxy\":{{\"addr\":\"{}\",\"reachable\":{}}},",
            "\"shielded_wallet\":{{\"addr\":\"{}\",\"reachable\":{},\"token_configured\":{}}},",
            "\"sponsor\":{{\"addr\":\"{}\",\"reachable\":{}}}",
            "}}}}"
        ),
        cfg.proxy_addr,
        proxy_up,
        cfg.shielded_addr,
        shielded_up,
        cfg.shielded_token_hex.is_some(),
        cfg.sponsor_addr,
        sponsor_up,
    );
    write_http(stream, 200, "application/json", json.as_bytes())
}

fn handle_l1_rpc(stream: &mut TcpStream, cfg: &DesktopConfig, body: &str) -> Result<(), String> {
    // Allowlist read-only Omni/Bitcoin info methods from the desktop shell.
    const ALLOWED: &[&str] = &[
        "omni_getinfo",
        "omni_getproperty",
        "omni_listproperties",
        "omni_getallbalancesforaddress",
        "omni_gettransaction",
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
    let escaped = msg
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n");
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

/// Zero-dependency top-level JSON object string extractor (rejects substring spoofing in params/id).
fn extract_top_level_json_string(json: &str, target_key: &str) -> Option<String> {
    let bytes = json.as_bytes();
    let mut i = 0usize;
    let skip_ws = |idx: &mut usize| {
        while *idx < bytes.len() && bytes[*idx].is_ascii_whitespace() {
            *idx += 1;
        }
    };
    let parse_str = |idx: &mut usize| -> Option<String> {
        if *idx >= bytes.len() || bytes[*idx] != b'"' {
            return None;
        }
        *idx += 1;
        let mut out = String::new();
        while *idx < bytes.len() {
            let b = bytes[*idx];
            *idx += 1;
            if b == b'"' {
                return Some(out);
            }
            if b == b'\\' {
                if *idx >= bytes.len() {
                    return None;
                }
                let esc = bytes[*idx];
                *idx += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    _ => return None,
                }
            } else {
                out.push(b as char);
            }
        }
        None
    };

    skip_ws(&mut i);
    if i >= bytes.len() || bytes[i] != b'{' {
        return None;
    }
    i += 1;
    let mut found: Option<String> = None;

    loop {
        skip_ws(&mut i);
        if i >= bytes.len() {
            return None;
        }
        if bytes[i] == b'}' {
            return found;
        }
        let key = parse_str(&mut i)?;
        skip_ws(&mut i);
        if i >= bytes.len() || bytes[i] != b':' {
            return None;
        }
        i += 1;
        skip_ws(&mut i);
        if i >= bytes.len() {
            return None;
        }
        if key == target_key {
            // Reject duplicate method keys for safety.
            if found.is_some() {
                return None;
            }
            found = Some(parse_str(&mut i)?);
        } else {
            // Skip arbitrary JSON value (string, nested object/array, or primitive).
            match bytes[i] {
                b'"' => {
                    let _ = parse_str(&mut i)?;
                }
                b'{' | b'[' => {
                    let mut depth = 0usize;
                    while i < bytes.len() {
                        match bytes[i] {
                            b'"' => {
                                let _ = parse_str(&mut i)?;
                                continue;
                            }
                            b'{' | b'[' => depth += 1,
                            b'}' | b']' => {
                                depth -= 1;
                                if depth == 0 {
                                    i += 1;
                                    break;
                                }
                            }
                            _ => {}
                        }
                        i += 1;
                    }
                    if depth != 0 {
                        return None;
                    }
                }
                _ => {
                    while i < bytes.len()
                        && bytes[i] != b','
                        && bytes[i] != b'}'
                        && !bytes[i].is_ascii_whitespace()
                    {
                        i += 1;
                    }
                }
            }
        }
        skip_ws(&mut i);
        if i >= bytes.len() {
            return None;
        }
        if bytes[i] == b',' {
            i += 1;
            continue;
        }
        if bytes[i] == b'}' {
            return found;
        }
        return None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spawn_mock_http(expected_auth: Option<&'static str>, resp_body: &'static str) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            for _ in 0..4 {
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
        };
        let mut srv = spawn_desktop_server(cfg).unwrap();

        // 1. Embedded UI assets
        let (st, html) = http_forward(srv.listen_addr, "GET", "/", &[], None).unwrap();
        assert_eq!(st, 200);
        assert!(html.contains("Mastercoin Desktop"));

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

        // 5. L1 read-only allowlist blocks wallet RPCs, allows omni_getinfo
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

        let (st, ok_rpc) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/l1/rpc",
            &[],
            Some(r#"{"jsonrpc":"1.0","id":1,"method":"omni_getinfo","params":[]}"#),
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(ok_rpc.contains("0.12.0.1"));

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
}
