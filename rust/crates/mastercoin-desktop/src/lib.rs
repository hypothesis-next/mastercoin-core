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

    let handle = thread::spawn(move || {
        while !shutdown_bg.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _peer)) => {
                    if shutdown_bg.load(Ordering::SeqCst) {
                        break;
                    }
                    let cfg_conn = Arc::clone(&shared_cfg);
                    thread::spawn(move || {
                        let _ = handle_connection(stream, &cfg_conn);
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

fn handle_connection(mut stream: TcpStream, cfg: &DesktopConfig) -> Result<(), String> {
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

    let (method, target, content_length) = {
        let header_str = std::str::from_utf8(&buf[..header_end])
            .map_err(|_| "non-UTF8 HTTP headers".to_string())?;
        let mut lines = header_str.lines();
        let req_line = lines.next().ok_or("empty request")?;
        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap_or("").to_string();
        let target = parts.next().unwrap_or("/").to_string();

        let mut content_length = 0usize;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("content-length") {
                    content_length = v.trim().parse::<usize>().unwrap_or(0);
                }
            }
        }
        (method, target, content_length)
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
    let allowed = ALLOWED
        .iter()
        .any(|m| body.contains(&format!("\"{}\"", m)));
    if !allowed {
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

        srv.stop();
    }
}
