//! Loopback-only HTTP/1.1 + Bitcoin JSON-RPC client helpers for `mastercoin-mcp`.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::time::Duration;

const CONNECT_TIMEOUT_SECS: u64 = 3;
const IO_TIMEOUT_SECS: u64 = 30;
const MAX_RESP_BYTES: usize = 2 * 1024 * 1024;

/// Returns true iff `addr` is strictly a loopback IP (`127.0.0.0/8` or `::1`).
pub fn is_loopback(addr: &SocketAddr) -> bool {
    match addr.ip() {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback(),
    }
}

pub fn tcp_reachable(addr: SocketAddr) -> bool {
    TcpStream::connect_timeout(&addr, Duration::from_millis(250)).is_ok()
}

pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(((input.len() + 2) / 3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(n & 63) as usize] as char } else { '=' });
    }
    out
}

pub fn http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> Result<(u16, String), String> {
    if !is_loopback(&addr) {
        return Err(format!("refusing non-loopback address {}", addr));
    }
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(CONNECT_TIMEOUT_SECS))
        .map_err(|e| format!("connect {}: {}", addr, e))?;
    let timeout = Duration::from_secs(IO_TIMEOUT_SECS);
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let payload = body.unwrap_or("");
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        payload.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(payload);

    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write {}: {}", addr, e))?;

    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = stream.read(&mut chunk).map_err(|e| format!("read {}: {}", addr, e))?;
        if n == 0 {
            break;
        }
        if raw.len() + n > MAX_RESP_BYTES {
            return Err("HTTP response exceeded 2 MiB safety cap".to_string());
        }
        raw.extend_from_slice(&chunk[..n]);
    }

    let text = String::from_utf8(raw).map_err(|e| format!("utf8: {}", e))?;
    let (hdr, resp_body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response".to_string())?;
    let status = hdr
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(502);
    Ok((status, resp_body.to_string()))
}

/// Calls a Bitcoin/Omni Core JSON-RPC 1.0 method over loopback HTTP.
pub fn call_omnicore_rpc(
    addr: SocketAddr,
    wallet: Option<&str>,
    rpc_auth_basic: Option<&str>,
    api_key: Option<&str>,
    method: &str,
    params_json: &str,
) -> Result<String, String> {
    let path = match wallet {
        Some(w) if !w.trim().is_empty() => {
            if !w.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.') {
                return Err("invalid wallet name characters".to_string());
            }
            format!("/wallet/{}", w)
        }
        _ => "/".to_string(),
    };
    let req_body = format!(
        "{{\"jsonrpc\":\"1.0\",\"id\":\"mcp\",\"method\":\"{}\",\"params\":{}}}",
        method, params_json
    );
    let mut headers: Vec<(&str, &str)> = Vec::new();
    let auth_header;
    if let Some(basic) = rpc_auth_basic {
        auth_header = format!("Basic {}", basic);
        headers.push(("Authorization", auth_header.as_str()));
    }
    if let Some(k) = api_key {
        headers.push(("X-API-Key", k));
    }
    let (status, resp_body) = http_request(addr, "POST", &path, &headers, Some(&req_body))?;
    if status >= 400 && resp_body.trim().is_empty() {
        return Err(format!("HTTP {} from {}", status, addr));
    }
    Ok(resp_body)
}
