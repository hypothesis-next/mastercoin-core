//! Upstream HTTP/1.1 JSON-RPC client for `omnicored` with strict deadline,
//! response-size cap, and zero retries on broadcast.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

const BASE64_TABLE: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(((input.len() + 2) / 3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(BASE64_TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(BASE64_TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(BASE64_TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(BASE64_TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[derive(Debug)]
pub struct UpstreamResponse {
    pub status_code: u16,
    pub body: Vec<u8>,
}

/// Forward a single JSON-RPC POST request to `backend_addr` with Basic Auth,
/// strict deadline, and strict response body size cap. Never retries.
pub fn forward_rpc_once(
    backend_addr: SocketAddr,
    rpc_auth_user_pass: &str,
    body: &[u8],
    deadline: Duration,
    max_response_bytes: usize,
) -> Result<UpstreamResponse, String> {
    let mut stream = TcpStream::connect_timeout(&backend_addr, deadline)
        .map_err(|e| format!("backend connect failed: {}", e))?;
    let _ = stream.set_read_timeout(Some(deadline));
    let _ = stream.set_write_timeout(Some(deadline));

    let auth_b64 = base64_encode(rpc_auth_user_pass.as_bytes());
    let req_head = format!(
        "POST / HTTP/1.1\r\nHost: {}\r\nAuthorization: Basic {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        backend_addr,
        auth_b64,
        body.len()
    );
    let mut full_req = Vec::with_capacity(req_head.len() + body.len());
    full_req.extend_from_slice(req_head.as_bytes());
    full_req.extend_from_slice(body);
    stream
        .write_all(&full_req)
        .and_then(|_| stream.flush())
        .map_err(|e| format!("backend write failed: {}", e))?;

    let t0 = std::time::Instant::now();
    // Allow chunk-header framing slack while decode_chunked / body check enforces exact max_response_bytes
    let hard_cap = max_response_bytes
        .saturating_add(max_response_bytes / 16)
        .saturating_add(32_768);
    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        if t0.elapsed() > deadline {
            return Err("backend read exceeded wall-clock deadline".to_string());
        }
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if raw.len().saturating_add(n) > hard_cap {
                    return Err("backend response exceeded response_bytes cap".to_string());
                }
                raw.extend_from_slice(&buf[..n]);
            }
            Err(e) => return Err(format!("backend read failed: {}", e)),
        }
    }

    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "malformed backend HTTP response".to_string())?;
    let head_str = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| "non-UTF8 backend HTTP headers".to_string())?;
    let mut lines = head_str.lines();
    let status_line = lines.next().ok_or("empty backend status line")?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("invalid backend status line '{}'", status_line))?;

    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
        }
    }

    let body_raw = &raw[header_end + 4..];
    let body = if is_chunked {
        decode_chunked(body_raw, max_response_bytes)?
    } else {
        if body_raw.len() > max_response_bytes {
            return Err("backend response body exceeded response_bytes cap".to_string());
        }
        body_raw.to_vec()
    };

    Ok(UpstreamResponse { status_code, body })
}

fn decode_chunked(data: &[u8], max_bytes: usize) -> Result<Vec<u8>, String> {
    let mut pos = 0;
    let mut out = Vec::new();
    loop {
        let crlf = data[pos..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or("malformed chunked size line")?;
        let size_str = std::str::from_utf8(&data[pos..pos + crlf])
            .map_err(|_| "invalid chunked size utf8")?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len =
            usize::from_str_radix(size_str, 16).map_err(|_| "invalid chunked hex length")?;
        pos += crlf + 2;
        if chunk_len == 0 {
            break;
        }
        if out.len().saturating_add(chunk_len) > max_bytes {
            return Err("chunked backend response exceeded response_bytes cap".to_string());
        }
        if pos.saturating_add(chunk_len).saturating_add(2) > data.len() {
            return Err("truncated chunked body".to_string());
        }
        if &data[pos + chunk_len..pos + chunk_len + 2] != b"\r\n" {
            return Err("missing CRLF after chunk payload".to_string());
        }
        out.extend_from_slice(&data[pos..pos + chunk_len]);
        pos += chunk_len + 2;
    }
    Ok(out)
}

/// Quick TCP reachability check for `/readyz`.
pub fn probe_backend_tcp(backend_addr: SocketAddr, timeout: Duration) -> bool {
    TcpStream::connect_timeout(&backend_addr, timeout).is_ok()
}
