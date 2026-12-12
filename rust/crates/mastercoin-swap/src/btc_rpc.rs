//! Zero-dependency HTTP/1.1 JSON-RPC 2.0 client for `bitcoind` / `omnicored`
//! with optional RFC 1928 SOCKS5 proxy support (e.g. Tor `127.0.0.1:9050`).

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpStream};
use std::time::Duration;

use crate::swap_leg::SwapError;

/// Minimal RFC 4648 Base64 encoder for HTTP Basic Auth.
fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Connect to `target` (`host:port`) directly or through an RFC 1928 SOCKS5 proxy
/// (such as a local Tor daemon at `127.0.0.1:9050` for `.onion` or privacy-preserving RPC).
pub fn connect_tcp_or_socks5(
    target: &str,
    socks5_proxy: Option<&str>,
    timeout_ms: u64,
) -> Result<TcpStream, SwapError> {
    let timeout = Duration::from_millis(timeout_ms);
    let Some(proxy_addr) = socks5_proxy else {
        let stream = TcpStream::connect(target)
            .map_err(|e| SwapError::Rpc(format!("connect {target}: {e}")))?;
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));
        return Ok(stream);
    };

    let (host, port_str) = target
        .rsplit_once(':')
        .ok_or_else(|| SwapError::Rpc(format!("invalid host:port target '{target}'")))?;
    let port: u16 = port_str
        .parse()
        .map_err(|_| SwapError::Rpc(format!("invalid port in '{target}'")))?;

    let mut stream = TcpStream::connect(proxy_addr)
        .map_err(|e| SwapError::Rpc(format!("connect SOCKS5 {proxy_addr}: {e}")))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    // Greeting: VER=5, NMETHODS=1, METHOD=0x00 (NO AUTH)
    stream
        .write_all(&[0x05, 0x01, 0x00])
        .map_err(|e| SwapError::Rpc(format!("SOCKS5 greeting write: {e}")))?;
    let mut greet_resp = [0u8; 2];
    stream
        .read_exact(&mut greet_resp)
        .map_err(|e| SwapError::Rpc(format!("SOCKS5 greeting read: {e}")))?;
    if greet_resp != [0x05, 0x00] {
        return Err(SwapError::Rpc(format!(
            "SOCKS5 auth negotiation failed: {:?}",
            greet_resp
        )));
    }

    // CONNECT request: VER=5, CMD=1 (CONNECT), RSV=0, ATYP, DST.ADDR, DST.PORT
    let mut req = vec![0x05, 0x01, 0x00];
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        req.push(0x01); // IPv4
        req.extend_from_slice(&ip.octets());
    } else {
        let host_bytes = host.as_bytes();
        if host_bytes.len() > 255 {
            return Err(SwapError::Rpc("SOCKS5 hostname too long".to_string()));
        }
        req.push(0x03); // DOMAINNAME (required for Tor .onion)
        req.push(host_bytes.len() as u8);
        req.extend_from_slice(host_bytes);
    }
    req.extend_from_slice(&port.to_be_bytes());
    stream
        .write_all(&req)
        .map_err(|e| SwapError::Rpc(format!("SOCKS5 connect write: {e}")))?;

    let mut hdr = [0u8; 4];
    stream
        .read_exact(&mut hdr)
        .map_err(|e| SwapError::Rpc(format!("SOCKS5 connect read: {e}")))?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        return Err(SwapError::Rpc(format!(
            "SOCKS5 CONNECT rejected (rep=0x{:02x})",
            hdr[1]
        )));
    }
    // Consume BND.ADDR + BND.PORT
    match hdr[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            stream
                .read_exact(&mut skip)
                .map_err(|e| SwapError::Rpc(format!("SOCKS5 ipv4 tail read: {e}")))?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream
                .read_exact(&mut len)
                .map_err(|e| SwapError::Rpc(format!("SOCKS5 domain len read: {e}")))?;
            let mut skip = vec![0u8; (len[0] as usize) + 2];
            stream
                .read_exact(&mut skip)
                .map_err(|e| SwapError::Rpc(format!("SOCKS5 domain tail read: {e}")))?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            stream
                .read_exact(&mut skip)
                .map_err(|e| SwapError::Rpc(format!("SOCKS5 ipv6 tail read: {e}")))?;
        }
        other => {
            return Err(SwapError::Rpc(format!("SOCKS5 unknown atyp 0x{other:02x}")));
        }
    }
    Ok(stream)
}

/// Summary of an unspent output returned by `bitcoind` `gettxout`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BitcoinTxOutInfo {
    pub confirmations: u64,
    pub value_sats: u64,
    pub script_pubkey_hex: String,
}

/// Zero-dependency HTTP/1.1 JSON-RPC 2.0 client for `bitcoind` / `omnicored`.
#[derive(Clone, Debug)]
pub struct BitcoinRpcClient {
    /// Host and port, e.g. `"127.0.0.1:38332"` (Signet) or `"127.0.0.1:18443"` (Regtest).
    pub endpoint: String,
    pub basic_auth: Option<(String, String)>,
    pub socks5_proxy: Option<String>,
    pub timeout_ms: u64,
}

impl BitcoinRpcClient {
    pub fn new(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            basic_auth: None,
            socks5_proxy: None,
            timeout_ms: 10_000,
        }
    }

    pub fn with_basic_auth(mut self, user: impl Into<String>, pass: impl Into<String>) -> Self {
        self.basic_auth = Some((user.into(), pass.into()));
        self
    }

    pub fn with_socks5_proxy(mut self, proxy: impl Into<String>) -> Self {
        self.socks5_proxy = Some(proxy.into());
        self
    }

    pub fn call_raw(&self, method: &str, params_json: &str) -> Result<String, SwapError> {
        let body = format!(
            r#"{{"jsonrpc":"1.0","id":"mastercoin-swap","method":"{}","params":{}}}"#,
            method, params_json
        );
        let mut req = format!(
            "POST / HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
            self.endpoint,
            body.len()
        );
        if let Some((u, p)) = &self.basic_auth {
            let creds = base64_encode(format!("{u}:{p}").as_bytes());
            req.push_str(&format!("Authorization: Basic {creds}\r\n"));
        }
        req.push_str("\r\n");
        req.push_str(&body);

        let mut stream = connect_tcp_or_socks5(
            &self.endpoint,
            self.socks5_proxy.as_deref(),
            self.timeout_ms,
        )?;
        stream
            .write_all(req.as_bytes())
            .map_err(|e| SwapError::Rpc(format!("bitcoind write: {e}")))?;

        let mut resp = Vec::new();
        stream
            .read_to_end(&mut resp)
            .map_err(|e| SwapError::Rpc(format!("bitcoind read: {e}")))?;
        let resp_str = String::from_utf8(resp)
            .map_err(|e| SwapError::Rpc(format!("bitcoind non-utf8: {e}")))?;
        let (headers, resp_body) = resp_str
            .split_once("\r\n\r\n")
            .ok_or_else(|| SwapError::Rpc("malformed bitcoind HTTP response".to_string()))?;
        let status = headers.lines().next().unwrap_or("");
        if !status.contains(" 200 ") {
            return Err(SwapError::Rpc(format!("bitcoind HTTP error: {status}")));
        }
        if resp_body.contains(r#""error""#) && !resp_body.contains(r#""error":null"#) {
            return Err(SwapError::Rpc(format!("bitcoind RPC error: {resp_body}")));
        }
        Ok(resp_body.to_string())
    }

    pub fn get_block_count(&self) -> Result<u64, SwapError> {
        let resp = self.call_raw("getblockcount", "[]")?;
        extract_json_u64(&resp, "result")
            .ok_or_else(|| SwapError::Rpc(format!("missing result in getblockcount: {resp}")))
    }

    /// Query UTXO set (`gettxout <txid> <vout> true`). Returns `None` if spent or unknown.
    pub fn get_tx_out(&self, txid: &str, vout: u32) -> Result<Option<BitcoinTxOutInfo>, SwapError> {
        let params = format!(r#"["{}",{},true]"#, txid, vout);
        let resp = self.call_raw("gettxout", &params)?;
        if resp.contains(r#""result":null"#) {
            return Ok(None);
        }
        let confirmations = extract_json_u64(&resp, "confirmations").unwrap_or(0);
        let value_sats = extract_btc_as_sats(&resp, "value")
            .ok_or_else(|| SwapError::Rpc(format!("missing value in gettxout: {resp}")))?;
        let script_pubkey_hex = extract_json_string(&resp, "hex").unwrap_or_default();
        Ok(Some(BitcoinTxOutInfo {
            confirmations,
            value_sats,
            script_pubkey_hex,
        }))
    }

    /// Broadcast a signed raw transaction hex via `sendrawtransaction`, returning its txid.
    pub fn send_raw_transaction(&self, tx_hex: &str) -> Result<String, SwapError> {
        let params = format!(r#"["{}"]"#, tx_hex);
        let resp = self.call_raw("sendrawtransaction", &params)?;
        extract_json_string(&resp, "result")
            .ok_or_else(|| SwapError::Rpc(format!("missing txid in sendrawtransaction: {resp}")))
    }
}

fn extract_json_u64(json: &str, key: &str) -> Option<u64> {
    let needle = format!(r#""{}""#, key);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u64>().ok()
}

fn extract_json_string(json: &str, key: &str) -> Option<String> {
    let needle = format!(r#""{}""#, key);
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

/// Parse a decimal BTC JSON value (e.g. `0.00100000` or `1.5`) into exact satoshis without float rounding.
fn extract_btc_as_sats(json: &str, key: &str) -> Option<u64> {
    let needle = format!(r#""{}""#, key);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    let token: String = after
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    if token.is_empty() {
        return None;
    }
    let (whole_str, frac_str) = match token.split_once('.') {
        Some((w, f)) => (w, f),
        None => (token.as_str(), ""),
    };
    let whole: u64 = if whole_str.is_empty() {
        0
    } else {
        whole_str.parse().ok()?
    };
    let mut frac_padded = String::with_capacity(8);
    for ch in frac_str.chars().take(8) {
        frac_padded.push(ch);
    }
    while frac_padded.len() < 8 {
        frac_padded.push('0');
    }
    let frac: u64 = frac_padded.parse().ok()?;
    whole.checked_mul(100_000_000)?.checked_add(frac)
}
