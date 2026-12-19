//! Zero-dependency HTTP/1.1 Bitcoin Core JSON-RPC client for `mastercoin-indexer`.
//!
//! Uses `getblock(hash, 3)` (Core 23.0+, including Core 24.1 `omnicored` and unmodified
//! upstream `bitcoind`) so every transaction's raw hex AND `vin[0].prevout.scriptPubKey.hex`
//! arrive in a single RPC roundtrip per block.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use mastercoin_wire::{hex, Network, Transaction};

use crate::parse::{is_allowed_input_type, parse_class_c_tx, script_pubkey_to_address, ParsedOmniTx};

const MAX_RPC_RESPONSE_BYTES: usize = 32 * 1024 * 1024; // 32 MiB cap for full 4MB blocks in JSON

#[derive(Debug, Clone)]
pub struct BitcoinRpcClient {
    pub addr: SocketAddr,
    auth_header: String,
    timeout: Duration,
}

impl BitcoinRpcClient {
    pub fn new(addr: SocketAddr, rpc_user: &str, rpc_pass: &str) -> Self {
        let creds = format!("{}:{}", rpc_user, rpc_pass);
        let b64 = base64_encode(creds.as_bytes());
        Self {
            addr,
            auth_header: format!("Basic {}", b64),
            timeout: Duration::from_secs(30),
        }
    }

    pub fn call(&self, method: &str, params_json: &str) -> Result<String, String> {
        let body = format!(
            "{{\"jsonrpc\":\"1.0\",\"id\":\"mc-idx\",\"method\":\"{}\",\"params\":{}}}",
            method, params_json
        );
        let req = format!(
            "POST / HTTP/1.1\r\nHost: {}\r\nAuthorization: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            self.addr,
            self.auth_header,
            body.len(),
            body
        );
        let mut stream = TcpStream::connect_timeout(&self.addr, self.timeout)
            .map_err(|e| format!("RPC connect {} failed: {}", self.addr, e))?;
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));
        stream
            .write_all(req.as_bytes())
            .map_err(|e| format!("RPC write failed: {}", e))?;

        let mut raw = Vec::with_capacity(8192);
        let mut chunk = [0u8; 8192];
        loop {
            let n = stream
                .read(&mut chunk)
                .map_err(|e| format!("RPC read failed: {}", e))?;
            if n == 0 {
                break;
            }
            if raw.len() + n > MAX_RPC_RESPONSE_BYTES {
                return Err("RPC response exceeded 32 MiB cap".to_string());
            }
            raw.extend_from_slice(&chunk[..n]);
        }

        let header_end = find_subslice(&raw, b"\r\n\r\n")
            .ok_or_else(|| "malformed HTTP response from RPC".to_string())?;
        let header_str = std::str::from_utf8(&raw[..header_end])
            .map_err(|_| "non-UTF8 HTTP headers from RPC".to_string())?;
        let status_line = header_str.lines().next().unwrap_or("");
        let status_code: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let body_bytes = &raw[header_end + 4..];
        let is_chunked = header_str
            .to_ascii_lowercase()
            .contains("transfer-encoding: chunked");
        let assembled_bytes = if is_chunked {
            decode_chunked_bytes(body_bytes)?
        } else {
            body_bytes.to_vec()
        };
        let decoded_body = String::from_utf8(assembled_bytes)
            .map_err(|_| "non-UTF8 JSON body from RPC".to_string())?;

        if status_code != 200 {
            return Err(format!(
                "RPC {} returned HTTP {}: {}",
                method,
                status_code,
                decoded_body.trim()
            ));
        }
        if let Some(err_val) = extract_top_level_json_raw(&decoded_body, "error") {
            if !err_val.starts_with("null") {
                return Err(format!("RPC {} error: {}", method, decoded_body.trim()));
            }
        }
        Ok(decoded_body)
    }

    /// Forward a raw JSON-RPC request body to the upstream Bitcoin Core node and return
    /// `(http_status_code, decoded_json_body)` without re-encoding.
    pub fn forward_raw(&self, body: &[u8]) -> Result<(u16, String), String> {
        let header = format!(
            "POST / HTTP/1.1\r\nHost: {}\r\nAuthorization: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.addr,
            self.auth_header,
            body.len(),
        );
        let mut stream = TcpStream::connect_timeout(&self.addr, self.timeout)
            .map_err(|e| format!("RPC connect {} failed: {}", self.addr, e))?;
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));
        stream
            .write_all(header.as_bytes())
            .and_then(|_| stream.write_all(body))
            .map_err(|e| format!("RPC forward write failed: {}", e))?;

        let mut raw = Vec::with_capacity(4096);
        let mut chunk = [0u8; 8192];
        loop {
            let n = stream
                .read(&mut chunk)
                .map_err(|e| format!("RPC forward read failed: {}", e))?;
            if n == 0 {
                break;
            }
            if raw.len() + n > MAX_RPC_RESPONSE_BYTES {
                return Err("RPC response exceeded 32 MiB cap".to_string());
            }
            raw.extend_from_slice(&chunk[..n]);
        }

        let header_end = find_subslice(&raw, b"\r\n\r\n")
            .ok_or_else(|| "malformed HTTP response from upstream RPC".to_string())?;
        let header_str = std::str::from_utf8(&raw[..header_end])
            .map_err(|_| "non-UTF8 HTTP headers from upstream RPC".to_string())?;
        let status_line = header_str.lines().next().unwrap_or("");
        let status_code: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(502);
        let body_bytes = &raw[header_end + 4..];
        let is_chunked = header_str
            .to_ascii_lowercase()
            .contains("transfer-encoding: chunked");
        let assembled_bytes = if is_chunked {
            decode_chunked_bytes(body_bytes)?
        } else {
            body_bytes.to_vec()
        };
        let decoded_body = String::from_utf8(assembled_bytes)
            .map_err(|_| "non-UTF8 JSON body from upstream RPC".to_string())?;
        Ok((status_code, decoded_body))
    }

    pub fn get_block_count(&self) -> Result<u32, String> {
        let resp = self.call("getblockcount", "[]")?;
        let raw = extract_json_raw(&resp, "result").ok_or("missing result in getblockcount")?;
        let digits: String = raw.chars().take_while(|c| c.is_ascii_digit()).collect();
        digits
            .parse::<u32>()
            .map_err(|_| format!("invalid getblockcount result '{}'", digits))
    }

    pub fn get_block_hash(&self, height: u32) -> Result<String, String> {
        let resp = self.call("getblockhash", &format!("[{}]", height))?;
        extract_json_str(&resp, "result").ok_or_else(|| "missing result in getblockhash".to_string())
    }

    /// Fetch block `block_hash` at verbosity 3 (`prevout` included) and extract all
    /// Omni Class C transactions in block order.
    pub fn fetch_block_omni_txs(
        &self,
        block_hash: &str,
        network: Network,
        block_height: u32,
    ) -> Result<Vec<ParsedOmniTx>, String> {
        let (_prev, txs) = self.fetch_block_omni_txs_with_prev(block_hash, network, block_height)?;
        Ok(txs)
    }

    /// Fetch block `block_hash` at verbosity 3 and return `(previousblockhash, txs)` so
    /// callers can verify strict parent-hash continuity before connecting the block.
    pub fn fetch_block_omni_txs_with_prev(
        &self,
        block_hash: &str,
        network: Network,
        block_height: u32,
    ) -> Result<(Option<String>, Vec<ParsedOmniTx>), String> {
        let (prev, _time, txs) =
            self.fetch_block_omni_txs_with_meta(block_hash, network, block_height)?;
        Ok((prev, txs))
    }

    /// Fetch block `block_hash` at verbosity 3 and return `(previousblockhash, block_time, txs)`.
    pub fn fetch_block_omni_txs_with_meta(
        &self,
        block_hash: &str,
        network: Network,
        block_height: u32,
    ) -> Result<(Option<String>, u64, Vec<ParsedOmniTx>), String> {
        let resp = self.call("getblock", &format!("[\"{}\",3]", block_hash))?;
        let res_obj = extract_top_level_json_raw(&resp, "result")
            .ok_or("missing result object in getblock response")?;
        let prev = extract_top_level_json_str(res_obj, "previousblockhash");
        let raw_time = extract_top_level_json_raw(res_obj, "time")
            .ok_or("missing 'time' field in getblock response")?;
        let token_end = raw_time
            .find(|c: char| matches!(c, ',' | '}' | ']' | ' ' | '\t' | '\r' | '\n'))
            .unwrap_or(raw_time.len());
        let time_token = &raw_time[..token_end];
        if time_token.is_empty() || !time_token.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("malformed block 'time' scalar '{}'", time_token));
        }
        let block_time = time_token
            .parse::<u64>()
            .map_err(|_| format!("block 'time' integer overflow '{}'", time_token))?;
        if block_time == 0 {
            return Err("block 'time' must be non-zero".to_string());
        }
        let txs = parse_getblock_v3_omni_txs(&resp, network, block_height)?;
        Ok((prev, block_time, txs))
    }

    /// Query `omnicored`'s `omni_getbalance(address, property_id)` for differential verification.
    pub fn omni_get_balance(&self, address: &str, property_id: u32) -> Result<(String, String), String> {
        let (bal, res, _frz) = self.omni_get_balance_full(address, property_id)?;
        Ok((bal, res))
    }

    /// Query `omnicored`'s `omni_getbalance(address, property_id)` returning `(balance, reserved, frozen)`.
    pub fn omni_get_balance_full(
        &self,
        address: &str,
        property_id: u32,
    ) -> Result<(String, String, String), String> {
        let resp = self.call(
            "omni_getbalance",
            &format!("[\"{}\",{}]", address, property_id),
        )?;
        let res_obj = extract_top_level_json_raw(&resp, "result")
            .ok_or("missing result in omni_getbalance")?;
        let bal = extract_top_level_json_str(res_obj, "balance")
            .ok_or("missing balance in omni_getbalance")?;
        let reserved =
            extract_top_level_json_str(res_obj, "reserved").unwrap_or_else(|| "0".to_string());
        let frozen =
            extract_top_level_json_str(res_obj, "frozen").unwrap_or_else(|| "0".to_string());
        Ok((bal, reserved, frozen))
    }

    /// Query `omnicored`'s `omni_getallbalancesforid(property_id)` for bidirectional parity verification.
    pub fn omni_get_all_balances_for_id(
        &self,
        property_id: u32,
    ) -> Result<Vec<(String, String, String)>, String> {
        let resp = self.call("omni_getallbalancesforid", &format!("[{}]", property_id))?;
        let arr_rest = extract_top_level_json_raw(&resp, "result")
            .ok_or("missing result in omni_getallbalancesforid")?
            .strip_prefix('[')
            .ok_or("omni_getallbalancesforid result is not an array")?;
        let mut out = Vec::new();
        for obj in iter_json_array_objects(arr_rest)? {
            let addr = extract_top_level_json_str(obj, "address")
                .ok_or("missing address in omni_getallbalancesforid")?;
            let bal = extract_top_level_json_str(obj, "balance")
                .ok_or("missing balance in omni_getallbalancesforid")?;
            let res =
                extract_top_level_json_str(obj, "reserved").unwrap_or_else(|| "0".to_string());
            out.push((addr, bal, res));
        }
        Ok(out)
    }
}

/// Parse a Bitcoin Core `getblock(hash, 3)` JSON response into `Vec<ParsedOmniTx>`
/// for the block at `block_height` (used for the allow-list gates in
/// [`parse_class_c_tx`]).
pub fn parse_getblock_v3_omni_txs(
    block_json: &str,
    network: Network,
    block_height: u32,
) -> Result<Vec<ParsedOmniTx>, String> {
    let tx_arr_rest = extract_json_raw(block_json, "tx")
        .ok_or("missing tx array in getblock response")?
        .strip_prefix('[')
        .ok_or("tx field is not a JSON array")?;

    let mut out = Vec::new();
    for tx_obj in iter_json_array_objects(tx_arr_rest)? {
        // Skip coinbase transactions
        let vin_rest =
            match extract_top_level_json_raw(tx_obj, "vin").and_then(|r| r.strip_prefix('[')) {
                Some(r) => r,
                None => continue,
            };
        let vin_objs = iter_json_array_objects(vin_rest)?;
        let Some(vin0) = vin_objs.first() else {
            continue;
        };
        if extract_top_level_json_raw(vin0, "coinbase").is_some() {
            continue;
        }
        let Some(tx_hex) = extract_top_level_json_str(tx_obj, "hex") else {
            continue;
        };
        let raw_tx = hex::decode(&tx_hex).map_err(|e| format!("invalid tx hex: {}", e))?;
        let tx = Transaction::deserialize(&raw_tx)
            .map_err(|e| format!("Transaction::deserialize failed: {}", e))?;

        // Fast skip if tx carries no Omni Class C payload before resolving sender prevout
        if mastercoin_wire::script::extract_tx_omni_class_c_payload(&tx).is_none() {
            continue;
        }

        let prevout_obj = extract_top_level_json_raw(vin0, "prevout")
            .ok_or("missing vin[0].prevout (requires bitcoind/omnicored verbosity=3)")?;
        let spk_obj = extract_top_level_json_raw(prevout_obj, "scriptPubKey")
            .ok_or("missing vin[0].prevout.scriptPubKey")?;
        let spk_hex = extract_top_level_json_str(spk_obj, "hex")
            .ok_or("missing vin[0].prevout.scriptPubKey.hex")?;
        let spk_bytes =
            hex::decode(&spk_hex).map_err(|e| format!("invalid prevout spk hex: {}", e))?;
        let Some(sender_addr) = script_pubkey_to_address(&spk_bytes, network) else {
            continue;
        };
        // F-3: omnicore.cpp -109 — a vin[0] prevout type not allowed at this
        // height means this is not an Omni transaction at all.
        if !is_allowed_input_type(&sender_addr.kind, network, block_height) {
            continue;
        }

        // Malformed or truncated `"omni"` OP_RETURN payloads are non-fatal (skip like omnicored)
        // so an arbitrary on-chain OP_RETURN can never halt block synchronization.
        if let Ok(Some(parsed)) = parse_class_c_tx(&tx, sender_addr.encode(), network, block_height) {
            out.push(parsed);
        }
    }
    Ok(out)
}

fn iter_json_array_objects<'a>(arr_after_bracket: &'a str) -> Result<Vec<&'a str>, String> {
    let mut objs = Vec::new();
    let mut in_str = false;
    let mut escape = false;
    let mut depth: usize = 0;
    let mut start: Option<usize> = None;

    for (idx, ch) in arr_after_bracket.char_indices() {
        if in_str {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '{' => {
                if depth == 0 {
                    start = Some(idx);
                }
                depth += 1;
            }
            '}' => {
                if depth == 0 {
                    return Err("malformed JSON object in array".to_string());
                }
                depth -= 1;
                if depth == 0 {
                    if let Some(s) = start.take() {
                        objs.push(&arr_after_bracket[s..=idx]);
                    }
                }
            }
            ']' if depth == 0 => return Ok(objs),
            _ => {}
        }
    }
    Err("unterminated JSON array".to_string())
}

fn extract_json_raw<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{}\"", key);
    let mut search_from = 0usize;
    while let Some(rel) = json[search_from..].find(&needle) {
        let abs = search_from + rel;
        let after = &json[abs + needle.len()..];
        let trimmed = after.trim_start();
        if let Some(rest) = trimmed.strip_prefix(':') {
            return Some(rest.trim_start());
        }
        search_from = abs + needle.len();
    }
    None
}

fn extract_json_str(json: &str, key: &str) -> Option<String> {
    let rest = extract_json_raw(json, key)?;
    parse_json_str_prefix(rest)
}

fn parse_json_str_prefix(rest: &str) -> Option<String> {
    let rest = rest.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => {
                if let Some(esc) = chars.next() {
                    out.push(esc);
                }
            }
            other => out.push(other),
        }
    }
    None
}

/// Extract the value slice for `key` ONLY at the top level (depth 1) of a JSON object `{...}`,
/// avoiding accidental matches against nested fields with the same key (e.g. `vin[].scriptSig.hex`
/// vs top-level `tx.hex`).
pub(crate) fn extract_top_level_json_raw<'a>(obj: &'a str, key: &str) -> Option<&'a str> {
    let mut depth: usize = 0;
    let mut in_str = false;
    let mut escape = false;
    let mut str_start: Option<usize> = None;

    for (idx, ch) in obj.char_indices() {
        if in_str {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_str = false;
                if depth == 1 {
                    if let Some(start) = str_start.take() {
                        let candidate = &obj[start..idx];
                        if candidate == key {
                            let after = obj[idx + 1..].trim_start();
                            if let Some(rest) = after.strip_prefix(':') {
                                return Some(rest.trim_start());
                            }
                        }
                    }
                } else {
                    str_start = None;
                }
            }
            continue;
        }
        match ch {
            '"' => {
                in_str = true;
                if depth == 1 {
                    str_start = Some(idx + 1);
                }
            }
            '{' | '[' => depth += 1,
            '}' | ']' => {
                if depth == 0 {
                    break;
                }
                depth -= 1;
                if depth == 0 {
                    break;
                }
            }
            _ => {}
        }
    }
    None
}

pub(crate) fn extract_top_level_json_str(obj: &str, key: &str) -> Option<String> {
    let rest = extract_top_level_json_raw(obj, key)?;
    parse_json_str_prefix(rest)
}

pub(crate) fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Decode an HTTP/1.1 `Transfer-Encoding: chunked` body on raw bytes (RFC 9112 §7.1),
/// stripping optional `;ext=val` chunk extensions and preserving multi-byte UTF-8 sequences
/// split across chunk boundaries.
pub fn decode_chunked_bytes(body: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut rest = body;
    loop {
        let Some(crlf) = find_subslice(rest, b"\r\n") else {
            return Err("unterminated chunked size line".to_string());
        };
        let size_line = std::str::from_utf8(&rest[..crlf])
            .map_err(|_| "non-UTF8 chunk size line".to_string())?;
        let hex_size = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(hex_size, 16)
            .map_err(|_| format!("invalid chunked encoding size '{}'", hex_size))?;
        let after = &rest[crlf + 2..];
        if size == 0 {
            break;
        }
        let Some(need) = size.checked_add(2) else {
            return Err("chunked size overflow".to_string());
        };
        if after.len() < need || &after[size..need] != b"\r\n" {
            return Err("truncated or malformed chunked response".to_string());
        }
        out.extend_from_slice(&after[..size]);
        rest = &after[need..];
    }
    Ok(out)
}

pub(crate) fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(((input.len() + 2) / 3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}
