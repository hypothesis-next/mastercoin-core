//! Standalone `std`-only HTTP/1.1 + JSON-RPC server for `mastercoin-indexer serve`.
//!
//! Serves read-only `omni_*` JSON-RPC methods directly from the deterministic in-memory
//! `OmniState`, optionally forwards allowlisted Bitcoin L1 RPCs to upstream `bitcoind`
//! using strictly re-serialized canonical JSON-RPC bodies, and provides `GET /healthz`
//! for readiness probes.

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use crate::rpc::{
    base64_encode, extract_top_level_json_raw, extract_top_level_json_str, find_subslice,
    BitcoinRpcClient,
};
use crate::state::{OmniState, PropertyInfo, ReorgSafeIndexer};

const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 1024 * 1024; // 1 MiB
const MAX_CONCURRENT_CONNS: usize = 64;
const TOTAL_REQUEST_DEADLINE: Duration = Duration::from_secs(15);

/// Bitcoin L1 RPC methods allowed to pass through to upstream `bitcoind` so
/// `mastercoin-proxy` / `mastercoin-sponsor` can target `mastercoin-indexer serve`
/// as a single unified backend without `omnicored`.
const FORWARD_ALLOWLIST: &[&str] = &[
    "getblockcount",
    "getblockchaininfo",
    "getblockhash",
    "getblock",
    "getrawtransaction",
    "sendrawtransaction",
    "testmempoolaccept",
    "estimatesmartfee",
    "getmempoolinfo",
];

#[derive(Clone)]
pub struct ServerConfig {
    pub listen: SocketAddr,
    pub expected_auth: Option<String>,
    pub upstream: Option<BitcoinRpcClient>,
}

impl ServerConfig {
    pub fn new(
        listen: SocketAddr,
        serve_user: Option<&str>,
        serve_pass: Option<&str>,
        upstream: Option<BitcoinRpcClient>,
    ) -> Result<Self, String> {
        let expected_auth = match (serve_user, serve_pass) {
            (None, None) => None,
            (Some(u), Some(p)) => {
                if u.is_empty() {
                    return Err("--serve-user must not be empty".to_string());
                }
                if u.contains(':') {
                    return Err("--serve-user must not contain ':'".to_string());
                }
                if p.is_empty() {
                    return Err("--serve-pass must not be empty".to_string());
                }
                let creds = format!("{}:{}", u, p);
                Some(format!("Basic {}", base64_encode(creds.as_bytes())))
            }
            _ => {
                return Err("--serve-user and --serve-pass must both be provided together".to_string());
            }
        };
        Ok(Self {
            listen,
            expected_auth,
            upstream,
        })
    }
}

/// RAII guard guaranteeing `active_conns` is decremented even if a handler panics.
struct ConnGuard(Arc<AtomicUsize>);

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Synchronize `indexer` to `client`'s current tip, automatically rolling back via
/// `rollback_to_before` if a chain reorg is detected and verifying parent-hash continuity
/// before connecting every block. Returns the number of newly connected blocks.
pub fn sync_indexer_once(
    shared: &Arc<RwLock<ReorgSafeIndexer>>,
    client: &BitcoinRpcClient,
) -> Result<u32, String> {
    let live_tip = client.get_block_count()?;
    let network = {
        let guard = shared.read().map_err(|_| "indexer lock poisoned")?;
        guard.state.network
    };

    // Detect and unwind any reorg before connecting new blocks
    loop {
        let (tip_h, tip_hash) = {
            let guard = shared.read().map_err(|_| "indexer lock poisoned")?;
            (guard.state.tip_height, guard.state.tip_hash.clone())
        };
        if tip_h == 0 || tip_hash.is_empty() {
            break;
        }
        let needs_rollback = if tip_h > live_tip {
            true
        } else {
            let live_hash = client.get_block_hash(tip_h)?;
            live_hash != tip_hash
        };
        if !needs_rollback {
            break;
        }
        let mut guard = shared.write().map_err(|_| "indexer lock poisoned")?;
        if guard.state.tip_height == tip_h && guard.state.tip_hash == tip_hash {
            guard.rollback_to_before(tip_h)?;
        }
    }

    let start_h = {
        let guard = shared.read().map_err(|_| "indexer lock poisoned")?;
        guard
            .state
            .tip_height
            .checked_add(1)
            .ok_or("tip_height overflow")?
    };
    if start_h > live_tip {
        return Ok(0);
    }

    let mut connected = 0u32;
    for h in start_h..=live_tip {
        let hash = client.get_block_hash(h)?;
        let (prev_hash, block_time, txs) = client.fetch_block_omni_txs_with_meta(&hash, network, h)?;
        let mut guard = shared.write().map_err(|_| "indexer lock poisoned")?;
        if guard.state.tip_height + 1 != h {
            break;
        }
        // Verify strict parent-hash continuity so a mid-loop reorg can never silently corrupt state
        if guard.state.tip_height > 0 && !guard.state.tip_hash.is_empty() {
            if prev_hash.as_deref() != Some(guard.state.tip_hash.as_str()) {
                return Err(format!(
                    "mid-sync reorg detected at height {}: expected parent {} got {:?}",
                    h, guard.state.tip_hash, prev_hash
                ));
            }
        }
        guard.connect_block_with_time(h, hash, block_time, &txs);
        connected += 1;
    }
    Ok(connected)
}

/// Bind and run the blocking HTTP/1.1 JSON-RPC server until `shutdown` is set to `true`.
pub fn run_http_server(
    listener: TcpListener,
    shared: Arc<RwLock<ReorgSafeIndexer>>,
    config: ServerConfig,
    shutdown: Arc<AtomicBool>,
) -> Result<(), String> {
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("set_nonblocking failed: {}", e))?;
    let active_conns = Arc::new(AtomicUsize::new(0));

    while !shutdown.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((mut stream, _peer)) => {
                let prev = active_conns.fetch_add(1, Ordering::AcqRel);
                if prev >= MAX_CONCURRENT_CONNS {
                    active_conns.fetch_sub(1, Ordering::AcqRel);
                    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
                    let _ = write_http_response(
                        &mut stream,
                        503,
                        "Service Unavailable",
                        "{\"error\":\"too many concurrent connections\"}",
                        None,
                    );
                    continue;
                }
                let shared_c = Arc::clone(&shared);
                let cfg_c = config.clone();
                let guard = ConnGuard(Arc::clone(&active_conns));
                std::thread::spawn(move || {
                    let _guard = guard;
                    let _ = handle_connection(stream, &shared_c, &cfg_c);
                });
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(e) => {
                return Err(format!("accept failed: {}", e));
            }
        }
    }
    Ok(())
}

fn handle_connection(
    mut stream: TcpStream,
    shared: &Arc<RwLock<ReorgSafeIndexer>>,
    config: &ServerConfig,
) -> Result<(), String> {
    let deadline = Instant::now() + TOTAL_REQUEST_DEADLINE;
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            break pos;
        }
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            let _ = write_http_response(
                &mut stream,
                431,
                "Request Header Fields Too Large",
                "{\"error\":\"headers too large\"}",
                None,
            );
            return Ok(());
        }
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            let _ = write_http_response(
                &mut stream,
                408,
                "Request Timeout",
                "{\"error\":\"request deadline exceeded\"}",
                None,
            );
            return Ok(());
        };
        let _ = stream.set_read_timeout(Some(rem));
        let n = match stream.read(&mut tmp) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            Err(_) => {
                let _ = write_http_response(
                    &mut stream,
                    408,
                    "Request Timeout",
                    "{\"error\":\"read timeout\"}",
                    None,
                );
                return Ok(());
            }
        };
        buf.extend_from_slice(&tmp[..n]);
    };

    let header_str = match std::str::from_utf8(&buf[..header_end]) {
        Ok(s) => s,
        Err(_) => {
            let _ = write_http_response(
                &mut stream,
                400,
                "Bad Request",
                "{\"error\":\"invalid utf-8 headers\"}",
                None,
            );
            return Ok(());
        }
    };
    let mut lines = header_str.lines();
    let req_line = lines.next().unwrap_or("");
    let mut req_parts = req_line.split_whitespace();
    let http_method = req_parts.next().unwrap_or("");
    let path = req_parts.next().unwrap_or("/");

    let mut content_length: usize = 0;
    let mut seen_content_length = false;
    let mut auth_header: Option<&str> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("transfer-encoding") {
                let _ = write_http_response(
                    &mut stream,
                    501,
                    "Not Implemented",
                    "{\"error\":\"Transfer-Encoding is not supported\"}",
                    None,
                );
                return Ok(());
            } else if k.eq_ignore_ascii_case("content-length") {
                if seen_content_length {
                    let _ = write_http_response(
                        &mut stream,
                        400,
                        "Bad Request",
                        "{\"error\":\"duplicate Content-Length header\"}",
                        None,
                    );
                    return Ok(());
                }
                seen_content_length = true;
                match v.trim().parse::<usize>() {
                    Ok(len) if len <= MAX_HTTP_BODY_BYTES => content_length = len,
                    Ok(_) => {
                        let _ = write_http_response(
                            &mut stream,
                            413,
                            "Payload Too Large",
                            "{\"error\":\"request body exceeds 1 MiB\"}",
                            None,
                        );
                        return Ok(());
                    }
                    Err(_) => {
                        let _ = write_http_response(
                            &mut stream,
                            400,
                            "Bad Request",
                            "{\"error\":\"invalid Content-Length\"}",
                            None,
                        );
                        return Ok(());
                    }
                }
            } else if k.eq_ignore_ascii_case("authorization") {
                auth_header = Some(v.trim());
            }
        }
    }

    // GET /healthz does not require auth
    if http_method == "GET" && (path == "/healthz" || path.starts_with("/healthz?")) {
        let body = {
            let guard = shared.read().map_err(|_| "indexer lock poisoned")?;
            let st = &guard.state;
            format!(
                "{{\"ok\":true,\"tip_height\":{},\"tip_hash\":\"{}\",\"properties\":{},\"active_balances\":{},\"txs_seen\":{},\"txs_valid\":{},\"state_hash\":\"{}\"}}",
                st.tip_height,
                json_escape(&st.tip_hash),
                st.properties.len(),
                st.balances.len(),
                st.tx_count,
                st.valid_tx_count,
                st.state_hash_hex()
            )
        };
        let _ = write_http_response(&mut stream, 200, "OK", &body, None);
        return Ok(());
    }

    // Optional HTTP Basic Auth check for JSON-RPC POST requests
    if let Some(ref expected) = config.expected_auth {
        let ok = auth_header
            .map(|got| constant_time_eq(got.as_bytes(), expected.as_bytes()))
            .unwrap_or(false);
        if !ok {
            let _ = write_http_response(
                &mut stream,
                401,
                "Unauthorized",
                "{\"result\":null,\"error\":{\"code\":-32001,\"message\":\"Unauthorized\"},\"id\":null}",
                Some("WWW-Authenticate: Basic realm=\"mastercoin-indexer\"\r\n"),
            );
            return Ok(());
        }
    }

    if http_method != "POST" {
        let _ = write_http_response(
            &mut stream,
            405,
            "Method Not Allowed",
            "{\"error\":\"use POST for JSON-RPC or GET /healthz\"}",
            None,
        );
        return Ok(());
    }

    let body_start = header_end + 4;
    while buf.len() - body_start < content_length {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            let _ = write_http_response(
                &mut stream,
                408,
                "Request Timeout",
                "{\"error\":\"request deadline exceeded\"}",
                None,
            );
            return Ok(());
        };
        let _ = stream.set_read_timeout(Some(rem));
        let n = match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => {
                let _ = write_http_response(
                    &mut stream,
                    408,
                    "Request Timeout",
                    "{\"error\":\"read timeout\"}",
                    None,
                );
                return Ok(());
            }
        };
        let need = content_length - (buf.len() - body_start);
        let take = n.min(need);
        buf.extend_from_slice(&tmp[..take]);
    }
    if buf.len() - body_start < content_length {
        let _ = write_http_response(
            &mut stream,
            400,
            "Bad Request",
            "{\"error\":\"truncated request body\"}",
            None,
        );
        return Ok(());
    }

    let body_bytes = &buf[body_start..body_start + content_length];
    let body_str = match std::str::from_utf8(body_bytes) {
        Ok(s) => s,
        Err(_) => {
            let _ = write_http_response(
                &mut stream,
                400,
                "Bad Request",
                "{\"result\":null,\"error\":{\"code\":-32700,\"message\":\"Parse error\"},\"id\":null}",
                None,
            );
            return Ok(());
        }
    };

    let (status, resp_body) = dispatch_jsonrpc(body_str, shared, config.upstream.as_ref());
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        _ => "Error",
    };
    let _ = write_http_response(&mut stream, status, reason, &resp_body, None);
    Ok(())
}

/// Dispatch a single JSON-RPC request against `OmniState` (for `omni_*` methods) or
/// forward allowlisted Bitcoin Core RPCs to `upstream` using a strictly re-serialized
/// canonical JSON-RPC payload.
pub fn dispatch_jsonrpc(
    body_str: &str,
    shared: &Arc<RwLock<ReorgSafeIndexer>>,
    upstream: Option<&BitcoinRpcClient>,
) -> (u16, String) {
    let trimmed = body_str.trim();
    if let Err(e) = validate_jsonrpc_object(trimmed) {
        return (400, rpc_err("null", -32700, &format!("Parse error: {}", e)));
    }
    let id_json = extract_id_token(trimmed);
    let Some(method) = extract_top_level_json_str(trimmed, "method") else {
        return (400, rpc_err(&id_json, -32600, "Invalid Request: missing method"));
    };

    if method.starts_with("omni_") {
        let params = match extract_params_array(trimmed) {
            Ok(p) => p,
            Err(e) => return (400, rpc_err(&id_json, -32602, &e)),
        };
        let guard = match shared.read() {
            Ok(g) => g,
            Err(_) => return (500, rpc_err(&id_json, -32603, "indexer lock poisoned")),
        };
        return dispatch_omni_method(&method, &params, &id_json, &guard.state);
    }

    if FORWARD_ALLOWLIST.contains(&method.as_str()) {
        if let Some(client) = upstream {
            let raw_params = match extract_raw_params_slice(trimmed) {
                Ok(p) => p,
                Err(e) => return (400, rpc_err(&id_json, -32602, &e)),
            };
            // Always re-serialize a canonical JSON-RPC request so upstream bitcoind can
            // never parse a different method than the one checked against FORWARD_ALLOWLIST.
            let canonical_body = format!(
                "{{\"jsonrpc\":\"1.0\",\"id\":{},\"method\":\"{}\",\"params\":{}}}",
                id_json,
                json_escape(&method),
                raw_params
            );
            return match client.forward_raw(canonical_body.as_bytes()) {
                Ok((st, resp)) => (st, resp),
                Err(e) => (
                    502,
                    rpc_err(&id_json, -32603, &format!("upstream RPC error: {}", e)),
                ),
            };
        }
    }

    (
        404,
        rpc_err(&id_json, -32601, &format!("Method not found: {}", method)),
    )
}

/// Strictly validate that `s` is a single balanced JSON object `{...}` with zero trailing
/// garbage, no backslash escapes inside top-level key names (blocking `\u006dethod` smuggling),
/// and no duplicate top-level keys.
fn validate_jsonrpc_object(s: &str) -> Result<(), String> {
    if !s.starts_with('{') {
        return Err("expected JSON object".to_string());
    }
    let mut depth: usize = 0;
    let mut in_str = false;
    let mut escape = false;
    let mut str_start: Option<usize> = None;
    let mut str_has_escape = false;
    let mut seen_keys: BTreeSet<&str> = BTreeSet::new();
    let mut expecting_key = false;
    let mut closed_at: Option<usize> = None;

    for (idx, ch) in s.char_indices() {
        if closed_at.is_some() {
            if !ch.is_whitespace() {
                return Err("unexpected trailing data after JSON object".to_string());
            }
            continue;
        }
        if in_str {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
                str_has_escape = true;
            } else if ch == '"' {
                in_str = false;
                if let Some(start) = str_start.take() {
                    if str_has_escape {
                        return Err("escaped characters in top-level JSON keys are not allowed".to_string());
                    }
                    let key = &s[start..idx];
                    if !seen_keys.insert(key) {
                        return Err(format!("duplicate top-level JSON key '{}'", key));
                    }
                    expecting_key = false;
                }
            }
            continue;
        }
        match ch {
            '"' => {
                in_str = true;
                str_has_escape = false;
                if depth == 1 && expecting_key {
                    str_start = Some(idx + 1);
                }
            }
            '{' => {
                depth += 1;
                if depth == 1 {
                    expecting_key = true;
                }
            }
            '[' => depth += 1,
            ',' => {
                if depth == 1 {
                    expecting_key = true;
                }
            }
            '}' => {
                if depth == 0 {
                    return Err("unbalanced '}'".to_string());
                }
                depth -= 1;
                if depth == 0 {
                    closed_at = Some(idx);
                }
            }
            ']' => {
                if depth == 0 {
                    return Err("unbalanced ']'".to_string());
                }
                depth -= 1;
            }
            _ => {}
        }
    }
    if in_str || depth != 0 || closed_at.is_none() {
        return Err("unterminated JSON object".to_string());
    }
    Ok(())
}

/// Extract the exact balanced `[...]` slice for `"params"` (defaulting to `"[]"` when absent).
fn extract_raw_params_slice(obj: &str) -> Result<&str, String> {
    let Some(rest) = extract_top_level_json_raw(obj, "params") else {
        return Ok("[]");
    };
    let s = rest.trim_start();
    if !s.starts_with('[') {
        return Err("params must be a JSON array".to_string());
    }
    let mut depth = 0usize;
    let mut in_str = false;
    let mut esc = false;
    for (idx, ch) in s.char_indices() {
        if in_str {
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_str = false;
            }
        } else {
            match ch {
                '"' => in_str = true,
                '[' | '{' => depth += 1,
                ']' | '}' => {
                    depth -= 1;
                    if depth == 0 {
                        return Ok(&s[..=idx]);
                    }
                }
                _ => {}
            }
        }
    }
    Err("unterminated params array".to_string())
}

/// Fail-closed guard for history RPCs served from the query indexes
/// (`tx_history` / `block_txs` / `address_txs`). After a snapshot load (or a
/// partial `--from-height` sync) those indexes hold nothing below
/// `query_indexed_from_height`, so a query reaching below it must error (`-8`,
/// like the other fail-closed parameter guards in this dispatcher) instead of
/// returning a bare `[]` that a client cannot tell apart from "no activity".
/// Fully covered queries (and every query on a genesis sync, where the height
/// is `0`) return `None` here and keep their existing array result shape.
fn history_not_indexed_error(
    id_json: &str,
    state: &OmniState,
    first_height: u32,
) -> Option<(u16, String)> {
    if state.query_index_covers(first_height) {
        return None;
    }
    Some((
        500,
        rpc_err(
            id_json,
            -8,
            &format!(
                "transaction history incomplete: history prior to height {} was not indexed; resync from genesis or query heights >= {}",
                state.query_indexed_from_height, state.query_indexed_from_height
            ),
        ),
    ))
}

/// `-5` error for a well-formed txid absent from `tx_history`
/// (`omni_gettransaction` / `omni_getpayload`). On a genesis sync the plain
/// omnicored wording is kept byte-for-byte. After a snapshot load (or a
/// partial `--from-height` sync) the node cannot tell a real pre-snapshot
/// Omni transaction apart from a txid that never existed, so the message
/// names `query_indexed_from_height` and states that earlier history was
/// not indexed; the code stays `-5` either way.
fn tx_not_found_error(id_json: &str, state: &OmniState) -> (u16, String) {
    if state.query_indexed_from_height > 0 {
        (
            500,
            rpc_err(
                id_json,
                -5,
                &format!(
                    "No information available about transaction; history prior to height {} was not indexed, so a transaction below that height cannot be found here",
                    state.query_indexed_from_height
                ),
            ),
        )
    } else {
        (
            500,
            rpc_err(id_json, -5, "No information available about transaction"),
        )
    }
}

fn dispatch_omni_method(
    method: &str,
    params: &[JsonParam],
    id_json: &str,
    state: &OmniState,
) -> (u16, String) {
    match method {
        "omni_getinfo" => {
            let res = format!(
                "{{\"omnicoreversion\":\"mastercoin-indexer-0.1\",\"block\":{},\"blocktime\":0,\"totaltransactions\":{},\"validtransactions\":{},\"state_hash\":\"{}\",\"mastercoin_indexer\":true,\"historyfromheight\":{}}}",
                state.tip_height,
                state.tx_count,
                state.valid_tx_count,
                state.state_hash_hex(),
                state.query_indexed_from_height
            );
            (200, rpc_ok(id_json, &res))
        }
        "omni_getstatehash" => {
            let res = format!(
                "{{\"tip_height\":{},\"tip_hash\":\"{}\",\"state_hash\":\"{}\"}}",
                state.tip_height,
                json_escape(&state.tip_hash),
                state.state_hash_hex()
            );
            (200, rpc_ok(id_json, &res))
        }
        "omni_getbalance" => {
            if params.len() != 2 {
                return (
                    500,
                    rpc_err(id_json, -32602, "omni_getbalance requires [address, propertyid]"),
                );
            }
            let Some(addr) = params[0].as_str() else {
                return (500, rpc_err(id_json, -32602, "address must be a string"));
            };
            let Some(pid) = params[1].as_u32() else {
                return (500, rpc_err(id_json, -32602, "propertyid must be a u32"));
            };
            if !state.properties.contains_key(&pid) {
                return (500, rpc_err(id_json, -8, "Property identifier does not exist"));
            }
            let bal = state.balance_of(addr, pid);
            let res = state.reserved_of(addr, pid);
            // Parity with omnicored `BalanceToJSON`: `balance` stays available tally,
            // and `frozen` mirrors `balance` while the address is frozen (omnicore.cpp:294-325).
            let frz = if state.is_frozen(addr, pid) { bal } else { 0 };
            let obj = format!(
                "{{\"balance\":\"{}\",\"reserved\":\"{}\",\"frozen\":\"{}\"}}",
                state.format_balance(pid, bal),
                state.format_balance(pid, res),
                state.format_balance(pid, frz)
            );
            (200, rpc_ok(id_json, &obj))
        }
        "omni_getallbalancesforaddress" => {
            if params.len() != 1 {
                return (
                    500,
                    rpc_err(id_json, -32602, "omni_getallbalancesforaddress requires [address]"),
                );
            }
            let Some(addr) = params[0].as_str() else {
                return (500, rpc_err(id_json, -32602, "address must be a string"));
            };
            let mut pids = BTreeSet::new();
            for ((a, pid), &v) in &state.balances {
                if a == addr && v > 0 {
                    pids.insert(*pid);
                }
            }
            for ((a, pid), &v) in &state.reserved {
                if a == addr && v > 0 {
                    pids.insert(*pid);
                }
            }
            let mut items = Vec::with_capacity(pids.len());
            for pid in pids {
                let name = state
                    .properties
                    .get(&pid)
                    .map(|p| p.name.as_str())
                    .unwrap_or("");
                let bal = state.balance_of(addr, pid);
                let res = state.reserved_of(addr, pid);
                let frz = if state.is_frozen(addr, pid) { bal } else { 0 };
                items.push(format!(
                    "{{\"propertyid\":{},\"name\":\"{}\",\"balance\":\"{}\",\"reserved\":\"{}\",\"frozen\":\"{}\"}}",
                    pid,
                    json_escape(name),
                    state.format_balance(pid, bal),
                    state.format_balance(pid, res),
                    state.format_balance(pid, frz)
                ));
            }
            (200, rpc_ok(id_json, &format!("[{}]", items.join(","))))
        }
        "omni_getallbalancesforid" => {
            if params.is_empty() || params.len() > 3 {
                return (
                    500,
                    rpc_err(
                        id_json,
                        -32602,
                        "omni_getallbalancesforid requires [propertyid, count?, startafter?]",
                    ),
                );
            }
            let Some(pid) = params[0].as_u32() else {
                return (500, rpc_err(id_json, -32602, "propertyid must be a u32"));
            };
            // `count` and `startafter` are indexer extensions: omnicored takes only
            // `propertyid`. Without them the whole list is returned, or `-8`.
            let count = match params.get(1) {
                None => None,
                Some(p) => {
                    let Some(c) = p.as_u32() else {
                        return (500, rpc_err(id_json, -32602, "count must be a u32"));
                    };
                    // A zero-sized page would look like the end of the list.
                    if c == 0 || c > crate::state::MAX_HOLDER_LIST_COUNT {
                        return (
                            500,
                            rpc_err(
                                id_json,
                                -8,
                                &format!(
                                    "count must be 1..={}",
                                    crate::state::MAX_HOLDER_LIST_COUNT
                                ),
                            ),
                        );
                    }
                    Some(c as usize)
                }
            };
            let after = match params.get(2) {
                None => None,
                Some(p) => {
                    let Some(a) = p.as_str() else {
                        return (500, rpc_err(id_json, -32602, "startafter must be a string"));
                    };
                    if a.is_empty()
                        || a.len() > 128
                        || !a.bytes().all(|b| (0x21..=0x7e).contains(&b))
                    {
                        return (
                            500,
                            rpc_err(
                                id_json,
                                -8,
                                "startafter must be 1..=128 printable ASCII characters",
                            ),
                        );
                    }
                    Some(a)
                }
            };
            if !state.properties.contains_key(&pid) {
                return (500, rpc_err(id_json, -8, "Property identifier does not exist"));
            }
            let items = state
                .property_holders(pid, after)
                .take(count.unwrap_or(usize::MAX))
                .map(|addr| {
                    let bal = state.balance_of(addr, pid);
                    let res = state.reserved_of(addr, pid);
                    let frz = if state.is_frozen(addr, pid) { bal } else { 0 };
                    format!(
                        "{{\"address\":\"{}\",\"balance\":\"{}\",\"reserved\":\"{}\",\"frozen\":\"{}\"}}",
                        json_escape(addr),
                        state.format_balance(pid, bal),
                        state.format_balance(pid, res),
                        state.format_balance(pid, frz)
                    )
                });
            let budget = crate::state::MAX_HOLDER_LIST_RESPONSE_BYTES;
            match json_array_within_budget(items, id_json, budget) {
                Ok(arr) => (200, rpc_ok(id_json, &arr)),
                Err(()) => {
                    let hint = if count.is_some() {
                        "use a smaller count"
                    } else {
                        "page with [propertyid, count, startafter]"
                    };
                    (
                        500,
                        rpc_err(
                            id_json,
                            -8,
                            &format!(
                                "holder list exceeds maximum response size of {budget} bytes; {hint}"
                            ),
                        ),
                    )
                }
            }
        }
        "omni_getproperty" => {
            if params.len() != 1 {
                return (
                    500,
                    rpc_err(id_json, -32602, "omni_getproperty requires [propertyid]"),
                );
            }
            let Some(pid) = params[0].as_u32() else {
                return (500, rpc_err(id_json, -32602, "propertyid must be a u32"));
            };
            let Some(prop) = state.properties.get(&pid) else {
                return (500, rpc_err(id_json, -8, "Property identifier does not exist"));
            };
            (200, rpc_ok(id_json, &format_property_json(state, prop)))
        }
        "omni_listproperties" => {
            let items: Vec<String> = state
                .properties
                .values()
                .map(|p| format_property_json(state, p))
                .collect();
            (200, rpc_ok(id_json, &format!("[{}]", items.join(","))))
        }
        "omni_getorderbook" => {
            if params.is_empty() || params.len() > 2 {
                return (
                    500,
                    rpc_err(
                        id_json,
                        -32602,
                        "omni_getorderbook requires [propertyid] or [propertyid, desired_propertyid]",
                    ),
                );
            }
            let Some(pid_sale) = params[0].as_u32() else {
                return (500, rpc_err(id_json, -32602, "propertyid must be a u32"));
            };
            if !state.properties.contains_key(&pid_sale) {
                return (500, rpc_err(id_json, -8, "Property identifier does not exist"));
            }
            let pid_desired = if params.len() == 2 {
                match params[1].as_u32() {
                    Some(v) => {
                        if !state.properties.contains_key(&v) {
                            return (500, rpc_err(id_json, -8, "Property identifier does not exist"));
                        }
                        Some(v)
                    }
                    None => {
                        return (
                            500,
                            rpc_err(id_json, -32602, "desired_propertyid must be a u32"),
                        )
                    }
                }
            } else {
                None
            };
            let mut items = Vec::new();
            for o in state.metadex_orders.values() {
                if o.property_for_sale != pid_sale {
                    continue;
                }
                if let Some(d) = pid_desired {
                    if o.property_desired != d {
                        continue;
                    }
                }
                let sale_div = state
                    .properties
                    .get(&o.property_for_sale)
                    .map(|p| p.property_type == 2)
                    .unwrap_or(true);
                let des_div = state
                    .properties
                    .get(&o.property_desired)
                    .map(|p| p.property_type == 2)
                    .unwrap_or(true);
                items.push(format!(
                    "{{\"txid\":\"{}\",\"block\":{},\"address\":\"{}\",\"propertyidforsale\":{},\"propertyidforsaleisdivisible\":{},\"amountforsale\":\"{}\",\"amountremaining\":\"{}\",\"propertyiddesired\":{},\"propertyiddesiredisdivisible\":{},\"amountdesired\":\"{}\",\"status\":\"open\"}}",
                    json_escape(&o.txid),
                    o.block_height,
                    json_escape(&o.seller),
                    o.property_for_sale,
                    sale_div,
                    state.format_balance(o.property_for_sale, o.amount_for_sale),
                    state.format_balance(o.property_for_sale, o.remaining_for_sale),
                    o.property_desired,
                    des_div,
                    state.format_balance(o.property_desired, o.amount_desired),
                ));
            }
            (200, rpc_ok(id_json, &format!("[{}]", items.join(","))))
        }
        "omni_getnonfungibletokens" => {
            if params.is_empty() || params.len() > 2 {
                return (
                    500,
                    rpc_err(
                        id_json,
                        -32602,
                        "omni_getnonfungibletokens requires [address] or [address, propertyid]",
                    ),
                );
            }
            let Some(addr) = params[0].as_str() else {
                return (500, rpc_err(id_json, -32602, "address must be a string"));
            };
            let filter_pid = if params.len() == 2 {
                match params[1].as_u32() {
                    Some(p) => {
                        let Some(prop) = state.properties.get(&p) else {
                            return (500, rpc_err(id_json, -8, "Property identifier does not exist"));
                        };
                        if prop.property_type != crate::state::PROPERTY_TYPE_NONFUNGIBLE {
                            return (500, rpc_err(id_json, -8, "Property is not non-fungible"));
                        }
                        Some(p)
                    }
                    None => return (500, rpc_err(id_json, -32602, "propertyid must be a u32")),
                }
            } else {
                None
            };
            let mut items = Vec::new();
            for (&pid, ranges) in &state.nft_ranges {
                if let Some(fp) = filter_pid {
                    if pid != fp {
                        continue;
                    }
                }
                for r in ranges {
                    if r.owner == addr {
                        items.push(format!(
                            "{{\"propertyid\":{},\"tokenstart\":{},\"tokenend\":{},\"issuerdata\":\"{}\",\"holderdata\":\"{}\"}}",
                            pid,
                            r.start,
                            r.end,
                            json_escape(&r.issuer_data),
                            json_escape(&r.holder_data),
                        ));
                    }
                }
            }
            (200, rpc_ok(id_json, &format!("[{}]", items.join(","))))
        }
        "omni_getnonfungibletokendata" => {
            if params.len() < 2 || params.len() > 3 {
                return (
                    500,
                    rpc_err(
                        id_json,
                        -32602,
                        "omni_getnonfungibletokendata requires [propertyid, tokenstart] or [propertyid, tokenstart, tokenend]",
                    ),
                );
            }
            let Some(pid) = params[0].as_u32() else {
                return (500, rpc_err(id_json, -32602, "propertyid must be a u32"));
            };
            let Some(t_start) = params[1].as_u64() else {
                return (500, rpc_err(id_json, -32602, "tokenstart must be a u64"));
            };
            let t_end = if params.len() == 3 {
                match params[2].as_u64() {
                    Some(v) => v,
                    None => return (500, rpc_err(id_json, -32602, "tokenend must be a u64")),
                }
            } else {
                t_start
            };
            if t_start == 0 || t_start > t_end {
                return (500, rpc_err(id_json, -32602, "invalid token range"));
            }
            let Some(prop) = state.properties.get(&pid) else {
                return (500, rpc_err(id_json, -8, "Property identifier does not exist"));
            };
            if prop.property_type != crate::state::PROPERTY_TYPE_NONFUNGIBLE {
                return (500, rpc_err(id_json, -8, "Property is not non-fungible"));
            }
            let mut items = Vec::new();
            if let Some(ranges) = state.nft_ranges.get(&pid) {
                for r in ranges {
                    if r.end < t_start || r.start > t_end {
                        continue;
                    }
                    items.push(format!(
                        "{{\"tokenstart\":{},\"tokenend\":{},\"owner\":\"{}\",\"issuerdata\":\"{}\",\"holderdata\":\"{}\"}}",
                        r.start.max(t_start),
                        r.end.min(t_end),
                        json_escape(&r.owner),
                        json_escape(&r.issuer_data),
                        json_escape(&r.holder_data),
                    ));
                }
            }
            (200, rpc_ok(id_json, &format!("[{}]", items.join(","))))
        }
        "omni_getpegstatus" => {
            if params.len() != 1 {
                return (
                    500,
                    rpc_err(id_json, -32602, "omni_getpegstatus requires [propertyid]"),
                );
            }
            let Some(pid) = params[0].as_u32() else {
                return (500, rpc_err(id_json, -32602, "propertyid must be a u32"));
            };
            let Some(peg) = state.pegs.get(&pid) else {
                return (500, rpc_err(id_json, -8, "Pegged property does not exist"));
            };
            let total_tokens = state
                .properties
                .get(&pid)
                .map(|p| p.total_tokens)
                .unwrap_or(0);
            let mode_str = match peg.config.mode {
                mastercoin_wire::PegMode::PhaseA => "phase_a",
                mastercoin_wire::PegMode::PhaseB => "phase_b",
            };
            let pw_json = match &peg.pending_withdraw {
                Some(pw) => format!(
                    "{{\"amount\":\"{}\",\"request_height\":{},\"execute_after_height\":{}}}",
                    state.format_balance(peg.config.bond_property, pw.amount),
                    pw.request_height,
                    pw.execute_after_height
                ),
                None => "null".to_string(),
            };
            let total_pending_red: u64 = peg
                .pending_redemptions
                .values()
                .copied()
                .fold(0u64, |acc, v| acc.saturating_add(v));
            let res = format!(
                "{{\"propertyid\":{},\"mode\":\"{}\",\"bond_property\":{},\"bond_reserve\":\"{}\",\"total_tokens\":\"{}\",\"ratio_num\":{},\"ratio_den\":{},\"coverage_buffer_bps\":{},\"epoch_blocks\":{},\"min_redeem\":\"{}\",\"withdraw_delay_blocks\":{},\"oracle_threshold\":{},\"oracle_count\":{},\"attestation_count\":{},\"pending_redemptions_total\":\"{}\",\"pending_withdraw\":{}}}",
                pid,
                mode_str,
                peg.config.bond_property,
                state.format_balance(peg.config.bond_property, peg.bond_reserve),
                state.format_balance(pid, total_tokens),
                peg.config.ratio_num,
                peg.config.ratio_den,
                peg.config.coverage_buffer_bps,
                peg.config.epoch_blocks,
                state.format_balance(pid, peg.config.min_redeem),
                peg.config.withdraw_delay_blocks,
                peg.config.oracle_threshold,
                peg.config.oracles.len(),
                peg.oracle_attestations.len(),
                state.format_balance(pid, total_pending_red),
                pw_json,
            );
            (200, rpc_ok(id_json, &res))
        }
        "omni_gettransaction" => {
            if params.len() != 1 {
                return (
                    500,
                    rpc_err(id_json, -32602, "omni_gettransaction requires [txid]"),
                );
            }
            let Some(txid_raw) = params[0].as_str() else {
                return (500, rpc_err(id_json, -32602, "txid must be a string"));
            };
            let txid = txid_raw.trim().to_ascii_lowercase();
            if txid.len() != 64 || !txid.bytes().all(|b| b.is_ascii_hexdigit()) {
                return (500, rpc_err(id_json, -8, "Invalid transaction id"));
            }
            let Some(rec) = state.tx_history.get(&txid) else {
                return tx_not_found_error(id_json, state);
            };
            let obj = format_indexed_tx_json(state, rec);
            (200, rpc_ok(id_json, &obj))
        }
        "omni_getpayload" => {
            if params.len() != 1 {
                return (
                    500,
                    rpc_err(id_json, -32602, "omni_getpayload requires [txid]"),
                );
            }
            let Some(txid_raw) = params[0].as_str() else {
                return (500, rpc_err(id_json, -32602, "txid must be a string"));
            };
            let txid = txid_raw.trim().to_ascii_lowercase();
            if txid.len() != 64 || !txid.bytes().all(|b| b.is_ascii_hexdigit()) {
                return (500, rpc_err(id_json, -8, "Invalid transaction id"));
            }
            let Some(rec) = state.tx_history.get(&txid) else {
                return tx_not_found_error(id_json, state);
            };
            // `payload_hex` is lowercase hex only, so no JSON escaping is needed.
            let obj = format!(
                "{{\"payload\":\"{}\",\"payloadsize\":{}}}",
                rec.payload_hex,
                rec.payload_size()
            );
            (200, rpc_ok(id_json, &obj))
        }
        "omni_listblocktransactions" => {
            if params.len() != 1 {
                return (
                    500,
                    rpc_err(
                        id_json,
                        -32602,
                        "omni_listblocktransactions requires [height]",
                    ),
                );
            }
            let Some(height) = params[0].as_u32() else {
                return (500, rpc_err(id_json, -32602, "height must be a u32"));
            };
            // Parity with omnicored `RequireHeightInChain` (rpcrequirements.cpp):
            // a block that does not exist yet must not look like one without Omni
            // transactions.
            if height > state.tip_height {
                return (500, rpc_err(id_json, -8, "Block height is out of range"));
            }
            if let Some(err) = history_not_indexed_error(id_json, state, height) {
                return err;
            }
            let items: Vec<String> = state
                .block_txs
                .get(&height)
                .map(|v| {
                    v.iter()
                        .map(|t| format!("\"{}\"", json_escape(t)))
                        .collect()
                })
                .unwrap_or_default();
            (200, rpc_ok(id_json, &format!("[{}]", items.join(","))))
        }
        "omni_listblockstransactions" => {
            if params.len() != 2 {
                return (
                    500,
                    rpc_err(
                        id_json,
                        -32602,
                        "omni_listblockstransactions requires [firstblock, lastblock]",
                    ),
                );
            }
            let (Some(first), Some(last)) = (params[0].as_u32(), params[1].as_u32()) else {
                return (
                    500,
                    rpc_err(id_json, -32602, "firstblock and lastblock must be u32"),
                );
            };
            if first > last {
                return (
                    500,
                    rpc_err(
                        id_json,
                        -32602,
                        "firstblock must not be greater than lastblock",
                    ),
                );
            }
            if let Some(err) = history_not_indexed_error(id_json, state, first) {
                return err;
            }
            // `u64` span math cannot overflow for `u32` bounds.
            let span = u64::from(last) - u64::from(first) + 1;
            if span > u64::from(crate::state::MAX_LIST_BLOCK_TXS_RANGE) {
                return (
                    500,
                    rpc_err(
                        id_json,
                        -8,
                        &format!(
                            "block range exceeds maximum of {} blocks",
                            crate::state::MAX_LIST_BLOCK_TXS_RANGE
                        ),
                    ),
                );
            }
            // Block count cannot bound bytes, so enforce the serialized-size
            // budget while building the array and fail closed (never truncate).
            let budget = crate::state::MAX_LIST_BLOCK_TXS_RESPONSE_BYTES;
            let arr = match json_array_within_budget(
                state
                    .list_block_range_txids(first, last)
                    .map(|t| format!("\"{}\"", json_escape(t))),
                id_json,
                budget,
            ) {
                Ok(a) => a,
                Err(()) => {
                    return (
                        500,
                        rpc_err(
                            id_json,
                            -8,
                            &format!(
                                "block range result exceeds maximum response size of {} bytes; use a smaller block range",
                                budget
                            ),
                        ),
                    );
                }
            };
            (200, rpc_ok(id_json, &arr))
        }
        "omni_getaddresstxhistory" => {
            if params.len() < 1 || params.len() > 5 {
                return (
                    500,
                    rpc_err(
                        id_json,
                        -32602,
                        "omni_getaddresstxhistory requires [address, count?, skip?, startblock?, endblock?]",
                    ),
                );
            }
            let Some(raw_addr) = params[0].as_str() else {
                return (500, rpc_err(id_json, -32602, "address must be a string"));
            };
            let addr = raw_addr.trim();
            if addr.is_empty()
                || addr.len() > 128
                || !addr.bytes().all(|b| (0x21..=0x7e).contains(&b))
            {
                return (
                    500,
                    rpc_err(
                        id_json,
                        -8,
                        "address must be 1..=128 printable ASCII characters",
                    ),
                );
            }
            // Defaults mirror `omnicored` (`src/omnicore/rpc.cpp`): count 10, skip 0,
            // startblock 0, endblock 999999999.
            let count = if params.len() > 1 {
                let Some(c) = params[1].as_u32() else {
                    return (500, rpc_err(id_json, -32602, "count must be a u32"));
                };
                if c > crate::state::MAX_ADDRESS_TX_HISTORY_COUNT {
                    return (
                        500,
                        rpc_err(
                            id_json,
                            -8,
                            &format!(
                                "count exceeds maximum of {}",
                                crate::state::MAX_ADDRESS_TX_HISTORY_COUNT
                            ),
                        ),
                    );
                }
                c
            } else {
                10
            };
            let skip = if params.len() > 2 {
                let Some(s) = params[2].as_u32() else {
                    return (500, rpc_err(id_json, -32602, "skip must be a u32"));
                };
                s
            } else {
                0
            };
            let startblock = if params.len() > 3 {
                let Some(s) = params[3].as_u32() else {
                    return (
                        500,
                        rpc_err(id_json, -32602, "startblock must be a u32"),
                    );
                };
                s
            } else {
                0
            };
            let endblock = if params.len() > 4 {
                let Some(e) = params[4].as_u32() else {
                    return (500, rpc_err(id_json, -32602, "endblock must be a u32"));
                };
                e
            } else {
                999_999_999
            };
            if startblock > endblock {
                return (
                    500,
                    rpc_err(
                        id_json,
                        -32602,
                        "startblock must not be greater than endblock",
                    ),
                );
            }
            // Fail closed before the `count == 0` shortcut: any range reaching
            // below the indexed-from height is unanswerable, `[]` included.
            if let Some(err) = history_not_indexed_error(id_json, state, startblock) {
                return err;
            }
            // `count == 0` short-circuits before touching the index at all.
            if count == 0 {
                return (200, rpc_ok(id_json, "[]"));
            }
            // `address_tx_history` is already most-recent-first like `omnicored`
            // and lazy, so `skip`/`take` bound the index walk; both operate on
            // indexed Omni transactions only (Bitcoin-only touches are never indexed).
            let items: Vec<String> = state
                .address_tx_history(addr, startblock, endblock)
                .skip(skip as usize)
                .take(count as usize)
                .map(|rec| format_indexed_tx_json(state, rec))
                .collect();
            (200, rpc_ok(id_json, &format!("[{}]", items.join(","))))
        }
        "omni_getactivemarkets" => {
            if !params.is_empty() {
                return (
                    500,
                    rpc_err(id_json, -32602, "omni_getactivemarkets takes no parameters"),
                );
            }
            let mut markets: std::collections::BTreeMap<(u32, u32), (usize, u128, u128)> =
                std::collections::BTreeMap::new();
            for o in state.metadex_orders.values() {
                if o.remaining_for_sale == 0 {
                    continue;
                }
                let rem_desired = (u128::from(o.remaining_for_sale) * u128::from(o.amount_desired))
                    / u128::from(o.amount_for_sale.max(1));
                let entry = markets
                    .entry((o.property_for_sale, o.property_desired))
                    .or_insert((0, 0, 0));
                entry.0 += 1;
                entry.1 = entry.1.saturating_add(u128::from(o.remaining_for_sale));
                entry.2 = entry.2.saturating_add(rem_desired);
            }
            let fmt_u128 = |pid: u32, w: u128| -> String {
                let div = state
                    .properties
                    .get(&pid)
                    .map(|p| p.property_type == 2)
                    .unwrap_or(true);
                if div {
                    format!("{}.{:08}", w / 100_000_000, w % 100_000_000)
                } else {
                    w.to_string()
                }
            };
            let mut items = Vec::with_capacity(markets.len());
            for ((p_sale, p_des), (count, total_sale, total_des)) in markets {
                items.push(format!(
                    "{{\"propertyid\":{},\"desiredpropertyid\":{},\"activeorders\":{},\"amountforsale\":\"{}\",\"amountdesired\":\"{}\"}}",
                    p_sale,
                    p_des,
                    count,
                    fmt_u128(p_sale, total_sale),
                    fmt_u128(p_des, total_des),
                ));
            }
            (200, rpc_ok(id_json, &format!("[{}]", items.join(","))))
        }
        "omni_getactivations" => {
            if !params.is_empty() {
                return (
                    500,
                    rpc_err(id_json, -32602, "omni_getactivations takes no parameters"),
                );
            }
            let is_regtest = matches!(state.network, mastercoin_wire::Network::Regtest);
            let mut completed = vec![
                "{\"featureid\":1,\"featurename\":\"Class C transaction encoding\",\"activationblock\":0,\"minimumversion\":1000000}".to_string(),
                "{\"featureid\":2,\"featurename\":\"Distributed Meta Token Exchange\",\"activationblock\":0,\"minimumversion\":1000000}".to_string(),
                "{\"featureid\":5,\"featurename\":\"DEx Purchase validation switch\",\"activationblock\":0,\"minimumversion\":1000000}".to_string(),
                "{\"featureid\":6,\"featurename\":\"Sender pays DEx fees\",\"activationblock\":0,\"minimumversion\":1000000}".to_string(),
                "{\"featureid\":7,\"featurename\":\"MetaDEx trade pairs\",\"activationblock\":0,\"minimumversion\":1000000}".to_string(),
                "{\"featureid\":8,\"featurename\":\"AnySender transactions\",\"activationblock\":0,\"minimumversion\":1000000}".to_string(),
                "{\"featureid\":14,\"featurename\":\"Activate the waiting period for enabling freezing\",\"activationblock\":0,\"minimumversion\":1000000}".to_string(),
            ];
            if is_regtest {
                completed.push("{\"featureid\":16,\"featurename\":\"Non-Fungible Tokens\",\"activationblock\":0,\"minimumversion\":1200000}".to_string());
                completed.push("{\"featureid\":17,\"featurename\":\"Delegated Issuance\",\"activationblock\":0,\"minimumversion\":1200000}".to_string());
                completed.push("{\"featureid\":19,\"featurename\":\"Send To Many\",\"activationblock\":0,\"minimumversion\":1200000}".to_string());
                completed.push("{\"featureid\":21,\"featurename\":\"Amount Bounds\",\"activationblock\":0,\"minimumversion\":1200000}".to_string());
            }
            let res = format!(
                "{{\"pendingactivations\":[],\"completedactivations\":[{}]}}",
                completed.join(",")
            );
            (200, rpc_ok(id_json, &res))
        }
        "omni_listproposals" => {
            if params.len() > 1 {
                return (
                    500,
                    rpc_err(id_json, -32602, "omni_listproposals takes [] or [propertyid]"),
                );
            }
            let filter_pid = if params.len() == 1 {
                let Some(pid) = params[0].as_u32() else {
                    return (500, rpc_err(id_json, -32602, "propertyid must be a u32"));
                };
                Some(pid)
            } else {
                None
            };
            let rows = state.voting.list_proposals(filter_pid, state.tip_height);
            let items: Vec<String> = rows
                .iter()
                .map(|(prop, tally)| format_proposal_json(state, prop, tally))
                .collect();
            (200, rpc_ok(id_json, &format!("[{}]", items.join(","))))
        }
        "omni_getproposal" => {
            if params.len() != 1 {
                return (
                    500,
                    rpc_err(id_json, -32602, "omni_getproposal requires [proposalid]"),
                );
            }
            let Some(raw_id) = params[0].as_str() else {
                return (500, rpc_err(id_json, -32602, "proposalid must be a string"));
            };
            if raw_id.len() != 64 || !raw_id.bytes().all(|b| b.is_ascii_hexdigit()) {
                return (
                    500,
                    rpc_err(id_json, -8, "proposalid must be a 64-character hex txid"),
                );
            }
            let Some((prop, tally)) = state.voting.compute_tally(raw_id, state.tip_height) else {
                return (500, rpc_err(id_json, -5, "Proposal not found"));
            };
            let obj = format_proposal_json(state, prop, &tally);
            (200, rpc_ok(id_json, &obj))
        }
        "omni_getpqrecovery" => {
            if params.is_empty() || params.len() > 2 {
                return (
                    500,
                    rpc_err(
                        id_json,
                        -32602,
                        "omni_getpqrecovery requires [address] or [address, cutoff_height]",
                    ),
                );
            }
            let Some(raw_addr) = params[0].as_str() else {
                return (500, rpc_err(id_json, -32602, "address must be a string"));
            };
            let addr = raw_addr.trim();
            if addr.is_empty()
                || addr.len() > 128
                || !addr.bytes().all(|b| (0x21..=0x7e).contains(&b))
            {
                return (
                    500,
                    rpc_err(
                        id_json,
                        -8,
                        "address must be 1..=128 printable ASCII characters",
                    ),
                );
            }
            if state.pq_recovery.min_indexed_height > 0 {
                return (
                    500,
                    rpc_err(
                        id_json,
                        -8,
                        &format!(
                            "MCQR registry incomplete: AnyData history prior to height {} was not indexed; resync from genesis",
                            state.pq_recovery.min_indexed_height
                        ),
                    ),
                );
            }
            let query_height = if params.len() == 2 {
                let Some(h) = params[1].as_u32() else {
                    return (
                        500,
                        rpc_err(id_json, -32602, "cutoff_height must be a u32"),
                    );
                };
                if h > state.tip_height {
                    return (
                        500,
                        rpc_err(
                            id_json,
                            -8,
                            &format!(
                                "cutoff_height {} out of indexed range 0..={}",
                                h, state.tip_height
                            ),
                        ),
                    );
                }
                h
            } else {
                state.tip_height
            };
            let active = state.pq_recovery.active_binding_at(addr, query_height);
            let history = state.pq_recovery.history_for_address(addr);
            let active_json = match active {
                Some(b) => format_mcqr_binding_json(b),
                None => "null".to_string(),
            };
            let hist_items: Vec<String> = history.iter().map(format_mcqr_binding_json).collect();
            let obj = format!(
                "{{\"address\":\"{}\",\"tipheight\":{},\"minindexedheight\":0,\"queryheight\":{},\"hasbinding\":{},\"activebinding\":{},\"history\":[{}]}}",
                json_escape(addr),
                state.tip_height,
                query_height,
                active.is_some(),
                active_json,
                hist_items.join(","),
            );
            (200, rpc_ok(id_json, &obj))
        }
        "omni_verifypqclaim" => {
            if params.len() < 4 || params.len() > 5 {
                return (
                    500,
                    rpc_err(
                        id_json,
                        -32602,
                        "omni_verifypqclaim requires [sender_address, cutoff_height, new_pq_destination, sig_hex] (and optional [network])",
                    ),
                );
            }
            let Some(sender) = params[0].as_str() else {
                return (
                    500,
                    rpc_err(id_json, -32602, "sender_address must be a string"),
                );
            };
            let Some(cutoff_height) = params[1].as_u32() else {
                return (
                    500,
                    rpc_err(id_json, -32602, "cutoff_height must be a u32"),
                );
            };
            let Some(new_dest) = params[2].as_str() else {
                return (
                    500,
                    rpc_err(id_json, -32602, "new_pq_destination must be a string"),
                );
            };
            let Some(sig_hex) = params[3].as_str() else {
                return (500, rpc_err(id_json, -32602, "sig_hex must be a string"));
            };
            let net_override = if params.len() == 5 {
                let Some(n) = params[4].as_str() else {
                    return (500, rpc_err(id_json, -32602, "network must be a string"));
                };
                Some(n)
            } else {
                None
            };
            match state.pq_recovery.verify_emergency_claim(
                state.network,
                state.tip_height,
                &state.properties,
                &state.voting,
                sender,
                cutoff_height,
                new_dest,
                sig_hex,
                net_override,
            ) {
                Ok(report) => {
                    let obj = format_pq_claim_report_json(state, &report);
                    (200, rpc_ok(id_json, &obj))
                }
                Err(msg) => (500, rpc_err(id_json, -8, &msg)),
            }
        }
        other => (
            404,
            rpc_err(id_json, -32601, &format!("Method not found: {}", other)),
        ),
    }
}

/// Serialize one indexed Omni transaction exactly like `omni_gettransaction`
/// (shared by `omni_getaddresstxhistory` so both RPCs return identical objects).
fn format_indexed_tx_json(state: &OmniState, rec: &crate::state::IndexedTxRecord) -> String {
    let confirmations: u64 = if state.tip_height >= rec.block_height {
        u64::from(state.tip_height - rec.block_height) + 1
    } else {
        0
    };
    let mut fields = vec![
        format!("\"txid\":\"{}\"", json_escape(&rec.txid)),
        format!(
            "\"sendingaddress\":\"{}\"",
            json_escape(&rec.sending_address)
        ),
    ];
    if let Some(ref r) = rec.reference_address {
        fields.push(format!("\"referenceaddress\":\"{}\"", json_escape(r)));
    }
    fields.push("\"ismine\":false".to_string());
    fields.push(format!("\"version\":{}", rec.version));
    fields.push(format!("\"type_int\":{}", rec.type_int));
    fields.push(format!("\"type\":\"{}\"", json_escape(&rec.type_name)));
    if let Some(pid) = rec.property_id {
        fields.push(format!("\"propertyid\":{}", pid));
    }
    if let Some(div) = rec.divisible {
        fields.push(format!("\"divisible\":{}", div));
    }
    if let Some(amt) = rec.amount_willets {
        let amt_str = match rec.property_id {
            Some(pid) => state.format_balance(pid, amt),
            None => amt.to_string(),
        };
        fields.push(format!("\"amount\":\"{}\"", amt_str));
    }
    fields.push(format!("\"valid\":{}", rec.valid));
    if let Some(ref reason) = rec.invalid_reason {
        fields.push(format!("\"invalidreason\":\"{}\"", json_escape(reason)));
    }
    fields.push(format!("\"block\":{}", rec.block_height));
    fields.push(format!("\"positioninblock\":{}", rec.position_in_block));
    fields.push(format!("\"confirmations\":{}", confirmations));
    format!("{{{}}}", fields.join(","))
}

fn format_mcqr_binding_json(b: &crate::pq_recovery::IndexedMcqrBinding) -> String {
    format!(
        "{{\"scheme\":{},\"schemename\":\"{}\",\"pqroot\":\"{}\",\"blockheight\":{},\"positioninblock\":{},\"txid\":\"{}\"}}",
        b.scheme as u8,
        crate::pq_recovery::mcqr_scheme_name(b.scheme),
        mastercoin_wire::hex::encode(&b.pq_root),
        b.block_height,
        b.position_in_block,
        json_escape(&b.txid),
    )
}

fn format_pq_claim_report_json(
    state: &OmniState,
    rep: &crate::pq_recovery::VerifiedPqClaimReport,
) -> String {
    let reason_json = match &rep.reason {
        Some(r) => format!("\"{}\"", json_escape(r)),
        None => "null".to_string(),
    };
    let binding_json = match &rep.binding {
        Some(b) => format_mcqr_binding_json(b),
        None => "null".to_string(),
    };
    let height_json = match rep.tree_height {
        Some(h) => h.to_string(),
        None => "null".to_string(),
    };
    let leaf_json = match rep.leaf_index {
        Some(l) => l.to_string(),
        None => "null".to_string(),
    };
    let bal_items: Vec<String> = rep
        .snapshot_balances
        .iter()
        .map(|b| {
            format!(
                "{{\"propertyid\":{},\"name\":\"{}\",\"divisible\":{},\"balance\":\"{}\",\"reserved\":\"{}\",\"frozen\":{}}}",
                b.property_id,
                json_escape(&b.name),
                b.divisible,
                state.format_balance(b.property_id, b.balance_willets),
                state.format_balance(b.property_id, b.reserved_willets),
                b.frozen,
            )
        })
        .collect();
    format!(
        "{{\"valid\":{},\"reason\":{},\"network\":\"{}\",\"address\":\"{}\",\"cutoffheight\":{},\"destination\":\"{}\",\"claimdigest\":\"{}\",\"binding\":{},\"treeheight\":{},\"leafindex\":{},\"snapshotbalances\":[{}]}}",
        rep.valid,
        reason_json,
        json_escape(&rep.network),
        json_escape(&rep.sender),
        rep.cutoff_height,
        json_escape(&rep.new_pq_destination),
        mastercoin_wire::hex::encode(&rep.claim_digest),
        binding_json,
        height_json,
        leaf_json,
        bal_items.join(","),
    )
}

fn format_u128_balance(state: &OmniState, pid: u32, willets: u128) -> String {
    let divisible = state
        .properties
        .get(&pid)
        .map(|p| p.property_type == 2)
        .unwrap_or(true);
    if divisible {
        format!("{}.{:08}", willets / 100_000_000, willets % 100_000_000)
    } else {
        willets.to_string()
    }
}

fn format_proposal_json(
    state: &OmniState,
    p: &crate::voting::IndexedProposal,
    t: &crate::voting::ProposalTally,
) -> String {
    let winning_json = match t.winning_choice {
        Some(c) => c.to_string(),
        None => "null".to_string(),
    };
    let mut opts = Vec::with_capacity(t.option_weights.len());
    for (idx, &w) in t.option_weights.iter().enumerate() {
        opts.push(format!(
            "{{\"choice\":{},\"weight\":\"{}\"}}",
            idx,
            format_u128_balance(state, p.property_id, w)
        ));
    }
    format!(
        "{{\"proposalid\":\"{}\",\"propertyid\":{},\"proposer\":\"{}\",\"proposalblock\":{},\"snapshotheight\":{},\"closeheight\":{},\"optionscount\":{},\"quorumbps\":{},\"thresholdbps\":{},\"flags\":{},\"allowoffchainballots\":{},\"includereserves\":{},\"proposalhash\":\"{}\",\"minproposerbps\":{},\"status\":\"{}\",\"quorummet\":{},\"winningchoice\":{},\"eligiblesupply\":\"{}\",\"participatingweight\":\"{}\",\"abstainweight\":\"{}\",\"nonabstainweight\":\"{}\",\"votercount\":{},\"totalballots\":{},\"options\":[{}]}}",
        json_escape(&p.proposal_id),
        p.property_id,
        json_escape(&p.proposer),
        p.proposal_block,
        p.snapshot_height,
        p.close_height,
        p.options_count,
        p.quorum_bps,
        p.threshold_bps,
        p.flags,
        p.allow_offchain_ballots(),
        p.include_reserves(),
        mastercoin_wire::hex::encode(&p.proposal_hash),
        p.min_proposer_bps,
        t.status.as_str(),
        t.quorum_met,
        winning_json,
        format_u128_balance(state, p.property_id, t.eligible_supply),
        format_u128_balance(state, p.property_id, t.participating_weight),
        format_u128_balance(state, p.property_id, t.abstain_weight),
        format_u128_balance(state, p.property_id, t.non_abstain_weight),
        t.voter_count,
        t.total_ballots,
        opts.join(","),
    )
}

fn format_property_json(state: &OmniState, p: &PropertyInfo) -> String {
    let divisible = p.property_type == 2;
    let fixed = !p.managed && !state.crowdsales.contains_key(&p.property_id);
    let delegate_json = match &p.delegate {
        Some(d) => format!("\"{}\"", json_escape(d)),
        None => "\"\"".to_string(),
    };
    format!(
        "{{\"propertyid\":{},\"name\":\"{}\",\"category\":\"{}\",\"subcategory\":\"{}\",\"data\":\"{}\",\"url\":\"{}\",\"divisible\":{},\"issuer\":\"{}\",\"delegate\":{},\"fixedissuance\":{},\"managedissuance\":{},\"freezingenabled\":{},\"totaltokens\":\"{}\"}}",
        p.property_id,
        json_escape(&p.name),
        json_escape(&p.category),
        json_escape(&p.subcategory),
        json_escape(&p.data),
        json_escape(&p.url),
        divisible,
        json_escape(&p.issuer),
        delegate_json,
        fixed,
        p.managed,
        p.freezing_enabled,
        state.format_balance(p.property_id, p.total_tokens),
    )
}

/// Serialize pre-rendered `items` as a JSON array only if the full `rpc_ok`
/// body (envelope and `id_json` included) stays within `budget` bytes.
/// Stops at the first item that would overflow instead of materializing an
/// over-budget reply; returns `Err(())` so callers fail closed rather than
/// silently truncating.
fn json_array_within_budget(
    items: impl Iterator<Item = String>,
    id_json: &str,
    budget: usize,
) -> Result<String, ()> {
    // Exact `rpc_ok` overhead: `{"result":` + `,"error":null,"id":` + id + `}`.
    let envelope = "{\"result\":".len()
        + ",\"error\":null,\"id\":".len()
        + id_json.len()
        + "}".len();
    if envelope.saturating_add(2) > budget {
        return Err(());
    }
    let mut out = String::from("[");
    let mut first = true;
    for item in items {
        let add = item.len() + usize::from(!first);
        // `+ 1` reserves the closing `]`.
        if envelope
            .saturating_add(out.len())
            .saturating_add(add)
            .saturating_add(1)
            > budget
        {
            return Err(());
        }
        if !first {
            out.push(',');
        }
        first = false;
        out.push_str(&item);
    }
    out.push(']');
    debug_assert!(envelope.saturating_add(out.len()) <= budget);
    Ok(out)
}

fn rpc_ok(id_json: &str, result_json: &str) -> String {
    format!("{{\"result\":{},\"error\":null,\"id\":{}}}", result_json, id_json)
}

fn rpc_err(id_json: &str, code: i32, msg: &str) -> String {
    format!(
        "{{\"result\":null,\"error\":{{\"code\":{},\"message\":\"{}\"}},\"id\":{}}}",
        code,
        json_escape(msg),
        id_json
    )
}

fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    body: &str,
    extra_headers: Option<&str>,
) -> std::io::Result<()> {
    let resp = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{}Connection: close\r\n\r\n{}",
        status,
        reason,
        body.len(),
        extra_headers.unwrap_or(""),
        body
    );
    stream.write_all(resp.as_bytes())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub(crate) fn json_escape(s: &str) -> String {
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

#[derive(Debug, Clone)]
enum JsonParam {
    Str(String),
    Num(String),
    Other,
}

impl JsonParam {
    fn as_str(&self) -> Option<&str> {
        match self {
            JsonParam::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_u32(&self) -> Option<u32> {
        match self {
            JsonParam::Num(n) => n.parse::<u32>().ok(),
            _ => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        match self {
            JsonParam::Num(n) => n.parse::<u64>().ok(),
            _ => None,
        }
    }
}

fn extract_id_token(obj: &str) -> String {
    let Some(rest) = extract_top_level_json_raw(obj, "id") else {
        return "null".to_string();
    };
    let s = rest.trim_start();
    if let Some(after_q) = s.strip_prefix('"') {
        let mut out = String::new();
        let mut esc = false;
        for ch in after_q.chars() {
            if esc {
                match ch {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    '/' => out.push('/'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    other => out.push(other),
                }
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                return format!("\"{}\"", json_escape(&out));
            } else {
                out.push(ch);
            }
        }
        return "null".to_string();
    }
    let tok: String = s
        .chars()
        .take_while(|c| !matches!(c, ',' | '}' | ']' | ' ' | '\t' | '\r' | '\n'))
        .collect();
    if tok == "null" || tok.parse::<i64>().is_ok() {
        tok
    } else {
        "null".to_string()
    }
}

fn extract_params_array(obj: &str) -> Result<Vec<JsonParam>, String> {
    let Some(rest) = extract_top_level_json_raw(obj, "params") else {
        return Ok(Vec::new());
    };
    let s = rest.trim_start();
    let Some(mut inner) = s.strip_prefix('[') else {
        return Err("params must be a JSON array".to_string());
    };
    inner = inner.trim_start();
    if inner.starts_with(']') {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    loop {
        inner = inner.trim_start();
        if inner.starts_with(']') {
            return Err("trailing comma in params array".to_string());
        }
        if inner.starts_with('"') {
            let mut val = String::new();
            let mut esc = false;
            let mut end_idx = None;
            for (idx, ch) in inner[1..].char_indices() {
                if esc {
                    match ch {
                        '"' => val.push('"'),
                        '\\' => val.push('\\'),
                        '/' => val.push('/'),
                        'b' => val.push('\x08'),
                        'f' => val.push('\x0c'),
                        'n' => val.push('\n'),
                        'r' => val.push('\r'),
                        't' => val.push('\t'),
                        other => val.push(other),
                    }
                    esc = false;
                } else if ch == '\\' {
                    esc = true;
                } else if ch == '"' {
                    end_idx = Some(idx + 2);
                    break;
                } else {
                    val.push(ch);
                }
            }
            let Some(ei) = end_idx else {
                return Err("unterminated string in params".to_string());
            };
            out.push(JsonParam::Str(val));
            inner = inner[ei..].trim_start();
        } else if inner.starts_with('{') || inner.starts_with('[') {
            let mut depth = 0usize;
            let mut in_str = false;
            let mut esc = false;
            let mut end_idx = None;
            for (idx, ch) in inner.char_indices() {
                if in_str {
                    if esc {
                        esc = false;
                    } else if ch == '\\' {
                        esc = true;
                    } else if ch == '"' {
                        in_str = false;
                    }
                } else {
                    match ch {
                        '"' => in_str = true,
                        '{' | '[' => depth += 1,
                        '}' | ']' => {
                            depth -= 1;
                            if depth == 0 {
                                end_idx = Some(idx + 1);
                                break;
                            }
                        }
                        _ => {}
                    }
                }
            }
            let Some(ei) = end_idx else {
                return Err("unterminated nested value in params".to_string());
            };
            out.push(JsonParam::Other);
            inner = inner[ei..].trim_start();
        } else {
            let tok_len = inner
                .find(|c: char| matches!(c, ',' | ']' | ' ' | '\t' | '\r' | '\n'))
                .ok_or("unterminated params array")?;
            let tok = &inner[..tok_len];
            if tok.is_empty() {
                return Err("empty token in params".to_string());
            }
            if tok.chars().all(|c| c.is_ascii_digit()) {
                out.push(JsonParam::Num(tok.to_string()));
            } else {
                out.push(JsonParam::Other);
            }
            inner = inner[tok_len..].trim_start();
        }
        if let Some(after_comma) = inner.strip_prefix(',') {
            inner = after_comma;
        } else if inner.starts_with(']') {
            return Ok(out);
        } else {
            return Err("expected ',' or ']' in params".to_string());
        }
    }
}

#[cfg(test)]
mod history_rpc_tests {
    use super::*;
    use crate::parse::ParsedOmniTx;
    use mastercoin_wire::{Network, OmniPayload};
    use std::collections::BTreeMap;

    #[test]
    fn test_tx_history_block_txs_active_markets_and_activations_rpcs() {
        let mut state = OmniState::new(Network::Regtest);
        state.tip_height = 120;
        let tx_issue = "11".repeat(32);
        let tx_invalid = "22".repeat(32);
        let tx_trade = "33".repeat(32);

        // 1. Valid managed issuance at height 105
        let issue_payload = OmniPayload::IssuanceManaged {
            ecosystem: 1,
            property_type: 2,
            previous_property_id: 0,
            category: "Finance".to_string(),
            subcategory: "USD".to_string(),
            name: "TestUSD".to_string(),
            url: String::new(),
            data: String::new(),
        };
        let res_issue = state.apply_tx(
            &ParsedOmniTx {
                txid: tx_issue.clone(),
                sender: "alice".to_string(),
                reference: None,
                stm_outputs: BTreeMap::new(),
                raw_payload: issue_payload.encode(),
                payload: issue_payload,
            },
            105,
        );
        assert!(res_issue.valid);

        // 2. Invalid simple send at height 105 (alice has 0 balance)
        let invalid_payload = OmniPayload::SimpleSend {
            property_id: 3,
            amount: 100_000_000,
        };
        let res_inv = state.apply_tx(
            &ParsedOmniTx {
                txid: tx_invalid.clone(),
                sender: "alice".to_string(),
                reference: Some("bob".to_string()),
                stm_outputs: BTreeMap::new(),
                raw_payload: invalid_payload.encode(),
                payload: invalid_payload,
            },
            105,
        );
        assert!(!res_inv.valid);

        // 3. Grant + resting MetaDEx order at height 106
        let grant_payload = OmniPayload::Grant {
            property_id: 3,
            amount: 500_000_000,
            info: String::new(),
        };
        let _ = state.apply_tx(
            &ParsedOmniTx {
                txid: "44".repeat(32),
                sender: "alice".to_string(),
                reference: Some("alice".to_string()),
                stm_outputs: BTreeMap::new(),
                raw_payload: grant_payload.encode(),
                payload: grant_payload,
            },
            106,
        );
        let trade_payload = OmniPayload::MetaDexTrade {
            property_for_sale: 3,
            amount_for_sale: 200_000_000,
            property_desired: 1,
            amount_desired: 100_000_000,
        };
        let res_trade = state.apply_tx(
            &ParsedOmniTx {
                txid: tx_trade.clone(),
                sender: "alice".to_string(),
                reference: None,
                stm_outputs: BTreeMap::new(),
                raw_payload: trade_payload.encode(),
                payload: trade_payload,
            },
            106,
        );
        assert!(res_trade.valid);

        // omni_gettransaction on valid issuance (with uppercase hex normalization)
        let (st, body) = dispatch_omni_method(
            "omni_gettransaction",
            &[JsonParam::Str(tx_issue.to_ascii_uppercase())],
            "1",
            &state,
        );
        assert_eq!(st, 200, "got: {body}");
        assert!(body.contains("\"valid\":true"), "got: {body}");
        assert!(body.contains("\"propertyid\":3"), "got: {body}");
        assert!(body.contains("\"confirmations\":16"), "got: {body}");

        // omni_gettransaction on invalid send
        let (st, body) = dispatch_omni_method(
            "omni_gettransaction",
            &[JsonParam::Str(tx_invalid.clone())],
            "2",
            &state,
        );
        assert_eq!(st, 200, "got: {body}");
        assert!(body.contains("\"valid\":false"), "got: {body}");
        assert!(body.contains("\"invalidreason\":"), "got: {body}");

        // omni_gettransaction on unknown txid -> -5; malformed txid -> -8
        let (st, body) = dispatch_omni_method(
            "omni_gettransaction",
            &[JsonParam::Str("ff".repeat(32))],
            "3",
            &state,
        );
        assert_eq!(st, 500);
        assert!(body.contains("-5"), "got: {body}");

        let (st, body) = dispatch_omni_method(
            "omni_gettransaction",
            &[JsonParam::Str("not-a-txid".to_string())],
            "4",
            &state,
        );
        assert_eq!(st, 500);
        assert!(body.contains("-8"), "got: {body}");

        // omni_listblocktransactions
        let (st, body) = dispatch_omni_method(
            "omni_listblocktransactions",
            &[JsonParam::Num("105".to_string())],
            "5",
            &state,
        );
        assert_eq!(st, 200, "got: {body}");
        assert!(body.contains(&tx_issue) && body.contains(&tx_invalid), "got: {body}");

        // omni_getactivemarkets
        let (st, body) = dispatch_omni_method("omni_getactivemarkets", &[], "6", &state);
        assert_eq!(st, 200, "got: {body}");
        assert!(body.contains("\"propertyid\":3"), "got: {body}");
        assert!(body.contains("\"desiredpropertyid\":1"), "got: {body}");
        assert!(body.contains("\"amountforsale\":\"2.00000000\""), "got: {body}");

        // omni_getactivations
        let (st, body) = dispatch_omni_method("omni_getactivations", &[], "7", &state);
        assert_eq!(st, 200, "got: {body}");
        assert!(body.contains("\"completedactivations\""), "got: {body}");
        assert!(body.contains("\"featureid\":21"), "got: {body}");
    }

    #[test]
    fn test_rpc_omni_getpayload_and_listblockstransactions() {
        let mut state = OmniState::new(Network::Regtest);
        state.tip_height = 120;
        let tx_issue = "11".repeat(32);
        let tx_send = "aa".repeat(32);
        let tx_grant = "44".repeat(32);

        // Two indexed txs at height 105 (valid issuance + invalid send), one grant at 106.
        let issue_payload = OmniPayload::IssuanceManaged {
            ecosystem: 1,
            property_type: 2,
            previous_property_id: 0,
            category: "Finance".to_string(),
            subcategory: "USD".to_string(),
            name: "TestUSD".to_string(),
            url: String::new(),
            data: String::new(),
        };
        let res_issue = state.apply_tx(
            &ParsedOmniTx {
                txid: tx_issue.clone(),
                sender: "alice".to_string(),
                reference: None,
                stm_outputs: BTreeMap::new(),
                raw_payload: issue_payload.encode(),
                payload: issue_payload,
            },
            105,
        );
        assert!(res_issue.valid);
        let send_payload = OmniPayload::SimpleSend {
            property_id: 3,
            amount: 100_000_000,
        };
        let res_send = state.apply_tx(
            &ParsedOmniTx {
                txid: tx_send.clone(),
                sender: "alice".to_string(),
                reference: Some("bob".to_string()),
                stm_outputs: BTreeMap::new(),
                raw_payload: send_payload.encode(),
                payload: send_payload.clone(),
            },
            105,
        );
        assert!(!res_send.valid);
        let grant_payload = OmniPayload::Grant {
            property_id: 3,
            amount: 500_000_000,
            info: String::new(),
        };
        let res_grant = state.apply_tx(
            &ParsedOmniTx {
                txid: tx_grant.clone(),
                sender: "alice".to_string(),
                reference: Some("alice".to_string()),
                stm_outputs: BTreeMap::new(),
                raw_payload: grant_payload.encode(),
                payload: grant_payload,
            },
            106,
        );
        assert!(res_grant.valid);

        // omni_getpayload on the (invalid) simple send: version 0, type 0, pid 3,
        // 100_000_000 willets -> 16-byte payload, matching `omnicored` raw bytes.
        let expected_hex = mastercoin_wire::hex::encode(&send_payload.encode());
        assert_eq!(expected_hex, "00000000000000030000000005f5e100");
        let (st, body) = dispatch_omni_method(
            "omni_getpayload",
            &[JsonParam::Str(tx_send.clone())],
            "1",
            &state,
        );
        assert_eq!(st, 200, "got: {body}");
        assert!(
            body.contains(&format!("\"payload\":\"{}\"", expected_hex)),
            "got: {body}"
        );
        assert!(body.contains("\"payloadsize\":16"), "got: {body}");

        // Uppercase txid normalizes cleanly.
        let (st, body) = dispatch_omni_method(
            "omni_getpayload",
            &[JsonParam::Str(tx_send.to_ascii_uppercase())],
            "2",
            &state,
        );
        assert_eq!(st, 200, "got: {body}");
        assert!(body.contains("\"payloadsize\":16"), "got: {body}");

        // Unknown txid -> -5 like omni_gettransaction; malformed txid -> -8.
        let (st, body) = dispatch_omni_method(
            "omni_getpayload",
            &[JsonParam::Str("ff".repeat(32))],
            "3",
            &state,
        );
        assert_eq!(st, 500);
        assert!(body.contains("-5"), "got: {body}");

        let (st, body) = dispatch_omni_method(
            "omni_getpayload",
            &[JsonParam::Str("not-a-txid".to_string())],
            "4",
            &state,
        );
        assert_eq!(st, 500);
        assert!(body.contains("-8"), "got: {body}");

        // Wrong arity and non-string txid -> -32602.
        for (params, id) in [
            (vec![], "5"),
            (
                vec![
                    JsonParam::Str(tx_send.clone()),
                    JsonParam::Str(tx_send.clone()),
                ],
                "6",
            ),
            (vec![JsonParam::Num("105".to_string())], "7"),
        ] {
            let (st, body) = dispatch_omni_method("omni_getpayload", &params, id, &state);
            assert_eq!(st, 500, "got: {body}");
            assert!(body.contains("-32602"), "got: {body}");
        }

        // omni_listblockstransactions over [105, 106]: ascending block, then position order.
        let (st, body) = dispatch_omni_method(
            "omni_listblockstransactions",
            &[
                JsonParam::Num("105".to_string()),
                JsonParam::Num("106".to_string()),
            ],
            "8",
            &state,
        );
        assert_eq!(st, 200, "got: {body}");
        let pos_issue = body.find(tx_issue.as_str()).expect("issue txid in body");
        let pos_send = body.find(tx_send.as_str()).expect("send txid in body");
        let pos_grant = body.find(tx_grant.as_str()).expect("grant txid in body");
        assert!(
            pos_issue < pos_send && pos_send < pos_grant,
            "block order violated, got: {body}"
        );

        // Single-block range and empty range.
        let (st, body) = dispatch_omni_method(
            "omni_listblockstransactions",
            &[
                JsonParam::Num("106".to_string()),
                JsonParam::Num("106".to_string()),
            ],
            "9",
            &state,
        );
        assert_eq!(st, 200, "got: {body}");
        assert!(body.contains(&tx_grant), "got: {body}");
        assert!(!body.contains(&tx_send), "got: {body}");

        let (st, body) = dispatch_omni_method(
            "omni_listblockstransactions",
            &[
                JsonParam::Num("107".to_string()),
                JsonParam::Num("110".to_string()),
            ],
            "10",
            &state,
        );
        assert_eq!(st, 200, "got: {body}");
        assert!(body.contains("\"result\":[]"), "got: {body}");

        // firstblock > lastblock -> -32602.
        let (st, body) = dispatch_omni_method(
            "omni_listblockstransactions",
            &[
                JsonParam::Num("106".to_string()),
                JsonParam::Num("105".to_string()),
            ],
            "11",
            &state,
        );
        assert_eq!(st, 500);
        assert!(body.contains("-32602"), "got: {body}");

        // Over-limit span (10001 blocks) -> -8; exact-limit span (10000 blocks) -> 200.
        let (st, body) = dispatch_omni_method(
            "omni_listblockstransactions",
            &[
                JsonParam::Num("0".to_string()),
                JsonParam::Num("10000".to_string()),
            ],
            "12",
            &state,
        );
        assert_eq!(st, 500);
        assert!(body.contains("-8"), "got: {body}");

        let (st, body) = dispatch_omni_method(
            "omni_listblockstransactions",
            &[
                JsonParam::Num("0".to_string()),
                JsonParam::Num("9999".to_string()),
            ],
            "13",
            &state,
        );
        assert_eq!(st, 200, "got: {body}");
        assert!(body.contains(&tx_grant), "got: {body}");

        // Bad params: wrong arity, non-numeric heights -> -32602.
        for (params, id) in [
            (vec![JsonParam::Num("105".to_string())], "14"),
            (
                vec![
                    JsonParam::Num("105".to_string()),
                    JsonParam::Num("106".to_string()),
                    JsonParam::Num("107".to_string()),
                ],
                "15",
            ),
            (
                vec![
                    JsonParam::Str("105".to_string()),
                    JsonParam::Num("106".to_string()),
                ],
                "16",
            ),
            (vec![JsonParam::Other, JsonParam::Other], "17"),
        ] {
            let (st, body) =
                dispatch_omni_method("omni_listblockstransactions", &params, id, &state);
            assert_eq!(st, 500, "got: {body}");
            assert!(body.contains("-32602"), "got: {body}");
        }
    }

    #[test]
    fn test_rpc_listblocktransactions_rejects_heights_above_tip() {
        let call = |state: &OmniState, height: &str| {
            dispatch_omni_method(
                "omni_listblocktransactions",
                &[JsonParam::Num(height.to_string())],
                "1",
                state,
            )
        };
        let out_of_range = (500, rpc_err("1", -8, "Block height is out of range"));

        let mut idx = crate::state::ReorgSafeIndexer::new(Network::Regtest, 8);
        let payload = OmniPayload::SimpleSend {
            property_id: 1,
            amount: 1,
        };
        let txid = "aa".repeat(32);
        let tx = ParsedOmniTx {
            txid: txid.clone(),
            sender: "alice".to_string(),
            reference: Some("bob".to_string()),
            stm_outputs: BTreeMap::new(),
            raw_payload: payload.encode(),
            payload,
        };
        let listed = (200, rpc_ok("1", &format!("[\"{txid}\"]")));
        let empty = (200, rpc_ok("1", "[]"));

        idx.connect_block(100, "h100".to_string(), &[]);
        assert_eq!(call(&idx.state, "101"), out_of_range);
        assert_eq!(call(&idx.state, &u32::MAX.to_string()), out_of_range);

        // The tip itself is served, with or without Omni transactions.
        assert_eq!(call(&idx.state, "100"), empty);
        idx.connect_block(101, "h101".to_string(), &[tx]);
        assert_eq!(call(&idx.state, "101"), listed);
        assert_eq!(call(&idx.state, "100"), empty);
        assert_eq!(call(&idx.state, "102"), out_of_range);

        // A rolled-back block is above the tip again.
        idx.rollback_to_before(101).expect("rollback");
        assert_eq!(call(&idx.state, "101"), out_of_range);
        assert_eq!(call(&idx.state, "100"), empty);
    }

    #[test]
    fn test_json_array_within_budget_exact_boundary() {
        let items = || vec!["\"aa\"".to_string(), "\"bb\"".to_string()].into_iter();
        let exact = rpc_ok("1", "[\"aa\",\"bb\"]").len();
        assert_eq!(
            json_array_within_budget(items(), "1", exact).unwrap(),
            "[\"aa\",\"bb\"]"
        );
        assert_eq!(json_array_within_budget(items(), "1", exact - 1), Err(()));

        let empty_exact = rpc_ok("1", "[]").len();
        assert_eq!(
            json_array_within_budget(std::iter::empty::<String>(), "1", empty_exact).unwrap(),
            "[]"
        );
        assert_eq!(
            json_array_within_budget(std::iter::empty::<String>(), "1", empty_exact - 1),
            Err(())
        );

        // A longer `id` consumes envelope budget, so the same array no longer fits.
        let long_id = "\"a-longer-id\"";
        assert_eq!(json_array_within_budget(items(), long_id, exact), Err(()));
        assert!(json_array_within_budget(
            items(),
            long_id,
            rpc_ok(long_id, "[\"aa\",\"bb\"]").len()
        )
        .is_ok());
    }

    #[test]
    fn test_rpc_listblockstransactions_response_byte_budget() {
        use crate::state::{MAX_LIST_BLOCK_TXS_RESPONSE_BYTES, PROXY_DEFAULT_MAX_RESPONSE_BYTES};

        // A range whose reply fits is unchanged, in ascending block order.
        let mut small = OmniState::new(Network::Regtest);
        let tx_a = "aa".repeat(32);
        let tx_b = "bb".repeat(32);
        let tx_c = "cc".repeat(32);
        small
            .block_txs
            .insert(200, vec![tx_a.clone(), tx_b.clone()]);
        small.block_txs.insert(201, vec![tx_c.clone()]);
        let (st, body) = dispatch_omni_method(
            "omni_listblockstransactions",
            &[
                JsonParam::Num("200".to_string()),
                JsonParam::Num("201".to_string()),
            ],
            "1",
            &small,
        );
        assert_eq!(st, 200, "got: {body}");
        assert_eq!(
            body,
            rpc_ok("1", &format!("[\"{}\",\"{}\",\"{}\"]", tx_a, tx_b, tx_c))
        );
        assert!(body.len() <= MAX_LIST_BLOCK_TXS_RESPONSE_BYTES);
        assert!(body.len() < PROXY_DEFAULT_MAX_RESPONSE_BYTES);

        // The pre-existing over-limit span error still fires with its own message.
        let (st, body) = dispatch_omni_method(
            "omni_listblockstransactions",
            &[
                JsonParam::Num("0".to_string()),
                JsonParam::Num("10000".to_string()),
            ],
            "2",
            &small,
        );
        assert_eq!(st, 500);
        assert!(body.contains("\"code\":-8"), "got: {body}");
        assert!(
            body.contains("block range exceeds maximum of 10000 blocks"),
            "got: {body}"
        );

        // Tight fit: the maximum whole txids (66 bytes each, 67 with comma)
        // whose full envelope fits the budget is served in full.
        let envelope = rpc_ok("1", "[]").len() - 2;
        let max_n = (MAX_LIST_BLOCK_TXS_RESPONSE_BYTES - envelope - 1) / 67;
        assert!(max_n > 0);
        let mut state = OmniState::new(Network::Regtest);
        state.block_txs.insert(
            200,
            (0..max_n).map(|i| format!("{:064x}", i)).collect(),
        );
        let (st, body) = dispatch_omni_method(
            "omni_listblockstransactions",
            &[
                JsonParam::Num("200".to_string()),
                JsonParam::Num("200".to_string()),
            ],
            "1",
            &state,
        );
        assert_eq!(st, 200);
        assert!(body.len() <= MAX_LIST_BLOCK_TXS_RESPONSE_BYTES);
        assert!(body.len() < PROXY_DEFAULT_MAX_RESPONSE_BYTES);
        // Tight: one more 67-byte txid entry would not have fit.
        assert!(body.len() + 67 > MAX_LIST_BLOCK_TXS_RESPONSE_BYTES);
        drop(body);

        // One more txid: fail closed with `-8`, never a truncated array.
        state
            .block_txs
            .get_mut(&200)
            .unwrap()
            .push(format!("{:064x}", max_n));
        let (st, body) = dispatch_omni_method(
            "omni_listblockstransactions",
            &[
                JsonParam::Num("200".to_string()),
                JsonParam::Num("200".to_string()),
            ],
            "1",
            &state,
        );
        assert_eq!(st, 500);
        assert!(body.contains("\"code\":-8"), "got: {body}");
        assert!(body.contains("use a smaller block range"), "got: {body}");
        assert!(body.contains("\"result\":null"), "got: {body}");
        assert!(!body.contains("\"result\":["), "got: {body}");
        assert!(body.len() < PROXY_DEFAULT_MAX_RESPONSE_BYTES);

        // A smaller range over the same state is still served.
        let (st, body) = dispatch_omni_method(
            "omni_listblockstransactions",
            &[
                JsonParam::Num("201".to_string()),
                JsonParam::Num("202".to_string()),
            ],
            "3",
            &state,
        );
        assert_eq!(st, 200, "got: {body}");
        assert!(body.contains("\"result\":[]"), "got: {body}");
    }

    /// `n` holders of #3 (`h0000000`, `h0000001`, ...), each one 8-decimal unit.
    fn holder_state(n: usize) -> OmniState {
        let mut state = OmniState::new(Network::Regtest);
        let payload = OmniPayload::IssuanceManaged {
            ecosystem: 1,
            property_type: 2,
            previous_property_id: 0,
            category: String::new(),
            subcategory: String::new(),
            name: "TestUSD".to_string(),
            url: String::new(),
            data: String::new(),
        };
        let res = state.apply_tx(
            &ParsedOmniTx {
                txid: "11".repeat(32),
                sender: "issuer".to_string(),
                reference: None,
                stm_outputs: BTreeMap::new(),
                raw_payload: payload.encode(),
                payload,
            },
            100,
        );
        assert!(res.valid);
        for i in 0..n {
            state.balances.insert((format!("h{i:07}"), 3), 100_000_000);
        }
        state
    }

    fn holders_call(state: &OmniState, params: &[JsonParam]) -> (u16, String) {
        dispatch_omni_method("omni_getallbalancesforid", params, "1", state)
    }

    fn num(n: impl ToString) -> JsonParam {
        JsonParam::Num(n.to_string())
    }

    fn text(s: &str) -> JsonParam {
        JsonParam::Str(s.to_string())
    }

    /// Addresses in reply order.
    fn reply_addresses(body: &str) -> Vec<String> {
        body.split("\"address\":\"")
            .skip(1)
            .map(|s| s[..s.find('"').unwrap()].to_string())
            .collect()
    }

    #[test]
    fn test_rpc_getallbalancesforid_pages_join_to_full_list() {
        let mut state = holder_state(0);
        // Balance only, reserved only, both, frozen, and a neighbour that extends
        // another holder's address.
        for (addr, bal, res) in [
            ("addr1", 5, 0),
            ("addr10", 0, 7),
            ("addr2", 3, 4),
            ("addr3", 9, 0),
            ("addr4", 0, 1),
        ] {
            if bal > 0 {
                state.balances.insert((addr.to_string(), 3), bal);
            }
            if res > 0 {
                state.reserved.insert((addr.to_string(), 3), res);
            }
        }
        state.frozen.insert(("addr3".to_string(), 3));
        // Never listed: zero entries, and holders of other properties only.
        state.balances.insert(("addr0".to_string(), 3), 0);
        state.reserved.insert(("addr5".to_string(), 3), 0);
        state.balances.insert(("addr1".to_string(), 1), 8);
        state.balances.insert(("addr11".to_string(), 1), 8);
        state.balances.insert(("addr2".to_string(), 4), 8);

        let entry = |addr: &str, bal: u64, res: u64, frz: u64| {
            format!(
                "{{\"address\":\"{addr}\",\"balance\":\"{}\",\"reserved\":\"{}\",\"frozen\":\"{}\"}}",
                state.format_balance(3, bal),
                state.format_balance(3, res),
                state.format_balance(3, frz)
            )
        };
        let entries = [
            entry("addr1", 5, 0, 0),
            entry("addr10", 0, 7, 0),
            entry("addr2", 3, 4, 0),
            entry("addr3", 9, 0, 9),
            entry("addr4", 0, 1, 0),
        ];
        let (st, full) = holders_call(&state, &[num(3)]);
        assert_eq!(st, 200, "got: {full}");
        assert_eq!(full, rpc_ok("1", &format!("[{}]", entries.join(","))));

        for count in 1..=entries.len() + 1 {
            let mut joined: Vec<String> = Vec::new();
            let mut after: Option<String> = None;
            loop {
                let mut params = vec![num(3), num(count)];
                params.extend(after.as_deref().map(text));
                let (st, body) = holders_call(&state, &params);
                assert_eq!(st, 200, "got: {body}");
                let page = reply_addresses(&body);
                let from = joined.len();
                let to = entries.len().min(from + count);
                assert_eq!(
                    body,
                    rpc_ok("1", &format!("[{}]", entries[from..to].join(","))),
                    "count {count}, after {after:?}"
                );
                if page.is_empty() {
                    break;
                }
                // A page that does not move forward would loop forever.
                assert!(after.as_ref() < page.last(), "count {count}, after {after:?}");
                after = page.last().cloned();
                joined.extend(page);
            }
            assert_eq!(joined, reply_addresses(&full), "count {count}");
        }

        // `startafter` need not be a holder: it may have sold out between pages.
        let (_, body) = holders_call(&state, &[num(3), num(1), text("addr15")]);
        assert_eq!(reply_addresses(&body), ["addr2"]);
        // Past the last holder is an empty page, not an error.
        let (st, body) = holders_call(&state, &[num(3), num(1), text("zzz")]);
        assert_eq!((st, body), (200, rpc_ok("1", "[]")));
    }

    #[test]
    fn test_rpc_getallbalancesforid_rejects_bad_paging_params() {
        use crate::state::MAX_HOLDER_LIST_COUNT;

        let state = holder_state(2);
        let long = "a".repeat(129);
        for (params, code, msg) in [
            (vec![], -32602, "requires [propertyid, count?, startafter?]"),
            (
                vec![num(3), num(1), text("a"), num(1)],
                -32602,
                "requires [propertyid, count?, startafter?]",
            ),
            (vec![num(3), text("1")], -32602, "count must be a u32"),
            (vec![num(3), num(-1)], -32602, "count must be a u32"),
            (vec![num(3), num(0)], -8, "count must be 1..=10000"),
            (
                vec![num(3), num(MAX_HOLDER_LIST_COUNT + 1)],
                -8,
                "count must be 1..=10000",
            ),
            (
                vec![num(3), num(1), num(1)],
                -32602,
                "startafter must be a string",
            ),
            (vec![num(3), num(1), text("")], -8, "printable ASCII"),
            (vec![num(3), num(1), text("a b")], -8, "printable ASCII"),
            (vec![num(3), num(1), text(&long)], -8, "printable ASCII"),
            (
                vec![num(99), num(1)],
                -8,
                "Property identifier does not exist",
            ),
        ] {
            let (st, body) = holders_call(&state, &params);
            assert_eq!(st, 500, "{params:?} got: {body}");
            assert!(
                body.contains(&format!("\"code\":{code},")) && body.contains(msg),
                "{params:?} got: {body}"
            );
        }
        let (st, _) = holders_call(&state, &[num(3), num(MAX_HOLDER_LIST_COUNT)]);
        assert_eq!(st, 200);
        let (st, _) = holders_call(&state, &[num(3), num(1), text(&long[..128])]);
        assert_eq!(st, 200);
    }

    #[test]
    fn test_rpc_getallbalancesforid_response_byte_budget() {
        use crate::state::{
            MAX_HOLDER_LIST_COUNT, MAX_HOLDER_LIST_RESPONSE_BYTES, PROXY_DEFAULT_MAX_RESPONSE_BYTES,
        };

        assert_eq!(MAX_HOLDER_LIST_RESPONSE_BYTES, 7 * 1024 * 1024);
        // Every entry is the same size, so the largest list that fits is exact.
        let (_, one) = holders_call(&holder_state(1), &[num(3)]);
        let envelope = rpc_ok("1", "[]").len();
        let entry = one.len() - envelope;
        let max_n = (MAX_HOLDER_LIST_RESPONSE_BYTES - envelope + 1) / (entry + 1);

        let mut state = holder_state(max_n);
        let (st, body) = holders_call(&state, &[num(3)]);
        assert_eq!(st, 200);
        assert!(body.len() <= MAX_HOLDER_LIST_RESPONSE_BYTES);
        assert!(body.len() + entry + 1 > MAX_HOLDER_LIST_RESPONSE_BYTES);
        assert_eq!(reply_addresses(&body).len(), max_n);

        // One more holder: `-8`, never a partial list.
        state
            .balances
            .insert((format!("h{max_n:07}"), 3), 100_000_000);
        let (st, body) = holders_call(&state, &[num(3)]);
        assert_eq!(st, 500);
        assert!(
            body.starts_with("{\"result\":null,\"error\":{\"code\":-8,")
                && body.contains("page with [propertyid, count, startafter]"),
            "got: {body}"
        );

        // The same list is still readable in full by paging.
        let mut seen = Vec::new();
        loop {
            let mut params = vec![num(3), num(MAX_HOLDER_LIST_COUNT)];
            params.extend(seen.last().map(|a: &String| text(a)));
            let (st, body) = holders_call(&state, &params);
            assert_eq!(st, 200);
            assert!(body.len() < PROXY_DEFAULT_MAX_RESPONSE_BYTES);
            let page = reply_addresses(&body);
            if page.is_empty() {
                break;
            }
            assert!(page.len() <= MAX_HOLDER_LIST_COUNT as usize);
            assert!(seen.last() < page.last(), "page did not move forward");
            seen.extend(page);
        }
        let want: Vec<String> = (0..=max_n).map(|i| format!("h{i:07}")).collect();
        assert_eq!(seen, want);

        // The budget also covers a page, here squeezed by an oversized echoed id.
        let long_id = format!("\"{}\"", "i".repeat(MAX_HOLDER_LIST_RESPONSE_BYTES));
        let (st, body) =
            dispatch_omni_method("omni_getallbalancesforid", &[num(3), num(1)], &long_id, &state);
        assert_eq!(st, 500);
        assert!(body.contains("use a smaller count"));
    }

    #[test]
    fn test_rpc_omni_getpayload_serves_raw_onchain_bytes() {
        use crate::parse::parse_class_c_tx;
        use mastercoin_wire::script::omni_class_c_script;
        use mastercoin_wire::{hex, Address, OutPoint, Transaction, TxIn, TxOut};

        let recip = Address::p2pkh_from_pubkey(&[0x02; 33], Network::Regtest);
        let sender = Address::p2pkh_from_pubkey(&[0x03; 33], Network::Regtest).encode();

        // Build a Class C tx whose OP_RETURN carries `raw_hex` verbatim, like a
        // real historical transaction, and parse it through the production path.
        let parse_raw = |raw_hex: &str| {
            let raw = hex::decode(raw_hex).unwrap();
            let tx = Transaction {
                version: 2,
                inputs: vec![TxIn {
                    previous_output: OutPoint {
                        txid: [0x11; 32],
                        vout: 0,
                    },
                    script_sig: Vec::new(),
                    sequence: 0xffff_fffe,
                    witness: Vec::new(),
                }],
                outputs: vec![
                    TxOut {
                        value: 0,
                        script_pubkey: omni_class_c_script(&raw, true).unwrap(),
                    },
                    TxOut {
                        value: 546,
                        script_pubkey: recip.script_pubkey(),
                    },
                ],
                lock_time: 0,
            };
            parse_class_c_tx(&tx, sender.clone(), Network::Regtest, 0)
                .expect("parse must succeed")
                .expect("must be an omni tx")
        };

        // 1. Version 0 DEx sell offer: 33 raw bytes. Re-encoding would emit the
        // 34-byte version 1 form with a `sub_action` byte appended.
        let dex_raw = "00000014000000010000000005f5e1000000000001312d000a0000000000002710";
        let dex = parse_raw(dex_raw);
        assert_eq!(hex::encode(&dex.raw_payload), dex_raw);
        assert_eq!(
            hex::encode(&dex.payload.encode()),
            "00010014000000010000000005f5e1000000000001312d000a000000000000271000"
        );

        // 2. Simple send with trailing bytes: 20 raw bytes. Re-encoding drops them.
        let send_raw = "00000000000000020000000000989680deadbeef";
        let send = parse_raw(send_raw);
        assert_eq!(hex::encode(&send.raw_payload), send_raw);
        assert_eq!(
            hex::encode(&send.payload.encode()),
            "00000000000000020000000000989680"
        );

        let mut state = OmniState::new(Network::Regtest);
        state.tip_height = 120;
        state.apply_tx(&dex, 105);
        state.apply_tx(&send, 105);

        for (parsed, raw_hex, size) in [(&dex, dex_raw, 33), (&send, send_raw, 20)] {
            let (st, body) = dispatch_omni_method(
                "omni_getpayload",
                &[JsonParam::Str(parsed.txid.clone())],
                "1",
                &state,
            );
            assert_eq!(st, 200, "got: {body}");
            assert!(
                body.contains(&format!("\"payload\":\"{}\"", raw_hex)),
                "got: {body}"
            );
            assert!(
                body.contains(&format!("\"payloadsize\":{}", size)),
                "got: {body}"
            );
        }
    }

    #[test]
    fn test_rpc_omni_getaddresstxhistory_indexes_send_to_many_recipients() {
        use crate::state::ReorgSafeIndexer;

        let mut idx = ReorgSafeIndexer::new(Network::Regtest, 8);
        // Fund alice: managed issuance of property 3 plus a self-send grant.
        let issue_payload = OmniPayload::IssuanceManaged {
            ecosystem: 1,
            property_type: 2,
            previous_property_id: 0,
            category: "Finance".to_string(),
            subcategory: "USD".to_string(),
            name: "TestUSD".to_string(),
            url: String::new(),
            data: String::new(),
        };
        let grant_payload = OmniPayload::Grant {
            property_id: 3,
            amount: 1_000_000_000,
            info: String::new(),
        };
        let r105 = idx.connect_block(
            105,
            "h105".into(),
            &[
                ParsedOmniTx {
                    txid: "11".repeat(32),
                    sender: "alice".to_string(),
                    reference: None,
                    stm_outputs: BTreeMap::new(),
                    raw_payload: issue_payload.encode(),
                    payload: issue_payload,
                },
                ParsedOmniTx {
                    txid: "22".repeat(32),
                    sender: "alice".to_string(),
                    reference: Some("alice".to_string()),
                    stm_outputs: BTreeMap::new(),
                    raw_payload: grant_payload.encode(),
                    payload: grant_payload,
                },
            ],
        );
        assert!(r105.iter().all(|r| r.valid), "{r105:?}");

        // Type 7 paying three addresses. The reference overlaps one leg (the
        // highest vout), as production parsing would set it, exercising dedup:
        // that recipient must still see the tx exactly once.
        let mut stm_outputs = BTreeMap::new();
        stm_outputs.insert(1u8, "bob".to_string());
        stm_outputs.insert(2u8, "carol".to_string());
        stm_outputs.insert(3u8, "dave".to_string());
        let stm_payload = OmniPayload::SendToMany {
            property_id: 3,
            outputs: vec![(1, 100_000_000), (2, 100_000_000), (3, 100_000_000)],
        };
        let tx_stm = "77".repeat(32);
        let r106 = idx.connect_block(
            106,
            "h106".into(),
            &[ParsedOmniTx {
                txid: tx_stm.clone(),
                sender: "alice".to_string(),
                reference: Some("dave".to_string()),
                stm_outputs,
                raw_payload: stm_payload.encode(),
                payload: stm_payload,
            }],
        );
        assert!(r106[0].valid, "{r106:?}");

        for addr in ["alice", "bob", "carol", "dave"] {
            let (st, body) = dispatch_omni_method(
                "omni_getaddresstxhistory",
                &[JsonParam::Str(addr.to_string())],
                "1",
                &idx.state,
            );
            assert_eq!(st, 200, "got: {body}");
            assert!(
                body.contains(&tx_stm),
                "{addr} must see the STM tx, got: {body}"
            );
            assert_eq!(
                body.matches(tx_stm.as_str()).count(),
                1,
                "{addr} must see the STM tx exactly once, got: {body}"
            );
        }

        // An uninvolved address sees nothing.
        let (st, body) = dispatch_omni_method(
            "omni_getaddresstxhistory",
            &[JsonParam::Str("mallory".to_string())],
            "2",
            &idx.state,
        );
        assert_eq!(st, 200, "got: {body}");
        assert!(!body.contains(&tx_stm), "got: {body}");
    }

    #[test]
    fn test_address_tx_history_iterator_bounds_work_and_count_zero() {
        let mut state = OmniState::new(Network::Regtest);
        state.tip_height = 500;
        // 60 indexed sends alice -> bob (invalid for lack of balance, still indexed).
        for i in 0..60u32 {
            let payload = OmniPayload::SimpleSend {
                property_id: 1,
                amount: 1_000,
            };
            state.apply_tx(
                &ParsedOmniTx {
                    txid: format!("{:064x}", i),
                    sender: "alice".to_string(),
                    reference: Some("bob".to_string()),
                    stm_outputs: BTreeMap::new(),
                    raw_payload: payload.encode(),
                    payload,
                },
                100,
            );
        }

        // Full history stays newest-first with identical contents.
        let full: Vec<String> = state
            .address_tx_history("alice", 0, 999_999_999)
            .map(|rec| rec.txid.clone())
            .collect();
        assert_eq!(full.len(), 60);
        assert_eq!(full[0], format!("{:064x}", 59));
        assert_eq!(full[59], format!("{:064x}", 0));

        // A small take over the long history returns the same prefix.
        let page: Vec<String> = state
            .address_tx_history("alice", 0, 999_999_999)
            .skip(2)
            .take(3)
            .map(|rec| rec.txid.clone())
            .collect();
        assert_eq!(page, full[2..5]);

        // The iterator stops early: pulling 3 items walks only 3 records out of 60.
        let mut pulled = 0u32;
        let taken: Vec<_> = state
            .address_tx_history("alice", 0, 999_999_999)
            .inspect(|_| pulled += 1)
            .take(3)
            .collect();
        assert_eq!(taken.len(), 3);
        assert_eq!(pulled, 3);

        // count=0 returns [] at once via RPC.
        let (st, body) = dispatch_omni_method(
            "omni_getaddresstxhistory",
            &[
                JsonParam::Str("alice".to_string()),
                JsonParam::Num("0".to_string()),
            ],
            "1",
            &state,
        );
        assert_eq!(st, 200, "got: {body}");
        assert!(body.contains("\"result\":[]"), "got: {body}");
    }

    #[test]
    fn test_rpc_omni_getaddresstxhistory_pagination_filters_and_reorg() {
        use crate::state::ReorgSafeIndexer;

        let mut idx = ReorgSafeIndexer::new(Network::Regtest, 8);
        let mk = |txid: &str,
                  sender: &str,
                  reference: Option<&str>,
                  payload: OmniPayload| {
            let raw_payload = payload.encode();
            ParsedOmniTx {
                txid: txid.to_string(),
                sender: sender.to_string(),
                reference: reference.map(|s| s.to_string()),
                stm_outputs: BTreeMap::new(),
                raw_payload,
                payload,
            }
        };
        let tx_issue = "11".repeat(32);
        let tx_grant = "22".repeat(32);
        let tx_s1 = "aa".repeat(32);
        let tx_s2 = "bb".repeat(32);
        let tx_s3 = "cc".repeat(32);
        let tx_s4 = "dd".repeat(32);

        let b105 = vec![
            mk(
                &tx_issue,
                "alice",
                None,
                OmniPayload::IssuanceManaged {
                    ecosystem: 1,
                    property_type: 2,
                    previous_property_id: 0,
                    category: "Finance".to_string(),
                    subcategory: "USD".to_string(),
                    name: "TestUSD".to_string(),
                    url: String::new(),
                    data: String::new(),
                },
            ),
            // Self-send grant (sender == reference) must be indexed exactly once.
            mk(
                &tx_grant,
                "alice",
                Some("alice"),
                OmniPayload::Grant {
                    property_id: 3,
                    amount: 500_000_000,
                    info: String::new(),
                },
            ),
            mk(
                &tx_s1,
                "alice",
                Some("bob"),
                OmniPayload::SimpleSend {
                    property_id: 3,
                    amount: 100_000_000,
                },
            ),
        ];
        let b106 = vec![
            mk(
                &tx_s2,
                "alice",
                Some("bob"),
                OmniPayload::SimpleSend {
                    property_id: 3,
                    amount: 50_000_000,
                },
            ),
            mk(
                &tx_s3,
                "bob",
                Some("carol"),
                OmniPayload::SimpleSend {
                    property_id: 3,
                    amount: 10_000_000,
                },
            ),
        ];
        let b107 = vec![mk(
            &tx_s4,
            "alice",
            Some("carol"),
            OmniPayload::SimpleSend {
                property_id: 3,
                amount: 25_000_000,
            },
        )];
        for (height, txs) in [(105u32, &b105), (106, &b106), (107, &b107)] {
            let res = idx.connect_block(height, format!("h{height}"), txs);
            assert!(res.iter().all(|r| r.valid), "height {height}: {res:?}");
        }

        // 1. Full history, most recent first: s4(107) > s2(106) > s1(105) > grant(105) > issue(105).
        let (st, alice_full) = dispatch_omni_method(
            "omni_getaddresstxhistory",
            &[JsonParam::Str("alice".to_string())],
            "1",
            &idx.state,
        );
        assert_eq!(st, 200, "got: {alice_full}");
        let pos = |txid: &str| alice_full.find(txid).expect("txid in body");
        assert!(
            pos(&tx_s4) < pos(&tx_s2)
                && pos(&tx_s2) < pos(&tx_s1)
                && pos(&tx_s1) < pos(&tx_grant)
                && pos(&tx_grant) < pos(&tx_issue),
            "most-recent-first violated, got: {alice_full}"
        );
        assert_eq!(
            alice_full.matches(tx_grant.as_str()).count(),
            1,
            "self-send must be indexed once, got: {alice_full}"
        );
        assert!(
            alice_full.contains("\"sendingaddress\":\"alice\""),
            "got: {alice_full}"
        );
        assert!(
            alice_full.contains("\"referenceaddress\":\"bob\""),
            "got: {alice_full}"
        );
        assert!(alice_full.contains("\"valid\":true"), "got: {alice_full}");
        assert!(alice_full.contains("\"type_int\":0"), "got: {alice_full}");
        assert!(
            alice_full.contains("\"confirmations\":1"),
            "got: {alice_full}"
        );

        // 2. Bob sees s3 (sender) plus s2/s1 (reference) — never alice-only issuance/grant.
        let (st, bob_full) = dispatch_omni_method(
            "omni_getaddresstxhistory",
            &[JsonParam::Str("bob".to_string())],
            "2",
            &idx.state,
        );
        assert_eq!(st, 200, "got: {bob_full}");
        let bpos = |txid: &str| bob_full.find(txid).expect("txid in body");
        assert!(
            bpos(&tx_s3) < bpos(&tx_s2) && bpos(&tx_s2) < bpos(&tx_s1),
            "got: {bob_full}"
        );
        assert!(
            !bob_full.contains(&tx_issue) && !bob_full.contains(&tx_grant),
            "got: {bob_full}"
        );

        // 3. Pagination: skip 1, count 2 over alice => [s2, s1].
        let (st, page) = dispatch_omni_method(
            "omni_getaddresstxhistory",
            &[
                JsonParam::Str("alice".to_string()),
                JsonParam::Num("2".to_string()),
                JsonParam::Num("1".to_string()),
            ],
            "3",
            &idx.state,
        );
        assert_eq!(st, 200, "got: {page}");
        assert!(
            page.contains(&tx_s2) && page.contains(&tx_s1),
            "got: {page}"
        );
        assert!(
            !page.contains(&tx_s4)
                && !page.contains(&tx_grant)
                && !page.contains(&tx_issue),
            "got: {page}"
        );
        // count 0 and over-long skip both yield an empty result.
        for (params, id) in [
            (
                vec![
                    JsonParam::Str("alice".to_string()),
                    JsonParam::Num("0".to_string()),
                ],
                "4",
            ),
            (
                vec![
                    JsonParam::Str("alice".to_string()),
                    JsonParam::Num("10".to_string()),
                    JsonParam::Num("99".to_string()),
                ],
                "5",
            ),
        ] {
            let (st, body) =
                dispatch_omni_method("omni_getaddresstxhistory", &params, id, &idx.state);
            assert_eq!(st, 200, "got: {body}");
            assert!(body.contains("\"result\":[]"), "got: {body}");
        }

        // 4. Block range filters (inclusive on both ends).
        let (st, h106) = dispatch_omni_method(
            "omni_getaddresstxhistory",
            &[
                JsonParam::Str("alice".to_string()),
                JsonParam::Num("10".to_string()),
                JsonParam::Num("0".to_string()),
                JsonParam::Num("106".to_string()),
                JsonParam::Num("106".to_string()),
            ],
            "6",
            &idx.state,
        );
        assert_eq!(st, 200, "got: {h106}");
        assert!(h106.contains(&tx_s2), "got: {h106}");
        assert!(!h106.contains(&tx_s1) && !h106.contains(&tx_s4), "got: {h106}");

        // Open-ended startblock (endblock defaults to 999999999).
        let (st, from107) = dispatch_omni_method(
            "omni_getaddresstxhistory",
            &[
                JsonParam::Str("alice".to_string()),
                JsonParam::Num("10".to_string()),
                JsonParam::Num("0".to_string()),
                JsonParam::Num("107".to_string()),
            ],
            "7",
            &idx.state,
        );
        assert_eq!(st, 200, "got: {from107}");
        assert!(from107.contains(&tx_s4), "got: {from107}");
        assert!(!from107.contains(&tx_s2), "got: {from107}");

        let (st, empty) = dispatch_omni_method(
            "omni_getaddresstxhistory",
            &[
                JsonParam::Str("alice".to_string()),
                JsonParam::Num("10".to_string()),
                JsonParam::Num("0".to_string()),
                JsonParam::Num("0".to_string()),
                JsonParam::Num("104".to_string()),
            ],
            "8",
            &idx.state,
        );
        assert_eq!(st, 200, "got: {empty}");
        assert!(empty.contains("\"result\":[]"), "got: {empty}");

        // 5. Address with no history yields an empty result (not an error).
        let (st, nobody) = dispatch_omni_method(
            "omni_getaddresstxhistory",
            &[JsonParam::Str("nobody".to_string())],
            "9",
            &idx.state,
        );
        assert_eq!(st, 200, "got: {nobody}");
        assert!(nobody.contains("\"result\":[]"), "got: {nobody}");

        // 6. History entries are byte-identical to omni_gettransaction objects.
        let (st, get_body) = dispatch_omni_method(
            "omni_gettransaction",
            &[JsonParam::Str(tx_s1.clone())],
            "90",
            &idx.state,
        );
        assert_eq!(st, 200, "got: {get_body}");
        let get_obj = get_body
            .strip_prefix("{\"result\":")
            .and_then(|s| s.strip_suffix(",\"error\":null,\"id\":90}"))
            .expect("gettransaction envelope");
        assert!(
            alice_full.contains(get_obj),
            "history entry must match omni_gettransaction"
        );

        // 7. Strict parameter validation.
        // Empty / blank / over-long / non-printable address -> -8.
        for (params, id) in [
            (vec![JsonParam::Str(String::new())], "60"),
            (vec![JsonParam::Str("   ".to_string())], "61"),
            (vec![JsonParam::Str("a".repeat(129))], "62"),
            (vec![JsonParam::Str("ali\nce".to_string())], "63"),
        ] {
            let (st, body) =
                dispatch_omni_method("omni_getaddresstxhistory", &params, id, &idx.state);
            assert_eq!(st, 500, "got: {body}");
            assert!(body.contains("-8"), "got: {body}");
        }
        // Wrong arity, non-string address, non-u32 numerics (covers negatives,
        // which parse as Other), and startblock > endblock -> -32602.
        let addr = || JsonParam::Str("alice".to_string());
        let num = |n: &str| JsonParam::Num(n.to_string());
        for (params, id) in [
            (vec![], "70"),
            (
                vec![addr(), addr(), addr(), addr(), addr(), addr()],
                "71",
            ),
            (vec![num("105")], "72"),
            (vec![addr(), JsonParam::Other], "73"),
            (vec![addr(), JsonParam::Str("10".to_string())], "74"),
            (vec![addr(), num("10"), JsonParam::Other], "75"),
            (
                vec![
                    addr(),
                    num("10"),
                    num("0"),
                    JsonParam::Str("106".to_string()),
                ],
                "76",
            ),
            (
                vec![addr(), num("10"), num("0"), num("0"), JsonParam::Other],
                "77",
            ),
            (
                vec![addr(), num("10"), num("0"), num("107"), num("106")],
                "78",
            ),
        ] {
            let (st, body) =
                dispatch_omni_method("omni_getaddresstxhistory", &params, id, &idx.state);
            assert_eq!(st, 500, "got: {body}");
            assert!(body.contains("-32602"), "got: {body}");
        }
        // count at the documented cap serves; over the cap fails closed with -8.
        let (st, body) = dispatch_omni_method(
            "omni_getaddresstxhistory",
            &[
                JsonParam::Str("alice".to_string()),
                JsonParam::Num(crate::state::MAX_ADDRESS_TX_HISTORY_COUNT.to_string()),
            ],
            "79",
            &idx.state,
        );
        assert_eq!(st, 200, "got: {body}");
        assert!(body.contains(&tx_s4), "got: {body}");
        let (st, body) = dispatch_omni_method(
            "omni_getaddresstxhistory",
            &[
                JsonParam::Str("alice".to_string()),
                JsonParam::Num((crate::state::MAX_ADDRESS_TX_HISTORY_COUNT + 1).to_string()),
            ],
            "80",
            &idx.state,
        );
        assert_eq!(st, 500);
        assert!(body.contains("-8"), "got: {body}");

        // 8. Reorg rollback unwinds the address index exactly: after rolling back
        // block 107, every query index matches a fresh replay of blocks 105-106.
        let mut fresh = ReorgSafeIndexer::new(Network::Regtest, 8);
        fresh.connect_block(105, "h105".to_string(), &b105);
        fresh.connect_block(106, "h106".to_string(), &b106);
        idx.rollback_to_before(107).expect("rollback to before 107");
        assert_eq!(idx.state.address_txs, fresh.state.address_txs);
        assert_eq!(idx.state.tx_history, fresh.state.tx_history);
        assert_eq!(idx.state.block_txs, fresh.state.block_txs);
        let (st, body) = dispatch_omni_method(
            "omni_getaddresstxhistory",
            &[JsonParam::Str("alice".to_string())],
            "91",
            &idx.state,
        );
        assert_eq!(st, 200, "got: {body}");
        assert!(
            !body.contains(&tx_s4),
            "rolled-back tx must be gone, got: {body}"
        );
        assert!(body.contains(&tx_s2), "got: {body}");
    }

    #[test]
    fn test_rpc_omni_history_after_snapshot_restore_fails_closed_below_indexed_from() {
        use crate::state::ReorgSafeIndexer;

        let mut idx = ReorgSafeIndexer::new(Network::Regtest, 8);
        assert_eq!(idx.state.query_indexed_from_height, 0);
        let mk = |txid: &str,
                  sender: &str,
                  reference: Option<&str>,
                  payload: OmniPayload| {
            let raw_payload = payload.encode();
            ParsedOmniTx {
                txid: txid.to_string(),
                sender: sender.to_string(),
                reference: reference.map(|s| s.to_string()),
                stm_outputs: BTreeMap::new(),
                raw_payload,
                payload,
            }
        };
        let tx_issue = "11".repeat(32);
        let tx_grant = "22".repeat(32);
        let tx_s1 = "aa".repeat(32);
        let tx_s2 = "bb".repeat(32);
        let tx_s3 = "cc".repeat(32);
        let tx_s4 = "dd".repeat(32);

        // Pre-snapshot history at heights 105-106.
        let b105 = vec![
            mk(
                &tx_issue,
                "alice",
                None,
                OmniPayload::IssuanceManaged {
                    ecosystem: 1,
                    property_type: 2,
                    previous_property_id: 0,
                    category: "Finance".to_string(),
                    subcategory: "USD".to_string(),
                    name: "TestUSD".to_string(),
                    url: String::new(),
                    data: String::new(),
                },
            ),
            mk(
                &tx_grant,
                "alice",
                Some("alice"),
                OmniPayload::Grant {
                    property_id: 3,
                    amount: 500_000_000,
                    info: String::new(),
                },
            ),
            mk(
                &tx_s1,
                "alice",
                Some("bob"),
                OmniPayload::SimpleSend {
                    property_id: 3,
                    amount: 100_000_000,
                },
            ),
        ];
        let b106 = vec![mk(
            &tx_s2,
            "alice",
            Some("bob"),
            OmniPayload::SimpleSend {
                property_id: 3,
                amount: 50_000_000,
            },
        )];
        for (height, txs) in [(105u32, &b105), (106, &b106)] {
            let res = idx.connect_block(height, format!("h{height}"), txs);
            assert!(res.iter().all(|r| r.valid), "height {height}: {res:?}");
        }

        // (c) Without a snapshot load, behaviour is unchanged: genesis-complete
        // history serves, and an address with no activity still returns `[]`.
        let (st, body) = dispatch_omni_method(
            "omni_getaddresstxhistory",
            &[JsonParam::Str("alice".to_string())],
            "1",
            &idx.state,
        );
        assert_eq!(st, 200, "got: {body}");
        assert!(body.contains(&tx_s2) && body.contains(&tx_issue), "got: {body}");
        let (st, body) = dispatch_omni_method(
            "omni_getaddresstxhistory",
            &[JsonParam::Str("nobody".to_string())],
            "2",
            &idx.state,
        );
        assert_eq!(st, 200, "got: {body}");
        assert!(body.contains("\"result\":[]"), "got: {body}");

        // Snapshot at tip 106 and restore: consensus state (and its hash) is
        // preserved, query indexes restart empty, history covers 107 onwards.
        let snap = idx.state.to_snapshot_bytes();
        let restored = OmniState::from_snapshot_bytes(&snap).expect("restore snapshot");
        assert_eq!(restored, idx.state);
        assert_eq!(restored.state_hash(), idx.state.state_hash());
        assert!(restored.tx_history.is_empty());
        assert!(restored.block_txs.is_empty());
        assert!(restored.address_txs.is_empty());
        assert_eq!(restored.query_indexed_from_height, 107);
        assert!(!restored.query_index_covers(106));
        assert!(restored.query_index_covers(107));

        // Index a few more blocks after the restore.
        let mut resumed = ReorgSafeIndexer::from_state(restored, 8);
        let b107 = vec![mk(
            &tx_s3,
            "alice",
            Some("carol"),
            OmniPayload::SimpleSend {
                property_id: 3,
                amount: 25_000_000,
            },
        )];
        let b108 = vec![mk(
            &tx_s4,
            "bob",
            Some("carol"),
            OmniPayload::SimpleSend {
                property_id: 3,
                amount: 10_000_000,
            },
        )];
        for (height, txs) in [(107u32, &b107), (108, &b108)] {
            let res = resumed.connect_block(height, format!("h{height}"), txs);
            assert!(res.iter().all(|r| r.valid), "height {height}: {res:?}");
        }
        assert_eq!(resumed.state.query_indexed_from_height, 107);

        let addr = |a: &str| JsonParam::Str(a.to_string());
        let num = |n: &str| JsonParam::Num(n.to_string());

        // (a) Any range reaching below 107 fails closed with `-8` naming 107:
        // the default startblock (0), a partially covered range, a range fully
        // below, an address with no post-snapshot activity, and `count == 0`.
        for (params, id) in [
            (vec![addr("alice")], "10"),
            (vec![addr("alice"), num("10"), num("0"), num("106"), num("108")], "11"),
            (vec![addr("alice"), num("10"), num("0"), num("0"), num("106")], "12"),
            (vec![addr("nobody")], "13"),
            (vec![addr("alice"), num("0")], "14"),
        ] {
            let (st, body) =
                dispatch_omni_method("omni_getaddresstxhistory", &params, id, &resumed.state);
            assert_eq!(st, 500, "got: {body}");
            assert!(body.contains("\"code\":-8"), "got: {body}");
            assert!(body.contains("transaction history incomplete"), "got: {body}");
            assert!(body.contains("height 107"), "got: {body}");
            assert!(!body.contains("\"result\":[]"), "got: {body}");
        }

        // (b) Ranges fully at/above 107 return exactly the post-snapshot
        // history, with the pre-snapshot txids absent; an address with no
        // activity in that range still returns `[]`.
        let (st, body) = dispatch_omni_method(
            "omni_getaddresstxhistory",
            &[addr("alice"), num("10"), num("0"), num("107")],
            "20",
            &resumed.state,
        );
        assert_eq!(st, 200, "got: {body}");
        assert!(body.contains(&tx_s3), "got: {body}");
        assert!(
            !body.contains(&tx_s2) && !body.contains(&tx_s1) && !body.contains(&tx_issue),
            "got: {body}"
        );
        let (st, body) = dispatch_omni_method(
            "omni_getaddresstxhistory",
            &[addr("carol"), num("10"), num("0"), num("107"), num("108")],
            "21",
            &resumed.state,
        );
        assert_eq!(st, 200, "got: {body}");
        assert!(
            body.find(&tx_s4).unwrap() < body.find(&tx_s3).unwrap(),
            "most-recent-first violated, got: {body}"
        );
        let (st, body) = dispatch_omni_method(
            "omni_getaddresstxhistory",
            &[addr("nobody"), num("10"), num("0"), num("107")],
            "22",
            &resumed.state,
        );
        assert_eq!(st, 200, "got: {body}");
        assert!(body.contains("\"result\":[]"), "got: {body}");

        // The block-list RPCs share the same guard and indexed-from height.
        let (st, body) = dispatch_omni_method(
            "omni_listblocktransactions",
            &[num("106")],
            "30",
            &resumed.state,
        );
        assert_eq!(st, 500, "got: {body}");
        assert!(body.contains("\"code\":-8") && body.contains("height 107"), "got: {body}");
        let (st, body) = dispatch_omni_method(
            "omni_listblocktransactions",
            &[num("107")],
            "31",
            &resumed.state,
        );
        assert_eq!(st, 200, "got: {body}");
        assert!(body.contains(&tx_s3) && !body.contains(&tx_s4), "got: {body}");
        let (st, body) = dispatch_omni_method(
            "omni_listblockstransactions",
            &[num("105"), num("108")],
            "32",
            &resumed.state,
        );
        assert_eq!(st, 500, "got: {body}");
        assert!(body.contains("\"code\":-8") && body.contains("height 107"), "got: {body}");
        let (st, body) = dispatch_omni_method(
            "omni_listblockstransactions",
            &[num("107"), num("108")],
            "33",
            &resumed.state,
        );
        assert_eq!(st, 200, "got: {body}");
        assert!(
            body.find(&tx_s3).unwrap() < body.find(&tx_s4).unwrap(),
            "got: {body}"
        );

        // Re-saving after resuming advances the derived height (tip 108 -> 109)
        // without persisting it, and a genesis snapshot stays complete from 0.
        let snap2 = resumed.state.to_snapshot_bytes();
        let restored2 = OmniState::from_snapshot_bytes(&snap2).expect("restore snapshot 2");
        assert_eq!(restored2.query_indexed_from_height, 109);
        let genesis_snap = OmniState::new(Network::Regtest).to_snapshot_bytes();
        let genesis_restored =
            OmniState::from_snapshot_bytes(&genesis_snap).expect("restore genesis snapshot");
        assert_eq!(genesis_restored.query_indexed_from_height, 0);
    }

    #[test]
    fn test_rpc_omni_listproposals_and_getproposal() {
        use mastercoin_wire::vote::{
            proposal_id_to_hex, McvtMessage, ProposalCreate, ProposalVote,
            FLAG_ALLOW_OFFCHAIN_BALLOTS,
        };
        use mastercoin_wire::{Address, Network, OmniPayload};

        use crate::parse::ParsedOmniTx;
        use crate::state::ReorgSafeIndexer;

        let mut idx = ReorgSafeIndexer::new(Network::Regtest, 8);
        let alice = Address::p2pkh_from_pubkey(&[0x03; 33], Network::Regtest).encode();

        let mk = |b: u8, payload: OmniPayload| {
            let raw_payload = payload.encode();
            ParsedOmniTx {
                txid: format!("{:02x}", b).repeat(32),
                sender: alice.clone(),
                reference: None,
                stm_outputs: std::collections::BTreeMap::new(),
                raw_payload,
                payload,
            }
        };

        idx.connect_block(
            200,
            "h200".into(),
            &[mk(
                0x01,
                OmniPayload::IssuanceFixed {
                    ecosystem: 1,
                    property_type: 2,
                    previous_property_id: 0,
                    category: "DAC".into(),
                    subcategory: "Gov".into(),
                    name: "RpcDAC".into(),
                    url: String::new(),
                    data: String::new(),
                    amount: 500_0000_0000,
                },
            )],
        );

        let prop_id = [0xab; 32];
        let prop_hex = proposal_id_to_hex(&prop_id);
        let create_payload = McvtMessage::ProposalCreate(ProposalCreate {
            property_id: 3,
            snapshot_height: 200,
            close_height: 202,
            options_count: 2,
            quorum_bps: 2000,
            threshold_bps: 5001,
            flags: FLAG_ALLOW_OFFCHAIN_BALLOTS,
            proposal_hash: [0x77; 32],
            min_proposer_bps: 100,
        })
        .to_anydata_payload()
        .unwrap();
        let vote_payload = McvtMessage::ProposalVote(ProposalVote {
            proposal_id: prop_id,
            choice: 1,
        })
        .to_anydata_payload()
        .unwrap();

        idx.connect_block(
            201,
            "h201".into(),
            &[mk(0xab, create_payload), mk(0xac, vote_payload)],
        );

        // omni_listproposals (unfiltered and filtered)
        let (st, body) = dispatch_omni_method("omni_listproposals", &[], "10", &idx.state);
        assert_eq!(st, 200, "got: {body}");
        assert!(body.contains(&prop_hex), "got: {body}");
        assert!(body.contains("\"status\":\"ACTIVE\""), "got: {body}");

        let (st, body) = dispatch_omni_method(
            "omni_listproposals",
            &[JsonParam::Num("3".to_string())],
            "11",
            &idx.state,
        );
        assert_eq!(st, 200, "got: {body}");
        assert!(body.contains(&prop_hex), "got: {body}");

        let (st, body) = dispatch_omni_method(
            "omni_listproposals",
            &[JsonParam::Num("999".to_string())],
            "12",
            &idx.state,
        );
        assert_eq!(st, 200, "got: {body}");
        assert!(body.contains("\"result\":[]"), "got: {body}");

        // Close proposal at block 202 (tip_height == close_height) -> immediately PASSED!
        idx.connect_block(202, "h202".into(), &[]);

        // omni_getproposal with uppercase hex normalized cleanly
        let (st, body) = dispatch_omni_method(
            "omni_getproposal",
            &[JsonParam::Str(prop_hex.to_uppercase())],
            "13",
            &idx.state,
        );
        assert_eq!(st, 200, "got: {body}");
        assert!(body.contains("\"status\":\"PASSED\""), "got: {body}");
        assert!(body.contains("\"winningchoice\":1"), "got: {body}");
        assert!(body.contains("\"eligiblesupply\":\"500.00000000\""), "got: {body}");
        assert!(body.contains("\"votercount\":1"), "got: {body}");

        // Unknown proposal -> -5; malformed hex -> -8; wrong arity -> -32602
        let (st, body) = dispatch_omni_method(
            "omni_getproposal",
            &[JsonParam::Str("11".repeat(32))],
            "14",
            &idx.state,
        );
        assert_eq!(st, 500);
        assert!(body.contains("-5"), "got: {body}");

        let (st, body) = dispatch_omni_method(
            "omni_getproposal",
            &[JsonParam::Str("bad".to_string())],
            "15",
            &idx.state,
        );
        assert_eq!(st, 500);
        assert!(body.contains("-8"), "got: {body}");

        let (st, body) = dispatch_omni_method("omni_getproposal", &[], "16", &idx.state);
        assert_eq!(st, 500);
        assert!(body.contains("-32602"), "got: {body}");
    }

    #[test]
    fn test_mcqr_pq_recovery_indexing_rotation_reorg_and_verifypqclaim_rpc() {
        use crate::parse::ParsedOmniTx;
        use mastercoin_wire::pq_hash::{
            mcqr_claim_digest, mcqr_claim_digest_with_network_tag, HashMerkleKeypair, McqrBinding,
            McqrScheme,
        };
        use mastercoin_wire::{Address, Network, OmniPayload};

        let mut idx = ReorgSafeIndexer::new(Network::Regtest, 8);
        let issuer = Address::p2pkh_from_pubkey(&[0x02; 33], Network::Regtest).encode();
        let alice = Address::p2wpkh_from_pubkey(&[0x03; 33], Network::Regtest).encode();
        let thief = Address::p2wpkh_from_pubkey(&[0x04; 33], Network::Regtest).encode();
        let exodus = "mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv";
        let qsb_dest = "qs1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq3p7x3v";

        let ptx = |txid: &str, sender: &str, reference: Option<&str>, payload: OmniPayload| {
            let raw_payload = payload.encode();
            ParsedOmniTx {
                txid: txid.to_string(),
                sender: sender.to_string(),
                reference: reference.map(|s| s.to_string()),
                payload,
                raw_payload,
                stm_outputs: std::collections::BTreeMap::new(),
            }
        };

        // Block 100: Issue fixed property #3 (1,000.00000000 tokens to issuer), transfer 400 to Alice
        idx.connect_block(
            100,
            "b100".into(),
            &[
                ptx(
                    &"01".repeat(32),
                    &issuer,
                    None,
                    OmniPayload::IssuanceFixed {
                        ecosystem: 1,
                        property_type: 2,
                        previous_property_id: 0,
                        category: "Vault".into(),
                        subcategory: "PQ".into(),
                        name: "VaultUSD".into(),
                        url: "".into(),
                        data: "".into(),
                        amount: 1000_0000_0000,
                    },
                ),
                ptx(
                    &"02".repeat(32),
                    &issuer,
                    Some(&alice),
                    OmniPayload::SimpleSend {
                        property_id: 3,
                        amount: 400_0000_0000,
                    },
                ),
            ],
        );
        let hash_before_mcqr = idx.state.state_hash();

        // Block 101: Alice binds pure-hash HashMerkle keypair #1 (`kp1`) via Type 200 MCQR v1;
        // Exodus burn address attempt + malformed MCQR are ignored without breaking consensus hash!
        let kp1 = HashMerkleKeypair::from_seed([0x71; 32], 3).unwrap();
        let bind1 = McqrBinding::new(McqrScheme::HashMerkleWotsSha256, kp1.root()).unwrap();
        let mut malformed_mcqr = b"MCQR\x99\x01".to_vec();
        malformed_mcqr.extend_from_slice(&[0xaa; 32]);

        idx.connect_block(
            101,
            "b101".into(),
            &[
                ptx(
                    &"03".repeat(32),
                    &alice,
                    None,
                    bind1.to_omni_payload().unwrap(),
                ),
                ptx(
                    &"04".repeat(32),
                    exodus,
                    None,
                    bind1.to_omni_payload().unwrap(),
                ),
                ptx(
                    &"05".repeat(32),
                    &alice,
                    None,
                    OmniPayload::AnyData {
                        data: malformed_mcqr,
                    },
                ),
            ],
        );
        // Consensus state_hash differs ONLY in tip_height/tip_hash/tx_count (not MCQR index itself):
        let mut bare_state = idx.state.clone();
        bare_state.pq_recovery = crate::pq_recovery::PqRecoveryState::new();
        assert_eq!(idx.state.state_hash(), bare_state.state_hash());
        assert_eq!(idx.state, bare_state);
        assert_ne!(hash_before_mcqr, idx.state.state_hash());
        assert!(idx.state.pq_recovery.active_binding_at(exodus, 101).is_none());

        // Block 102: Alice rotates cleanly to `kp2` BEFORE emergency cutoff height 102!
        let kp2 = HashMerkleKeypair::from_seed([0x72; 32], 3).unwrap();
        let bind2 = McqrBinding::new(McqrScheme::HashMerkleWotsSha256, kp2.root()).unwrap();
        idx.connect_block(
            102,
            "b102".into(),
            &[ptx(
                &"06".repeat(32),
                &alice,
                None,
                bind2.to_omni_payload().unwrap(),
            )],
        );

        // Block 103 (SIMULATED POST-BREAK HIJACK AFTER H_cutoff = 102!):
        // An ECDSA attacker drains Alice's 400 VaultUSD to `thief` AND broadcasts a hijacked MCQR `kp_attacker`!
        let kp_attacker = HashMerkleKeypair::from_seed([0x99; 32], 2).unwrap();
        let bind_attacker =
            McqrBinding::new(McqrScheme::HashMerkleWotsSha256, kp_attacker.root()).unwrap();
        idx.connect_block(
            103,
            "b103_fork_a".into(),
            &[
                ptx(
                    &"07".repeat(32),
                    &alice,
                    Some(&thief),
                    OmniPayload::SimpleSend {
                        property_id: 3,
                        amount: 400_0000_0000,
                    },
                ),
                ptx(
                    &"08".repeat(32),
                    &alice,
                    None,
                    bind_attacker.to_omni_payload().unwrap(),
                ),
            ],
        );

        // 1. `omni_getpqrecovery` at cutoff_height = 102 MUST return `kp2` (ignoring post-cutoff `kp_attacker`)!
        let (st, rec_102) = dispatch_omni_method(
            "omni_getpqrecovery",
            &[
                JsonParam::Str(alice.clone()),
                JsonParam::Num("102".to_string()),
            ],
            "1",
            &idx.state,
        );
        assert_eq!(st, 200, "got: {rec_102}");
        assert!(
            rec_102.contains(&mastercoin_wire::hex::encode(&kp2.root())),
            "expected kp2 active at 102, got: {rec_102}"
        );
        // At height 100 (before any MCQR bind), `hasbinding` is false
        let (st, rec_100) = dispatch_omni_method(
            "omni_getpqrecovery",
            &[
                JsonParam::Str(alice.clone()),
                JsonParam::Num("100".to_string()),
            ],
            "2",
            &idx.state,
        );
        assert_eq!(st, 200);
        assert!(rec_100.contains("\"hasbinding\":false"), "got: {rec_100}");

        // 2. `omni_verifypqclaim` at H_cutoff = 102 signed by `kp2` SUCCEEDS using 100% pure SHA-256
        //    and reconstructs Alice's FULL pre-hack 400.00000000 VaultUSD snapshot balance!
        let digest_102 = mcqr_claim_digest(Network::Regtest, &alice, 102, qsb_dest).unwrap();
        let sig_kp2 = kp2.sign_at_leaf(0, &digest_102).unwrap();
        let sig_kp2_hex = mastercoin_wire::hex::encode(&sig_kp2.to_bytes());

        let (st, claim_ok) = dispatch_omni_method(
            "omni_verifypqclaim",
            &[
                JsonParam::Str(alice.clone()),
                JsonParam::Num("102".to_string()),
                JsonParam::Str(qsb_dest.to_string()),
                JsonParam::Str(sig_kp2_hex.clone()),
            ],
            "3",
            &idx.state,
        );
        assert_eq!(st, 200, "got: {claim_ok}");
        assert!(claim_ok.contains("\"valid\":true"), "got: {claim_ok}");
        assert!(
            claim_ok.contains("\"balance\":\"400.00000000\""),
            "expected pre-hack 400.00000000 balance at cutoff 102, got: {claim_ok}"
        );

        // 3. Adversarial negative checks:
        //    a) Attacker's post-cutoff `kp_attacker` signature at H_cutoff = 102 MUST FAIL!
        let sig_att = kp_attacker.sign_at_leaf(0, &digest_102).unwrap();
        let (st, claim_att) = dispatch_omni_method(
            "omni_verifypqclaim",
            &[
                JsonParam::Str(alice.clone()),
                JsonParam::Num("102".to_string()),
                JsonParam::Str(qsb_dest.to_string()),
                JsonParam::Str(mastercoin_wire::hex::encode(&sig_att.to_bytes())),
            ],
            "4",
            &idx.state,
        );
        assert_eq!(st, 200);
        assert!(claim_att.contains("\"valid\":false"), "got: {claim_att}");

        //    b) Superseded pre-rotation `kp1` signature at H_cutoff = 102 MUST FAIL (while succeeding at 101)!
        let sig_kp1_at_102 = kp1.sign_at_leaf(0, &digest_102).unwrap();
        let (_, claim_old) = dispatch_omni_method(
            "omni_verifypqclaim",
            &[
                JsonParam::Str(alice.clone()),
                JsonParam::Num("102".to_string()),
                JsonParam::Str(qsb_dest.to_string()),
                JsonParam::Str(mastercoin_wire::hex::encode(&sig_kp1_at_102.to_bytes())),
            ],
            "5",
            &idx.state,
        );
        assert!(claim_old.contains("\"valid\":false"), "got: {claim_old}");

        //    c) Signet vs Regtest domain separation: `kp2` Regtest sig fails under `"signet"`,
        //       and explicit `"signet"` signature verifies when 5th param `"signet"` is supplied!
        let (_, wrong_net) = dispatch_omni_method(
            "omni_verifypqclaim",
            &[
                JsonParam::Str(alice.clone()),
                JsonParam::Num("102".to_string()),
                JsonParam::Str(qsb_dest.to_string()),
                JsonParam::Str(sig_kp2_hex),
                JsonParam::Str("signet".to_string()),
            ],
            "6",
            &idx.state,
        );
        assert!(wrong_net.contains("\"valid\":false"), "got: {wrong_net}");

        let signet_digest =
            mcqr_claim_digest_with_network_tag("signet", &alice, 102, qsb_dest).unwrap();
        let sig_signet = kp2.sign_at_leaf(1, &signet_digest).unwrap();
        let (st, right_net) = dispatch_omni_method(
            "omni_verifypqclaim",
            &[
                JsonParam::Str(alice.clone()),
                JsonParam::Num("102".to_string()),
                JsonParam::Str(qsb_dest.to_string()),
                JsonParam::Str(mastercoin_wire::hex::encode(&sig_signet.to_bytes())),
                JsonParam::Str("signet".to_string()),
            ],
            "7",
            &idx.state,
        );
        assert_eq!(st, 200);
        assert!(right_net.contains("\"valid\":true"), "got: {right_net}");

        //    d) Out-of-range cutoff_height (> tip), Exodus sender, oversized sig, wrong arity -> error
        let (st, err_h) = dispatch_omni_method(
            "omni_verifypqclaim",
            &[
                JsonParam::Str(alice.clone()),
                JsonParam::Num("999".to_string()),
                JsonParam::Str(qsb_dest.to_string()),
                JsonParam::Str("aa".repeat(32)),
            ],
            "8",
            &idx.state,
        );
        assert_eq!(st, 500);
        assert!(err_h.contains("-8"), "got: {err_h}");

        let (st, err_exodus) = dispatch_omni_method(
            "omni_verifypqclaim",
            &[
                JsonParam::Str(exodus.to_string()),
                JsonParam::Num("102".to_string()),
                JsonParam::Str(qsb_dest.to_string()),
                JsonParam::Str("aa".repeat(32)),
            ],
            "9",
            &idx.state,
        );
        assert_eq!(st, 500);
        assert!(err_exodus.contains("-8"), "got: {err_exodus}");

        let (st, err_oversize) = dispatch_omni_method(
            "omni_verifypqclaim",
            &[
                JsonParam::Str(alice.clone()),
                JsonParam::Num("102".to_string()),
                JsonParam::Str(qsb_dest.to_string()),
                JsonParam::Str("a".repeat(9_000)),
            ],
            "10",
            &idx.state,
        );
        assert_eq!(st, 500);
        assert!(err_oversize.contains("-8"), "got: {err_oversize}");

        //    e) Non-hex `signature_hex` MUST return HTTP 500 `-8` uniformly even when sender has NO binding
        let (st, err_nonhex) = dispatch_omni_method(
            "omni_verifypqclaim",
            &[
                JsonParam::Str("bcrt1q_unbound_holder_addr".to_string()),
                JsonParam::Num("102".to_string()),
                JsonParam::Str(qsb_dest.to_string()),
                JsonParam::Str("zzzz_not_hex".to_string()),
            ],
            "11",
            &idx.state,
        );
        assert_eq!(st, 500);
        assert!(
            err_nonhex.contains("not valid hexadecimal"),
            "got: {err_nonhex}"
        );

        // 4. Reorg safety: rollback block 103 and connect clean block 103_fork_b -> `kp_attacker`
        //    is completely purged from `history`!
        idx.rollback_to_before(103).unwrap();
        idx.connect_block(103, "b103_fork_b".into(), &[]);
        assert_eq!(idx.state.pq_recovery.history_for_address(&alice).len(), 2);
        assert_eq!(
            idx.state
                .pq_recovery
                .active_binding_at(&alice, 103)
                .unwrap()
                .pq_root,
            kp2.root()
        );

        // 5. Same-block dual rotation: two MCQR bindings by `bob` in block 104 (`position_in_block` 0 vs 1)
        //    -> higher `position_in_block` (`kp_bob_b`) wins!
        let bob = "bcrt1q_bob_same_block_rotate".to_string();
        let kp_bob_a = HashMerkleKeypair::from_seed([0x81; 32], 2).unwrap();
        let kp_bob_b = HashMerkleKeypair::from_seed([0x82; 32], 2).unwrap();
        let bind_bob_a =
            McqrBinding::new(McqrScheme::HashMerkleWotsSha256, kp_bob_a.root()).unwrap();
        let bind_bob_b =
            McqrBinding::new(McqrScheme::HashMerkleWotsSha256, kp_bob_b.root()).unwrap();
        idx.connect_block(
            104,
            "b104".into(),
            &[
                ptx(
                    &"09".repeat(32),
                    &bob,
                    None,
                    bind_bob_a.to_omni_payload().unwrap(),
                ),
                ptx(
                    &"0a".repeat(32),
                    &bob,
                    None,
                    bind_bob_b.to_omni_payload().unwrap(),
                ),
            ],
        );
        let bob_active = idx.state.pq_recovery.active_binding_at(&bob, 104).unwrap();
        assert_eq!(bob_active.position_in_block, 1);
        assert_eq!(bob_active.pq_root, kp_bob_b.root());

        // 6. `MSCSNAP4` snapshot persistence across daemon restart (`--save-snapshot` / `--load-snapshot`):
        //    Save at height 104, reload into a fresh ReorgSafeIndexer, advance to 105, and verify BOTH
        //    pre-snapshot `omni_getpqrecovery` queries (`101`, `105` default) AND post-snapshot
        //    `omni_verifypqclaim` at `105` preserve Alice's pre-snapshot `kp2` binding and `400.00000000` balance!
        let snap4 = idx.state.to_snapshot_bytes();
        assert_eq!(&snap4[..8], b"MSCSNAP4");
        let reloaded_state = OmniState::from_snapshot_bytes(&snap4).expect("reload MSCSNAP4");
        assert_eq!(reloaded_state.pq_recovery.min_indexed_height, 0);
        let mut reloaded_idx = ReorgSafeIndexer::from_state(reloaded_state, 16);
        reloaded_idx.connect_block(105, "b105".into(), &[]);

        let (st, rec_after_snap_tip) = dispatch_omni_method(
            "omni_getpqrecovery",
            &[JsonParam::Str(alice.clone())],
            "12",
            &reloaded_idx.state,
        );
        assert_eq!(st, 200, "got: {rec_after_snap_tip}");
        assert!(rec_after_snap_tip.contains("\"hasbinding\":true"));
        assert!(rec_after_snap_tip.contains(&mastercoin_wire::hex::encode(&kp2.root())));

        let (st, rec_after_snap_101) = dispatch_omni_method(
            "omni_getpqrecovery",
            &[
                JsonParam::Str(alice.clone()),
                JsonParam::Num("101".to_string()),
            ],
            "13",
            &reloaded_idx.state,
        );
        assert_eq!(st, 200, "got: {rec_after_snap_101}");
        assert!(rec_after_snap_101.contains(&mastercoin_wire::hex::encode(&kp1.root())));

        let digest_105 = mcqr_claim_digest(Network::Regtest, &alice, 105, qsb_dest).unwrap();
        let sig_105 = kp2.sign_at_leaf(2, &digest_105).unwrap();
        let (st, claim_after_snap) = dispatch_omni_method(
            "omni_verifypqclaim",
            &[
                JsonParam::Str(alice.clone()),
                JsonParam::Num("105".to_string()),
                JsonParam::Str(qsb_dest.to_string()),
                JsonParam::Str(mastercoin_wire::hex::encode(&sig_105.to_bytes())),
            ],
            "14",
            &reloaded_idx.state,
        );
        assert_eq!(st, 200, "got: {claim_after_snap}");
        assert!(claim_after_snap.contains("\"valid\":true"));
        assert!(claim_after_snap.contains("\"balance\":\"400.00000000\""));

        // Non-monotonic MCQR history tampered into an MSCSNAP4 snapshot MUST be rejected on load
        let mut bad_pq_state = reloaded_idx.state.clone();
        bad_pq_state
            .pq_recovery
            .bindings_by_address
            .get_mut(&bob)
            .unwrap()
            .swap(0, 1);
        assert!(OmniState::from_snapshot_bytes(&bad_pq_state.to_snapshot_bytes()).is_err());

        // 7. Legacy `MSCSNAP3` / partial-sync (`min_indexed_height > 0`) MUST fail closed (`-8`)
        //    even after advancing past the snapshot tip, never returning false-negative `"hasbinding":false`!
        let mut partial_state = reloaded_idx.state.clone();
        partial_state.pq_recovery = crate::pq_recovery::PqRecoveryState::seed_from_snapshot(104);
        let mut partial_idx = ReorgSafeIndexer::from_state(partial_state, 16);
        partial_idx.connect_block(106, "b106".into(), &[]);

        let (st, fail_closed_get) = dispatch_omni_method(
            "omni_getpqrecovery",
            &[JsonParam::Str(alice.clone())],
            "15",
            &partial_idx.state,
        );
        assert_eq!(st, 500, "got: {fail_closed_get}");
        assert!(
            fail_closed_get.contains("MCQR registry incomplete"),
            "got: {fail_closed_get}"
        );

        let digest_106 = mcqr_claim_digest(Network::Regtest, &alice, 106, qsb_dest).unwrap();
        let sig_106 = kp2.sign_at_leaf(3, &digest_106).unwrap();
        let (st, fail_closed_verify) = dispatch_omni_method(
            "omni_verifypqclaim",
            &[
                JsonParam::Str(alice.clone()),
                JsonParam::Num("106".to_string()),
                JsonParam::Str(qsb_dest.to_string()),
                JsonParam::Str(mastercoin_wire::hex::encode(&sig_106.to_bytes())),
            ],
            "16",
            &partial_idx.state,
        );
        assert_eq!(st, 500, "got: {fail_closed_verify}");
        assert!(
            fail_closed_verify.contains("MCQR registry incomplete"),
            "got: {fail_closed_verify}"
        );
    }

    #[test]
    fn review392_txid_lookups_below_snapshot_carry_not_indexed_note() {
        use crate::state::ReorgSafeIndexer;

        let mut idx = ReorgSafeIndexer::new(Network::Regtest, 8);
        let mk = |txid: &str,
                  sender: &str,
                  reference: Option<&str>,
                  payload: OmniPayload| {
            let raw_payload = payload.encode();
            ParsedOmniTx {
                txid: txid.to_string(),
                sender: sender.to_string(),
                reference: reference.map(|s| s.to_string()),
                stm_outputs: BTreeMap::new(),
                raw_payload,
                payload,
            }
        };
        let tx_issue = "11".repeat(32);
        let tx_grant = "22".repeat(32);
        let tx_s1 = "aa".repeat(32);
        let tx_s2 = "bb".repeat(32);
        let tx_s3 = "cc".repeat(32);
        let tx_s4 = "dd".repeat(32);

        let b105 = vec![
            mk(
                &tx_issue,
                "alice",
                None,
                OmniPayload::IssuanceManaged {
                    ecosystem: 1,
                    property_type: 2,
                    previous_property_id: 0,
                    category: "Finance".to_string(),
                    subcategory: "USD".to_string(),
                    name: "TestUSD".to_string(),
                    url: String::new(),
                    data: String::new(),
                },
            ),
            mk(
                &tx_grant,
                "alice",
                Some("alice"),
                OmniPayload::Grant {
                    property_id: 3,
                    amount: 500_000_000,
                    info: String::new(),
                },
            ),
            mk(
                &tx_s1,
                "alice",
                Some("bob"),
                OmniPayload::SimpleSend {
                    property_id: 3,
                    amount: 100_000_000,
                },
            ),
        ];
        let b106 = vec![mk(
            &tx_s2,
            "alice",
            Some("bob"),
            OmniPayload::SimpleSend {
                property_id: 3,
                amount: 50_000_000,
            },
        )];
        for (height, txs) in [(105u32, &b105), (106, &b106)] {
            let res = idx.connect_block(height, format!("h{height}"), txs);
            assert!(res.iter().all(|r| r.valid), "height {height}: {res:?}");
        }

        let snap = idx.state.to_snapshot_bytes();
        let restored = OmniState::from_snapshot_bytes(&snap).expect("restore snapshot");
        assert_eq!(restored.query_indexed_from_height, 107);
        let mut resumed = ReorgSafeIndexer::from_state(restored, 8);
        let b107 = vec![mk(
            &tx_s3,
            "alice",
            Some("carol"),
            OmniPayload::SimpleSend {
                property_id: 3,
                amount: 25_000_000,
            },
        )];
        let b108 = vec![mk(
            &tx_s4,
            "bob",
            Some("carol"),
            OmniPayload::SimpleSend {
                property_id: 3,
                amount: 10_000_000,
            },
        )];
        for (height, txs) in [(107u32, &b107), (108, &b108)] {
            let res = resumed.connect_block(height, format!("h{height}"), txs);
            assert!(res.iter().all(|r| r.valid), "height {height}: {res:?}");
        }
        assert_eq!(resumed.state.query_indexed_from_height, 107);

        let expected_note = "No information available about transaction; history prior to height 107 was not indexed, so a transaction below that height cannot be found here";

        // (a) A real Omni tx from below the snapshot returns `-5` with the
        // not-indexed note for both txid lookups.
        for method in ["omni_gettransaction", "omni_getpayload"] {
            let (st, body) = dispatch_omni_method(
                method,
                &[JsonParam::Str(tx_s1.clone())],
                "1",
                &resumed.state,
            );
            assert_eq!(st, 500, "{method} below-snapshot, got: {body}");
            assert!(body.contains("\"code\":-5"), "{method}, got: {body}");
            assert!(
                body.contains(expected_note),
                "{method} must name indexed-from height, got: {body}"
            );
            assert!(
                !body.contains("\"message\":\"No information available about transaction\""),
                "{method} must not keep the plain message after snapshot, got: {body}"
            );
        }

        // (b) A txid that never existed gets the same `-5` with the note:
        // the node cannot tell it apart from a pre-snapshot tx.
        for method in ["omni_gettransaction", "omni_getpayload"] {
            let (st, body) = dispatch_omni_method(
                method,
                &[JsonParam::Str("ff".repeat(32))],
                "2",
                &resumed.state,
            );
            assert_eq!(st, 500, "{method} unknown, got: {body}");
            assert!(body.contains("\"code\":-5"), "{method}, got: {body}");
            assert!(
                body.contains(expected_note),
                "{method} unknown must carry note, got: {body}"
            );
        }

        // (c) A tx indexed after the snapshot is still returned normally.
        let (st, body) = dispatch_omni_method(
            "omni_gettransaction",
            &[JsonParam::Str(tx_s3.clone())],
            "3",
            &resumed.state,
        );
        assert_eq!(st, 200, "got: {body}");
        assert!(body.contains(&tx_s3) && body.contains("\"valid\":true"), "got: {body}");
        let (st, body) = dispatch_omni_method(
            "omni_getpayload",
            &[JsonParam::Str(tx_s3.clone())],
            "4",
            &resumed.state,
        );
        assert_eq!(st, 200, "got: {body}");
        assert!(body.contains("\"payload\":\"") && body.contains("\"payloadsize\":16"), "got: {body}");

        // Malformed txids stay `-8` and never gain the not-indexed note.
        for method in ["omni_gettransaction", "omni_getpayload"] {
            let (st, body) = dispatch_omni_method(
                method,
                &[JsonParam::Str("not-a-txid".to_string())],
                "5",
                &resumed.state,
            );
            assert_eq!(st, 500, "{method}, got: {body}");
            assert!(body.contains("\"code\":-8"), "{method}, got: {body}");
            assert!(!body.contains("was not indexed"), "{method}, got: {body}");
        }
    }

    #[test]
    fn review392_txid_lookups_genesis_unknown_keeps_plain_minus5() {
        let mut state = OmniState::new(Network::Regtest);
        state.tip_height = 120;
        assert_eq!(state.query_indexed_from_height, 0);
        let tx_issue = "11".repeat(32);
        let issue_payload = OmniPayload::IssuanceManaged {
            ecosystem: 1,
            property_type: 2,
            previous_property_id: 0,
            category: "Finance".to_string(),
            subcategory: "USD".to_string(),
            name: "TestUSD".to_string(),
            url: String::new(),
            data: String::new(),
        };
        let res_issue = state.apply_tx(
            &ParsedOmniTx {
                txid: tx_issue.clone(),
                sender: "alice".to_string(),
                reference: None,
                stm_outputs: BTreeMap::new(),
                raw_payload: issue_payload.encode(),
                payload: issue_payload,
            },
            105,
        );
        assert!(res_issue.valid);

        // (d) Without a snapshot load, an unknown txid keeps exactly the
        // plain `-5` message for both RPCs.
        for method in ["omni_gettransaction", "omni_getpayload"] {
            let (st, body) = dispatch_omni_method(
                method,
                &[JsonParam::Str("ff".repeat(32))],
                "1",
                &state,
            );
            assert_eq!(st, 500, "{method}, got: {body}");
            assert!(body.contains("\"code\":-5"), "{method}, got: {body}");
            assert!(
                body.contains("\"message\":\"No information available about transaction\""),
                "{method} genesis message must be byte-for-byte plain, got: {body}"
            );
            assert!(!body.contains("was not indexed"), "{method}, got: {body}");
            assert!(!body.contains("history prior to height"), "{method}, got: {body}");
        }

        // Found txids are unchanged on a genesis sync.
        let (st, body) = dispatch_omni_method(
            "omni_gettransaction",
            &[JsonParam::Str(tx_issue.clone())],
            "2",
            &state,
        );
        assert_eq!(st, 200, "got: {body}");
        assert!(body.contains("\"valid\":true"), "got: {body}");
        let (st, body) = dispatch_omni_method(
            "omni_getpayload",
            &[JsonParam::Str(tx_issue.clone())],
            "3",
            &state,
        );
        assert_eq!(st, 200, "got: {body}");
        assert!(body.contains("\"payload\":\""), "got: {body}");

        // Malformed txids stay `-8` on a genesis sync as well.
        for method in ["omni_gettransaction", "omni_getpayload"] {
            let (st, body) = dispatch_omni_method(
                method,
                &[JsonParam::Str("not-a-txid".to_string())],
                "4",
                &state,
            );
            assert_eq!(st, 500, "{method}, got: {body}");
            assert!(body.contains("\"code\":-8"), "{method}, got: {body}");
        }
    }

    #[test]
    fn review392_omni_getinfo_historyfromheight() {
        use crate::state::ReorgSafeIndexer;

        // Genesis sync: `historyfromheight` is 0, existing fields unchanged.
        let genesis = OmniState::new(Network::Regtest);
        let (st, body) = dispatch_omni_method("omni_getinfo", &[], "1", &genesis);
        assert_eq!(st, 200, "got: {body}");
        assert!(body.contains("\"historyfromheight\":0"), "got: {body}");
        assert!(body.contains("\"omnicoreversion\":\"mastercoin-indexer-0.1\""), "got: {body}");
        assert!(body.contains("\"block\":0"), "got: {body}");
        assert!(body.contains("\"mastercoin_indexer\":true"), "got: {body}");

        let mut idx = ReorgSafeIndexer::new(Network::Regtest, 8);
        let mk = |txid: &str,
                  sender: &str,
                  reference: Option<&str>,
                  payload: OmniPayload| {
            let raw_payload = payload.encode();
            ParsedOmniTx {
                txid: txid.to_string(),
                sender: sender.to_string(),
                reference: reference.map(|s| s.to_string()),
                stm_outputs: BTreeMap::new(),
                raw_payload,
                payload,
            }
        };
        let tx_issue = "11".repeat(32);
        let tx_grant = "22".repeat(32);
        let tx_s1 = "aa".repeat(32);
        let tx_s3 = "cc".repeat(32);
        let tx_s4 = "dd".repeat(32);
        let b105 = vec![
            mk(
                &tx_issue,
                "alice",
                None,
                OmniPayload::IssuanceManaged {
                    ecosystem: 1,
                    property_type: 2,
                    previous_property_id: 0,
                    category: "Finance".to_string(),
                    subcategory: "USD".to_string(),
                    name: "TestUSD".to_string(),
                    url: String::new(),
                    data: String::new(),
                },
            ),
            mk(
                &tx_grant,
                "alice",
                Some("alice"),
                OmniPayload::Grant {
                    property_id: 3,
                    amount: 500_000_000,
                    info: String::new(),
                },
            ),
        ];
        let b106 = vec![mk(
            &tx_s1,
            "alice",
            Some("bob"),
            OmniPayload::SimpleSend {
                property_id: 3,
                amount: 100_000_000,
            },
        )];
        for (height, txs) in [(105u32, &b105), (106, &b106)] {
            let res = idx.connect_block(height, format!("h{height}"), txs);
            assert!(res.iter().all(|r| r.valid), "height {height}: {res:?}");
        }
        let (st, body) = dispatch_omni_method("omni_getinfo", &[], "2", &idx.state);
        assert_eq!(st, 200, "got: {body}");
        assert!(body.contains("\"historyfromheight\":0"), "got: {body}");
        assert!(body.contains("\"block\":106"), "got: {body}");

        // After a snapshot load and resume, `historyfromheight` tracks the
        // indexed-from height.
        let snap = idx.state.to_snapshot_bytes();
        let restored = OmniState::from_snapshot_bytes(&snap).expect("restore snapshot");
        assert_eq!(restored.query_indexed_from_height, 107);
        let (st, body) = dispatch_omni_method("omni_getinfo", &[], "3", &restored);
        assert_eq!(st, 200, "got: {body}");
        assert!(body.contains("\"historyfromheight\":107"), "got: {body}");

        let mut resumed = ReorgSafeIndexer::from_state(restored, 8);
        let s3 = mk(
            &tx_s3,
            "alice",
            Some("carol"),
            OmniPayload::SimpleSend {
                property_id: 3,
                amount: 25_000_000,
            },
        );
        let s4 = mk(
            &tx_s4,
            "bob",
            Some("carol"),
            OmniPayload::SimpleSend {
                property_id: 3,
                amount: 10_000_000,
            },
        );
        resumed.connect_block(107, "h107".to_string(), std::slice::from_ref(&s3));
        resumed.connect_block(108, "h108".to_string(), std::slice::from_ref(&s4));
        let (st, body) = dispatch_omni_method("omni_getinfo", &[], "4", &resumed.state);
        assert_eq!(st, 200, "got: {body}");
        assert!(body.contains("\"historyfromheight\":107"), "got: {body}");
        assert!(body.contains("\"block\":108"), "got: {body}");

        // Rollback and resume keep the indexed-from height.
        resumed.rollback_to_before(108).expect("rollback to before 108");
        let (st, body) = dispatch_omni_method("omni_getinfo", &[], "5", &resumed.state);
        assert_eq!(st, 200, "got: {body}");
        assert!(body.contains("\"historyfromheight\":107"), "got: {body}");
        assert!(body.contains("\"block\":107"), "got: {body}");
        resumed.connect_block(108, "h108".to_string(), std::slice::from_ref(&s4));
        let (st, body) = dispatch_omni_method("omni_getinfo", &[], "6", &resumed.state);
        assert_eq!(st, 200, "got: {body}");
        assert!(body.contains("\"historyfromheight\":107"), "got: {body}");

        // Re-saving advances the derived height (tip 108 -> 109).
        let snap2 = resumed.state.to_snapshot_bytes();
        let restored2 = OmniState::from_snapshot_bytes(&snap2).expect("restore snapshot 2");
        let (st, body) = dispatch_omni_method("omni_getinfo", &[], "7", &restored2);
        assert_eq!(st, 200, "got: {body}");
        assert!(body.contains("\"historyfromheight\":109"), "got: {body}");

        // A genesis snapshot stays complete from 0.
        let genesis_snap = OmniState::new(Network::Regtest).to_snapshot_bytes();
        let genesis_restored =
            OmniState::from_snapshot_bytes(&genesis_snap).expect("restore genesis snapshot");
        let (st, body) = dispatch_omni_method("omni_getinfo", &[], "8", &genesis_restored);
        assert_eq!(st, 200, "got: {body}");
        assert!(body.contains("\"historyfromheight\":0"), "got: {body}");
    }
}
