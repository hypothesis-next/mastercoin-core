//! Zero-dependency HTTP/1.1 server for `mastercoin-sponsor`:
//! - Serves the user-facing Commerce & Community Dollar web app (`/`, `/styles.css`, `/app.js`)
//! - Exposes `/healthz`, `/api/v1/status`, `/api/v1/sponsor/prepare`, `/api/v1/sponsor/finalize`,
//!   `/api/v1/escrow/draft`, and `/api/v1/treasury/report`

use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use mastercoin_escrow::reputation::{
    evaluate_operator_bond, parse_divisible_willets, DEFAULT_BOND_CAPACITY_BPS,
};
use mastercoin_escrow::{
    build_refund_tx, build_release_tx, build_settlement_leg, plan_split_legs, EscrowTerms,
    EscrowTopology,
};
use mastercoin_issuer::fetch_compliance_report;
use mastercoin_tx::SpendingKind;
use mastercoin_wire::{hex, Address, OutPoint};

use crate::dex::{parse_orderbook_json, simulate_metadex_swap};
use crate::relay::{
    BatchRecipientSpec, FinalizeRequest, GaslessRelay, PrepareBatchRequest, PrepareError,
    PrepareRequest, PrepareSwapRequest,
};

const UI_INDEX_HTML: &str = include_str!("../../../../contrib/mastercoin/ui/index.html");
const UI_STYLES_CSS: &str = include_str!("../../../../contrib/mastercoin/ui/styles.css");
const UI_APP_JS: &str = include_str!("../../../../contrib/mastercoin/ui/app.js");

const MAX_HTTP_HEADER_BYTES: usize = 8 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 65_536;
const MAX_CONCURRENT_CONNS: usize = 64;
const SERVER_IO_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_JSON_DEPTH: usize = 16;

struct ConnGuard {
    active: Arc<AtomicUsize>,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

pub struct RunningSponsorServer {
    pub listen_addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl RunningSponsorServer {
    pub fn stop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.listen_addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for RunningSponsorServer {
    fn drop(&mut self) {
        self.stop();
    }
}

pub fn spawn_sponsor_server(
    listen_addr: SocketAddr,
    relay: Arc<GaslessRelay>,
) -> Result<RunningSponsorServer, String> {
    let listener = TcpListener::bind(listen_addr)
        .map_err(|e| format!("failed to bind sponsor server on {}: {}", listen_addr, e))?;
    let actual_addr = listener
        .local_addr()
        .map_err(|e| format!("local_addr failed: {}", e))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("set_nonblocking failed: {}", e))?;

    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_bg = Arc::clone(&shutdown);
    let active_conns = Arc::new(AtomicUsize::new(0));

    let handle = thread::spawn(move || {
        while !shutdown_bg.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _peer)) => {
                    if shutdown_bg.load(Ordering::SeqCst) {
                        break;
                    }
                    // macOS/BSD inherit O_NONBLOCK from the listener; restore blocking mode so
                    // per-connection SO_RCVTIMEO/SO_SNDTIMEO deadlines work portably.
                    let _ = stream.set_nonblocking(false);
                    let acquired = loop {
                        let cur = active_conns.load(Ordering::Acquire);
                        if cur >= MAX_CONCURRENT_CONNS {
                            break false;
                        }
                        if active_conns
                            .compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                            .is_ok()
                        {
                            break true;
                        }
                    };
                    if !acquired {
                        let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
                        let _ = write_json_error(
                            &mut stream,
                            503,
                            "too many concurrent connections",
                        );
                        continue;
                    }
                    let guard = ConnGuard {
                        active: Arc::clone(&active_conns),
                    };
                    let relay_conn = Arc::clone(&relay);
                    let spawn_res = thread::Builder::new()
                        .name("sponsor-http".to_string())
                        .spawn(move || {
                            let _conn_guard = guard;
                            let _ = handle_connection(stream, &relay_conn);
                        });
                    if spawn_res.is_err() {
                        // `guard` was moved into the closure and dropped here, releasing the slot.
                        thread::sleep(Duration::from_millis(10));
                    }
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

    Ok(RunningSponsorServer {
        listen_addr: actual_addr,
        shutdown,
        handle: Some(handle),
    })
}

struct HttpRequest {
    method: String,
    target: String,
    body: String,
}

fn is_http_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn read_http_request(stream: &mut TcpStream) -> Result<Option<HttpRequest>, (u16, String)> {
    let deadline = Instant::now() + SERVER_IO_TIMEOUT;
    let _ = stream.set_write_timeout(Some(SERVER_IO_TIMEOUT));

    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 2048];
    let header_end;
    loop {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err((408, "request headers timed out".to_string()));
        };
        if remaining.is_zero() {
            return Err((408, "request headers timed out".to_string()));
        }
        let _ = stream.set_read_timeout(Some(remaining));
        let max_read = MAX_HTTP_HEADER_BYTES.saturating_sub(buf.len()).min(chunk.len());
        if max_read == 0 {
            return Err((431, "request headers exceed 8 KiB cap".to_string()));
        }
        let n = match stream.read(&mut chunk[..max_read]) {
            Ok(0) => {
                if buf.is_empty() {
                    return Ok(None);
                }
                return Err((400, "incomplete HTTP request headers".to_string()));
            }
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                return Err((408, "request headers timed out".to_string()));
            }
            Err(_) => return Err((400, "failed reading HTTP request headers".to_string())),
        };
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            return Err((431, "request headers exceed 8 KiB cap".to_string()));
        }
    }

    let (method, target, content_length) = {
        let header_str = std::str::from_utf8(&buf[..header_end - 4])
            .map_err(|_| (400, "non-UTF8 HTTP headers".to_string()))?;
        let mut lines = header_str.split("\r\n");
        let req_line = lines
            .next()
            .filter(|l| !l.is_empty())
            .ok_or_else(|| (400, "empty HTTP request line".to_string()))?;
        let mut parts = req_line.split(' ');
        let method = parts
            .next()
            .filter(|m| !m.is_empty() && m.bytes().all(|b| b.is_ascii_uppercase()))
            .ok_or_else(|| (400, "malformed HTTP method".to_string()))?;
        let target = parts
            .next()
            .filter(|t| t.starts_with('/') && t.bytes().all(|b| (0x21..=0x7e).contains(&b)))
            .ok_or_else(|| (400, "malformed HTTP request target".to_string()))?;
        let version = parts
            .next()
            .filter(|v| *v == "HTTP/1.1" || *v == "HTTP/1.0")
            .ok_or_else(|| (400, "unsupported HTTP version".to_string()))?;
        if parts.next().is_some() {
            return Err((400, "malformed HTTP request line".to_string()));
        }
        let _ = version;

        let mut parsed_content_length: Option<usize> = None;
        for line in lines {
            if line.contains('\n') || line.contains('\r') {
                return Err((400, "malformed HTTP header line".to_string()));
            }
            let (name, value) = line
                .split_once(':')
                .ok_or_else(|| (400, "malformed HTTP header".to_string()))?;
            if name.is_empty() || !name.bytes().all(is_http_tchar) {
                return Err((400, "invalid HTTP header name".to_string()));
            }
            if name.eq_ignore_ascii_case("transfer-encoding") {
                return Err((400, "Transfer-Encoding is not supported".to_string()));
            }
            if name.eq_ignore_ascii_case("content-length") {
                if parsed_content_length.is_some() {
                    return Err((400, "duplicate Content-Length header".to_string()));
                }
                let raw_val = value.trim_matches(|c| c == ' ' || c == '\t');
                if raw_val.is_empty() || !raw_val.bytes().all(|b| b.is_ascii_digit()) {
                    return Err((400, "invalid Content-Length header".to_string()));
                }
                let cl = raw_val
                    .parse::<usize>()
                    .map_err(|_| (413, "Content-Length exceeds 64 KiB cap".to_string()))?;
                if cl > MAX_HTTP_BODY_BYTES {
                    return Err((413, "Content-Length exceeds 64 KiB cap".to_string()));
                }
                parsed_content_length = Some(cl);
            }
        }
        (
            method.to_string(),
            target.to_string(),
            parsed_content_length.unwrap_or(0),
        )
    };

    let expected_total = header_end
        .checked_add(content_length)
        .ok_or_else(|| (413, "request payload too large".to_string()))?;

    while buf.len() < expected_total {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err((408, "request body timed out".to_string()));
        };
        if remaining.is_zero() {
            return Err((408, "request body timed out".to_string()));
        }
        let _ = stream.set_read_timeout(Some(remaining));
        let want = (expected_total - buf.len()).min(chunk.len());
        let n = match stream.read(&mut chunk[..want]) {
            Ok(0) => return Err((400, "truncated HTTP request body".to_string())),
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                return Err((408, "request body timed out".to_string()));
            }
            Err(_) => return Err((400, "failed reading HTTP request body".to_string())),
        };
        buf.extend_from_slice(&chunk[..n]);
    }

    let body = std::str::from_utf8(&buf[header_end..expected_total])
        .map_err(|_| (400, "request body must be valid UTF-8".to_string()))?
        .to_string();

    Ok(Some(HttpRequest {
        method,
        target,
        body,
    }))
}

fn is_known_route(path: &str) -> bool {
    matches!(
        path,
        "/" | "/index.html"
            | "/styles.css"
            | "/app.js"
            | "/healthz"
            | "/api/v1/status"
            | "/api/v1/sponsor/prepare"
            | "/api/v1/sponsor/prepare-batch"
            | "/api/v1/sponsor/prepare-swap"
            | "/api/v1/sponsor/finalize"
            | "/api/v1/dex/quote"
            | "/api/v1/escrow/draft"
            | "/api/v1/treasury/report"
            | "/api/v1/balance"
            | "/api/v1/operator/bond"
    )
}

fn handle_connection(mut stream: TcpStream, relay: &GaslessRelay) -> Result<(), String> {
    let req = match read_http_request(&mut stream) {
        Ok(Some(r)) => r,
        Ok(None) => return Ok(()),
        Err((status, msg)) => return write_json_error(&mut stream, status, &msg),
    };

    let (path, query) = match req.target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (req.target.as_str(), ""),
    };
    let body = req.body.as_str();

    match (req.method.as_str(), path) {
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
        ("GET", "/healthz") => {
            let (avail, leases, sats, _, _) = relay.pool_snapshot();
            let j = format!(
                "{{\"ok\":true,\"available_utxos\":{},\"active_leases\":{},\"available_sats\":{}}}",
                avail, leases, sats
            );
            write_http(&mut stream, 200, "application/json", j.as_bytes())
        }
        ("GET", "/api/v1/status") => {
            let (avail, leases, sats, total_txs, total_sats) = relay.pool_snapshot();
            let props = relay
                .policy
                .allowed_properties
                .iter()
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(",");

            // Optional live query of the primary whitelisted property & backend info if proxy_client is wired
            let mut live_extra = String::new();
            if let Some(client) = &relay.proxy_client {
                if let Ok(info_resp) = client.get_info() {
                    if info_resp.status_code == 200 {
                        if let Some(block_h) = extract_json_u64(&info_resp.body, "block") {
                            live_extra.push_str(&format!(",\"live_block_height\":{}", block_h));
                        }
                        let is_idx = extract_json_bool(&info_resp.body, "mastercoin_indexer")
                            .unwrap_or(false);
                        live_extra.push_str(&format!(",\"live_backend_indexer\":{}", is_idx));
                        if let Some(sh) = extract_json_str(&info_resp.body, "state_hash") {
                            live_extra.push_str(&format!(
                                ",\"live_state_hash\":\"{}\"",
                                escape_json(&sh)
                            ));
                        }
                    }
                }
                let sp_addr = relay.sponsor_change_address.to_base58();
                if let Ok(bond_resp) = client.get_balance(&sp_addr, 1) {
                    if bond_resp.status_code == 200
                        && !bond_resp.body.contains("\"error\":{")
                    {
                        if let Some(bal_str) = extract_json_str(&bond_resp.body, "balance") {
                            if let Ok(willets) = parse_divisible_willets(&bal_str) {
                                let status = evaluate_operator_bond(
                                    &sp_addr,
                                    willets,
                                    0,
                                    0,
                                    DEFAULT_BOND_CAPACITY_BPS,
                                );
                                live_extra.push_str(&format!(
                                    ",\"sponsor_msc_bond\":\"{}\",\"sponsor_msc_bonded\":{}",
                                    escape_json(&bal_str),
                                    status.bonded
                                ));
                            }
                        }
                    }
                }
                if let Some(&primary_prop) = relay.policy.allowed_properties.first() {
                    if let Ok(prop_resp) = client.get_property(primary_prop) {
                        if prop_resp.status_code == 200 {
                            let name = extract_json_str(&prop_resp.body, "name")
                                .unwrap_or_else(|| "ManagedProperty".to_string());
                            let tot = extract_json_str(&prop_resp.body, "totaltokens")
                                .unwrap_or_else(|| "0".to_string());
                            let holders = client
                                .get_all_balances_for_id(primary_prop)
                                .ok()
                                .map(|b| b.body.matches("\"address\"").count())
                                .unwrap_or(0);
                            live_extra.push_str(&format!(
                                ",\"live_property_id\":{},\"live_property_name\":\"{}\",\"live_property_total_tokens\":\"{}\",\"live_property_holders\":{}",
                                primary_prop,
                                escape_json(&name),
                                escape_json(&tot),
                                holders
                            ));
                        }
                    }
                }
            }

            let budget_snap = relay.epoch_budget_snapshot(GaslessRelay::now_unix());
            let budget_rem = budget_snap.remaining_sats(relay.policy.max_epoch_budget_sats);
            let qh_str = match relay.quantum_hygiene_policy() {
                mastercoin_tx::quantum_hygiene::QuantumHygienePolicy::StrictAtRest => {
                    "strict_at_rest"
                }
                mastercoin_tx::quantum_hygiene::QuantumHygienePolicy::Permissive => "permissive",
            };
            let receipt_pk_hex = relay
                .cancellation_signer_pubkey()
                .map(|pk| hex::encode(&pk))
                .unwrap_or_default();

            let j = format!(
                "{{\"ok\":true,\"sponsor_address\":\"{}\",\"quantum_hygiene\":\"{}\",\"receipt_signer_pubkey\":\"{}\",\"available_utxos\":{},\"active_leases\":{},\"available_sats\":{},\"total_sponsored_txs\":{},\"total_sponsored_sats\":{},\"allowed_properties\":[{}],\"fee_rate_sat_vb\":{},\"max_sponsor_cost_sats\":{},\"max_txs_per_sender\":{},\"window_secs\":{},\"max_epoch_budget_sats\":{},\"epoch_secs\":{},\"epoch_committed_sats\":{},\"epoch_reserved_sats\":{},\"epoch_pinned_expired_sats\":{},\"epoch_remaining_sats\":{}{}}}",
                relay.sponsor_change_address.to_base58(),
                qh_str,
                receipt_pk_hex,
                avail,
                leases,
                sats,
                total_txs,
                total_sats,
                props,
                relay.policy.fee_rate_sat_vb,
                relay.policy.max_sponsor_cost_sats,
                relay.policy.max_txs_per_sender,
                relay.policy.window_secs,
                relay.policy.max_epoch_budget_sats,
                relay.policy.epoch_secs,
                budget_snap.committed_sats,
                budget_snap.reserved_sats,
                budget_snap.pinned_expired_sats,
                budget_rem,
                live_extra
            );
            write_http(&mut stream, 200, "application/json", j.as_bytes())
        }
        ("POST", "/api/v1/sponsor/prepare") => {
            let req = match parse_prepare_json(body) {
                Ok(r) => r,
                Err(e) => return write_json_error(&mut stream, 400, &e),
            };
            match relay.prepare_with_cancellation_receipt(&req, GaslessRelay::now_unix()) {
                Ok(res) => {
                    let j = format!(
                        "{{\"lease_id\":\"{}\",\"unsigned_tx_hex\":\"{}\",\"payload_hex\":\"{}\",\"fee_sats\":{},\"sponsor_cost_sats\":{},\"expires_at_unix\":{}}}",
                        res.lease_id,
                        res.unsigned_tx_hex,
                        res.payload_hex,
                        res.fee_sats,
                        res.sponsor_cost_sats,
                        res.expires_at_unix
                    );
                    write_http(&mut stream, 200, "application/json", j.as_bytes())
                }
                Err(e) => write_prepare_error(&mut stream, e),
            }
        }
        ("POST", "/api/v1/sponsor/prepare-batch") => {
            let req = match parse_prepare_batch_json(body) {
                Ok(r) => r,
                Err(e) => return write_json_error(&mut stream, 400, &e),
            };
            match relay.prepare_batch_with_cancellation_receipt(&req, GaslessRelay::now_unix()) {
                Ok(res) => {
                    let j = format!(
                        "{{\"lease_id\":\"{}\",\"unsigned_tx_hex\":\"{}\",\"payload_hex\":\"{}\",\"recipients\":{},\"fee_sats\":{},\"sponsor_cost_sats\":{},\"expires_at_unix\":{}}}",
                        res.lease_id,
                        res.unsigned_tx_hex,
                        res.payload_hex,
                        req.recipients.len(),
                        res.fee_sats,
                        res.sponsor_cost_sats,
                        res.expires_at_unix
                    );
                    write_http(&mut stream, 200, "application/json", j.as_bytes())
                }
                Err(e) => write_prepare_error(&mut stream, e),
            }
        }
        ("POST", "/api/v1/sponsor/prepare-swap") => {
            let req = match parse_prepare_swap_json(body) {
                Ok(r) => r,
                Err(e) => return write_json_error(&mut stream, 400, &e),
            };
            match relay.prepare_swap_with_cancellation_receipt(&req, GaslessRelay::now_unix()) {
                Ok(res) => {
                    let j = format!(
                        "{{\"lease_id\":\"{}\",\"unsigned_tx_hex\":\"{}\",\"payload_hex\":\"{}\",\"fee_sats\":{},\"sponsor_cost_sats\":{},\"expires_at_unix\":{}}}",
                        res.lease_id,
                        res.unsigned_tx_hex,
                        res.payload_hex,
                        res.fee_sats,
                        res.sponsor_cost_sats,
                        res.expires_at_unix
                    );
                    write_http(&mut stream, 200, "application/json", j.as_bytes())
                }
                Err(e) => write_prepare_error(&mut stream, e),
            }
        }
        ("POST", "/api/v1/sponsor/finalize") => {
            let req = match parse_finalize_json(body, relay.proxy_client.is_some()) {
                Ok(r) => r,
                Err(e) => return write_json_error(&mut stream, 400, &e),
            };
            match relay.finalize(&req, GaslessRelay::now_unix()) {
                Ok(res) => {
                    let chained = match res.chained_change_vout {
                        Some(v) => v.to_string(),
                        None => "null".to_string(),
                    };
                    let j = format!(
                        "{{\"txid\":\"{}\",\"raw_tx_hex\":\"{}\",\"fee_sats\":{},\"sponsor_cost_sats\":{},\"chained_change_vout\":{},\"broadcasted\":{}}}",
                        res.txid,
                        res.raw_tx_hex,
                        res.fee_sats,
                        res.sponsor_cost_sats,
                        chained,
                        res.broadcasted
                    );
                    write_http(&mut stream, 200, "application/json", j.as_bytes())
                }
                Err(e) => write_json_error(&mut stream, 422, &e),
            }
        }
        ("GET", "/api/v1/dex/quote") => match handle_dex_quote(relay, query) {
            Ok(json_body) => write_http(&mut stream, 200, "application/json", json_body.as_bytes()),
            Err(e) => write_json_error(&mut stream, 400, &e),
        },
        ("POST", "/api/v1/escrow/draft") => match handle_escrow_draft(relay, body) {
            Ok(json_body) => write_http(&mut stream, 200, "application/json", json_body.as_bytes()),
            Err(e) => write_json_error(&mut stream, 400, &e),
        },
        ("GET", "/api/v1/treasury/report") => {
            let params = match parse_strict_query(query) {
                Ok(p) => p,
                Err(e) => return write_json_error(&mut stream, 400, &e),
            };
            let mut prop_id: Option<u32> = None;
            for (k, v) in params {
                match k {
                    "property" => match parse_strict_u32(v) {
                        Ok(id) if id > 0 => prop_id = Some(id),
                        _ => return write_json_error(&mut stream, 400, "invalid property id"),
                    },
                    _ => {
                        return write_json_error(
                            &mut stream,
                            400,
                            &format!("unknown query parameter '{}'", k),
                        )
                    }
                }
            }
            let prop_id = prop_id
                .or_else(|| relay.policy.allowed_properties.first().copied())
                .unwrap_or(3);
            let client = match &relay.proxy_client {
                Some(c) => c,
                None => {
                    return write_json_error(
                        &mut stream,
                        503,
                        "no upstream mastercoin-proxy configured on this relay",
                    )
                }
            };
            match fetch_compliance_report(client, prop_id, None) {
                Ok(rep) => {
                    let j = rep.to_json();
                    write_http(&mut stream, 200, "application/json", j.as_bytes())
                }
                Err(e) => write_json_error(&mut stream, 502, &e),
            }
        }
        ("GET", "/api/v1/balance") => {
            let params = match parse_strict_query(query) {
                Ok(p) => p,
                Err(e) => return write_json_error(&mut stream, 400, &e),
            };
            let mut address: Option<String> = None;
            let mut prop_id: Option<u32> = None;
            for (k, v) in params {
                match k {
                    "address" => address = Some(v.to_string()),
                    "property" => match parse_strict_u32(v) {
                        Ok(id) if id > 0 => prop_id = Some(id),
                        _ => return write_json_error(&mut stream, 400, "invalid property id"),
                    },
                    _ => {
                        return write_json_error(
                            &mut stream,
                            400,
                            &format!("unknown query parameter '{}'", k),
                        )
                    }
                }
            }
            let addr = match address {
                Some(a) if !a.is_empty() => a,
                _ => return write_json_error(&mut stream, 400, "missing address query parameter"),
            };
            if let Err(e) = Address::parse(&addr) {
                return write_json_error(&mut stream, 400, &format!("invalid address: {}", e));
            }
            let pid = prop_id
                .or_else(|| relay.policy.allowed_properties.first().copied())
                .unwrap_or(3);
            let client = match &relay.proxy_client {
                Some(c) => c,
                None => {
                    return write_json_error(
                        &mut stream,
                        503,
                        "no upstream mastercoin-proxy configured on this relay",
                    )
                }
            };
            match client.get_balance(&addr, pid) {
                Ok(resp) if resp.status_code == 200 && !resp.body.contains("\"error\":{") => {
                    let bal = extract_json_str(&resp.body, "balance")
                        .unwrap_or_else(|| "0".to_string());
                    let res = extract_json_str(&resp.body, "reserved")
                        .unwrap_or_else(|| "0".to_string());
                    let frz = extract_json_str(&resp.body, "frozen")
                        .unwrap_or_else(|| "0".to_string());
                    let j = format!(
                        "{{\"ok\":true,\"address\":\"{}\",\"property_id\":{},\"balance\":\"{}\",\"reserved\":\"{}\",\"frozen\":\"{}\"}}",
                        escape_json(&addr),
                        pid,
                        escape_json(&bal),
                        escape_json(&res),
                        escape_json(&frz)
                    );
                    write_http(&mut stream, 200, "application/json", j.as_bytes())
                }
                Ok(resp) => write_json_error(
                    &mut stream,
                    502,
                    &format!("upstream omni_getbalance failed (HTTP {})", resp.status_code),
                ),
                Err(e) => write_json_error(&mut stream, 502, &e),
            }
        }
        ("GET", "/api/v1/operator/bond") => {
            let params = match parse_strict_query(query) {
                Ok(p) => p,
                Err(e) => return write_json_error(&mut stream, 400, &e),
            };
            let mut address: Option<String> = None;
            let mut capacity_bps: u16 = DEFAULT_BOND_CAPACITY_BPS;
            for (k, v) in params {
                match k {
                    "address" => address = Some(v.to_string()),
                    "capacity_bps" => match parse_strict_u16(v) {
                        Ok(bps) if bps <= 10_000 => capacity_bps = bps,
                        _ => {
                            return write_json_error(
                                &mut stream,
                                400,
                                "capacity_bps must be an integer in 0..=10000",
                            )
                        }
                    },
                    _ => {
                        return write_json_error(
                            &mut stream,
                            400,
                            &format!("unknown query parameter '{}'", k),
                        )
                    }
                }
            }
            let addr = match address {
                Some(a) if !a.is_empty() => a,
                _ => return write_json_error(&mut stream, 400, "missing address query parameter"),
            };
            if let Err(e) = Address::parse(&addr) {
                return write_json_error(&mut stream, 400, &format!("invalid address: {}", e));
            }
            let client = match &relay.proxy_client {
                Some(c) => c,
                None => {
                    return write_json_error(
                        &mut stream,
                        503,
                        "no upstream mastercoin-proxy configured on this relay",
                    )
                }
            };
            match client.get_balance(&addr, 1) {
                Ok(resp) if resp.status_code == 200 && !resp.body.contains("\"error\":{") => {
                    let bal_s = extract_json_str(&resp.body, "balance")
                        .unwrap_or_else(|| "0".to_string());
                    let res_s = extract_json_str(&resp.body, "reserved")
                        .unwrap_or_else(|| "0".to_string());
                    let frz_s = extract_json_str(&resp.body, "frozen")
                        .unwrap_or_else(|| "0".to_string());
                    let bal_w = match parse_divisible_willets(&bal_s) {
                        Ok(w) => w,
                        Err(e) => {
                            return write_json_error(
                                &mut stream,
                                502,
                                &format!("invalid upstream MSC balance: {}", e),
                            )
                        }
                    };
                    let res_w = parse_divisible_willets(&res_s).unwrap_or(0);
                    let frz_w = parse_divisible_willets(&frz_s).unwrap_or(0);
                    let status = evaluate_operator_bond(&addr, bal_w, res_w, frz_w, capacity_bps);
                    let j = status.to_json();
                    write_http(&mut stream, 200, "application/json", j.as_bytes())
                }
                Ok(resp) => write_json_error(
                    &mut stream,
                    502,
                    &format!("upstream omni_getbalance(MSC #1) failed (HTTP {})", resp.status_code),
                ),
                Err(e) => write_json_error(&mut stream, 502, &e),
            }
        }
        _ if is_known_route(path) => write_json_error(&mut stream, 405, "method not allowed"),
        _ => write_json_error(&mut stream, 404, "not found"),
    }
}

fn parse_strict_query(query: &str) -> Result<Vec<(&str, &str)>, String> {
    if query.is_empty() {
        return Ok(Vec::new());
    }
    let mut out: Vec<(&str, &str)> = Vec::new();
    for seg in query.split('&') {
        if seg.is_empty() {
            return Err("malformed empty query parameter".to_string());
        }
        let (k, v) = seg
            .split_once('=')
            .ok_or_else(|| "malformed query parameter (missing '=')".to_string())?;
        if k.is_empty() {
            return Err("empty query parameter key".to_string());
        }
        if out.iter().any(|(existing, _)| *existing == k) {
            return Err(format!("duplicate query parameter '{}'", k));
        }
        out.push((k, v));
    }
    Ok(out)
}

fn parse_strict_u16(s: &str) -> Result<u16, String> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err("expected unsigned integer".to_string());
    }
    s.parse::<u16>()
        .map_err(|_| "unsigned 16-bit integer out of range".to_string())
}

fn parse_strict_u32(s: &str) -> Result<u32, String> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err("expected unsigned integer".to_string());
    }
    s.parse::<u32>()
        .map_err(|_| "unsigned 32-bit integer out of range".to_string())
}

fn parse_strict_u64(s: &str) -> Result<u64, String> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err("expected unsigned integer".to_string());
    }
    s.parse::<u64>()
        .map_err(|_| "unsigned 64-bit integer out of range".to_string())
}

fn handle_dex_quote(relay: &GaslessRelay, query: &str) -> Result<String, String> {
    let mut sell_prop: u32 = 3;
    let mut buy_prop: u32 = 1;
    let mut sell_amt: u64 = 100_000_000;
    let mut min_buy_amt: u64 = 1;

    for (k, v) in parse_strict_query(query)? {
        match k {
            "sell_property" => {
                sell_prop = parse_strict_u32(v).map_err(|_| "invalid sell_property")?;
            }
            "buy_property" => {
                buy_prop = parse_strict_u32(v).map_err(|_| "invalid buy_property")?;
            }
            "sell_amount" => {
                sell_amt = parse_strict_u64(v).map_err(|_| "invalid sell_amount")?;
            }
            "min_buy_amount" => {
                min_buy_amt = parse_strict_u64(v).map_err(|_| "invalid min_buy_amount")?;
            }
            _ => return Err(format!("unknown query parameter '{}'", k)),
        }
    }

    let (counter_orders, live_book, div_sale, div_desired) = match &relay.proxy_client {
        Some(client) => {
            // Makers on the counter-book are selling `buy_prop` and desiring `sell_prop`
            let ob_resp = client.get_orderbook(buy_prop, Some(sell_prop))?;
            if ob_resp.status_code != 200 || ob_resp.body.contains("\"error\":{") {
                return Err(format!(
                    "omni_getorderbook failed (HTTP {}): {}",
                    ob_resp.status_code,
                    ob_resp.body.trim()
                ));
            }
            let buy_div = client
                .get_property(buy_prop)
                .ok()
                .and_then(|r| extract_json_bool(&r.body, "divisible"))
                .unwrap_or(true);
            let sell_div = client
                .get_property(sell_prop)
                .ok()
                .and_then(|r| extract_json_bool(&r.body, "divisible"))
                .unwrap_or(true);
            (
                parse_orderbook_json(&ob_resp.body, buy_div, sell_div),
                true,
                sell_div,
                buy_div,
            )
        }
        None => (Vec::new(), false, true, true),
    };

    let q = simulate_metadex_swap(
        sell_prop,
        sell_amt,
        buy_prop,
        min_buy_amt,
        &counter_orders,
        div_sale,
        div_desired,
    )?;

    Ok(format!(
        "{{\"live_orderbook\":{},\"property_for_sale\":{},\"amount_for_sale\":{},\"property_desired\":{},\"min_amount_desired\":{},\"estimated_fill_desired\":{},\"immediate_spent_for_sale\":{},\"resting_remainder_for_sale\":{},\"price_impact_bps\":{},\"matched_orders\":{},\"book_available_desired\":{}}}",
        live_book,
        q.property_for_sale,
        q.amount_for_sale,
        q.property_desired,
        q.min_amount_desired,
        q.estimated_fill_desired,
        q.immediate_spent_for_sale,
        q.resting_remainder_for_sale,
        q.price_impact_bps,
        q.matched_orders,
        q.book_available_desired
    ))
}

fn handle_escrow_draft(relay: &GaslessRelay, body: &str) -> Result<String, String> {
    let fields = parse_json_object(body)?;
    let topology_name = opt_str(&fields, "topology")?.unwrap_or_else(|| "2of3".to_string());
    let property_id = opt_u32(&fields, "property_id")?.unwrap_or(3);
    if property_id == 0 {
        return Err("property_id must be > 0".to_string());
    }
    let amount = req_u64(&fields, "amount")?;
    if amount == 0 {
        return Err("amount must be > 0".to_string());
    }
    let buyer_pk = parse_pubkey33(&req_str(&fields, "buyer_pubkey")?)?;
    let seller_pk = parse_pubkey33(&req_str(&fields, "seller_pubkey")?)?;
    let agent_pk = parse_pubkey33(&req_str(&fields, "agent_pubkey")?)?;
    let fee_bps = opt_u16(&fields, "fee_bps")?.unwrap_or(0);
    let refund_locktime = opt_u32(&fields, "refund_locktime")?.unwrap_or(890_000);
    let mode = opt_str(&fields, "mode")?.unwrap_or_else(|| "release".to_string());
    let seller_pct = opt_u64(&fields, "seller_pct")?.unwrap_or(100);

    if fee_bps >= 5_000 {
        return Err("fee_bps must be < 5000".to_string());
    }
    if seller_pct > 100 {
        return Err("seller_pct must be in 0..=100".to_string());
    }

    let topology = match topology_name.as_str() {
        "2of3" => EscrowTopology::Standard2Of3 {
            buyer: buyer_pk,
            seller: seller_pk,
            agent: agent_pk,
        },
        "3of5" => {
            let aux2 = parse_pubkey33(
                "031b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f",
            )?;
            let aux3 = parse_pubkey33(
                "03462779ad4aad39514614751a71085f2f10e1c7a593e4e030efb5b8721ce55b0b",
            )?;
            EscrowTopology::Panel3Of5 {
                buyer: buyer_pk,
                seller: seller_pk,
                agents: [agent_pk, aux2, aux3],
            }
        }
        _ => return Err("topology must be '2of3' or '3of5'".to_string()),
    };

    let net = relay.network;
    let buyer_address = Address::p2pkh_from_pubkey(&buyer_pk, net);
    let seller_address = Address::p2pkh_from_pubkey(&seller_pk, net);
    let agent_address = Address::p2pkh_from_pubkey(&agent_pk, net);
    let agent_fee_amount = (amount as u128 * fee_bps as u128 / 10_000u128) as u64;

    let terms = EscrowTerms {
        network: net,
        property_id,
        amount,
        topology,
        buyer_address: buyer_address.clone(),
        seller_address: seller_address.clone(),
        agent_fee_amount,
        agent_fee_address: if agent_fee_amount > 0 {
            Some(agent_address)
        } else {
            None
        },
        refund_locktime,
    };

    let sample_outpoint = OutPoint {
        txid: [0x42; 32],
        vout: 1,
    };
    let sample_escrow_sats = 25_000;

    let (draft, payload_type, settlement_summary, locktime_summary) = match mode.as_str() {
        "timeout_refund" => {
            let d = build_refund_tx(
                &terms,
                sample_outpoint,
                sample_escrow_sats,
                None,
                &buyer_address,
                relay.policy.fee_rate_sat_vb,
                None,
            )?;
            (
                d,
                "Type 0 SimpleSend",
                "100% Buyer Timeout Refund (Pre-Signed)".to_string(),
                format!("nLockTime={} · seq=0xFFFFFFFE", refund_locktime),
            )
        }
        "dispute_refund" => {
            let d = build_refund_tx(
                &terms,
                sample_outpoint,
                sample_escrow_sats,
                None,
                &buyer_address,
                relay.policy.fee_rate_sat_vb,
                Some(0),
            )?;
            (
                d,
                "Type 0 SimpleSend",
                "100% Buyer Dispute Refund (Agent + Buyer)".to_string(),
                "Immediate (nLockTime=0)".to_string(),
            )
        }
        "split" => {
            let distributable = amount.saturating_sub(agent_fee_amount);
            let seller_share = (distributable as u128 * seller_pct as u128 / 100u128) as u64;
            let buyer_share = distributable.saturating_sub(seller_share);
            let legs = plan_split_legs(&terms, buyer_share, seller_share, agent_fee_amount)?;
            let first_leg = legs
                .first()
                .ok_or_else(|| "escrow split produced zero settlement legs".to_string())?;
            let is_final = legs.len() == 1;
            let d = build_settlement_leg(
                &terms,
                first_leg,
                is_final,
                sample_outpoint,
                sample_escrow_sats,
                None,
                &buyer_address,
                relay.policy.fee_rate_sat_vb,
            )?;
            let ptype = if legs.len() > 1 {
                "Chained Type 0 SimpleSend"
            } else {
                "Type 0 SimpleSend"
            };
            (
                d,
                ptype,
                format!(
                    "Mainnet Chained Split ({} legs · {}% Seller / {}% Buyer)",
                    legs.len(),
                    seller_pct,
                    100 - seller_pct
                ),
                "Immediate (nLockTime=0)".to_string(),
            )
        }
        "release" => {
            let d = build_release_tx(
                &terms,
                sample_outpoint,
                sample_escrow_sats,
                None,
                &seller_address,
                relay.policy.fee_rate_sat_vb,
            )?;
            let ptype = if agent_fee_amount > 0 {
                "Chained Type 0 SimpleSend"
            } else {
                "Type 0 SimpleSend"
            };
            (
                d,
                ptype,
                "Happy-Path Release (Buyer + Seller; Agent Never Signs)".to_string(),
                "Immediate (nLockTime=0)".to_string(),
            )
        }
        _ => {
            return Err(
                "mode must be 'release', 'timeout_refund', 'dispute_refund', or 'split'"
                    .to_string(),
            )
        }
    };

    Ok(format!(
        "{{\"escrow_address\":\"{}\",\"quorum\":\"{}-of-{}\",\"redeem_script_bytes\":{},\"redeem_script_hex\":\"{}\",\"payload_type\":\"{}\",\"payload_hex\":\"{}\",\"settlement_summary\":\"{}\",\"locktime_summary\":\"{}\",\"unsigned_tx_hex\":\"{}\"}}",
        draft.escrow_script.address.to_base58(),
        draft.escrow_script.m,
        draft.escrow_script.n,
        draft.escrow_script.redeem_script.len(),
        hex::encode(&draft.escrow_script.redeem_script),
        payload_type,
        draft.payload_hex,
        escape_json(&settlement_summary),
        escape_json(&locktime_summary),
        hex::encode(&draft.tx.serialize())
    ))
}

fn parse_pubkey33(hex_str: &str) -> Result<[u8; 33], String> {
    let trimmed = hex_str.trim();
    if trimmed.len() != 66 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("expected 33-byte compressed pubkey as 66 ASCII hex chars".to_string());
    }
    let raw = hex::decode(trimmed).map_err(|e| format!("invalid pubkey hex: {}", e))?;
    let out: [u8; 33] = raw
        .try_into()
        .map_err(|_| "expected 33-byte compressed pubkey".to_string())?;
    Ok(out)
}

fn parse_prepare_json(body: &str) -> Result<PrepareRequest, String> {
    let fields = parse_json_object(body)?;
    let sender_address = req_str(&fields, "sender_address")?;
    let sender_txid = req_str(&fields, "sender_txid")?;
    let sender_vout = req_u32(&fields, "sender_vout")?;
    let sender_value_sats = req_u64(&fields, "sender_value_sats")?;
    let kind_str = opt_str(&fields, "sender_kind")?.unwrap_or_else(|| "p2pkh".to_string());
    let sender_kind = SpendingKind::from_str_name(&kind_str)?;
    let property_id = req_u32(&fields, "property_id")?;
    let amount = req_u64(&fields, "amount")?;
    let recipient_address = req_str(&fields, "recipient_address")?;

    Ok(PrepareRequest {
        sender_address,
        sender_txid,
        sender_vout,
        sender_value_sats,
        sender_kind,
        property_id,
        amount,
        recipient_address,
    })
}

fn parse_prepare_batch_json(body: &str) -> Result<PrepareBatchRequest, String> {
    let fields = parse_json_object(body)?;
    let sender_address = req_str(&fields, "sender_address")?;
    let sender_txid = req_str(&fields, "sender_txid")?;
    let sender_vout = req_u32(&fields, "sender_vout")?;
    let sender_value_sats = req_u64(&fields, "sender_value_sats")?;
    let kind_str = opt_str(&fields, "sender_kind")?.unwrap_or_else(|| "p2pkh".to_string());
    let sender_kind = SpendingKind::from_str_name(&kind_str)?;
    let property_id = req_u32(&fields, "property_id")?;

    let raw_recipients = req_array(&fields, "recipients")?;
    if raw_recipients.len() > 7 {
        return Err("too many recipients in batch request (max 7)".to_string());
    }
    let mut recipients = Vec::with_capacity(raw_recipients.len());
    for (idx, item) in raw_recipients.iter().enumerate() {
        let obj = match item {
            JsonValue::Object(o) => o,
            _ => {
                return Err(format!(
                    "recipients[{}] must be a JSON object",
                    idx
                ))
            }
        };
        let address = req_str(obj, "address")
            .map_err(|_| format!("missing or invalid recipients[{}].address", idx))?;
        let amount = req_u64(obj, "amount")
            .map_err(|_| format!("missing or invalid recipients[{}].amount", idx))?;
        recipients.push(BatchRecipientSpec { address, amount });
    }

    Ok(PrepareBatchRequest {
        sender_address,
        sender_txid,
        sender_vout,
        sender_value_sats,
        sender_kind,
        property_id,
        recipients,
    })
}

fn parse_prepare_swap_json(body: &str) -> Result<PrepareSwapRequest, String> {
    let fields = parse_json_object(body)?;
    let sender_address = req_str(&fields, "sender_address")?;
    let sender_txid = req_str(&fields, "sender_txid")?;
    let sender_vout = req_u32(&fields, "sender_vout")?;
    let sender_value_sats = req_u64(&fields, "sender_value_sats")?;
    let kind_str = opt_str(&fields, "sender_kind")?.unwrap_or_else(|| "p2pkh".to_string());
    let sender_kind = SpendingKind::from_str_name(&kind_str)?;
    let property_for_sale = req_u32(&fields, "property_for_sale")?;
    let property_desired = req_u32(&fields, "property_desired")?;
    let cancel_pair = opt_bool(&fields, "cancel_pair")?.unwrap_or(false);
    let amount_for_sale = opt_u64(&fields, "amount_for_sale")?.unwrap_or(0);
    let amount_desired = opt_u64(&fields, "amount_desired")?.unwrap_or(0);

    Ok(PrepareSwapRequest {
        sender_address,
        sender_txid,
        sender_vout,
        sender_value_sats,
        sender_kind,
        property_for_sale,
        amount_for_sale,
        property_desired,
        amount_desired,
        cancel_pair,
    })
}

fn parse_finalize_json(body: &str, default_broadcast: bool) -> Result<FinalizeRequest, String> {
    let fields = parse_json_object(body)?;
    let lease_id = req_str(&fields, "lease_id")?;
    let user_signed_tx_hex = req_str(&fields, "user_signed_tx_hex")?;
    let broadcast = opt_bool(&fields, "broadcast")?.unwrap_or(default_broadcast);
    Ok(FinalizeRequest {
        lease_id,
        user_signed_tx_hex,
        broadcast,
    })
}

enum JsonValue {
    Null,
    Bool(bool),
    UInt(u64),
    OtherNumber,
    Str(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

struct JsonParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_root_object(mut self) -> Result<Vec<(String, JsonValue)>, String> {
        self.skip_ws();
        let val = self.parse_value(0)?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err("unexpected trailing data after JSON object".to_string());
        }
        match val {
            JsonValue::Object(fields) => Ok(fields),
            _ => Err("JSON request body must be an object".to_string()),
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, String> {
        if depth > MAX_JSON_DEPTH {
            return Err("JSON nesting depth exceeds limit".to_string());
        }
        self.skip_ws();
        let b = self
            .peek()
            .ok_or_else(|| "unexpected end of JSON input".to_string())?;
        match b {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => Ok(JsonValue::Str(self.parse_string()?)),
            b't' => self.parse_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonValue::Bool(false)),
            b'n' => self.parse_literal(b"null", JsonValue::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err("invalid JSON token".to_string()),
        }
    }

    fn parse_literal(&mut self, lit: &[u8], val: JsonValue) -> Result<JsonValue, String> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err("invalid JSON literal".to_string())
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, String> {
        self.pos += 1; // '{'
        self.skip_ws();
        let mut fields: Vec<(String, JsonValue)> = Vec::new();
        let mut seen_keys: HashSet<String> = HashSet::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(fields));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err("expected JSON object key string".to_string());
            }
            let key = self.parse_string()?;
            if !seen_keys.insert(key.clone()) {
                return Err(format!("duplicate JSON key '{}'", key));
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err("expected ':' after JSON object key".to_string());
            }
            self.pos += 1;
            let value = self.parse_value(depth)?;
            fields.push((key, value));
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(fields));
                }
                _ => return Err("expected ',' or '}' in JSON object".to_string()),
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, String> {
        self.pos += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            let item = self.parse_value(depth)?;
            items.push(item);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err("expected ',' or ']' in JSON array".to_string()),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err("expected '\"' to start JSON string".to_string());
        }
        self.pos += 1;
        let mut out = String::new();
        let mut chunk_start = self.pos;
        while let Some(&b) = self.bytes.get(self.pos) {
            match b {
                b'"' => {
                    out.push_str(&self.src[chunk_start..self.pos]);
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    out.push_str(&self.src[chunk_start..self.pos]);
                    self.pos += 1;
                    let esc = self
                        .peek()
                        .ok_or_else(|| "unterminated escape in JSON string".to_string())?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\x08'),
                        b'f' => out.push('\x0c'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code1 = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code1) {
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return Err("missing low surrogate in JSON string".to_string());
                                }
                                self.pos += 2;
                                let code2 = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&code2) {
                                    return Err("invalid low surrogate in JSON string".to_string());
                                }
                                let cp = 0x10000
                                    + (((code1 as u32 - 0xD800) << 10)
                                        | (code2 as u32 - 0xDC00));
                                let ch = char::from_u32(cp)
                                    .ok_or_else(|| "invalid Unicode codepoint".to_string())?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code1) {
                                return Err("unexpected lone low surrogate in JSON string".to_string());
                            } else {
                                let ch = char::from_u32(code1 as u32)
                                    .ok_or_else(|| "invalid Unicode codepoint".to_string())?;
                                out.push(ch);
                            }
                        }
                        _ => return Err("invalid escape sequence in JSON string".to_string()),
                    }
                    chunk_start = self.pos;
                }
                0x00..=0x1F => {
                    return Err("unescaped control character in JSON string".to_string());
                }
                _ => {
                    self.pos += 1;
                }
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| "truncated \\u escape in JSON string".to_string())?;
        let mut val: u16 = 0;
        for &b in slice {
            let digit = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => return Err("invalid hex digit in \\u escape".to_string()),
            };
            val = (val << 4) | digit;
        }
        self.pos += 4;
        Ok(val)
    }

    fn parse_number(&mut self) -> Result<JsonValue, String> {
        let start = self.pos;
        let mut is_negative = false;
        if self.peek() == Some(b'-') {
            is_negative = true;
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err("leading zeros are not allowed in JSON numbers".to_string());
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err("invalid JSON number".to_string()),
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("expected digit after decimal point in JSON number".to_string());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("expected digit in JSON number exponent".to_string());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if !is_negative && !is_float {
            if let Ok(v) = self.src[start..self.pos].parse::<u64>() {
                return Ok(JsonValue::UInt(v));
            }
        }
        Ok(JsonValue::OtherNumber)
    }
}

fn parse_json_object(body: &str) -> Result<Vec<(String, JsonValue)>, String> {
    JsonParser::new(body).parse_root_object()
}

fn obj_get<'a>(fields: &'a [(String, JsonValue)], key: &str) -> Option<&'a JsonValue> {
    fields.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn req_str(fields: &[(String, JsonValue)], key: &str) -> Result<String, String> {
    match obj_get(fields, key) {
        Some(JsonValue::Str(s)) => Ok(s.clone()),
        Some(_) => Err(format!("field '{}' must be a string", key)),
        None => Err(format!("missing {}", key)),
    }
}

fn opt_str(fields: &[(String, JsonValue)], key: &str) -> Result<Option<String>, String> {
    match obj_get(fields, key) {
        Some(JsonValue::Str(s)) => Ok(Some(s.clone())),
        Some(_) => Err(format!("field '{}' must be a string", key)),
        None => Ok(None),
    }
}

fn req_u64(fields: &[(String, JsonValue)], key: &str) -> Result<u64, String> {
    match obj_get(fields, key) {
        Some(JsonValue::UInt(n)) => Ok(*n),
        Some(_) => Err(format!("field '{}' must be an unsigned 64-bit integer", key)),
        None => Err(format!("missing {}", key)),
    }
}

fn opt_u64(fields: &[(String, JsonValue)], key: &str) -> Result<Option<u64>, String> {
    match obj_get(fields, key) {
        Some(JsonValue::UInt(n)) => Ok(Some(*n)),
        Some(_) => Err(format!("field '{}' must be an unsigned 64-bit integer", key)),
        None => Ok(None),
    }
}

fn req_u32(fields: &[(String, JsonValue)], key: &str) -> Result<u32, String> {
    let v = req_u64(fields, key)?;
    u32::try_from(v).map_err(|_| format!("field '{}' exceeds u32::MAX", key))
}

fn opt_u32(fields: &[(String, JsonValue)], key: &str) -> Result<Option<u32>, String> {
    match opt_u64(fields, key)? {
        Some(v) => u32::try_from(v)
            .map(Some)
            .map_err(|_| format!("field '{}' exceeds u32::MAX", key)),
        None => Ok(None),
    }
}

fn opt_u16(fields: &[(String, JsonValue)], key: &str) -> Result<Option<u16>, String> {
    match opt_u64(fields, key)? {
        Some(v) => u16::try_from(v)
            .map(Some)
            .map_err(|_| format!("field '{}' exceeds u16::MAX", key)),
        None => Ok(None),
    }
}

fn opt_bool(fields: &[(String, JsonValue)], key: &str) -> Result<Option<bool>, String> {
    match obj_get(fields, key) {
        Some(JsonValue::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(format!("field '{}' must be a boolean", key)),
        None => Ok(None),
    }
}

fn req_array<'a>(fields: &'a [(String, JsonValue)], key: &str) -> Result<&'a [JsonValue], String> {
    match obj_get(fields, key) {
        Some(JsonValue::Array(items)) => Ok(items.as_slice()),
        Some(_) => Err(format!("field '{}' must be a JSON array", key)),
        None => Err(format!("missing {}", key)),
    }
}

fn extract_json_raw<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{}\"", key);
    let idx = json.find(&needle)?;
    let after_key = &json[idx + needle.len()..];
    let colon = after_key.find(':')?;
    Some(after_key[colon + 1..].trim_start())
}

fn extract_json_str(json: &str, key: &str) -> Option<String> {
    let rest = extract_json_raw(json, key)?;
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

fn extract_json_u64(json: &str, key: &str) -> Option<u64> {
    let rest = extract_json_raw(json, key)?;
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse::<u64>().ok()
    }
}

fn extract_json_bool(json: &str, key: &str) -> Option<bool> {
    let rest = extract_json_raw(json, key)?;
    if rest.starts_with("true") {
        Some(true)
    } else if rest.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            other => out.push(other),
        }
    }
    out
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
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        413 => "Payload Too Large",
        422 => "Unprocessable Entity",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
        status,
        reason,
        content_type,
        body.len()
    );
    let mut out = Vec::with_capacity(head.len() + body.len());
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(body);
    let res = stream
        .write_all(&out)
        .and_then(|_| stream.flush())
        .map_err(|e| e.to_string());
    let _ = stream.shutdown(std::net::Shutdown::Write);
    // Drain any already-buffered unread client bytes non-blockingly (capped at 16 KiB)
    // so closing the socket after an early 400/413/431 error does not trigger a TCP RST
    // that wipes the response from the client's receive buffer.
    if stream.set_nonblocking(true).is_ok() {
        let mut sink = [0u8; 2048];
        let mut drained = 0usize;
        while drained < 16 * 1024 {
            match stream.read(&mut sink) {
                Ok(0) | Err(_) => break,
                Ok(n) => drained += n,
            }
        }
    }
    res
}

fn write_json_error(stream: &mut TcpStream, status: u16, msg: &str) -> Result<(), String> {
    let body = format!("{{\"error\":\"{}\"}}", escape_json(msg));
    write_http(stream, status, "application/json", body.as_bytes())
}

fn write_prepare_error(stream: &mut TcpStream, err: PrepareError) -> Result<(), String> {
    match err {
        PrepareError::Cancelled { message, receipt } => {
            let body = format!(
                "{{\"error\":\"{}\",\"reason_code\":\"{}\",\"cancellation_receipt\":{}}}",
                escape_json(&message),
                receipt.reason_code.as_str(),
                receipt.to_json()
            );
            write_http(stream, 422, "application/json", body.as_bytes())
        }
        PrepareError::Rejected(msg) => write_json_error(stream, 422, &msg),
    }
}
