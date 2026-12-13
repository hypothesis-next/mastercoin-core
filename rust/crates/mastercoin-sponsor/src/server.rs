//! Zero-dependency HTTP/1.1 server for `mastercoin-sponsor`:
//! - Serves the user-facing Commerce & Community Dollar web app (`/`, `/styles.css`, `/app.js`)
//! - Exposes `/healthz`, `/api/v1/status`, `/api/v1/sponsor/prepare`, `/api/v1/sponsor/finalize`,
//!   `/api/v1/escrow/draft`, and `/api/v1/treasury/report`

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use mastercoin_escrow::{
    build_refund_tx, build_release_tx, build_split_tx, EscrowTerms, EscrowTopology,
};
use mastercoin_issuer::fetch_compliance_report;
use mastercoin_tx::SpendingKind;
use mastercoin_wire::{hex, Address, OutPoint};

use crate::relay::{FinalizeRequest, GaslessRelay, PrepareRequest};

const UI_INDEX_HTML: &str = include_str!("../../../../contrib/mastercoin/ui/index.html");
const UI_STYLES_CSS: &str = include_str!("../../../../contrib/mastercoin/ui/styles.css");
const UI_APP_JS: &str = include_str!("../../../../contrib/mastercoin/ui/app.js");

const MAX_HTTP_BODY_BYTES: usize = 65_536;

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

    let handle = thread::spawn(move || {
        while !shutdown_bg.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _peer)) => {
                    if shutdown_bg.load(Ordering::SeqCst) {
                        break;
                    }
                    let relay_conn = Arc::clone(&relay);
                    thread::spawn(move || {
                        let _ = handle_connection(stream, &relay_conn);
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

    Ok(RunningSponsorServer {
        listen_addr: actual_addr,
        shutdown,
        handle: Some(handle),
    })
}

fn handle_connection(mut stream: TcpStream, relay: &GaslessRelay) -> Result<(), String> {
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

            // Optional live query of the primary whitelisted property if proxy_client is wired
            let mut live_extra = String::new();
            if let (Some(client), Some(&primary_prop)) =
                (&relay.proxy_client, relay.policy.allowed_properties.first())
            {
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
                        live_extra = format!(
                            ",\"live_property_id\":{},\"live_property_name\":\"{}\",\"live_property_total_tokens\":\"{}\",\"live_property_holders\":{}",
                            primary_prop,
                            escape_json(&name),
                            escape_json(&tot),
                            holders
                        );
                    }
                }
            }

            let j = format!(
                "{{\"ok\":true,\"sponsor_address\":\"{}\",\"available_utxos\":{},\"active_leases\":{},\"available_sats\":{},\"total_sponsored_txs\":{},\"total_sponsored_sats\":{},\"allowed_properties\":[{}],\"fee_rate_sat_vb\":{},\"max_sponsor_cost_sats\":{},\"max_txs_per_sender\":{},\"window_secs\":{}{}}}",
                relay.sponsor_change_address.to_base58(),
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
                live_extra
            );
            write_http(&mut stream, 200, "application/json", j.as_bytes())
        }
        ("POST", "/api/v1/sponsor/prepare") => {
            let req = match parse_prepare_json(body) {
                Ok(r) => r,
                Err(e) => return write_json_error(&mut stream, 400, &e),
            };
            match relay.prepare(&req, GaslessRelay::now_unix()) {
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
                Err(e) => write_json_error(&mut stream, 422, &e),
            }
        }
        ("POST", "/api/v1/sponsor/finalize") => {
            let req = match parse_finalize_json(body) {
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
        ("POST", "/api/v1/escrow/draft") => match handle_escrow_draft(relay, body) {
            Ok(json_body) => write_http(&mut stream, 200, "application/json", json_body.as_bytes()),
            Err(e) => write_json_error(&mut stream, 400, &e),
        },
        ("GET", "/api/v1/treasury/report") => {
            let prop_id = query
                .split('&')
                .find_map(|kv| kv.strip_prefix("property="))
                .and_then(|v| v.parse::<u32>().ok())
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
        _ => write_json_error(&mut stream, 404, "not found"),
    }
}

fn handle_escrow_draft(relay: &GaslessRelay, body: &str) -> Result<String, String> {
    let topology_name = extract_json_str(body, "topology").unwrap_or_else(|| "2of3".to_string());
    let property_id = extract_json_u64(body, "property_id").unwrap_or(3) as u32;
    let amount = extract_json_u64(body, "amount").ok_or("missing amount")?;
    let buyer_pk = parse_pubkey33(&extract_json_str(body, "buyer_pubkey").ok_or("missing buyer_pubkey")?)?;
    let seller_pk =
        parse_pubkey33(&extract_json_str(body, "seller_pubkey").ok_or("missing seller_pubkey")?)?;
    let agent_pk = parse_pubkey33(&extract_json_str(body, "agent_pubkey").ok_or("missing agent_pubkey")?)?;
    let fee_bps = extract_json_u64(body, "fee_bps").unwrap_or(0) as u16;
    let refund_locktime = extract_json_u64(body, "refund_locktime").unwrap_or(890_000) as u32;
    let mode = extract_json_str(body, "mode").unwrap_or_else(|| "release".to_string());
    let seller_pct = extract_json_u64(body, "seller_pct").unwrap_or(100).min(100);

    if fee_bps >= 5_000 {
        return Err("fee_bps must be < 5000".to_string());
    }

    let topology = if topology_name == "3of5" {
        // Derive 2 deterministic auxiliary panel pubkeys if only 1 primary agent_pk was supplied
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
    } else {
        EscrowTopology::Standard2Of3 {
            buyer: buyer_pk,
            seller: seller_pk,
            agent: agent_pk,
        }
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
            let d = build_split_tx(
                &terms,
                sample_outpoint,
                sample_escrow_sats,
                buyer_share,
                seller_share,
                agent_fee_amount,
                None,
                &buyer_address,
                relay.policy.fee_rate_sat_vb,
            )?;
            (
                d,
                "Type 7 SendToMany",
                format!(
                    "Dispute Split ({}% Seller / {}% Buyer)",
                    seller_pct,
                    100 - seller_pct
                ),
                "Immediate (nLockTime=0)".to_string(),
            )
        }
        _ => {
            let d = build_release_tx(
                &terms,
                sample_outpoint,
                sample_escrow_sats,
                None,
                &seller_address,
                relay.policy.fee_rate_sat_vb,
            )?;
            let ptype = if agent_fee_amount > 0 {
                "Type 7 SendToMany"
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
    let raw = hex::decode(hex_str.trim()).map_err(|e| format!("invalid pubkey hex: {}", e))?;
    if raw.len() != 33 {
        return Err(format!("expected 33-byte compressed pubkey, got {} bytes", raw.len()));
    }
    let mut out = [0u8; 33];
    out.copy_from_slice(&raw);
    Ok(out)
}

fn parse_prepare_json(body: &str) -> Result<PrepareRequest, String> {
    let sender_address =
        extract_json_str(body, "sender_address").ok_or("missing sender_address")?;
    let sender_txid = extract_json_str(body, "sender_txid").ok_or("missing sender_txid")?;
    let sender_vout = extract_json_u64(body, "sender_vout").ok_or("missing sender_vout")? as u32;
    let sender_value_sats =
        extract_json_u64(body, "sender_value_sats").ok_or("missing sender_value_sats")?;
    let kind_str = extract_json_str(body, "sender_kind").unwrap_or_else(|| "p2pkh".to_string());
    let sender_kind = SpendingKind::from_str_name(&kind_str)?;
    let property_id = extract_json_u64(body, "property_id").ok_or("missing property_id")? as u32;
    let amount = extract_json_u64(body, "amount").ok_or("missing amount")?;
    let recipient_address =
        extract_json_str(body, "recipient_address").ok_or("missing recipient_address")?;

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

fn parse_finalize_json(body: &str) -> Result<FinalizeRequest, String> {
    let lease_id = extract_json_str(body, "lease_id").ok_or("missing lease_id")?;
    let user_signed_tx_hex =
        extract_json_str(body, "user_signed_tx_hex").ok_or("missing user_signed_tx_hex")?;
    let broadcast = extract_json_bool(body, "broadcast").unwrap_or(false);
    Ok(FinalizeRequest {
        lease_id,
        user_signed_tx_hex,
        broadcast,
    })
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
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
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
        413 => "Payload Too Large",
        422 => "Unprocessable Entity",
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
    stream
        .write_all(&out)
        .and_then(|_| stream.flush())
        .map_err(|e| e.to_string())
}

fn write_json_error(stream: &mut TcpStream, status: u16, msg: &str) -> Result<(), String> {
    let body = format!("{{\"error\":\"{}\"}}", escape_json(msg));
    write_http(stream, status, "application/json", body.as_bytes())
}
