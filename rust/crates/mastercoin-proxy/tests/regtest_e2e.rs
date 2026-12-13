//! Live regtest end-to-end integration test for Phase 2 Step 6 (`REVIVAL-ROADMAP.md`):
//! exercises `mastercoin-wire` + `mastercoin-tx` + `mastercoin-proxy` against a real,
//! isolated `maintained` `omnicored -regtest` node.
//!
//! Discovery:
//! - Checks `OMNICORED` env var first, then `<repo_root>/src/omnicored`.
//! - If no binary is present, skips cleanly unless `REQUIRE_REGTEST_E2E=1` is set.
//!
//! Safety:
//! - Uses a fresh temporary datadir and ephemeral loopback ports; never touches any
//!   mainnet/replay node or user datadir.
//! - Exercises only Class C Type 50 (Fixed Issuance) and Type 0 (Simple Send /
//!   funded-send with mixed P2SH-P2WPKH + P2PKH inputs). Never uses Type 7.

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mastercoin_proxy::auth::hash_api_key;
use mastercoin_proxy::{
    spawn_server, BroadcastConfig, KeyEntry, LimitsConfig, ProxyConfig, ProxyState,
};
use mastercoin_tx::{
    build_class_c_tx, build_simple_send, BuildClassCRequest, BuildSimpleSendRequest, SecretKey,
    SpendingKind, UtxoInput,
};
use mastercoin_wire::{
    hex, Address, Network, OmniPayload, OutPoint, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
};

const RPC_USER: &str = "regtestuser";
const RPC_PASS: &str = "regtest-e2e-strong-pass-01";

fn find_omnicored() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("OMNICORED") {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return Some(pb);
        }
    }
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let candidate = manifest_dir
        .join("..")
        .join("..")
        .join("..")
        .join("src")
        .join("omnicored");
    if candidate.is_file() {
        return Some(candidate);
    }
    None
}

fn free_loopback_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().unwrap().port()
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((input.len() + 2) / 3 * 4);
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i];
        let b1 = if i + 1 < input.len() { input[i + 1] } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] } else { 0 };
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if i + 1 < input.len() {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < input.len() {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

fn send_http(addr: SocketAddr, raw_req: &str) -> Result<(u16, String, String), String> {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .map_err(|e| format!("connect {}: {}", addr, e))?;
    s.set_read_timeout(Some(Duration::from_secs(30))).ok();
    s.set_write_timeout(Some(Duration::from_secs(10))).ok();
    s.write_all(raw_req.as_bytes())
        .map_err(|e| format!("write: {}", e))?;
    s.flush().map_err(|e| format!("flush: {}", e))?;
    let mut resp = Vec::new();
    s.read_to_end(&mut resp)
        .map_err(|e| format!("read: {}", e))?;
    let text = String::from_utf8_lossy(&resp).into_owned();
    let (head, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| format!("malformed HTTP response: {}", text))?;
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .ok_or_else(|| format!("missing status code in: {}", head))?;
    Ok((status, head.to_string(), body.to_string()))
}

fn post_rpc_basic(addr: SocketAddr, path: &str, body: &str) -> Result<(u16, String), String> {
    let cred = base64_encode(format!("{}:{}", RPC_USER, RPC_PASS).as_bytes());
    let req = format!(
        "POST {} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Basic {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        path,
        cred,
        body.len(),
        body
    );
    let (status, _, resp_body) = send_http(addr, &req)?;
    Ok((status, resp_body))
}

fn post_rpc_proxy(addr: SocketAddr, api_key: Option<&str>, body: &str) -> (u16, String) {
    let auth_hdr = match api_key {
        Some(k) => format!("Authorization: Bearer {}\r\n", k),
        None => String::new(),
    };
    let req = format!(
        "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\n{}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        auth_hdr,
        body.len(),
        body
    );
    let (status, _, resp_body) = send_http(addr, &req).expect("proxy HTTP request");
    (status, resp_body)
}

/// Extract a JSON string value for `"key":"value"` (handles simple unescaped values).
fn json_extract_str(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{}\":", key);
    let idx = json.find(&needle)?;
    let rest = json[idx + needle.len()..].trim_start();
    if !rest.starts_with('"') {
        return None;
    }
    let inner = &rest[1..];
    let end = inner.find('"')?;
    Some(inner[..end].to_string())
}

/// Extract a JSON integer value for `"key":123`.
fn json_extract_u64(json: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{}\":", key);
    let idx = json.find(&needle)?;
    let rest = json[idx + needle.len()..].trim_start();
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse::<u64>().ok()
    }
}

/// Find the `vout` index (`"n":k`) in a verbose `getrawtransaction` response matching `spk_hex`.
fn find_vout_by_spk_hex(raw_tx_json: &str, spk_hex: &str) -> Option<u32> {
    let needle = format!("\"hex\":\"{}\"", spk_hex);
    let spk_pos = raw_tx_json.find(&needle)?;
    // Walk backwards to the nearest `"n":` within the same vout entry.
    let prefix = &raw_tx_json[..spk_pos];
    let n_pos = prefix.rfind("\"n\":")?;
    let after = prefix[n_pos + 4..].trim_start();
    let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u32>().ok()
}

struct RegtestNode {
    child: Child,
    datadir: PathBuf,
    rpc_addr: SocketAddr,
}

impl RegtestNode {
    fn start(bin: &Path) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let datadir = std::env::temp_dir().join(format!(
            "mastercoin-regtest-e2e-{}-{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&datadir).expect("create temp regtest datadir");

        let rpc_port = free_loopback_port();
        let p2p_port = free_loopback_port();
        let rpc_addr: SocketAddr = format!("127.0.0.1:{}", rpc_port).parse().unwrap();

        let child = Command::new(bin)
            .arg("-regtest")
            .arg(format!("-datadir={}", datadir.display()))
            .arg("-server=1")
            .arg("-listen=0")
            .arg("-rpcbind=127.0.0.1")
            .arg(format!("-rpcport={}", rpc_port))
            .arg(format!("-port={}", p2p_port))
            .arg(format!("-rpcuser={}", RPC_USER))
            .arg(format!("-rpcpassword={}", RPC_PASS))
            .arg("-txindex=1")
            .arg("-fallbackfee=0.0001")
            .arg("-printtoconsole=0")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn omnicored -regtest");

        let node = Self {
            child,
            datadir,
            rpc_addr,
        };

        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Ok((200, body)) = post_rpc_basic(
                node.rpc_addr,
                "/",
                r#"{"jsonrpc":"1.0","id":"ping","method":"getblockchaininfo","params":[]}"#,
            ) {
                if body.contains("\"chain\":\"regtest\"") {
                    break;
                }
            }
            if Instant::now() >= deadline {
                panic!("omnicored -regtest did not become ready within 30s");
            }
            thread::sleep(Duration::from_millis(200));
        }

        node
    }

    fn admin_rpc(&self, path: &str, method: &str, params_json: &str) -> String {
        let req = format!(
            r#"{{"jsonrpc":"1.0","id":"admin","method":"{}","params":{}}}"#,
            method, params_json
        );
        let (status, body) = post_rpc_basic(self.rpc_addr, path, &req)
            .unwrap_or_else(|e| panic!("admin_rpc {} failed: {}", method, e));
        assert_eq!(
            status, 200,
            "admin_rpc {} returned HTTP {}: {}",
            method, status, body
        );
        assert!(
            body.contains("\"error\":null"),
            "admin_rpc {} returned RPC error: {}",
            method,
            body
        );
        body
    }
}

impl Drop for RegtestNode {
    fn drop(&mut self) {
        let _ = post_rpc_basic(
            self.rpc_addr,
            "/",
            r#"{"jsonrpc":"1.0","id":"stop","method":"stop","params":[]}"#,
        );
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match self.child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(100));
                }
                _ => {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    break;
                }
            }
        }
        let _ = fs::remove_dir_all(&self.datadir);
    }
}

fn regtest_key(seed: u8) -> SecretKey {
    let mut b = [0u8; 32];
    b[0] = 0x42;
    b[1] = 0x19;
    b[31] = seed;
    SecretKey::from_bytes(b, Network::Regtest).unwrap()
}

#[test]
fn test_phase2_class_c_offline_tx_and_proxy_live_regtest_e2e() {
    let Some(omnicored_bin) = find_omnicored() else {
        if std::env::var("REQUIRE_REGTEST_E2E").as_deref() == Ok("1") {
            panic!("REQUIRE_REGTEST_E2E=1 set but omnicored binary not found");
        }
        eprintln!(
            "SKIP: omnicored binary not found (set OMNICORED=/path/to/omnicored or build src/omnicored)"
        );
        return;
    };

    // 1. Start isolated omnicored -regtest
    let node = RegtestNode::start(&omnicored_bin);

    // 2. Start hardened mastercoin-proxy in front of live omnicored
    let read_key = "regtest-read-key";
    let bcast_key = "regtest-broadcast-key";
    let cfg = ProxyConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        behind_tls_proxy: false,
        backend_addr: node.rpc_addr,
        backend_rpc_auth: format!("{}:{}", RPC_USER, RPC_PASS),
        keys: vec![
            KeyEntry::from_hash_hex("reader", &hash_api_key(read_key), true, false, 600, 0)
                .unwrap(),
            KeyEntry::from_hash_hex("broadcaster", &hash_api_key(bcast_key), true, true, 600, 60)
                .unwrap(),
        ],
        limits: LimitsConfig::default(),
        broadcast: BroadcastConfig::default(),
        zmq: None,
    };
    let proxy = spawn_server(Arc::new(ProxyState::new(cfg).unwrap())).unwrap();
    let proxy_addr = proxy.local_addr;

    // 3. Verify proxy health, allowlist, and RBAC against real omnicored
    let (st, _, body) = send_http(proxy_addr, "GET /readyz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .expect("/readyz");
    assert_eq!(st, 200);
    assert!(body.contains("\"ready\":true"), "readyz body: {}", body);

    let (st, info_body) = post_rpc_proxy(
        proxy_addr,
        Some(read_key),
        r#"{"jsonrpc":"2.0","id":1,"method":"omni_getinfo","params":[]}"#,
    );
    assert_eq!(st, 200, "omni_getinfo failed: {}", info_body);
    assert!(info_body.contains("\"omnicoreversion\""), "{}", info_body);

    // Read-only key cannot broadcast
    let (st, _) = post_rpc_proxy(
        proxy_addr,
        Some(read_key),
        r#"{"jsonrpc":"2.0","id":2,"method":"sendrawtransaction","params":["00"]}"#,
    );
    assert_eq!(st, 403);

    // Disallowed wallet method rejected even with broadcast key (JSON-RPC -32601)
    let (st, err_body) = post_rpc_proxy(
        proxy_addr,
        Some(bcast_key),
        r#"{"jsonrpc":"2.0","id":3,"method":"omni_send","params":[]}"#,
    );
    assert_eq!(st, 200);
    assert!(err_body.contains("-32601"), "{}", err_body);

    // 4. Generate offline keys and fund directly via coinbase generatetoaddress
    //    (works on hardened --disable-wallet non-custodial omnicored builds too):
    //    - sender: P2SH-P2WPKH (`2...` on regtest, `3...` on mainnet)
    //    - fee_payer: P2PKH (`m.../n...` on regtest, `1...` on mainnet)
    //    - recipient: P2SH-P2WPKH
    let sender_sk = regtest_key(1);
    let fee_sk = regtest_key(2);
    let recipient_sk = regtest_key(3);
    let miner_sk = regtest_key(99);

    let sender_addr = Address::p2sh_p2wpkh_from_pubkey(&sender_sk.compressed_pubkey(), Network::Regtest);
    let fee_addr = Address::p2pkh_from_pubkey(&fee_sk.compressed_pubkey(), Network::Regtest);
    let recipient_addr =
        Address::p2sh_p2wpkh_from_pubkey(&recipient_sk.compressed_pubkey(), Network::Regtest);
    let miner_addr =
        Address::p2pkh_from_pubkey(&miner_sk.compressed_pubkey(), Network::Regtest).to_base58();

    let sender_b58 = sender_addr.to_base58();
    let fee_b58 = fee_addr.to_base58();
    let recipient_b58 = recipient_addr.to_base58();

    // If `omnicored` was built WITH wallet support (default `maintained` build), `omni_gettransaction`
    // requires a loaded wallet unless `-disablewallet` is active (otherwise returning RPC -18).
    // If `omnicored` was built with `--disable-wallet`, `createwallet` returns -32601 (Method not found)
    // and `omni_gettransaction` works without a wallet. Support both build configurations seamlessly:
    if let Ok((cw_status, cw_body)) = post_rpc_basic(
        node.rpc_addr,
        "/",
        r#"{"jsonrpc":"1.0","id":"cw","method":"createwallet","params":["regtest"]}"#,
    ) {
        if !cw_body.contains("-32601") {
            assert_eq!(
                cw_status, 200,
                "createwallet failed on wallet-enabled omnicored: {}",
                cw_body
            );
        }
    }

    // Block 1 coinbase (50 BTC) -> sender_b58; Block 2 coinbase (50 BTC) -> fee_b58;
    // plus 100 blocks to miner_addr so both coinbase UTXOs reach 100-block maturity.
    node.admin_rpc(
        "/",
        "generatetoaddress",
        &format!(r#"[1,"{}"]"#, sender_b58),
    );
    node.admin_rpc(
        "/",
        "generatetoaddress",
        &format!(r#"[1,"{}"]"#, fee_b58),
    );
    node.admin_rpc(
        "/",
        "generatetoaddress",
        &format!(r#"[100,"{}"]"#, miner_addr),
    );

    let extract_coinbase_txid = |height: u32| -> String {
        let h_resp = node.admin_rpc("/", "getblockhash", &format!("[{}]", height));
        let bhash = json_extract_str(&h_resp, "result").expect("blockhash");
        let blk_resp = node.admin_rpc("/", "getblock", &format!(r#"["{}",1]"#, bhash));
        let idx = blk_resp.find("\"tx\":[\"").expect("getblock tx array") + 7;
        blk_resp[idx..idx + 64].to_string()
    };
    let fund_sender_txid = extract_coinbase_txid(1);
    let fund_fee_txid = extract_coinbase_txid(2);

    // Locate exact vouts via mastercoin-proxy getrawtransaction
    let (st, raw_sender_json) = post_rpc_proxy(
        proxy_addr,
        Some(read_key),
        &format!(
            r#"{{"jsonrpc":"2.0","id":10,"method":"getrawtransaction","params":["{}",true]}}"#,
            fund_sender_txid
        ),
    );
    assert_eq!(st, 200, "getrawtransaction sender failed: {}", raw_sender_json);
    let sender_vout = find_vout_by_spk_hex(&raw_sender_json, &hex::encode(&sender_addr.script_pubkey()))
        .expect("sender vout");

    let (st, raw_fee_json) = post_rpc_proxy(
        proxy_addr,
        Some(read_key),
        &format!(
            r#"{{"jsonrpc":"2.0","id":11,"method":"getrawtransaction","params":["{}",true]}}"#,
            fund_fee_txid
        ),
    );
    assert_eq!(st, 200, "getrawtransaction fee failed: {}", raw_fee_json);
    let fee_vout = find_vout_by_spk_hex(&raw_fee_json, &hex::encode(&fee_addr.script_pubkey()))
        .expect("fee vout");

    // 6. Build & offline-sign Class C Fixed Issuance (Type 50, 1000.00000000 divisible tokens)
    let issuance_built = build_class_c_tx(&BuildClassCRequest {
        payload: OmniPayload::IssuanceFixed {
            ecosystem: 1, // Main ecosystem
            property_type: 2, // Divisible
            previous_property_id: 0,
            category: "Test".into(),
            subcategory: "E2E".into(),
            name: "RegtestUSD".into(),
            url: "".into(),
            data: "phase2-e2e".into(),
            amount: 100_000_000_000, // 1000.00000000
        },
        recipient: None,
        sender_inputs: vec![UtxoInput {
            outpoint: OutPoint::from_display_hex(&fund_sender_txid, sender_vout).unwrap(),
            value_sats: 5_000_000_000,
            kind: SpendingKind::P2shP2wpkh,
            secret_key: Some(sender_sk.clone()),
        }],
        fee_inputs: vec![],
        change_address: sender_addr.clone(),
        fee_rate_sat_vb: 5,
        min_relay_fee_sat_kvb: DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
        reference_amount_sats: None,
    })
    .expect("build offline issuance tx");
    assert!(issuance_built.signed);
    assert!(issuance_built.change_sats > 0);

    let issuance_hex = hex::encode(&issuance_built.tx.serialize());
    let (st, bcast_issuance) = post_rpc_proxy(
        proxy_addr,
        Some(bcast_key),
        &format!(
            r#"{{"jsonrpc":"2.0","id":20,"method":"sendrawtransaction","params":["{}"]}}"#,
            issuance_hex
        ),
    );
    assert_eq!(st, 200, "broadcast issuance failed: {}", bcast_issuance);
    let issuance_txid = json_extract_str(&bcast_issuance, "result")
        .unwrap_or_else(|| panic!("no txid in issuance broadcast: {}", bcast_issuance));

    // Mine 1 block and verify Omni parsed the issuance as valid: true
    node.admin_rpc(
        "/",
        "generatetoaddress",
        &format!(r#"[1,"{}"]"#, miner_addr),
    );

    let (st, omni_issuance) = post_rpc_proxy(
        proxy_addr,
        Some(read_key),
        &format!(
            r#"{{"jsonrpc":"2.0","id":21,"method":"omni_gettransaction","params":["{}"]}}"#,
            issuance_txid
        ),
    );
    assert_eq!(st, 200, "omni_gettransaction issuance: {}", omni_issuance);
    assert!(
        omni_issuance.contains("\"valid\":true"),
        "expected valid:true for issuance: {}",
        omni_issuance
    );
    let property_id = json_extract_u64(&omni_issuance, "propertyid")
        .unwrap_or_else(|| panic!("missing propertyid in {}", omni_issuance)) as u32;
    assert!(property_id >= 3, "unexpected propertyid {}", property_id);

    let (st, bal_after_issue) = post_rpc_proxy(
        proxy_addr,
        Some(read_key),
        &format!(
            r#"{{"jsonrpc":"2.0","id":22,"method":"omni_getbalance","params":["{}",{}]}}"#,
            sender_b58, property_id
        ),
    );
    assert_eq!(st, 200);
    assert_eq!(
        json_extract_str(&bal_after_issue, "balance").as_deref(),
        Some("1000.00000000"),
        "sender balance after issuance: {}",
        bal_after_issue
    );

    // 7. Build & offline-sign Class C Simple Send (Type 0, P2SH-P2WPKH) for 250.00000000 tokens
    // Issuance had no recipient output, so change is at vout 1.
    assert_eq!(issuance_built.tx.outputs[1].value, issuance_built.change_sats);
    let send_built = build_simple_send(&BuildSimpleSendRequest {
        property_id,
        amount: 25_000_000_000, // 250.00000000
        recipient: recipient_addr.clone(),
        sender_inputs: vec![UtxoInput {
            outpoint: OutPoint::from_display_hex(&issuance_txid, 1).unwrap(),
            value_sats: issuance_built.change_sats,
            kind: SpendingKind::P2shP2wpkh,
            secret_key: Some(sender_sk.clone()),
        }],
        fee_inputs: vec![],
        change_address: sender_addr.clone(),
        fee_rate_sat_vb: 5,
        min_relay_fee_sat_kvb: DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
        reference_amount_sats: None,
    })
    .expect("build offline simple send");
    assert!(send_built.signed);
    assert!(send_built.change_sats > 0);

    let send_hex = hex::encode(&send_built.tx.serialize());
    let (st, bcast_send) = post_rpc_proxy(
        proxy_addr,
        Some(bcast_key),
        &format!(
            r#"{{"jsonrpc":"2.0","id":30,"method":"sendrawtransaction","params":["{}"]}}"#,
            send_hex
        ),
    );
    assert_eq!(st, 200, "broadcast simple send failed: {}", bcast_send);
    let send_txid = json_extract_str(&bcast_send, "result")
        .unwrap_or_else(|| panic!("no txid in simple send broadcast: {}", bcast_send));

    node.admin_rpc(
        "/",
        "generatetoaddress",
        &format!(r#"[1,"{}"]"#, miner_addr),
    );

    let (st, omni_send) = post_rpc_proxy(
        proxy_addr,
        Some(read_key),
        &format!(
            r#"{{"jsonrpc":"2.0","id":31,"method":"omni_gettransaction","params":["{}"]}}"#,
            send_txid
        ),
    );
    assert_eq!(st, 200);
    assert!(
        omni_send.contains("\"valid\":true"),
        "expected valid:true for simple send: {}",
        omni_send
    );
    assert_eq!(
        json_extract_str(&omni_send, "sendingaddress").as_deref(),
        Some(sender_b58.as_str())
    );
    assert_eq!(
        json_extract_str(&omni_send, "referenceaddress").as_deref(),
        Some(recipient_b58.as_str())
    );
    assert_eq!(
        json_extract_str(&omni_send, "amount").as_deref(),
        Some("250.00000000")
    );

    // 8. Build & offline-sign Class C Funded-Send (mixed P2SH-P2WPKH sender input 0 + P2PKH fee input 1)
    // Simple Send has [0] OP_RETURN, [1] sender change, [2] recipient ref (highest vout).
    assert_eq!(send_built.tx.outputs[1].value, send_built.change_sats);
    let funded_built = build_simple_send(&BuildSimpleSendRequest {
        property_id,
        amount: 10_000_000_000, // 100.00000000
        recipient: recipient_addr.clone(),
        sender_inputs: vec![UtxoInput {
            outpoint: OutPoint::from_display_hex(&send_txid, 1).unwrap(),
            value_sats: send_built.change_sats,
            kind: SpendingKind::P2shP2wpkh,
            secret_key: Some(sender_sk.clone()),
        }],
        fee_inputs: vec![UtxoInput {
            outpoint: OutPoint::from_display_hex(&fund_fee_txid, fee_vout).unwrap(),
            value_sats: 5_000_000_000,
            kind: SpendingKind::P2pkh,
            secret_key: Some(fee_sk.clone()),
        }],
        change_address: fee_addr.clone(),
        fee_rate_sat_vb: 5,
        min_relay_fee_sat_kvb: DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
        reference_amount_sats: None,
    })
    .expect("build offline funded-send");
    assert!(funded_built.signed);

    let funded_hex = hex::encode(&funded_built.tx.serialize());
    let (st, bcast_funded) = post_rpc_proxy(
        proxy_addr,
        Some(bcast_key),
        &format!(
            r#"{{"jsonrpc":"2.0","id":40,"method":"sendrawtransaction","params":["{}"]}}"#,
            funded_hex
        ),
    );
    assert_eq!(st, 200, "broadcast funded-send failed: {}", bcast_funded);
    let funded_txid = json_extract_str(&bcast_funded, "result")
        .unwrap_or_else(|| panic!("no txid in funded-send broadcast: {}", bcast_funded));

    node.admin_rpc(
        "/",
        "generatetoaddress",
        &format!(r#"[1,"{}"]"#, miner_addr),
    );

    let (st, omni_funded) = post_rpc_proxy(
        proxy_addr,
        Some(read_key),
        &format!(
            r#"{{"jsonrpc":"2.0","id":41,"method":"omni_gettransaction","params":["{}"]}}"#,
            funded_txid
        ),
    );
    assert_eq!(st, 200);
    assert!(
        omni_funded.contains("\"valid\":true"),
        "expected valid:true for funded-send: {}",
        omni_funded
    );
    // Input 0 establishes Omni sender even when fee input 1 is P2PKH and change returns to fee_addr
    assert_eq!(
        json_extract_str(&omni_funded, "sendingaddress").as_deref(),
        Some(sender_b58.as_str()),
        "funded-send sender mismatch: {}",
        omni_funded
    );
    assert_eq!(
        json_extract_str(&omni_funded, "referenceaddress").as_deref(),
        Some(recipient_b58.as_str())
    );
    assert_eq!(
        json_extract_str(&omni_funded, "amount").as_deref(),
        Some("100.00000000")
    );

    // 9. Final balance verification via mastercoin-proxy
    let (st, final_sender) = post_rpc_proxy(
        proxy_addr,
        Some(read_key),
        &format!(
            r#"{{"jsonrpc":"2.0","id":50,"method":"omni_getbalance","params":["{}",{}]}}"#,
            sender_b58, property_id
        ),
    );
    assert_eq!(st, 200);
    assert_eq!(
        json_extract_str(&final_sender, "balance").as_deref(),
        Some("650.00000000"),
        "final sender balance: {}",
        final_sender
    );

    let (st, final_recip) = post_rpc_proxy(
        proxy_addr,
        Some(read_key),
        &format!(
            r#"{{"jsonrpc":"2.0","id":51,"method":"omni_getbalance","params":["{}",{}]}}"#,
            recipient_b58, property_id
        ),
    );
    assert_eq!(st, 200);
    assert_eq!(
        json_extract_str(&final_recip, "balance").as_deref(),
        Some("350.00000000"),
        "final recipient balance: {}",
        final_recip
    );
}
