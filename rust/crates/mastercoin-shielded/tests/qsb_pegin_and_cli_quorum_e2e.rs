//! Integration tests for:
//! 1. Live multi-process `mastercoin-shielded-pool` CLI `--operator` + `--quorum` wiring,
//!    including 2-of-3 failover (op3 down -> succeeds) and quorum loss (op2+op3 down -> 503),
//!    plus negative CLI argument validation.
//! 2. End-to-end **QSB-funded (`qst1...`) L1 Peg-In -> `L1BridgeWatcher` -> Private Shuffled-Epoch
//!    M2 Triptych Transfer -> 2-of-3 Quorum 48-byte `MSC1` Checkpoint Anchor**.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use mastercoin_shielded::l1_bridge::{L1BridgeWatcher, OmniRpcClient, RustL1AnchorVerifier};
use mastercoin_shielded::operator::{
    OperatorEndpoint, OperatorSigner, OperatorSignerServer, QuorumCoordinator,
};
use mastercoin_shielded::pool_server::{ShieldedPoolServer, ShieldedPoolState};
use mastercoin_shielded::secp256k1::Scalar;
use mastercoin_shielded::sha256::sha256;
use mastercoin_shielded::wal::decode_checkpoint_opreturn;
use mastercoin_shielded::wallet_daemon::{http_request, ShieldedWallet};
use mastercoin_wire::hex;

fn pick_free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind free port");
    l.local_addr().unwrap().port()
}

fn wait_http_200(addr: &str, path: &str, timeout: Duration) -> String {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(body) = http_request(addr, "GET", path, None, None) {
            if !body.is_empty() && !body.contains(r#""error""#) {
                return body;
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for http://{addr}{path}"
        );
        thread::sleep(Duration::from_millis(50));
    }
}

fn extract_str(json: &str, key: &str) -> String {
    let needle = format!(r#""{key}""#);
    let idx = json.find(&needle).expect("missing json key");
    let rest = &json[idx + needle.len()..];
    let after = rest.split_once(':').unwrap().1.trim_start();
    let inner = &after[1..];
    let end = inner.find('"').unwrap();
    inner[..end].to_string()
}

struct ChildGuard(Vec<Child>);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        for c in self.0.iter_mut().rev() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

#[test]
fn test_cli_pool_with_3_operators_and_2of3_quorum_failover() {
    let op_bin = env!("CARGO_BIN_EXE_mastercoin-shielded-operator");
    let pool_bin = env!("CARGO_BIN_EXE_mastercoin-shielded-pool");
    let admin_tok = hex::encode(&sha256(b"cli-quorum-admin"));

    // Negative CLI validation checks
    for bad_args in [
        vec!["--admin-token-hex", &admin_tok, "--quorum", "2"],
        vec!["--admin-token-hex", &admin_tok, "--operator", "op1,127.0.0.1:9999,deadbeef"],
        vec!["--admin-token-hex", &admin_tok, "--quorun", "2"],
        vec!["--admin-token-hex", &admin_tok, "--quorum"],
        vec!["--admin-token-hex", &admin_tok, "--quorum", "2", "--quorum", "3"],
    ] {
        let out = Command::new(pool_bin).args(&bad_args).output().unwrap();
        assert!(!out.status.success(), "expected failure for args: {bad_args:?}");
    }

    // Point-at-infinity pubkey (33 zero bytes) MUST be rejected!
    let inf_spec = format!("op_inf,127.0.0.1:19999,{},{}", "00".repeat(33), admin_tok);
    let inf_out = Command::new(pool_bin)
        .args(["--admin-token-hex", &admin_tok, "--operator", &inf_spec])
        .output()
        .unwrap();
    assert!(!inf_out.status.success(), "point-at-infinity pubkey must be rejected");

    // Launch 3 real `mastercoin-shielded-operator` processes
    let mut guard = ChildGuard(Vec::new());
    let mut op_specs = Vec::new();
    let mut op_pks = Vec::new();
    for i in 1u8..=3 {
        let port = pick_free_port();
        let addr = format!("127.0.0.1:{port}");
        let tok = hex::encode(&sha256(&[b'o', b'p', i]));
        let child = Command::new(op_bin)
            .args([
                "--operator-id",
                &format!("op{i}"),
                "--bind",
                &addr,
                "--token-hex",
                &tok,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn operator");
        guard.0.push(child);
        let health = wait_http_200(&addr, "/health", Duration::from_secs(10));
        let pk_hex = extract_str(&health, "pubkey");
        assert_eq!(pk_hex.len(), 66);
        op_pks.push(pk_hex.clone());
        op_specs.push(format!("op{i},{addr},{pk_hex},{tok}"));
    }

    // Duplicate operator ID must be rejected
    let dup_out = Command::new(pool_bin)
        .args([
            "--admin-token-hex",
            &admin_tok,
            "--operator",
            &op_specs[0],
            "--operator",
            &op_specs[0],
        ])
        .output()
        .unwrap();
    assert!(!dup_out.status.success());

    // Duplicate operator PUBKEY across distinct IDs must be rejected (prevents 1-key 2-of-3 bypass)
    let dup_pk_spec = format!("op_clone,127.0.0.1:19998,{},{}", op_pks[0], admin_tok);
    let dup_pk_out = Command::new(pool_bin)
        .args([
            "--admin-token-hex",
            &admin_tok,
            "--operator",
            &op_specs[0],
            "--operator",
            &dup_pk_spec,
            "--quorum",
            "2",
        ])
        .output()
        .unwrap();
    assert!(
        !dup_pk_out.status.success(),
        "duplicate pubkey across distinct operator IDs must be rejected"
    );

    // Launch real `mastercoin-shielded-pool` wired to all 3 operators with --quorum 2
    let pool_port = pick_free_port();
    let pool_addr = format!("127.0.0.1:{pool_port}");
    let pool_child = Command::new(pool_bin)
        .args([
            "--bind",
            &pool_addr,
            "--admin-token-hex",
            &admin_tok,
            "--ring-size",
            "4",
            "--operator",
            &op_specs[0],
            "--operator",
            &op_specs[1],
            "--operator",
            &op_specs[2],
            "--quorum",
            "2",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn pool");
    guard.0.push(pool_child);
    let _ = wait_http_200(&pool_addr, "/v2/status", Duration::from_secs(10));

    // Kill op3 (index 2) -> 2-of-3 quorum MUST STILL SUCCEED!
    let _ = guard.0[2].kill();
    let _ = guard.0[2].wait();
    let flush1 = http_request(
        &pool_addr,
        "POST",
        "/v2/epoch/flush",
        Some(&admin_tok),
        Some("{}"),
    )
    .expect("2-of-3 flush should succeed with op3 down");
    assert!(flush1.contains(r#""epoch":1"#), "got: {flush1}");
    assert!(flush1.contains(r#""attestation_count":2"#), "got: {flush1}");
    let opret_hex = extract_str(&flush1, "opreturn_hex");
    let opret_bytes = hex::decode(&opret_hex).unwrap();
    assert_eq!(opret_bytes.len(), 48);
    let (tag, ep, _root) = decode_checkpoint_opreturn(&opret_bytes).unwrap();
    assert!(tag.is_some() && ep == 1);

    // Kill op2 (index 1) -> only 1-of-3 left -> flush MUST FAIL with HTTP 503 quorum error!
    let _ = guard.0[1].kill();
    let _ = guard.0[1].wait();
    let flush2_err = http_request(
        &pool_addr,
        "POST",
        "/v2/epoch/flush",
        Some(&admin_tok),
        Some("{}"),
    )
    .expect_err("1-of-3 flush must fail with HTTP 503");
    assert!(
        flush2_err.contains("503") && flush2_err.contains("quorum 1/2 not reached"),
        "expected HTTP 503 quorum 1/2 not reached, got: {flush2_err}"
    );
}

#[test]
fn test_qsb_funded_pegin_to_private_batched_m2_and_2of3_anchor() {
    // 1. Start 3 Rust federation operators + 2-of-3 ShieldedPoolServer
    let mut op_servers = Vec::new();
    let mut op_endpoints = Vec::new();
    for i in 1u8..=3 {
        let sk = Scalar::from_be_bytes_mod_n(&sha256(&[b'q', b's', b'b', i]));
        let tok = sha256(&[b't', b'q', b's', b'b', i]);
        let signer = OperatorSigner::new(format!("op{i}"), sk, tok).unwrap();
        let srv = OperatorSignerServer::start("127.0.0.1:0", signer).unwrap();
        op_endpoints.push(OperatorEndpoint {
            operator_id: srv.operator_id.clone(),
            addr: srv.bind_addr.clone(),
            pubkey_bytes: srv.pubkey_bytes,
            bearer_token_hex: hex::encode(&tok),
        });
        op_servers.push(srv);
    }

    let pool_id = sha256(b"qsb-signet-shielded-pool");
    let admin_tok = sha256(b"qsb-pool-admin");
    let admin_hex = hex::encode(&admin_tok);
    let state = ShieldedPoolState::new(pool_id, vec![1, 31], 4, None).unwrap();
    let coord = QuorumCoordinator::new(op_endpoints, 2);
    let mut pool = ShieldedPoolServer::start("127.0.0.1:0", state, admin_tok, Some(coord)).unwrap();

    // 2. Mock `omnicored -signet` serving a QSB-funded (`qst1...`) Class C Type-0 SimpleSend
    //    peg-in + 3 decoy peg-ins at block 200
    let qsb_sender = "qst1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq06f2s2";
    let peg_vault = "tb1qshieldedpeg2of3";
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let omni_ep = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = stop.clone();

    let omni_handle = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let body = if req.contains(r#""getblockcount""#) {
                        r#"{"result":202,"error":null,"id":"mc-bridge"}"#.to_string()
                    } else if req.contains(r#""getblockhash""#) {
                        if req.contains("[200]") {
                            r#"{"result":"signet_hash_200","error":null,"id":"mc-bridge"}"#.to_string()
                        } else if req.contains("[201]") {
                            r#"{"result":"signet_hash_201","error":null,"id":"mc-bridge"}"#.to_string()
                        } else {
                            r#"{"result":"signet_hash_202","error":null,"id":"mc-bridge"}"#.to_string()
                        }
                    } else if req.contains(r#""omni_listblocktransactions""#) {
                        if req.contains("[200]") {
                            r#"{"result":["tx_qsb_pegin_alice","tx_decoy_1","tx_decoy_2","tx_decoy_3"],"error":null,"id":"mc-bridge"}"#.to_string()
                        } else {
                            r#"{"result":[],"error":null,"id":"mc-bridge"}"#.to_string()
                        }
                    } else if req.contains(r#""omni_gettransaction""#) {
                        if req.contains("tx_qsb_pegin_alice") {
                            format!(
                                r#"{{"result":{{"txid":"tx_qsb_pegin_alice","sendingaddress":"{qsb_sender}","referenceaddress":"{peg_vault}","propertyid":1,"amount":"50.00000000","valid":true,"confirmations":3,"block":200}},"error":null,"id":"mc-bridge"}}"#
                            )
                        } else if req.contains("tx_decoy_1") {
                            format!(
                                r#"{{"result":{{"txid":"tx_decoy_1","sendingaddress":"tb1qdecoy1","referenceaddress":"{peg_vault}","propertyid":1,"amount":"10.00000000","valid":true,"confirmations":3,"block":200}},"error":null,"id":"mc-bridge"}}"#
                            )
                        } else if req.contains("tx_decoy_2") {
                            format!(
                                r#"{{"result":{{"txid":"tx_decoy_2","sendingaddress":"tb1qdecoy2","referenceaddress":"{peg_vault}","propertyid":1,"amount":"20.00000000","valid":true,"confirmations":3,"block":200}},"error":null,"id":"mc-bridge"}}"#
                            )
                        } else {
                            format!(
                                r#"{{"result":{{"txid":"tx_decoy_3","sendingaddress":"tb1qdecoy3","referenceaddress":"{peg_vault}","propertyid":1,"amount":"30.00000000","valid":true,"confirmations":3,"block":200}},"error":null,"id":"mc-bridge"}}"#
                            )
                        }
                    } else {
                        r#"{"result":null,"error":{"code":-1,"message":"unknown"},"id":"mc-bridge"}"#.to_string()
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    // 3. Register QSB sender (`qst1...`) + decoy Hybrid PQ peg-in intents on `L1BridgeWatcher`
    let mut alice = ShieldedWallet::from_seed(&sha256(b"qsb-alice-wallet"), pool.bind_addr.clone());
    let mut bob = ShieldedWallet::from_seed(&sha256(b"qsb-bob-wallet"), pool.bind_addr.clone());
    let mut watcher = L1BridgeWatcher::new(
        OmniRpcClient::new(omni_ep),
        pool.bind_addr.clone(),
        admin_hex.clone(),
        peg_vault,
        &[1, 31],
        2,
    );
    watcher.register_pegin_intent(qsb_sender, alice.address());
    for decoy in ["tb1qdecoy1", "tb1qdecoy2", "tb1qdecoy3"] {
        let dw = ShieldedWallet::from_seed(&sha256(decoy.as_bytes()), pool.bind_addr.clone());
        watcher.register_pegin_intent(decoy, dw.address());
    }

    let (minted, reorged) = watcher.scan_and_mint_pegins(200).expect("scan QSB peg-ins");
    assert_eq!(minted, 4);
    assert!(!reorged);

    // 4. Alice syncs -> sees 50.0 MSC minted from her QSB (`qst1...`) L1 deposit
    let alice_new = alice.sync_from_pool().expect("alice sync");
    assert_eq!(alice_new, 1);
    assert_eq!(alice.balances().get(&1).copied(), Some(50 * 100_000_000));

    // 5. Alice sends 18.0 MSC privately to Bob via Shuffled Epoch Batching (M2 Triptych + PQ)
    let pay_amt: u64 = 18 * 100_000_000;
    alice
        .send_private_batched(&bob.address(), 1, pay_amt, b"private-from-qsb")
        .expect("alice batched send");

    // 6. Stop op3 -> flush epoch with 2-of-3 quorum -> verify 48-byte MSC1 checkpoint & balances
    op_servers[2].stop();
    let flush = http_request(
        &pool.bind_addr,
        "POST",
        "/v2/epoch/flush",
        Some(&admin_hex),
        Some("{}"),
    )
    .expect("2-of-3 epoch flush");
    assert!(flush.contains(r#""epoch":1"#));
    assert!(flush.contains(r#""attestation_count":2"#));

    let opret_bytes = hex::decode(&extract_str(&flush, "opreturn_hex")).unwrap();
    let (tag, ep, _root) = decode_checkpoint_opreturn(&opret_bytes).unwrap();
    assert!(tag.is_some() && ep == 1);
    let mut anchor_verifier = RustL1AnchorVerifier::default();
    anchor_verifier
        .ingest_opreturn_payload(203, &opret_bytes)
        .expect("verify 48-byte MSC1 anchor");

    bob.sync_from_pool().expect("bob sync");
    alice.sync_from_pool().expect("alice resync");
    assert_eq!(bob.balances().get(&1).copied(), Some(pay_amt));
    assert_eq!(
        alice.balances().get(&1).copied(),
        Some(50 * 100_000_000 - pay_amt)
    );

    stop.store(true, Ordering::Relaxed);
    let _ = omni_handle.join();
    pool.stop();
    for s in &mut op_servers {
        s.stop();
    }
}
