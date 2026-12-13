use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;

use mastercoin_issuer::{
    add_delegate, anchor_shielded_checkpoint, burn_revoke, change_issuer, enable_freezing,
    fetch_compliance_report, freeze_address, issue_managed_property, mint_grant, remove_delegate,
    unfreeze_address, IssuerFunding, ProxyRpcClient,
};
use mastercoin_proxy::auth::hash_api_key;
use mastercoin_proxy::{
    spawn_server, BroadcastConfig, KeyEntry, LimitsConfig, ProxyConfig, ProxyState,
};
use mastercoin_tx::{SecretKey, SpendingKind, UtxoInput};
use mastercoin_wire::script::{parse_msc1_checkpoint_script, parse_omni_class_c_script};
use mastercoin_wire::{hex, Address, Network, OmniPayload, OutPoint, Transaction};

fn spawn_mock_omnicored(broadcast_count: Arc<AtomicUsize>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            let mut s = conn;
            let mut buf = [0u8; 8192];
            let n = s.read(&mut buf).unwrap_or(0);
            if n == 0 {
                continue;
            }
            let text = String::from_utf8_lossy(&buf[..n]);
            let body = if text.contains("omni_getproperty") {
                r#"{"result":{"propertyid":42,"name":"USDx","managedissuance":true,"freezingenabled":true,"totaltokens":"1000.00000000"},"error":null,"id":1}"#
            } else if text.contains("omni_getallbalancesforid") {
                r#"{"result":[{"address":"1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P","balance":"1000.00000000","reserved":"0.00000000","frozen":"0.00000000"}],"error":null,"id":1}"#
            } else if text.contains("estimatesmartfee") {
                r#"{"result":{"feerate":0.00010000,"blocks":6},"error":null,"id":1}"#
            } else if text.contains("sendrawtransaction") {
                broadcast_count.fetch_add(1, Ordering::SeqCst);
                r#"{"result":"0000000000000000000000000000000000000000000000000000000000000001","error":null,"id":1}"#
            } else {
                r#"{"result":null,"error":{"code":-32601,"message":"unknown"},"id":1}"#
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = s.write_all(resp.as_bytes());
            let _ = s.flush();
        }
    });
    addr
}

fn test_key(seed: u8) -> SecretKey {
    let mut b = [0u8; 32];
    b[0] = 0x22;
    b[31] = seed;
    SecretKey::from_bytes(b, Network::Mainnet).unwrap()
}

#[test]
fn test_full_private_stablecoin_issuer_lifecycle_via_proxy() {
    let broadcasts = Arc::new(AtomicUsize::new(0));
    let backend_addr = spawn_mock_omnicored(Arc::clone(&broadcasts));

    let issuer_api_key = "issuer-desk-secret-key";
    let cfg = ProxyConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        behind_tls_proxy: false,
        backend_addr,
        backend_rpc_auth: "omniuser:strongpass".to_string(),
        keys: vec![KeyEntry::from_hash_hex(
            "issuer-desk",
            &hash_api_key(issuer_api_key),
            true,
            true,
            600,
            60,
        )
        .unwrap()],
        limits: LimitsConfig::default(),
        broadcast: BroadcastConfig::default(),
        zmq: None,
    };

    let state = Arc::new(ProxyState::new(cfg).unwrap());
    let proxy = spawn_server(state).unwrap();
    let client = ProxyRpcClient::new(proxy.local_addr, issuer_api_key);

    // 1. Live compliance report through mastercoin-proxy
    let report = fetch_compliance_report(&client, 42, Some("vk-auditor-001".into())).unwrap();
    let report_json = report.to_json();
    assert!(report_json.contains("\"property_id\":42"));
    assert!(report_json.contains("\"auditor_view_key_id\":\"vk-auditor-001\""));
    assert!(report_json.contains("\"USDx\""));
    assert!(report_json.contains("\"feerate\":0.00010000"));

    // 2. Prepare offline issuer + fee-sponsor funding (P2SH-P2WPKH + P2PKH)
    let issuer_sk = test_key(1);
    let fee_sk = test_key(2);
    let delegate_sk = test_key(3);
    let new_issuer_sk = test_key(4);

    let fee_addr = Address::p2pkh_from_pubkey(&fee_sk.compressed_pubkey(), Network::Mainnet);
    let delegate_addr =
        Address::p2sh_p2wpkh_from_pubkey(&delegate_sk.compressed_pubkey(), Network::Mainnet);
    let new_issuer_addr =
        Address::p2sh_p2wpkh_from_pubkey(&new_issuer_sk.compressed_pubkey(), Network::Mainnet);
    let holder = Address::parse("1Po1oWkD2LmodfkBYiAktwh76vkF93LKnh").unwrap();

    let funding = IssuerFunding::new(
        vec![UtxoInput {
            outpoint: OutPoint::from_display_hex(&hex::encode(&[0x11u8; 32]), 0).unwrap(),
            value_sats: 1_620,
            kind: SpendingKind::P2shP2wpkh,
            secret_key: Some(issuer_sk),
        }],
        vec![UtxoInput {
            outpoint: OutPoint::from_display_hex(&hex::encode(&[0x22u8; 32]), 1).unwrap(),
            value_sats: 100_000,
            kind: SpendingKind::P2pkh,
            secret_key: Some(fee_sk),
        }],
        fee_addr,
        10,
    );

    // 3. Build, offline-sign, decode-verify, and broadcast the full issuer lifecycle
    let txs = vec![
        issue_managed_property(
            1,
            2,
            "Finance",
            "Stablecoin",
            "USDx",
            "https://usdx.example",
            "Private USD",
            &funding,
        )
        .unwrap(),
        enable_freezing(42, &funding).unwrap(),
        mint_grant(42, 100_000_000_000, "mint-1", Some(holder.clone()), &funding).unwrap(),
        freeze_address(42, "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P", &funding).unwrap(),
        unfreeze_address(42, "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P", &funding).unwrap(),
        burn_revoke(42, 50_000_000_000, "redemption-1", &funding).unwrap(),
        add_delegate(42, delegate_addr.clone(), &funding).unwrap(),
        remove_delegate(42, delegate_addr, &funding).unwrap(),
        change_issuer(42, new_issuer_addr, &funding).unwrap(),
    ];

    for built in &txs {
        assert!(built.signed);
        let raw = built.tx.serialize();
        let parsed = Transaction::deserialize(&raw).unwrap();
        let payload_bytes = parse_omni_class_c_script(&parsed.outputs[0].script_pubkey).unwrap();
        assert!(OmniPayload::decode(payload_bytes).is_ok());

        let resp = client.send_raw_transaction(&hex::encode(&raw)).unwrap();
        assert_eq!(resp.status_code, 200);
        assert!(resp.body.contains("\"error\":null"));
    }

    // 4. Anchor a 40-byte MSC1 shielded-pool checkpoint on L1 (including fee_inputs sponsorship!)
    let root = [0x77u8; 32];
    let ckpt = anchor_shielded_checkpoint(12, &root, &funding).unwrap();
    assert_eq!(ckpt.tx.inputs.len(), 2); // issuer dust UTXO + fee sponsor UTXO!
    assert_eq!(
        parse_msc1_checkpoint_script(&ckpt.tx.outputs[0].script_pubkey),
        Some((12, root))
    );
    let resp = client
        .send_raw_transaction(&hex::encode(&ckpt.tx.serialize()))
        .unwrap();
    assert_eq!(resp.status_code, 200);

    // 5. Security regressions: NUL metadata, > i64::MAX amounts, CRLF api_key, and 2-arg sendrawtransaction rejected
    assert!(issue_managed_property(1, 2, "Fin\0bad", "", "USDx", "", "", &funding).is_err());
    assert!(mint_grant(42, (i64::MAX as u64) + 1, "", Some(holder), &funding).is_err());
    let crlf_client = ProxyRpcClient::new(proxy.local_addr, "bad\r\nInjected: 1");
    assert!(crlf_client.get_info().is_err());
    let two_arg_send = client
        .call("sendrawtransaction", "[\"02000000\",0]")
        .unwrap();
    assert!(two_arg_send.body.contains("-32602"));

    // All 10 valid transactions passed mastercoin-proxy auth + allowlist + local tx validation
    assert_eq!(broadcasts.load(Ordering::SeqCst), 10);

    proxy.shutdown();
}
