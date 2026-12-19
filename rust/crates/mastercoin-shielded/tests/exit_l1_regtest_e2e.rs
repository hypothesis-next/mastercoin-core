//! Live regtest end-to-end for the #306 L1 wiring (`exit_l1`):
//! peg in, build the exit through the wallet path, serialize,
//! broadcast, confirm, produce evidence from the scanned block,
//! import it, and verify the ledger state matches — against a
//! real isolated `omnicored -regtest` node, with no operator
//! alive anywhere in the run (operator keys are synthetic and
//! never sign; the cooperative path is never touched).
//!
//! Discovery: `OMNICORED` env var, else `<repo_root>/src/omnicored`.
//! Without a binary the test skips unless `REQUIRE_EXIT_L1_REGTEST=1`.
//! Fresh datadir per run (`EXIT_L1_DATADIR` to pin a location,
//! `EXIT_L1_KEEP_DATADIR=1` to preserve it), ephemeral ports,
//! synthetic deterministic regtest-only keys. Never touches any
//! replay/mainnet datadir.
//!
//! Run: `OMNICORED=/path/to/omnicored REQUIRE_EXIT_L1_REGTEST=1 \
//!   cargo test -p mastercoin-shielded --test exit_l1_regtest_e2e -- --nocapture`
//!
//! The test prints `EVIDENCE` lines (funding/exit txids, heights,
//! amounts) so a run is reproducible from the log; if
//! `EXIT_L1_EVIDENCE_FILE` is set, the same lines are written there.

use std::fs;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mastercoin_shielded::exit_l1::*;
use mastercoin_shielded::force_exit::*;
use mastercoin_shielded::l1_bridge::OmniRpcClient;
use mastercoin_shielded::sha256::sha256;
use mastercoin_tx::{sign_p2wpkh_input, SecretKey};
use mastercoin_wire::address::Address;
use mastercoin_wire::hash::hash160;
use mastercoin_wire::tx::{OutPoint as WireOutPoint, Transaction, TxIn, TxOut};
use mastercoin_wire::Network;

const RPC_USER: &str = "exitl1user";
const RPC_PASS: &str = "exit-l1-regtest-strong-pass-01";
const MIN_CONFS: u32 = 6;

fn find_omnicored() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("OMNICORED") {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return Some(pb);
        }
    }
    let candidate = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("..")
        .join("src")
        .join("omnicored");
    candidate.is_file().then_some(candidate)
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .expect("bind ephemeral")
        .local_addr()
        .unwrap()
        .port()
}

fn holder_secret() -> [u8; 32] {
    sha256(b"exit-l1 regtest holder secret (regtest only, deterministic)")
}
fn holder_key() -> SecretKey {
    SecretKey::from_bytes(holder_secret(), Network::Regtest).unwrap()
}

struct Node {
    child: Child,
    rpc: OmniRpcClient,
    datadir: PathBuf,
    keep: bool,
}

impl Node {
    fn call(&self, method: &str, params: &str) -> String {
        self.rpc
            .call_raw(method, params)
            .unwrap_or_else(|e| panic!("rpc {method} {params}: {e}"))
    }
    fn mine(&self, n: u32, addr: &str) {
        let mut left = n;
        while left > 0 {
            let chunk = left.min(1_000);
            self.call("generatetoaddress", &format!(r#"[{chunk},"{addr}"]"#));
            left -= chunk;
        }
    }
    fn tip(&self) -> u32 {
        RpcChainView {
            client: clone_rpc(&self.rpc),
        }
        .tip_height()
        .unwrap()
    }
}
impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if !self.keep {
            let _ = fs::remove_dir_all(&self.datadir);
        }
    }
}

fn clone_rpc(c: &OmniRpcClient) -> OmniRpcClient {
    let mut n = OmniRpcClient::new(c.endpoint.clone());
    n.basic_auth = c.basic_auth.clone();
    n.timeout_secs = c.timeout_secs;
    n
}

fn json_str(resp: &str, key: &str) -> Option<String> {
    let marker = format!("\"{key}\":\"");
    let s = resp.find(&marker)? + marker.len();
    let e = resp[s..].find('"')? + s;
    Some(resp[s..e].to_string())
}
fn json_num_sats(resp: &str, key: &str) -> Option<u64> {
    let marker = format!("\"{key}\":");
    let s = resp.find(&marker)? + marker.len();
    let tail = &resp[s..];
    let e =
        tail.find(|c: char| !(c.is_ascii_digit() || c == '.' || c == 'e' || c == '-' || c == '+'))?;
    let btc: f64 = tail[..e].parse().ok()?;
    Some((btc * 100_000_000.0).round() as u64)
}

struct Evidence(Vec<String>);
impl Evidence {
    fn log(&mut self, line: String) {
        println!("EVIDENCE {line}");
        self.0.push(line);
    }
    fn flush(&self) {
        if let Ok(path) = std::env::var("EXIT_L1_EVIDENCE_FILE") {
            let _ = fs::write(path, self.0.join("\n") + "\n");
        }
    }
}

#[test]
fn exit_l1_regtest_e2e() {
    let Some(binary) = find_omnicored() else {
        assert!(
            std::env::var_os("REQUIRE_EXIT_L1_REGTEST").is_none(),
            "REQUIRE_EXIT_L1_REGTEST set but no omnicored binary found"
        );
        eprintln!("skipping: no omnicored binary (set OMNICORED)");
        return;
    };
    let mut ev = Evidence(Vec::new());
    let t0 = Instant::now();
    ev.log(format!("omnicored={}", binary.display()));

    // --- Start a fresh isolated regtest node (no wallet needed) ---
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let datadir = std::env::var_os("EXIT_L1_DATADIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            std::env::temp_dir().join(format!("exit-l1-regtest-{ts}-{}", std::process::id()))
        });
    fs::create_dir_all(&datadir).unwrap();
    let rpc_port = free_port();
    let p2p_port = free_port();
    let child = Command::new(&binary)
        .args([
            "-regtest",
            &format!("-datadir={}", datadir.display()),
            "-server=1",
            "-txindex=1",
            &format!("-rpcport={rpc_port}"),
            &format!("-port={p2p_port}"),
            &format!("-rpcuser={RPC_USER}"),
            &format!("-rpcpassword={RPC_PASS}"),
            "-rpcallowip=127.0.0.1",
            "-listen=0",
            "-dnsseed=0",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn omnicored");
    let mut rpc =
        OmniRpcClient::new(format!("127.0.0.1:{rpc_port}")).with_basic_auth(RPC_USER, RPC_PASS);
    rpc.timeout_secs = 600;
    let node = Node {
        child,
        rpc,
        keep: std::env::var_os("EXIT_L1_KEEP_DATADIR").is_some(),
        datadir,
    };
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if node.rpc.get_block_count().is_ok() {
            break;
        }
        assert!(Instant::now() < deadline, "node did not answer RPC in 60s");
        std::thread::sleep(Duration::from_millis(250));
    }
    ev.log(format!(
        "node_up datadir={} rpc_port={rpc_port}",
        node.datadir.display()
    ));
    let chain = RpcChainView::new(clone_rpc(&node.rpc));

    // --- Holder wallet keys + peg-in funding source ---
    let holder = holder_key();
    let holder_pk = holder.compressed_pubkey();
    let holder_addr = Address::p2wpkh_from_pubkey(&holder_pk, Network::Regtest).encode();
    let holder_spk = {
        let mut s = vec![0x00, 0x14];
        s.extend_from_slice(&hash160(&holder_pk));
        s
    };
    node.mine(110, &holder_addr);
    assert_eq!(node.tip(), 110);

    // Locate the mature coinbase of block 1 by parsing the real
    // block through the evidence producer's own block parser.
    let b1_hash = chain.block_hash_at_height(1).unwrap().unwrap();
    let b1 = parse_block(&chain.raw_block(&b1_hash).unwrap().unwrap()).unwrap();
    let coinbase = &b1.txs[0];
    let coinbase_value = coinbase.outputs[0].value;
    assert_eq!(coinbase.outputs[0].script_pubkey, holder_spk);
    let coinbase_txid = coinbase.txid_bytes();

    // --- Peg in: fund one 100,000-sat vault (holder-built tx) ---
    let funding_height = 111; // the next block; the vault CLTV binds to it
    let preimage = sha256(b"exit-l1 regtest vault preimage");
    let vault = VaultDescriptor::new(
        VaultOuterForm::default_form(),
        100_000,
        holder_pk,
        [
            synthetic_pubkey(b"op1"),
            synthetic_pubkey(b"op2"),
            synthetic_pubkey(b"op3"),
        ],
        funding_height,
        sha256(&preimage),
    )
    .unwrap();
    let cltv = vault.cltv_height();
    let funding_fee = 1_000u64;
    let mut funding_tx = Transaction {
        version: 2,
        inputs: vec![TxIn {
            previous_output: WireOutPoint {
                txid: coinbase_txid,
                vout: 0,
            },
            script_sig: Vec::new(),
            sequence: 0xFFFF_FFFE,
            witness: Vec::new(),
        }],
        outputs: vec![
            TxOut {
                value: 100_000,
                script_pubkey: vault.script_pubkey().unwrap(),
            },
            TxOut {
                value: coinbase_value - 100_000 - funding_fee,
                script_pubkey: holder_spk.clone(),
            },
        ],
        lock_time: 0,
    };
    sign_p2wpkh_input(&mut funding_tx, 0, coinbase_value, &holder).unwrap();
    let funding_txid_hex = funding_tx.txid_hex();
    let funding_hex = mastercoin_wire::hex::encode(&funding_tx.serialize());
    let accepted = node.call("testmempoolaccept", &format!(r#"[["{funding_hex}"]]"#));
    assert!(
        accepted.contains("\"allowed\":true"),
        "funding not mempool-accepted: {accepted}"
    );
    let sent = node.call("sendrawtransaction", &format!(r#"["{funding_hex}"]"#));
    assert_eq!(
        json_str(&sent, "result").as_deref(),
        Some(funding_txid_hex.as_str()),
        "funding broadcast: {sent}"
    );
    node.mine(1, &holder_addr);
    assert_eq!(node.tip(), funding_height);
    ev.log(format!(
        "pegin_funding_txid={funding_txid_hex} height={funding_height} denom=100000 cltv={cltv}"
    ));

    // Exit package is minted against the REAL funding outpoint
    // (note + nullifier derive from it), and bound in the registry.
    let vault_outpoint = outpoint_from_display_txid(&funding_txid_hex, 0).unwrap();
    let mut note = [0u8; 33];
    note[0] = 0x02;
    note[1..].copy_from_slice(&sha256(b"exit-l1 regtest note"));
    let nullifier = derive_nullifier(&note, &vault_outpoint);
    let pkg = ExitPackage::new(vault_outpoint, vault.clone(), preimage, nullifier, note).unwrap();
    let mut registry = BindingRegistry::new(0);
    registry
        .bind(
            &pkg.note_commitment,
            &pkg.vault_outpoint,
            pkg.vault.denomination_sats(),
        )
        .unwrap();

    // Producer over the funding block: no exits confirmed there.
    let scan = scan_block_at_height(&chain, funding_height, &registry, 1).unwrap();
    assert!(scan.exits.is_empty());
    // Exit before CLTV is refused by the wallet path itself.
    assert!(matches!(
        build_and_serialize_exit(
            &pkg,
            &holder_secret(),
            2,
            funding_height,
            &holder_spk,
            &holder_spk
        ),
        Err(ExitL1Error::ForceExit(ForceExitError::CltvNotMature))
    ));
    ev.log("pre_cltv_wallet_refusal=CltvNotMature".to_string());

    // Operators are now "dead": nothing operator-side exists in
    // this run to stop — the keys are synthetic and never sign.
    let mine_start = Instant::now();
    node.mine(cltv + 1 - funding_height, &holder_addr); // tip = cltv + 1
    assert_eq!(node.tip(), cltv + 1);
    ev.log(format!(
        "mined_to_cltv tip={} secs={:.1}",
        cltv + 1,
        mine_start.elapsed().as_secs_f64()
    ));

    // --- Build the exit through the wallet path and broadcast ---
    let exit_desc = build_unilateral_exit(&pkg, 2, cltv + 1).unwrap();
    let ser =
        serialize_exit_tx(&exit_desc, &pkg, &holder_secret(), &holder_spk, &holder_spk).unwrap();
    assert_eq!(ser.payout_sats + ser.anchor_sats + ser.fee_sats, 100_000);
    let exit_hex = mastercoin_wire::hex::encode(&ser.raw);
    let accepted = node.call("testmempoolaccept", &format!(r#"[["{exit_hex}"]]"#));
    assert!(
        accepted.contains("\"allowed\":true"),
        "exit not mempool-standard/accepted: {accepted}"
    );
    ev.log(format!(
        "exit_mempool_accepted=true txid={} payout={} anchor={} fee={} vsize={}",
        ser.txid_hex, ser.payout_sats, ser.anchor_sats, ser.fee_sats, ser.vsize
    ));
    let sent = node.call("sendrawtransaction", &format!(r#"["{exit_hex}"]"#));
    assert!(sent.contains(&ser.txid_hex), "exit broadcast: {sent}");
    node.mine(1, &holder_addr);
    let exit_height = cltv + 2;
    assert_eq!(node.tip(), exit_height);
    ev.log(format!(
        "exit_confirmed_txid={} height={exit_height}",
        ser.txid_hex
    ));

    // Independent node-side checks: vault spent, exact payout.
    let vault_out = node.call("gettxout", &format!(r#"["{funding_txid_hex}",0]"#));
    assert!(
        vault_out.contains("\"result\":null"),
        "vault UTXO must be spent: {vault_out}"
    );
    let pay_out = node.call("gettxout", &format!(r#"["{}",0]"#, ser.txid_hex));
    assert_eq!(
        json_num_sats(&pay_out, "value"),
        Some(ser.payout_sats),
        "payout: {pay_out}"
    );
    let anchor_out = node.call("gettxout", &format!(r#"["{}",2]"#, ser.txid_hex));
    assert_eq!(json_num_sats(&anchor_out, "value"), Some(ser.anchor_sats));

    // --- Evidence: shallow, wrong-block, then at full depth ---
    assert_eq!(
        scan_block_at_height(&chain, exit_height, &registry, MIN_CONFS),
        Err(ExitL1Error::InsufficientConfirmations {
            have: 1,
            need: MIN_CONFS
        })
    );
    let raw_exit_block = chain
        .raw_block(&chain.block_hash_at_height(exit_height).unwrap().unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(
        scan_confirmed_block(&chain, exit_height - 1, &raw_exit_block, &registry, 1),
        Err(ExitL1Error::WrongBlock)
    );
    ev.log("evidence_refusals=InsufficientConfirmations,WrongBlock".to_string());

    node.mine(MIN_CONFS - 1, &holder_addr);
    let scan = scan_block_at_height(&chain, exit_height, &registry, MIN_CONFS).unwrap();
    assert_eq!(scan.exits.len(), 1, "scan: {scan:?}");
    let scanned = scan.exits[0].clone();
    assert_eq!(scanned.txid_hex(), ser.txid_hex);
    assert_eq!(scanned.confirmations_at_scan, MIN_CONFS);
    ev.log(format!(
        "evidence_produced block={} height={} txid={} confs={}",
        scanned.block_hash_hex(),
        scanned.block_height,
        scanned.txid_hex(),
        scanned.confirmations_at_scan
    ));

    // --- Import: note spent exactly once ---
    let mut ledger = ExitLedger::new();
    assert_eq!(
        import_scanned_exit(&mut ledger, &registry, &chain, &scanned, MIN_CONFS),
        Ok(true)
    );
    assert!(ledger.is_note_spent(&pkg.note_commitment));
    assert!(ledger.is_nullifier_spent(&pkg.nullifier));
    assert_eq!(
        import_scanned_exit(&mut ledger, &registry, &chain, &scanned, MIN_CONFS),
        Err(ExitL1Error::ForceExit(ForceExitError::DoubleClaim))
    );
    ev.log("import=ok note_spent=true double_import=DoubleClaim".to_string());

    // --- Reorg: the scanned evidence must die with its block ---
    node.call(
        "invalidateblock",
        &format!(r#"["{}"]"#, scanned.block_hash_hex()),
    );
    let mut ledger2 = ExitLedger::new();
    assert_eq!(
        import_scanned_exit(&mut ledger2, &registry, &chain, &scanned, MIN_CONFS),
        Err(ExitL1Error::ReorgedOut)
    );
    assert!(!ledger2.is_note_spent(&pkg.note_commitment));
    node.call(
        "reconsiderblock",
        &format!(r#"["{}"]"#, scanned.block_hash_hex()),
    );
    assert_eq!(
        import_scanned_exit(&mut ledger2, &registry, &chain, &scanned, MIN_CONFS),
        Ok(true)
    );
    ev.log("reorg_import=ReorgedOut reconsider_import=ok".to_string());

    // A second exit tx against the spent vault (fresh fee, distinct
    // txid) must be refused by the node: the UTXO is gone.
    let exit2 = build_unilateral_exit(&pkg, 3, node.tip()).unwrap();
    let ser2 = serialize_exit_tx(&exit2, &pkg, &holder_secret(), &holder_spk, &holder_spk).unwrap();
    assert_ne!(ser2.txid_hex, ser.txid_hex);
    let hex2 = mastercoin_wire::hex::encode(&ser2.raw);
    let retry = node
        .rpc
        .call_raw("sendrawtransaction", &format!(r#"["{hex2}"]"#));
    assert!(
        retry.is_err(),
        "second exit must be refused by node: {retry:?}"
    );
    ev.log(format!("second_exit_refused_txid={}", ser2.txid_hex));

    ev.log(format!("DONE total_secs={:.1}", t0.elapsed().as_secs_f64()));
    ev.flush();
}
