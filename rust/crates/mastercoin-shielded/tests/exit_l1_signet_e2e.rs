//! Live **custom-signet** end-to-end for the #306 production exit
//! path: a holder's signet BTC goes in through the production
//! peg-in plan, the note circulates holder-to-holder through
//! on-chain rotations + the #494 registry rebind, every operator
//! key is destroyed, and the final holder exits alone through the
//! #495 serializer (`build_unilateral_exit` + `serialize_exit_tx`),
//! with confirmed-exit evidence produced and imported exactly
//! once. This is the signet sibling of `exit_l1_regtest_e2e` and
//! shares its discipline: every transaction construction goes
//! through the production transaction crates, every broadcast is
//! first proven mempool-standard with `testmempoolaccept`, and no
//! construction from the old Python death-drill harness is reused.
//!
//! Chain: a *custom* signet (`-signetchallenge=51`, OP_TRUE) in a
//! fresh datadir, mined by the node's own `generatetoaddress`
//! (`setmocktime` is regtest-only, so block times are wall-clock
//! and the 2,016-block retarget raises difficulty partway through
//! the timelock wait; the evidence log records the measured
//! rates). Faucet funding is the chain's own
//! coinbases (on public signet this step would be a faucet; the
//! vault path from funding on is identical). Never touches any
//! replay/mainnet/public-signet datadir.
//!
//! Timelock: a fresh vault matures at funding + 26,208 blocks
//! (`CLTV_INITIAL_DELAY`). The run reaches maturity through the
//! protocol's own decrement ladder: each circulation is a real
//! cooperative rotation transaction to a rebound vault
//! (-1,008 blocks), 23 rotations bring the delay to its
//! near-floor 3,024 blocks, and the chain then mines the rest of
//! the way to the matured CLTV height. `SIGNET_EXIT_ROTATIONS`
//! overrides the rotation count (a patient runner can use fewer
//! and mine longer; the final CLTV is always really waited out).
//!
//! DB-1 evidence: the harness records which holder the production
//! serializer accepts at each stage — a recipient holding the
//! note *without* a rotation is refused (`BadHolderKey`, the
//! vault still names the original holder), and after rotation
//! the original holder is refused against the rotated vault,
//! while the current holder exits. The observed behavior is
//! logged, never engineered around.
//!
//! Known production gaps this harness works at library level
//! because no binary wires them (see PR body): peg-in funding
//! transactions and cooperative rotation transactions have no
//! production serializer, so the test builds them with the same
//! production signing/sighash APIs the exit serializer uses; and
//! `plan_direct_pegin` binds exit packages to synthetic funding
//! outpoints, so packages are re-minted against the real funding
//! outpoint after confirmation, exactly as the regtest e2e does.
//!
//! Opt-in: the run mines several thousand signet blocks
//! (~35 min), so the test skips unless `REQUIRE_EXIT_L1_SIGNET=1`
//! is set — even when a binary is discoverable — keeping the
//! default suite fast. Discovery: `OMNICORED` env var, else
//! `<repo_root>/src/omnicored`.
//!
//! Run: `OMNICORED=/path/to/omnicored REQUIRE_EXIT_L1_SIGNET=1 \
//!   cargo test --release -p mastercoin-shielded \
//!   --test exit_l1_signet_e2e -- --nocapture`
//!
//! The test prints `EVIDENCE` lines (every txid, heights,
//! amounts); if `EXIT_L1_SIGNET_EVIDENCE_FILE` is set, the same
//! lines are written there. `EXIT_L1_SIGNET_DATADIR` pins the
//! datadir, `EXIT_L1_SIGNET_KEEP_DATADIR=1` preserves it.

use std::fs;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mastercoin_shielded::exit_l1::*;
use mastercoin_shielded::force_exit::*;
use mastercoin_shielded::l1_bridge::OmniRpcClient;
use mastercoin_shielded::sha256::sha256;
use mastercoin_tx::{bip143_p2wsh_sighash, sign_p2wpkh_input, SecretKey};
use mastercoin_wire::address::Address;
use mastercoin_wire::hash::hash160;
use mastercoin_wire::tx::{OutPoint as WireOutPoint, Transaction, TxIn, TxOut};
use mastercoin_wire::Network;

const RPC_USER: &str = "exitsignetuser";
const RPC_PASS: &str = "exit-l1-signet-strong-pass-01";
const MIN_CONFS: u32 = 6;
const DENOM: u64 = 100_000;
/// Max `generatetoaddress` grind tries per block (signet genesis
/// difficulty needs ~4.8M hashes on average).
const MAX_TRIES: u64 = 200_000_000;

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

fn p2wpkh_spk(pk: &[u8; 33]) -> Vec<u8> {
    let mut s = vec![0x00, 0x14];
    s.extend_from_slice(&hash160(pk));
    s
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
    /// Mine `n` blocks with the node's own miner (wall-clock
    /// block times; signet `setmocktime` does not exist).
    fn mine(&mut self, n: u32, addr: &str) {
        let mut left = n;
        while left > 0 {
            let chunk = left.min(20);
            self.call(
                "generatetoaddress",
                &format!(r#"[{chunk},"{addr}",{MAX_TRIES}]"#),
            );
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
    fn broadcast_standard(&self, tx: &Transaction, what: &str) -> String {
        let hex = mastercoin_wire::hex::encode(&tx.serialize());
        let accepted = self.call("testmempoolaccept", &format!(r#"[["{hex}"]]"#));
        assert!(
            accepted.contains("\"allowed\":true"),
            "{what} not mempool-standard/accepted: {accepted}"
        );
        let sent = self.call("sendrawtransaction", &format!(r#"["{hex}"]"#));
        let txid = tx.txid_hex();
        assert_eq!(
            json_str(&sent, "result").as_deref(),
            Some(txid.as_str()),
            "{what} broadcast: {sent}"
        );
        txid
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
        if let Ok(path) = std::env::var("EXIT_L1_SIGNET_EVIDENCE_FILE") {
            let _ = fs::write(path, self.0.join("\n") + "\n");
        }
    }
}

/// One spendable P2WPKH coin tracked outside the node wallet.
struct Coin {
    txid: [u8; 32],
    vout: u32,
    value: u64,
}

/// Build and sign a cooperative IF-branch rotation spend. There
/// is no production cooperative serializer (only the #495 ELSE
/// exit serializer exists); this test-local builder uses the
/// same production BIP143 sighash + ECDSA APIs. Witness:
/// `["", op_sig_1, op_sig_2, holder_sig, 0x01, witnessScript]`
/// (CHECKMULTISIG dummy empty per NULLDUMMY, selector minimal
/// true per MINIMALIF).
#[allow(clippy::too_many_arguments)]
fn build_rotation_tx(
    old_vault: &VaultDescriptor,
    old_outpoint: &WireOutPoint,
    denom: u64,
    holder_secret: &[u8; 32],
    op_secrets: &[&[u8; 32]; 2],
    new_vault: &VaultDescriptor,
    fee_coin: &Coin,
    fee_key: &SecretKey,
    fee_sats: u64,
) -> (Transaction, Coin) {
    verify_rotation_outputs(
        old_vault,
        new_vault,
        new_vault.holder_pubkey(),
        new_vault.exit_preimage_hash(),
    )
    .unwrap();
    let change_value = fee_coin.value - fee_sats;
    let change_spk = p2wpkh_spk(&fee_key.compressed_pubkey());
    let mut tx = Transaction {
        version: 2,
        inputs: vec![
            TxIn {
                previous_output: old_outpoint.clone(),
                script_sig: Vec::new(),
                sequence: 0xFFFF_FFFE,
                witness: Vec::new(),
            },
            TxIn {
                previous_output: WireOutPoint {
                    txid: fee_coin.txid,
                    vout: fee_coin.vout,
                },
                script_sig: Vec::new(),
                sequence: 0xFFFF_FFFE,
                witness: Vec::new(),
            },
        ],
        outputs: vec![
            TxOut {
                value: denom,
                script_pubkey: new_vault.script_pubkey().unwrap(),
            },
            TxOut {
                value: change_value,
                script_pubkey: change_spk,
            },
        ],
        lock_time: 0,
    };
    let witness_script = old_vault.witness_script();
    let sighash = bip143_p2wsh_sighash(&tx, 0, &witness_script, denom).unwrap();
    let sign = |secret: &[u8; 32]| -> Vec<u8> {
        let k = SecretKey::from_bytes(*secret, Network::Testnet).unwrap();
        let mut sig = k.sign_ecdsa_der(&sighash);
        sig.push(SIGHASH_ALL);
        sig
    };
    tx.inputs[0].witness = vec![
        Vec::new(),
        sign(op_secrets[0]),
        sign(op_secrets[1]),
        sign(holder_secret),
        vec![0x01],
        witness_script,
    ];
    sign_p2wpkh_input(&mut tx, 1, fee_coin.value, fee_key).unwrap();
    let change = Coin {
        txid: tx.txid_bytes(),
        vout: 1,
        value: change_value,
    };
    (tx, change)
}

fn secret_from_label(label: &str) -> [u8; 32] {
    sha256(label.as_bytes())
}
#[test]
fn exit_l1_signet_e2e() {
    if std::env::var_os("REQUIRE_EXIT_L1_SIGNET").is_none() {
        eprintln!("skipping: opt-in long-running signet e2e (set REQUIRE_EXIT_L1_SIGNET=1)");
        return;
    }
    let Some(binary) = find_omnicored() else {
        panic!("REQUIRE_EXIT_L1_SIGNET set but no omnicored binary found (set OMNICORED)");
    };
    let mut ev = Evidence(Vec::new());
    let t0 = Instant::now();
    ev.log(format!("omnicored={}", binary.display()));
    let rotations: u32 = std::env::var("SIGNET_EXIT_ROTATIONS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(23);
    assert!((1..=23).contains(&rotations), "rotations must be 1..=23");

    // --- Start a fresh isolated custom-signet node ---
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let datadir = std::env::var_os("EXIT_L1_SIGNET_DATADIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            std::env::temp_dir().join(format!("exit-l1-signet-{ts}-{}", std::process::id()))
        });
    fs::create_dir_all(&datadir).unwrap();
    let rpc_port = free_port();
    let p2p_port = free_port();
    let child = Command::new(&binary)
        .args([
            "-signet",
            "-signetchallenge=51",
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
    rpc.timeout_secs = 3600;
    let mut node = Node {
        child,
        rpc,
        keep: std::env::var_os("EXIT_L1_SIGNET_KEEP_DATADIR").is_some(),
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
    let chain_info = node.call("getblockchaininfo", "[]");
    assert!(
        chain_info.contains("\"chain\":\"signet\""),
        "must be signet: {chain_info}"
    );
    ev.log(format!(
        "node_up chain=signet challenge=OP_TRUE datadir={} rpc_port={rpc_port}",
        node.datadir.display()
    ));
    let chain = RpcChainView::new(clone_rpc(&node.rpc));

    // --- Keys: holder A (depositor), holder B (recipient), -------
    // --- three operators with real keys, persisted then killed ---
    let a_secret = secret_from_label("exit-l1 signet holder A secret (signet only)");
    let b_secret = secret_from_label("exit-l1 signet holder B secret (signet only)");
    let a_key = SecretKey::from_bytes(a_secret, Network::Testnet).unwrap();
    let b_key = SecretKey::from_bytes(b_secret, Network::Testnet).unwrap();
    let a_pk = a_key.compressed_pubkey();
    let b_pk = b_key.compressed_pubkey();
    let a_addr = Address::p2wpkh_from_pubkey(&a_pk, Network::Testnet).encode();
    let a_spk = p2wpkh_spk(&a_pk);
    let b_spk = p2wpkh_spk(&b_pk);
    let mut op_secrets: [[u8; 32]; 3] = [
        secret_from_label("exit-l1 signet operator 1 secret"),
        secret_from_label("exit-l1 signet operator 2 secret"),
        secret_from_label("exit-l1 signet operator 3 secret"),
    ];
    let op_pks: [[u8; 33]; 3] = [
        SecretKey::from_bytes(op_secrets[0], Network::Testnet)
            .unwrap()
            .compressed_pubkey(),
        SecretKey::from_bytes(op_secrets[1], Network::Testnet)
            .unwrap()
            .compressed_pubkey(),
        SecretKey::from_bytes(op_secrets[2], Network::Testnet)
            .unwrap()
            .compressed_pubkey(),
    ];
    let op_key_file = node.datadir.join("operator-secrets.hex");
    fs::write(
        &op_key_file,
        op_secrets
            .iter()
            .map(|s| mastercoin_wire::hex::encode(s))
            .collect::<Vec<_>>()
            .join("\n"),
    )
    .unwrap();
    ev.log(format!(
        "keys holder_a={a_addr} operator_key_file={} exists=true",
        op_key_file.display()
    ));

    // --- Faucet: own-signet coinbases to holder A -----------------
    let mine_start = Instant::now();
    node.mine(101, &a_addr);
    ev.log(format!(
        "faucet_mined tip={} secs={:.1}",
        node.tip(),
        mine_start.elapsed().as_secs_f64()
    ));
    assert_eq!(node.tip(), 101);
    let b1_hash = chain.block_hash_at_height(1).unwrap().unwrap();
    let b1 = parse_block(&chain.raw_block(&b1_hash).unwrap().unwrap()).unwrap();
    let coinbase = &b1.txs[0];
    let coinbase_value = coinbase.outputs[0].value;
    assert_eq!(coinbase.outputs[0].script_pubkey, a_spk);
    let coinbase_txid = coinbase.txid_bytes();
    ev.log(format!(
        "faucet_coinbase txid={} value_sats={coinbase_value}",
        coinbase.txid_hex()
    ));

    // --- Deposit: production peg-in plan, holder-built funding ---
    // `plan_direct_pegin` is the production direct-to-vault plan;
    // its exit packages bind synthetic funding outpoints, so after
    // the funding tx confirms the package is re-minted against
    // the real outpoint with the plan's vault/preimage/note.
    let funding_height = node.tip() + 1; // 102
    let plan = plan_direct_pegin(DENOM, a_pk, op_pks, funding_height, &[7u8; 32]).unwrap();
    assert_pegin_mints_exit_alongside(&plan).unwrap();
    assert_eq!(plan.uncovered_remainder_sats, 0);
    let plan_pkg = plan.exit_packages[0].clone();
    let vault0 = plan.vaults[0].1.clone();
    assert_eq!(vault0.cltv_height(), funding_height + CLTV_INITIAL_DELAY);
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
                value: DENOM,
                script_pubkey: vault0.script_pubkey().unwrap(),
            },
            TxOut {
                value: coinbase_value - DENOM - funding_fee,
                script_pubkey: a_spk.clone(),
            },
        ],
        lock_time: 0,
    };
    sign_p2wpkh_input(&mut funding_tx, 0, coinbase_value, &a_key).unwrap();
    let funding_txid_hex = node.broadcast_standard(&funding_tx, "peg-in funding");
    node.mine(1, &a_addr);
    assert_eq!(node.tip(), funding_height);
    ev.log(format!(
        "deposit_txid={funding_txid_hex} height={funding_height} amount_sats={DENOM} \
         funding_fee_sats={funding_fee} vault_cltv={} holder=original_A",
        vault0.cltv_height()
    ));
    let mut fee_coin = Coin {
        txid: funding_tx.txid_bytes(),
        vout: 1,
        value: coinbase_value - DENOM - funding_fee,
    };

    let vault_outpoint0 = outpoint_from_display_txid(&funding_txid_hex, 0).unwrap();
    let note = plan_pkg.note_commitment;
    let mut pkg = ExitPackage::new(
        vault_outpoint0,
        vault0.clone(),
        plan_pkg.preimage,
        derive_nullifier(&note, &vault_outpoint0),
        note,
    )
    .unwrap();
    let mut registry = BindingRegistry::new(0);
    registry
        .bind(&note, &vault_outpoint0, DENOM)
        .unwrap();
    let ledger = ExitLedger::new();
    ev.log(format!(
        "note_bound note={} nullifier={} registry_root={}",
        mastercoin_wire::hex::encode(&note),
        mastercoin_wire::hex::encode(&pkg.nullifier),
        mastercoin_wire::hex::encode(&registry.root())
    ));

    // --- DB-1 probe 1: recipient B, holding the note materials --
    // --- but NO rotation, tries the production exit path. -------
    let db1_pre = build_and_serialize_exit(
        &pkg,
        &b_secret,
        2,
        vault0.cltv_height(),
        &b_spk,
        &b_spk,
    );
    assert!(
        matches!(db1_pre, Err(ExitL1Error::BadHolderKey)),
        "B without rotation must be refused: {db1_pre:?}"
    );
    ev.log(
        "db1_unrotated_recipient_exit=BadHolderKey \
         (vault names original holder A; current note holder B refused)"
            .to_string(),
    );
    // And A before the timelock is refused by the wallet path.
    assert!(matches!(
        build_and_serialize_exit(&pkg, &a_secret, 2, funding_height, &a_spk, &a_spk),
        Err(ExitL1Error::ForceExit(ForceExitError::CltvNotMature))
    ));
    ev.log("pre_cltv_wallet_refusal=CltvNotMature".to_string());

    // --- Circulate: holder-to-holder rotations (operators live) -
    // Each rotation: cooperative IF-branch spend to the rebound
    // vault naming the next holder (CLTV -1,008), confirmed
    // on-chain, then the #494 registry rebind via
    // `plan_note_rotation`. Holders alternate A -> B -> A -> ...,
    // so the note genuinely changes hands every step.
    let mut cur_vault = vault0.clone();
    let mut cur_outpoint = vault_outpoint0;
    let mut cur_wire_outpoint = WireOutPoint {
        txid: funding_tx.txid_bytes(),
        vout: 0,
    };
    let mut cur_holder_is_a = true;
    let mut total_rotation_fees = 0u64;
    for i in 1..=rotations {
        let next_is_a = !cur_holder_is_a;
        let (cur_secret, cur_pk) = if cur_holder_is_a {
            (a_secret, a_pk)
        } else {
            (b_secret, b_pk)
        };
        let next_pk = if next_is_a { a_pk } else { b_pk };
        let new_preimage = sha256(format!("exit-l1 signet rotation {i} preimage").as_bytes());
        let new_vault = cur_vault.rebind(next_pk, sha256(&new_preimage)).unwrap();
        let rot_fee = 2_000u64;
        let (rot_tx, change) = build_rotation_tx(
            &cur_vault,
            &cur_wire_outpoint,
            DENOM,
            &cur_secret,
            &[&op_secrets[0], &op_secrets[1]],
            &new_vault,
            &fee_coin,
            &a_key,
            rot_fee,
        );
        total_rotation_fees += rot_fee;
        let rot_txid_hex = node.broadcast_standard(&rot_tx, "rotation");
        node.mine(1, &a_addr);
        fee_coin = change;
        let new_outpoint = outpoint_from_display_txid(&rot_txid_hex, 0).unwrap();
        let nr = plan_note_rotation(
            &mut registry,
            &ledger,
            &note,
            &(cur_outpoint, cur_vault.clone()),
            new_outpoint,
            next_pk,
            new_preimage,
            &cur_pk,
        )
        .unwrap();
        assert_eq!(nr.rotation.new_vault, new_vault);
        ev.log(format!(
            "rotation {i}/{rotations} txid={rot_txid_hex} height={} holder {}->{} \
             new_cltv={} fee_sats={rot_fee}",
            node.tip(),
            if cur_holder_is_a { "A" } else { "B" },
            if next_is_a { "A" } else { "B" },
            new_vault.cltv_height()
        ));
        pkg = nr.new_exit_package;
        cur_vault = new_vault;
        cur_outpoint = new_outpoint;
        cur_wire_outpoint = WireOutPoint {
            txid: rot_tx.txid_bytes(),
            vout: 0,
        };
        cur_holder_is_a = next_is_a;
    }
    // Final rotation finality (6 confs total) before operator death.
    node.mine(ROTATION_CONFIRMATIONS - 1, &a_addr);
    assert!(rotation_is_final(ROTATION_CONFIRMATIONS));
    ev.log(format!(
        "circulation_done rotations={rotations} final_holder={} final_cltv={} \
         exposure={:?} superseded_vaults={}",
        if cur_holder_is_a { "A" } else { "B" },
        cur_vault.cltv_height(),
        exposure_for(ROTATION_CONFIRMATIONS),
        registry.superseded_bindings().len()
    ));
    let final_is_a = cur_holder_is_a;
    let (final_secret, final_spk, other_secret, other_spk) = if final_is_a {
        (a_secret, a_spk.clone(), b_secret, b_spk.clone())
    } else {
        (b_secret, b_spk.clone(), a_secret, a_spk.clone())
    };

    // --- DB-1 probe 2: the non-current holder vs rotated vault --
    let db1_post = build_and_serialize_exit(
        &pkg,
        &other_secret,
        2,
        cur_vault.cltv_height(),
        &other_spk,
        &other_spk,
    );
    assert!(
        matches!(db1_post, Err(ExitL1Error::BadHolderKey)),
        "non-current holder must be refused: {db1_post:?}"
    );
    ev.log(format!(
        "db1_rotated_noncurrent_exit=BadHolderKey (vault names current holder {})",
        if final_is_a { "A" } else { "B" }
    ));

    // --- Kill the operators: delete keys, scrub memory ----------
    fs::remove_file(&op_key_file).unwrap();
    for s in op_secrets.iter_mut() {
        s.fill(0);
    }
    let _ = op_secrets;
    assert!(!op_key_file.exists());
    ev.log(
        "operators_killed=true operator_key_file_deleted=true \
         (no operator process holds vault keys in production wiring; \
         co-signing material destroyed in-process and on disk)"
            .to_string(),
    );

    // --- Wait out the real (matured) timelock -------------------
    let cltv = cur_vault.cltv_height();
    let wait_start = Instant::now();
    if node.tip() <= cltv {
        node.mine(cltv + 1 - node.tip(), &a_addr);
    }
    assert_eq!(node.tip(), cltv + 1);
    ev.log(format!(
        "timelock_waited tip={} cltv={cltv} secs={:.1}",
        node.tip(),
        wait_start.elapsed().as_secs_f64()
    ));

    // --- Exit alone through the #495 production serializer ------
    let ser =
        build_and_serialize_exit(&pkg, &final_secret, 2, cltv + 1, &final_spk, &final_spk).unwrap();
    assert_eq!(ser.payout_sats + ser.anchor_sats + ser.fee_sats, DENOM);
    let exit_txid_hex = node.broadcast_standard(&ser.tx, "unilateral exit");
    assert_eq!(exit_txid_hex, ser.txid_hex);
    ev.log(format!(
        "exit_mempool_accepted=true exit_txid={} payout_sats={} anchor_sats={} \
         fee_sats={} vsize={} exit_holder={}",
        ser.txid_hex,
        ser.payout_sats,
        ser.anchor_sats,
        ser.fee_sats,
        ser.vsize,
        if final_is_a { "A" } else { "B" }
    ));
    node.mine(1, &a_addr);
    let exit_height = node.tip();
    ev.log(format!("exit_confirmed height={exit_height}"));

    // Independent node-side checks: vault spent, exact payout.
    let final_vault_txid_hex = display_hex(&cur_outpoint.tx_hash);
    let vault_out = node.call("gettxout", &format!(r#"["{final_vault_txid_hex}",0]"#));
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

    // --- Confirmed-exit evidence + one-time import --------------
    node.mine(MIN_CONFS - 1, &a_addr);
    let scan = scan_block_at_height(&chain, exit_height, &registry, MIN_CONFS).unwrap();
    assert_eq!(scan.exits.len(), 1, "scan: {scan:?}");
    let scanned = scan.exits[0].clone();
    assert_eq!(scanned.txid_hex(), ser.txid_hex);
    ev.log(format!(
        "evidence_produced block={} height={} txid={} confs={}",
        scanned.block_hash_hex(),
        scanned.block_height,
        scanned.txid_hex(),
        scanned.confirmations_at_scan
    ));
    let mut ledger = ExitLedger::new();
    assert_eq!(
        import_scanned_exit(&mut ledger, &registry, &chain, &scanned, MIN_CONFS),
        Ok(true)
    );
    assert!(ledger.is_note_spent(&note));
    assert!(ledger.is_nullifier_spent(&pkg.nullifier));
    assert_eq!(
        import_scanned_exit(&mut ledger, &registry, &chain, &scanned, MIN_CONFS),
        Err(ExitL1Error::ForceExit(ForceExitError::DoubleClaim))
    );
    ev.log("import=ok note_spent=true double_import=DoubleClaim".to_string());

    // --- Reconcile in vs out --------------------------------------
    ev.log(format!(
        "reconcile in_sats={DENOM} out_payout={} out_anchor={} exit_fee={} \
         sum_out={} external_fees_funding={funding_fee} external_fees_rotations={total_rotation_fees}",
        ser.payout_sats,
        ser.anchor_sats,
        ser.fee_sats,
        ser.payout_sats + ser.anchor_sats + ser.fee_sats
    ));
    ev.log(format!(
        "DONE total_secs={:.1} chain=signet rotations={rotations}",
        t0.elapsed().as_secs_f64()
    ));
    ev.flush();
}

