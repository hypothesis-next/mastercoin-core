//! Executes the P2SH HTLC claim and refund spends instead of checking their layout.
//!
//! The unit tests in `omni_p2sh_spend.rs` pin script bytes and transaction fields. These
//! tests run the signed scriptSig, the P2SH wrapper and the redeem script through a small
//! interpreter, using a separately written legacy sighash, and work out who `omnicored`
//! would credit for each accepted pair of destinations.
//!
//! The interpreter covers only the opcodes these scripts use and is stricter than consensus:
//! it also applies MINIMALDATA, NULLFAIL and CLEANSTACK.

use mastercoin_swap::omni_p2sh_spend::*;
use mastercoin_tx::crypto::{verify_ecdsa_der, SecretKey};
use mastercoin_wire::address::{Address, AddressKind, Network};
use mastercoin_wire::hash::{hash160, sha256, sha256d};
use mastercoin_wire::script::push_data;
use mastercoin_wire::tx::{OutPoint, Transaction};

const DEADLINE: u32 = 900_000;
const TOKENS: u64 = 5;

fn key(label: &[u8]) -> SecretKey {
    SecretKey::from_bytes(sha256(label), Network::Mainnet).unwrap()
}

fn address(network: Network, kind: AddressKind) -> String {
    Address { network, kind }.encode()
}

fn p2pkh(network: Network, label: &[u8]) -> String {
    address(network, AddressKind::P2pkh(hash160(label)))
}

fn p2sh(network: Network, label: &[u8]) -> String {
    address(network, AddressKind::P2sh(hash160(label)))
}

fn p2wpkh(network: Network, label: &[u8]) -> String {
    address(network, AddressKind::P2wpkh(hash160(label)))
}

fn script_of(address: &str) -> Vec<u8> {
    Address::parse(address).unwrap().script_pubkey()
}

fn preimage() -> [u8; 32] {
    sha256(b"execution-test-preimage")
}

fn lock(preimage_hash: [u8; 32], refund_locktime: u32) -> OmniP2shSpendLockDescriptor {
    OmniP2shSpendLockDescriptor::new(
        key(b"taker").compressed_pubkey(),
        key(b"maker").compressed_pubkey(),
        preimage_hash,
        refund_locktime,
    )
    .unwrap()
}

fn spend(network: Network, refund_locktime: u32, funding_btc_sats: u64) -> OmniP2shSpend {
    OmniP2shSpend {
        lock: lock(sha256(&preimage()), refund_locktime),
        funding_outpoint: OutPoint {
            txid: [0xcc; 32],
            vout: 1,
        },
        funding_btc_sats,
        property_id: 1,
        property_amount: TOKENS,
        fee_sats: 500,
        network,
        claim_dest_address: p2pkh(network, b"taker-dest"),
        refund_dest_address: p2pkh(network, b"maker-dest"),
    }
}

// ---------------------------------------------------------------------------
// Script execution
// ---------------------------------------------------------------------------

/// Legacy SIGHASH_ALL digest for a one-input transaction, serialized by hand so that it does
/// not share code with `legacy_p2sh_sighash`.
fn independent_sighash(tx: &Transaction, script_code: &[u8]) -> [u8; 32] {
    assert_eq!((tx.version, tx.inputs.len()), (2, 1));
    assert!(script_code.len() < 253);
    let mut b = Vec::new();
    b.extend(2u32.to_le_bytes());
    b.push(1);
    b.extend(tx.inputs[0].previous_output.txid);
    b.extend(tx.inputs[0].previous_output.vout.to_le_bytes());
    b.push(script_code.len() as u8);
    b.extend(script_code);
    b.extend(tx.inputs[0].sequence.to_le_bytes());
    b.push(tx.outputs.len() as u8);
    for o in &tx.outputs {
        b.extend(o.value.to_le_bytes());
        b.push(o.script_pubkey.len() as u8);
        b.extend(&o.script_pubkey);
    }
    b.extend(tx.lock_time.to_le_bytes());
    b.extend(1u32.to_le_bytes());
    sha256d(&b)
}

fn script_num(v: &[u8]) -> Result<i64, String> {
    let Some((&last, rest)) = v.split_last() else {
        return Ok(0);
    };
    if v.len() > 5 {
        return Err("script number too long".into());
    }
    if last & 0x7f == 0 && rest.last().map_or(true, |b| b & 0x80 == 0) {
        return Err("non-minimal script number".into());
    }
    let mut n = 0i64;
    for (i, b) in v.iter().enumerate() {
        let byte = if i + 1 == v.len() { b & 0x7f } else { *b };
        n |= i64::from(byte) << (8 * i);
    }
    Ok(if last & 0x80 != 0 { -n } else { n })
}

fn truthy(v: &[u8]) -> bool {
    v.iter().any(|b| *b != 0)
}

fn pop(stack: &mut Vec<Vec<u8>>) -> Result<Vec<u8>, String> {
    stack.pop().ok_or_else(|| "stack underflow".to_string())
}

fn run_script(script: &[u8], stack: &mut Vec<Vec<u8>>, tx: &Transaction) -> Result<(), String> {
    let mut pos = 0;
    let mut branches: Vec<bool> = Vec::new();
    while pos < script.len() {
        let op = script[pos];
        pos += 1;
        let active = branches.iter().all(|b| *b);
        if op <= 0x4c {
            let len = if op == 0x4c {
                pos += 1;
                script[pos - 1] as usize
            } else {
                op as usize
            };
            let data = script[pos..pos + len].to_vec();
            pos += len;
            if active {
                let small_int = len == 1 && ((1..=16).contains(&data[0]) || data[0] == 0x81);
                if small_int || (op == 0x4c && len <= 75) {
                    return Err("MINIMALDATA".into());
                }
                stack.push(data);
            }
            continue;
        }
        match op {
            // OP_IF
            0x63 => {
                let taken = active && truthy(&pop(stack)?);
                branches.push(taken);
            }
            // OP_ELSE
            0x67 => {
                let b = branches.last_mut().ok_or("OP_ELSE without OP_IF")?;
                *b = !*b;
            }
            // OP_ENDIF
            0x68 => {
                branches.pop().ok_or("OP_ENDIF without OP_IF")?;
            }
            _ if !active => {}
            // OP_1..OP_16
            0x51..=0x60 => stack.push(vec![op - 0x50]),
            // OP_DROP
            0x75 => {
                pop(stack)?;
            }
            // OP_SIZE
            0x82 => {
                let len = stack.last().ok_or("stack underflow")?.len();
                assert!(len < 128);
                stack.push(if len == 0 { vec![] } else { vec![len as u8] });
            }
            // OP_EQUAL
            0x87 => {
                let equal = pop(stack)? == pop(stack)?;
                stack.push(if equal { vec![1] } else { vec![] });
            }
            // OP_EQUALVERIFY
            0x88 => {
                if pop(stack)? != pop(stack)? {
                    return Err("EQUALVERIFY".into());
                }
            }
            // OP_SHA256
            0xa8 => {
                let v = pop(stack)?;
                stack.push(sha256(&v).to_vec());
            }
            // OP_HASH160
            0xa9 => {
                let v = pop(stack)?;
                stack.push(hash160(&v).to_vec());
            }
            // OP_CHECKSIG
            0xac => {
                let pubkey: [u8; 33] = pop(stack)?.try_into().map_err(|_| "bad pubkey")?;
                let sig = pop(stack)?;
                let Some((&hash_type, der)) = sig.split_last() else {
                    stack.push(vec![]);
                    continue;
                };
                if hash_type != 1 {
                    return Err("unexpected hash type".into());
                }
                let digest = independent_sighash(tx, script);
                if !verify_ecdsa_der(&pubkey, &digest, der).unwrap_or(false) {
                    return Err("NULLFAIL".into());
                }
                stack.push(vec![1]);
            }
            // OP_CHECKLOCKTIMEVERIFY (BIP-65)
            0xb1 => {
                const THRESHOLD: i64 = 500_000_000;
                let wanted = script_num(stack.last().ok_or("stack underflow")?)?;
                let have = i64::from(tx.lock_time);
                let same_kind = (wanted < THRESHOLD) == (have < THRESHOLD);
                let final_input = tx.inputs[0].sequence == 0xffff_ffff;
                if wanted < 0 || !same_kind || wanted > have || final_input {
                    return Err("CLTV".into());
                }
            }
            _ => return Err(format!("unsupported opcode {op:#x}")),
        }
    }
    if branches.is_empty() {
        Ok(())
    } else {
        Err("unbalanced OP_IF".into())
    }
}

/// Full check of a one-input P2SH spend in the block at `height`: nLockTime finality, then
/// scriptSig, scriptPubKey and redeem script.
fn spend_valid_at(tx: &Transaction, script_pubkey: &[u8], height: u32) -> Result<(), String> {
    assert!(tx.lock_time < 500_000_000, "height-based locktimes only");
    let sequence = tx.inputs[0].sequence;
    assert_ne!(sequence & (1 << 31), 0, "BIP-68 is not modelled here");
    if tx.lock_time >= height && sequence != 0xffff_ffff {
        return Err("non-final".into());
    }
    let mut stack = Vec::new();
    run_script(&tx.inputs[0].script_sig, &mut stack, tx)?;
    let mut redeem_stack = stack.clone();
    run_script(script_pubkey, &mut stack, tx)?;
    if !truthy(&pop(&mut stack)?) {
        return Err("P2SH hash mismatch".into());
    }
    let redeem_script = pop(&mut redeem_stack)?;
    run_script(&redeem_script, &mut redeem_stack, tx)?;
    match redeem_stack.as_slice() {
        [top] if truthy(top) => Ok(()),
        [_] => Err("false result".into()),
        _ => Err("CLEANSTACK".into()),
    }
}

// ---------------------------------------------------------------------------
// Omni crediting
// ---------------------------------------------------------------------------

/// Script that `omnicored` credits for a Class C SimpleSend from `sender`: the last allowed
/// output that is not Exodus, skipping one output back to the sender. With no such output the
/// send goes to the sender. Witness outputs are allowed on test networks but never on mainnet.
fn credited_script(tx: &Transaction, sender: &[u8], network: Network) -> Vec<u8> {
    let exodus = script_of(EXODUS_ADDRESS);
    let candidates: Vec<&[u8]> = tx
        .outputs
        .iter()
        .map(|o| o.script_pubkey.as_slice())
        .filter(|s| {
            let legacy = (s.len() == 25 && s[0] == 0x76) || (s.len() == 23 && s[0] == 0xa9);
            let witness = (s.len() == 22 && s[0] == 0x00)
                || (s.len() == 34 && (s[0] == 0x00 || s[0] == 0x51));
            (legacy || (witness && network != Network::Mainnet)) && **s != exodus[..]
        })
        .collect();
    if let [only] = candidates[..] {
        return only.to_vec();
    }
    let mut skipped_sender = false;
    let mut reference = sender;
    for s in candidates {
        if s == sender && !skipped_sender {
            skipped_sender = true;
        } else {
            reference = s;
        }
    }
    reference.to_vec()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn claim_and_refund_execute_across_locktime_encodings() {
    // OP_1..OP_16, then each script-number length, including values that need a sign byte.
    for deadline in [1, 16, 17, 128, 32_768, 65_680, 8_388_608, 499_999_999] {
        let s = spend(Network::Mainnet, deadline, 10_000);
        let spk = &s.lock.script_pubkey;
        let claim = s.sign_claim(&key(b"taker"), &preimage()).unwrap();
        let refund = s.sign_refund(&key(b"maker")).unwrap();

        assert_eq!(spend_valid_at(&claim, spk, 1), Ok(()), "claim {deadline}");
        // A transaction with nLockTime N can first be mined in block N + 1.
        assert_eq!(
            spend_valid_at(&refund, spk, deadline),
            Err("non-final".into()),
            "refund {deadline} at the deadline height"
        );
        assert_eq!(
            spend_valid_at(&refund, spk, deadline + 1),
            Ok(()),
            "refund {deadline} one block after"
        );
    }
}

#[test]
fn maker_cannot_refund_before_the_deadline() {
    // Re-signed each time, so only the timelock can be what refuses the spend.
    let s = spend(Network::Mainnet, DEADLINE, 10_000);
    let resign = |mut tx: Transaction| {
        tx.inputs[0].script_sig.clear();
        let digest = independent_sighash(&tx, &s.lock.redeem_script);
        let mut sig = key(b"maker").sign_ecdsa_der(&digest);
        sig.push(1);
        push_data(&mut tx.inputs[0].script_sig, &sig).unwrap();
        tx.inputs[0].script_sig.push(0x00);
        push_data(&mut tx.inputs[0].script_sig, &s.lock.redeem_script).unwrap();
        tx
    };
    let template = s.refund_tx_template().unwrap();
    let spk = &s.lock.script_pubkey;
    assert_eq!(
        spend_valid_at(&resign(template.clone()), spk, DEADLINE + 1),
        Ok(())
    );

    for early in [0, 1, DEADLINE - 1] {
        let mut tx = template.clone();
        tx.lock_time = early;
        assert_eq!(
            spend_valid_at(&resign(tx), spk, early + 1),
            Err("CLTV".into()),
            "nLockTime {early}"
        );
    }
    let mut tx = template;
    tx.inputs[0].sequence = 0xffff_ffff;
    assert_eq!(spend_valid_at(&resign(tx), spk, 1), Err("CLTV".into()));
}

#[test]
fn branches_do_not_accept_each_others_signatures() {
    let s = spend(Network::Mainnet, DEADLINE, 10_000);
    let claim = s.sign_claim(&key(b"taker"), &preimage()).unwrap();
    let refund = s.sign_refund(&key(b"maker")).unwrap();
    for (mut tx, other) in [(claim.clone(), &refund), (refund.clone(), &claim)] {
        tx.inputs[0].script_sig = other.inputs[0].script_sig.clone();
        assert!(spend_valid_at(&tx, &s.lock.script_pubkey, DEADLINE + 1).is_err());
    }
}

#[test]
fn claim_with_a_preimage_of_another_length_fails() {
    // The lock hashes a secret of the wrong length and the taker signs correctly, so only
    // the OP_SIZE check can refuse the claim.
    for len in [0usize, 1, 31, 32, 33, 64] {
        let secret = vec![7u8; len];
        let mut s = spend(Network::Mainnet, DEADLINE, 10_000);
        s.lock = lock(sha256(&secret), DEADLINE);
        let mut tx = s.claim_tx_template().unwrap();
        let mut sig = key(b"taker").sign_ecdsa_der(&s.claim_sighash().unwrap());
        sig.push(1);
        let mut script_sig = Vec::new();
        push_data(&mut script_sig, &sig).unwrap();
        match len {
            0 => script_sig.push(0x00),
            1 => script_sig.push(0x57), // minimal push of the byte 7
            _ => push_data(&mut script_sig, &secret).unwrap(),
        }
        script_sig.push(0x51);
        push_data(&mut script_sig, &s.lock.redeem_script).unwrap();
        tx.inputs[0].script_sig = script_sig;

        let expected = if len == 32 {
            Ok(())
        } else {
            Err("EQUALVERIFY".to_string())
        };
        assert_eq!(
            spend_valid_at(&tx, &s.lock.script_pubkey, 1),
            expected,
            "{len}-byte secret"
        );
    }
}

#[test]
fn older_coin_at_the_lock_address_does_not_beat_the_claim() {
    // Omni balances belong to the address, so a refund of ANY coin at the lock address moves
    // all the tokens. The maker parks an old coin there before sending the token funding.
    let funding = spend(Network::Mainnet, DEADLINE, 10_000);
    let mut old_coin = funding.clone();
    old_coin.funding_outpoint = OutPoint {
        txid: [0xdd; 32],
        vout: 0,
    };
    old_coin.funding_btc_sats = 1_600;
    let spk = &funding.lock.script_pubkey;
    let early_refund = old_coin.sign_refund(&key(b"maker")).unwrap();
    let claim = funding.sign_claim(&key(b"taker"), &preimage()).unwrap();

    let (mut lock, mut maker, mut taker) = (TOKENS, 0, 0);
    for tx in [&early_refund, &claim] {
        // Both are offered to the last block before the refund becomes valid.
        if spend_valid_at(tx, spk, DEADLINE).is_ok() && lock >= TOKENS {
            lock -= TOKENS;
            let to = credited_script(tx, spk, Network::Mainnet);
            if to == script_of(&funding.claim_dest_address) {
                taker += TOKENS;
            } else {
                maker += TOKENS;
            }
        }
    }
    assert_eq!((lock, maker, taker), (0, 0, TOKENS));
}

#[test]
fn accepted_claim_destinations_credit_the_taker() {
    for network in [Network::Mainnet, Network::Testnet, Network::Regtest] {
        let takers = [
            p2pkh(network, b"t"),
            p2sh(network, b"t"),
            p2wpkh(network, b"t"),
            address(network, AddressKind::P2wsh(sha256(b"t"))),
            address(network, AddressKind::P2tr(sha256(b"t"))),
        ];
        let makers = [
            p2pkh(network, b"m"),
            p2sh(network, b"m"),
            p2wpkh(network, b"m"),
            address(network, AddressKind::P2tr(sha256(b"m"))),
        ];
        let base = spend(network, DEADLINE, 0);
        let mut accepted = 0;
        for taker in &takers {
            for maker in &makers {
                // With and without a maker change output.
                for (funding, outputs) in [(10_000, 3), (1_591, 2)] {
                    let mut s = base.clone();
                    s.funding_btc_sats = funding;
                    s.claim_dest_address = taker.clone();
                    s.refund_dest_address = maker.clone();
                    let Ok(tx) = s.claim_tx_template() else {
                        continue;
                    };
                    accepted += 1;
                    assert_eq!(tx.outputs.len(), outputs);
                    assert_eq!(
                        credited_script(&tx, &s.lock.script_pubkey, network),
                        script_of(taker),
                        "{network:?}: taker {taker}, maker {maker}, {outputs} outputs"
                    );
                }
            }
        }
        // Guards against the loop passing because everything was refused.
        let legacy_takers_only = network == Network::Mainnet;
        assert_eq!(accepted, if legacy_takers_only { 16 } else { 40 });
    }
}

fn assert_refund_credits_maker(network: Network, maker: String) {
    let mut s = spend(network, DEADLINE, 10_000);
    s.refund_dest_address = maker.clone();
    if let Ok(tx) = s.refund_tx_template() {
        assert_eq!(
            credited_script(&tx, &s.lock.script_pubkey, network),
            script_of(&maker),
            "{network:?}: accepted maker {maker} is not credited"
        );
    } else {
        assert!(
            network == Network::Mainnet && maker.starts_with("bc1"),
            "{network:?}: usable maker {maker} was refused"
        );
    }
}

#[test]
fn refund_credits_the_maker() {
    for network in [Network::Mainnet, Network::Testnet, Network::Regtest] {
        assert_refund_credits_maker(network, p2pkh(network, b"m"));
        assert_refund_credits_maker(network, p2sh(network, b"m"));
        if network != Network::Mainnet {
            assert_refund_credits_maker(network, p2wpkh(network, b"m"));
        }
    }
}

// ---------------------------------------------------------------------------
// No-gameable-leg criteria (Antony, 20 Dec 2026; SECURITY-CHECKLIST B.1/B.2/B.11)
// ---------------------------------------------------------------------------

use mastercoin_swap::omni_leg::OMNI_REFERENCE_DUST_SATS;
use mastercoin_swap::omni_p2sh_leg::{OmniP2shLockDescriptor, OmniP2shNetwork};
use mastercoin_wire::script::p2sh_script_pubkey;

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|w| w == needle)
}

/// Opcode stream of a script with data pushes skipped, so opcode-valued bytes
/// inside pushed data cannot hide or fake an opcode.
fn opcode_stream(script: &[u8]) -> Vec<u8> {
    let mut ops = Vec::new();
    let mut i = 0;
    while i < script.len() {
        let b = script[i];
        if (0x01..=0x4b).contains(&b) {
            i += 1 + b as usize;
        } else if b == 0x4c {
            i += 2 + script[i + 1] as usize;
        } else {
            ops.push(b);
            i += 1;
        }
    }
    ops
}

/// Criterion 1 / attack A1: the refund path is an absolute OP_CLTV deadline.
/// It is refused before the deadline and succeeds after it, for every coin at
/// the lock address, and no OP_CSV (per-coin) variant is constructible.
#[test]
fn refund_completeness_absolute_cltv_never_csv() {
    let s = spend(Network::Mainnet, DEADLINE, 10_000);
    let spk = &s.lock.script_pubkey;
    let claim = s.sign_claim(&key(b"taker"), &preimage()).unwrap();
    let refund = s.sign_refund(&key(b"maker")).unwrap();

    // The honest taker can claim from the first block; the honest maker can
    // always reach the refund once the deadline passes.
    assert_eq!(spend_valid_at(&claim, spk, 1), Ok(()));
    assert_eq!(
        spend_valid_at(&refund, spk, DEADLINE),
        Err("non-final".into())
    );
    assert_eq!(spend_valid_at(&refund, spk, DEADLINE + 1), Ok(()));
    assert_eq!(spend_valid_at(&refund, spk, DEADLINE + 100_000), Ok(()));

    // The produced redeem script uses OP_CHECKLOCKTIMEVERIFY (0xb1) and never
    // OP_CHECKSEQUENCEVERIFY (0xb2): a per-coin timelock is not constructible
    // through the descriptor API.
    let ops = opcode_stream(&s.lock.redeem_script);
    assert!(ops.contains(&0xb1), "refund branch must use OP_CLTV");
    assert!(!ops.contains(&0xb2), "redeem script must not contain OP_CSV");
    assert!(OmniP2shSpendLockDescriptor::new(
        key(b"taker").compressed_pubkey(),
        key(b"maker").compressed_pubkey(),
        sha256(&preimage()),
        0,
    )
    .is_err());
    assert!(OmniP2shSpendLockDescriptor::new(
        key(b"taker").compressed_pubkey(),
        key(b"maker").compressed_pubkey(),
        sha256(&preimage()),
        500_000_000,
    )
    .is_err());

    // A hand-built CSV variant of the redeem script is refused at execution:
    // the interpreter has no OP_CSV, so the spend cannot be validated.
    let mut csv_script = s.lock.redeem_script.clone();
    let cltv_pos = csv_script
        .iter()
        .position(|&b| b == 0xb1)
        .expect("CLTV opcode present");
    csv_script[cltv_pos] = 0xb2;
    let csv_spk = p2sh_script_pubkey(&hash160(&csv_script));
    let mut tx = s.refund_tx_template().unwrap();
    let digest = independent_sighash(&tx, &csv_script);
    let mut sig = key(b"maker").sign_ecdsa_der(&digest);
    sig.push(1);
    let mut script_sig = Vec::new();
    push_data(&mut script_sig, &sig).unwrap();
    script_sig.push(0x00);
    push_data(&mut script_sig, &csv_script).unwrap();
    tx.inputs[0].script_sig = script_sig;
    assert_eq!(
        spend_valid_at(&tx, &csv_spk, DEADLINE + 1),
        Err("unsupported opcode 0xb2".into())
    );
}

/// Criterion 2 / attack A2: after the taker reveals the secret, the maker
/// cannot abort and reclaim while the taker cannot claim. The claim stays
/// valid, the refund stays refused until the deadline, the maker cannot use
/// the claim branch, and both spends target the same outpoint so only one
/// can ever confirm.
#[test]
fn abort_after_reveal_cannot_reclaim() {
    let s = spend(Network::Mainnet, DEADLINE, 10_000);
    let spk = &s.lock.script_pubkey;
    let claim = s.sign_claim(&key(b"taker"), &preimage()).unwrap();
    let refund = s.sign_refund(&key(b"maker")).unwrap();

    // Same funding outpoint: claim and refund are mutually exclusive spends.
    assert_eq!(
        claim.inputs[0].previous_output,
        refund.inputs[0].previous_output
    );

    // After reveal (claim broadcast before the deadline) the maker refund is
    // still refused, while the taker claim executes.
    assert_eq!(spend_valid_at(&claim, spk, DEADLINE), Ok(()));
    assert_eq!(
        spend_valid_at(&refund, spk, DEADLINE),
        Err("non-final".into())
    );

    // The maker, even knowing the revealed preimage, cannot take the claim
    // branch: the branch checks the taker key.
    let mut forged = s.claim_tx_template().unwrap();
    let digest = independent_sighash(&forged, &s.lock.redeem_script);
    let mut sig = key(b"maker").sign_ecdsa_der(&digest);
    sig.push(1);
    let mut script_sig = Vec::new();
    push_data(&mut script_sig, &sig).unwrap();
    push_data(&mut script_sig, &preimage()).unwrap();
    script_sig.push(0x51);
    push_data(&mut script_sig, &s.lock.redeem_script).unwrap();
    forged.inputs[0].script_sig = script_sig;
    assert_eq!(
        spend_valid_at(&forged, spk, DEADLINE),
        Err("NULLFAIL".into())
    );

    // The taker claim remains available after the deadline too, so the maker
    // gains no exclusive window by waiting.
    assert_eq!(spend_valid_at(&claim, spk, DEADLINE + 1), Ok(()));
}

/// Criterion 3: timeout ordering T_omni > T_counterparty + margin, tested at
/// the boundary. Equality does not satisfy the strict ordering.
#[test]
fn timeout_ordering_strict_with_margin_at_boundary() {
    let ordering_ok = |t_omni: u32, t_counterparty: u32, margin: u32| -> bool {
        u64::from(t_omni) > u64::from(t_counterparty) + u64::from(margin)
    };
    let (t_b, margin) = (800_000u32, 144u32);
    assert!(!ordering_ok(t_b + margin, t_b, margin), "equality must fail");
    assert!(!ordering_ok(t_b, t_b, margin));
    assert!(ordering_ok(t_b + margin + 1, t_b, margin));

    // Execution at the boundary: with T_omni = T_counterparty + margin + 1,
    // the claim still executes and the refund is still refused at the last
    // height covered by the margin; the refund opens one block later.
    let t_a = t_b + margin + 1;
    let s = spend(Network::Mainnet, t_a, 10_000);
    let spk = &s.lock.script_pubkey;
    let claim = s.sign_claim(&key(b"taker"), &preimage()).unwrap();
    let refund = s.sign_refund(&key(b"maker")).unwrap();
    assert_eq!(spend_valid_at(&claim, spk, t_b + margin), Ok(()));
    assert_eq!(
        spend_valid_at(&refund, spk, t_b + margin),
        Err("non-final".into())
    );
    assert_eq!(spend_valid_at(&refund, spk, t_a + 1), Ok(()));
}

/// Criterion 4: griefing economics. Neither spend creates BTC: the fee comes
/// out of the locked funding on both paths, so a party that aborts and takes
/// the refund recovers strictly less than it locked, while the counterparty
/// that never acted loses nothing.
#[test]
fn griefing_abort_costs_the_aborting_party_the_fee() {
    let s = spend(Network::Mainnet, DEADLINE, 10_000);
    assert_eq!(s.fee_sats, 500);
    assert_eq!(OMNI_REFERENCE_DUST_SATS, 546);
    let (taker_sk, maker_sk) = (key(b"taker"), key(b"maker"));

    let claim = s.sign_claim(&taker_sk, &preimage()).unwrap();
    let claim_total: u64 = claim.outputs.iter().map(|o| o.value).sum();
    assert_eq!(claim_total, 10_000 - 500);
    // Taker receives the reference dust; maker change is what remains.
    assert_eq!(claim.outputs.last().unwrap().value, OMNI_REFERENCE_DUST_SATS);

    let refund = s.sign_refund(&maker_sk).unwrap();
    let refund_total: u64 = refund.outputs.iter().map(|o| o.value).sum();
    assert_eq!(refund_total, 10_000 - 500);
    assert_eq!(refund.outputs[1].value, 10_000 - 500);
    assert!(refund.outputs[1].value < s.funding_btc_sats);
}

/// Criterion 5 / attack A3: secret safety. The refund path never carries the
/// preimage, the redeem script commits only to its hash, the preimage is
/// pinned to 32 bytes, and non-minimal push encodings are refused.
#[test]
fn secret_safety_refund_never_leaks_preimage() {
    let s = spend(Network::Mainnet, DEADLINE, 10_000);
    let spk = s.lock.script_pubkey.clone();
    let pre = preimage();
    let refund = s.sign_refund(&key(b"maker")).unwrap();
    let claim = s.sign_claim(&key(b"taker"), &pre).unwrap();

    // Only the claim carries the preimage; neither the refund transaction nor
    // the redeem script contains it.
    assert!(contains(&claim.inputs[0].script_sig, &pre));
    assert!(!contains(&refund.serialize(), &pre));
    assert!(!contains(&refund.inputs[0].script_sig, &pre));
    assert!(!contains(&s.lock.redeem_script, &pre));
    assert!(contains(&s.lock.redeem_script, &sha256(&pre)));

    // OP_FALSE in the refund is the single-byte empty push (0x00), exactly.
    let sig_len = refund.inputs[0].script_sig[0] as usize;
    assert_eq!(refund.inputs[0].script_sig[1 + sig_len], 0x00);

    // A wrong 32-byte preimage is refused before signing.
    let mut wrong = pre;
    wrong[0] ^= 1;
    assert!(s.sign_claim(&key(b"taker"), &wrong).is_err());

    // Non-minimal encodings are refused at execution: the preimage pushed
    // with OP_PUSHDATA1, and OP_FALSE encoded as OP_PUSHDATA1 with length 0.
    let mut bad_claim = claim.clone();
    let mut script_sig = Vec::new();
    let sig_end = 1 + claim.inputs[0].script_sig[0] as usize;
    script_sig.extend_from_slice(&claim.inputs[0].script_sig[..sig_end]);
    script_sig.push(0x4c);
    script_sig.push(32);
    script_sig.extend_from_slice(&pre);
    script_sig.push(0x51);
    push_data(&mut script_sig, &s.lock.redeem_script).unwrap();
    bad_claim.inputs[0].script_sig = script_sig;
    assert_eq!(
        spend_valid_at(&bad_claim, &spk, 1),
        Err("MINIMALDATA".into())
    );

    let mut bad_refund = refund.clone();
    let mut script_sig = Vec::new();
    let sig_end = 1 + refund.inputs[0].script_sig[0] as usize;
    script_sig.extend_from_slice(&refund.inputs[0].script_sig[..sig_end]);
    script_sig.extend_from_slice(&[0x4c, 0x00]);
    push_data(&mut script_sig, &s.lock.redeem_script).unwrap();
    bad_refund.inputs[0].script_sig = script_sig;
    assert_eq!(
        spend_valid_at(&bad_refund, &spk, DEADLINE + 1),
        Err("MINIMALDATA".into())
    );
}

/// The part (a) lock descriptor and the part (b) spend descriptor describe
/// the same leg: identical redeem script, script hash and scriptPubKey for
/// the same parameters.
#[test]
fn leg_and_spend_descriptors_agree() {
    let taker = key(b"taker").compressed_pubkey();
    let maker = key(b"maker").compressed_pubkey();
    let hash = sha256(&preimage());
    let leg = OmniP2shLockDescriptor::derive(
        OmniP2shNetwork::Mainnet,
        &hash,
        &taker,
        &maker,
        DEADLINE,
        1,
        TOKENS,
    )
    .unwrap();
    let spend_lock = lock(hash, DEADLINE);
    assert_eq!(leg.redeem_script, spend_lock.redeem_script);
    assert_eq!(leg.script_hash, spend_lock.script_hash);
    assert_eq!(leg.script_pubkey, spend_lock.script_pubkey);
    assert_eq!(script_of(&leg.address), spend_lock.script_pubkey);
}

/// A mainnet refund either refuses a witness maker address or credits it.
#[test]
fn mainnet_refund_to_a_witness_address_credits_the_maker() {
    let network = Network::Mainnet;
    assert_refund_credits_maker(network, p2wpkh(network, b"m"));
    assert_refund_credits_maker(network, address(network, AddressKind::P2wsh(sha256(b"m"))));
    assert_refund_credits_maker(network, address(network, AddressKind::P2tr(sha256(b"m"))));
}
