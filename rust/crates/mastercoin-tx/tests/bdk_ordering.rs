//! Regression test: BDK `TxOrdering::Custom` yields the spec A,A§3.4
//! Class C output layout.
//!
//! Context: `doc/mastercoin/BDK-INTEGRATION.md` (PR #329) documents building
//! Class C Mastercoin transactions with `bdk_wallet` using
//! `TxOrdering::Custom` (snippet from bitcoindevkit/bdk discussion #2495).
//! Spec A,A§3.4: the token recipient must be the highest-vout spendable
//! non-OP_RETURN output; change must be strictly lower.
//!
//! Why this test does NOT pull in `bdk_wallet` (job fallback step 2):
//! the Rust workspace's foundational crates (`mastercoin-wire`,
//! `mastercoin-tx`) are zero-dependency by policy — `mastercoin-tx` depends
//! only on `mastercoin-wire`, and neither depends on the `bitcoin` or
//! `bdk_wallet` crates. Adding `bdk_wallet` here would break that policy
//! (and drag a large dependency tree into an offline signing crate).
//! Instead this test exercises the *same sort closure* the BDK snippet
//! installs, applied to a hand-built `mastercoin_wire::Transaction` whose
//! outputs start in the wrong order. The ordering rule itself is the
//! contract under test; it is also the exact layout `mastercoin-tx`'s own
//! builder produces (OP_RETURN -> change -> recipient reference last, see
//! `builder.rs`).

use mastercoin_wire::script::{
    is_unspendable, omni_class_c_script, p2wpkh_script_pubkey,
};
use mastercoin_wire::tx::TxOut;

/// Output classes for the Class C ordering closure, in sort order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum OutputClass {
    /// OP_RETURN payload output: unspendable, always first (vout 0).
    OpReturn = 0,
    /// Wallet change: spendable, strictly below the recipient.
    Change = 1,
    /// Token recipient reference output: highest spendable vout.
    Recipient = 2,
}

/// The sort closure documented for `TxOrdering::Custom` in the BDK snippet.
///
/// Primary key: output class (OP_RETURN < change < recipient).
/// Tie-breaks, in order:
/// 1. scriptPubKey bytes — when two spendable outputs share a class, the
///    lexicographically smaller script sorts first;
/// 2. value — when the scripts also tie (e.g. change sent back to an
///    address that is also the recipient address, so change and recipient
///    carry the *same* scriptPubKey), the larger output is change and the
///    dust-valued reference output is the recipient, so value sorts
///    descending within an otherwise exact tie, keeping the
///    dust-valued recipient last.
fn class_c_ordering(
    out: &TxOut,
    recipient_script: &[u8],
    recipient_value: u64,
) -> (OutputClass, Vec<u8>, std::cmp::Reverse<u64>) {
    let class = if is_unspendable(&out.script_pubkey) {
        OutputClass::OpReturn
    } else if out.script_pubkey == recipient_script && out.value == recipient_value {
        OutputClass::Recipient
    } else {
        OutputClass::Change
    };
    (
        class,
        out.script_pubkey.clone(),
        std::cmp::Reverse(out.value),
    )
}

fn sort_class_c(outputs: &mut [TxOut], recipient_script: &[u8], recipient_value: u64) {
    outputs.sort_by(|a, b| {
        class_c_ordering(a, recipient_script, recipient_value)
            .cmp(&class_c_ordering(b, recipient_script, recipient_value))
    });
}

fn recipient_hash() -> [u8; 20] {
    [0x11; 20]
}

fn change_hash() -> [u8; 20] {
    [0x22; 20]
}

/// Omni dust-sized reference value carried by the recipient output.
const RECIPIENT_VALUE: u64 = 546;

#[test]
fn custom_ordering_places_recipient_highest_spendable() {
    let recipient_script = p2wpkh_script_pubkey(&recipient_hash());
    let change_script = p2wpkh_script_pubkey(&change_hash());
    let payload = omni_class_c_script(b"\x00\x00\x00\x32\x00\x00\x00\x01", true)
        .expect("class C payload script");

    // Deliberately wrong input order: recipient, change, OP_RETURN —
    // the order a naive TxBuilder (recipients first, change appended,
    // data last) would produce without a custom ordering.
    let mut outputs = vec![
        TxOut {
            value: RECIPIENT_VALUE,
            script_pubkey: recipient_script.clone(),
        },
        TxOut {
            value: 12_000,
            script_pubkey: change_script.clone(),
        },
        TxOut {
            value: 0,
            script_pubkey: payload,
        },
    ];

    sort_class_c(&mut outputs, &recipient_script, RECIPIENT_VALUE);

    // OP_RETURN present and first.
    assert!(is_unspendable(&outputs[0].script_pubkey));
    assert_eq!(outputs[0].value, 0);
    // Recipient is the highest-vout spendable non-OP_RETURN output.
    let spendable: Vec<&TxOut> = outputs
        .iter()
        .filter(|o| !is_unspendable(&o.script_pubkey))
        .collect();
    let highest_spendable = spendable.last().expect("a spendable output");
    assert_eq!(highest_spendable.script_pubkey, recipient_script);
    assert_eq!(highest_spendable.value, RECIPIENT_VALUE);
    // Change is strictly lower than the recipient's vout.
    let change_vout = outputs
        .iter()
        .position(|o| o.script_pubkey == change_script)
        .expect("change output");
    let recipient_vout = outputs
        .iter()
        .position(|o| o.script_pubkey == recipient_script)
        .expect("recipient output");
    assert!(change_vout < recipient_vout);
}

#[test]
fn custom_ordering_change_script_tie_breaks_by_value() {
    // Address-reuse tie: change goes back to the SAME script as the
    // recipient (change address == recipient address), so class and
    // script both tie between the two spendable outputs. Only the value
    // distinguishes them: the recipient reference output is the
    // dust-valued one and must still end up highest; the larger output
    // is change and must sort below it.
    let shared_script = p2wpkh_script_pubkey(&recipient_hash());
    let payload = omni_class_c_script(b"\x00\x00\x00\x32\x00\x00\x00\x02", true)
        .expect("class C payload script");

    let mut outputs = vec![
        TxOut {
            value: RECIPIENT_VALUE,
            script_pubkey: shared_script.clone(),
        },
        TxOut {
            value: 0,
            script_pubkey: payload,
        },
        TxOut {
            value: 25_000,
            script_pubkey: shared_script.clone(),
        },
    ];

    sort_class_c(&mut outputs, &shared_script, RECIPIENT_VALUE);

    assert!(is_unspendable(&outputs[0].script_pubkey));
    // Same script on both spendable outputs: value tie-break puts the
    // larger (change) output first and the dust-valued recipient last.
    assert_eq!(outputs[1].script_pubkey, shared_script);
    assert_eq!(outputs[1].value, 25_000);
    assert_eq!(outputs[2].script_pubkey, shared_script);
    assert_eq!(outputs[2].value, RECIPIENT_VALUE);
}
