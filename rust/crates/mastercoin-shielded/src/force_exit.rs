//! Shielded BTC pool force-exit (#306, FORCE-EXIT.md ss9-ss12).
//!
//! DESIGN STATUS: implementation of the quorum-death exit construction.
//! The public claim boundary is FORCE-EXIT.md ss11.3 and nothing stronger:
//! holders of wallet-verified segregated vaults can exit with only their
//! own key and a miner after the timelock even if all operators are dead,
//! and no operator coalition without the holder key can take or revoke
//! that backing. Operators can still refuse live service; intra-epoch
//! transfers carry a disclosed previous-holder-collusion exposure until
//! rotation confirms; no privacy guarantee is quantified.
//!
//! Outer form (maintainer ruling 8): P2WSH hash-hidden is the DEFAULT.
//! Tapscript/NUMS is NOT used here because the Tier-1 at-rest exposed-key
//! objection has not been answered in writing; see `VaultOuterForm`.
//! Track B (BitVM claim layer) is DEFER per ruling 6: no claim-output
//! scripts, bonds, claim watchers or SNARK wrapping in this module.
//!
//! Section 6 parameters (delegated, argued here):
//! - Denominations `[10_000, 100_000, 1_000_000, 10_000_000]` sats
//!   (0.0001/0.001/0.01/0.1 BTC): decimal powers keep decomposition trivial
//!   and reviewable, the smallest stays >30x the P2WSH dust threshold
//!   (~330 sats at default relay) so an exit can always pay a meaningful
//!   fee from the vault itself, and the largest bounds the count of vaults
//!   for typical amounts. Non-expressible remainders are reported as
//!   exit-uncovered and never silently minted (ruling 3).
//! - CLTV: initial `funding_height + 26_208` (~6 months), decrement step
//!   `1_008` blocks (~1 week) per re-binding, floor `funding_height +
//!   2_016` (~2 weeks). The step must exceed the worst-case fee-spike /
//!   eviction horizon by design (ss9.7: May 2023 saw days above 300
//!   sat/vB), so it is sized in days, not minutes. This allows ~24
//!   re-bindings before the floor forces a fresh vault; rotation (UTXO
//!   consumption), not the ladder, is the primary supersession (ss9.4).
//! - Fee percentile: 95th percentile over-provisioning target at issuance
//!   plus a holder-controlled CPFP anchor of 1_000 sats. The exit is
//!   holder-authored (path 2) so the percentile is an issuance-time
//!   estimate only; the holder sets the live fee at exit and can CPFP.
//! - Vault batch size: 32 vault outputs per funding/rotation transaction.
//!   Keeps a batched tx well inside standardness vsize limits while
//!   amortising per-tx overhead; unbatched (1-vault) fallback always
//!   exists so batching can never become a liveness dependency.
//!
//! Consensus surface: none. This module builds L1 scripts and
//! transactions descriptors only. Any future Mastercoin-consensus
//! activation must ship parked at `NEVER_ACTIVATED_BLOCK` with
//! fail-closed defaults; the covenant outer form below is parked the
//! same way (`FORCE_EXIT_ACTIVATION_BLOCK`).
//!
//! Layering notes (QA minors M5/M6, tier-(c) PR #416):
//! - `nSequence`: every locktime-reliant transaction must set
//!   `nSequence` explicitly (ss9.3). `ExitTx` carries the value
//!   (`EXIT_SEQUENCE`); the future L1 serialization layer owns
//!   writing it into the actual transaction and must not drop it.
//! - Anchored binding roots are accepted only as quorum-signed
//!   checkpoints (`QuorumCheckpoint`), never as a bare MSC1 anchor
//!   (ss9.6/A7), and only at the wallet's expected current epoch.
//!
//! Round-2 hardening (delta re-QA N1/N3/N5/N2 on PR #416):
//! - Confirmed-exit import (`ExitLedger::import_confirmed_exit`) never
//!   trusts a caller-supplied note or spend assertion. The caller
//!   presents L1 evidence (`ConfirmedExitEvidence`: the spent vault
//!   outpoint plus the `MCEX` nullifier publication observed in the
//!   confirming transaction); the note is sourced from the binding
//!   registry's bound pair for that vault, and the evidence nullifier
//!   must equal `derive_nullifier(bound_note, vault)`. Anything else
//!   is refused and spends nothing. Production sync constructs
//!   evidence only from scanned confirmed blocks.
//! - One-note-one-exit (the A-PROOF assumption) is enforced per NOTE,
//!   not per (note, vault) pair: `ExitLedger` keeps a spent-note set
//!   alongside the spent-nullifier set, so a second exit package for
//!   the same note is a `DoubleClaim` at import and at mining
//!   regardless of which vault it names. `BindingRegistry::bind`
//!   (one binding per note) is the issuance-time half of the same
//!   enforcement; the ledger check is the spend-time half and does
//!   not depend on any single registry.
//! - `VaultDescriptor` fields are private. Every construction path
//!   (`::new`, `rebind`, and through them `plan_direct_pegin` /
//!   `plan_rotation`) runs the full validation (`validate`), so no
//!   public path yields a degenerate-quorum vault `::new` would
//!   refuse. Consumers (`wallet_verify_vault`, `verify_spend`,
//!   `verify_rotation_outputs`, `ExitPackage::new`) re-validate as
//!   defence in depth.
//!
//! Rotation binding (verdict follow-on N1 on PR #416):
//! - The registry was append-only, so a note could not be re-bound
//!   to its rotated vault (`bind` refused with `DoubleClaim`) and
//!   `plan_rotation` returned only the L1 rotation with no note, no
//!   registry call and no exit package — FORCE-EXIT.md ss9.4
//!   circulation was not implementable with the shipped registry.
//! - `BindingRegistry::rotate` moves a note's LIVE binding from the
//!   old vault to the rotated vault by replacing the binding leaf
//!   in place (same leaf index, recomputed leaf) inside one `&mut`
//!   operation whose checks all run before any mutation, so no
//!   observable state binds the note twice or leaves it unbound.
//!   The superseded (note, vault, denomination) pair is retained in
//!   `superseded_bindings` as audit history ONLY: it is never in
//!   either live index, `bound_note_for_vault` never resolves it,
//!   and neither `bind` nor `rotate` may re-bind a superseded
//!   vault (a spent/rotated vault backs nothing ever again, ss9.5).
//!   Retaining history while replacing the live leaf is the
//!   inventory-rule choice — the holder keeps publishable evidence
//!   of the old binding but can never exit against it again, and an
//!   old binding proof no longer verifies under the new root.
//! - Rotation requires the same holder authority the exit requires:
//!   the authorizing key must be the OLD vault's holder key (in this
//!   module authority is modelled as pubkey-identity possession, as
//!   in `SpendAttempt`/`QuorumCheckpoint`). An operator key — or any
//!   key that is not the old holder — is `MissingHolderSig`: there
//!   is no operator-only re-binding.
//! - Rotation consults the `ExitLedger` per-note spent set: a note
//!   spent before rotation stays spent and cannot be rotated
//!   (`DoubleClaim`), and after rotation a confirmed-exit import
//!   against the old vault is refused (no live bound pair) while
//!   the new pair imports exactly once.
//! - `plan_note_rotation` is the `plan_rotation` successor for the
//!   registry half: it takes the note, verifies the rotated vault
//!   (`verify_rotation_outputs` shape), mints the fresh exit
//!   package against the new vault BEFORE touching the registry
//!   (so a failed rotation moves nothing and the holder's
//!   pre-positioned exit survives rotation), then rotates the live
//!   binding. `plan_rotation` stays as the pure L1 half.

use std::collections::{BTreeMap, BTreeSet};

use crate::merkle::{hash_node, verify_merkle_proof, MerkleProof, MERKLE_DEPTH};
use crate::operator::checkpoint_signing_context;
use crate::secp256k1::{mul_g_ct, AffinePoint, Scalar};
use crate::sha256::{sha256, Sha256};
use crate::shielded::{prove_schnorr, verify_schnorr, SchnorrProof};
use crate::wal::{decode_checkpoint_opreturn, encode_checkpoint_opreturn};

/// Parked activation for any consensus/covenant surface (mirrors
/// `mastercore::NEVER_ACTIVATED_BLOCK` = INT_MAX in src/omnicore/rules.h).
pub const FORCE_EXIT_ACTIVATION_BLOCK: i32 = i32::MAX;

pub const DENOMINATIONS_SATS: [u64; 4] = [10_000, 100_000, 1_000_000, 10_000_000];
pub const CLTV_INITIAL_DELAY: u32 = 26_208;
pub const CLTV_DECREMENT_STEP: u32 = 1_008;
pub const CLTV_FLOOR_DELAY: u32 = 2_016;
pub const FEE_OVERPROVISION_PERCENTILE: u8 = 95;
pub const CPFP_ANCHOR_SATS: u64 = 1_000;
pub const VAULT_BATCH_SIZE: usize = 32;
pub const ROTATION_CONFIRMATIONS: u32 = 6;
pub const MAX_BINDING_COUNT: usize = 65_535;
pub const EXIT_PREIMAGE_LEN: usize = 32;
pub const EXIT_MARKER: &[u8; 4] = b"MCEX";
/// SIGHASH_ALL | ANYONECANPAY, required on pre-signed templates (ss9.7).
pub const SIGHASH_ALL_ANYONECANPAY: u8 = 0x81;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Outpoint {
    pub tx_hash: [u8; 32],
    pub vout: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForceExitError {
    InvalidDenomination,
    NonExpressibleRemainder(u64),
    OperatorOnlyPath,
    ScriptMismatch,
    CltvNotMature,
    MissingHolderSig,
    MissingOperatorQuorum,
    BadPreimage,
    MissingPreimage,
    BackingSpent,
    UnknownVault,
    DoubleClaim,
    BindingMismatch,
    UnverifiedVault,
    CltvScheduleExhausted,
    TemplateNotAnyoneCanPay,
    TemplateMissingAnchor,
    CovenantNotActivated,
    TaprootNotAuthorised,
    CountTooLarge,
    Overflow,
    ZeroAmount,
    /// Anchored checkpoint lacks a 2-of-3 operator quorum attestation.
    CheckpointNotAuthenticated,
    /// Anchored checkpoint epoch is not the wallet's current epoch.
    StaleCheckpoint,
    /// Operator keys are duplicated or the holder is also an operator.
    DegenerateQuorum,
    /// A holder/operator pubkey is not a valid compressed secp256k1
    /// point (bad prefix, x out of field range, off-curve, or the
    /// point at infinity). A vault naming such a key can never be
    /// spent on the path that needs its signature, so constructing
    /// one would permanently burn the vault's BTC (494-F3).
    InvalidPubkey,
}

impl std::fmt::Display for ForceExitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for ForceExitError {}

pub type FxResult<T> = Result<T, ForceExitError>;

fn h(parts: &[&[u8]]) -> [u8; 32] {
    let mut s = Sha256::new();
    s.update(b"Mastercoin:ForceExit:v2");
    for p in parts {
        s.update(&(p.len() as u64).to_be_bytes());
        s.update(p);
    }
    s.finalize()
}

/// Deterministic synthetic secret for tests/harnesses, derived the
/// same way other crate tests derive operator keys
/// (`Scalar::from_be_bytes_mod_n(SHA256(label))`). Test material
/// only: anyone can recompute it from the label.
pub fn synthetic_secret(label: &[u8]) -> Scalar {
    Scalar::from_be_bytes_mod_n(&sha256(label))
}

/// Deterministic synthetic key material for tests/harnesses: the
/// compressed pubkey for [`synthetic_secret`], i.e. a real
/// secp256k1 point, so checkpoint attestations made with the
/// matching secret verify under [`crate::shielded::verify_schnorr`]
/// exactly as production operator keys do.
pub fn synthetic_pubkey(label: &[u8]) -> [u8; 33] {
    mul_g_ct(synthetic_secret(label)).to_bytes()
}

/// Whether a 33-byte compressed pubkey is a real secp256k1 point:
/// prefix `0x02`/`0x03`, x in field range, x^3+7 a quadratic residue
/// (on-curve), and not the point at infinity. This is the 494-F3
/// gate: `OP_CHECKSIG`/`OP_CHECKMULTISIG` can never succeed for an
/// off-curve key, so any vault naming one locks its BTC forever.
/// Every vault construction path rejects such keys (see
/// `validate_quorum`) before any L1 output can be built from them.
pub fn is_valid_compressed_pubkey(pubkey: &[u8; 33]) -> bool {
    match AffinePoint::from_bytes(pubkey) {
        Ok(point) => !point.infinity && point.is_on_curve(),
        Err(_) => false,
    }
}

// --- Form abstraction (roadmap readiness) ---
// The vault outer form sits behind `VaultOuterForm` so a future
// covenant/introspection variant (BIP-345 OP_VAULT, BIP-119 CTV,
// OP_CAT/CHECK SIGFROMSTACK class) could replace the outer form without
// touching note, binding-proof or rotation layers. Do NOT build covenant
// variants in this job: abstraction only. The covenant kind is parked at
// NEVER_ACTIVATED_BLOCK and fails closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultOuterForm {
    /// DEFAULT per ruling 8 (#271 long-lived-lock doctrine).
    P2wsh,
    /// Only if the Tier-1 at-rest exposed-key objection is answered in
    /// writing. Rejected by default (`TaprootNotAuthorised`).
    TaprootNums,
    /// Future covenant replacement slot. Parked, never constructed.
    CovenantFuture,
}

impl VaultOuterForm {
    pub fn default_form() -> Self {
        Self::P2wsh
    }
    /// scriptPubKey for a witnessScript under this outer form.
    /// P2WSH: OP_0 <SHA256(witnessScript)>. Taproot/covenant fail closed.
    pub fn script_pubkey(&self, witness_script: &[u8]) -> FxResult<Vec<u8>> {
        match self {
            Self::P2wsh => {
                let mut spk = vec![0x00, 0x20];
                spk.extend_from_slice(&sha256(witness_script));
                Ok(spk)
            }
            Self::TaprootNums => Err(ForceExitError::TaprootNotAuthorised),
            Self::CovenantFuture => Err(ForceExitError::CovenantNotActivated),
        }
    }
    pub fn ensure_usable(&self) -> FxResult<()> {
        match self {
            Self::P2wsh => Ok(()),
            Self::TaprootNums => Err(ForceExitError::TaprootNotAuthorised),
            Self::CovenantFuture => Err(ForceExitError::CovenantNotActivated),
        }
    }
}

fn push_bytes(script: &mut Vec<u8>, data: &[u8]) {
    assert!(data.len() < 0x4c);
    script.push(data.len() as u8);
    script.extend_from_slice(data);
}

fn push_script_num(script: &mut Vec<u8>, n: u32) {
    // Minimal little-endian script number (heights < 2^31, positive).
    let mut v = Vec::new();
    let mut x = n;
    loop {
        v.push((x & 0xff) as u8);
        x >>= 8;
        if x == 0 {
            break;
        }
    }
    if v.last().map(|b| b & 0x80 != 0).unwrap_or(false) {
        v.push(0);
    }
    push_bytes(script, &v);
}

/// Vault script v2 descriptor (ss9.3/12.1). Two paths only:
/// cooperative (holder-mandatory AND 2-of-3 operators) and unilateral
/// exit (holder-only after CLTV + exit-preimage hashlock). There is NO
/// operator-only path anywhere (ruling 5).
///
/// All fields are private (round-2 / N2): the only construction paths
/// are `VaultDescriptor::new` and `rebind`, and both run the full
/// `validate` checks. A struct literal previously built the exact
/// degenerate-quorum vault M1 refused at `::new`; that path no longer
/// exists, and consumers re-validate anyway.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultDescriptor {
    form: VaultOuterForm,
    denomination_sats: u64,
    holder_pubkey: [u8; 33],
    operator_pubkeys: [[u8; 33]; 3],
    cltv_height: u32,
    /// SHA256(exit preimage): hash-only second factor on the exit path,
    /// so a leaked holder-signature template alone cannot force timing
    /// without the holder-mirrored 32-byte package preimage.
    exit_preimage_hash: [u8; 32],
    funding_height: u32,
    /// Number of re-bindings applied (ladder position within an epoch).
    rebind_count: u32,
}

/// M1 quorum check, shared by every construction path: the 2-of-3
/// operator set must be three distinct keys and the holder must not
/// be one of them, or the quorum silently degenerates (signer
/// counting cannot rescue duplicate keys).
///
/// 494-F3: every key — holder and operators — must also be a valid
/// on-curve compressed secp256k1 point. This runs inside
/// `VaultDescriptor::validate`, hence inside `::new` and `rebind`
/// (for both the source vault and the incoming `new_holder`), so an
/// off-curve key is rejected before any vault descriptor, rotation
/// plan, or L1 output naming it can exist. Without this check a
/// rotation to an off-curve `new_holder` produced a well-formed
/// P2WSH vault whose holder path no signature can ever satisfy —
/// a permanent burn of the rotated BTC.
fn validate_quorum(
    holder_pubkey: &[u8; 33],
    operator_pubkeys: &[[u8; 33]; 3],
) -> FxResult<()> {
    let distinct = operator_pubkeys[0] != operator_pubkeys[1]
        && operator_pubkeys[0] != operator_pubkeys[2]
        && operator_pubkeys[1] != operator_pubkeys[2];
    if !distinct || operator_pubkeys.contains(holder_pubkey) {
        return Err(ForceExitError::DegenerateQuorum);
    }
    if !is_valid_compressed_pubkey(holder_pubkey)
        || operator_pubkeys.iter().any(|k| !is_valid_compressed_pubkey(k))
    {
        return Err(ForceExitError::InvalidPubkey);
    }
    Ok(())
}

impl VaultDescriptor {
    pub fn form(&self) -> VaultOuterForm {
        self.form
    }
    pub fn denomination_sats(&self) -> u64 {
        self.denomination_sats
    }
    pub fn holder_pubkey(&self) -> &[u8; 33] {
        &self.holder_pubkey
    }
    pub fn operator_pubkeys(&self) -> &[[u8; 33]; 3] {
        &self.operator_pubkeys
    }
    pub fn cltv_height(&self) -> u32 {
        self.cltv_height
    }
    /// SHA256(exit preimage) hash-only second factor (see field docs).
    pub fn exit_preimage_hash(&self) -> &[u8; 32] {
        &self.exit_preimage_hash
    }
    pub fn funding_height(&self) -> u32 {
        self.funding_height
    }
    /// Number of re-bindings applied (ladder position within an epoch).
    pub fn rebind_count(&self) -> u32 {
        self.rebind_count
    }
    /// Full construction validation, run by `::new` and `rebind` and
    /// re-run by consumers as defence in depth: usable outer form,
    /// valid denomination, non-degenerate on-curve quorum (M1,
    /// 494-F3), and a CLTV
    /// height exactly consistent with the re-binding ladder (initial
    /// delay minus `rebind_count` decrement steps, above the floor
    /// unless never re-bound). There is no construction path that
    /// yields a vault this check refuses.
    pub fn validate(&self) -> FxResult<()> {
        self.form.ensure_usable()?;
        if !DENOMINATIONS_SATS.contains(&self.denomination_sats) {
            return Err(ForceExitError::InvalidDenomination);
        }
        validate_quorum(&self.holder_pubkey, &self.operator_pubkeys)?;
        let ladder_drop = CLTV_DECREMENT_STEP
            .checked_mul(self.rebind_count)
            .ok_or(ForceExitError::Overflow)?;
        let expected = self
            .funding_height
            .checked_add(CLTV_INITIAL_DELAY)
            .and_then(|v| v.checked_sub(ladder_drop))
            .ok_or(ForceExitError::Overflow)?;
        if self.cltv_height != expected {
            return Err(ForceExitError::ScriptMismatch);
        }
        Ok(())
    }
    pub fn new(
        form: VaultOuterForm,
        denomination_sats: u64,
        holder_pubkey: [u8; 33],
        operator_pubkeys: [[u8; 33]; 3],
        funding_height: u32,
        exit_preimage_hash: [u8; 32],
    ) -> FxResult<Self> {
        let cltv = funding_height
            .checked_add(CLTV_INITIAL_DELAY)
            .ok_or(ForceExitError::Overflow)?;
        let v = Self {
            form,
            denomination_sats,
            holder_pubkey,
            operator_pubkeys,
            cltv_height: cltv,
            exit_preimage_hash,
            funding_height,
            rebind_count: 0,
        };
        v.validate()?;
        Ok(v)
    }
    /// Decrementing-CLTV re-binding (ss5/ss9.4 fallback between
    /// rotations). New holder matures strictly earlier. Fails closed at
    /// the floor: a fresh vault (peg-out + re-vault) is then required.
    ///
    /// Re-validates the full quorum (N2): the incoming holder must not
    /// be an operator, and the source vault itself must still pass
    /// `validate`, so rotation can never launder a degenerate vault
    /// into a fresh one.
    pub fn rebind(&self, new_holder: [u8; 33], new_preimage_hash: [u8; 32]) -> FxResult<Self> {
        self.validate()?;
        validate_quorum(&new_holder, &self.operator_pubkeys)?;
        let floor = self
            .funding_height
            .checked_add(CLTV_FLOOR_DELAY)
            .ok_or(ForceExitError::Overflow)?;
        let next = self
            .cltv_height
            .checked_sub(CLTV_DECREMENT_STEP)
            .ok_or(ForceExitError::CltvScheduleExhausted)?;
        if next <= floor {
            return Err(ForceExitError::CltvScheduleExhausted);
        }
        let v = Self {
            holder_pubkey: new_holder,
            exit_preimage_hash: new_preimage_hash,
            cltv_height: next,
            rebind_count: self.rebind_count + 1,
            ..self.clone()
        };
        v.validate()?;
        Ok(v)
    }
    /// Canonical P2WSH witnessScript:
    /// OP_IF <holder> CHECKSIGVERIFY 2 <op1><op2><op3> 3 CHECKMULTISIG
    /// OP_ELSE <cltv> CHECKLOCKTIMEVERIFY DROP SHA256 <hash> EQUALVERIFY
    /// <holder> CHECKSIG OP_ENDIF
    pub fn witness_script(&self) -> Vec<u8> {
        let mut s = Vec::new();
        s.push(0x63); // OP_IF
        push_bytes(&mut s, &self.holder_pubkey);
        s.push(0xad); // OP_CHECKSIGVERIFY
        s.push(0x52); // OP_2
        for k in &self.operator_pubkeys {
            push_bytes(&mut s, k);
        }
        s.push(0x53); // OP_3
        s.push(0xae); // OP_CHECKMULTISIG
        s.push(0x67); // OP_ELSE
        push_script_num(&mut s, self.cltv_height);
        s.push(0xb1); // OP_CHECKLOCKTIMEVERIFY
        s.push(0x75); // OP_DROP
        s.push(0xa8); // OP_SHA256
        push_bytes(&mut s, &self.exit_preimage_hash);
        s.push(0x88); // OP_EQUALVERIFY
        push_bytes(&mut s, &self.holder_pubkey);
        s.push(0xac); // OP_CHECKSIG
        s.push(0x68); // OP_ENDIF
        s
    }
    pub fn script_pubkey(&self) -> FxResult<Vec<u8>> {
        self.form.script_pubkey(&self.witness_script())
    }
    pub fn vault_id(&self, outpoint: &Outpoint) -> [u8; 32] {
        h(&[
            &outpoint.tx_hash,
            &outpoint.vout.to_be_bytes(),
            &self.script_pubkey().unwrap_or_default(),
            &self.denomination_sats.to_be_bytes(),
        ])
    }
}

/// Wallet script verification as a conformance check (ss9.3 T4):
/// the script must be exactly the canonical v2 script for the expected
/// holder/operators/CLTV/preimage hash, hash-hidden under P2WSH, and
/// must contain no operator-only path. Any deviation => uncovered.
pub fn wallet_verify_vault(
    expected: &VaultDescriptor,
    presented_script_pubkey: &[u8],
    revealed_witness_script: &[u8],
) -> FxResult<()> {
    // N2 defence in depth: a degenerate-quorum descriptor is refused
    // even when its script is canonical *for those parameters*.
    expected.validate()?;
    if revealed_witness_script != expected.witness_script().as_slice() {
        return Err(ForceExitError::ScriptMismatch);
    }
    let spk = expected.script_pubkey()?;
    if presented_script_pubkey != spk.as_slice() {
        return Err(ForceExitError::ScriptMismatch);
    }
    // The exact-equality check above is the operator-only audit: the
    // canonical script has exactly two paths and the holder key is
    // mandatory on both, so any operator-only path is a different
    // script and already refused as ScriptMismatch. (M4: an earlier
    // naive byte scan here was unreachable dead weight; removed.)
    Ok(())
}

pub fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// A spend attempt evaluated against the vault script. Signature
/// validity is modelled as pubkey-identity possession (the harness
/// supplies signers); CLTV and preimage checks are exact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpendAttempt {
    Cooperative { holder_signs: bool, operator_signers: usize },
    UnilateralExit { holder_signs: bool, preimage: Option<[u8; EXIT_PREIMAGE_LEN]> },
    OperatorOnly { operator_signers: usize },
}

pub fn verify_spend(vault: &VaultDescriptor, tx_locktime: u32, attempt: &SpendAttempt) -> FxResult<()> {
    // N2 defence in depth: signer counting over a degenerate quorum
    // is meaningless, so no spend path evaluates against one.
    vault.validate()?;
    match attempt {
        SpendAttempt::Cooperative { holder_signs, operator_signers } => {
            if !holder_signs {
                return Err(ForceExitError::MissingHolderSig);
            }
            if *operator_signers < 2 {
                return Err(ForceExitError::MissingOperatorQuorum);
            }
            Ok(())
        }
        SpendAttempt::UnilateralExit { holder_signs, preimage } => {
            if tx_locktime < vault.cltv_height {
                return Err(ForceExitError::CltvNotMature);
            }
            if !holder_signs {
                return Err(ForceExitError::MissingHolderSig);
            }
            let p = preimage.ok_or(ForceExitError::MissingPreimage)?;
            if sha256(&p) != vault.exit_preimage_hash {
                return Err(ForceExitError::BadPreimage);
            }
            Ok(())
        }
        SpendAttempt::OperatorOnly { .. } => Err(ForceExitError::OperatorOnlyPath),
    }
}

// --- Exit package + holder-authored exit tx (ss9.3 path 2, ss9.7) ---

/// The one effective nullifier for a (note, vault) pair (ss5 item 3,
/// ss9.5): derived from the bound note commitment and vault outpoint,
/// so a nullifier minted for one pair can never be presented as the
/// nullifier of any other pair. Verification re-derives this value at
/// package construction, at exit building, and at confirmed-exit
/// import — the (vault, nullifier) pair is always verified as a pair.
pub fn derive_nullifier(note_commitment: &[u8; 33], vault_outpoint: &Outpoint) -> [u8; 32] {
    h(&[
        note_commitment,
        &vault_outpoint.tx_hash,
        &vault_outpoint.vout.to_be_bytes(),
    ])
}

/// Everything the holder mirrors at binding time so the exit needs no
/// operator fetch (ss9.6 data-light exit). Treated as a secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExitPackage {
    pub vault_outpoint: Outpoint,
    pub vault: VaultDescriptor,
    pub preimage: [u8; EXIT_PREIMAGE_LEN],
    pub nullifier: [u8; 32],
    pub note_commitment: [u8; 33],
}

impl ExitPackage {
    pub fn new(
        vault_outpoint: Outpoint,
        vault: VaultDescriptor,
        preimage: [u8; EXIT_PREIMAGE_LEN],
        nullifier: [u8; 32],
        note_commitment: [u8; 33],
    ) -> FxResult<Self> {
        vault.validate()?;
        if sha256(&preimage) != vault.exit_preimage_hash {
            return Err(ForceExitError::BadPreimage);
        }
        // Pair binding (Q1/F3): the nullifier must be the one derived
        // for exactly this (note, vault) pair.
        if nullifier != derive_nullifier(&note_commitment, &vault_outpoint) {
            return Err(ForceExitError::BindingMismatch);
        }
        Ok(Self { vault_outpoint, vault, preimage, nullifier, note_commitment })
    }
}

/// `nSequence` for locktime-reliant exit transactions (ss9.3): must
/// not be `0xFFFFFFFF` or the CLTV locktime is ignored. The L1
/// serialization layer must write this value verbatim (M5).
pub const EXIT_SEQUENCE: u32 = 0xFFFF_FFFE;

/// Upper bound on the signed exit transaction's true vsize, in
/// vbytes (540-F4). Worst case over every standard payout/anchor
/// script: 184 base bytes (two 34-byte output scripts) and a
/// 332-byte witness (72-byte DER + sighash byte, 220-byte vault
/// witness script) give weight 184*3 + 516 = 1068, i.e. 267 vB.
/// Typical P2WPKH destinations measure ~226-243 vB. Fees are sized
/// on this bound so `fee_sats >= true_vsize * fee_rate` always
/// holds for the transaction that is actually signed; the old
/// 180 vB estimate underpaid every exit.
pub const EXIT_TX_MAX_VSIZE_VB: u64 = 267;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExitTx {
    pub vault_outpoint: Outpoint,
    pub locktime: u32,
    /// Input `nSequence`, set explicitly per ss9.3 (see `EXIT_SEQUENCE`).
    pub sequence: u32,
    pub payout_sats: u64,
    pub anchor_sats: u64,
    pub fee_sats: u64,
    pub nullifier: [u8; 32],
    /// OP_RETURN payload: "MCEX" || nullifier. A confirmed spend of the
    /// vault outpoint publishing this nullifier counts the note as
    /// exit-spent; the nullifier is globally unique across vaults, so
    /// the same nullifier can never count a second time (ss5/ss9.5).
    pub nullifier_opreturn: Vec<u8>,
}

pub fn build_unilateral_exit(
    pkg: &ExitPackage,
    fee_rate_sat_per_vb: u64,
    at_height: u32,
) -> FxResult<ExitTx> {
    if at_height < pkg.vault.cltv_height {
        return Err(ForceExitError::CltvNotMature);
    }
    // Pair re-verification (Q1/F3): package fields are holder-mirrored
    // data; a swapped nullifier must fail here even if it was mutated
    // after `ExitPackage::new` checked it.
    if pkg.nullifier != derive_nullifier(&pkg.note_commitment, &pkg.vault_outpoint) {
        return Err(ForceExitError::BindingMismatch);
    }
    verify_spend(
        &pkg.vault,
        pkg.vault.cltv_height,
        &SpendAttempt::UnilateralExit { holder_signs: true, preimage: Some(pkg.preimage) },
    )?;
    // Size the fee on the signed transaction's true-vsize bound
    // (540-F4), not the old 180 vB estimate: the fee must cover
    // `true_vsize * fee_rate` for the bytes that will relay.
    let fee = EXIT_TX_MAX_VSIZE_VB
        .checked_mul(fee_rate_sat_per_vb.max(1))
        .ok_or(ForceExitError::Overflow)?;
    // A fee+anchor that consumes the whole denomination leaves no
    // positive payout: refuse as ZeroAmount (M2), never wrap.
    let payout = pkg
        .vault
        .denomination_sats
        .checked_sub(fee)
        .and_then(|v| v.checked_sub(CPFP_ANCHOR_SATS))
        .ok_or(ForceExitError::ZeroAmount)?;
    // M2: a zero-payout exit pays nothing and must never build.
    if payout == 0 {
        return Err(ForceExitError::ZeroAmount);
    }
    let mut op = Vec::with_capacity(36);
    op.extend_from_slice(EXIT_MARKER);
    op.extend_from_slice(&pkg.nullifier);
    Ok(ExitTx {
        vault_outpoint: pkg.vault_outpoint,
        locktime: pkg.vault.cltv_height,
        sequence: EXIT_SEQUENCE,
        payout_sats: payout,
        anchor_sats: CPFP_ANCHOR_SATS,
        fee_sats: fee,
        nullifier: pkg.nullifier,
        nullifier_opreturn: op,
    })
}

/// CPFP child fee needed to lift a parent exit (holder-controlled
/// bumping; the anchor can never be fee-stranded because the holder
/// may always spend the payout/anchor itself, ss9.7).
pub fn cpfp_child_fee(
    parent_vsize: u64,
    child_vsize: u64,
    target_rate: u64,
    parent_fee: u64,
) -> FxResult<u64> {
    let target = parent_vsize
        .checked_add(child_vsize)
        .and_then(|v| v.checked_mul(target_rate))
        .ok_or(ForceExitError::Overflow)?;
    Ok(target.saturating_sub(parent_fee))
}

// --- Direct-to-vault peg-in (ss12.2) ---

pub fn decompose_denominations(amount_sats: u64) -> FxResult<(Vec<u64>, u64)> {
    if amount_sats == 0 {
        return Err(ForceExitError::ZeroAmount);
    }
    let mut rem = amount_sats;
    let mut out = Vec::new();
    for d in DENOMINATIONS_SATS.iter().rev() {
        while rem >= *d {
            out.push(*d);
            rem -= *d;
            if out.len() > MAX_BINDING_COUNT {
                return Err(ForceExitError::CountTooLarge);
            }
        }
    }
    Ok((out, rem))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeginPlan {
    pub vaults: Vec<(Outpoint, VaultDescriptor)>,
    pub exit_packages: Vec<ExitPackage>,
    /// Non-expressible remainder: disclosed as exit-uncovered, never
    /// minted (ruling 3).
    pub uncovered_remainder_sats: u64,
    pub funding_batches: Vec<Vec<usize>>,
}

/// Direct-to-vault peg-in: the depositor's wallet constructs the vault
/// scripts; no operator-custodied intermediate exists at any stage.
/// No vault is returned without its exit package minted alongside.
pub fn plan_direct_pegin(
    amount_sats: u64,
    holder_pubkey: [u8; 33],
    operator_pubkeys: [[u8; 33]; 3],
    funding_height: u32,
    seed_material: &[u8; 32],
) -> FxResult<PeginPlan> {
    let (denoms, remainder) = decompose_denominations(amount_sats)?;
    let mut vaults = Vec::new();
    let mut pkgs = Vec::new();
    for (i, d) in denoms.iter().enumerate() {
        let preimage = h(&[seed_material, b"preimage", &(i as u64).to_be_bytes()]);
        let vault = VaultDescriptor::new(
            VaultOuterForm::default_form(),
            *d,
            holder_pubkey,
            operator_pubkeys,
            funding_height,
            sha256(&preimage),
        )?;
        let tx_hash = h(&[seed_material, b"fundingtx", &(i as u64).to_be_bytes()]);
        let op = Outpoint { tx_hash, vout: i as u32 };
        let mut note = [0u8; 33];
        note[0] = 0x02;
        note[1..].copy_from_slice(&h(&[seed_material, b"note", &(i as u64).to_be_bytes()]));
        let nullifier = derive_nullifier(&note, &op);
        pkgs.push(ExitPackage::new(op, vault.clone(), preimage, nullifier, note)?);
        vaults.push((op, vault));
    }
    let mut batches: Vec<Vec<usize>> = Vec::new();
    let mut idx = 0usize;
    while idx < vaults.len() {
        let end = (idx + VAULT_BATCH_SIZE).min(vaults.len());
        batches.push((idx..end).collect());
        idx = end;
    }
    Ok(PeginPlan {
        vaults,
        exit_packages: pkgs,
        uncovered_remainder_sats: remainder,
        funding_batches: batches,
    })
}

/// Hard gate: refuse to mint/admit any vault lacking its exit package.
pub fn assert_pegin_mints_exit_alongside(plan: &PeginPlan) -> FxResult<()> {
    if plan.vaults.len() != plan.exit_packages.len() {
        return Err(ForceExitError::UnverifiedVault);
    }
    for ((op, v), pkg) in plan.vaults.iter().zip(&plan.exit_packages) {
        if *op != pkg.vault_outpoint || *v != pkg.vault {
            return Err(ForceExitError::UnverifiedVault);
        }
    }
    Ok(())
}

// --- Rotation protocol (ss9.4/12.3) ---

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exposure {
    /// Rotation confirmed: previous-holder artefacts are void.
    RotatedFinal,
    /// Inside a rotation epoch: recipient carries disclosed R-A3
    /// previous-holder-collusion exposure. Wallets must display these
    /// notes as malice-uncovered (ss9.4).
    IntraEpochMaliceUncovered,
}

pub fn rotation_is_final(confirmations: u32) -> bool {
    confirmations >= ROTATION_CONFIRMATIONS
}

pub fn exposure_for(confirmations: u32) -> Exposure {
    if rotation_is_final(confirmations) {
        Exposure::RotatedFinal
    } else {
        Exposure::IntraEpochMaliceUncovered
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rotation {
    pub old_outpoint: Outpoint,
    pub new_outpoint: Outpoint,
    pub new_vault: VaultDescriptor,
}

pub fn plan_rotation(
    old: &(Outpoint, VaultDescriptor),
    new_outpoint: Outpoint,
    new_holder: [u8; 33],
    new_preimage_hash: [u8; 32],
) -> FxResult<Rotation> {
    let nv = old.1.rebind(new_holder, new_preimage_hash)?;
    Ok(Rotation { old_outpoint: old.0, new_outpoint, new_vault: nv })
}

/// Batched multi-vault rotation with unbatched fallback: if any vault
/// in a batch cannot re-bind, it is rotated on its own track rather
/// than blocking the others (returns successes + per-vault errors).
pub fn plan_batched_rotation(
    rotations: &[(Outpoint, VaultDescriptor, Outpoint, [u8; 33], [u8; 32])],
) -> (Vec<Rotation>, Vec<(Outpoint, ForceExitError)>) {
    let mut ok = Vec::new();
    let mut bad = Vec::new();
    for chunk in rotations.chunks(VAULT_BATCH_SIZE) {
        for (old_op, old_v, new_op, holder, ph) in chunk {
            match plan_rotation(&(*old_op, old_v.clone()), *new_op, *holder, *ph) {
                Ok(r) => ok.push(r),
                Err(e) => bad.push((*old_op, e)),
            }
        }
    }
    (ok, bad)
}

/// A note rotation with its registry half completed: the L1
/// rotation, the note's (unchanged) live binding leaf index, and
/// the fresh exit package minted against the NEW vault, so the
/// holder's pre-positioned exit survives rotation (N1 item 2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoteRotation {
    pub rotation: Rotation,
    pub note_commitment: [u8; 33],
    pub binding_index: u64,
    pub new_exit_package: ExitPackage,
}

/// `plan_rotation` successor carrying the registry half of ss9.4
/// circulation: takes the note, produces the new binding plus a
/// fresh exit package against the new vault.
///
/// Ordering is load-bearing (inventory rule — the holder must
/// never be worse off): the rotated vault and the new exit
/// package are fully constructed and verified BEFORE the
/// registry is touched, and `BindingRegistry::rotate` re-checks
/// everything before mutating. Any failure therefore leaves the
/// old live binding and the old exit package exactly as they
/// were; success moves the live binding and hands back a package
/// whose (note, new vault) nullifier is already derived.
///
/// `new_preimage` is the new holder's secret exit preimage; only
/// its hash enters the vault script. `authorizing_holder_pubkey`
/// must be the OLD vault's holder (see `BindingRegistry::rotate`).
#[allow(clippy::too_many_arguments)]
pub fn plan_note_rotation(
    registry: &mut BindingRegistry,
    ledger: &ExitLedger,
    note_commitment: &[u8; 33],
    old: &(Outpoint, VaultDescriptor),
    new_outpoint: Outpoint,
    new_holder: [u8; 33],
    new_preimage: [u8; EXIT_PREIMAGE_LEN],
    authorizing_holder_pubkey: &[u8; 33],
) -> FxResult<NoteRotation> {
    // L1 half first (pure): one verified re-binding step.
    let rotation = plan_rotation(old, new_outpoint, new_holder, sha256(&new_preimage))?;
    // Fresh pre-positioned exit against the new vault, minted
    // before the binding moves; `ExitPackage::new` verifies the
    // preimage hash and the (note, new vault) nullifier pair.
    let new_exit_package = ExitPackage::new(
        new_outpoint,
        rotation.new_vault.clone(),
        new_preimage,
        derive_nullifier(note_commitment, &new_outpoint),
        *note_commitment,
    )?;
    // Registry half: atomic live-binding move (all checks first).
    let binding_index = registry.rotate(
        note_commitment,
        &old.0,
        &old.1,
        &new_outpoint,
        &rotation.new_vault,
        &new_holder,
        authorizing_holder_pubkey,
        ledger,
    )?;
    Ok(NoteRotation {
        rotation,
        note_commitment: *note_commitment,
        binding_index,
        new_exit_package,
    })
}

/// Sender must verify rotation outputs in full before co-signing:
/// same denomination, recipient vault script, decrementing CLTV.
/// Blind co-signing is a conformance failure (ss9.4).
///
/// The caller must state the intended recipient (`expected_holder`,
/// `expected_preimage_hash`); a rotation naming anyone else — in
/// particular the old holder with the old preimage hash — is refused.
/// There is deliberately no overload without the recipient: a caller
/// that cannot name the recipient must not co-sign (F4).
pub fn verify_rotation_outputs(
    old: &VaultDescriptor,
    new_v: &VaultDescriptor,
    expected_holder: &[u8; 33],
    expected_preimage_hash: &[u8; 32],
) -> FxResult<()> {
    // N2: both sides must be vaults `::new` would have accepted — in
    // particular a rotation whose recipient IS an operator key names
    // a degenerate `new_v` and is refused here even if the caller
    // expected exactly that (degenerate) recipient.
    old.validate()?;
    new_v.validate()?;
    if old.denomination_sats != new_v.denomination_sats {
        return Err(ForceExitError::InvalidDenomination);
    }
    if &new_v.holder_pubkey != expected_holder
        || &new_v.exit_preimage_hash != expected_preimage_hash
    {
        return Err(ForceExitError::ScriptMismatch);
    }
    // Nothing else may change: same operators, same funding height,
    // exactly one ladder step earlier, one more re-binding.
    if new_v.operator_pubkeys != old.operator_pubkeys
        || new_v.funding_height != old.funding_height
        || new_v.rebind_count != old.rebind_count + 1
    {
        return Err(ForceExitError::ScriptMismatch);
    }
    if new_v.cltv_height as i64 != old.cltv_height as i64 - CLTV_DECREMENT_STEP as i64 {
        return Err(ForceExitError::ScriptMismatch);
    }
    new_v.form.ensure_usable()?;
    Ok(())
}

// --- Anchored binding proofs (ss9.6/12.4) ---

/// The proven statement: a leaf commits to exactly ONE note bound to
/// exactly ONE vault outpoint at one denomination, so a Merkle proof
/// for vault A cannot verify when presented for vault B. Uniqueness of
/// the note across vaults is enforced by `BindingRegistry::by_note`;
/// `accept_note` additionally requires the proof's note and vault
/// outpoint to be the ones being accepted.
pub fn binding_leaf(
    note_commitment: &[u8; 33],
    vault_outpoint: &Outpoint,
    denomination_sats: u64,
    network_tag: u8,
) -> [u8; 32] {
    let mut s = Sha256::new();
    s.update(&[0x02]);
    s.update(note_commitment);
    s.update(&vault_outpoint.tx_hash);
    s.update(&vault_outpoint.vout.to_be_bytes());
    s.update(&denomination_sats.to_be_bytes());
    s.update(&[network_tag]);
    s.finalize()
}

/// Binding registry. All state is private (F5): the only way to add
/// a leaf is `bind`, which enforces one binding per vault and one
/// binding per note; the only way to move one is `rotate`, which
/// replaces a leaf in place under the same one-live-binding rule.
/// Direct leaf/index manipulation previously let
/// callers anchor a root under which two proofs for one note both
/// verified, bypassing the F1 fix without ever calling `bind`.
#[derive(Clone, Debug, Default)]
pub struct BindingRegistry {
    leaves: Vec<[u8; 32]>,
    /// vault outpoint -> leaf index (one binding per vault; a second
    /// assignment of the same vault is refused = double assignment).
    by_vault: BTreeMap<( [u8; 32], u32), u64>,
    /// note commitment -> leaf index (one binding per note; a second
    /// assignment of the same note to ANY vault is refused, so one
    /// note can never be bound to two vaults — red-team finding F1).
    by_note: BTreeMap<[u8; 33], u64>,
    /// Bound (note, vault, denomination) per leaf index, retained so
    /// importers can source the vault's bound note from the registry
    /// instead of trusting a caller-supplied note (round-2 / N1).
    bindings: Vec<([u8; 33], Outpoint, u64)>,
    /// Superseded (note, vault, denomination) pairs retired by
    /// `rotate`, in rotation order. Audit history ONLY: never in
    /// either live index, never resolved by `bound_note_for_vault`,
    /// and a superseded vault may never be bound again (ss9.5: a
    /// spent/rotated vault backs nothing ever again).
    superseded: Vec<([u8; 33], Outpoint, u64)>,
    network_tag: u8,
}

impl BindingRegistry {
    pub fn new(network_tag: u8) -> Self {
        Self {
            leaves: Vec::new(),
            by_vault: BTreeMap::new(),
            by_note: BTreeMap::new(),
            bindings: Vec::new(),
            superseded: Vec::new(),
            network_tag,
        }
    }
    /// Superseded (note, vault, denomination) pairs retired by
    /// `rotate`, in rotation order. Publishable audit history only:
    /// none of these pairs is live, and `bound_note_for_vault`
    /// never resolves a superseded vault.
    pub fn superseded_bindings(&self) -> &[([u8; 33], Outpoint, u64)] {
        &self.superseded
    }
    /// Whether this vault's binding was retired by a rotation.
    pub fn is_superseded_vault(&self, vault_outpoint: &Outpoint) -> bool {
        self.superseded.iter().any(|(_, v, _)| v == vault_outpoint)
    }
    /// Leaf index of the note's single binding, if it has one.
    pub fn binding_index_for_note(&self, note_commitment: &[u8; 33]) -> Option<u64> {
        self.by_note.get(note_commitment).copied()
    }
    /// Leaf index of the vault's single binding, if it has one.
    pub fn binding_index_for_vault(&self, vault_outpoint: &Outpoint) -> Option<u64> {
        self.by_vault.get(&(vault_outpoint.tx_hash, vault_outpoint.vout)).copied()
    }
    /// The note bound to this vault, if any. This is the ONLY source
    /// of the bound note for confirmed-exit import (N1): a caller
    /// cannot substitute a different note for a spent vault.
    pub fn bound_note_for_vault(&self, vault_outpoint: &Outpoint) -> Option<[u8; 33]> {
        let idx = self.binding_index_for_vault(vault_outpoint)? as usize;
        self.bindings.get(idx).map(|(note, _, _)| *note)
    }
    /// The vault bound to this note, if any.
    pub fn bound_vault_for_note(&self, note_commitment: &[u8; 33]) -> Option<Outpoint> {
        let idx = self.binding_index_for_note(note_commitment)? as usize;
        self.bindings.get(idx).map(|(_, vault, _)| *vault)
    }
    /// Read-only view of the binding leaves, in leaf-index order.
    pub fn leaves(&self) -> &[[u8; 32]] {
        &self.leaves
    }
    pub fn leaf_count(&self) -> usize {
        self.leaves.len()
    }
    pub fn network_tag(&self) -> u8 {
        self.network_tag
    }
    /// Audit the registry invariants a wallet cannot prove from an
    /// inclusion proof alone: both indexes must cover exactly the
    /// leaf set, each index a unique leaf. With private state this
    /// cannot fail through the public API; it guards future
    /// deserialization or internal changes (F5).
    pub fn audit(&self) -> FxResult<()> {
        if self.by_vault.len() != self.leaves.len()
            || self.by_note.len() != self.leaves.len()
            || self.bindings.len() != self.leaves.len()
        {
            return Err(ForceExitError::BindingMismatch);
        }
        // The retained bound pairs must agree with both indexes and
        // with the committed leaves, or registry-sourced import (N1)
        // could resolve a vault to the wrong note.
        for (idx, (note, vault, denom)) in self.bindings.iter().enumerate() {
            if self.by_note.get(note).copied() != Some(idx as u64)
                || self.by_vault.get(&(vault.tx_hash, vault.vout)).copied() != Some(idx as u64)
                || self.leaves[idx] != binding_leaf(note, vault, *denom, self.network_tag)
            {
                return Err(ForceExitError::BindingMismatch);
            }
        }
        // Each map must be a permutation of 0..leaf_count.
        for map_len_ok in [
            self.by_vault.values().copied().collect::<BTreeSet<_>>(),
            self.by_note.values().copied().collect::<BTreeSet<_>>(),
        ] {
            if map_len_ok.len() != self.leaves.len()
                || map_len_ok.iter().any(|i| (*i as usize) >= self.leaves.len())
            {
                return Err(ForceExitError::BindingMismatch);
            }
        }
        // Superseded history must never be live: no superseded vault
        // may appear in the live vault index, or registry-sourced
        // import could resurrect an exit against a rotated vault.
        for (_, vault, _) in &self.superseded {
            if self.by_vault.contains_key(&(vault.tx_hash, vault.vout)) {
                return Err(ForceExitError::BindingMismatch);
            }
        }
        Ok(())
    }
    pub fn bind(
        &mut self,
        note_commitment: &[u8; 33],
        vault_outpoint: &Outpoint,
        denomination_sats: u64,
    ) -> FxResult<u64> {
        if self.leaves.len() >= MAX_BINDING_COUNT {
            return Err(ForceExitError::CountTooLarge);
        }
        let key = (vault_outpoint.tx_hash, vault_outpoint.vout);
        if self.by_vault.contains_key(&key) {
            return Err(ForceExitError::DoubleClaim);
        }
        // A vault retired by rotation backs nothing ever again
        // (ss9.5): re-binding it — to any note — is a double claim
        // on spent backing, even though it left the live index.
        if self.is_superseded_vault(vault_outpoint) {
            return Err(ForceExitError::DoubleClaim);
        }
        // F1: a note binds to exactly ONE vault. Without this check the
        // same note could be bound to a second vault, and — because the
        // binding leaf commits to the vault outpoint — both binding
        // proofs would verify against the anchored root.
        if self.by_note.contains_key(note_commitment) {
            return Err(ForceExitError::DoubleClaim);
        }
        let leaf = binding_leaf(note_commitment, vault_outpoint, denomination_sats, self.network_tag);
        let idx = self.leaves.len() as u64;
        self.leaves.push(leaf);
        self.by_vault.insert(key, idx);
        self.by_note.insert(*note_commitment, idx);
        self.bindings.push((*note_commitment, *vault_outpoint, denomination_sats));
        Ok(idx)
    }
    /// Move a note's LIVE binding from its current vault to the
    /// rotated vault (ss9.4 circulation; verdict follow-on N1).
    ///
    /// Atomicity: every check below runs before any mutation, and
    /// the live leaf is replaced IN PLACE at the note's existing
    /// leaf index, so no observable registry state binds the note
    /// twice or leaves it unbound-and-spendable. `bind` is never
    /// used for this and still refuses a second live binding.
    ///
    /// Holder authority: `authorizing_holder_pubkey` must be the
    /// OLD vault's holder key — the same authority the unilateral
    /// exit and the cooperative rotation spend require (modelled,
    /// as elsewhere in this module, as pubkey-identity possession).
    /// An operator key, the NEW holder's key alone, or any other
    /// key is `MissingHolderSig`: no operator-only re-binding.
    ///
    /// The caller must state the intended new holder
    /// (`expected_new_holder`, F4); a `new_vault` naming anyone
    /// else — a vault the stated holder does not control — is
    /// refused, as is any new vault that is not exactly one
    /// verified re-binding step from the old (`verify_rotation_outputs`).
    ///
    /// Spent exclusion: `ledger` is consulted before anything
    /// moves. A note spent before rotation (per-note set, or its
    /// old pair-derived nullifier) stays spent and cannot rotate
    /// (`DoubleClaim`). After a successful rotation the old pair
    /// has no live binding, so confirmed-exit import against the
    /// old vault is refused while the new pair imports once.
    ///
    /// On success the superseded pair is appended to
    /// `superseded_bindings` (audit history only) and the note's
    /// unchanged leaf index is returned.
    #[allow(clippy::too_many_arguments)]
    pub fn rotate(
        &mut self,
        note_commitment: &[u8; 33],
        old_vault_outpoint: &Outpoint,
        old_vault: &VaultDescriptor,
        new_vault_outpoint: &Outpoint,
        new_vault: &VaultDescriptor,
        expected_new_holder: &[u8; 33],
        authorizing_holder_pubkey: &[u8; 33],
        ledger: &ExitLedger,
    ) -> FxResult<u64> {
        // Spent before rotation stays spent: refuse before any
        // other work, and under either spent key (per-note set is
        // the load-bearing one; the old pair nullifier is defence
        // in depth for ledgers imported under another registry view).
        if ledger.is_note_spent(note_commitment)
            || ledger.is_nullifier_spent(&derive_nullifier(note_commitment, old_vault_outpoint))
            || ledger.is_nullifier_spent(&derive_nullifier(note_commitment, new_vault_outpoint))
        {
            return Err(ForceExitError::DoubleClaim);
        }
        // The note's single live binding must be the old pair.
        let idx = self
            .binding_index_for_note(note_commitment)
            .ok_or(ForceExitError::BindingMismatch)?;
        let (bound_note, bound_vault, bound_denom) = self
            .bindings
            .get(idx as usize)
            .copied()
            .ok_or(ForceExitError::BindingMismatch)?;
        if bound_note != *note_commitment
            || bound_vault != *old_vault_outpoint
            || bound_denom != old_vault.denomination_sats
        {
            return Err(ForceExitError::BindingMismatch);
        }
        // Holder authority (no operator-only re-binding): only the
        // old holder may authorize moving the binding. Quorum
        // validation guarantees the holder is not an operator, so
        // an operator key can never satisfy this equality.
        old_vault.validate()?;
        if authorizing_holder_pubkey != &old_vault.holder_pubkey {
            return Err(ForceExitError::MissingHolderSig);
        }
        // The rotated vault must be the stated holder's vault and
        // exactly one verified re-binding step from the old vault
        // (same denomination/operators/funding, ladder decremented).
        verify_rotation_outputs(
            old_vault,
            new_vault,
            expected_new_holder,
            &new_vault.exit_preimage_hash,
        )?;
        if new_vault.denomination_sats != bound_denom {
            return Err(ForceExitError::BindingMismatch);
        }
        // The destination must be a fresh vault: not the old
        // outpoint, not any live vault, not a retired one.
        if new_vault_outpoint == old_vault_outpoint {
            return Err(ForceExitError::BindingMismatch);
        }
        let new_key = (new_vault_outpoint.tx_hash, new_vault_outpoint.vout);
        if self.by_vault.contains_key(&new_key)
            || self.is_superseded_vault(new_vault_outpoint)
        {
            return Err(ForceExitError::DoubleClaim);
        }
        // All checks passed: move the live binding in place. The
        // leaf index (and `by_note`) never changes, the old vault
        // leaves the live index in the same operation that inserts
        // the new one, and the old pair survives only as history.
        let new_leaf = binding_leaf(
            note_commitment,
            new_vault_outpoint,
            bound_denom,
            self.network_tag,
        );
        self.leaves[idx as usize] = new_leaf;
        self.by_vault
            .remove(&(old_vault_outpoint.tx_hash, old_vault_outpoint.vout));
        self.by_vault.insert(new_key, idx);
        self.bindings[idx as usize] = (*note_commitment, *new_vault_outpoint, bound_denom);
        self.superseded.push((bound_note, bound_vault, bound_denom));
        Ok(idx)
    }
    /// Root over the binding leaves padded with per-level zero hashes
    /// (same depth-32 node hashing as `merkle.rs`).
    pub fn root(&self) -> [u8; 32] {
        if self.leaves.is_empty() {
            return crate::merkle::zero_hashes()[MERKLE_DEPTH];
        }
        let mut level = self.leaves.clone();
        for lvl in 0..MERKLE_DEPTH {
            let z = crate::merkle::zero_hashes()[lvl];
            let mut next = Vec::new();
            let mut i = 0;
            while i < level.len() {
                let l = level[i];
                let r = if i + 1 < level.len() { level[i + 1] } else { z };
                next.push(hash_node(&l, &r));
                i += 2;
            }
            level = next;
        }
        level[0]
    }
    pub fn prove(&self, index: u64) -> Option<MerkleProof> {
        if (index as usize) >= self.leaves.len() {
            return None;
        }
        let mut siblings = [[0u8; 32]; MERKLE_DEPTH];
        let mut level = self.leaves.clone();
        let mut idx = index as usize;
        for lvl in 0..MERKLE_DEPTH {
            let z = crate::merkle::zero_hashes()[lvl];
            let sib = if idx % 2 == 0 {
                if idx + 1 < level.len() { level[idx + 1] } else { z }
            } else {
                level[idx - 1]
            };
            siblings[lvl] = sib;
            let mut next = Vec::new();
            let mut i = 0;
            while i < level.len() {
                let l = level[i];
                let r = if i + 1 < level.len() { level[i + 1] } else { z };
                next.push(hash_node(&l, &r));
                i += 2;
            }
            level = next;
            idx /= 2;
        }
        Some(MerkleProof { index, siblings })
    }
}

#[derive(Clone, Debug)]
pub struct BindingProof {
    pub note_commitment: [u8; 33],
    pub vault_outpoint: Outpoint,
    pub denomination_sats: u64,
    pub network_tag: u8,
    pub merkle: MerkleProof,
}

/// One operator's attestation to a checkpoint: the operator pubkey
/// plus a serialized Schnorr signature ([`SchnorrProof::serialize`],
/// 65 bytes) over the crate's existing checkpoint signing context
/// ([`checkpoint_signing_context`]: `Mastercoin:Checkpoint:v2` ||
/// pool_id || epoch || anchored root) — the same scheme and domain
/// `operator::OperatorSigner::sign_checkpoint` signs pool
/// checkpoints with. Listing a pubkey without a signature that
/// verifies under it attests to nothing (N3, PR #475 re-audit).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointAttestation {
    pub pubkey: [u8; 33],
    pub signature: Vec<u8>,
}

/// A quorum-signed checkpoint (ss9.6/A7): the MSC1 anchor payload
/// plus the operator attestations to it. An attestation counts
/// only if its signature verifies under an expected operator key
/// over the payload's pool/epoch/root (see
/// [`wallet_verify_binding`]); the anchor alone — a publicly
/// derivable pool tag over arbitrary root bytes — is never
/// accepted as evidence (F6), and neither is a checkpoint that
/// merely *lists* the (public) operator keys (N3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuorumCheckpoint {
    pub payload: Vec<u8>,
    pub attestations: Vec<CheckpointAttestation>,
}

impl QuorumCheckpoint {
    /// Pubkeys named by this checkpoint's attestations. Naming is
    /// not authentication — see [`CheckpointAttestation`].
    pub fn signer_pubkeys(&self) -> Vec<[u8; 33]> {
        self.attestations.iter().map(|a| a.pubkey).collect()
    }
}

/// Sign one checkpoint attestation with an operator secret, using
/// the crate's existing Schnorr checkpoint scheme (the production
/// path is `operator::OperatorSigner::sign_checkpoint`; this binds
/// the same context to the force-exit binding root).
pub fn checkpoint_attestation(
    pool_id: &[u8; 32],
    epoch: u32,
    anchored_root: &[u8; 32],
    signer_secret: Scalar,
) -> CheckpointAttestation {
    let ctx = checkpoint_signing_context(pool_id, epoch, anchored_root);
    CheckpointAttestation {
        pubkey: mul_g_ct(signer_secret).to_bytes(),
        signature: prove_schnorr(signer_secret, &ctx).serialize(),
    }
}

/// Build a checkpoint over `registry`'s current root, signed by
/// each secret in `signer_secrets`. Acceptance still requires at
/// least 2 distinct expected operators among the signatures that
/// verify (see [`wallet_verify_binding`]); passing fewer secrets —
/// or secrets whose pubkeys are not expected operators — builds a
/// checkpoint wallets will refuse.
pub fn quorum_checkpoint(
    pool_id: &[u8; 32],
    epoch: u32,
    registry: &BindingRegistry,
    signer_secrets: &[Scalar],
) -> QuorumCheckpoint {
    let root = registry.root();
    QuorumCheckpoint {
        payload: anchor_binding_root(pool_id, epoch, registry).to_vec(),
        attestations: signer_secrets
            .iter()
            .map(|s| checkpoint_attestation(pool_id, epoch, &root, *s))
            .collect(),
    }
}

/// A checkpoint carrying no attestations at all. Wallets always
/// refuse it ([`ForceExitError::CheckpointNotAuthenticated`]); it
/// exists so callers and tests can name the unauthenticated case
/// explicitly instead of fabricating signer lists.
pub fn unsigned_checkpoint(
    pool_id: &[u8; 32],
    epoch: u32,
    registry: &BindingRegistry,
) -> QuorumCheckpoint {
    QuorumCheckpoint {
        payload: anchor_binding_root(pool_id, epoch, registry).to_vec(),
        attestations: Vec::new(),
    }
}

/// Authenticate a checkpoint: decode its MSC1 payload, bind it to
/// `expected_pool_id`, and require at least 2 distinct expected
/// operators whose Schnorr signatures over the payload's
/// pool/epoch/root verify (N3). Returns the authenticated
/// `(epoch, anchored_root)`. Listing the (public) operator keys,
/// an outsider's valid signature, or a genuine operator signature
/// over a different root/epoch counts for nothing. One
/// verification attempt per distinct expected pubkey (the first
/// attestation naming it), so the count is over distinct
/// operators and the work is bounded by the operator set size no
/// matter how many attestations the checkpoint carries. Every
/// path that accepts, records, or compares checkpoints must pass
/// through here (or an equivalent quorum verification) first:
/// an unsigned or invalidly signed payload is attacker-chosen
/// bytes, never operator evidence.
pub fn verify_checkpoint_quorum(
    checkpoint: &QuorumCheckpoint,
    expected_pool_id: &[u8; 32],
    expected_operators: &[[u8; 33]; 3],
) -> FxResult<(u32, [u8; 32])> {
    let (tag, epoch, anchored_root) =
        decode_checkpoint_opreturn(&checkpoint.payload).map_err(|_| ForceExitError::BindingMismatch)?;
    let expected_tag = crate::wal::checkpoint_pool_tag(expected_pool_id);
    match tag {
        Some(t) if t == expected_tag => {}
        _ => return Err(ForceExitError::BindingMismatch),
    }
    let ctx = checkpoint_signing_context(expected_pool_id, epoch, &anchored_root);
    let mut attempted: BTreeSet<[u8; 33]> = BTreeSet::new();
    let mut distinct_attesters: BTreeSet<[u8; 33]> = BTreeSet::new();
    for att in &checkpoint.attestations {
        if !expected_operators.contains(&att.pubkey) || !attempted.insert(att.pubkey) {
            continue;
        }
        let Ok(pk) = AffinePoint::from_bytes(&att.pubkey) else {
            continue;
        };
        if !pk.is_on_curve() {
            continue;
        }
        let Ok(sig) = SchnorrProof::deserialize(&att.signature) else {
            continue;
        };
        if verify_schnorr(pk, &sig, &ctx) {
            distinct_attesters.insert(att.pubkey);
        }
    }
    if distinct_attesters.len() < 2 {
        return Err(ForceExitError::CheckpointNotAuthenticated);
    }
    Ok((epoch, anchored_root))
}

/// Wallet verification against the quorum-signed, MSC1-anchored root.
/// Refuses unauthenticated anchors (see [`verify_checkpoint_quorum`])
/// and stale-epoch anchors (`expected_epoch` is the wallet's
/// current epoch), then checks the proof against the anchored
/// root (T4: no verified vault + binding proof, no acceptance).
pub fn wallet_verify_binding(
    proof: &BindingProof,
    checkpoint: &QuorumCheckpoint,
    expected_pool_id: &[u8; 32],
    expected_operators: &[[u8; 33]; 3],
    expected_epoch: u32,
) -> FxResult<()> {
    let (epoch, anchored_root) =
        verify_checkpoint_quorum(checkpoint, expected_pool_id, expected_operators)?;
    if epoch != expected_epoch {
        return Err(ForceExitError::StaleCheckpoint);
    }
    let leaf = binding_leaf(
        &proof.note_commitment,
        &proof.vault_outpoint,
        proof.denomination_sats,
        proof.network_tag,
    );
    if !verify_merkle_proof(leaf, &proof.merkle, &anchored_root) {
        return Err(ForceExitError::BindingMismatch);
    }
    Ok(())
}

pub fn anchor_binding_root(pool_id: &[u8; 32], epoch: u32, registry: &BindingRegistry) -> [u8; 48] {
    encode_checkpoint_opreturn(pool_id, epoch, &registry.root())
}

/// Equivocation evidence: two quorum-signed checkpoints for one
/// pool and epoch committing to different roots. Publishable and
/// re-verifiable by anyone holding the expected operator set
/// (ss9.6): the full signed checkpoints are the evidence, so a
/// third party can check both signature sets itself. Bare payloads
/// would prove nothing — anyone can encode an MSC1 anchor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EquivocationEvidence {
    pub epoch: u32,
    pub root_a: [u8; 32],
    pub root_b: [u8; 32],
    pub checkpoint_a: QuorumCheckpoint,
    pub checkpoint_b: QuorumCheckpoint,
}

/// Detect operator equivocation between two checkpoints. Both
/// checkpoints must first authenticate against the same expected
/// pool and operator set ([`verify_checkpoint_quorum`]); a
/// checkpoint that is unsigned, invalidly signed, signed below
/// quorum, signed by non-operators, or bound to another pool is
/// ignored (`None`), never treated as equivocation. Without this,
/// anyone could fabricate a conflicting unsigned MSC1 payload —
/// the pool tag is publicly derivable — and trigger equivocation
/// handling against honest operators. M3: because both sides must
/// authenticate for `expected_pool_id`, checkpoints of different
/// pools at the same epoch are never equivocation.
pub fn detect_equivocation(
    a: &QuorumCheckpoint,
    b: &QuorumCheckpoint,
    expected_pool_id: &[u8; 32],
    expected_operators: &[[u8; 33]; 3],
) -> Option<EquivocationEvidence> {
    let (ea, ra) = verify_checkpoint_quorum(a, expected_pool_id, expected_operators).ok()?;
    let (eb, rb) = verify_checkpoint_quorum(b, expected_pool_id, expected_operators).ok()?;
    if ea == eb && ra != rb {
        Some(EquivocationEvidence {
            epoch: ea,
            root_a: ra,
            root_b: rb,
            checkpoint_a: a.clone(),
            checkpoint_b: b.clone(),
        })
    } else {
        None
    }
}

/// T4 acceptance gate: verified vault script AND anchored binding proof
/// AND unspent vault. All three or refusal. The proof must be for the
/// note and the vault outpoint being accepted, not merely some valid
/// binding under the anchored root (a proof for vault B must never
/// validate a note presented against vault A).
#[allow(clippy::too_many_arguments)]
pub fn accept_note(
    expected_vault: &VaultDescriptor,
    expected_vault_outpoint: &Outpoint,
    expected_note_commitment: &[u8; 33],
    script_pubkey: &[u8],
    witness_script: &[u8],
    proof: &BindingProof,
    checkpoint: &QuorumCheckpoint,
    pool_id: &[u8; 32],
    expected_operators: &[[u8; 33]; 3],
    expected_epoch: u32,
    vault_unspent: bool,
) -> FxResult<()> {
    wallet_verify_vault(expected_vault, script_pubkey, witness_script)?;
    if proof.vault_outpoint != *expected_vault_outpoint
        || proof.note_commitment != *expected_note_commitment
    {
        return Err(ForceExitError::BindingMismatch);
    }
    wallet_verify_binding(proof, checkpoint, pool_id, expected_operators, expected_epoch)?;
    if proof.denomination_sats != expected_vault.denomination_sats {
        return Err(ForceExitError::BindingMismatch);
    }
    if !vault_unspent {
        return Err(ForceExitError::BackingSpent);
    }
    Ok(())
}

// --- Double-claim exclusion: GLOBAL per-note + per-nullifier sets ---
//
// One note exits at most once in the whole pool (the A-PROOF
// assumption the design rests on), never once per vault and never
// once per (note, vault) pair. Enforcement lives HERE, in
// `ExitLedger`: because nullifiers are pair-derived
// (`derive_nullifier`), one note has a different nullifier at every
// vault, so the spent-nullifier set alone only enforces
// one-spend-per-pair (delta re-QA N3/N5). The ledger therefore ALSO
// keys exclusion by the note commitment itself (`spent_notes`): a
// second exit for the same note is a `DoubleClaim` regardless of
// which vault or which pair-derived nullifier it presents. This is
// the spend-time half of per-note uniqueness and is independent of
// any single registry; `BindingRegistry::bind` (one binding per
// note) is the issuance-time half (F1). Keying either set by
// (vault, nullifier) would re-open F2.

/// L1 evidence of a confirmed vault spend, as observed by the sync
/// layer in a confirmed block: the vault outpoint consumed as an
/// input, plus the `MCEX` nullifier publication (`EXIT_MARKER` ||
/// nullifier) carried by the same transaction (§5 pair rule).
///
/// Production code constructs this ONLY from scanned confirmed L1
/// transactions; `ExitLedger::import_confirmed_exit` re-verifies it
/// against the binding registry's bound pair and never accepts a
/// caller-supplied note or a bare spend assertion (round-2 / N1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfirmedExitEvidence {
    pub vault_outpoint: Outpoint,
    pub nullifier: [u8; 32],
    pub nullifier_opreturn: Vec<u8>,
}

impl ConfirmedExitEvidence {
    /// Evidence from a confirmed holder-authored exit transaction.
    pub fn from_confirmed_tx(tx: &ExitTx) -> Self {
        Self {
            vault_outpoint: tx.vault_outpoint,
            nullifier: tx.nullifier,
            nullifier_opreturn: tx.nullifier_opreturn.clone(),
        }
    }
    /// Evidence from an L1 scan observation: a spent vault input and
    /// the OP_RETURN published in the spending transaction. The
    /// payload must be exactly `EXIT_MARKER` || 32-byte nullifier.
    pub fn from_l1_observation(
        vault_outpoint: Outpoint,
        nullifier_opreturn: Vec<u8>,
    ) -> FxResult<Self> {
        if nullifier_opreturn.len() != EXIT_MARKER.len() + 32
            || !nullifier_opreturn.starts_with(EXIT_MARKER)
        {
            return Err(ForceExitError::BindingMismatch);
        }
        let mut nullifier = [0u8; 32];
        nullifier.copy_from_slice(&nullifier_opreturn[EXIT_MARKER.len()..]);
        Ok(Self { vault_outpoint, nullifier, nullifier_opreturn })
    }
}

/// Global exit-spent ledger. All state is private (round-2 / N1):
/// the only writers are `import_confirmed_exit` (registry- and
/// evidence-verified) and the L1 harness's mined-exit recording, so
/// no holder of `&mut ExitLedger` can burn a note by inserting into
/// the spent sets directly.
#[derive(Clone, Debug, Default)]
pub struct ExitLedger {
    /// Globally spent nullifiers, across all vaults.
    spent_nullifiers: BTreeSet<[u8; 32]>,
    /// Globally exit-spent NOTES, across all vaults. This set is what
    /// makes uniqueness per-note rather than per-pair (N3/N5).
    spent_notes: BTreeSet<[u8; 33]>,
    /// Audit record: nullifier -> the vault outpoint whose confirmed
    /// spend first spent it. Diagnostic only; exclusion never depends
    /// on the vault.
    first_spent_by: BTreeMap<[u8; 32], ([u8; 32], u32)>,
}

impl ExitLedger {
    pub fn new() -> Self {
        Self::default()
    }
    /// Read-only view of the globally spent nullifiers.
    pub fn spent_nullifiers(&self) -> &BTreeSet<[u8; 32]> {
        &self.spent_nullifiers
    }
    /// Read-only view of the globally exit-spent notes.
    pub fn spent_notes(&self) -> &BTreeSet<[u8; 33]> {
        &self.spent_notes
    }
    /// Read-only audit record (nullifier -> first spending vault).
    pub fn first_spent_by(&self) -> &BTreeMap<[u8; 32], ([u8; 32], u32)> {
        &self.first_spent_by
    }
    /// Mark one verified (note, nullifier, vault) exit spent. Shared
    /// by import and by the L1 harness; per-note AND per-nullifier
    /// exclusion are checked before anything is recorded, so a
    /// refused claim consumes nothing.
    fn mark_spent(
        &mut self,
        note_commitment: &[u8; 33],
        nullifier: [u8; 32],
        vault_outpoint: &Outpoint,
    ) -> FxResult<()> {
        if self.spent_notes.contains(note_commitment)
            || self.spent_nullifiers.contains(&nullifier)
        {
            return Err(ForceExitError::DoubleClaim);
        }
        self.spent_notes.insert(*note_commitment);
        self.spent_nullifiers.insert(nullifier);
        self.first_spent_by
            .insert(nullifier, (vault_outpoint.tx_hash, vault_outpoint.vout));
        Ok(())
    }
    /// Import a confirmed exit from L1 evidence, verified against
    /// the binding registry — never against caller-supplied claims.
    ///
    /// - `None` evidence is a bare nullifier publication (no vault
    ///   spend in the same tx): IGNORED, returns Ok(false), burns
    ///   nothing (part-d A5).
    /// - The note is sourced from the registry's bound pair for the
    ///   spent vault (`BindingRegistry::bound_note_for_vault`); the
    ///   API takes no caller-supplied note, so a lying caller cannot
    ///   name a victim's note against any vault (N1). An evidence
    ///   vault with no bound pair is refused (`BindingMismatch`).
    /// - The evidence nullifier must be the pair-derived nullifier
    ///   of that bound (note, vault) pair (Q1/F3), and the evidence
    ///   OP_RETURN must be exactly `EXIT_MARKER` || nullifier.
    /// - Per-note uniqueness (N3/N5): if the bound note already
    ///   exit-spent — under any vault, via any registry view — the
    ///   import is a `DoubleClaim`.
    ///
    /// Every refusal is checked before any mutation: a refused
    /// import spends nothing.
    pub fn import_confirmed_exit(
        &mut self,
        registry: &BindingRegistry,
        evidence: Option<&ConfirmedExitEvidence>,
    ) -> FxResult<bool> {
        let Some(ev) = evidence else {
            return Ok(false);
        };
        // Registry-sourced bound pair: the ONLY note this vault's
        // confirmed spend may burn.
        let bound_note = registry
            .bound_note_for_vault(&ev.vault_outpoint)
            .ok_or(ForceExitError::BindingMismatch)?;
        if ev.nullifier != derive_nullifier(&bound_note, &ev.vault_outpoint) {
            return Err(ForceExitError::BindingMismatch);
        }
        let mut expected_opreturn = Vec::with_capacity(EXIT_MARKER.len() + 32);
        expected_opreturn.extend_from_slice(EXIT_MARKER);
        expected_opreturn.extend_from_slice(&ev.nullifier);
        if ev.nullifier_opreturn != expected_opreturn {
            return Err(ForceExitError::BindingMismatch);
        }
        self.mark_spent(&bound_note, ev.nullifier, &ev.vault_outpoint)?;
        Ok(true)
    }
    /// Record a vault spend the L1 layer itself confirmed (the
    /// harness removed the UTXO after verifying the on-chain vault,
    /// the pair-derived nullifier and the holder preimage). Module-
    /// private: external callers must go through the registry- and
    /// evidence-verified `import_confirmed_exit`.
    fn record_mined_exit(&mut self, pkg: &ExitPackage) -> FxResult<()> {
        if pkg.nullifier != derive_nullifier(&pkg.note_commitment, &pkg.vault_outpoint) {
            return Err(ForceExitError::BindingMismatch);
        }
        self.mark_spent(&pkg.note_commitment, pkg.nullifier, &pkg.vault_outpoint)
    }
    /// Whether this nullifier has been spent anywhere in the pool.
    pub fn is_nullifier_spent(&self, nullifier: &[u8; 32]) -> bool {
        self.spent_nullifiers.contains(nullifier)
    }
    /// Whether this NOTE has exit-spent anywhere in the pool, under
    /// any vault and any pair-derived nullifier (per-note uniqueness).
    pub fn is_note_spent(&self, note_commitment: &[u8; 33]) -> bool {
        self.spent_notes.contains(note_commitment)
    }
    /// Whether the note is exit-spent. The answer is GLOBAL: once its
    /// nullifier is spent, the note is spent no matter which vault the
    /// claim is presented against (`_op` is kept for call-site clarity
    /// and is deliberately not part of the key).
    pub fn is_exit_spent(&self, _op: &Outpoint, nullifier: &[u8; 32]) -> bool {
        self.is_nullifier_spent(nullifier)
    }
}

// --- Template hygiene (ss9.7/12.5) ---

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PresignedTemplate {
    pub sighash_type: u8,
    pub has_holder_anchor: bool,
    /// Per-vault ephemeral operator key ids, used ONLY where template
    /// paths exist. Deletion assumption recorded verbatim:
    /// ASSUMPTION (unverifiable): at least 1-of-3 operators honestly
    /// deleted their per-vault 3-of-3 ephemeral share after verifying
    /// the template graph (ss9.2 Fact 1, R-A6). Path 2 needs no
    /// template and no such assumption.
    pub ephemeral_operator_keys: Vec<[u8; 33]>,
}

pub fn validate_template(t: &PresignedTemplate) -> FxResult<()> {
    if t.sighash_type != SIGHASH_ALL_ANYONECANPAY {
        return Err(ForceExitError::TemplateNotAnyoneCanPay);
    }
    if !t.has_holder_anchor {
        return Err(ForceExitError::TemplateMissingAnchor);
    }
    if t.ephemeral_operator_keys.len() > 3 {
        return Err(ForceExitError::CountTooLarge);
    }
    Ok(())
}

// --- All-operators-absent regtest-style harness ---

/// Minimal L1 state machine standing in for regtest/omnicored in unit
/// tests: a UTXO set plus a miner that confirms fee-adequate txs once
/// their CLTV matures. Operators can be simulated permanently absent:
/// the cooperative path then always fails and only the holder+miner
/// unilateral exit can confirm.
#[derive(Clone, Debug)]
pub struct L1Harness {
    pub height: u32,
    pub utxos: BTreeMap<( [u8; 32], u32), (VaultDescriptor, u64)>,
    pub ledger: ExitLedger,
    pub operators_alive: bool,
}

impl L1Harness {
    pub fn new(height: u32) -> Self {
        Self { height, utxos: BTreeMap::new(), ledger: ExitLedger::new(), operators_alive: true }
    }
    pub fn fund_vault(&mut self, op: Outpoint, vault: VaultDescriptor) {
        self.utxos.insert((op.tx_hash, op.vout), (vault.clone(), vault.denomination_sats));
    }
    pub fn kill_all_operators(&mut self) {
        self.operators_alive = false;
    }
    pub fn advance_to(&mut self, height: u32) {
        self.height = height;
    }
    pub fn is_unspent(&self, op: &Outpoint) -> bool {
        self.utxos.contains_key(&(op.tx_hash, op.vout))
    }
    /// Attempt a cooperative spend. With operators dead this always
    /// fails (no quorum), which is exactly the quorum-death premise.
    pub fn try_cooperative_spend(&mut self, op: &Outpoint, holder_signs: bool) -> FxResult<()> {
        let (vault, _) = self.utxos.get(&(op.tx_hash, op.vout)).cloned().ok_or(ForceExitError::BackingSpent)?;
        let ops = if self.operators_alive { 2 } else { 0 };
        verify_spend(&vault, 0, &SpendAttempt::Cooperative { holder_signs, operator_signers: ops })?;
        self.utxos.remove(&(op.tx_hash, op.vout));
        Ok(())
    }
    /// Mine a holder-authored unilateral exit with NO operator
    /// involvement. Fails loudly if backing was swept/spent.
    pub fn mine_unilateral_exit(&mut self, pkg: &ExitPackage, fee_rate: u64) -> FxResult<ExitTx> {
        // Globally-spent nullifier OR note (per-note uniqueness,
        // N3): refuse before touching the UTXO set, so a rejected
        // double claim never consumes the second vault. A second
        // pair-consistent package for the same note carries a fresh
        // pair-derived nullifier, so the note check is the one that
        // refuses it.
        if self.ledger.is_nullifier_spent(&pkg.nullifier)
            || self.ledger.is_note_spent(&pkg.note_commitment)
        {
            return Err(ForceExitError::DoubleClaim);
        }
        let key = (pkg.vault_outpoint.tx_hash, pkg.vault_outpoint.vout);
        let (onchain_vault, _) = self.utxos.get(&key).cloned().ok_or(ForceExitError::BackingSpent)?;
        if onchain_vault != pkg.vault {
            return Err(ForceExitError::ScriptMismatch);
        }
        let tx = build_unilateral_exit(pkg, fee_rate, self.height)?;
        // The harness itself is the L1 evidence: it verified the
        // on-chain vault above and `build_unilateral_exit` verified
        // the (note, vault) pair and the holder preimage. Record
        // before consuming the UTXO so a refused recording leaves
        // the backing untouched.
        self.ledger.record_mined_exit(pkg)?;
        self.utxos.remove(&key);
        Ok(tx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ops() -> [[u8; 33]; 3] {
        [synthetic_pubkey(b"op1"), synthetic_pubkey(b"op2"), synthetic_pubkey(b"op3")]
    }
    fn op_secrets() -> [Scalar; 3] {
        [synthetic_secret(b"op1"), synthetic_secret(b"op2"), synthetic_secret(b"op3")]
    }
    fn holder() -> [u8; 33] {
        synthetic_pubkey(b"holder-A")
    }

    /// E2E (acceptance): all operators permanently absent; exit completes
    /// with holder key + miner only, after the timelock.
    #[test]
    fn e2e_exit_with_all_operators_absent() {
        let seed = [7u8; 32];
        let plan = plan_direct_pegin(110_000, holder(), ops(), 800_000, &seed).unwrap();
        assert_eq!(plan.uncovered_remainder_sats, 0);
        assert_pegin_mints_exit_alongside(&plan).unwrap();
        let mut l1 = L1Harness::new(800_000);
        for (op, v) in &plan.vaults {
            l1.fund_vault(*op, v.clone());
        }
        l1.kill_all_operators();
        // Cooperative path is dead with the quorum.
        let (op0, v0) = &plan.vaults[0];
        assert_eq!(
            l1.try_cooperative_spend(op0, true),
            Err(ForceExitError::MissingOperatorQuorum)
        );
        // Exit before CLTV must fail.
        assert_eq!(
            l1.mine_unilateral_exit(&plan.exit_packages[0], 2),
            Err(ForceExitError::CltvNotMature)
        );
        l1.advance_to(v0.cltv_height);
        // Holder + miner only: no operator signature or cooperation.
        let tx = l1.mine_unilateral_exit(&plan.exit_packages[0], 2).unwrap();
        assert!(tx.payout_sats > 0);
        assert_eq!(tx.anchor_sats, CPFP_ANCHOR_SATS);
        assert!(tx.nullifier_opreturn.starts_with(EXIT_MARKER));
        assert!(!l1.is_unspent(op0));
        assert!(l1.ledger.is_exit_spent(op0, &plan.exit_packages[0].nullifier));
    }

    /// Hardening 1 (sweep-proof / Rule A): operators alone cannot sweep.
    #[test]
    fn attack_operator_only_sweep_refused() {
        let vault = VaultDescriptor::new(
            VaultOuterForm::P2wsh, 100_000, holder(), ops(), 800_000, sha256(&[9u8; 32]),
        ).unwrap();
        assert_eq!(
            verify_spend(&vault, u32::MAX, &SpendAttempt::OperatorOnly { operator_signers: 3 }),
            Err(ForceExitError::OperatorOnlyPath)
        );
        // Even a "cooperative" spend missing the holder is operator-only.
        assert_eq!(
            verify_spend(&vault, u32::MAX, &SpendAttempt::Cooperative { holder_signs: false, operator_signers: 3 }),
            Err(ForceExitError::MissingHolderSig)
        );
        // Wallet verification rejects any script that is not canonical v2.
        let spk = vault.script_pubkey().unwrap();
        let mut tampered = vault.witness_script();
        tampered.push(0x69);
        assert_eq!(wallet_verify_vault(&vault, &spk, &tampered), Err(ForceExitError::ScriptMismatch));
        let ws = vault.witness_script();
        assert!(wallet_verify_vault(&vault, &spk, &ws).is_ok());
        // P2WSH default; Taproot/covenant fail closed (ruling 8, parked).
        assert_eq!(VaultOuterForm::default_form(), VaultOuterForm::P2wsh);
        assert_eq!(VaultOuterForm::TaprootNums.script_pubkey(&ws), Err(ForceExitError::TaprootNotAuthorised));
        assert_eq!(VaultOuterForm::CovenantFuture.script_pubkey(&ws), Err(ForceExitError::CovenantNotActivated));
        assert_eq!(FORCE_EXIT_ACTIVATION_BLOCK, i32::MAX);
    }

    /// Hardening 2 (supersession / Rule A): stale exit cannot override a
    /// rotated one; the old UTXO is void, and the ladder decrements.
    #[test]
    fn attack_stale_exit_after_rotation_refused() {
        let seed = [3u8; 32];
        let plan = plan_direct_pegin(100_000, holder(), ops(), 800_000, &seed).unwrap();
        let old_pkg = plan.exit_packages[0].clone();
        let new_holder = synthetic_pubkey(b"holder-B");
        let new_op = Outpoint { tx_hash: [0xAB; 32], vout: 0 };
        let rot = plan_rotation(&plan.vaults[0], new_op, new_holder, sha256(&[5u8; 32])).unwrap();
        verify_rotation_outputs(&plan.vaults[0].1, &rot.new_vault, &new_holder, &sha256(&[5u8; 32])).unwrap();
        assert!(rot.new_vault.cltv_height < plan.vaults[0].1.cltv_height);
        // Simulate rotation confirming: old spent, new funded.
        let mut l1 = L1Harness::new(800_000);
        l1.fund_vault(new_op, rot.new_vault.clone());
        l1.advance_to(plan.vaults[0].1.cltv_height + 10);
        assert_eq!(l1.mine_unilateral_exit(&old_pkg, 2), Err(ForceExitError::BackingSpent));
        // Rotation finality + intra-epoch exposure display.
        assert_eq!(exposure_for(1), Exposure::IntraEpochMaliceUncovered);
        assert_eq!(exposure_for(ROTATION_CONFIRMATIONS), Exposure::RotatedFinal);
        // Batched rotation with one exhausted vault falls back per-vault.
        let (_ok, _bad) = plan_batched_rotation(&[(
            plan.vaults[0].0, plan.vaults[0].1.clone(), new_op, new_holder, sha256(&[6u8; 32]),
        )]);
    }

    /// Hardening 3 (double-claim / Rule A): bare nullifier burns nothing;
    /// a second claim of the same nullifier is refused against ANY
    /// vault (F2: the set is global, never keyed by (vault, nullifier));
    /// double assignment of one vault to two notes is refused, and one
    /// note cannot be bound to two vaults (F1).
    #[test]
    fn attack_double_claim_and_bare_nullifier_refused() {
        let mut ledger = ExitLedger::new();
        let op = Outpoint { tx_hash: [1u8; 32], vout: 0 };
        let other_vault = Outpoint { tx_hash: [3u8; 32], vout: 1 };
        let mut note_c = [0u8; 33];
        note_c[0] = 2;
        note_c[1] = 7;
        let nf = derive_nullifier(&note_c, &op);
        // Import verifies L1 evidence against the registry's bound
        // pair (N1): bind note_c -> op, then present scan evidence.
        let mut import_reg = BindingRegistry::new(0);
        import_reg.bind(&note_c, &op, 100_000).unwrap();
        let ev = |vault: Outpoint, nullifier: [u8; 32]| {
            let mut payload = EXIT_MARKER.to_vec();
            payload.extend_from_slice(&nullifier);
            ConfirmedExitEvidence::from_l1_observation(vault, payload).unwrap()
        };
        assert_eq!(ledger.import_confirmed_exit(&import_reg, None), Ok(false));
        assert!(!ledger.is_exit_spent(&op, &nf));
        assert_eq!(ledger.import_confirmed_exit(&import_reg, Some(&ev(op, nf))), Ok(true));
        assert_eq!(
            ledger.import_confirmed_exit(&import_reg, Some(&ev(op, nf))),
            Err(ForceExitError::DoubleClaim)
        );
        // Same nullifier against another vault: that vault has no
        // bound pair for this note (and the pair check would fail),
        // so the import is refused and spends nothing further.
        assert!(ledger.import_confirmed_exit(&import_reg, Some(&ev(other_vault, nf))).is_err());
        assert!(ledger.is_nullifier_spent(&nf));
        assert!(ledger.is_exit_spent(&other_vault, &nf));

        let mut reg = BindingRegistry::new(0);
        let mut note = [0u8; 33];
        note[0] = 2;
        assert!(reg.bind(&note, &op, 100_000).is_ok());
        assert_eq!(reg.bind(&note, &op, 100_000), Err(ForceExitError::DoubleClaim));
        assert_eq!(reg.bind(&note, &other_vault, 100_000), Err(ForceExitError::DoubleClaim));
        assert_eq!(reg.binding_index_for_note(&note), Some(0));
    }

    /// Negative tests: wrong/absent user material fails closed; exit
    /// against swept backing fails loudly.
    #[test]
    fn negative_missing_or_wrong_holder_material_fails_closed() {
        let vault = VaultDescriptor::new(
            VaultOuterForm::P2wsh, 100_000, holder(), ops(), 800_000, sha256(&[9u8; 32]),
        ).unwrap();
        assert_eq!(
            verify_spend(&vault, vault.cltv_height, &SpendAttempt::UnilateralExit { holder_signs: true, preimage: None }),
            Err(ForceExitError::MissingPreimage)
        );
        assert_eq!(
            verify_spend(&vault, vault.cltv_height, &SpendAttempt::UnilateralExit { holder_signs: true, preimage: Some([1u8; 32]) }),
            Err(ForceExitError::BadPreimage)
        );
        assert_eq!(
            verify_spend(&vault, vault.cltv_height, &SpendAttempt::UnilateralExit { holder_signs: false, preimage: Some([9u8; 32]) }),
            Err(ForceExitError::MissingHolderSig)
        );
        // Swept backing: vault never funded -> loud BackingSpent.
        let seed = [8u8; 32];
        let plan = plan_direct_pegin(100_000, holder(), ops(), 800_000, &seed).unwrap();
        let mut l1 = L1Harness::new(900_000);
        assert_eq!(
            l1.mine_unilateral_exit(&plan.exit_packages[0], 2),
            Err(ForceExitError::BackingSpent)
        );
    }

    /// Rule A: mis-issuance / equivocation / wrong-root binding attacks.
    #[test]
    fn attack_misissuance_and_equivocation_detected() {
        let seed = [4u8; 32];
        let plan = plan_direct_pegin(200_000, holder(), ops(), 800_000, &seed).unwrap();
        let pool_id = [42u8; 32];
        let mut reg = BindingRegistry::new(0);
        let mut idxs = Vec::new();
        for pkg in &plan.exit_packages {
            idxs.push(reg.bind(&pkg.note_commitment, &pkg.vault_outpoint, pkg.vault.denomination_sats).unwrap());
        }
        let anchor = anchor_binding_root(&pool_id, 7, &reg);
        let secrets = op_secrets();
        let checkpoint = quorum_checkpoint(&pool_id, 7, &reg, &secrets[..2]);
        assert_eq!(checkpoint.payload, anchor.to_vec());
        let proof = BindingProof {
            note_commitment: plan.exit_packages[0].note_commitment,
            vault_outpoint: plan.exit_packages[0].vault_outpoint,
            denomination_sats: plan.exit_packages[0].vault.denomination_sats,
            network_tag: 0,
            merkle: reg.prove(idxs[0]).unwrap(),
        };
        assert!(wallet_verify_binding(&proof, &checkpoint, &pool_id, &ops(), 7).is_ok());
        // Wrong pool / wrong vault / wrong amount all refused.
        assert_eq!(wallet_verify_binding(&proof, &checkpoint, &[99u8; 32], &ops(), 7), Err(ForceExitError::BindingMismatch));
        let mut bad = BindingProof {
            note_commitment: proof.note_commitment,
            vault_outpoint: Outpoint { tx_hash: [0xEE; 32], vout: 9 },
            denomination_sats: proof.denomination_sats,
            network_tag: 0,
            merkle: reg.prove(idxs[0]).unwrap(),
        };
        assert_eq!(wallet_verify_binding(&bad, &checkpoint, &pool_id, &ops(), 7), Err(ForceExitError::BindingMismatch));
        bad.vault_outpoint = proof.vault_outpoint;
        bad.denomination_sats = 10_000;
        assert_eq!(wallet_verify_binding(&bad, &checkpoint, &pool_id, &ops(), 7), Err(ForceExitError::BindingMismatch));
        // T4: spent vault refused even with a valid proof.
        let (accepted_op, v) = &plan.vaults[0];
        let spk = v.script_pubkey().unwrap();
        let ws = v.witness_script();
        let accepted_note = &plan.exit_packages[0].note_commitment;
        assert_eq!(
            accept_note(v, accepted_op, accepted_note, &spk, &ws, &proof, &checkpoint, &pool_id, &ops(), 7, false),
            Err(ForceExitError::BackingSpent)
        );
        assert!(accept_note(v, accepted_op, accepted_note, &spk, &ws, &proof, &checkpoint, &pool_id, &ops(), 7, true).is_ok());
        // Equivocation: same pool, same epoch, different root, both
        // quorum-signed. An unsigned conflicting payload must NOT be
        // treated as equivocation — anyone can encode an MSC1 anchor.
        let conflicting = quorum_checkpoint(&pool_id, 7, &BindingRegistry::new(0), &secrets[..2]);
        let ev = detect_equivocation(&checkpoint, &conflicting, &pool_id, &ops())
            .expect("equivocation must be detected");
        assert_eq!(ev.epoch, 7);
        let unsigned_conflicting = unsigned_checkpoint(&pool_id, 7, &BindingRegistry::new(0));
        assert!(detect_equivocation(&checkpoint, &unsigned_conflicting, &pool_id, &ops()).is_none());
        // Single-leaf and multi-index proofs verify (root/prove consistency).
        for (i, pkg) in plan.exit_packages.iter().enumerate() {
            let p = BindingProof {
                note_commitment: pkg.note_commitment,
                vault_outpoint: pkg.vault_outpoint,
                denomination_sats: pkg.vault.denomination_sats,
                network_tag: 0,
                merkle: reg.prove(idxs[i]).unwrap(),
            };
            assert!(wallet_verify_binding(&p, &checkpoint, &pool_id, &ops(), 7).is_ok(), "index {i}");
        }
    }

    /// N3 (PR #475 re-audit): a checkpoint that merely lists the
    /// public operator keys — no valid signatures — must be
    /// refused, as must one signed below the 2-of-3 threshold; a
    /// correctly signed checkpoint is accepted.
    #[test]
    fn attack_forged_checkpoint_listing_operator_keys_refused() {
        let pool_id = [42u8; 32];
        let mut reg = BindingRegistry::new(0);
        let mut note = [0u8; 33];
        note[0] = 2;
        note[1] = 5;
        let vault = Outpoint { tx_hash: [9u8; 32], vout: 0 };
        let idx = reg.bind(&note, &vault, 100_000).unwrap();
        let proof = BindingProof {
            note_commitment: note,
            vault_outpoint: vault,
            denomination_sats: 100_000,
            network_tag: 0,
            merkle: reg.prove(idx).unwrap(),
        };
        let secrets = op_secrets();
        // (c) Correctly signed by 2-of-3 (and by 3-of-3): accepted.
        let good = quorum_checkpoint(&pool_id, 7, &reg, &secrets[..2]);
        assert!(wallet_verify_binding(&proof, &good, &pool_id, &ops(), 7).is_ok());
        let good3 = quorum_checkpoint(&pool_id, 7, &reg, &secrets);
        assert!(wallet_verify_binding(&proof, &good3, &pool_id, &ops(), 7).is_ok());
        // (a) Lists both operator pubkeys over the correct payload
        // but bears no valid signature (empty and garbage bytes):
        // refused. The old key-listing acceptance passed this.
        for signature in [Vec::new(), vec![0xABu8; 65]] {
            let forged = QuorumCheckpoint {
                payload: anchor_binding_root(&pool_id, 7, &reg).to_vec(),
                attestations: vec![
                    CheckpointAttestation { pubkey: ops()[0], signature: signature.clone() },
                    CheckpointAttestation { pubkey: ops()[1], signature },
                ],
            };
            assert_eq!(
                wallet_verify_binding(&proof, &forged, &pool_id, &ops(), 7),
                Err(ForceExitError::CheckpointNotAuthenticated)
            );
        }
        // (a) No attestations at all: refused.
        assert_eq!(
            wallet_verify_binding(&proof, &unsigned_checkpoint(&pool_id, 7, &reg), &pool_id, &ops(), 7),
            Err(ForceExitError::CheckpointNotAuthenticated)
        );
        // (b) One valid operator signature is below quorum: refused.
        let one = quorum_checkpoint(&pool_id, 7, &reg, &secrets[..1]);
        assert_eq!(
            wallet_verify_binding(&proof, &one, &pool_id, &ops(), 7),
            Err(ForceExitError::CheckpointNotAuthenticated)
        );
        // (b) The same operator signing twice is still one distinct
        // attester: refused.
        let dup = quorum_checkpoint(&pool_id, 7, &reg, &[secrets[0], secrets[0]]);
        assert_eq!(
            wallet_verify_binding(&proof, &dup, &pool_id, &ops(), 7),
            Err(ForceExitError::CheckpointNotAuthenticated)
        );
        // Valid signatures from non-operators count for nothing.
        let outsiders = [synthetic_secret(b"mallory"), synthetic_secret(b"eve")];
        let forged = quorum_checkpoint(&pool_id, 7, &reg, &outsiders);
        assert_eq!(
            wallet_verify_binding(&proof, &forged, &pool_id, &ops(), 7),
            Err(ForceExitError::CheckpointNotAuthenticated)
        );
        // Genuine operator signatures over a different epoch do not
        // authenticate this payload (the context binds pool/epoch/root).
        let mut transplanted = quorum_checkpoint(&pool_id, 7, &reg, &secrets[..2]);
        transplanted.payload = anchor_binding_root(&pool_id, 8, &reg).to_vec();
        assert_eq!(
            wallet_verify_binding(&proof, &transplanted, &pool_id, &ops(), 8),
            Err(ForceExitError::CheckpointNotAuthenticated)
        );
    }

    #[test]
    fn pegins_denominations_templates_and_fees() {
        let (d, r) = decompose_denominations(1_234_567).unwrap();
        assert_eq!(d.iter().sum::<u64>() + r, 1_234_567);
        assert_eq!(r, 4_567);
        assert_eq!(decompose_denominations(0), Err(ForceExitError::ZeroAmount));
        // Remainder is disclosed uncovered, never minted.
        let seed = [1u8; 32];
        let plan = plan_direct_pegin(105_000, holder(), ops(), 800_000, &seed).unwrap();
        assert_eq!(plan.uncovered_remainder_sats, 5_000);
        assert_pegin_mints_exit_alongside(&plan).unwrap();
        // Batching caps at VAULT_BATCH_SIZE.
        assert!(plan.funding_batches.iter().all(|b| b.len() <= VAULT_BATCH_SIZE));
        // Template hygiene: ANYONECANPAY + anchor mandatory.
        assert!(validate_template(&PresignedTemplate {
            sighash_type: SIGHASH_ALL_ANYONECANPAY, has_holder_anchor: true,
            ephemeral_operator_keys: vec![],
        }).is_ok());
        assert_eq!(
            validate_template(&PresignedTemplate {
                sighash_type: 0x01, has_holder_anchor: true, ephemeral_operator_keys: vec![],
            }),
            Err(ForceExitError::TemplateNotAnyoneCanPay)
        );
        assert_eq!(
            validate_template(&PresignedTemplate {
                sighash_type: SIGHASH_ALL_ANYONECANPAY, has_holder_anchor: false,
                ephemeral_operator_keys: vec![],
            }),
            Err(ForceExitError::TemplateMissingAnchor)
        );
        // CPFP: child must cover the package shortfall.
        assert_eq!(cpfp_child_fee(180, 110, 10, 900).unwrap(), 2_000);
        // CLTV ladder exhausts at the floor and fails closed.
        let mut v = VaultDescriptor::new(
            VaultOuterForm::P2wsh, 10_000, holder(), ops(), 800_000, sha256(&[2u8; 32]),
        ).unwrap();
        let mut err = None;
        for _ in 0..64 {
            match v.rebind(holder(), sha256(&[2u8; 32])) {
                Ok(nv) => v = nv,
                Err(e) => { err = Some(e); break; }
            }
        }
        assert_eq!(err, Some(ForceExitError::CltvScheduleExhausted));
    }
}


