//! Holder-side production wallet for the #306 force-exit.
//!
//! `force_exit` proves a holder *can* exit alone and [`crate::exit_l1`]
//! serializes+signs an [`ExitTx`] descriptor in one step. What a real
//! wallet still needed — and what this module adds, without touching
//! the settlement/validation path (`ExitLedger`, rotation, binding
//! registry) or any activation parameter — is the holder flow around
//! that serializer:
//!
//! 1. **Position + current vault state in, exact unsigned L1 bytes
//!    out** ([`build_unsigned_exit`]). An [`ExitPosition`] is the
//!    holder's mirrored [`ExitPackage`] plus the holder's own L1
//!    payout and CPFP-anchor [`Address`]es; a [`VaultUtxoState`] is
//!    the vault UTXO as currently observed on L1. The builder refuses
//!    unless the observed UTXO *is* the position's vault — same
//!    outpoint, same value (the pegged amount, i.e. the vault
//!    denomination), same P2WSH scriptPubKey, unspent — so a stale
//!    package whose backing was rotated or spent can never produce a
//!    spend against the wrong UTXO. The output is deterministic:
//!    identical (position, vault state, fee rate, height) always
//!    yields identical unsigned bytes and an identical BIP143
//!    sighash, which is what an air-gapped / hardware signer signs.
//! 2. **Strict raw-byte parsing** ([`parse_unsigned_exit_raw`],
//!    [`parse_signed_exit_raw`]). Bytes are accepted only if they
//!    deserialize *and* re-serialize to exactly themselves (canonical
//!    CompactSizes, no trailing bytes, no truncation) *and* match the
//!    strict exit shape. Malformed input is refused, never repaired:
//!    no field is defaulted, clamped, or guessed.
//! 3. **Finalize + pre-broadcast audit** ([`finalize_exit`],
//!    [`audit_signed_exit`]). Finalizing re-parses the unsigned bytes,
//!    pins every field against the position, signs through
//!    `exit_l1`'s serializer, and proves the signed transaction
//!    stripped of its witness is byte-identical to the unsigned bytes
//!    the holder reviewed — the reviewed bytes are the spent bytes.
//!
//! Exit transaction shape (pinned from `force_exit`, unchanged):
//! version 2, a single input spending the vault outpoint with
//! `nSequence = EXIT_SEQUENCE` (0xFFFF_FFFE, `force_exit.rs`
//! `EXIT_SEQUENCE`), `nLockTime = cltv_height` — an **absolute
//! block-height CLTV** (`OP_CHECKLOCKTIMEVERIFY` in the vault witness
//! script); there is no CSV / relative timelock anywhere in the vault
//! script or the exit. Three outputs in order: the holder payout,
//! a zero-value `OP_RETURN "MCEX" || nullifier`, and the
//! holder-controlled CPFP anchor of `CPFP_ANCHOR_SATS`. The fee is
//! paid from the vault itself: `payout + anchor + fee == pegged
//! amount` exactly, with `fee = EXIT_TX_MAX_VSIZE_VB * fee_rate` as
//! computed by `force_exit::build_unilateral_exit` (the single
//! source of fee accounting). The bound covers the signed
//! transaction's true vsize for every standard destination, so
//! `fee_sats >= true_vsize * fee_rate` holds for the bytes that
//! relay (540-F4); [`audit_signed_exit`] re-checks it against the
//! parsed transaction's measured vsize.
//!
//! **Payout floor (wallet policy, documented here):** the payout
//! output may never fall below [`MIN_PAYOUT_SATS`] = 5_460 sats
//! (10x the conservative 546-sat dust bound `exit_l1` applies). If
//! the requested fee would eat the pegged amount below that floor
//! the build is refused with [`ExitWalletError::FeeEatsPayoutFloor`]
//! — the fee is never silently clamped (a clamped fee strands the
//! exit in the mempool) and the payout is never silently shrunk
//! (that would burn the holder's peg). The holder's remedies are a
//! lower fee rate, waiting out the fee market, or CPFP from external
//! funds via the anchor after broadcast. [`max_fee_sats`] exposes
//! the exact fee budget the floor leaves for a given pegged amount.

use mastercoin_tx::{bip143_p2wsh_sighash, validate_compressed_pubkey, verify_ecdsa_der};
use mastercoin_wire::address::Address;
use mastercoin_wire::tx::{OutPoint as WireOutPoint, Transaction, TxIn, TxOut};
use mastercoin_wire::Network;

use crate::exit_l1::{
    is_standard_spendable_script, nullifier_opreturn_script, parse_exit_transaction,
    parse_mcex_opreturn, serialize_exit_tx, validate_exit_tx, ExitL1Error, ParsedExit,
    SerializedExit, DUST_LIMIT_SATS, SIGHASH_ALL,
};
use crate::force_exit::{
    build_unilateral_exit, derive_nullifier, ExitPackage, ExitTx, ForceExitError, Outpoint,
    CPFP_ANCHOR_SATS, EXIT_MARKER, EXIT_SEQUENCE,
};
use crate::secp256k1::AffinePoint;
use crate::sha256::sha256;

/// Payout floor: no wallet-built (or wallet-audited) exit may pay the
/// holder less than this. See the module docs for the policy.
pub const MIN_PAYOUT_SATS: u64 = 10 * DUST_LIMIT_SATS; // 5_460
/// `nLockTime` values from this value up are timestamps, not block
/// heights (BIP65). An exit locktime must be a height.
pub const LOCKTIME_HEIGHT_THRESHOLD: u32 = 500_000_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExitWalletError {
    ForceExit(ForceExitError),
    L1(ExitL1Error),
    /// Fee rate of zero: refused rather than silently raised to 1.
    ZeroFeeRate,
    /// The requested fee would push the payout below `MIN_PAYOUT_SATS`.
    FeeEatsPayoutFloor {
        payout_sats: u64,
        floor_sats: u64,
        /// Largest fee the floor permits for this pegged amount.
        max_fee_sats: u64,
    },
    /// The pegged amount cannot fund anchor + floor at all.
    PegTooSmallForFloor { pegged_sats: u64 },
    /// Observed vault UTXO is already spent.
    VaultSpent,
    /// Observed vault UTXO outpoint is not the position's vault.
    VaultOutpointMismatch,
    /// Observed vault UTXO value is not the pegged amount.
    VaultValueMismatch { expected: u64, actual: u64 },
    /// Observed vault UTXO scriptPubKey is not the position's vault script.
    VaultScriptMismatch,
    /// Raw bytes do not deserialize (truncated, trailing, bad counts).
    MalformedSerialization(String),
    /// Bytes deserialize but are not the canonical serialization of
    /// the transaction they decode to.
    NonCanonicalSerialization,
    /// Bytes decode to a transaction that is not the strict exit shape.
    NotAnExitTx(&'static str),
    /// A field disagrees with the position it was audited against.
    PositionMismatch(&'static str),
    /// A payout/anchor address is not on the position's expected
    /// network (540-F2). P2WPKH scriptPubKeys are byte-identical
    /// across networks, so this is checked on the `Address`, never
    /// inferred from the script.
    NetworkMismatch(&'static str),
    /// A holder/operator pubkey is not a valid compressed
    /// secp256k1 point (540-F3).
    InvalidPubkey(&'static str),
    /// The witness signature does not verify as strict DER, low-S
    /// ECDSA by the holder over the BIP-143 SIGHASH_ALL digest of
    /// exactly these bytes (540-F1).
    InvalidSignature,
    /// `fee_sats` does not cover the signed transaction's true
    /// vsize at the audited fee rate (540-F4).
    FeeBelowTrueVsize {
        fee_sats: u64,
        vsize: u64,
        fee_rate_sat_per_vb: u64,
        required_sats: u64,
    },
}

impl std::fmt::Display for ExitWalletError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ForceExit(e) => write!(f, "force-exit check failed: {e}"),
            Self::L1(e) => write!(f, "L1 serialization failed: {e}"),
            Self::FeeEatsPayoutFloor {
                payout_sats,
                floor_sats,
                max_fee_sats,
            } => write!(
                f,
                "fee would leave payout {payout_sats} below floor {floor_sats}; \
                 max fee for this peg is {max_fee_sats} sats"
            ),
            other => write!(f, "{other:?}"),
        }
    }
}
impl std::error::Error for ExitWalletError {}
impl From<ForceExitError> for ExitWalletError {
    fn from(e: ForceExitError) -> Self {
        Self::ForceExit(e)
    }
}
impl From<ExitL1Error> for ExitWalletError {
    fn from(e: ExitL1Error) -> Self {
        Self::L1(e)
    }
}

pub type ExitWalletResult<T> = Result<T, ExitWalletError>;

/// Largest fee a wallet exit may pay from a peg of `pegged_sats`
/// while keeping `payout >= MIN_PAYOUT_SATS` and the full CPFP
/// anchor. `None` when the peg cannot fund anchor + floor at all.
pub fn max_fee_sats(pegged_sats: u64) -> Option<u64> {
    pegged_sats
        .checked_sub(CPFP_ANCHOR_SATS)?
        .checked_sub(MIN_PAYOUT_SATS)
}

/// 540-F3 curve-membership gate for one vault pubkey slot.
///
/// The key must decode as a compressed secp256k1 point and that
/// point must satisfy `is_on_curve()` (`y^2 == x^3 + 7 (mod p)`,
/// not the point at infinity). `validate_compressed_pubkey`
/// (the signing crate's decoder) and `AffinePoint::from_bytes`
/// (this crate's decoder) must agree: a `0x04` prefix in a
/// 33-byte slot, an `x >= p`, the all-zero/infinity encoding, or
/// an `x` whose `x^3 + 7` is a quadratic non-residue is refused
/// with [`ExitWalletError::InvalidPubkey`]. Removing this check
/// lets a mirrored package carrying such a key build an
/// `UnsignedExit` that SegWit `STRICTENC` can never accept.
fn require_on_curve_pubkey(
    pubkey: &[u8; 33],
    label: &'static str,
) -> ExitWalletResult<()> {
    validate_compressed_pubkey(pubkey)
        .map_err(|_| ExitWalletError::InvalidPubkey(label))?;
    let point = AffinePoint::from_bytes(pubkey)
        .map_err(|_| ExitWalletError::InvalidPubkey(label))?;
    if point.infinity || !point.is_on_curve() {
        return Err(ExitWalletError::InvalidPubkey(label));
    }
    Ok(())
}

/// The vault UTXO as currently observed on L1 (node / indexer view).
/// Deliberately a plain observation: the builder, not the caller,
/// decides whether it matches the position.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultUtxoState {
    pub outpoint: Outpoint,
    pub value_sats: u64,
    pub script_pubkey: Vec<u8>,
    pub spent: bool,
}

/// A holder's exitable position: the mirrored exit package plus the
/// holder's own L1 destinations. The pegged amount is the vault
/// denomination — fixed-denomination vaults mean there is no other
/// amount a position could claim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExitPosition {
    pub package: ExitPackage,
    pub payout_address: Address,
    pub anchor_address: Address,
    /// The network this position exits on, bound independently of
    /// the addresses (540-F2): both destinations must be addresses
    /// on exactly this network. It is never derived from a
    /// destination, or swapping both destinations to another
    /// network would move the expectation with them.
    pub expected_network: Network,
}

impl ExitPosition {
    pub fn new(
        package: ExitPackage,
        payout_address: Address,
        anchor_address: Address,
        expected_network: Network,
    ) -> ExitWalletResult<Self> {
        let pos = Self {
            package,
            payout_address,
            anchor_address,
            expected_network,
        };
        pos.validate()?;
        Ok(pos)
    }

    /// The position's pegged amount (vault denomination), in sats.
    pub fn pegged_amount_sats(&self) -> u64 {
        self.package.vault.denomination_sats()
    }
    pub fn payout_script_pubkey(&self) -> Vec<u8> {
        self.payout_address.script_pubkey()
    }
    pub fn anchor_script_pubkey(&self) -> Vec<u8> {
        self.anchor_address.script_pubkey()
    }

    /// Re-verify the mirrored package end to end (vault descriptor,
    /// preimage hash, (note, vault) nullifier pair), that the
    /// holder and operator pubkeys are valid compressed secp256k1
    /// points (540-F3), that both destinations sit on the bound
    /// `expected_network` (540-F2), and that both destinations are
    /// standard spendable scripts. Package fields are
    /// holder-mirrored *data*; a package corrupted in storage is
    /// refused here, before any transaction is built.
    pub fn validate(&self) -> ExitWalletResult<()> {
        let pkg = &self.package;
        pkg.vault.validate()?;
        // 540-F3: a 33-byte slot with a 0x04 prefix, an x >= p, or
        // an x with no curve point can never be spent from; refuse
        // it here instead of building an exit no signature can
        // ever satisfy. `require_on_curve_pubkey` checks curve
        // membership directly (`is_on_curve`) on the holder key
        // and on every operator key, so an off-curve key in any
        // slot refuses before any `UnsignedExit` is emitted.
        require_on_curve_pubkey(pkg.vault.holder_pubkey(), "holder pubkey")?;
        for op in pkg.vault.operator_pubkeys() {
            require_on_curve_pubkey(op, "operator pubkey")?;
        }
        if sha256(&pkg.preimage) != *pkg.vault.exit_preimage_hash() {
            return Err(ForceExitError::BadPreimage.into());
        }
        if pkg.nullifier != derive_nullifier(&pkg.note_commitment, &pkg.vault_outpoint) {
            return Err(ForceExitError::BindingMismatch.into());
        }
        // 540-F2: network is compared on the Address values. The
        // scriptPubKeys alone cannot distinguish networks.
        if self.payout_address.network != self.expected_network {
            return Err(ExitWalletError::NetworkMismatch("payout address network"));
        }
        if self.anchor_address.network != self.expected_network {
            return Err(ExitWalletError::NetworkMismatch("anchor address network"));
        }
        if !is_standard_spendable_script(&self.payout_script_pubkey()) {
            return Err(ExitL1Error::NonStandardScript("payout address").into());
        }
        if !is_standard_spendable_script(&self.anchor_script_pubkey()) {
            return Err(ExitL1Error::NonStandardScript("anchor address").into());
        }
        Ok(())
    }

    /// Pin an observed vault UTXO to this position: unspent, same
    /// outpoint, value exactly the pegged amount, script exactly the
    /// vault's P2WSH scriptPubKey.
    pub fn verify_vault_state(&self, state: &VaultUtxoState) -> ExitWalletResult<()> {
        if state.spent {
            return Err(ExitWalletError::VaultSpent);
        }
        if state.outpoint != self.package.vault_outpoint {
            return Err(ExitWalletError::VaultOutpointMismatch);
        }
        if state.value_sats != self.pegged_amount_sats() {
            return Err(ExitWalletError::VaultValueMismatch {
                expected: self.pegged_amount_sats(),
                actual: state.value_sats,
            });
        }
        if state.script_pubkey != self.package.vault.script_pubkey()? {
            return Err(ExitWalletError::VaultScriptMismatch);
        }
        Ok(())
    }
}

/// A deterministic, unsigned force-exit transaction: the exact L1
/// bytes the holder reviews, plus the BIP143 sighash a signer signs.
/// `raw` is the legacy (witness-free) serialization; signing only
/// adds the witness, it never changes a reviewed byte.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnsignedExit {
    pub exit: ExitTx,
    pub tx: Transaction,
    pub raw: Vec<u8>,
    pub sighash: [u8; 32],
    pub pegged_sats: u64,
    pub payout_sats: u64,
    pub anchor_sats: u64,
    pub fee_sats: u64,
}

/// Build the exact unsigned L1 exit transaction for `position`
/// against the currently observed `vault_state`, deterministically.
///
/// Refuses (never repairs) when: the package or vault state does not
/// verify against the position, the CLTV height has not matured at
/// `at_height`, the fee rate is zero, or the resulting fee would eat
/// the payout below [`MIN_PAYOUT_SATS`].
pub fn build_unsigned_exit(
    position: &ExitPosition,
    vault_state: &VaultUtxoState,
    fee_rate_sat_per_vb: u64,
    at_height: u32,
) -> ExitWalletResult<UnsignedExit> {
    position.validate()?;
    position.verify_vault_state(vault_state)?;
    if fee_rate_sat_per_vb == 0 {
        return Err(ExitWalletError::ZeroFeeRate);
    }
    let pegged = position.pegged_amount_sats();
    let max_fee = max_fee_sats(pegged)
        .ok_or(ExitWalletError::PegTooSmallForFloor { pegged_sats: pegged })?;
    // Single source of accounting: force_exit's descriptor builder
    // (CLTV maturity, pair re-verification, fee sized on the
    // true-vsize bound `EXIT_TX_MAX_VSIZE_VB * rate`, payout = peg
    // - fee - anchor). The wallet adds only the floor.
    let exit = build_unilateral_exit(&position.package, fee_rate_sat_per_vb, at_height)?;
    validate_exit_tx(&exit, &position.package)?;
    if exit.payout_sats < MIN_PAYOUT_SATS {
        return Err(ExitWalletError::FeeEatsPayoutFloor {
            payout_sats: exit.payout_sats,
            floor_sats: MIN_PAYOUT_SATS,
            max_fee_sats: max_fee,
        });
    }
    let tx = Transaction {
        version: 2,
        inputs: vec![TxIn {
            previous_output: WireOutPoint {
                txid: exit.vault_outpoint.tx_hash,
                vout: exit.vault_outpoint.vout,
            },
            script_sig: Vec::new(),
            // Written verbatim from the descriptor (M5): 0xFFFFFFFF
            // here would disable the CLTV locktime.
            sequence: exit.sequence,
            witness: Vec::new(),
        }],
        outputs: vec![
            TxOut {
                value: exit.payout_sats,
                script_pubkey: position.payout_script_pubkey(),
            },
            TxOut {
                value: 0,
                script_pubkey: nullifier_opreturn_script(&exit.nullifier),
            },
            TxOut {
                value: exit.anchor_sats,
                script_pubkey: position.anchor_script_pubkey(),
            },
        ],
        // Absolute block-height CLTV, never a relative (CSV) lock.
        lock_time: exit.locktime,
    };
    let sighash = bip143_p2wsh_sighash(
        &tx,
        0,
        &position.package.vault.witness_script(),
        pegged,
    )
    .map_err(|e| ExitWalletError::L1(ExitL1Error::Wire(e.to_string())))?;
    let raw = tx.serialize();
    let unsigned = UnsignedExit {
        payout_sats: exit.payout_sats,
        anchor_sats: exit.anchor_sats,
        fee_sats: exit.fee_sats,
        exit,
        tx,
        raw,
        sighash,
        pegged_sats: pegged,
    };
    // Round-trip self-audit: our own bytes must strict-parse back to
    // the exact descriptor we claim to have built.
    let parsed = parse_unsigned_exit_raw(&unsigned.raw)?;
    if parsed.to_exit_tx(pegged)? != unsigned.exit
        || parsed.payout_script_pubkey != position.payout_script_pubkey()
        || parsed.anchor_script_pubkey != position.anchor_script_pubkey()
    {
        return Err(ExitWalletError::NonCanonicalSerialization);
    }
    Ok(unsigned)
}

/// Fields recovered from strict-parsed unsigned exit bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedUnsignedExit {
    pub vault_outpoint: Outpoint,
    pub locktime: u32,
    pub sequence: u32,
    pub payout_sats: u64,
    pub payout_script_pubkey: Vec<u8>,
    pub anchor_sats: u64,
    pub anchor_script_pubkey: Vec<u8>,
    pub nullifier: [u8; 32],
    pub nullifier_opreturn: Vec<u8>,
}

impl ParsedUnsignedExit {
    /// Recover the descriptor given the spent vault's pegged amount
    /// (`fee = peg - payout - anchor`, as in `exit_l1`).
    pub fn to_exit_tx(&self, pegged_sats: u64) -> ExitWalletResult<ExitTx> {
        let fee = pegged_sats
            .checked_sub(self.payout_sats)
            .and_then(|v| v.checked_sub(self.anchor_sats))
            .ok_or(ExitWalletError::PositionMismatch("outputs exceed pegged amount"))?;
        if fee == 0 {
            return Err(ExitL1Error::ZeroFee.into());
        }
        Ok(ExitTx {
            vault_outpoint: self.vault_outpoint,
            locktime: self.locktime,
            sequence: self.sequence,
            payout_sats: self.payout_sats,
            anchor_sats: self.anchor_sats,
            fee_sats: fee,
            nullifier: self.nullifier,
            nullifier_opreturn: self.nullifier_opreturn.clone(),
        })
    }
}

/// Deserialize raw bytes and require them to be the *canonical*
/// serialization of the transaction they decode to. Truncation,
/// trailing bytes, and non-canonical CompactSizes are all refused
/// by the wire codec; the re-serialization equality additionally
/// refuses any form that decodes but is not byte-canonical (e.g. a
/// segwit marker around a witness-free transaction).
fn deserialize_canonical(raw: &[u8]) -> ExitWalletResult<Transaction> {
    let tx = Transaction::deserialize(raw)
        .map_err(|e| ExitWalletError::MalformedSerialization(e.to_string()))?;
    if tx.serialize().as_slice() != raw {
        return Err(ExitWalletError::NonCanonicalSerialization);
    }
    Ok(tx)
}

/// Strictly parse raw bytes as an *unsigned* wallet exit: canonical
/// bytes, version 2, exactly 1 input / 3 outputs, empty scriptSig
/// and empty witness, `EXIT_SEQUENCE`, a block-height locktime,
/// payout at or above the floor to a standard script, canonical
/// zero-value `MCEX` OP_RETURN, and the standard CPFP anchor.
/// Anything else is refused, never repaired.
pub fn parse_unsigned_exit_raw(raw: &[u8]) -> ExitWalletResult<ParsedUnsignedExit> {
    let tx = deserialize_canonical(raw)?;
    let bad = ExitWalletError::NotAnExitTx;
    if tx.version != 2 {
        return Err(bad("nVersion must be 2"));
    }
    if tx.inputs.len() != 1 || tx.outputs.len() != 3 {
        return Err(bad("exit must have exactly 1 input and 3 outputs"));
    }
    if tx.lock_time == 0 || tx.lock_time >= LOCKTIME_HEIGHT_THRESHOLD {
        return Err(bad("nLockTime must be an absolute CLTV block height"));
    }
    let inp = &tx.inputs[0];
    if !inp.script_sig.is_empty() {
        return Err(bad("scriptSig must be empty (segwit)"));
    }
    if !inp.witness.is_empty() {
        return Err(bad("unsigned exit must carry no witness"));
    }
    if inp.sequence != EXIT_SEQUENCE {
        return Err(bad("nSequence must be EXIT_SEQUENCE"));
    }
    let (payout, opret, anchor) = (&tx.outputs[0], &tx.outputs[1], &tx.outputs[2]);
    if payout.value < MIN_PAYOUT_SATS || !is_standard_spendable_script(&payout.script_pubkey) {
        return Err(bad("payout output is below the floor or non-standard"));
    }
    if opret.value != 0 {
        return Err(bad("OP_RETURN output must be zero-value"));
    }
    let nullifier = parse_mcex_opreturn(&opret.script_pubkey)
        .ok_or(bad("missing canonical MCEX OP_RETURN"))?;
    if anchor.value != CPFP_ANCHOR_SATS || !is_standard_spendable_script(&anchor.script_pubkey) {
        return Err(bad("anchor output must be the standard CPFP anchor"));
    }
    let mut payload = Vec::with_capacity(EXIT_MARKER.len() + 32);
    payload.extend_from_slice(EXIT_MARKER);
    payload.extend_from_slice(&nullifier);
    Ok(ParsedUnsignedExit {
        vault_outpoint: Outpoint {
            tx_hash: inp.previous_output.txid,
            vout: inp.previous_output.vout,
        },
        locktime: tx.lock_time,
        sequence: inp.sequence,
        payout_sats: payout.value,
        payout_script_pubkey: payout.script_pubkey.clone(),
        anchor_sats: anchor.value,
        anchor_script_pubkey: anchor.script_pubkey.clone(),
        nullifier,
        nullifier_opreturn: payload,
    })
}

/// Strictly parse raw bytes as a *signed* wallet exit (canonical
/// bytes + `exit_l1`'s strict signed-shape parser).
pub fn parse_signed_exit_raw(raw: &[u8]) -> ExitWalletResult<ParsedExit> {
    let tx = deserialize_canonical(raw)?;
    Ok(parse_exit_transaction(&tx)?)
}

/// Pin parsed exit fields against a position: vault, locktime,
/// nullifier, destinations, and exact peg accounting.
fn verify_parsed_against_position(
    position: &ExitPosition,
    vault_outpoint: &Outpoint,
    locktime: u32,
    nullifier: &[u8; 32],
    payout_sats: u64,
    payout_script_pubkey: &[u8],
    anchor_sats: u64,
    anchor_script_pubkey: &[u8],
) -> ExitWalletResult<()> {
    let bad = ExitWalletError::PositionMismatch;
    if *vault_outpoint != position.package.vault_outpoint {
        return Err(bad("vault outpoint"));
    }
    if locktime != position.package.vault.cltv_height() {
        return Err(bad("locktime is not the vault CLTV height"));
    }
    if *nullifier != position.package.nullifier {
        return Err(bad("nullifier"));
    }
    if payout_script_pubkey != position.payout_script_pubkey().as_slice() {
        return Err(bad("payout destination is not the holder address"));
    }
    if anchor_script_pubkey != position.anchor_script_pubkey().as_slice() {
        return Err(bad("anchor destination is not the holder anchor address"));
    }
    if anchor_sats != CPFP_ANCHOR_SATS {
        return Err(bad("anchor amount"));
    }
    if payout_sats < MIN_PAYOUT_SATS {
        return Err(bad("payout below the wallet floor"));
    }
    let spent = payout_sats
        .checked_add(anchor_sats)
        .ok_or(bad("amount overflow"))?;
    if spent >= position.pegged_amount_sats() {
        return Err(bad("outputs leave no fee from the pegged amount"));
    }
    Ok(())
}

/// Sign an unsigned exit previously built (and reviewed) for this
/// exact position. The unsigned *bytes* are re-parsed and pinned
/// field-by-field — a tampered in-memory copy cannot be signed —
/// and the resulting signed transaction, stripped of its witness,
/// must re-serialize to exactly those reviewed bytes.
pub fn finalize_exit(
    unsigned: &UnsignedExit,
    position: &ExitPosition,
    holder_secret: &[u8; 32],
) -> ExitWalletResult<SerializedExit> {
    position.validate()?;
    let parsed = parse_unsigned_exit_raw(&unsigned.raw)?;
    verify_parsed_against_position(
        position,
        &parsed.vault_outpoint,
        parsed.locktime,
        &parsed.nullifier,
        parsed.payout_sats,
        &parsed.payout_script_pubkey,
        parsed.anchor_sats,
        &parsed.anchor_script_pubkey,
    )?;
    let exit = parsed.to_exit_tx(position.pegged_amount_sats())?;
    if exit != unsigned.exit {
        return Err(ExitWalletError::PositionMismatch(
            "descriptor disagrees with unsigned bytes",
        ));
    }
    let signed = serialize_exit_tx(
        &exit,
        &position.package,
        holder_secret,
        &position.payout_script_pubkey(),
        &position.anchor_script_pubkey(),
    )?;
    // Reviewed bytes == spent bytes: witness is the only addition.
    let mut stripped = signed.tx.clone();
    for inp in &mut stripped.inputs {
        inp.witness.clear();
    }
    if stripped.serialize().as_slice() != unsigned.raw.as_slice() {
        return Err(ExitWalletError::PositionMismatch(
            "signed transaction differs from reviewed unsigned bytes",
        ));
    }
    Ok(signed)
}

/// The full holder wallet path in one call: position + current
/// vault state -> deterministic unsigned bytes -> signed exit.
pub fn build_signed_exit(
    position: &ExitPosition,
    vault_state: &VaultUtxoState,
    holder_secret: &[u8; 32],
    fee_rate_sat_per_vb: u64,
    at_height: u32,
) -> ExitWalletResult<SerializedExit> {
    let unsigned = build_unsigned_exit(position, vault_state, fee_rate_sat_per_vb, at_height)?;
    finalize_exit(&unsigned, position, holder_secret)
}

/// Pre-broadcast audit: strict-parse signed raw bytes and pin every
/// field against the position — including that the witness reveals
/// this vault's script and this package's preimage, that the
/// payout respects the floor, that the fee covers the signed
/// transaction's true vsize at `fee_rate_sat_per_vb` (540-F4), and
/// that the witness signature verifies as strict DER, low-S ECDSA
/// by the holder over the BIP-143 SIGHASH_ALL digest of exactly
/// these bytes (540-F1). A signed exit paying anyone else, burning
/// the peg in fees, underpaying its own vsize, or carrying a
/// garbage, high-S, wrong-key or wrong-digest signature is refused
/// here even if it would relay.
pub fn audit_signed_exit_with_fee_rate(
    position: &ExitPosition,
    raw: &[u8],
    fee_rate_sat_per_vb: u64,
) -> ExitWalletResult<ParsedExit> {
    if fee_rate_sat_per_vb == 0 {
        return Err(ExitWalletError::ZeroFeeRate);
    }
    position.validate()?;
    let tx = deserialize_canonical(raw)?;
    let parsed = parse_exit_transaction(&tx)?;
    verify_parsed_against_position(
        position,
        &parsed.vault_outpoint,
        parsed.locktime,
        &parsed.nullifier,
        parsed.payout_sats,
        &parsed.payout_script_pubkey,
        parsed.anchor_sats,
        &parsed.anchor_script_pubkey,
    )?;
    let exit = parsed
        .to_exit_tx(position.pegged_amount_sats())
        .map_err(ExitWalletError::L1)?;
    validate_exit_tx(&exit, &position.package)?;
    if parsed.witness_script != position.package.vault.witness_script() {
        return Err(ExitWalletError::PositionMismatch("witness script"));
    }
    if parsed.preimage != position.package.preimage {
        return Err(ExitWalletError::PositionMismatch("witness preimage"));
    }
    // 540-F4: the fee left in the peg must cover the *measured*
    // vsize of these signed bytes at the audited rate. Checked on
    // the parsed transaction, so a hand-built descriptor that
    // underpays (e.g. sized on the old 180 vB estimate) is refused
    // even though its accounting sums to the peg.
    let vsize = tx.vsize() as u64;
    let required_sats = vsize
        .checked_mul(fee_rate_sat_per_vb)
        .ok_or(ExitWalletError::PositionMismatch("fee requirement overflow"))?;
    if exit.fee_sats < required_sats {
        return Err(ExitWalletError::FeeBelowTrueVsize {
            fee_sats: exit.fee_sats,
            vsize,
            fee_rate_sat_per_vb,
            required_sats,
        });
    }
    // 540-F1: verify the signature itself. The digest is the
    // BIP-143 SIGHASH_ALL sighash of exactly the audited bytes,
    // spending the pegged amount under this vault's witness
    // script; the signature must be strict DER + low-S under the
    // holder pubkey. Any decode failure or `false` verdict is a
    // refusal — never a pass.
    let sighash = bip143_p2wsh_sighash(
        &tx,
        0,
        &position.package.vault.witness_script(),
        position.pegged_amount_sats(),
    )
    .map_err(|e| ExitWalletError::L1(ExitL1Error::Wire(e.to_string())))?;
    let sig = &parsed.signature;
    if sig.len() < 9 || sig.last() != Some(&SIGHASH_ALL) {
        return Err(ExitWalletError::InvalidSignature);
    }
    let der = &sig[..sig.len() - 1];
    match verify_ecdsa_der(position.package.vault.holder_pubkey(), &sighash, der) {
        Ok(true) => {}
        _ => return Err(ExitWalletError::InvalidSignature),
    }
    Ok(parsed)
}

/// Pre-broadcast audit at the minimum relay rate of 1 sat/vB: the
/// fee must at least cover the signed transaction's true vsize.
/// Callers who built the exit at a higher target rate should use
/// [`audit_signed_exit_with_fee_rate`] so an exit that underpays
/// *that* rate is refused too.
pub fn audit_signed_exit(
    position: &ExitPosition,
    raw: &[u8],
) -> ExitWalletResult<ParsedExit> {
    audit_signed_exit_with_fee_rate(position, raw, 1)
}
