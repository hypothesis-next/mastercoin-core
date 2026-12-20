//! L1 production wiring for the #306 force-exit (PR #416 follow-on).
//!
//! PR #416 shipped `force_exit` as a standalone library: `ExitTx`
//! carries its `nSequence` (M5) for a serializer that did not exist,
//! and `ExitLedger::import_confirmed_exit` consumes
//! `ConfirmedExitEvidence` that no code produced. This module builds
//! both missing pieces on top of the production transaction crates
//! (`mastercoin-wire` transaction model, `mastercoin-tx` BIP143
//! sighash + RFC6979 ECDSA), without changing `force_exit` itself:
//!
//! 1. **Serializer** — [`serialize_exit_tx`] turns an [`ExitTx`]
//!    descriptor (as built by `force_exit::build_unilateral_exit`)
//!    plus its [`ExitPackage`] into a real signed Bitcoin
//!    transaction. The descriptor is validated field-by-field
//!    against the package before signing, so a mutated or
//!    mismatched descriptor can never serialize. Witness
//!    construction follows the production exit-wallet rules proven
//!    by the death drill: mempool-standard encodings throughout,
//!    the OP_IF selector is the empty vector (MINIMALIF — the
//!    drill harness's `0x00` selector would not relay), exactly
//!    `[sig, preimage, "", witnessScript]`, `nVersion = 2`,
//!    `nLockTime = cltv_height`, `nSequence = EXIT_SEQUENCE`
//!    written verbatim. [`parse_exit_transaction`] is the strict
//!    inverse used for round-trip verification and pre-broadcast
//!    audit.
//!
//! 2. **Evidence producer** — [`scan_confirmed_block`] /
//!    [`scan_block_at_height`] parse a raw block, prove it is the
//!    block the best chain has at the claimed height (hash and
//!    parent linkage), prove the transactions are in it (merkle
//!    root), require a caller-stated confirmation depth, and only
//!    then construct `ConfirmedExitEvidence` — via #416's own
//!    `ConfirmedExitEvidence::from_l1_observation` — for a tx that
//!    spends a registry-bound vault through the `OP_ELSE`
//!    unilateral branch (see [`classify_vault_spend`]). The
//!    `MCEX` OP_RETURN is uncovenanted — omissible and publicly
//!    derivable — so it is neither required nor trusted: a
//!    marker-less unilateral spend still retires the note, and
//!    a cooperative `OP_IF` spend carrying the marker never
//!    burns it (529-F1/F2). [`import_scanned_exit`] re-validates
//!    the evidence against the current best chain at import
//!    time — the named transaction must be in the named block,
//!    must spend the claimed vault via that same branch, and
//!    the evidence must carry that pair's derived nullifier —
//!    so a caller-built `ScannedExit` naming
//!    no real on-chain exit (or an exit reorged out since the
//!    scan) is refused before anything is spent. The
//!    "construct evidence only from scanned confirmed blocks"
//!    discipline is therefore enforced by this API rather than
//!    stated in a comment (see the PR body for the residual
//!    finding that `ConfirmedExitEvidence`'s public fields still
//!    permit out-of-band construction by other callers).
//!
//! Byte order: `force_exit::Outpoint.tx_hash` is treated as the
//! internal (wire) byte order, the same order as
//! `mastercoin_wire::tx::OutPoint.txid`. Display txids from a node
//! must be reversed on the way in; [`outpoint_from_display_txid`]
//! does that conversion explicitly.

use mastercoin_tx::{bip143_p2wsh_sighash, verify_ecdsa_der, SecretKey};
use mastercoin_wire::hash::sha256d as wire_sha256d;
use mastercoin_wire::tx::{read_compact_size, OutPoint as WireOutPoint, Transaction, TxIn, TxOut};
use mastercoin_wire::Network;

use crate::force_exit::{
    build_unilateral_exit, derive_nullifier, BindingRegistry, ConfirmedExitEvidence, ExitLedger,
    ExitPackage, ExitTx, ForceExitError, Outpoint, CPFP_ANCHOR_SATS, EXIT_MARKER, EXIT_SEQUENCE,
};
use crate::l1_bridge::OmniRpcClient;
use crate::sha256::sha256;

/// SIGHASH_ALL: the holder-authored exit signs all inputs/outputs.
pub const SIGHASH_ALL: u8 = 0x01;
/// Conservative dust bound applied to spendable exit outputs.
pub const DUST_LIMIT_SATS: u64 = 546;
/// Standard datacarrier limit for the OP_RETURN payload.
pub const MAX_OPRETURN_LEN: usize = 80;
/// Serialized block header length.
pub const BLOCK_HEADER_LEN: usize = 80;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExitL1Error {
    ForceExit(ForceExitError),
    /// `ExitTx.vault_outpoint` differs from the package's vault.
    VaultOutpointMismatch,
    /// `ExitTx.locktime` differs from the vault CLTV height.
    LocktimeMismatch,
    /// `ExitTx.sequence` is not `EXIT_SEQUENCE` (M5: never drop or
    /// rewrite the locktime-enabling sequence).
    SequenceMismatch,
    /// `ExitTx.nullifier` is not the package's pair-derived nullifier.
    NullifierMismatch,
    /// `ExitTx.nullifier_opreturn` is not exactly `MCEX || nullifier`.
    OpReturnMismatch,
    /// `ExitTx.anchor_sats` is not `CPFP_ANCHOR_SATS`.
    AnchorMismatch,
    /// payout + anchor + fee does not equal the vault denomination.
    AmountMismatch,
    /// Payout is zero or below the dust bound.
    DustPayout,
    /// The exit pays no fee.
    ZeroFee,
    /// Holder secret is invalid or does not match the vault holder.
    BadHolderKey,
    /// Payout/anchor scriptPubKey is not a standard spendable type.
    NonStandardScript(&'static str),
    /// The produced signature does not verify (strict DER, low-S).
    SignatureInvalid,
    /// A parsed transaction does not have the exit shape (strict parse).
    NotAnExitTx(&'static str),
    /// Transaction/block codec error from `mastercoin-wire`.
    Wire(String),
    /// Chain-view error (RPC or fixture).
    Chain(String),
    /// Raw block bytes are malformed.
    MalformedBlock(String),
    /// Block transactions do not hash to the header merkle root.
    MerkleMismatch,
    /// The block at the claimed height is a different block (or its
    /// parent linkage disagrees with the best chain).
    WrongBlock,
    /// Claimed height is beyond the current tip: the block is not
    /// confirmed in the best chain at all.
    UnconfirmedHeight,
    /// Best chain knows no block at the claimed height / hash.
    UnknownBlock,
    /// `min_confirmations` must be at least 1 and stated explicitly.
    InvalidMinConfirmations,
    /// Block is in the best chain but too shallow.
    InsufficientConfirmations {
        have: u32,
        need: u32,
    },
    /// The scanned block left the best chain between scan and import.
    ReorgedOut,
}

impl std::fmt::Display for ExitL1Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ForceExit(e) => write!(f, "force-exit check failed: {e}"),
            Self::InsufficientConfirmations { have, need } => {
                write!(f, "exit block has {have} confirmations, need {need}")
            }
            other => write!(f, "{other:?}"),
        }
    }
}
impl std::error::Error for ExitL1Error {}
impl From<ForceExitError> for ExitL1Error {
    fn from(e: ForceExitError) -> Self {
        Self::ForceExit(e)
    }
}

pub type ExitL1Result<T> = Result<T, ExitL1Error>;

fn wire_err(e: impl std::fmt::Display) -> ExitL1Error {
    ExitL1Error::Wire(e.to_string())
}

/// Convert a node display-order txid (64 hex chars) to a
/// `force_exit` outpoint (internal wire byte order).
pub fn outpoint_from_display_txid(txid_hex: &str, vout: u32) -> ExitL1Result<Outpoint> {
    let op = WireOutPoint::from_display_hex(txid_hex, vout).map_err(wire_err)?;
    Ok(Outpoint {
        tx_hash: op.txid,
        vout: op.vout,
    })
}

/// Display-order hex for an internal-order 32-byte hash.
pub fn display_hex(internal: &[u8; 32]) -> String {
    let mut rev = *internal;
    rev.reverse();
    mastercoin_wire::hex::encode(&rev)
}

/// Internal-order hash from a display-order 64-char hex string.
pub fn hash_from_display_hex(s: &str) -> ExitL1Result<[u8; 32]> {
    let mut bytes = mastercoin_wire::hex::decode(s).map_err(wire_err)?;
    if bytes.len() != 32 {
        return Err(ExitL1Error::Wire(format!(
            "hash must be 32 bytes, got {}",
            bytes.len()
        )));
    }
    bytes.reverse();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn to_wire_outpoint(op: &Outpoint) -> WireOutPoint {
    WireOutPoint {
        txid: op.tx_hash,
        vout: op.vout,
    }
}

fn from_wire_outpoint(op: &WireOutPoint) -> Outpoint {
    Outpoint {
        tx_hash: op.txid,
        vout: op.vout,
    }
}

/// Standard spendable scriptPubKey shapes an exit may pay to:
/// P2PKH, P2SH, P2WPKH, P2WSH, P2TR.
pub fn is_standard_spendable_script(spk: &[u8]) -> bool {
    match spk.len() {
        25 => {
            spk[0] == 0x76 && spk[1] == 0xa9 && spk[2] == 0x14 && spk[23] == 0x88 && spk[24] == 0xac
        }
        23 => spk[0] == 0xa9 && spk[1] == 0x14 && spk[22] == 0x87,
        22 => spk[0] == 0x00 && spk[1] == 0x14,
        34 => (spk[0] == 0x00 || spk[0] == 0x51) && spk[1] == 0x20,
        _ => false,
    }
}

/// The canonical zero-value OP_RETURN script for an exit:
/// `OP_RETURN <36-byte push: MCEX || nullifier>` (single direct push).
pub fn nullifier_opreturn_script(nullifier: &[u8; 32]) -> Vec<u8> {
    let mut spk = Vec::with_capacity(38);
    spk.push(0x6a); // OP_RETURN
    spk.push((EXIT_MARKER.len() + 32) as u8);
    spk.extend_from_slice(EXIT_MARKER);
    spk.extend_from_slice(nullifier);
    spk
}

/// Extract the payload of a canonical `MCEX` OP_RETURN script
/// (single direct push, exactly `MCEX || 32-byte nullifier`).
/// Any other OP_RETURN form returns `None`.
pub fn parse_mcex_opreturn(script_pubkey: &[u8]) -> Option<[u8; 32]> {
    if script_pubkey.len() != 38
        || script_pubkey[0] != 0x6a
        || script_pubkey[1] as usize != EXIT_MARKER.len() + 32
        || &script_pubkey[2..6] != EXIT_MARKER.as_slice()
    {
        return None;
    }
    let mut n = [0u8; 32];
    n.copy_from_slice(&script_pubkey[6..38]);
    Some(n)
}

// --- Serializer: ExitTx descriptor -> real signed Bitcoin transaction ---

/// A fully serialized, signed force-exit transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SerializedExit {
    pub tx: Transaction,
    /// Full BIP141 serialization, ready for `sendrawtransaction`.
    pub raw: Vec<u8>,
    /// Display-order txid hex.
    pub txid_hex: String,
    pub payout_sats: u64,
    pub anchor_sats: u64,
    pub fee_sats: u64,
    pub vsize: u64,
}

/// Validate an `ExitTx` descriptor against its exit package. Every
/// field the serializer writes to the wire is pinned here: a
/// descriptor mutated after `build_unilateral_exit` (or built by
/// hand against a different vault) is refused before signing.
pub fn validate_exit_tx(exit: &ExitTx, pkg: &ExitPackage) -> ExitL1Result<()> {
    pkg.vault.validate()?;
    if sha256(&pkg.preimage) != *pkg.vault.exit_preimage_hash() {
        return Err(ForceExitError::BadPreimage.into());
    }
    if pkg.nullifier != derive_nullifier(&pkg.note_commitment, &pkg.vault_outpoint) {
        return Err(ForceExitError::BindingMismatch.into());
    }
    if exit.vault_outpoint != pkg.vault_outpoint {
        return Err(ExitL1Error::VaultOutpointMismatch);
    }
    if exit.locktime != pkg.vault.cltv_height() {
        return Err(ExitL1Error::LocktimeMismatch);
    }
    // M5: the sequence is load-bearing (0xFFFFFFFF disables the
    // CLTV locktime). Serialize EXIT_SEQUENCE verbatim, and refuse
    // a descriptor carrying anything else.
    if exit.sequence != EXIT_SEQUENCE {
        return Err(ExitL1Error::SequenceMismatch);
    }
    if exit.nullifier != pkg.nullifier {
        return Err(ExitL1Error::NullifierMismatch);
    }
    let mut expected_opreturn = Vec::with_capacity(EXIT_MARKER.len() + 32);
    expected_opreturn.extend_from_slice(EXIT_MARKER);
    expected_opreturn.extend_from_slice(&pkg.nullifier);
    if exit.nullifier_opreturn != expected_opreturn
        || exit.nullifier_opreturn.len() > MAX_OPRETURN_LEN
    {
        return Err(ExitL1Error::OpReturnMismatch);
    }
    if exit.anchor_sats != CPFP_ANCHOR_SATS {
        return Err(ExitL1Error::AnchorMismatch);
    }
    if exit.fee_sats == 0 {
        return Err(ExitL1Error::ZeroFee);
    }
    if exit.payout_sats < DUST_LIMIT_SATS {
        return Err(ExitL1Error::DustPayout);
    }
    let total = exit
        .payout_sats
        .checked_add(exit.anchor_sats)
        .and_then(|v| v.checked_add(exit.fee_sats))
        .ok_or(ExitL1Error::AmountMismatch)?;
    if total != pkg.vault.denomination_sats() {
        return Err(ExitL1Error::AmountMismatch);
    }
    Ok(())
}

/// Serialize and sign a holder-authored unilateral force-exit.
///
/// Output order (as in `build_unilateral_exit`): payout, `MCEX`
/// OP_RETURN (zero value), CPFP anchor. The fee is paid from the
/// vault itself: `denomination - payout - anchor`, exactly the
/// descriptor's `fee_sats` — this function never recomputes the
/// fee, so the descriptor is the single source of accounting.
pub fn serialize_exit_tx(
    exit: &ExitTx,
    pkg: &ExitPackage,
    holder_secret: &[u8; 32],
    payout_script_pubkey: &[u8],
    anchor_script_pubkey: &[u8],
) -> ExitL1Result<SerializedExit> {
    validate_exit_tx(exit, pkg)?;
    if !is_standard_spendable_script(payout_script_pubkey) {
        return Err(ExitL1Error::NonStandardScript("payout scriptPubKey"));
    }
    if !is_standard_spendable_script(anchor_script_pubkey) {
        return Err(ExitL1Error::NonStandardScript("anchor scriptPubKey"));
    }
    if exit.anchor_sats < DUST_LIMIT_SATS {
        return Err(ExitL1Error::NonStandardScript("anchor below dust"));
    }
    let holder = SecretKey::from_bytes(*holder_secret, Network::Regtest)
        .map_err(|_| ExitL1Error::BadHolderKey)?;
    if holder.compressed_pubkey() != *pkg.vault.holder_pubkey() {
        return Err(ExitL1Error::BadHolderKey);
    }
    let opreturn_script = nullifier_opreturn_script(&exit.nullifier);
    if opreturn_script.len() - 2 != exit.nullifier_opreturn.len() {
        return Err(ExitL1Error::OpReturnMismatch);
    }
    let mut tx = Transaction {
        version: 2,
        inputs: vec![TxIn {
            previous_output: to_wire_outpoint(&exit.vault_outpoint),
            script_sig: Vec::new(),
            sequence: exit.sequence,
            witness: Vec::new(),
        }],
        outputs: vec![
            TxOut {
                value: exit.payout_sats,
                script_pubkey: payout_script_pubkey.to_vec(),
            },
            TxOut {
                value: 0,
                script_pubkey: opreturn_script,
            },
            TxOut {
                value: exit.anchor_sats,
                script_pubkey: anchor_script_pubkey.to_vec(),
            },
        ],
        lock_time: exit.locktime,
    };
    let witness_script = pkg.vault.witness_script();
    let sighash = bip143_p2wsh_sighash(&tx, 0, &witness_script, pkg.vault.denomination_sats())
        .map_err(wire_err)?;
    let mut sig = holder.sign_ecdsa_der(&sighash);
    // Self-verify with strict DER + low-S rules before the signature
    // leaves the serializer.
    match verify_ecdsa_der(pkg.vault.holder_pubkey(), &sighash, &sig) {
        Ok(true) => {}
        _ => return Err(ExitL1Error::SignatureInvalid),
    }
    sig.push(SIGHASH_ALL);
    // ELSE-branch witness, bottom-first. The OP_IF selector is the
    // EMPTY vector: the only MINIMALIF-standard encoding of false
    // (the death-drill harness's 0x00 selector was refused relay).
    tx.inputs[0].witness = vec![sig, pkg.preimage.to_vec(), Vec::new(), witness_script];
    let raw = tx.serialize();
    let vsize = tx.vsize() as u64;
    // Round-trip audit: the bytes we emit must parse back to the
    // exact exit they claim to be.
    let parsed = parse_exit_transaction(&Transaction::deserialize(&raw).map_err(wire_err)?)?;
    if parsed.to_exit_tx(pkg.vault.denomination_sats())? != *exit
        || parsed.payout_script_pubkey != payout_script_pubkey
        || parsed.anchor_script_pubkey != anchor_script_pubkey
        || parsed.preimage != pkg.preimage
    {
        return Err(ExitL1Error::NotAnExitTx("serializer round-trip mismatch"));
    }
    Ok(SerializedExit {
        txid_hex: tx.txid_hex(),
        payout_sats: exit.payout_sats,
        anchor_sats: exit.anchor_sats,
        fee_sats: exit.fee_sats,
        vsize,
        raw,
        tx,
    })
}

/// The full holder wallet path: `build_unilateral_exit` descriptor
/// (force_exit) straight through the serializer.
pub fn build_and_serialize_exit(
    pkg: &ExitPackage,
    holder_secret: &[u8; 32],
    fee_rate_sat_per_vb: u64,
    at_height: u32,
    payout_script_pubkey: &[u8],
    anchor_script_pubkey: &[u8],
) -> ExitL1Result<SerializedExit> {
    let exit = build_unilateral_exit(pkg, fee_rate_sat_per_vb, at_height)?;
    serialize_exit_tx(
        &exit,
        pkg,
        holder_secret,
        payout_script_pubkey,
        anchor_script_pubkey,
    )
}

/// A parsed on-chain exit transaction (strict shape only).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedExit {
    pub vault_outpoint: Outpoint,
    pub locktime: u32,
    pub sequence: u32,
    pub payout_sats: u64,
    pub payout_script_pubkey: Vec<u8>,
    pub anchor_sats: u64,
    pub anchor_script_pubkey: Vec<u8>,
    pub nullifier: [u8; 32],
    /// `MCEX || nullifier` OP_RETURN payload.
    pub nullifier_opreturn: Vec<u8>,
    pub signature: Vec<u8>,
    pub preimage: [u8; 32],
    pub witness_script: Vec<u8>,
}

impl ParsedExit {
    /// Recover the `ExitTx` descriptor, given the spent vault's
    /// denomination (the fee is not recoverable from the
    /// transaction alone: `fee = denomination - payout - anchor`).
    pub fn to_exit_tx(&self, denomination_sats: u64) -> ExitL1Result<ExitTx> {
        let fee = denomination_sats
            .checked_sub(self.payout_sats)
            .and_then(|v| v.checked_sub(self.anchor_sats))
            .ok_or(ExitL1Error::AmountMismatch)?;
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

/// Strictly parse a transaction as a holder unilateral exit: 1
/// input, 3 outputs (payout / MCEX OP_RETURN / anchor), empty
/// scriptSig, 4-item witness with the empty MINIMALIF selector,
/// SIGHASH_ALL signature. Anything else is refused, never guessed.
pub fn parse_exit_transaction(tx: &Transaction) -> ExitL1Result<ParsedExit> {
    let bad = ExitL1Error::NotAnExitTx;
    if tx.version != 2 {
        return Err(bad("nVersion must be 2"));
    }
    if tx.inputs.len() != 1 || tx.outputs.len() != 3 {
        return Err(bad("exit must have exactly 1 input and 3 outputs"));
    }
    let inp = &tx.inputs[0];
    if !inp.script_sig.is_empty() {
        return Err(bad("scriptSig must be empty (segwit)"));
    }
    if inp.sequence != EXIT_SEQUENCE {
        return Err(bad("nSequence must be EXIT_SEQUENCE"));
    }
    if inp.witness.len() != 4 {
        return Err(bad("witness must have exactly 4 items"));
    }
    let (sig, preimage, selector, script) = (
        &inp.witness[0],
        &inp.witness[1],
        &inp.witness[2],
        &inp.witness[3],
    );
    if !selector.is_empty() {
        return Err(bad("OP_IF selector must be the empty vector (MINIMALIF)"));
    }
    if preimage.len() != 32 {
        return Err(bad("witness preimage must be 32 bytes"));
    }
    if script.is_empty() {
        return Err(bad("witnessScript must be present"));
    }
    if sig.len() < 9 || sig.last() != Some(&SIGHASH_ALL) {
        return Err(bad("signature must be DER + SIGHASH_ALL"));
    }
    let (payout, opret, anchor) = (&tx.outputs[0], &tx.outputs[1], &tx.outputs[2]);
    if payout.value < DUST_LIMIT_SATS || !is_standard_spendable_script(&payout.script_pubkey) {
        return Err(bad("payout output is dust or non-standard"));
    }
    if opret.value != 0 {
        return Err(bad("OP_RETURN output must be zero-value"));
    }
    let nullifier =
        parse_mcex_opreturn(&opret.script_pubkey).ok_or(bad("missing MCEX OP_RETURN"))?;
    if anchor.value != CPFP_ANCHOR_SATS || !is_standard_spendable_script(&anchor.script_pubkey) {
        return Err(bad("anchor output must be the standard CPFP anchor"));
    }
    let mut preimage32 = [0u8; 32];
    preimage32.copy_from_slice(preimage);
    let mut payload = Vec::with_capacity(36);
    payload.extend_from_slice(EXIT_MARKER);
    payload.extend_from_slice(&nullifier);
    Ok(ParsedExit {
        vault_outpoint: from_wire_outpoint(&inp.previous_output),
        locktime: tx.lock_time,
        sequence: inp.sequence,
        payout_sats: payout.value,
        payout_script_pubkey: payout.script_pubkey.clone(),
        anchor_sats: anchor.value,
        anchor_script_pubkey: anchor.script_pubkey.clone(),
        nullifier,
        nullifier_opreturn: payload,
        signature: sig.clone(),
        preimage: preimage32,
        witness_script: script.clone(),
    })
}

// --- Evidence producer: confirmed blocks -> ConfirmedExitEvidence ---

/// Read-only view of the best chain the producer trusts. Hashes
/// are internal (wire) byte order. Implementations: [`RpcChainView`]
/// in production, fixtures in tests.
pub trait ConfirmedChainView {
    fn tip_height(&self) -> Result<u32, String>;
    /// Hash of the best-chain block at `height`, if it exists.
    fn block_hash_at_height(&self, height: u32) -> Result<Option<[u8; 32]>, String>;
    /// Raw serialized block for `block_hash`, if the view has it.
    fn raw_block(&self, block_hash: &[u8; 32]) -> Result<Option<Vec<u8>>, String>;
}

/// A parsed block header (80-byte serialized form).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockHeader {
    pub version: i32,
    pub prev_block_hash: [u8; 32],
    pub merkle_root: [u8; 32],
    pub time: u32,
    pub bits: u32,
    pub nonce: u32,
}

impl BlockHeader {
    /// Block hash in internal byte order (`sha256d` of the header).
    pub fn block_hash(&self) -> [u8; 32] {
        wire_sha256d(&self.serialize())
    }
    pub fn serialize(&self) -> [u8; BLOCK_HEADER_LEN] {
        let mut out = [0u8; BLOCK_HEADER_LEN];
        out[0..4].copy_from_slice(&self.version.to_le_bytes());
        out[4..36].copy_from_slice(&self.prev_block_hash);
        out[36..68].copy_from_slice(&self.merkle_root);
        out[68..72].copy_from_slice(&self.time.to_le_bytes());
        out[72..76].copy_from_slice(&self.bits.to_le_bytes());
        out[76..80].copy_from_slice(&self.nonce.to_le_bytes());
        out
    }
}

/// A parsed raw block: header plus every transaction, merkle-checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedBlock {
    pub header: BlockHeader,
    /// Internal-order block hash.
    pub block_hash: [u8; 32],
    pub txs: Vec<Transaction>,
}

fn malformed(msg: impl Into<String>) -> ExitL1Error {
    ExitL1Error::MalformedBlock(msg.into())
}

fn need(data: &[u8], pos: usize, len: usize) -> ExitL1Result<()> {
    match pos.checked_add(len) {
        Some(end) if end <= data.len() => Ok(()),
        _ => Err(malformed("unexpected end of block data")),
    }
}

/// Walk one serialized transaction starting at `pos`, returning
/// the offset just past it. Mirrors the BIP141 layout that
/// `Transaction::deserialize` validates; the caller re-validates
/// the sliced bytes with the real codec.
fn tx_span_end(data: &[u8], mut pos: usize) -> ExitL1Result<usize> {
    need(data, pos, 4)?;
    pos += 4; // nVersion
    need(data, pos, 1)?;
    let segwit = if data[pos] == 0x00 {
        need(data, pos, 2)?;
        if data[pos + 1] != 0x01 {
            return Err(malformed("unsupported segwit flag in block tx"));
        }
        pos += 2;
        true
    } else {
        false
    };
    let read_cs = |data: &[u8], pos: &mut usize| -> ExitL1Result<usize> {
        read_compact_size(data, pos).map_err(|e| malformed(e.to_string()))
    };
    let in_count = read_cs(data, &mut pos)?;
    if in_count == 0 {
        return Err(malformed("block tx with zero inputs"));
    }
    for _ in 0..in_count {
        need(data, pos, 36)?;
        pos += 36; // prevout
        let sl = read_cs(data, &mut pos)?;
        need(data, pos, sl)?;
        pos += sl; // scriptSig
        need(data, pos, 4)?;
        pos += 4; // nSequence
    }
    let out_count = read_cs(data, &mut pos)?;
    for _ in 0..out_count {
        need(data, pos, 8)?;
        pos += 8; // value
        let sl = read_cs(data, &mut pos)?;
        need(data, pos, sl)?;
        pos += sl; // scriptPubKey
    }
    if segwit {
        for _ in 0..in_count {
            let items = read_cs(data, &mut pos)?;
            for _ in 0..items {
                let il = read_cs(data, &mut pos)?;
                need(data, pos, il)?;
                pos += il;
            }
        }
    }
    need(data, pos, 4)?;
    pos += 4; // nLockTime
    Ok(pos)
}

/// Bitcoin merkle root over internal-order txids.
pub fn merkle_root(txids: &[[u8; 32]]) -> [u8; 32] {
    if txids.is_empty() {
        return [0u8; 32];
    }
    let mut level: Vec<[u8; 32]> = txids.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut cat = [0u8; 64];
            cat[..32].copy_from_slice(&pair[0]);
            cat[32..].copy_from_slice(&right);
            next.push(wire_sha256d(&cat));
        }
        level = next;
    }
    level[0]
}

/// Parse a raw serialized block and verify its transactions hash
/// to the header merkle root (so the txs provably are this
/// block's txs, not appended fabrications). Trailing bytes and
/// truncation are refused, never panicked on.
pub fn parse_block(raw: &[u8]) -> ExitL1Result<ParsedBlock> {
    if raw.len() < BLOCK_HEADER_LEN + 1 {
        return Err(malformed("block shorter than header + tx count"));
    }
    let h = &raw[..BLOCK_HEADER_LEN];
    let mut prev = [0u8; 32];
    prev.copy_from_slice(&h[4..36]);
    let mut root = [0u8; 32];
    root.copy_from_slice(&h[36..68]);
    let header = BlockHeader {
        version: i32::from_le_bytes([h[0], h[1], h[2], h[3]]),
        prev_block_hash: prev,
        merkle_root: root,
        time: u32::from_le_bytes([h[68], h[69], h[70], h[71]]),
        bits: u32::from_le_bytes([h[72], h[73], h[74], h[75]]),
        nonce: u32::from_le_bytes([h[76], h[77], h[78], h[79]]),
    };
    let mut pos = BLOCK_HEADER_LEN;
    let tx_count = read_compact_size(raw, &mut pos).map_err(|e| malformed(e.to_string()))?;
    if tx_count == 0 {
        return Err(malformed("block with zero transactions"));
    }
    // Each tx is at least 10 serialized bytes; refuse absurd counts
    // before allocating.
    if tx_count > (raw.len() - pos) / 10 + 1 {
        return Err(malformed("block tx count exceeds available bytes"));
    }
    let mut txs = Vec::with_capacity(tx_count);
    let mut txids = Vec::with_capacity(tx_count);
    for _ in 0..tx_count {
        let end = tx_span_end(raw, pos)?;
        let tx = Transaction::deserialize(&raw[pos..end])
            .map_err(|e| malformed(format!("block tx failed to parse: {e}")))?;
        txids.push(tx.txid_bytes());
        txs.push(tx);
        pos = end;
    }
    if pos != raw.len() {
        return Err(malformed("trailing bytes after block transactions"));
    }
    if merkle_root(&txids) != header.merkle_root {
        return Err(ExitL1Error::MerkleMismatch);
    }
    Ok(ParsedBlock {
        block_hash: header.block_hash(),
        header,
        txs,
    })
}

/// Why a candidate vault spend produced no importable evidence.
/// Diagnostics only: ignored spends never touch the ledger.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IgnoredReason {
    /// Bound vault spent without any MCEX publication (e.g. a
    /// cooperative or rotation spend — not an exit import).
    /// Retained for API compatibility; the branch-aware scanner
    /// reports the precise reasons below instead.
    VaultSpendWithoutMarker,
    /// MCEX published but its nullifier is not this vault's
    /// pair-derived nullifier for its bound note.
    NullifierMismatch,
    /// More than one MCEX publication in the spending tx:
    /// ambiguous, refused rather than guessed.
    MultipleMarkers,
    /// The vault was spent through the cooperative `OP_IF`
    /// branch (holder + 2-of-3 operators), e.g. a rotation. A
    /// cooperative spend is never a unilateral exit, so no note
    /// is burned — even when the tx also publishes the pair's
    /// (publicly derivable) `MCEX` marker (529-F2).
    CooperativeSpend,
    /// The spending input's witness does not provably take
    /// either canonical vault branch (wrong shape, truncated,
    /// non-canonical witnessScript, bad preimage). Refused
    /// rather than guessed: nothing is burned.
    AmbiguousWitness,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IgnoredSpend {
    pub vault_outpoint: Outpoint,
    /// Internal-order txid of the spending transaction.
    pub spending_txid: [u8; 32],
    pub reason: IgnoredReason,
}

/// Importable evidence plus its confirmed-block provenance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScannedExit {
    pub evidence: ConfirmedExitEvidence,
    /// Internal-order hash of the confirming block.
    pub block_hash: [u8; 32],
    pub block_height: u32,
    /// Internal-order txid of the exit transaction.
    pub txid: [u8; 32],
    /// Confirmations observed at scan time (re-checked at import).
    pub confirmations_at_scan: u32,
}

impl ScannedExit {
    pub fn txid_hex(&self) -> String {
        display_hex(&self.txid)
    }
    pub fn block_hash_hex(&self) -> String {
        display_hex(&self.block_hash)
    }
}

/// Outcome of scanning one confirmed block.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BlockScan {
    pub exits: Vec<ScannedExit>,
    pub ignored: Vec<IgnoredSpend>,
}

fn confirmations(tip: u32, height: u32) -> u32 {
    tip - height + 1
}

/// Which branch of the canonical two-path vault script a spend
/// of a bound vault provably took (529-F1/F2: the scanner must
/// not be blind to the witness branch).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultSpendBranch {
    /// `OP_ELSE` branch: holder-only after CLTV with the exit
    /// preimage. This is a unilateral force-exit: the vault's
    /// BTC left the pool, so the bound note must be retired
    /// whether or not the (uncovenanted, omissible) `MCEX`
    /// OP_RETURN is present.
    UnilateralExit,
    /// `OP_IF` branch: holder + 2-of-3 operators. A cooperative
    /// spend (e.g. rotation to a fresh vault) — never by itself
    /// an exit import, and never a reason to burn the note.
    Cooperative,
    /// The witness proves neither branch. Always refused.
    Ambiguous,
}

/// Bitcoin `CastToBool`: false iff every byte is zero, ignoring
/// a final `0x80` (negative zero).
fn script_bool(v: &[u8]) -> bool {
    for (i, b) in v.iter().enumerate() {
        if *b != 0 {
            return !(i + 1 == v.len() && *b == 0x80);
        }
    }
    false
}

fn is_sig_like(item: &[u8]) -> bool {
    matches!(
        item.last().copied(),
        Some(0x01 | 0x02 | 0x03 | 0x81 | 0x82 | 0x83)
    ) && item.len() >= 9
}

/// Parse the canonical v2 vault witnessScript shape
/// (`VaultDescriptor::witness_script`) generically, returning
/// the `OP_ELSE` exit-preimage hash. Any structural deviation
/// returns `None`; this is what makes the top witness item
/// provably the `OP_IF` selector rather than arbitrary data.
fn canonical_vault_preimage_hash(script: &[u8]) -> Option<[u8; 32]> {
    fn byte(script: &[u8], pos: &mut usize, want: u8) -> Option<()> {
        if script.get(*pos) == Some(&want) {
            *pos += 1;
            Some(())
        } else {
            None
        }
    }
    fn push<'a>(script: &'a [u8], pos: &mut usize, len: usize) -> Option<&'a [u8]> {
        if script.get(*pos).copied()? as usize != len {
            return None;
        }
        let start = *pos + 1;
        let out = script.get(start..start + len)?;
        *pos = start + len;
        Some(out)
    }
    let mut pos = 0usize;
    byte(script, &mut pos, 0x63)?; // OP_IF
    let holder = push(script, &mut pos, 33)?;
    if holder[0] != 0x02 && holder[0] != 0x03 {
        return None;
    }
    byte(script, &mut pos, 0xad)?; // OP_CHECKSIGVERIFY
    byte(script, &mut pos, 0x52)?; // OP_2
    for _ in 0..3 {
        let op = push(script, &mut pos, 33)?;
        if op[0] != 0x02 && op[0] != 0x03 {
            return None;
        }
    }
    byte(script, &mut pos, 0x53)?; // OP_3
    byte(script, &mut pos, 0xae)?; // OP_CHECKMULTISIG
    byte(script, &mut pos, 0x67)?; // OP_ELSE
    let cltv_len = script.get(pos).copied()? as usize;
    if !(1..=5).contains(&cltv_len) {
        return None;
    }
    let _ = push(script, &mut pos, cltv_len)?;
    byte(script, &mut pos, 0xb1)?; // OP_CHECKLOCKTIMEVERIFY
    byte(script, &mut pos, 0x75)?; // OP_DROP
    byte(script, &mut pos, 0xa8)?; // OP_SHA256
    let hash = push(script, &mut pos, 32)?;
    let mut preimage_hash = [0u8; 32];
    preimage_hash.copy_from_slice(hash);
    byte(script, &mut pos, 0x88)?; // OP_EQUALVERIFY
    if push(script, &mut pos, 33)? != holder {
        return None;
    }
    byte(script, &mut pos, 0xac)?; // OP_CHECKSIG
    byte(script, &mut pos, 0x68)?; // OP_ENDIF
    if pos != script.len() {
        return None;
    }
    Some(preimage_hash)
}

/// Classify one P2WSH vault-spending input by the branch its
/// witness takes. The in-block validity of the spend (sig and
/// script execution) is the confirmed block's own guarantee, as
/// before; this checks the witness SHAPE strictly enough that
/// the branch is proved, not guessed:
///
/// - unilateral: `[sig, preimage, <false selector>, script]`
///   with `SHA256(preimage)` equal to the hash the canonical
///   witnessScript itself commits to;
/// - cooperative: `["", sig, sig, sig, <true selector>, script]`
///   (CHECKMULTISIG dummy, 2 operator sigs, holder sig);
/// - anything else (non-empty scriptSig, fewer than 2 witness
///   items, non-canonical witnessScript, wrong item counts or
///   signature shapes): [`VaultSpendBranch::Ambiguous`].
pub fn classify_vault_spend(inp: &TxIn) -> VaultSpendBranch {
    if !inp.script_sig.is_empty() || inp.witness.len() < 2 {
        return VaultSpendBranch::Ambiguous;
    }
    let (script, rest) = inp.witness.split_last().unwrap();
    let Some(preimage_hash) = canonical_vault_preimage_hash(script) else {
        return VaultSpendBranch::Ambiguous;
    };
    let selector = &rest[rest.len() - 1];
    if script_bool(selector) {
        // OP_IF (cooperative) branch.
        if inp.witness.len() == 6
            && inp.witness[0].is_empty()
            && is_sig_like(&inp.witness[1])
            && is_sig_like(&inp.witness[2])
            && is_sig_like(&inp.witness[3])
        {
            VaultSpendBranch::Cooperative
        } else {
            VaultSpendBranch::Ambiguous
        }
    } else {
        // OP_ELSE (unilateral exit) branch.
        if inp.witness.len() == 4
            && is_sig_like(&inp.witness[0])
            && sha256(&inp.witness[1]) == preimage_hash
        {
            VaultSpendBranch::UnilateralExit
        } else {
            VaultSpendBranch::Ambiguous
        }
    }
}

/// Extract exit evidence from covered vault spends in a parsed,
/// merkle-checked block. The branch the witness took — not the
/// `MCEX` marker — decides (529-F1/F2):
///
/// - a proven `OP_ELSE` unilateral spend produces evidence
///   carrying the nullifier derived HERE from the registry's
///   bound (note, vault) pair, whether the tx publishes the
///   marker, a wrong/duplicate marker, or no marker at all
///   (the marker is uncovenanted: omitting or corrupting it
///   must not leave the note live for a second exit);
/// - a proven `OP_IF` cooperative spend produces NO evidence,
///   even with the correct public marker, so a rotation can
///   never be turned into a note burn by appending `MCEX`;
/// - an ambiguous witness produces no evidence either.
///
/// Evidence is built exclusively through #416's
/// `ConfirmedExitEvidence::from_l1_observation` from the derived
/// nullifier's canonical payload (the same pair rule import
/// enforces, so everything emitted here is importable).
fn extract_exits(
    block: &ParsedBlock,
    height: u32,
    confs: u32,
    registry: &BindingRegistry,
) -> BlockScan {
    let mut scan = BlockScan::default();
    for tx in &block.txs {
        let txid = tx.txid_bytes();
        for inp in &tx.inputs {
            let vault = from_wire_outpoint(&inp.previous_output);
            let Some(bound_note) = registry.bound_note_for_vault(&vault) else {
                continue;
            };
            let ignored = |reason| IgnoredSpend {
                vault_outpoint: vault,
                spending_txid: txid,
                reason,
            };
            match classify_vault_spend(inp) {
                VaultSpendBranch::UnilateralExit => {
                    let derived = derive_nullifier(&bound_note, &vault);
                    let mut payload = Vec::with_capacity(36);
                    payload.extend_from_slice(EXIT_MARKER);
                    payload.extend_from_slice(&derived);
                    match ConfirmedExitEvidence::from_l1_observation(vault, payload) {
                        Ok(evidence) => scan.exits.push(ScannedExit {
                            evidence,
                            block_hash: block.block_hash,
                            block_height: height,
                            txid,
                            confirmations_at_scan: confs,
                        }),
                        Err(_) => scan.ignored.push(ignored(IgnoredReason::AmbiguousWitness)),
                    }
                }
                VaultSpendBranch::Cooperative => {
                    scan.ignored.push(ignored(IgnoredReason::CooperativeSpend))
                }
                VaultSpendBranch::Ambiguous => {
                    scan.ignored.push(ignored(IgnoredReason::AmbiguousWitness))
                }
            }
        }
    }
    scan
}

/// Scan a raw block claimed to sit at `height` in the best chain,
/// and produce evidence only for exits actually confirmed there:
///
/// - the raw block must parse and merkle-check;
/// - its hash must be the chain view's hash at `height`, and its
///   parent must be the hash at `height - 1` (wrong-block and
///   reorged-out blocks are refused as `WrongBlock`);
/// - `height` beyond the tip is `UnconfirmedHeight`;
/// - confirmation depth below `min_confirmations` (which must be
///   stated, >= 1) is `InsufficientConfirmations`.
pub fn scan_confirmed_block(
    chain: &dyn ConfirmedChainView,
    height: u32,
    raw_block: &[u8],
    registry: &BindingRegistry,
    min_confirmations: u32,
) -> ExitL1Result<BlockScan> {
    if min_confirmations == 0 {
        return Err(ExitL1Error::InvalidMinConfirmations);
    }
    let block = parse_block(raw_block)?;
    let tip = chain.tip_height().map_err(ExitL1Error::Chain)?;
    if height > tip {
        return Err(ExitL1Error::UnconfirmedHeight);
    }
    match chain
        .block_hash_at_height(height)
        .map_err(ExitL1Error::Chain)?
    {
        Some(h) if h == block.block_hash => {}
        Some(_) => return Err(ExitL1Error::WrongBlock),
        None => return Err(ExitL1Error::UnknownBlock),
    }
    if height > 0 {
        match chain
            .block_hash_at_height(height - 1)
            .map_err(ExitL1Error::Chain)?
        {
            Some(p) if p == block.header.prev_block_hash => {}
            _ => return Err(ExitL1Error::WrongBlock),
        }
    }
    let confs = confirmations(tip, height);
    if confs < min_confirmations {
        return Err(ExitL1Error::InsufficientConfirmations {
            have: confs,
            need: min_confirmations,
        });
    }
    Ok(extract_exits(&block, height, confs, registry))
}

/// Fetch the best-chain block at `height` through the chain view
/// and scan it. The fetched bytes are still fully verified by
/// [`scan_confirmed_block`] — the view is never trusted to have
/// returned the block it named.
pub fn scan_block_at_height(
    chain: &dyn ConfirmedChainView,
    height: u32,
    registry: &BindingRegistry,
    min_confirmations: u32,
) -> ExitL1Result<BlockScan> {
    if min_confirmations == 0 {
        return Err(ExitL1Error::InvalidMinConfirmations);
    }
    let tip = chain.tip_height().map_err(ExitL1Error::Chain)?;
    if height > tip {
        return Err(ExitL1Error::UnconfirmedHeight);
    }
    let hash = chain
        .block_hash_at_height(height)
        .map_err(ExitL1Error::Chain)?
        .ok_or(ExitL1Error::UnknownBlock)?;
    let raw = chain
        .raw_block(&hash)
        .map_err(ExitL1Error::Chain)?
        .ok_or(ExitL1Error::UnknownBlock)?;
    scan_confirmed_block(chain, height, &raw, registry, min_confirmations)
}

/// Import one scanned exit, verifying the evidence against the
/// CURRENT best chain before anything is spent. The caller-built
/// [`ScannedExit`] is never trusted: the importer re-fetches and
/// re-parses the claimed block itself and refuses unless all of
/// the following hold there, on-chain:
///
/// 1. a transaction with `scanned.txid` is present in the block
///    whose hash is `scanned.block_hash`, and that block sits at
///    `scanned.block_height` in the best chain (parent linkage
///    included, exactly as [`scan_confirmed_block`] checks);
/// 2. that transaction actually spends the vault outpoint the
///    evidence claims (`scanned.evidence.vault_outpoint`),
///    exactly once, through the `OP_ELSE` unilateral branch —
///    a cooperative `OP_IF` spend (with or without a public
///    `MCEX` marker) and an ambiguous witness are both refused;
/// 3. the evidence's nullifier is the nullifier the importer
///    derives itself from the registry's bound (note, vault)
///    pair — a caller-asserted nullifier is never accepted on
///    its own, and the tx's uncovenanted `MCEX` marker is
///    neither required nor trusted (529-F1/F2).
///
/// An exit confirmed at scan time but reorged out since is
/// refused (`ReorgedOut`, as before) and spends nothing; every
/// other refusal likewise precedes any ledger write. Only after
/// all three checks pass does the #416 registry-verified
/// `import_confirmed_exit` write, exactly as before.
pub fn import_scanned_exit(
    ledger: &mut ExitLedger,
    registry: &BindingRegistry,
    chain: &dyn ConfirmedChainView,
    scanned: &ScannedExit,
    min_confirmations: u32,
) -> ExitL1Result<bool> {
    if min_confirmations == 0 {
        return Err(ExitL1Error::InvalidMinConfirmations);
    }
    let tip = chain.tip_height().map_err(ExitL1Error::Chain)?;
    if scanned.block_height > tip {
        return Err(ExitL1Error::ReorgedOut);
    }
    match chain
        .block_hash_at_height(scanned.block_height)
        .map_err(ExitL1Error::Chain)?
    {
        Some(h) if h == scanned.block_hash => {}
        _ => return Err(ExitL1Error::ReorgedOut),
    }
    let confs = confirmations(tip, scanned.block_height);
    if confs < min_confirmations {
        return Err(ExitL1Error::InsufficientConfirmations {
            have: confs,
            need: min_confirmations,
        });
    }
    // (1) Re-fetch and re-parse the claimed block; its bytes must
    // hash to the claimed hash and link to the best chain's
    // parent at height - 1 (the chain view is never trusted to
    // have returned the block it named).
    let raw = chain
        .raw_block(&scanned.block_hash)
        .map_err(ExitL1Error::Chain)?
        .ok_or(ExitL1Error::UnknownBlock)?;
    let block = parse_block(&raw)?;
    if block.block_hash != scanned.block_hash {
        return Err(ExitL1Error::WrongBlock);
    }
    if scanned.block_height > 0 {
        match chain
            .block_hash_at_height(scanned.block_height - 1)
            .map_err(ExitL1Error::Chain)?
        {
            Some(p) if p == block.header.prev_block_hash => {}
            _ => return Err(ExitL1Error::WrongBlock),
        }
    }
    let tx = block
        .txs
        .iter()
        .find(|tx| tx.txid_bytes() == scanned.txid)
        .ok_or(ExitL1Error::NotAnExitTx(
            "scanned txid not present in claimed block",
        ))?;
    // (2) That transaction must spend the claimed vault UTXO
    // exactly once, and the spending input must provably take
    // the OP_ELSE unilateral branch (529-F1/F2): a cooperative
    // OP_IF spend is refused even when it publishes the pair's
    // public MCEX marker, and an ambiguous witness is refused
    // rather than guessed.
    let vault = scanned.evidence.vault_outpoint;
    let mut spends = tx
        .inputs
        .iter()
        .filter(|inp| from_wire_outpoint(&inp.previous_output) == vault);
    let spend = spends.next().ok_or(ExitL1Error::VaultOutpointMismatch)?;
    if spends.next().is_some() {
        return Err(ExitL1Error::NotAnExitTx(
            "vault outpoint spent more than once in one tx",
        ));
    }
    match classify_vault_spend(spend) {
        VaultSpendBranch::UnilateralExit => {}
        VaultSpendBranch::Cooperative => {
            return Err(ExitL1Error::NotAnExitTx(
                "cooperative OP_IF vault spend is not a unilateral exit",
            ))
        }
        VaultSpendBranch::Ambiguous => {
            return Err(ExitL1Error::NotAnExitTx(
                "ambiguous vault-spend witness branch",
            ))
        }
    }
    // (3) The evidence nullifier must be the pair-derived
    // nullifier for the registry's bound note, derived here.
    // The tx's own MCEX marker is deliberately NOT consulted:
    // it is uncovenanted (omissible and malleable), so requiring
    // it would let a marker-less unilateral exit leave the note
    // live for a second exit, and trusting it would let a
    // cooperative spend burn the note (529-F1/F2).
    let bound_note = registry
        .bound_note_for_vault(&vault)
        .ok_or(ForceExitError::BindingMismatch)?;
    let derived = derive_nullifier(&bound_note, &vault);
    if derived != scanned.evidence.nullifier {
        return Err(ExitL1Error::NullifierMismatch);
    }
    // The on-chain observation, rebuilt by the importer, must be
    // exactly the evidence presented (vault, nullifier and the
    // MCEX OP_RETURN payload bytes).
    let mut payload = Vec::with_capacity(EXIT_MARKER.len() + 32);
    payload.extend_from_slice(EXIT_MARKER);
    payload.extend_from_slice(&derived);
    let observed =
        ConfirmedExitEvidence::from_l1_observation(vault, payload).map_err(ExitL1Error::from)?;
    if observed != scanned.evidence {
        return Err(ExitL1Error::OpReturnMismatch);
    }
    Ok(ledger.import_confirmed_exit(registry, Some(&scanned.evidence))?)
}

// --- Production chain view over omnicored JSON-RPC ---

/// `ConfirmedChainView` backed by a local `omnicored`:
/// `getblockcount`, `getblockhash`, `getblock <hash> 0` (raw hex).
pub struct RpcChainView {
    pub client: OmniRpcClient,
}

impl RpcChainView {
    pub fn new(client: OmniRpcClient) -> Self {
        Self { client }
    }
    fn result_string(resp: &str) -> Result<String, String> {
        let marker = "\"result\":\"";
        let start = resp
            .find(marker)
            .map(|i| i + marker.len())
            .ok_or("missing string result")?;
        let end = resp[start..]
            .find('"')
            .map(|i| start + i)
            .ok_or("unterminated result")?;
        Ok(resp[start..end].to_string())
    }
}

impl ConfirmedChainView for RpcChainView {
    fn tip_height(&self) -> Result<u32, String> {
        let n = self.client.get_block_count()?;
        u32::try_from(n).map_err(|_| "block count overflows u32".to_string())
    }
    fn block_hash_at_height(&self, height: u32) -> Result<Option<[u8; 32]>, String> {
        if height > self.tip_height()? {
            return Ok(None);
        }
        let hex = self.client.get_block_hash(height as u64)?;
        Ok(Some(
            hash_from_display_hex(&hex).map_err(|e| e.to_string())?,
        ))
    }
    fn raw_block(&self, block_hash: &[u8; 32]) -> Result<Option<Vec<u8>>, String> {
        let resp = self
            .client
            .call_raw("getblock", &format!(r#"["{}",0]"#, display_hex(block_hash)))?;
        let hex = Self::result_string(&resp)?;
        Ok(Some(
            mastercoin_wire::hex::decode(&hex).map_err(|e| e.to_string())?,
        ))
    }
}
