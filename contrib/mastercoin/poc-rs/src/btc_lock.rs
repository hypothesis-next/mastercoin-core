//! Milestone 8, Stage B: the Bitcoin L1 lock script for the BTC <-> XMR
//! atomic swap (issue #30), plus the swap-side state machine that binds
//! it to the Stage A swap cryptography in `xmr_swap.rs`.
//!
//! DESIGN NOTE
//! ===========
//! The Bitcoin leg uses a direct L1 P2WSH lock script - NOT the 2-of-3
//! federation peg bridge considered earlier. One P2WSH output, one
//! witness script, two spending paths:
//!
//! ```text
//! witnessScript (byte layout, <x> = data push):
//!   OP_IF
//!       OP_SHA256 <H_t: 32 bytes> OP_EQUALVERIFY
//!       <taker_pk: 33 bytes> OP_CHECKSIG
//!   OP_ELSE
//!       <lock_blocks: script-num> OP_CHECKSEQUENCEVERIFY OP_DROP
//!       <maker_pk: 33 bytes> OP_CHECKSIG
//!   OP_ENDIF
//!
//! scriptPubKey = OP_0 <sha256(witnessScript): 32 bytes>   (34 bytes)
//!
//! claim witness  (bottom -> top): [sig, t_preimage, 0x01, witnessScript]
//! refund witness (bottom -> top): [sig, <empty>, witnessScript]
//! ```
//!
//! CLAIM path: the taker reveals the adaptor secret `t` (32-byte
//! big-endian preimage of H_t = sha256(t)) and presents the
//! adaptor-COMPLETED signature as the CHECKSIG signature. The hashlock
//! and the adaptor signature bind the SAME `t` two independent ways
//! (defense in depth): the hashlock is publicly verifiable on-chain,
//! and the counterparty holding the adaptor pre-signature recovers `t`
//! from the completed signature alone via `xmr_swap::adaptor_extract`,
//! validated against the DLEQ-committed T_secp / T_ed points. That `t`
//! is the secret that unlocks the Monero leg (S_lock = S_maker + T_ed),
//! so a Bitcoin claim and a Monero claim cannot be decoupled.
//!
//! REFUND path: after a BIP68 relative timelock (CSV, block-based) the
//! maker reclaims with a plain signature. `lock_blocks` must satisfy
//! 1 <= lock_blocks <= 65535 (the BIP68 sequence field carries a 16-bit
//! block count). DEFAULT_REFUND_BLOCKS = 144 (~24 h on mainnet) is
//! chosen to comfortably exceed the Monero side's requirements: a
//! Monero output is spendable only after 10 confirmations (~20 min at
//! 2-minute blocks) and the taker needs a generous window to observe
//! the Monero lock, complete the adaptor signature, and get the claim
//! confirmed. The ordering invariant for the live protocol: the
//! Monero-side refund time (XMRSwapSpec.refund_epoch) must be set
//! LATER than (BTC funding height + lock_blocks) plus a safety margin,
//! so the maker can never refund the BTC while still being able to
//! take the XMR. On Signet, block intervals are irregular, so all
//! reasoning is in heights, never wall-clock time.
//!
//! CHECKSIG MODELING (read before trusting this checker): real P2WSH
//! OP_CHECKSIG verifies ECDSA. This PoC's script-logic checker instead
//! verifies OP_CHECKSIG with the crate's own secp256k1 Schnorr scheme
//! (the Stage A adaptor scheme, domain "Mastercoin:AdaptorSig:v1"),
//! because in this protocol the claim signature IS the adaptor-completed
//! signature - there is no second signature to check. The checker is a
//! condition checker for the opcodes in the template above, NOT a
//! Bitcoin script interpreter, and it takes the CHECKSIG message as
//! context (in tests: the swap's claim_message(), or the Stage A
//! parity message for the vector test). A production L1 deployment
//! must resolve this fork explicitly: either (a) Taproot script-path,
//! where OP_CHECKSIG is BIP340 Schnorr and the adaptor construction is
//! rebuilt over BIP340 conventions (noted as the follow-up; P2WSH is
//! the decided Stage B target), or (b) P2WSH/ECDSA with the ECDSA claim
//! signature treated as separate from the adaptor signature and the
//! sha256(t) hashlock as the sole on-chain cross-chain binding.
//!
//! WHAT STAGE D (live Signet driver) STILL NEEDS: BIP143 sighash
//! computation and real transaction construction (funding + claim +
//! refund), nSequence = lock_blocks with the BIP68 disable flag clear
//! and tx version >= 2 on the refund input, fee estimation/bumping,
//! broadcast and confirmation monitoring, the Monero wallet-RPC driver
//! that watches S_lock and spends it once `t` is public, and mapping
//! observed chain heights into `ScriptContext::input_age_blocks`.
//! None of that exists here; this module is offline script logic and
//! state transitions only.

use crate::secp256k1::{hash_scalar, mul_g_ct, Scalar};
use crate::sha256::sha256;
use crate::shielded::SchnorrProof;
use crate::xmr_swap::{
    adaptor_extract, verify_completed_adaptor_sig, AdaptorPreSignature, AdaptorSecret,
    XMRSwapSpec,
};

// ---------------------------------------------------------------------------
// Opcodes used by the lock template (and the minimal checker)
// ---------------------------------------------------------------------------
pub const OP_0: u8 = 0x00;
pub const OP_IF: u8 = 0x63;
pub const OP_ELSE: u8 = 0x67;
pub const OP_ENDIF: u8 = 0x68;
pub const OP_DROP: u8 = 0x75;
pub const OP_SHA256: u8 = 0xa8;
pub const OP_EQUAL: u8 = 0x87;
pub const OP_EQUALVERIFY: u8 = 0x88;
pub const OP_CHECKSIG: u8 = 0xac;
pub const OP_CHECKSEQUENCEVERIFY: u8 = 0xb2;
pub const OP_PUSHDATA1: u8 = 0x4c;

/// Default refund delay: 144 blocks (~24 h on mainnet). See design note.
pub const DEFAULT_REFUND_BLOCKS: u32 = 144;

/// BIP68 locktime type flag (bit 22): set = time-based, clear = blocks.
const SEQUENCE_LOCKTIME_TYPE_FLAG: i64 = 0x0040_0000;
/// BIP68 disable flag (bit 31) - modeled via `ScriptContext::csv_enabled`.
const SEQUENCE_LOCKTIME_DISABLE_FLAG: i64 = 0x8000_0000;

// ---------------------------------------------------------------------------
// Script numbers and data pushes (minimal CScriptNum-compatible encoding)
// ---------------------------------------------------------------------------

/// Minimal little-endian signed-magnitude encoding of a script number.
pub fn script_num_encode(v: i64) -> Vec<u8> {
    if v == 0 {
        return Vec::new();
    }
    let negative = v < 0;
    let mut abs = v.unsigned_abs();
    let mut out = Vec::new();
    while abs > 0 {
        out.push((abs & 0xff) as u8);
        abs >>= 8;
    }
    if out.last().unwrap() & 0x80 != 0 {
        out.push(if negative { 0x80 } else { 0x00 });
    } else if negative {
        let n = out.len();
        out[n - 1] |= 0x80;
    }
    out
}

/// Decode a script number, enforcing Bitcoin's minimal-encoding rules
/// and a maximum length of `max_len` bytes (4 for CSV arguments).
pub fn script_num_decode(data: &[u8], max_len: usize) -> Result<i64, ScriptError> {
    if data.len() > max_len {
        return Err(ScriptError::BadScriptNum);
    }
    if data.is_empty() {
        return Ok(0);
    }
    // Minimal encoding: the most significant byte's magnitude bits must
    // not be zero unless the sign bit of the next byte requires it.
    let last = *data.last().unwrap();
    if last & 0x7f == 0 && (data.len() == 1 || data[data.len() - 2] & 0x80 == 0) {
        return Err(ScriptError::BadScriptNum);
    }
    let mut v: i64 = 0;
    for (i, b) in data.iter().enumerate() {
        // Only the last byte carries the sign bit; all other bytes
        // contribute their full 8 bits.
        let mag = if i == data.len() - 1 { *b & 0x7f } else { *b };
        v |= (mag as i64) << (8 * i);
    }
    if last & 0x80 != 0 {
        v = -v;
    }
    Ok(v)
}

/// Append a data push to `script` (direct push for <= 75 bytes,
/// OP_PUSHDATA1 up to 255 - everything this template pushes qualifies).
fn push_data(script: &mut Vec<u8>, data: &[u8]) {
    assert!(data.len() <= 255, "push too large for this builder");
    if data.len() == 1 && (1..=16).contains(&data[0]) {
        script.push(0x50 + data[0]); // OP_1 .. OP_16
    } else if data.len() == 1 && data[0] == 0x81 {
        script.push(0x4f); // OP_1NEGATE
    } else if data.len() <= 75 {
        script.push(data.len() as u8);
        script.extend_from_slice(data);
    } else {
        script.push(OP_PUSHDATA1);
        script.push(data.len() as u8);
        script.extend_from_slice(data);
    }
}

/// Bitcoin's CastToBool: false for empty, all-zero, and "negative zero".
fn cast_to_bool(v: &[u8]) -> bool {
    for (i, b) in v.iter().enumerate() {
        if *b != 0 {
            // Negative zero: only byte set is the sign bit of the last byte.
            if i == v.len() - 1 && *b == 0x80 {
                return false;
            }
            return true;
        }
    }
    false
}

// ---------------------------------------------------------------------------
// The lock script
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BtcLockScript {
    /// H_t = sha256(t) for the swap's adaptor secret t.
    pub t_hash: [u8; 32],
    /// Taker's claim pubkey (33-byte compressed secp256k1).
    pub taker_pk: [u8; 33],
    /// Maker's refund pubkey (33-byte compressed secp256k1).
    pub maker_pk: [u8; 33],
    /// BIP68 relative refund delay, in blocks (1..=65535).
    pub lock_blocks: u32,
}

impl BtcLockScript {
    pub fn new(
        t_hash: [u8; 32],
        taker_pk: [u8; 33],
        maker_pk: [u8; 33],
        lock_blocks: u32,
    ) -> Result<Self, BtcLockError> {
        if lock_blocks == 0 || lock_blocks > 65535 {
            return Err(BtcLockError::InvalidLockBlocks);
        }
        Ok(BtcLockScript {
            t_hash,
            taker_pk,
            maker_pk,
            lock_blocks,
        })
    }

    /// The witness script bytes (see the design note for the layout).
    pub fn witness_script(&self) -> Vec<u8> {
        let mut s = Vec::with_capacity(113);
        s.push(OP_IF);
        s.push(OP_SHA256);
        push_data(&mut s, &self.t_hash);
        s.push(OP_EQUALVERIFY);
        push_data(&mut s, &self.taker_pk);
        s.push(OP_CHECKSIG);
        s.push(OP_ELSE);
        push_data(&mut s, &script_num_encode(self.lock_blocks as i64));
        s.push(OP_CHECKSEQUENCEVERIFY);
        s.push(OP_DROP);
        push_data(&mut s, &self.maker_pk);
        s.push(OP_CHECKSIG);
        s.push(OP_ENDIF);
        s
    }

    /// The P2WSH witness program: sha256(witnessScript).
    pub fn program(&self) -> [u8; 32] {
        sha256(&self.witness_script())
    }

    /// The P2WSH scriptPubKey: OP_0 <program>.
    pub fn script_pubkey(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(34);
        out.push(OP_0);
        out.push(32);
        out.extend_from_slice(&self.program());
        out
    }
}

// ---------------------------------------------------------------------------
// Witness signatures in the checker's CHECKSIG scheme
// ---------------------------------------------------------------------------

/// Encode a Schnorr signature for a witness stack element:
/// R (33-byte compressed point) || s (32-byte big-endian).
pub fn encode_script_sig(sig: &SchnorrProof) -> Vec<u8> {
    let mut out = Vec::with_capacity(65);
    out.extend_from_slice(&sig.r_point);
    out.extend_from_slice(&sig.s.to_be_bytes());
    out
}

/// Decode a witness signature element produced by `encode_script_sig`.
pub fn decode_script_sig(data: &[u8]) -> Option<SchnorrProof> {
    if data.len() != 65 {
        return None;
    }
    let r_point: [u8; 33] = data[0..33].try_into().unwrap();
    let s_bytes: [u8; 32] = data[33..65].try_into().unwrap();
    let s = Scalar::from_be_bytes_exact(&s_bytes)?;
    Some(SchnorrProof { r_point, s })
}

/// Produce a plain (non-adaptor) signature in the checker's CHECKSIG
/// scheme: s = k - e*sk with e = H(msg, pk, R), the exact convention
/// `xmr_swap::verify_completed_adaptor_sig` checks. Used for the refund
/// path (maker's plain signature) and by tests.
pub fn script_schnorr_sign(sk: Scalar, msg: &[u8], nonce: Scalar) -> Option<SchnorrProof> {
    if nonce.is_zero() {
        return None;
    }
    let pub_bytes = mul_g_ct(sk).to_bytes();
    let r_pt = mul_g_ct(nonce);
    // Must match xmr_swap::adaptor_challenge byte-for-byte.
    let e = hash_scalar(
        b"Mastercoin:AdaptorSig:v1",
        &[msg, &pub_bytes, &r_pt.to_bytes()],
    );
    let s = nonce.sub(e.mul(sk));
    Some(SchnorrProof {
        r_point: r_pt.to_bytes(),
        s,
    })
}

/// Build the claim witness (bottom -> top) for a completed adaptor
/// signature and the revealed adaptor secret.
pub fn claim_witness(
    lock: &BtcLockScript,
    completed_sig: &SchnorrProof,
    t: &AdaptorSecret,
) -> Vec<Vec<u8>> {
    vec![
        encode_script_sig(completed_sig),
        t.to_be_bytes().to_vec(),
        vec![0x01],
        lock.witness_script(),
    ]
}

/// Build the refund witness (bottom -> top) for the maker's signature.
pub fn refund_witness(lock: &BtcLockScript, maker_sig: &SchnorrProof) -> Vec<Vec<u8>> {
    vec![
        encode_script_sig(maker_sig),
        Vec::new(), // OP_0 selector: take the ELSE branch
        lock.witness_script(),
    ]
}

// ---------------------------------------------------------------------------
// The minimal script-condition checker
// ---------------------------------------------------------------------------

/// Execution context the checker cannot derive from the script itself.
/// Stage D supplies these from the real spending transaction.
#[derive(Clone, Copy, Debug)]
pub struct ScriptContext<'a> {
    /// The message OP_CHECKSIG verifies against (Stage D: derived from
    /// the BIP143 sighash; here: the protocol message being claimed).
    pub sighash_msg: &'a [u8],
    /// Relative age of the spent input in blocks, for OP_CSV.
    pub input_age_blocks: u32,
    /// BIP112 preconditions: tx version >= 2 and the input's nSequence
    /// disable flag clear. If false, OP_CSV fails.
    pub csv_enabled: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScriptError {
    EmptyStack,
    StackUnderflow,
    UnbalancedConditional,
    UnsupportedOpcode(u8),
    MalformedPush,
    EqualVerifyFailed,
    CheckSigFailed,
    BadSignatureEncoding,
    CsvNotEnabled,
    CsvTimeBasedUnsupported,
    CsvImmature { required: u32, actual: u32 },
    BadScriptNum,
    ScriptFalse,
    WitnessScriptMismatch,
}

/// Verify a full P2WSH spend: the witness's last element must be this
/// lock's witness script (and hash to its program), and executing it
/// against the remaining witness stack must succeed with a truthy top.
pub fn verify_p2wsh_spend(
    lock: &BtcLockScript,
    witness: &[Vec<u8>],
    ctx: &ScriptContext,
) -> Result<(), ScriptError> {
    let (script, stack_items) = witness
        .split_last()
        .ok_or(ScriptError::WitnessScriptMismatch)?;
    if script != &lock.witness_script() || sha256(script) != lock.program() {
        return Err(ScriptError::WitnessScriptMismatch);
    }
    execute_script(script, stack_items, ctx)
}

/// Execute `script` against an initial stack (witness items, bottom
/// first). Supports exactly the opcodes the lock template uses, plus
/// OP_EQUAL for completeness. NOT a general Bitcoin interpreter.
pub fn execute_script(
    script: &[u8],
    initial_stack: &[Vec<u8>],
    ctx: &ScriptContext,
) -> Result<(), ScriptError> {
    let mut stack: Vec<Vec<u8>> = initial_stack.to_vec();
    let mut exec_stack: Vec<bool> = Vec::new();
    let executing = |exec_stack: &Vec<bool>| exec_stack.iter().all(|b| *b);

    let mut pc = 0usize;
    while pc < script.len() {
        let op = script[pc];
        pc += 1;

        // Data pushes: parse (and skip) the payload even in a branch
        // that is not executing, like a real interpreter.
        if op <= OP_PUSHDATA1 {
            let data: &[u8] = if op == OP_0 {
                &[]
            } else if op < OP_PUSHDATA1 {
                let n = op as usize;
                if pc + n > script.len() {
                    return Err(ScriptError::MalformedPush);
                }
                let d = &script[pc..pc + n];
                pc += n;
                d
            } else {
                // OP_PUSHDATA1
                if pc >= script.len() {
                    return Err(ScriptError::MalformedPush);
                }
                let n = script[pc] as usize;
                pc += 1;
                if pc + n > script.len() {
                    return Err(ScriptError::MalformedPush);
                }
                let d = &script[pc..pc + n];
                pc += n;
                d
            };
            if executing(&exec_stack) {
                stack.push(data.to_vec());
            }
            continue;
        }

        match op {
            OP_IF => {
                let v = if executing(&exec_stack) {
                    let item = stack.pop().ok_or(ScriptError::StackUnderflow)?;
                    cast_to_bool(&item)
                } else {
                    false
                };
                exec_stack.push(v);
            }
            OP_ELSE => {
                if exec_stack.is_empty() {
                    return Err(ScriptError::UnbalancedConditional);
                }
                let parent_active = exec_stack[..exec_stack.len() - 1].iter().all(|b| *b);
                let top = exec_stack.last_mut().unwrap();
                *top = parent_active && !*top;
            }
            OP_ENDIF => {
                if exec_stack.pop().is_none() {
                    return Err(ScriptError::UnbalancedConditional);
                }
            }
            _ if !executing(&exec_stack) => {
                // Non-structural opcode inside a skipped branch.
                continue;
            }
            0x51..=0x60 => {
                // OP_1 .. OP_16
                stack.push(vec![op - 0x50]);
            }
            OP_DROP => {
                stack.pop().ok_or(ScriptError::StackUnderflow)?;
            }
            OP_SHA256 => {
                let item = stack.pop().ok_or(ScriptError::StackUnderflow)?;
                stack.push(sha256(&item).to_vec());
            }
            OP_EQUAL | OP_EQUALVERIFY => {
                let a = stack.pop().ok_or(ScriptError::StackUnderflow)?;
                let b = stack.pop().ok_or(ScriptError::StackUnderflow)?;
                if op == OP_EQUALVERIFY {
                    if a != b {
                        return Err(ScriptError::EqualVerifyFailed);
                    }
                } else {
                    stack.push(if a == b { vec![0x01] } else { Vec::new() });
                }
            }
            OP_CHECKSEQUENCEVERIFY => {
                let item = stack.pop().ok_or(ScriptError::StackUnderflow)?;
                let v = script_num_decode(&item, 5)?;
                if v & SEQUENCE_LOCKTIME_DISABLE_FLAG != 0 {
                    // A disabled locktime argument is a no-op in real
                    // script; this template never produces one.
                    continue;
                }
                if v < 0 || v & SEQUENCE_LOCKTIME_TYPE_FLAG != 0 {
                    return Err(ScriptError::CsvTimeBasedUnsupported);
                }
                if !ctx.csv_enabled {
                    return Err(ScriptError::CsvNotEnabled);
                }
                let required = v as u32;
                if ctx.input_age_blocks < required {
                    return Err(ScriptError::CsvImmature {
                        required,
                        actual: ctx.input_age_blocks,
                    });
                }
                // The value stays on the stack (the template DROPs it).
                stack.push(item);
            }
            OP_CHECKSIG => {
                let pk = stack.pop().ok_or(ScriptError::StackUnderflow)?;
                let sig_bytes = stack.pop().ok_or(ScriptError::StackUnderflow)?;
                let pk_arr: [u8; 33] = pk
                    .as_slice()
                    .try_into()
                    .map_err(|_| ScriptError::CheckSigFailed)?;
                let sig = decode_script_sig(&sig_bytes)
                    .ok_or(ScriptError::BadSignatureEncoding)?;
                if !verify_completed_adaptor_sig(&pk_arr, ctx.sighash_msg, &sig) {
                    return Err(ScriptError::CheckSigFailed);
                }
                stack.push(vec![0x01]);
            }
            other => return Err(ScriptError::UnsupportedOpcode(other)),
        }
    }

    if !exec_stack.is_empty() {
        return Err(ScriptError::UnbalancedConditional);
    }
    match stack.last() {
        None => Err(ScriptError::EmptyStack),
        Some(top) if cast_to_bool(top) => Ok(()),
        Some(_) => Err(ScriptError::ScriptFalse),
    }
}

// ---------------------------------------------------------------------------
// Swap-side state machine: offer -> locked -> claimed | refunded
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BtcLockState {
    Offered,
    Locked,
    Claimed,
    Refunded,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BtcLockError {
    InvalidLockBlocks,
    WrongState,
    Script(ScriptError),
    BadPreimage,
    HashlockMismatch,
    ExtractionFailed,
    ExtractedSecretMismatch,
    TimelockNotElapsed { required: u32, actual: u32 },
}

impl From<ScriptError> for BtcLockError {
    fn from(e: ScriptError) -> Self {
        BtcLockError::Script(e)
    }
}

/// The Bitcoin leg of one swap: an `XMRSwapSpec` (Stage A) plus its
/// lock script and lifecycle state. The Monero leg's transitions live
/// in the swap engine (later stages); this type owns only the BTC
/// lock's offer -> locked -> claimed | refunded progression and the
/// cryptographic checks that gate each transition.
#[derive(Clone, Debug)]
pub struct BtcSwapLock {
    pub spec: XMRSwapSpec,
    pub lock: BtcLockScript,
    pub state: BtcLockState,
    pub funding_height: Option<u32>,
    /// The adaptor secret recovered from the successful claim, if any.
    pub claimed_secret: Option<AdaptorSecret>,
}

impl BtcSwapLock {
    pub fn new(spec: XMRSwapSpec, lock: BtcLockScript) -> Self {
        BtcSwapLock {
            spec,
            lock,
            state: BtcLockState::Offered,
            funding_height: None,
            claimed_secret: None,
        }
    }

    /// Offered -> Locked, recording the funding transaction's height
    /// (the anchor for the relative refund timelock).
    pub fn mark_locked(&mut self, funding_height: u32) -> Result<(), BtcLockError> {
        if self.state != BtcLockState::Offered {
            return Err(BtcLockError::WrongState);
        }
        self.funding_height = Some(funding_height);
        self.state = BtcLockState::Locked;
        Ok(())
    }

    /// The first height at which the refund path opens, if funded.
    pub fn refund_available_at(&self) -> Option<u32> {
        self.funding_height.map(|h| h + self.lock.lock_blocks)
    }

    /// Locked -> Claimed. Runs the script checker over the claim
    /// witness; then, as a state-level defense-in-depth check, parses
    /// the revealed preimage and - when the caller supplies the adaptor
    /// pre-signature - extracts `t` from the witness's completed
    /// signature and requires all three views of the secret to agree:
    /// the preimage, sha256(preimage) vs the script's H_t, and the
    /// extracted secret vs the DLEQ-committed T_secp / T_ed in the spec.
    /// Returns the recovered adaptor secret (the Monero leg's key).
    pub fn claim(
        &mut self,
        witness: &[Vec<u8>],
        ctx: &ScriptContext,
        pre_sig: Option<&AdaptorPreSignature>,
    ) -> Result<AdaptorSecret, BtcLockError> {
        if self.state != BtcLockState::Locked {
            return Err(BtcLockError::WrongState);
        }
        verify_p2wsh_spend(&self.lock, witness, ctx)?;

        // Claim witness layout: [sig, t_preimage, selector, script].
        if witness.len() != 4 {
            return Err(BtcLockError::BadPreimage);
        }
        let preimage: [u8; 32] = witness[1]
            .as_slice()
            .try_into()
            .map_err(|_| BtcLockError::BadPreimage)?;
        let t = AdaptorSecret::from_be_bytes(&preimage).ok_or(BtcLockError::BadPreimage)?;
        if sha256(&preimage) != self.lock.t_hash {
            return Err(BtcLockError::HashlockMismatch);
        }
        if let Some(pre) = pre_sig {
            let completed = decode_script_sig(&witness[0])
                .ok_or(BtcLockError::BadPreimage)?;
            let extracted = adaptor_extract(
                pre,
                &completed,
                &self.lock.taker_pk,
                ctx.sighash_msg,
                &self.spec.t_secp_bytes,
                &self.spec.t_ed_bytes,
            )
            .ok_or(BtcLockError::ExtractionFailed)?;
            if extracted != t {
                return Err(BtcLockError::ExtractedSecretMismatch);
            }
        }
        self.state = BtcLockState::Claimed;
        self.claimed_secret = Some(t.clone());
        Ok(t)
    }

    /// Locked -> Refunded. The checker enforces the CSV timelock; the
    /// explicit age pre-check only exists to report it precisely.
    pub fn refund(
        &mut self,
        witness: &[Vec<u8>],
        ctx: &ScriptContext,
    ) -> Result<(), BtcLockError> {
        if self.state != BtcLockState::Locked {
            return Err(BtcLockError::WrongState);
        }
        if ctx.input_age_blocks < self.lock.lock_blocks {
            return Err(BtcLockError::TimelockNotElapsed {
                required: self.lock.lock_blocks,
                actual: ctx.input_age_blocks,
            });
        }
        verify_p2wsh_spend(&self.lock, witness, ctx)?;
        self.state = BtcLockState::Refunded;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------
#[cfg(test)]
mod tests {
    use super::*;
    use crate::secp256k1::mul_g;
    use crate::xmr_swap::{
        adaptor_complete, adaptor_pre_sign_with_nonce, AdaptorPreSignature, SwapShieldedAddress,
        U256,
    };
    use crate::xmr_swap_vectors as v;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }
    fn unhex32(s: &str) -> [u8; 32] {
        unhex(s).try_into().unwrap()
    }
    fn unhex33(s: &str) -> [u8; 33] {
        unhex(s).try_into().unwrap()
    }
    fn scalar_hex(s: &str) -> Scalar {
        Scalar::from_be_bytes_exact(&unhex32(s)).unwrap()
    }

    /// The Stage A adaptor secret from the DLEQ_V1 / ADAPTOR vector set.
    fn vector_t() -> AdaptorSecret {
        AdaptorSecret::from_be_bytes(&unhex32(v::DLEQ_V1_T)).unwrap()
    }
    fn vector_t_hash() -> [u8; 32] {
        sha256(&unhex32(v::DLEQ_V1_T))
    }
    fn taker_pk() -> [u8; 33] {
        unhex33(v::ADAPTOR_PUB)
    }
    fn maker_sk() -> Scalar {
        Scalar::from_u64(0xB7C10C6)
    }
    fn maker_pk() -> [u8; 33] {
        mul_g(maker_sk()).to_bytes()
    }
    fn vector_lock() -> BtcLockScript {
        BtcLockScript::new(vector_t_hash(), taker_pk(), maker_pk(), DEFAULT_REFUND_BLOCKS)
            .unwrap()
    }
    fn vector_pre_sig() -> AdaptorPreSignature {
        AdaptorPreSignature {
            r_point: unhex33(v::ADAPTOR_PRE_R),
            s_hat: scalar_hex(v::ADAPTOR_PRE_S_HAT),
        }
    }
    fn vector_completed_sig() -> SchnorrProof {
        SchnorrProof {
            r_point: unhex33(v::ADAPTOR_COMP_R),
            s: scalar_hex(v::ADAPTOR_COMP_S),
        }
    }
    fn vector_spec() -> XMRSwapSpec {
        XMRSwapSpec {
            swap_id: [0x42; 32],
            l2_asset_id: 1,
            l2_amount: 50_000_000,
            xmr_piconeros: 1_500_000_000_000,
            t_secp_bytes: unhex33(v::DLEQ_V1_T_SECP),
            t_ed_bytes: unhex32(v::DLEQ_V1_T_ED),
            maker_pk: maker_pk(),
            taker_address: SwapShieldedAddress {
                spend_pk: taker_pk(),
                pq_view_x25519_pk: [0x07; 32],
                pq_view_mlkem768_ek: vec![0x11; 8],
            },
            maker_refund_address: SwapShieldedAddress {
                spend_pk: maker_pk(),
                pq_view_x25519_pk: [0x09; 32],
                pq_view_mlkem768_ek: vec![0x22; 8],
            },
            refund_epoch: 1_900_000,
        }
    }
    fn ctx<'a>(msg: &'a [u8], age: u32) -> ScriptContext<'a> {
        ScriptContext {
            sighash_msg: msg,
            input_age_blocks: age,
            csv_enabled: true,
        }
    }

    #[test]
    fn test_btc_lock_script_template_and_program() {
        let lock = vector_lock();
        let script = lock.witness_script();

        // Hand-built expectation for the exact byte layout.
        let mut expected = vec![OP_IF, OP_SHA256, 0x20];
        expected.extend_from_slice(&vector_t_hash());
        expected.push(OP_EQUALVERIFY);
        expected.push(0x21);
        expected.extend_from_slice(&taker_pk());
        expected.push(OP_CHECKSIG);
        expected.push(OP_ELSE);
        expected.push(0x02);
        expected.extend_from_slice(&script_num_encode(DEFAULT_REFUND_BLOCKS as i64));
        expected.push(OP_CHECKSEQUENCEVERIFY);
        expected.push(OP_DROP);
        expected.push(0x21);
        expected.extend_from_slice(&maker_pk());
        expected.push(OP_CHECKSIG);
        expected.push(OP_ENDIF);
        assert_eq!(script, expected);
        assert_eq!(script_num_encode(144), vec![0x90, 0x00]);

        // P2WSH scriptPubKey = OP_0 <0x20> <sha256(script)>.
        let spk = lock.script_pubkey();
        assert_eq!(spk.len(), 34);
        assert_eq!(spk[0], OP_0);
        assert_eq!(spk[1], 32);
        assert_eq!(&spk[2..], &sha256(&script)[..]);
        assert_eq!(lock.program(), sha256(&script));

        // Lock-block bounds follow BIP68's 16-bit block count.
        assert!(BtcLockScript::new(vector_t_hash(), taker_pk(), maker_pk(), 0).is_err());
        assert!(BtcLockScript::new(vector_t_hash(), taker_pk(), maker_pk(), 65536).is_err());
        assert!(BtcLockScript::new(vector_t_hash(), taker_pk(), maker_pk(), 65535).is_ok());
    }

    #[test]
    fn test_btc_lock_claim_binds_stage_a_vector_secret() {
        // End-to-end binding: the SAME t as the Stage A DLEQ/adaptor
        // vectors opens this lock, three independent ways.
        let t = vector_t();
        let lock = vector_lock();
        let mut swap = BtcSwapLock::new(vector_spec(), lock.clone());
        swap.mark_locked(800_000).unwrap();

        // (1) Extraction from the Stage A vector pair recovers t, and
        // sha256 of it is exactly the hashlock embedded in the script.
        let extracted = adaptor_extract(
            &vector_pre_sig(),
            &vector_completed_sig(),
            &taker_pk(),
            &unhex(v::ADAPTOR_MSG),
            &unhex33(v::DLEQ_V1_T_SECP),
            &unhex32(v::DLEQ_V1_T_ED),
        )
        .unwrap();
        assert_eq!(extracted, t);
        assert_eq!(sha256(&extracted.to_be_bytes()), lock.t_hash);

        // (2)+(3) The claim witness - completed Stage A signature plus
        // the t preimage - satisfies the script, and the state machine
        // cross-checks the extraction against the revealed preimage.
        let msg = unhex(v::ADAPTOR_MSG);
        let witness = claim_witness(&lock, &vector_completed_sig(), &t);
        let recovered = swap
            .claim(&witness, &ctx(&msg, 3), Some(&vector_pre_sig()))
            .unwrap();
        assert_eq!(recovered, t);
        assert_eq!(swap.state, BtcLockState::Claimed);
        assert_eq!(swap.claimed_secret.as_ref(), Some(&t));

        // Terminal state: no second claim, no refund after claim.
        assert_eq!(
            swap.claim(&witness, &ctx(&msg, 3), None),
            Err(BtcLockError::WrongState)
        );
        let refund_sig = script_schnorr_sign(maker_sk(), &msg, Scalar::from_u64(99)).unwrap();
        assert_eq!(
            swap.refund(&refund_witness(&lock, &refund_sig), &ctx(&msg, 10_000)),
            Err(BtcLockError::WrongState)
        );
    }

    #[test]
    fn test_btc_lock_claim_wrong_secret_fails_hashlock() {
        let lock = vector_lock();
        let mut swap = BtcSwapLock::new(vector_spec(), lock.clone());
        swap.mark_locked(800_000).unwrap();
        let msg = unhex(v::ADAPTOR_MSG);

        // A different, well-formed adaptor secret: its sha256 does not
        // match H_t, so OP_EQUALVERIFY kills the claim at the script
        // level even though the signature is the genuine completed one.
        let wrong_t = AdaptorSecret::from_u256(U256::from_u64(0xDEAD_BEEF)).unwrap();
        assert_ne!(sha256(&wrong_t.to_be_bytes()), lock.t_hash);
        let witness = claim_witness(&lock, &vector_completed_sig(), &wrong_t);
        let res = swap.claim(&witness, &ctx(&msg, 3), None);
        assert_eq!(
            res,
            Err(BtcLockError::Script(ScriptError::EqualVerifyFailed))
        );
        assert_eq!(swap.state, BtcLockState::Locked);
        assert_eq!(swap.claimed_secret, None);
    }

    #[test]
    fn test_btc_lock_claim_wrong_key_signature_fails() {
        let lock = vector_lock();
        let mut swap = BtcSwapLock::new(vector_spec(), lock.clone());
        swap.mark_locked(800_000).unwrap();
        let msg = unhex(v::ADAPTOR_MSG);

        // Correct preimage, but the CHECKSIG signature was made by a
        // different key than the script's taker_pk.
        let impostor = script_schnorr_sign(
            Scalar::from_u64(0xBAD5EED),
            &msg,
            Scalar::from_u64(0xFEED),
        )
        .unwrap();
        let witness = claim_witness(&lock, &impostor, &vector_t());
        let res = swap.claim(&witness, &ctx(&msg, 3), None);
        assert_eq!(res, Err(BtcLockError::Script(ScriptError::CheckSigFailed)));
        assert_eq!(swap.state, BtcLockState::Locked);
    }

    #[test]
    fn test_btc_lock_refund_timelock_enforced() {
        let lock = vector_lock();
        let msg = b"refund-context".to_vec();
        let maker_sig =
            script_schnorr_sign(maker_sk(), &msg, Scalar::from_u64(0xA11CE)).unwrap();
        let witness = refund_witness(&lock, &maker_sig);

        // Before the delay: the state machine reports it, and the bare
        // checker independently fails OP_CSV.
        let mut early = BtcSwapLock::new(vector_spec(), lock.clone());
        early.mark_locked(800_000).unwrap();
        assert_eq!(early.refund_available_at(), Some(800_000 + 144));
        assert_eq!(
            early.refund(&witness, &ctx(&msg, 143)),
            Err(BtcLockError::TimelockNotElapsed {
                required: 144,
                actual: 143
            })
        );
        assert_eq!(
            verify_p2wsh_spend(&lock, &witness, &ctx(&msg, 143)),
            Err(ScriptError::CsvImmature {
                required: 144,
                actual: 143
            })
        );
        assert_eq!(early.state, BtcLockState::Locked);

        // CSV also fails when the BIP112 preconditions are absent.
        let mut no_csv_ctx = ctx(&msg, 10_000);
        no_csv_ctx.csv_enabled = false;
        assert_eq!(
            verify_p2wsh_spend(&lock, &witness, &no_csv_ctx),
            Err(ScriptError::CsvNotEnabled)
        );

        // At exactly lock_blocks of age the refund opens, and the
        // refund path ignores the claim branch entirely (no preimage).
        let mut swap = BtcSwapLock::new(vector_spec(), lock.clone());
        swap.mark_locked(800_000).unwrap();
        swap.refund(&witness, &ctx(&msg, 144)).unwrap();
        assert_eq!(swap.state, BtcLockState::Refunded);

        // No claim after refund.
        let claim = claim_witness(&lock, &vector_completed_sig(), &vector_t());
        assert_eq!(
            swap.claim(&claim, &ctx(&unhex(v::ADAPTOR_MSG), 200), None),
            Err(BtcLockError::WrongState)
        );
    }

    #[test]
    fn test_btc_lock_witness_script_mismatch_rejected() {
        // A spend built for a different lock (different refund delay,
        // hence a different witness script / program) must not verify
        // against this lock.
        let lock = vector_lock();
        let other = BtcLockScript::new(vector_t_hash(), taker_pk(), maker_pk(), 288).unwrap();
        let msg = unhex(v::ADAPTOR_MSG);
        let witness = claim_witness(&other, &vector_completed_sig(), &vector_t());
        assert_eq!(
            verify_p2wsh_spend(&lock, &witness, &ctx(&msg, 3)),
            Err(ScriptError::WitnessScriptMismatch)
        );
    }

    #[test]
    fn test_btc_lock_full_flow_with_claim_message() {
        // Fresh end-to-end flow at the protocol level: the taker
        // pre-signs the swap's own claim_message() (Stage A), completes
        // it with the vector t once the Monero leg locks, and claims.
        // The completed signature must equal what adaptor_complete
        // produces from the SAME pre-signature the maker extracts from.
        let spec = vector_spec();
        let lock = vector_lock();
        let mut swap = BtcSwapLock::new(spec.clone(), lock.clone());

        let taker_sk = scalar_hex(v::ADAPTOR_SK);
        let nonce = scalar_hex(v::ADAPTOR_K);
        let claim_msg = spec.claim_message();
        let pre = adaptor_pre_sign_with_nonce(
            taker_sk,
            &spec.t_secp_bytes,
            &claim_msg,
            nonce,
        )
        .unwrap();
        let completed = adaptor_complete(&pre, &vector_t(), &spec.t_secp_bytes).unwrap();
        assert!(verify_completed_adaptor_sig(
            &taker_pk(),
            &claim_msg,
            &completed
        ));

        swap.mark_locked(900_000).unwrap();
        let witness = claim_witness(&lock, &completed, &vector_t());
        let recovered = swap
            .claim(&witness, &ctx(&claim_msg, 6), Some(&pre))
            .unwrap();
        assert_eq!(recovered, vector_t());
        assert_eq!(swap.state, BtcLockState::Claimed);
    }
}
