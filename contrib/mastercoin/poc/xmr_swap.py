"""Trustless Cross-Curve XMR <-> Mastercoin L2 Atomic Swaps (Milestone 8).

Implements Phase A of cross-chain Monero (XMR) <-> Bitcoin/Omni/USDT/Smart Property swaps
with ZERO Monero multisig custody and ZERO L1 consensus changes on Bitcoin or Monero:

  1. Pure-Python Ed25519 twisted Edwards curve arithmetic (RFC 8032 basepoint B, prime
     order l = 2^252 + 27742317777372353535851937790883648493, 32-byte compressed encoding).
  2. Cross-Curve DLEQ Proof (secp256k1 <-> Ed25519, Gugger/COMIT 1-bit challenge protocol
     with zero modular-wrap across mismatched group orders, 64-round default / configurable):
     proves T_secp = t * G_secp and T_ed = t * G_ed share the exact same secret scalar t.
  3. secp256k1 Schnorr Adaptor Signatures (`adaptor_pre_sign`, `adaptor_pre_verify`,
     `adaptor_complete`, `adaptor_extract`).
  4. `XMRMastercoinSwapEngine`:
     - Maker locks a shielded Confidential Asset note (BTC/OMNI/USDT/Smart Property) on
       Mastercoin L2 behind an Adaptor Escrow bound to T_secp + refund timelock.
     - Taker verifies the Cross-Curve DLEQ proof and locks XMR on Monero L1 to T_ed.
     - When Maker claims XMR on Monero L1, revealing t allows Taker to complete the
       adaptor signature and claim a fresh Blinded Confidential Asset + 1,229-byte
       FIPS 203 ML-KEM-768/X25519 Hybrid PQ stealth note on Mastercoin L2.
     - If Taker never funds XMR before `refund_epoch`, Maker reclaims cleanly to a fresh
       Hybrid PQ stealth note.
"""

from __future__ import annotations

import hashlib
import os
import secrets
import struct
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from . import crypto
from .dex_relay import BlindedOutputSpecM2, derive_blinded_pq_output
from .v2 import (
    HybridPQEnvelope,
    HybridShieldedAddress,
    pedersen_commit_asset,
)

# ---------------------------------------------------------------------------
# RFC 8032 Ed25519 Curve Arithmetic (Extended Projective Coordinates X,Y,Z,T)
# ---------------------------------------------------------------------------
ED_P = (1 << 255) - 19
ED_L = (1 << 252) + 27742317777372353535851937790883648493
ED_D = (-121665 * pow(121666, ED_P - 2, ED_P)) % ED_P
ED_I = pow(2, (ED_P - 1) // 4, ED_P)

EdPoint = Tuple[int, int, int, int]  # (X, Y, Z, T) where x=X/Z, y=Y/Z, x*y=T/Z
ED_IDENTITY: EdPoint = (0, 1, 1, 0)


def _ed_recover_x(y: int, sign: int) -> Optional[int]:
    if y >= ED_P:
        return None
    y2 = (y * y) % ED_P
    u = (y2 - 1) % ED_P
    v = (ED_D * y2 + 1) % ED_P
    v_inv = pow(v, ED_P - 2, ED_P)
    x2 = (u * v_inv) % ED_P
    if x2 == 0:
        return 0 if sign == 0 else None
    x = pow(x2, (ED_P + 3) // 8, ED_P)
    if (x * x - x2) % ED_P != 0:
        x = (x * ED_I) % ED_P
    if (x * x - x2) % ED_P != 0:
        return None
    if (x & 1) != sign:
        x = ED_P - x
    return x


def _make_ed_basepoint() -> EdPoint:
    y = (4 * pow(5, ED_P - 2, ED_P)) % ED_P
    x = _ed_recover_x(y, 0)
    assert x is not None
    return (x, y, 1, (x * y) % ED_P)


ED_G: EdPoint = _make_ed_basepoint()


def ed_add(p: EdPoint, q: EdPoint) -> EdPoint:
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = ((y1 - x1) * (y2 - x2)) % ED_P
    b = ((y1 + x1) * (y2 + x2)) % ED_P
    c = (2 * ED_D * t1 * t2) % ED_P
    d = (2 * z1 * z2) % ED_P
    e = (b - a) % ED_P
    f = (d - c) % ED_P
    g = (d + c) % ED_P
    h = (b + a) % ED_P
    return ((e * f) % ED_P, (g * h) % ED_P, (f * g) % ED_P, (e * h) % ED_P)


def ed_double(p: EdPoint) -> EdPoint:
    return ed_add(p, p)


def _ed_scalar_mul_unreduced(k: int, p: EdPoint = ED_G) -> EdPoint:
    """Scalar multiplication without reducing k mod ED_L (used for exact subgroup checks)."""
    res = ED_IDENTITY
    cur = p
    while k > 0:
        if k & 1:
            res = ed_add(res, cur)
        cur = ed_double(cur)
        k >>= 1
    return res


def ed_scalar_mul(k: int, p: EdPoint = ED_G) -> EdPoint:
    k %= ED_L
    return _ed_scalar_mul_unreduced(k, p)


def ed_point_to_bytes(p: EdPoint) -> bytes:
    x, y, z, _ = p
    z_inv = pow(z, ED_P - 2, ED_P)
    ax = (x * z_inv) % ED_P
    ay = (y * z_inv) % ED_P
    enc = ay | ((ax & 1) << 255)
    return enc.to_bytes(32, "little")


def _ed_is_in_prime_subgroup(p: EdPoint) -> bool:
    """True iff `p` is a non-identity point in the prime-order-L subgroup:
    P != identity AND [ED_L]P == identity (unreduced).
    Rejects identity, pure torsion points (order 2/4/8), and all mixed-order points P_L + P_8."""
    if ed_equal(p, ED_IDENTITY):
        return False
    return ed_equal(_ed_scalar_mul_unreduced(ED_L, p), ED_IDENTITY)


def ed_bytes_to_point(b: bytes) -> EdPoint:
    if len(b) != 32:
        raise ValueError("Ed25519 point must be 32 bytes")
    enc = int.from_bytes(b, "little")
    sign = (enc >> 255) & 1
    y = enc & ((1 << 255) - 1)
    x = _ed_recover_x(y, sign)
    if x is None:
        raise ValueError("Invalid Ed25519 point encoding")
    pt = (x, y, 1, (x * y) % ED_P)
    # Issue #96 / F3: enforce strict prime-order-L subgroup membership
    # (rejects identity, pure torsion order 2/4/8, and mixed-order P_L + P_8).
    if not _ed_is_in_prime_subgroup(pt):
        raise ValueError("Ed25519 point not in prime-order subgroup (rejected)")
    return pt


def ed_equal(p: EdPoint, q: EdPoint) -> bool:
    return ed_point_to_bytes(p) == ed_point_to_bytes(q)


# Precomputed power-of-2 tables for fast Ed25519 basepoint mul.
# 253 entries: ED_L < 2**253, so a reduced scalar k % ED_L can have bit 252
# set; a 252-entry table made ed_mul_g raise IndexError for such scalars
# (e.g. k = ED_L - 1 or k = 2**252) — crash-on-edge-input fix, M8 audit F1.
_ED_G_POW2: List[EdPoint] = []
_cur_ed = ED_G
for _ in range(253):
    _ED_G_POW2.append(_cur_ed)
    _cur_ed = ed_double(_cur_ed)


def ed_mul_g(k: int) -> EdPoint:
    k %= ED_L
    res = ED_IDENTITY
    i = 0
    while k > 0:
        if k & 1:
            res = ed_add(res, _ED_G_POW2[i])
        k >>= 1
        i += 1
    return res


# ---------------------------------------------------------------------------
# Cross-Curve DLEQ Proof (secp256k1 <-> Ed25519, Zero Modular-Wrap Protocol)
# ---------------------------------------------------------------------------
ADAPTOR_SECRET_BITS = 192     # t in [1, 2^192) — 192-bit security, 58-bit statistical hiding
DLEQ_NONCE_LIMIT = 1 << 250   # k in [0, 2^250); k + t < 2^251 < ED_L < secp256k1.N (zero wrap!)
REQUIRED_DLEQ_ROUNDS = 128    # Fixed 128-bit non-interactive soundness (rejects prover-chosen rounds)
DEFAULT_DLEQ_ROUNDS = REQUIRED_DLEQ_ROUNDS
DLEQ_MAX_RESPONSE = DLEQ_NONCE_LIMIT + (1 << ADAPTOR_SECRET_BITS)


@dataclass(frozen=True)
class CrossCurveDLEQProof:
    """Proves T_secp = t*G_secp and T_ed = t*G_ed share the exact same secret t."""
    rounds: int
    r_secp: List[bytes]    # rounds x 33 bytes
    r_ed: List[bytes]      # rounds x 32 bytes
    responses: List[int]   # rounds x integer s_j in [0, 2^251)

    def challenge_bits(self, t_secp_bytes: bytes, t_ed_bytes: bytes, context: bytes) -> List[int]:
        # M8 audit F4: every field is length-prefixed (8-byte big-endian)
        # and the domain separator is bumped to v2, so no field boundary
        # is ambiguous (the v1 transcript concatenated the variable-length
        # context directly against the fixed-length points). The Rust port
        # implements this byte-for-byte identically.
        h = hashlib.sha256()

        def _upd(field: bytes) -> None:
            h.update(struct.pack(">Q", len(field)))
            h.update(field)

        _upd(b"Mastercoin:CrossCurveDLEQ:v2")
        _upd(context)
        _upd(t_secp_bytes)
        _upd(t_ed_bytes)
        for rs, re in zip(self.r_secp, self.r_ed):
            _upd(rs)
            _upd(re)
        digest = h.digest()
        # Expand via SHAKE256 if rounds > 256
        stream = hashlib.shake_256(digest).digest((self.rounds + 7) // 8)
        return [(stream[i >> 3] >> (i & 7)) & 1 for i in range(self.rounds)]


def generate_adaptor_secret() -> Tuple[int, bytes, bytes]:
    """Generate a cross-curve adaptor secret t in [1, 2^192) and its (T_secp, T_ed) pair."""
    enforce_test_only_environment()
    t = secrets.randbelow((1 << ADAPTOR_SECRET_BITS) - 1) + 1
    t_secp = crypto.point_to_bytes(crypto.mul_G(t))
    t_ed = ed_point_to_bytes(ed_mul_g(t))
    return t, t_secp, t_ed


def prove_cross_curve_dleq(
    t: int,
    context: bytes,
    rounds: int = DEFAULT_DLEQ_ROUNDS,
) -> Tuple[bytes, bytes, CrossCurveDLEQProof]:
    """Prove that T_secp = t*G_secp and T_ed = t*G_ed share the exact same secret scalar t."""
    enforce_test_only_environment()
    # M8 audit F5: context binding is mandatory — no empty default.
    if not context:
        raise ValueError("DLEQ context is mandatory and must be non-empty (M8 audit F5)")
    if rounds != REQUIRED_DLEQ_ROUNDS:
        raise ValueError(f"DLEQ rounds is fixed at {REQUIRED_DLEQ_ROUNDS} (prover-chosen rounds rejected)")
    if not (1 <= t < (1 << ADAPTOR_SECRET_BITS)):
        raise ValueError(f"Adaptor secret t must be in [1, 2^{ADAPTOR_SECRET_BITS})")
    t_secp_bytes = crypto.point_to_bytes(crypto.mul_G(t))
    t_ed_bytes = ed_point_to_bytes(ed_mul_g(t))

    nonces: List[int] = []
    r_secp: List[bytes] = []
    r_ed: List[bytes] = []
    for _ in range(rounds):
        k = secrets.randbelow(DLEQ_NONCE_LIMIT)
        nonces.append(k)
        r_secp.append(crypto.point_to_bytes(crypto.mul_G(k)))
        r_ed.append(ed_point_to_bytes(ed_mul_g(k)))

    shell = CrossCurveDLEQProof(rounds=rounds, r_secp=r_secp, r_ed=r_ed, responses=[])
    bits = shell.challenge_bits(t_secp_bytes, t_ed_bytes, context)
    responses = [nonces[i] if bits[i] == 0 else nonces[i] + t for i in range(rounds)]
    return t_secp_bytes, t_ed_bytes, CrossCurveDLEQProof(
        rounds=rounds, r_secp=r_secp, r_ed=r_ed, responses=responses
    )


def verify_cross_curve_dleq(
    t_secp_bytes: bytes,
    t_ed_bytes: bytes,
    proof: CrossCurveDLEQProof,
    context: bytes,
) -> bool:
    """Verify a secp256k1 <-> Ed25519 Cross-Curve DLEQ proof."""
    # M8 audit F5: an empty context never verifies.
    if not context:
        return False
    # Issue #96: fixed 128 rounds (reject prover-chosen rounds and DoS).
    if (
        proof.rounds != REQUIRED_DLEQ_ROUNDS
        or len(proof.r_secp) != REQUIRED_DLEQ_ROUNDS
        or len(proof.r_ed) != REQUIRED_DLEQ_ROUNDS
        or len(proof.responses) != REQUIRED_DLEQ_ROUNDS
    ):
        return False
    try:
        t_secp = crypto.bytes_to_point(t_secp_bytes)
        t_ed = ed_bytes_to_point(t_ed_bytes)
    except ValueError:
        return False
    if not crypto.is_on_curve(t_secp):
        return False

    bits = proof.challenge_bits(t_secp_bytes, t_ed_bytes, context)
    max_s = DLEQ_MAX_RESPONSE
    for i in range(REQUIRED_DLEQ_ROUNDS):
        s_i = proof.responses[i]
        if not (0 <= s_i < max_s):
            return False
        try:
            rs = crypto.bytes_to_point(proof.r_secp[i])
            re = ed_bytes_to_point(proof.r_ed[i])
        except ValueError:
            return False
        if not crypto.is_on_curve(rs):
            return False
        lhs_secp = crypto.mul_G(s_i)
        lhs_ed = ed_mul_g(s_i)
        if bits[i] == 0:
            if lhs_secp != rs or not ed_equal(lhs_ed, re):
                return False
        else:
            if lhs_secp != crypto.point_add(rs, t_secp):
                return False
            if not ed_equal(lhs_ed, ed_add(re, t_ed)):
                return False
    return True


# ---------------------------------------------------------------------------
# secp256k1 Schnorr Adaptor Signatures
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class AdaptorPreSignature:
    r_point: bytes    # 33-byte nonce commitment R = k*G
    s_hat: int        # pre-signature scalar k - e*sk (mod N)


def _adaptor_challenge(r_plus_t_bytes: bytes, pub_bytes: bytes, msg: bytes) -> int:
    return crypto.hash_scalar(b"Mastercoin:AdaptorSig:v1", msg, pub_bytes, r_plus_t_bytes)


def _adaptor_hedged_nonce(sk: int, t_secp_bytes: bytes, msg: bytes) -> int:
    """Hedged nonce derivation (M8 audit F7): the signing nonce is a hash
    of the secret key, the message/context and the adaptor point, mixed
    with fresh CSPRNG randomness. A healthy CSPRNG gives the old purely
    random behaviour; a broken/repeating CSPRNG can no longer force nonce
    reuse across different messages, and the secret key in the hash means
    repeated randomness under one message still separates by key."""
    randomness = secrets.token_bytes(32)
    return crypto.hash_scalar(
        b"Mastercoin:AdaptorNonce:v1",
        sk.to_bytes(32, "big"),
        msg,
        t_secp_bytes,
        randomness,
    )


def adaptor_pre_sign(sk: int, t_secp_bytes: bytes, msg: bytes) -> AdaptorPreSignature:
    """Create a Schnorr adaptor pre-signature locked to T_secp = t*G."""
    enforce_test_only_environment()
    # M8 audit F7: the secret key is range-checked at the API boundary.
    if not (1 <= sk < crypto.N):
        raise ValueError("secret key sk must be in [1, N) (M8 audit F7)")
    t_pt = crypto.bytes_to_point(t_secp_bytes)
    if not crypto.is_on_curve(t_pt):
        raise ValueError("adaptor point T_secp must be a valid non-infinity secp256k1 point")
    pub_bytes = crypto.point_to_bytes(crypto.mul_G(sk))
    k = _adaptor_hedged_nonce(sk, t_secp_bytes, msg)
    if not (1 <= k < crypto.N):
        raise ValueError("signing nonce k must be in [1, N)")
    r_pt = crypto.mul_G(k)
    r_plus_t = crypto.point_add(r_pt, t_pt)
    if not crypto.is_on_curve(r_pt) or not crypto.is_on_curve(r_plus_t):
        raise ValueError("adaptor nonce commitment R or R + T is point at infinity")
    e = _adaptor_challenge(crypto.point_to_bytes(r_plus_t), pub_bytes, msg)
    s_hat = (k - e * sk) % crypto.N
    return AdaptorPreSignature(r_point=crypto.point_to_bytes(r_pt), s_hat=s_hat)


def adaptor_pre_verify(
    pk_bytes: bytes,
    t_secp_bytes: bytes,
    msg: bytes,
    pre_sig: AdaptorPreSignature,
) -> bool:
    """Verify that `pre_sig` will become a valid Schnorr signature once shifted by secret t."""
    if not (0 <= pre_sig.s_hat < crypto.N):
        return False
    try:
        pub = crypto.bytes_to_point(pk_bytes)
        t_pt = crypto.bytes_to_point(t_secp_bytes)
        r_pt = crypto.bytes_to_point(pre_sig.r_point)
    except ValueError:
        return False
    if not (crypto.is_on_curve(pub) and crypto.is_on_curve(t_pt) and crypto.is_on_curve(r_pt)):
        return False
    r_plus_t = crypto.point_add(r_pt, t_pt)
    if not crypto.is_on_curve(r_plus_t):
        return False
    e = _adaptor_challenge(crypto.point_to_bytes(r_plus_t), pk_bytes, msg)
    lhs = crypto.point_add(crypto.mul_G(pre_sig.s_hat), crypto.scalar_mul(e, pub))
    return lhs == r_pt


def adaptor_complete(pre_sig: AdaptorPreSignature, t: int, t_secp_bytes: bytes) -> crypto.SchnorrProof:
    """Complete an adaptor pre-signature using secret t -> valid Schnorr signature."""
    enforce_test_only_environment()
    # M8 audit F6 + Issue #96: validate t in [1, 2^192) matching Rust AdaptorSecret
    # and reject point at infinity for R, T, and R + T.
    if not (1 <= t < (1 << ADAPTOR_SECRET_BITS)):
        raise ValueError(f"adaptor secret t must be in [1, 2^{ADAPTOR_SECRET_BITS}) (M8 audit F6)")
    if not (0 <= pre_sig.s_hat < crypto.N):
        raise ValueError("pre-signature s_hat must be in [0, N)")
    r_pt = crypto.bytes_to_point(pre_sig.r_point)
    t_pt = crypto.bytes_to_point(t_secp_bytes)
    if not (crypto.is_on_curve(r_pt) and crypto.is_on_curve(t_pt)):
        raise ValueError("adaptor completion points R and T_secp must be on curve (non-infinity)")
    if crypto.point_to_bytes(crypto.mul_G(t)) != t_secp_bytes:
        raise ValueError("adaptor secret t does not match T_secp (M8 audit F6)")
    r_final = crypto.point_add(r_pt, t_pt)
    if not crypto.is_on_curve(r_final):
        raise ValueError("completed signature R_final is point at infinity")
    s_final = (pre_sig.s_hat + t) % crypto.N
    return crypto.SchnorrProof(r_point=crypto.point_to_bytes(r_final), s=s_final)


def verify_completed_adaptor_sig(pk_bytes: bytes, msg: bytes, sig: crypto.SchnorrProof) -> bool:
    """Verify a completed adaptor Schnorr signature."""
    if not (0 <= sig.s < crypto.N):
        return False
    try:
        pub = crypto.bytes_to_point(pk_bytes)
        r_pt = crypto.bytes_to_point(sig.r_point)
    except ValueError:
        return False
    if not (crypto.is_on_curve(pub) and crypto.is_on_curve(r_pt)):
        return False
    e = _adaptor_challenge(sig.r_point, pk_bytes, msg)
    lhs = crypto.point_add(crypto.mul_G(sig.s), crypto.scalar_mul(e, pub))
    return lhs == r_pt


def adaptor_extract(
    pre_sig: AdaptorPreSignature,
    completed_sig: crypto.SchnorrProof,
    pk_bytes: bytes,
    msg: bytes,
    t_secp_bytes: bytes,
    t_ed_bytes: bytes,
) -> int:
    """Extract signed cross-curve adaptor scalar Delta from `(pre_sig, completed_sig)`.

    Handles BOTH positive Delta in [1, 2^250 + 2^192) (honest secrets live in [1, 2^192))
    AND negative Delta = -u with u = N_secp - t_secp in [1, 2^250 + 2^192) (which a
    malicious prover can prove under 1-bit cross-curve DLEQ), mapping negative Delta
    to Ed25519 scalar L_ed - u (which Python's `(-u) % ED_L` yields directly) and
    validating against BOTH committed curve points (T_secp and T_ed).
    """
    if not verify_completed_adaptor_sig(pk_bytes, msg, completed_sig):
        raise ValueError("completed adaptor signature does not verify (M8 audit F2)")
    if not adaptor_pre_verify(pk_bytes, t_secp_bytes, msg, pre_sig):
        raise ValueError("adaptor pre-signature does not verify (M8 audit F2)")
    t_pt = crypto.bytes_to_point(t_secp_bytes)
    r_pt = crypto.bytes_to_point(pre_sig.r_point)
    if not (crypto.is_on_curve(t_pt) and crypto.is_on_curve(r_pt)):
        raise ValueError("adaptor points must be on curve")
    if crypto.point_to_bytes(crypto.point_add(r_pt, t_pt)) != completed_sig.r_point:
        raise ValueError("completed signature r_point does not match R + T_secp")
    # Also ensure T_ed is in the prime-order Ed25519 subgroup.
    ed_bytes_to_point(t_ed_bytes)

    t_secp = (completed_sig.s - pre_sig.s_hat) % crypto.N
    if 1 <= t_secp < DLEQ_MAX_RESPONSE:
        delta = t_secp
    elif 1 <= (crypto.N - t_secp) < DLEQ_MAX_RESPONSE:
        delta = -(crypto.N - t_secp)
    else:
        raise ValueError("extracted adaptor secret out of DLEQ-sound signed range")
    if crypto.point_to_bytes(crypto.mul_G(delta)) != t_secp_bytes:
        raise ValueError("extracted secret does not match T_secp (M8 audit F2)")
    if ed_point_to_bytes(ed_mul_g(delta)) != t_ed_bytes:
        raise ValueError("extracted secret does not match T_ed (M8 audit F2)")
    return delta


# ---------------------------------------------------------------------------
# Trustless XMR <-> Mastercoin L2 Atomic Swap Escrow Engine
# ---------------------------------------------------------------------------
def _lp_bytes(field: bytes) -> bytes:
    return struct.pack(">Q", len(field)) + field


def _encode_hybrid_address(addr: HybridShieldedAddress) -> bytes:
    return (
        _lp_bytes(addr.spend_pk)
        + _lp_bytes(addr.pq_view_pk.x25519_pk)
        + _lp_bytes(addr.pq_view_pk.mlkem768_ek)
    )


@dataclass(frozen=True)
class XMRSwapSpec:
    swap_id: bytes              # 32 bytes
    l2_asset_id: int            # Omni/L2 property ID (e.g. 1=OMNI, 31=USDT, or BTC-pegged asset)
    l2_amount: int              # Locked L2 amount (base units)
    xmr_piconeros: int          # Agreed Monero L1 amount (1 XMR = 10^12 piconeros)
    t_secp_bytes: bytes         # 33-byte secp256k1 adaptor point T = t*G_secp
    t_ed_bytes: bytes           # 32-byte Ed25519 adaptor point T' = t*G_ed
    maker_pk: bytes             # 33-byte Maker secp256k1 pubkey
    taker_address: HybridShieldedAddress
    maker_refund_address: HybridShieldedAddress
    refund_epoch: int

    def __post_init__(self) -> None:
        if len(self.swap_id) != 32:
            raise ValueError("swap_id must be exactly 32 bytes")

    def claim_message(self) -> bytes:
        """Authenticated claim signing context (v2, length-prefixed): binds full
        taker_address (spend_pk + x25519_pk + mlkem768_ek) and maker_refund_address."""
        return (
            _lp_bytes(b"Mastercoin:XMRSwapClaim:v2")
            + _lp_bytes(self.swap_id)
            + _lp_bytes(
                struct.pack(
                    ">IQQQ",
                    self.l2_asset_id,
                    self.l2_amount,
                    self.xmr_piconeros,
                    self.refund_epoch,
                )
            )
            + _lp_bytes(self.t_secp_bytes)
            + _lp_bytes(self.t_ed_bytes)
            + _lp_bytes(self.maker_pk)
            + _encode_hybrid_address(self.taker_address)
            + _encode_hybrid_address(self.maker_refund_address)
        )

    def refund_message(self) -> bytes:
        """Authenticated refund signing context (v2, length-prefixed): binds swap_id,
        amounts, refund_epoch, maker_pk, maker_refund_address, and taker_address."""
        return (
            _lp_bytes(b"Mastercoin:XMRSwapRefund:v2")
            + _lp_bytes(self.swap_id)
            + _lp_bytes(
                struct.pack(
                    ">IQQQ",
                    self.l2_asset_id,
                    self.l2_amount,
                    self.xmr_piconeros,
                    self.refund_epoch,
                )
            )
            + _lp_bytes(self.maker_pk)
            + _encode_hybrid_address(self.maker_refund_address)
            + _encode_hybrid_address(self.taker_address)
        )


@dataclass
class XMRSwapEscrow:
    spec: XMRSwapSpec
    dleq_proof: CrossCurveDLEQProof
    pre_sig: AdaptorPreSignature
    escrow_commitment: bytes
    claimed: bool = False
    refunded: bool = False


@dataclass
class SwapSettlementNote:
    role: str                   # "taker_claim" | "maker_refund"
    commitment: bytes
    note_pk: bytes
    envelope: HybridPQEnvelope
    out_spec: BlindedOutputSpecM2


class SwapAlreadySettledError(ValueError):
    """Raised when a claim or refund is attempted on an already-settled swap
    (M8 audit F9: settlement by claim OR refund voids the other path)."""


# ---------------------------------------------------------------------------
# M8 audit F11 — Python layer is reference/test-only, enforced at runtime.
# This implementation is NOT constant-time and cannot zeroize secrets
# (see doc/mastercoin/M8-SECURITY-AUDIT.md section 5), so it must never
# handle live secrets. The guard below is the enforcement point: the swap
# engine refuses to construct or lock an escrow when the environment
# indicates live/mainnet use. It does NOT (and cannot) stop a caller from
# invoking the standalone cryptographic functions directly — those remain
# reference implementations; production secrets belong to the Rust port.
# ---------------------------------------------------------------------------
_LIVE_ENV_VALUES = frozenset({"live", "mainnet", "production", "prod", "stagenet", "signet"})
_TRUTHY_ENV_VALUES = frozenset({"1", "true", "yes", "on"})


def enforce_test_only_environment() -> None:
    """Raise RuntimeError if the environment indicates live/mainnet/stagenet/signet use."""
    env = os.environ.get("MASTERCOIN_POC_ENV", "test").strip().lower()
    allow_live = os.environ.get("MASTERCOIN_ALLOW_LIVE_SECRETS", "").strip().lower()
    if env in _LIVE_ENV_VALUES or allow_live in _TRUTHY_ENV_VALUES:
        raise RuntimeError(
            "Python PoC swap engine is reference/test-only and refuses to run "
            "with live/mainnet/stagenet/signet secrets (M8 audit F11); use the Rust port "
            "(contrib/mastercoin/poc-rs) for production."
        )


class XMRMastercoinSwapEngine:
    """Manages trustless cross-curve XMR (L1) <-> Mastercoin L2 adaptor-signature escrows."""

    def __init__(self, initial_epoch: int = 1) -> None:
        enforce_test_only_environment()  # M8 audit F11
        self.current_epoch = initial_epoch
        self.swaps: Dict[bytes, XMRSwapEscrow] = {}

    @staticmethod
    def _require_unsettled(escrow: XMRSwapEscrow) -> None:
        # M8 audit F9: once settled by claim OR refund, the other path is void.
        if escrow.claimed or escrow.refunded:
            raise SwapAlreadySettledError("swap already settled")

    def advance_epoch(self, delta: int = 1) -> int:
        self.current_epoch += delta
        return self.current_epoch

    def lock_l2_escrow(
        self,
        spec: XMRSwapSpec,
        dleq_proof: CrossCurveDLEQProof,
        pre_sig: AdaptorPreSignature,
    ) -> XMRSwapEscrow:
        """Verify Cross-Curve DLEQ + Adaptor Pre-Signature and lock Maker's L2 funds."""
        enforce_test_only_environment()  # M8 audit F11
        if spec.swap_id in self.swaps:
            raise ValueError("swap_id already exists")
        if spec.l2_amount <= 0 or spec.xmr_piconeros <= 0:
            raise ValueError("swap amounts must be positive")
        # M8 audit F8: an escrow whose refund epoch is not in the future is
        # instantly refundable — never lock it.
        if spec.refund_epoch <= self.current_epoch:
            raise ValueError(
                f"refund_epoch ({spec.refund_epoch}) must be after current epoch "
                f"({self.current_epoch}) at lock time (M8 audit F8)"
            )
        if not verify_cross_curve_dleq(spec.t_secp_bytes, spec.t_ed_bytes, dleq_proof, spec.swap_id):
            raise PermissionError("Invalid secp256k1 <-> Ed25519 Cross-Curve DLEQ proof")
        if not adaptor_pre_verify(spec.maker_pk, spec.t_secp_bytes, spec.claim_message(), pre_sig):
            raise PermissionError("Invalid secp256k1 adaptor pre-signature")

        blinding = crypto.random_scalar()
        c_escrow = pedersen_commit_asset(spec.l2_amount, blinding, spec.l2_asset_id)
        escrow = XMRSwapEscrow(
            spec=spec,
            dleq_proof=dleq_proof,
            pre_sig=pre_sig,
            escrow_commitment=crypto.point_to_bytes(c_escrow),
        )
        self.swaps[spec.swap_id] = escrow
        return escrow

    def claim_l2_with_adaptor(
        self,
        swap_id: bytes,
        completed_sig: crypto.SchnorrProof,
    ) -> Tuple[int, SwapSettlementNote]:
        """Taker submits the completed adaptor signature (after Maker reveals t on Monero L1)
        to atomically mint a Blinded Confidential Asset + Hybrid PQ note on Mastercoin L2."""
        escrow = self.swaps.get(swap_id)
        if escrow is None:
            raise KeyError("unknown swap_id")
        self._require_unsettled(escrow)  # M8 audit F9
        if not verify_completed_adaptor_sig(escrow.spec.maker_pk, escrow.spec.claim_message(), completed_sig):
            raise PermissionError("Invalid completed adaptor signature")

        # Extract secret t and verify it matches BOTH T_secp AND T_ed (cross-curve atomicity!)
        t_extracted = adaptor_extract(
            escrow.pre_sig,
            completed_sig,
            escrow.spec.maker_pk,
            escrow.spec.claim_message(),
            escrow.spec.t_secp_bytes,
            escrow.spec.t_ed_bytes,
        )
        if (
            crypto.point_to_bytes(crypto.mul_G(t_extracted)) != escrow.spec.t_secp_bytes
            or ed_point_to_bytes(ed_mul_g(t_extracted)) != escrow.spec.t_ed_bytes
        ):
            raise PermissionError("Completed signature does not match committed cross-curve adaptor point")

        escrow.claimed = True
        c_pt, p_pt, out_spec = derive_blinded_pq_output(
            escrow.spec.taker_address,
            escrow.spec.l2_amount,
            escrow.spec.l2_asset_id,
            b"xmr-swap:claim",
        )
        note = SwapSettlementNote(
            role="taker_claim",
            commitment=crypto.point_to_bytes(c_pt),
            note_pk=crypto.point_to_bytes(p_pt),
            envelope=out_spec.envelope,
            out_spec=out_spec,
        )
        return t_extracted, note

    def refund_maker_after_timeout(
        self,
        swap_id: bytes,
        maker_refund_sig: crypto.SchnorrProof,
    ) -> SwapSettlementNote:
        """Maker reclaims locked L2 funds into a fresh Hybrid PQ note if swap times out."""
        escrow = self.swaps.get(swap_id)
        if escrow is None:
            raise KeyError("unknown swap_id")
        self._require_unsettled(escrow)  # M8 audit F9
        if self.current_epoch < escrow.spec.refund_epoch:
            raise PermissionError(
                f"Refund locked until epoch {escrow.spec.refund_epoch} (current={self.current_epoch})"
            )
        ctx = escrow.spec.refund_message()
        if not crypto.verify_schnorr(crypto.bytes_to_point(escrow.spec.maker_pk), maker_refund_sig, ctx):
            raise PermissionError("Invalid maker refund signature")

        escrow.refunded = True
        c_pt, p_pt, out_spec = derive_blinded_pq_output(
            escrow.spec.maker_refund_address,
            escrow.spec.l2_amount,
            escrow.spec.l2_asset_id,
            b"xmr-swap:refund",
        )
        return SwapSettlementNote(
            role="maker_refund",
            commitment=crypto.point_to_bytes(c_pt),
            note_pk=crypto.point_to_bytes(p_pt),
            envelope=out_spec.envelope,
            out_spec=out_spec,
        )
