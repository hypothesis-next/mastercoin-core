"""Cryptographic primitives for the Mastercoin Shielded Layer PoC.

PROTOTYPE / UNREVIEWED CRYPTOGRAPHY — NOT FOR MAINNET USE.
This module implements a real, zero-trusted-setup shielded note pool statement
over secp256k1 using:
  - Pedersen value commitments: C = v*H + r*G
  - Bit-decomposition AOS 1-of-2 ring range proofs (40-bit, v in [0, 2^40 - 1])
  - 1-of-N linkable ring proof (AOS / LSAG style) simultaneously proving:
      1. Membership of a spent note (C_k, P_k) in the public note list
      2. Re-randomization of its value commitment: C_in' - C_k = delta*G
      3. Spend authorization: P_k = sk_k*G
      4. Deterministic nullifier (key image): I = sk_k * H_p(P_k)
  - Value conservation Schnorr proof: C_in' - (sum(C_out) + v_exit*H) = dr*G
  - Stealth one-time note keys + ChaCha20-Poly1305 encrypted note envelopes
    with incoming auditor view-key support (decrypt without spend key).

Tradeoff vs. Groth16 / Halo2 SNARK:
  - No trusted setup trapdoor (unlike a toy Groth16 with a public CRS seed).
  - Proof size and verify time scale O(N) with anonymity set size N rather than
    O(1) / O(log N). This is explicitly measured in the PoC report.
"""

from __future__ import annotations

import hashlib
import os
import struct
from dataclasses import dataclass
from typing import List, Optional, Sequence, Tuple

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

# ---------------------------------------------------------------------------
# secp256k1 curve parameters
# ---------------------------------------------------------------------------
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8

# Range proof bit width: 40 bits covers up to 1,099,511,627,775 base units
# (~10,995.11627775 divisible tokens at 8 decimals).
RANGE_BITS = 40

Point = Optional[Tuple[int, int]]  # None represents point at infinity
JacPoint = Tuple[int, int, int]    # (X, Y, Z) Jacobian coordinates; Z == 0 is infinity


# ---------------------------------------------------------------------------
# Fast Jacobian secp256k1 arithmetic
# ---------------------------------------------------------------------------
def _jac_double(pt: JacPoint) -> JacPoint:
    x1, y1, z1 = pt
    if z1 == 0 or y1 == 0:
        return (0, 1, 0)
    y1_sq = (y1 * y1) % P
    s = (4 * x1 * y1_sq) % P
    m = (3 * x1 * x1) % P  # a = 0 for secp256k1
    x3 = (m * m - 2 * s) % P
    y3 = (m * (s - x3) - 8 * y1_sq * y1_sq) % P
    z3 = (2 * y1 * z1) % P
    return (x3, y3, z3)


def _jac_add(p1: JacPoint, p2: JacPoint) -> JacPoint:
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    if z1 == 0:
        return p2
    if z2 == 0:
        return p1
    z1_sq = (z1 * z1) % P
    z2_sq = (z2 * z2) % P
    u1 = (x1 * z2_sq) % P
    u2 = (x2 * z1_sq) % P
    s1 = (y1 * z2_sq * z2) % P
    s2 = (y2 * z1_sq * z1) % P
    if u1 == u2:
        if s1 != s2:
            return (0, 1, 0)
        return _jac_double(p1)
    h = (u2 - u1) % P
    r = (s2 - s1) % P
    h_sq = (h * h) % P
    h_cu = (h * h_sq) % P
    u1_h_sq = (u1 * h_sq) % P
    x3 = (r * r - h_cu - 2 * u1_h_sq) % P
    y3 = (r * (u1_h_sq - x3) - s1 * h_cu) % P
    z3 = (h * z1 * z2) % P
    return (x3, y3, z3)


def _to_jac(pt: Point) -> JacPoint:
    if pt is None:
        return (0, 1, 0)
    return (pt[0], pt[1], 1)


def _from_jac(pt: JacPoint) -> Point:
    x, y, z = pt
    if z == 0:
        return None
    z_inv = pow(z, P - 2, P)
    z_inv2 = (z_inv * z_inv) % P
    z_inv3 = (z_inv2 * z_inv) % P
    return ((x * z_inv2) % P, (y * z_inv3) % P)


def point_add(p1: Point, p2: Point) -> Point:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    return _from_jac(_jac_add(_to_jac(p1), _to_jac(p2)))


def point_neg(pt: Point) -> Point:
    if pt is None:
        return None
    return (pt[0], (-pt[1]) % P)


def point_sub(p1: Point, p2: Point) -> Point:
    return point_add(p1, point_neg(p2))


def scalar_mul(k: int, pt: Point) -> Point:
    k %= N
    if k == 0 or pt is None:
        return None
    res: JacPoint = (0, 1, 0)
    addend: JacPoint = _to_jac(pt)
    while k:
        if k & 1:
            res = _jac_add(res, addend)
        addend = _jac_double(addend)
        k >>= 1
    return _from_jac(res)


def is_on_curve(pt: Point) -> bool:
    if pt is None:
        return False
    x, y = pt
    if not (0 <= x < P and 0 <= y < P):
        return False
    return (y * y - (x * x * x + 7)) % P == 0


def point_to_bytes(pt: Point) -> bytes:
    """Compressed SEC1 encoding (33 bytes)."""
    if pt is None:
        return b"\x00" * 33
    x, y = pt
    prefix = b"\x02" if (y & 1) == 0 else b"\x03"
    return prefix + x.to_bytes(32, "big")


def bytes_to_point(data: bytes) -> Point:
    if len(data) != 33:
        raise ValueError("Compressed point must be 33 bytes")
    if data == b"\x00" * 33:
        return None
    prefix = data[0]
    if prefix not in (2, 3):
        raise ValueError("Invalid compressed point prefix")
    x = int.from_bytes(data[1:], "big")
    if x >= P:
        raise ValueError("Point x coordinate out of range")
    y_sq = (pow(x, 3, P) + 7) % P
    y = pow(y_sq, (P + 1) // 4, P)
    if (y * y) % P != y_sq:
        raise ValueError("Point is not on secp256k1")
    if (y & 1) != (prefix & 1):
        y = P - y
    return (x, y)


def hash_scalar(domain: bytes, *parts: bytes) -> int:
    h = hashlib.sha256()
    h.update(domain)
    for part in parts:
        h.update(struct.pack(">I", len(part)))
        h.update(part)
    val = int.from_bytes(h.digest(), "big") % N
    return val if val != 0 else 1


def hash_to_curve(domain: bytes, data: bytes) -> Tuple[int, int]:
    """Deterministic try-and-increment hash-to-curve (nothing-up-my-sleeve)."""
    counter = 0
    while True:
        digest = hashlib.sha256(domain + data + struct.pack(">I", counter)).digest()
        x = int.from_bytes(digest, "big")
        if x < P:
            y_sq = (pow(x, 3, P) + 7) % P
            y = pow(y_sq, (P + 1) // 4, P)
            if (y * y) % P == y_sq:
                if y & 1:
                    y = P - y
                return (x, y)
        counter += 1


G: Tuple[int, int] = (GX, GY)
H: Tuple[int, int] = hash_to_curve(b"Mastercoin:Pedersen:H:v1", b"secp256k1")

# Precompute 2^i * G and 2^i * H tables for faster Pedersen commitments
_G_POW2: List[JacPoint] = []
_H_POW2: List[JacPoint] = []
_cur_g = _to_jac(G)
_cur_h = _to_jac(H)
for _ in range(256):
    _G_POW2.append(_cur_g)
    _H_POW2.append(_cur_h)
    _cur_g = _jac_double(_cur_g)
    _cur_h = _jac_double(_cur_h)


def mul_G(k: int) -> Point:
    k %= N
    if k == 0:
        return None
    res: JacPoint = (0, 1, 0)
    i = 0
    while k:
        if k & 1:
            res = _jac_add(res, _G_POW2[i])
        k >>= 1
        i += 1
    return _from_jac(res)


def mul_H(k: int) -> Point:
    k %= N
    if k == 0:
        return None
    res: JacPoint = (0, 1, 0)
    i = 0
    while k:
        if k & 1:
            res = _jac_add(res, _H_POW2[i])
        k >>= 1
        i += 1
    return _from_jac(res)


def random_scalar() -> int:
    while True:
        s = int.from_bytes(os.urandom(32), "big") % N
        if s != 0:
            return s


def hash_point_for_nullifier(pub: Point) -> Tuple[int, int]:
    return hash_to_curve(b"Mastercoin:Nullifier:Hp:v1", point_to_bytes(pub))


def compute_nullifier(note_sk: int, note_pk: Point) -> Point:
    """Deterministic key-image nullifier I = sk * H_p(P)."""
    return scalar_mul(note_sk, hash_point_for_nullifier(note_pk))


# ---------------------------------------------------------------------------
# Pedersen Commitments
# ---------------------------------------------------------------------------
def pedersen_commit(value: int, blinding: int) -> Point:
    if value < 0:
        raise ValueError("Commitment value must be non-negative")
    return point_add(mul_H(value), mul_G(blinding))


# ---------------------------------------------------------------------------
# Bit-Decomposition Range Proof (AOS 1-of-2 ring per bit)
# ---------------------------------------------------------------------------
@dataclass
class BitProof:
    c_bit: bytes  # 33-byte commitment C_i = b_i*H + r_i*G
    c0: int       # AOS ring starting challenge for branch b_i = 0
    s0: int       # response for branch b_i = 0
    s1: int       # response for branch b_i = 1


@dataclass
class RangeProof:
    bits: List[BitProof]

    def serialize(self) -> bytes:
        out = bytearray(struct.pack(">H", len(self.bits)))
        for b in self.bits:
            out.extend(b.c_bit)
            out.extend(b.c0.to_bytes(32, "big"))
            out.extend(b.s0.to_bytes(32, "big"))
            out.extend(b.s1.to_bytes(32, "big"))
        return bytes(out)

    @classmethod
    def deserialize(cls, data: bytes) -> "RangeProof":
        (count,) = struct.unpack(">H", data[:2])
        offset = 2
        bits: List[BitProof] = []
        for _ in range(count):
            c_bit = data[offset : offset + 33]
            c0 = int.from_bytes(data[offset + 33 : offset + 65], "big")
            s0 = int.from_bytes(data[offset + 65 : offset + 97], "big")
            s1 = int.from_bytes(data[offset + 97 : offset + 129], "big")
            bits.append(BitProof(c_bit=c_bit, c0=c0, s0=s0, s1=s1))
            offset += 129
        return cls(bits=bits)


def prove_range(value: int, blinding: int, context: bytes, num_bits: int = RANGE_BITS) -> RangeProof:
    """Prove 0 <= value < 2^num_bits for commitment C = value*H + blinding*G."""
    if value < 0 or value >= (1 << num_bits):
        raise ValueError(f"Value {value} out of range [0, 2^{num_bits})")

    r_bits = [random_scalar() for _ in range(num_bits - 1)]
    weighted_sum = sum(((1 << i) * r_bits[i]) % N for i in range(num_bits - 1)) % N
    inv_top = pow(1 << (num_bits - 1), N - 2, N)
    r_last = ((blinding - weighted_sum) * inv_top) % N
    r_bits.append(r_last)

    bit_proofs: List[BitProof] = []
    for i in range(num_bits):
        b_i = (value >> i) & 1
        r_i = r_bits[i]
        c_i = pedersen_commit(b_i, r_i)
        c_i_bytes = point_to_bytes(c_i)
        c_i_minus_h = point_sub(c_i, H)
        idx_bytes = struct.pack(">H", i)

        if b_i == 0:
            # Real branch 0 (C_i = r_i * G), simulated branch 1 (C_i - H)
            k0 = random_scalar()
            a0 = mul_G(k0)
            c1 = hash_scalar(b"Mastercoin:RangeBit0:v1", context, idx_bytes, c_i_bytes, point_to_bytes(a0))
            s1 = random_scalar()
            a1 = point_add(mul_G(s1), scalar_mul(c1, c_i_minus_h))
            c0 = hash_scalar(b"Mastercoin:RangeBit1:v1", context, idx_bytes, c_i_bytes, point_to_bytes(a1))
            s0 = (k0 - c0 * r_i) % N
        else:
            # Real branch 1 (C_i - H = r_i * G), simulated branch 0 (C_i)
            k1 = random_scalar()
            a1 = mul_G(k1)
            c0 = hash_scalar(b"Mastercoin:RangeBit1:v1", context, idx_bytes, c_i_bytes, point_to_bytes(a1))
            s0 = random_scalar()
            a0 = point_add(mul_G(s0), scalar_mul(c0, c_i))
            c1 = hash_scalar(b"Mastercoin:RangeBit0:v1", context, idx_bytes, c_i_bytes, point_to_bytes(a0))
            s1 = (k1 - c1 * r_i) % N

        bit_proofs.append(BitProof(c_bit=c_i_bytes, c0=c0, s0=s0, s1=s1))

    return RangeProof(bits=bit_proofs)


def verify_range(commitment: Point, proof: RangeProof, context: bytes, num_bits: int = RANGE_BITS) -> bool:
    if len(proof.bits) != num_bits or not is_on_curve(commitment):
        return False

    acc: JacPoint = (0, 1, 0)
    for i, bp in enumerate(proof.bits):
        if not (0 < bp.c0 < N and 0 <= bp.s0 < N and 0 <= bp.s1 < N):
            return False
        try:
            c_i = bytes_to_point(bp.c_bit)
        except ValueError:
            return False
        if not is_on_curve(c_i):
            return False
        c_i_minus_h = point_sub(c_i, H)
        idx_bytes = struct.pack(">H", i)

        a0 = point_add(mul_G(bp.s0), scalar_mul(bp.c0, c_i))
        c1 = hash_scalar(b"Mastercoin:RangeBit0:v1", context, idx_bytes, bp.c_bit, point_to_bytes(a0))
        a1 = point_add(mul_G(bp.s1), scalar_mul(c1, c_i_minus_h))
        c0_check = hash_scalar(b"Mastercoin:RangeBit1:v1", context, idx_bytes, bp.c_bit, point_to_bytes(a1))
        if c0_check != bp.c0:
            return False

        # Accumulate 2^i * C_i
        scaled = scalar_mul(1 << i, c_i)
        acc = _jac_add(acc, _to_jac(scaled))

    return _from_jac(acc) == commitment


# ---------------------------------------------------------------------------
# 1-of-N Linkable Ring Proof (Membership + Re-randomized Value + Nullifier)
# ---------------------------------------------------------------------------
@dataclass
class RingProof:
    c0: int
    responses: List[Tuple[int, int]]  # (s_delta_i, s_sk_i) for i in 0..N-1

    def serialize(self) -> bytes:
        out = bytearray(struct.pack(">I", len(self.responses)))
        out.extend(self.c0.to_bytes(32, "big"))
        for s_d, s_k in self.responses:
            out.extend(s_d.to_bytes(32, "big"))
            out.extend(s_k.to_bytes(32, "big"))
        return bytes(out)


def prove_ring_spend(
    ring: Sequence[Tuple[Point, Point]],  # [(C_i, P_i), ...]
    secret_index: int,
    delta: int,          # C_in_blinded - C_k = delta * G
    note_sk: int,        # P_k = note_sk * G, I = note_sk * H_p(P_k)
    c_in_blinded: Point,
    nullifier: Point,
    message: bytes,
) -> RingProof:
    n_ring = len(ring)
    if n_ring == 0 or not (0 <= secret_index < n_ring):
        raise ValueError("Invalid ring or secret index")

    delta %= N
    note_sk %= N

    # Verify witness consistency before proving
    c_k, p_k = ring[secret_index]
    assert point_sub(c_in_blinded, c_k) == mul_G(delta), "delta witness mismatch"
    assert mul_G(note_sk) == p_k, "note_sk witness mismatch"
    assert compute_nullifier(note_sk, p_k) == nullifier, "nullifier witness mismatch"

    challenges: List[int] = [0] * n_ring
    responses: List[Tuple[int, int]] = [(0, 0)] * n_ring

    a_delta = random_scalar()
    a_sk = random_scalar()
    hp_k = hash_point_for_nullifier(p_k)
    l_k = mul_G(a_delta)
    m_k = mul_G(a_sk)
    r_k = scalar_mul(a_sk, hp_k)

    next_idx = (secret_index + 1) % n_ring
    challenges[next_idx] = hash_scalar(
        b"Mastercoin:RingSpend:v1",
        message,
        point_to_bytes(l_k),
        point_to_bytes(m_k),
        point_to_bytes(r_k),
    )

    idx = next_idx
    while idx != secret_index:
        c_i, p_i = ring[idx]
        s_d = random_scalar()
        s_k = random_scalar()
        responses[idx] = (s_d, s_k)

        ci = challenges[idx]
        diff_i = point_sub(c_in_blinded, c_i)
        hp_i = hash_point_for_nullifier(p_i)

        l_i = point_add(mul_G(s_d), scalar_mul(ci, diff_i))
        m_i = point_add(mul_G(s_k), scalar_mul(ci, p_i))
        r_i = point_add(scalar_mul(s_k, hp_i), scalar_mul(ci, nullifier))

        next_i = (idx + 1) % n_ring
        challenges[next_i] = hash_scalar(
            b"Mastercoin:RingSpend:v1",
            message,
            point_to_bytes(l_i),
            point_to_bytes(m_i),
            point_to_bytes(r_i),
        )
        idx = next_i

    ck = challenges[secret_index]
    s_delta_k = (a_delta - ck * delta) % N
    s_sk_k = (a_sk - ck * note_sk) % N
    responses[secret_index] = (s_delta_k, s_sk_k)

    return RingProof(c0=challenges[0], responses=responses)


def verify_ring_spend(
    ring: Sequence[Tuple[Point, Point]],
    c_in_blinded: Point,
    nullifier: Point,
    message: bytes,
    proof: RingProof,
) -> bool:
    n_ring = len(ring)
    if n_ring == 0 or len(proof.responses) != n_ring:
        return False
    if not (is_on_curve(c_in_blinded) and is_on_curve(nullifier)):
        return False
    if not (0 < proof.c0 < N):
        return False

    c = proof.c0
    for i in range(n_ring):
        c_i, p_i = ring[i]
        if not (is_on_curve(c_i) and is_on_curve(p_i)):
            return False
        s_d, s_k = proof.responses[i]
        if not (0 <= s_d < N and 0 <= s_k < N):
            return False

        diff_i = point_sub(c_in_blinded, c_i)
        hp_i = hash_point_for_nullifier(p_i)

        l_i = point_add(mul_G(s_d), scalar_mul(c, diff_i))
        m_i = point_add(mul_G(s_k), scalar_mul(c, p_i))
        r_i = point_add(scalar_mul(s_k, hp_i), scalar_mul(c, nullifier))

        c = hash_scalar(
            b"Mastercoin:RingSpend:v1",
            message,
            point_to_bytes(l_i),
            point_to_bytes(m_i),
            point_to_bytes(r_i),
        )

    return c == proof.c0


# ---------------------------------------------------------------------------
# Schnorr Proof of Knowledge of Blinding Difference (Value Conservation)
# ---------------------------------------------------------------------------
@dataclass
class SchnorrProof:
    r_point: bytes  # 33 bytes
    s: int

    def serialize(self) -> bytes:
        return self.r_point + self.s.to_bytes(32, "big")


def prove_schnorr(secret: int, context: bytes) -> SchnorrProof:
    secret %= N
    k = random_scalar()
    r_pt = mul_G(k)
    r_bytes = point_to_bytes(r_pt)
    pub_bytes = point_to_bytes(mul_G(secret))
    e = hash_scalar(b"Mastercoin:Balance:v1", context, pub_bytes, r_bytes)
    s = (k - e * secret) % N
    return SchnorrProof(r_point=r_bytes, s=s)


def verify_schnorr(pub: Point, proof: SchnorrProof, context: bytes) -> bool:
    if pub is None or not is_on_curve(pub):
        return False
    if not (0 <= proof.s < N):
        return False
    try:
        r_pt = bytes_to_point(proof.r_point)
    except ValueError:
        return False
    if r_pt is None or not is_on_curve(r_pt):
        return False
    e = hash_scalar(b"Mastercoin:Balance:v1", context, point_to_bytes(pub), proof.r_point)
    lhs = point_add(mul_G(proof.s), scalar_mul(e, pub))
    return lhs == r_pt


# ---------------------------------------------------------------------------
# Stealth Addresses & Encrypted Note Envelopes (with Auditor View Key)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class ShieldedAddress:
    spend_pk: bytes  # 33-byte compressed pubkey
    view_pk: bytes   # 33-byte compressed pubkey


@dataclass
class EncryptedEnvelope:
    ephemeral_pk: bytes  # 33 bytes (R_eph = e * G)
    nonce: bytes         # 12 bytes
    ciphertext: bytes    # ChaCha20-Poly1305 encrypted (amount, blinding, asset_id, memo)

    def serialize(self) -> bytes:
        return (
            self.ephemeral_pk
            + self.nonce
            + struct.pack(">H", len(self.ciphertext))
            + self.ciphertext
        )


def derive_stealth_output(
    recipient: ShieldedAddress,
    amount: int,
    asset_id: int,
    memo: bytes = b"",
) -> Tuple[Point, Point, int, EncryptedEnvelope]:
    """Create a stealth output (C_out, P_out, blinding_r, encrypted_envelope)."""
    spend_pk = bytes_to_point(recipient.spend_pk)
    view_pk = bytes_to_point(recipient.view_pk)
    e = random_scalar()
    r_eph = mul_G(e)
    shared_pt = scalar_mul(e, view_pk)
    ss = hashlib.sha256(b"Mastercoin:StealthSS:v1" + point_to_bytes(shared_pt)).digest()

    tweak = hash_scalar(b"Mastercoin:StealthTweak:v1", ss)
    p_out = point_add(spend_pk, mul_G(tweak))
    blinding = random_scalar()
    c_out = pedersen_commit(amount, blinding)

    payload = (
        struct.pack(">QI", amount, asset_id)
        + blinding.to_bytes(32, "big")
        + struct.pack(">H", len(memo))
        + memo
    )
    nonce = os.urandom(12)
    aead = ChaCha20Poly1305(ss)
    aad = point_to_bytes(c_out) + point_to_bytes(p_out)
    ciphertext = aead.encrypt(nonce, payload, aad)

    env = EncryptedEnvelope(
        ephemeral_pk=point_to_bytes(r_eph),
        nonce=nonce,
        ciphertext=ciphertext,
    )
    return c_out, p_out, blinding, env


def try_decrypt_envelope(
    view_sk: int,
    spend_pk: Point,
    c_out: Point,
    p_out: Point,
    env: EncryptedEnvelope,
) -> Optional[Tuple[int, int, int, bytes, int]]:
    """Attempt to decrypt an envelope using the incoming view key (view_sk, spend_pk).

    Returns (amount, asset_id, blinding, memo, tweak) if the note belongs to this
    address, or None otherwise. Note: requires NO spend_sk (works for auditors).
    """
    try:
        r_eph = bytes_to_point(env.ephemeral_pk)
    except ValueError:
        return None
    if not is_on_curve(r_eph):
        return None
    shared_pt = scalar_mul(view_sk, r_eph)
    ss = hashlib.sha256(b"Mastercoin:StealthSS:v1" + point_to_bytes(shared_pt)).digest()
    tweak = hash_scalar(b"Mastercoin:StealthTweak:v1", ss)
    expected_p = point_add(spend_pk, mul_G(tweak))
    if expected_p != p_out:
        return None

    aad = point_to_bytes(c_out) + point_to_bytes(p_out)
    aead = ChaCha20Poly1305(ss)
    try:
        payload = aead.decrypt(env.nonce, env.ciphertext, aad)
    except Exception:
        return None

    amount, asset_id = struct.unpack(">QI", payload[:12])
    blinding = int.from_bytes(payload[12:44], "big")
    (memo_len,) = struct.unpack(">H", payload[44:46])
    memo = payload[46 : 46 + memo_len]
    if pedersen_commit(amount, blinding) != c_out:
        return None
    return amount, asset_id, blinding, memo, tweak


# ---------------------------------------------------------------------------
# Full Shielded Transfer / Peg-Out Statement
# ---------------------------------------------------------------------------
@dataclass
class ShieldedOutput:
    commitment: bytes       # 33 bytes C_out
    note_pk: bytes          # 33 bytes P_out
    envelope: EncryptedEnvelope
    range_proof: RangeProof

    def serialize(self) -> bytes:
        rp = self.range_proof.serialize()
        ev = self.envelope.serialize()
        return (
            self.commitment
            + self.note_pk
            + struct.pack(">II", len(ev), len(rp))
            + ev
            + rp
        )


@dataclass
class ShieldedTransfer:
    ring_size: int                  # snapshot of note list prefix [0..ring_size)
    c_in_blinded: bytes             # 33 bytes re-randomized input commitment
    nullifier: bytes                # 33 bytes key image I
    outputs: List[ShieldedOutput]
    exit_amount: int                # 0 for in-pool transfer; >0 for peg-out
    exit_address: str               # "" for in-pool transfer; Omni address for peg-out
    ring_proof: RingProof
    balance_proof: SchnorrProof

    def digest(self) -> bytes:
        h = hashlib.sha256()
        h.update(b"Mastercoin:ShieldedTx:v1")
        h.update(struct.pack(">IQ", self.ring_size, self.exit_amount))
        h.update(self.exit_address.encode("utf-8"))
        h.update(self.c_in_blinded)
        h.update(self.nullifier)
        for out in self.outputs:
            h.update(out.commitment)
            h.update(out.note_pk)
            h.update(out.envelope.serialize())
        return h.digest()

    def serialize(self) -> bytes:
        out = bytearray()
        out.extend(struct.pack(">IQH", self.ring_size, self.exit_amount, len(self.exit_address)))
        out.extend(self.exit_address.encode("utf-8"))
        out.extend(self.c_in_blinded)
        out.extend(self.nullifier)
        out.extend(struct.pack(">H", len(self.outputs)))
        for o in self.outputs:
            ob = o.serialize()
            out.extend(struct.pack(">I", len(ob)))
            out.extend(ob)
        rp = self.ring_proof.serialize()
        bp = self.balance_proof.serialize()
        out.extend(struct.pack(">II", len(rp), len(bp)))
        out.extend(rp)
        out.extend(bp)
        return bytes(out)

    @classmethod
    def deserialize(cls, data: bytes) -> "ShieldedTransfer":
        pos = 0
        ring_size, exit_amount, addr_len = struct.unpack_from(">IQH", data, pos)
        pos += 14
        exit_address = data[pos : pos + addr_len].decode("utf-8")
        pos += addr_len
        c_in_blinded = data[pos : pos + 33]
        pos += 33
        nullifier = data[pos : pos + 33]
        pos += 33
        (num_outputs,) = struct.unpack_from(">H", data, pos)
        pos += 2
        outputs: List[ShieldedOutput] = []
        for _ in range(num_outputs):
            (ob_len,) = struct.unpack_from(">I", data, pos)
            pos += 4
            ob = data[pos : pos + ob_len]
            pos += ob_len
            c_out = ob[0:33]
            p_out = ob[33:66]
            ev_len, rp_len = struct.unpack_from(">II", ob, 66)
            ev_bytes = ob[74 : 74 + ev_len]
            rp_bytes = ob[74 + ev_len : 74 + ev_len + rp_len]
            eph = ev_bytes[0:33]
            nonce = ev_bytes[33:45]
            (ct_len,) = struct.unpack_from(">H", ev_bytes, 45)
            ct = ev_bytes[47 : 47 + ct_len]
            outputs.append(
                ShieldedOutput(
                    commitment=c_out,
                    note_pk=p_out,
                    envelope=EncryptedEnvelope(ephemeral_pk=eph, nonce=nonce, ciphertext=ct),
                    range_proof=RangeProof.deserialize(rp_bytes),
                )
            )
        rp_len, bp_len = struct.unpack_from(">II", data, pos)
        pos += 8
        rp_bytes = data[pos : pos + rp_len]
        pos += rp_len
        bp_bytes = data[pos : pos + bp_len]
        (n_resp,) = struct.unpack_from(">I", rp_bytes, 0)
        c0 = int.from_bytes(rp_bytes[4:36], "big")
        resps = []
        rpos = 36
        for _ in range(n_resp):
            sd = int.from_bytes(rp_bytes[rpos : rpos + 32], "big")
            sk = int.from_bytes(rp_bytes[rpos + 32 : rpos + 64], "big")
            resps.append((sd, sk))
            rpos += 64
        ring_proof = RingProof(c0=c0, responses=resps)
        balance_proof = SchnorrProof(
            r_point=bp_bytes[0:33],
            s=int.from_bytes(bp_bytes[33:65], "big"),
        )
        return cls(
            ring_size=ring_size,
            c_in_blinded=c_in_blinded,
            nullifier=nullifier,
            outputs=outputs,
            exit_amount=exit_amount,
            exit_address=exit_address,
            ring_proof=ring_proof,
            balance_proof=balance_proof,
        )


def build_shielded_transfer(
    ring: Sequence[Tuple[Point, Point]],
    secret_index: int,
    input_amount: int,
    input_blinding: int,
    note_sk: int,
    recipients: Sequence[Tuple[ShieldedAddress, int, bytes]],  # (addr, amount, memo)
    asset_id: int,
    exit_amount: int = 0,
    exit_address: str = "",
) -> ShieldedTransfer:
    total_out = sum(a for _, a, _ in recipients) + exit_amount
    if total_out != input_amount:
        raise ValueError(f"Value conservation violated: in={input_amount}, out={total_out}")
    if exit_amount < 0:
        raise ValueError("exit_amount must be non-negative")

    c_k, p_k = ring[secret_index]
    delta = random_scalar()
    c_in_blinded = point_add(c_k, mul_G(delta))
    nullifier = compute_nullifier(note_sk, p_k)

    # Build outputs and range proofs
    out_objs: List[ShieldedOutput] = []
    out_blindings: List[int] = []
    # Context for range proofs binds nullifier + index
    nf_bytes = point_to_bytes(nullifier)
    for idx, (addr, amt, memo) in enumerate(recipients):
        c_out, p_out, r_out, env = derive_stealth_output(addr, amt, asset_id, memo)
        rp_ctx = nf_bytes + struct.pack(">H", idx) + point_to_bytes(p_out)
        rp = prove_range(amt, r_out, rp_ctx)
        out_objs.append(
            ShieldedOutput(
                commitment=point_to_bytes(c_out),
                note_pk=point_to_bytes(p_out),
                envelope=env,
                range_proof=rp,
            )
        )
        out_blindings.append(r_out)

    # Construct transaction shell to compute binding digest
    tx_shell = ShieldedTransfer(
        ring_size=len(ring),
        c_in_blinded=point_to_bytes(c_in_blinded),
        nullifier=nf_bytes,
        outputs=out_objs,
        exit_amount=exit_amount,
        exit_address=exit_address,
        ring_proof=RingProof(c0=0, responses=[]),
        balance_proof=SchnorrProof(r_point=b"\x00" * 33, s=0),
    )
    msg = tx_shell.digest()

    # 1-of-N linkable ring proof
    ring_proof = prove_ring_spend(
        ring=ring,
        secret_index=secret_index,
        delta=delta,
        note_sk=note_sk,
        c_in_blinded=c_in_blinded,
        nullifier=nullifier,
        message=msg,
    )

    # Balance conservation proof: C_in' - (sum(C_out) + exit_amount*H) = dr * G
    dr = (input_blinding + delta - sum(out_blindings)) % N
    balance_proof = prove_schnorr(dr, msg)

    tx_shell.ring_proof = ring_proof
    tx_shell.balance_proof = balance_proof
    return tx_shell


def verify_shielded_transfer(
    ring: Sequence[Tuple[Point, Point]],
    tx: ShieldedTransfer,
) -> Tuple[bool, str]:
    """Stateless cryptographic verification of a ShieldedTransfer."""
    if tx.ring_size <= 0 or tx.ring_size > len(ring):
        return False, "invalid ring_size"
    if tx.exit_amount < 0 or tx.exit_amount >= (1 << RANGE_BITS):
        return False, "exit_amount out of range"
    if tx.exit_amount > 0 and not tx.exit_address:
        return False, "exit_amount > 0 requires exit_address"
    if tx.exit_amount == 0 and tx.exit_address:
        return False, "in-pool transfer must not set exit_address"
    if not tx.outputs and tx.exit_amount == 0:
        return False, "transfer must have at least one output or exit"

    try:
        c_in_blinded = bytes_to_point(tx.c_in_blinded)
        nullifier = bytes_to_point(tx.nullifier)
    except ValueError as exc:
        return False, f"malformed point: {exc}"

    if not (is_on_curve(c_in_blinded) and is_on_curve(nullifier)):
        return False, "input commitment or nullifier not on curve"

    msg = tx.digest()
    sub_ring = ring[: tx.ring_size]

    # 1. Verify 1-of-N linkable ring proof (membership + value tie + spend auth + nullifier)
    if not verify_ring_spend(sub_ring, c_in_blinded, nullifier, msg, tx.ring_proof):
        return False, "ring spend proof invalid"

    # 2. Verify each output's range proof and accumulate output commitments
    sum_out: Point = None
    for idx, out in enumerate(tx.outputs):
        try:
            c_out = bytes_to_point(out.commitment)
            p_out = bytes_to_point(out.note_pk)
        except ValueError as exc:
            return False, f"malformed output point: {exc}"
        if not (is_on_curve(c_out) and is_on_curve(p_out)):
            return False, "output point not on curve"

        rp_ctx = tx.nullifier + struct.pack(">H", idx) + out.note_pk
        if not verify_range(c_out, out.range_proof, rp_ctx):
            return False, f"output {idx} range proof invalid"
        sum_out = point_add(sum_out, c_out)

    # 3. Verify value conservation: C_in' - (sum(C_out) + exit_amount * H) = dr * G
    if tx.exit_amount > 0:
        sum_out = point_add(sum_out, mul_H(tx.exit_amount))
    diff = point_sub(c_in_blinded, sum_out)
    if not verify_schnorr(diff, tx.balance_proof, msg):
        return False, "value conservation proof invalid"

    return True, "ok"
