"""Mastercoin Privacy Foundation v2: Multi-Asset Confidential Pool, Rust Bulletproofs
Bridge, 40-byte L1 OP_RETURN Checkpoints, and Durable WAL Persistence.

Builds directly on PR #15 (v1) without breaking any v1 tests or wire formats.
"""

from __future__ import annotations

import hashlib
import json
import os
import struct
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from . import crypto, pq_kem
from .bridge import NoteRecord, Operator
from .m2 import IncrementalMerkleTree, MerkleProof, hash_note_leaf

CHECKPOINT_MAGIC = b"MSC1"
# M4.1: the payload now binds the pool via an 8-byte truncated pool tag —
# 4B magic + 8B pool_tag + 4B epoch + 32B state_root = 48 B (50 B script,
# still <= 83B MAX_OP_RETURN_RELAY). The legacy 40-byte form (no pool_tag)
# remains decodable for pre-M4.1 anchors; see LEGACY_CHECKPOINT_PAYLOAD_LEN.
CHECKPOINT_PAYLOAD_LEN = 48  # 4B magic + 8B pool_tag + 4B epoch + 32B state_root
LEGACY_CHECKPOINT_PAYLOAD_LEN = 40  # 4B magic + 4B epoch + 32B state_root


def compute_pool_tag(pool_id: bytes) -> bytes:
    """Truncated pool binding for L1 payloads: SHA256(tag-domain || pool_id)[:8]."""
    if len(pool_id) != 32:
        raise ValueError("pool_id must be 32 bytes")
    return hashlib.sha256(b"Mastercoin:CheckpointPoolTag:v1" + pool_id).digest()[:8]
BULLETPROOF_BYTE_LEN = 688
PQ_ENVELOPE_PLAINTEXT_LEN = 80   # Padding block: plaintext is zero-padded to a multiple of 80 B
PQ_ENVELOPE_CIPHERTEXT_LEN = 96  # One block: 80 B plaintext + 16 B Poly1305 tag
PQ_ENVELOPE_TOTAL_BYTES = 1 + 32 + pq_kem.MLKEM768_CT_BYTES + 12 + PQ_ENVELOPE_CIPHERTEXT_LEN  # 1,229 B (one block)
# M4.1: the fixed 80 B plaintext capped memos at 34 B with a hard ValueError.
# Plaintext is now padded to a whole number of 80 B blocks (amount || asset ||
# blinding || memo_len || memo || zeros), so memos of any length work while
# short memos still produce exactly the legacy 1,229 B envelope, and envelope
# length only ever reveals the memo's 80 B block count, never its exact size.


def pq_padded_plaintext_len(raw_len: int) -> int:
    """Smallest multiple of the 80 B block that holds `raw_len` bytes (>= 1 block)."""
    blocks = max(1, -(-raw_len // PQ_ENVELOPE_PLAINTEXT_LEN))
    return blocks * PQ_ENVELOPE_PLAINTEXT_LEN


def is_pq_envelope_bytes(ev_bytes: bytes) -> bool:
    """True if `ev_bytes` has the Hybrid PQ envelope shape (any block count)."""
    if len(ev_bytes) < PQ_ENVELOPE_TOTAL_BYTES:
        return False
    if ev_bytes[0] != pq_kem.ENVELOPE_VERSION_HYBRID_PQ:
        return False
    return (len(ev_bytes) - PQ_ENVELOPE_TOTAL_BYTES) % PQ_ENVELOPE_PLAINTEXT_LEN == 0


# ---------------------------------------------------------------------------
# Confidential Asset Generators (matches poc-rs/src/secp256k1.rs byte-for-byte)
# ---------------------------------------------------------------------------
_ASSET_GEN_CACHE: Dict[int, crypto.Point] = {}


def asset_generator(asset_id: int) -> crypto.Point:
    """Nothing-up-my-sleeve generator H_{asset_id} = HashToCurve('Mastercoin:AssetGen:v1', be32(asset_id))."""
    pt = _ASSET_GEN_CACHE.get(asset_id)
    if pt is None:
        pt = crypto.hash_to_curve(b"Mastercoin:AssetGen:v1", struct.pack(">I", asset_id))
        _ASSET_GEN_CACHE[asset_id] = pt
    return pt


def pedersen_commit_asset(value: int, blinding: int, asset_id: int) -> crypto.Point:
    """Asset-bound Pedersen commitment C = value * H_{asset_id} + blinding * G."""
    h_a = asset_generator(asset_id)
    return crypto.point_add(crypto.scalar_mul(value % crypto.N, h_a), crypto.mul_G(blinding % crypto.N))


def derive_stealth_output_asset(
    recipient: crypto.ShieldedAddress,
    amount: int,
    asset_id: int,
    memo: bytes = b"",
) -> Tuple[crypto.Point, crypto.Point, int, crypto.EncryptedEnvelope]:
    """Create a stealth output committed under Confidential Asset generator H_{asset_id}."""
    spend_pk = crypto.bytes_to_point(recipient.spend_pk)
    view_pk = crypto.bytes_to_point(recipient.view_pk)
    e = crypto.random_scalar()
    r_eph = crypto.mul_G(e)
    shared_pt = crypto.scalar_mul(e, view_pk)
    ss = hashlib.sha256(b"Mastercoin:StealthSS:v1" + crypto.point_to_bytes(shared_pt)).digest()

    tweak = crypto.hash_scalar(b"Mastercoin:StealthTweak:v1", ss)
    p_out = crypto.point_add(spend_pk, crypto.mul_G(tweak))
    blinding = crypto.random_scalar()
    c_out = pedersen_commit_asset(amount, blinding, asset_id)

    payload = (
        struct.pack(">QI", amount, asset_id)
        + blinding.to_bytes(32, "big")
        + struct.pack(">H", len(memo))
        + memo
    )
    nonce = os.urandom(12)
    aead = ChaCha20Poly1305(ss)
    aad = crypto.point_to_bytes(c_out) + crypto.point_to_bytes(p_out)
    ciphertext = aead.encrypt(nonce, payload, aad)

    env = crypto.EncryptedEnvelope(
        ephemeral_pk=crypto.point_to_bytes(r_eph),
        nonce=nonce,
        ciphertext=ciphertext,
    )
    return c_out, p_out, blinding, env


def try_decrypt_envelope_asset(
    view_sk: int,
    spend_pk: crypto.Point,
    c_out: crypto.Point,
    p_out: crypto.Point,
    env: crypto.EncryptedEnvelope,
) -> Optional[Tuple[int, int, int, bytes, int]]:
    """Decrypt a Confidential Asset stealth envelope and verify C_out == v*H_asset + r*G."""
    try:
        r_eph = crypto.bytes_to_point(env.ephemeral_pk)
    except ValueError:
        return None
    if not crypto.is_on_curve(r_eph):
        return None
    shared_pt = crypto.scalar_mul(view_sk, r_eph)
    ss = hashlib.sha256(b"Mastercoin:StealthSS:v1" + crypto.point_to_bytes(shared_pt)).digest()
    tweak = crypto.hash_scalar(b"Mastercoin:StealthTweak:v1", ss)
    expected_p = crypto.point_add(spend_pk, crypto.mul_G(tweak))
    if expected_p != p_out:
        return None

    aad = crypto.point_to_bytes(c_out) + crypto.point_to_bytes(p_out)
    aead = ChaCha20Poly1305(ss)
    try:
        payload = aead.decrypt(env.nonce, env.ciphertext, aad)
    except Exception:
        return None

    amount, asset_id = struct.unpack(">QI", payload[:12])
    blinding = int.from_bytes(payload[12:44], "big")
    (memo_len,) = struct.unpack(">H", payload[44:46])
    memo = payload[46 : 46 + memo_len]
    if pedersen_commit_asset(amount, blinding, asset_id) != c_out:
        return None
    return amount, asset_id, blinding, memo, tweak


# ---------------------------------------------------------------------------
# Post-Quantum Hybrid Note Envelopes (ML-KEM-768 + X25519, env_version = 2)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class HybridShieldedAddress:
    """Shielded address with classical spend key + Hybrid PQ (ML-KEM-768 + X25519) view key."""
    spend_pk: bytes                 # 33-byte secp256k1 compressed pubkey
    pq_view_pk: pq_kem.HybridPQPublicKey


@dataclass
class HybridPQEnvelope:
    """Version-2 hybrid post-quantum encrypted note envelope.

    1,229 B for memos up to 34 B (one 80 B plaintext block); longer memos
    extend the ciphertext by whole 80 B blocks (see pq_padded_plaintext_len).
    """
    eph_x25519_pk: bytes   # 32 bytes
    mlkem768_ct: bytes     # 1,088 bytes
    nonce: bytes           # 12 bytes
    ciphertext: bytes      # N * 80 B block-padded plaintext + 16 B Poly1305 tag (96 B for N = 1)

    def serialize(self) -> bytes:
        return (
            bytes([pq_kem.ENVELOPE_VERSION_HYBRID_PQ])
            + self.eph_x25519_pk
            + self.mlkem768_ct
            + self.nonce
            + self.ciphertext
        )

    @classmethod
    def deserialize(cls, data: bytes) -> "HybridPQEnvelope":
        if not is_pq_envelope_bytes(data):
            raise ValueError(
                f"Invalid HybridPQEnvelope length: {len(data)} "
                f"(must be {PQ_ENVELOPE_TOTAL_BYTES} + k * {PQ_ENVELOPE_PLAINTEXT_LEN})"
            )
        if data[0] != pq_kem.ENVELOPE_VERSION_HYBRID_PQ:
            raise ValueError(f"Unexpected envelope version: {data[0]}")
        pos = 1
        eph = data[pos : pos + 32]
        pos += 32
        ct_kem = data[pos : pos + pq_kem.MLKEM768_CT_BYTES]
        pos += pq_kem.MLKEM768_CT_BYTES
        nonce = data[pos : pos + 12]
        pos += 12
        ct_aead = data[pos:]
        return cls(eph_x25519_pk=eph, mlkem768_ct=ct_kem, nonce=nonce, ciphertext=ct_aead)


def derive_stealth_output_pq(
    recipient: HybridShieldedAddress,
    amount: int,
    asset_id: int,
    memo: bytes = b"",
) -> Tuple[crypto.Point, crypto.Point, int, HybridPQEnvelope]:
    """Create a Confidential Asset stealth output protected by ML-KEM-768 + X25519.

    Memos of any length are accepted: the plaintext is block-padded to a
    multiple of 80 B (the memo length itself is carried in a u16 field, so
    memos up to 65,535 B are representable).
    """
    if len(memo) > 0xFFFF:
        raise ValueError("Memo exceeds the u16 length field (65,535 B)")
    spend_pk = crypto.bytes_to_point(recipient.spend_pk)
    ss_hybrid, eph_x25519_pk, mlkem_ct = pq_kem.hybrid_encaps(recipient.pq_view_pk)

    tweak = crypto.hash_scalar(b"Mastercoin:StealthTweak:v2", ss_hybrid)
    p_out = crypto.point_add(spend_pk, crypto.mul_G(tweak))
    blinding = crypto.random_scalar()
    c_out = pedersen_commit_asset(amount, blinding, asset_id)

    raw_payload = (
        struct.pack(">QI", amount, asset_id)
        + blinding.to_bytes(32, "big")
        + struct.pack(">H", len(memo))
        + memo
    )
    padded_payload = raw_payload + b"\x00" * (
        pq_padded_plaintext_len(len(raw_payload)) - len(raw_payload)
    )
    nonce = os.urandom(12)
    aead = ChaCha20Poly1305(ss_hybrid)
    aad = (
        bytes([pq_kem.ENVELOPE_VERSION_HYBRID_PQ])
        + crypto.point_to_bytes(c_out)
        + crypto.point_to_bytes(p_out)
    )
    ciphertext = aead.encrypt(nonce, padded_payload, aad)
    env = HybridPQEnvelope(
        eph_x25519_pk=eph_x25519_pk,
        mlkem768_ct=mlkem_ct,
        nonce=nonce,
        ciphertext=ciphertext,
    )
    return c_out, p_out, blinding, env


def try_decrypt_envelope_pq(
    pq_view_sk: pq_kem.HybridPQSecretKey,
    spend_pk: crypto.Point,
    c_out: crypto.Point,
    p_out: crypto.Point,
    env: HybridPQEnvelope,
) -> Optional[Tuple[int, int, int, bytes, int]]:
    """Decrypt a Hybrid PQ note envelope (works for wallet or read-only PQ auditor view key)."""
    try:
        ss_hybrid = pq_kem.hybrid_decaps(pq_view_sk, env.eph_x25519_pk, env.mlkem768_ct)
    except Exception:
        return None
    tweak = crypto.hash_scalar(b"Mastercoin:StealthTweak:v2", ss_hybrid)
    expected_p = crypto.point_add(spend_pk, crypto.mul_G(tweak))
    if expected_p != p_out:
        return None

    aad = (
        bytes([pq_kem.ENVELOPE_VERSION_HYBRID_PQ])
        + crypto.point_to_bytes(c_out)
        + crypto.point_to_bytes(p_out)
    )
    aead = ChaCha20Poly1305(ss_hybrid)
    try:
        payload = aead.decrypt(env.nonce, env.ciphertext, aad)
    except Exception:
        return None

    amount, asset_id = struct.unpack(">QI", payload[:12])
    blinding = int.from_bytes(payload[12:44], "big")
    (memo_len,) = struct.unpack(">H", payload[44:46])
    if 46 + memo_len > len(payload):
        return None
    memo = payload[46 : 46 + memo_len]
    if pedersen_commit_asset(amount, blinding, asset_id) != c_out:
        return None
    return amount, asset_id, blinding, memo, tweak


# ---------------------------------------------------------------------------
# 48-Byte L1 OP_RETURN State-Root Checkpoint Codec (pool-bound, M4.1)
# ---------------------------------------------------------------------------
@dataclass
class PoolCheckpoint:
    pool_id: bytes              # 32 bytes
    epoch: int                  # u32 monotonic checkpoint counter
    state_root: bytes           # 32 bytes
    attestations: Dict[str, str] = field(default_factory=dict)  # operator_id -> Schnorr sig hex

    def pool_tag(self) -> bytes:
        return compute_pool_tag(self.pool_id)

    def encode_opreturn_payload(self) -> bytes:
        """Encode 48-byte L1 OP_RETURN payload:
        'MSC1' || pool_tag(8B) || epoch(u32 BE) || state_root(32B).

        M4.1: the legacy 40-byte payload did not bind the pool at all, so an
        anchor for one pool was indistinguishable from another pool's anchor
        at the same epoch; the 8-byte pool tag fixes that within the
        83-byte OP_RETURN relay budget."""
        if len(self.state_root) != 32:
            raise ValueError("state_root must be 32 bytes")
        if not (0 <= self.epoch <= 0xFFFFFFFF):
            raise ValueError("epoch out of u32 range")
        return (
            CHECKPOINT_MAGIC
            + self.pool_tag()
            + struct.pack(">I", self.epoch)
            + self.state_root
        )

    @staticmethod
    def decode_opreturn_payload(data: bytes) -> Tuple[Optional[bytes], int, bytes]:
        """Decode a checkpoint payload -> (pool_tag | None, epoch, state_root).

        Accepts the current 48-byte pool-bound form (pool_tag is 8 bytes)
        and the legacy 40-byte form (pool_tag is None)."""
        if data[:4] != CHECKPOINT_MAGIC:
            raise ValueError(f"invalid checkpoint magic: {data[:4]!r}")
        if len(data) == CHECKPOINT_PAYLOAD_LEN:
            (epoch,) = struct.unpack(">I", data[12:16])
            return data[4:12], epoch, data[16:48]
        if len(data) == LEGACY_CHECKPOINT_PAYLOAD_LEN:
            (epoch,) = struct.unpack(">I", data[4:8])
            return None, epoch, data[8:40]
        raise ValueError(f"invalid checkpoint payload length: {len(data)}")

    def signing_context(self) -> bytes:
        return b"Mastercoin:Checkpoint:v2" + self.pool_id + struct.pack(">I", self.epoch) + self.state_root

    def verify_quorum(
        self,
        operator_pubkeys: Dict[str, bytes],
        quorum: int,
    ) -> bool:
        ctx = self.signing_context()
        valid = 0
        for op_id, sig_hex in self.attestations.items():
            pk_bytes = operator_pubkeys.get(op_id)
            if pk_bytes is None:
                continue
            sig_raw = bytes.fromhex(sig_hex)
            if len(sig_raw) != 65:
                continue
            proof = crypto.SchnorrProof(
                r_point=sig_raw[:33],
                s=int.from_bytes(sig_raw[33:65], "big"),
            )
            if crypto.verify_schnorr(crypto.bytes_to_point(pk_bytes), proof, ctx):
                valid += 1
        return valid >= quorum

    def to_dict(self) -> Dict[str, Any]:
        return {
            "pool_id": self.pool_id.hex(),
            "epoch": self.epoch,
            "state_root": self.state_root.hex(),
            "opreturn_hex": self.encode_opreturn_payload().hex(),
            "opreturn_bytes": CHECKPOINT_PAYLOAD_LEN,
            "attestations": dict(self.attestations),
        }


# ---------------------------------------------------------------------------
# Rust Binary Bridge (`prove-v2` and `verify-v2`)
# ---------------------------------------------------------------------------
def default_rust_bin() -> str:
    candidate = (
        Path(__file__).resolve().parents[1]
        / "poc-rs"
        / "target"
        / "release"
        / "mastercoin-shielded"
    )
    if not candidate.is_file():
        raise FileNotFoundError(
            f"Rust binary not found at {candidate}; run `cargo build --release` in contrib/mastercoin/poc-rs"
        )
    return str(candidate)


@dataclass
class InputWitnessV2:
    secret_index: int
    ring_size: int
    amount: int
    asset_id: int
    blinding: int
    note_sk: int


@dataclass
class OutputSpecV2:
    amount: int
    asset_id: int
    blinding: int
    note_pk: bytes          # 33 bytes
    envelope: Any           # crypto.EncryptedEnvelope or HybridPQEnvelope


@dataclass
class ExitSpecV2:
    asset_id: int
    amount: int
    exit_address: str


def rust_prove_v2(
    pool_id: bytes,
    ring_bytes: Sequence[Tuple[bytes, bytes]],
    inputs: Sequence[InputWitnessV2],
    outputs: Sequence[OutputSpecV2],
    exits: Sequence[ExitSpecV2] = (),
    rust_bin: Optional[str] = None,
) -> bytes:
    """Invoke the compiled Rust prover (`mastercoin-shielded prove-v2`) to build a ShieldedTransferV2."""
    bin_path = rust_bin or default_rust_bin()
    buf = bytearray()
    if len(pool_id) != 32:
        raise ValueError("pool_id must be 32 bytes")
    buf.extend(pool_id)
    buf.extend(struct.pack(">I", len(ring_bytes)))
    for c_b, p_b in ring_bytes:
        buf.extend(c_b)
        buf.extend(p_b)

    buf.extend(struct.pack(">H", len(inputs)))
    for w in inputs:
        buf.extend(struct.pack(">IIQI", w.secret_index, w.ring_size, w.amount, w.asset_id))
        buf.extend((w.blinding % crypto.N).to_bytes(32, "big"))
        buf.extend((w.note_sk % crypto.N).to_bytes(32, "big"))

    buf.extend(struct.pack(">H", len(outputs)))
    for o in outputs:
        ev_bytes = o.envelope.serialize()
        buf.extend(struct.pack(">QI", o.amount, o.asset_id))
        buf.extend((o.blinding % crypto.N).to_bytes(32, "big"))
        buf.extend(o.note_pk)
        buf.extend(struct.pack(">I", len(ev_bytes)))
        buf.extend(ev_bytes)

    buf.extend(struct.pack(">H", len(exits)))
    for ex in exits:
        ab = ex.exit_address.encode("utf-8")
        buf.extend(struct.pack(">IQH", ex.asset_id, ex.amount, len(ab)))
        buf.extend(ab)

    proc = subprocess.run(
        [bin_path, "prove-v2"],
        input=bytes(buf),
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"rust prove-v2 failed: {err}")
    return proc.stdout


def rust_verify_v2(
    pool_id: bytes,
    allowed_assets: Sequence[int],
    ring_bytes: Sequence[Tuple[bytes, bytes]],
    tx_bytes: bytes,
    rust_bin: Optional[str] = None,
) -> Tuple[bool, str]:
    """Invoke `mastercoin-shielded verify-v2` to cryptographically verify a ShieldedTransferV2."""
    bin_path = rust_bin or default_rust_bin()
    buf = bytearray()
    buf.extend(pool_id)
    buf.extend(struct.pack(">H", len(allowed_assets)))
    for aid in allowed_assets:
        buf.extend(struct.pack(">I", aid))
    buf.extend(struct.pack(">I", len(ring_bytes)))
    for c_b, p_b in ring_bytes:
        buf.extend(c_b)
        buf.extend(p_b)
    buf.extend(struct.pack(">I", len(tx_bytes)))
    buf.extend(tx_bytes)

    proc = subprocess.run(
        [bin_path, "verify-v2"],
        input=bytes(buf),
        capture_output=True,
        check=False,
    )
    if proc.returncode == 0:
        return True, proc.stdout.decode("utf-8", errors="replace").strip()
    return False, proc.stderr.decode("utf-8", errors="replace").strip()


INPUT_PROOF_KIND_LINEAR = 0
INPUT_PROOF_KIND_TRIPTYCH = 1


@dataclass
class ParsedTransferV2:
    version: int
    pool_id: bytes
    nullifiers: List[bytes]
    outputs: List[Tuple[bytes, bytes, bytes, Any]]  # (C, asset_tag, P, EncryptedEnvelope|HybridPQEnvelope)
    exits: List[ExitSpecV2]
    proof_kinds: List[int] = field(default_factory=list)


def parse_transfer_v2(data: bytes) -> ParsedTransferV2:
    """Parse public fields (nullifiers, proof kinds, outputs, envelopes, exits) of a ShieldedTransferV2."""
    pos = 0
    version = data[pos]
    pos += 1
    if version != 2:
        raise ValueError(f"Expected v2 transfer, got version {version}")
    pool_id = data[pos : pos + 32]
    pos += 32

    (num_inputs,) = struct.unpack_from(">H", data, pos)
    pos += 2
    nullifiers: List[bytes] = []
    proof_kinds: List[int] = []
    for _ in range(num_inputs):
        pos += 4 + 33  # ring_size + c_in_blinded
        nf = data[pos : pos + 33]
        pos += 33
        (rp_len,) = struct.unpack_from(">I", data, pos)
        pos += 4
        if rp_len < 1 or pos + rp_len > len(data):
            raise ValueError("Invalid v2 input proof length")
        proof_kinds.append(data[pos])
        pos += rp_len
        nullifiers.append(nf)

    (num_outputs,) = struct.unpack_from(">H", data, pos)
    pos += 2
    outputs: List[Tuple[bytes, bytes, bytes, Any]] = []
    for _ in range(num_outputs):
        (ob_len,) = struct.unpack_from(">I", data, pos)
        pos += 4
        ob = data[pos : pos + ob_len]
        pos += ob_len
        c_out = ob[0:33]
        asset_tag = ob[33:66]
        p_out = ob[66:99]
        (ev_len,) = struct.unpack_from(">I", ob, 99)
        ev_bytes = ob[103 : 103 + ev_len]
        if is_pq_envelope_bytes(ev_bytes):
            env: Any = HybridPQEnvelope.deserialize(ev_bytes)
        else:
            eph = ev_bytes[0:33]
            nonce = ev_bytes[33:45]
            (ct_len,) = struct.unpack_from(">H", ev_bytes, 45)
            ct = ev_bytes[47 : 47 + ct_len]
            env = crypto.EncryptedEnvelope(ephemeral_pk=eph, nonce=nonce, ciphertext=ct)
        outputs.append((c_out, asset_tag, p_out, env))

    (num_exits,) = struct.unpack_from(">H", data, pos)
    pos += 2
    exits: List[ExitSpecV2] = []
    for _ in range(num_exits):
        asset_id, amount, alen = struct.unpack_from(">IQH", data, pos)
        pos += 14
        addr = data[pos : pos + alen].decode("utf-8")
        pos += alen
        exits.append(ExitSpecV2(asset_id=asset_id, amount=amount, exit_address=addr))

    return ParsedTransferV2(
        version=version,
        pool_id=pool_id,
        nullifiers=nullifiers,
        outputs=outputs,
        exits=exits,
        proof_kinds=proof_kinds,
    )


# ---------------------------------------------------------------------------
# Multi-Asset Shielded Pool v2 with Durable WAL & L1 Checkpoint Emission
# ---------------------------------------------------------------------------
class MultiAssetShieldedPool:
    """Unified multi-asset shielded pool supporting v2 64-bit Bulletproofs,
    atomic multi-asset swaps, durable WAL persistence, and 40-byte L1 checkpoints."""

    def __init__(
        self,
        pool_id: bytes,
        allowed_assets: Sequence[int],
        operators: List[Operator],
        quorum: int = 2,
        wal_path: Optional[str] = None,
        rust_bin: Optional[str] = None,
    ):
        if len(pool_id) != 32:
            raise ValueError("pool_id must be 32 bytes")
        self.pool_id = pool_id
        self.allowed_assets = list(allowed_assets)
        self.operators = operators
        self.quorum = quorum
        self.wal_path = wal_path
        self.rust_bin = rust_bin or default_rust_bin()

        self.notes: List[NoteRecord] = []
        self.nullifiers: Set[bytes] = set()
        self.pegged_in_by_asset: Dict[int, int] = {aid: 0 for aid in self.allowed_assets}
        self.pegged_out_by_asset: Dict[int, int] = {aid: 0 for aid in self.allowed_assets}
        self.epoch: int = 0
        self.wal_records: List[Dict[str, Any]] = []

    def ring_bytes(self) -> List[Tuple[bytes, bytes]]:
        return [(n.commitment, n.note_pk) for n in self.notes]

    def note_tree(self) -> IncrementalMerkleTree:
        """The pool's incremental Merkle note tree (Milestone 2 structure)."""
        tree = IncrementalMerkleTree()
        for n in self.notes:
            tree.append(hash_note_leaf(n.commitment, n.note_pk))
        return tree

    def note_tree_root(self) -> bytes:
        return self.note_tree().root()

    def prove_note_inclusion(self, index: int) -> MerkleProof:
        """Light-client inclusion proof for the note at `index`."""
        return self.note_tree().prove(index)

    def compute_state_root(self) -> bytes:
        h = hashlib.sha256()
        h.update(b"Mastercoin:PoolRoot:v2")
        h.update(self.pool_id)
        for aid in sorted(self.allowed_assets):
            h.update(
                struct.pack(
                    ">IQQ",
                    aid,
                    self.pegged_in_by_asset.get(aid, 0),
                    self.pegged_out_by_asset.get(aid, 0),
                )
            )
        # Note set commitment: root of the incremental Merkle note tree
        # (m2.IncrementalMerkleTree) instead of the previous linear hash
        # over every note — append-only, O(log N) updates, and it gives
        # each note a compact inclusion proof (see prove_note_inclusion).
        h.update(self.note_tree_root())
        # Nullifier set commitment: Merkle root over the sorted nullifiers
        # (leaf = SHA256("Mastercoin:NullifierLeaf:v2" || nf)). Sorting
        # keeps the root order-independent and deterministic across WAL
        # replay, exactly as the previous linear hash was.
        nf_tree = IncrementalMerkleTree()
        for nf in sorted(self.nullifiers):
            nf_tree.append(
                hashlib.sha256(b"Mastercoin:NullifierLeaf:v2" + nf).digest()
            )
        h.update(nf_tree.root())
        return h.digest()

    def _append_wal(self, record: Dict[str, Any]) -> None:
        self.wal_records.append(record)
        if self.wal_path:
            with open(self.wal_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(record, separators=(",", ":")) + "\n")
                f.flush()
                os.fsync(f.fileno())

    def mint_pegin(
        self,
        asset_id: int,
        recipient: Any,
        amount: int,
        source: str = "pegin",
    ) -> NoteRecord:
        """Peg funds in as a new pool note.

        A classical `crypto.ShieldedAddress` recipient gets an env_version=1
        envelope; a `HybridShieldedAddress` recipient gets an env_version=2
        Hybrid PQ (ML-KEM-768 + X25519) envelope (M4.1 — previously peg-ins
        were always classical even for PQ wallets).
        """
        if asset_id not in self.allowed_assets:
            raise ValueError(f"Asset {asset_id} not enabled in pool")
        if amount <= 0:
            raise ValueError("Peg-in amount must be positive")
        if isinstance(recipient, HybridShieldedAddress):
            c_pt, p_pt, _, pq_env = derive_stealth_output_pq(
                recipient, amount, asset_id, source.encode()
            )
            rec = NoteRecord(
                index=len(self.notes),
                commitment=crypto.point_to_bytes(c_pt),
                note_pk=crypto.point_to_bytes(p_pt),
                envelope=pq_env,
                created_at=time.time(),
                source=source,
            )
            self.notes.append(rec)
            self.pegged_in_by_asset[asset_id] = (
                self.pegged_in_by_asset.get(asset_id, 0) + amount
            )
            self._append_wal(
                {
                    "kind": "pegin",
                    "env_version": 2,
                    "asset_id": asset_id,
                    "amount": amount,
                    "commitment": rec.commitment.hex(),
                    "note_pk": rec.note_pk.hex(),
                    "envelope": pq_env.serialize().hex(),
                    "source": source,
                }
            )
            return rec
        c_pt, p_pt, _, env = derive_stealth_output_asset(recipient, amount, asset_id, source.encode())
        rec = NoteRecord(
            index=len(self.notes),
            commitment=crypto.point_to_bytes(c_pt),
            note_pk=crypto.point_to_bytes(p_pt),
            envelope=env,
            created_at=time.time(),
            source=source,
        )
        self.notes.append(rec)
        self.pegged_in_by_asset[asset_id] = self.pegged_in_by_asset.get(asset_id, 0) + amount
        self._append_wal(
            {
                "kind": "pegin",
                "env_version": 1,
                "asset_id": asset_id,
                "amount": amount,
                "commitment": rec.commitment.hex(),
                "note_pk": rec.note_pk.hex(),
                "ephemeral_pk": env.ephemeral_pk.hex(),
                "nonce": env.nonce.hex(),
                "ciphertext": env.ciphertext.hex(),
                "source": source,
            }
        )
        return rec

    def submit_transfer_v2(self, tx_bytes: bytes) -> Dict[str, Any]:
        parsed = parse_transfer_v2(tx_bytes)
        if parsed.pool_id != self.pool_id:
            raise ValueError("pool_id mismatch")
        for idx, kind in enumerate(parsed.proof_kinds):
            if kind != INPUT_PROOF_KIND_TRIPTYCH:
                raise ValueError(
                    f"P4-F7: input {idx} uses retired non-Triptych proof kind {kind}"
                )
        for nf in parsed.nullifiers:
            if nf in self.nullifiers:
                raise ValueError("Double-spend rejected: nullifier already spent")

        ok, detail = rust_verify_v2(
            self.pool_id,
            self.allowed_assets,
            self.ring_bytes(),
            tx_bytes,
            rust_bin=self.rust_bin,
        )
        if not ok:
            raise ValueError(f"Invalid v2 transfer proof: {detail}")

        for nf in parsed.nullifiers:
            self.nullifiers.add(nf)

        new_indices: List[int] = []
        seq = len(self.wal_records)
        for c_b, _asset_tag, p_b, env in parsed.outputs:
            idx = len(self.notes)
            self.notes.append(
                NoteRecord(
                    index=idx,
                    commitment=c_b,
                    note_pk=p_b,
                    envelope=env,
                    created_at=time.time(),
                    source=f"v2:{seq}",
                )
            )
            new_indices.append(idx)

        for ex in parsed.exits:
            self.pegged_out_by_asset[ex.asset_id] = (
                self.pegged_out_by_asset.get(ex.asset_id, 0) + ex.amount
            )

        self._append_wal({"kind": "transfer_v2", "tx_hex": tx_bytes.hex()})
        return {
            "ok": True,
            "seq": seq,
            "note_indices": new_indices,
            "nullifiers": [nf.hex() for nf in parsed.nullifiers],
            "state_root": self.compute_state_root().hex(),
        }

    def create_checkpoint(self) -> PoolCheckpoint:
        self.epoch += 1
        root = self.compute_state_root()
        cp = PoolCheckpoint(pool_id=self.pool_id, epoch=self.epoch, state_root=root)
        ctx = cp.signing_context()
        for op in self.operators:
            if op.online:
                sig = crypto.prove_schnorr(op.attest_sk, ctx)
                cp.attestations[op.operator_id] = sig.serialize().hex()
        if len(cp.attestations) < self.quorum:
            raise RuntimeError(
                f"Quorum unavailable for checkpoint: {len(cp.attestations)}/{self.quorum}"
            )
        return cp

    @classmethod
    def replay_from_wal(
        cls,
        wal_path: str,
        pool_id: bytes,
        allowed_assets: Sequence[int],
        operators: List[Operator],
        quorum: int = 2,
        rust_bin: Optional[str] = None,
    ) -> "MultiAssetShieldedPool":
        """Reconstruct and cryptographically verify pool state from a durable WAL file."""
        pool = cls(
            pool_id=pool_id,
            allowed_assets=allowed_assets,
            operators=operators,
            quorum=quorum,
            wal_path=None,  # disable re-appending during replay
            rust_bin=rust_bin,
        )
        with open(wal_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                rec = json.loads(line)
                if rec["kind"] == "pegin":
                    if rec.get("env_version") == 2:
                        env = HybridPQEnvelope.deserialize(bytes.fromhex(rec["envelope"]))
                    else:
                        env = crypto.EncryptedEnvelope(
                            ephemeral_pk=bytes.fromhex(rec["ephemeral_pk"]),
                            nonce=bytes.fromhex(rec["nonce"]),
                            ciphertext=bytes.fromhex(rec["ciphertext"]),
                        )
                    pool.notes.append(
                        NoteRecord(
                            index=len(pool.notes),
                            commitment=bytes.fromhex(rec["commitment"]),
                            note_pk=bytes.fromhex(rec["note_pk"]),
                            envelope=env,
                            created_at=0.0,
                            source=rec["source"],
                        )
                    )
                    aid = int(rec["asset_id"])
                    pool.pegged_in_by_asset[aid] = pool.pegged_in_by_asset.get(aid, 0) + int(
                        rec["amount"]
                    )
                    pool.wal_records.append(rec)
                elif rec["kind"] == "transfer_v2":
                    pool.submit_transfer_v2(bytes.fromhex(rec["tx_hex"]))
                else:
                    raise ValueError(f"Unknown WAL record kind: {rec['kind']}")
        pool.wal_path = wal_path
        return pool
