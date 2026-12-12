"""Mastercoin Privacy Foundation Milestone 2 — minimal Python pool consumer
(`ShieldedPoolM2`, M4.1).

Until M4.1 the M2 transfer format (`ShieldedTransferM2`: decoy rings, blinded
asset tags, surjection proofs) had exactly one Python consumer — the DEX relay
(`dex_relay.py`), which assembles one-shot atomic swaps over a caller-managed
note list. This module is the general-purpose counterpart of the v2
`MultiAssetShieldedPool`: it owns the note list and nullifier set, mints
peg-ins as blinded PQ outputs, scans for owned notes, builds transfers with
decoy rings via the Rust `prove-m2` CLI, and submits them through the Rust
`verify-m2` CLI (the pool never trusts its own construction).

State root: Merkle-based, mirroring the v2 pool — the incremental Merkle root
over note leaves plus a Merkle root over the sorted nullifier leaves, bound
to the pool_id under the "Mastercoin:PoolRoot:M2" domain.
"""

from __future__ import annotations

import hashlib
import struct
import time
from typing import List, Optional, Sequence, Set, Tuple

from . import crypto
from .bridge import NoteRecord
from .dex_relay import (
    BlindedOutputSpecM2,
    DecoyInputWitnessM2,
    derive_blinded_pq_output,
    parse_transfer_m2,
    rust_prove_m2,
    rust_verify_m2,
    select_decoy_ring,
)
from .m2 import IncrementalMerkleTree, hash_note_leaf
from .pq_kem import HybridPQSecretKey
from .v2 import ExitSpecV2, HybridShieldedAddress, default_rust_bin, try_decrypt_envelope_pq


class ShieldedPoolM2:
    """In-memory M2 shielded pool: notes, nullifiers, prove/submit via Rust."""

    def __init__(
        self,
        pool_id: bytes,
        allowed_assets: Sequence[int],
        rust_bin: Optional[str] = None,
        decoy_ring_size: int = 16,
    ) -> None:
        if len(pool_id) != 32:
            raise ValueError("pool_id must be 32 bytes")
        if decoy_ring_size < 2 or (decoy_ring_size & (decoy_ring_size - 1)) != 0:
            raise ValueError(
                f"decoy_ring_size must be a power of two >= 2 (P4-F7), got {decoy_ring_size}"
            )
        self.pool_id = pool_id
        self.allowed_assets = list(allowed_assets)
        self.rust_bin = rust_bin or default_rust_bin()
        self.decoy_ring_size = decoy_ring_size
        self.notes: List[NoteRecord] = []
        self.nullifiers: Set[bytes] = set()

    # -- state -------------------------------------------------------------
    def ring_bytes(self) -> List[Tuple[bytes, bytes]]:
        return [(n.commitment, n.note_pk) for n in self.notes]

    def compute_state_root(self) -> bytes:
        h = hashlib.sha256()
        h.update(b"Mastercoin:PoolRoot:M2")
        h.update(self.pool_id)
        note_tree = IncrementalMerkleTree()
        for n in self.notes:
            note_tree.append(hash_note_leaf(n.commitment, n.note_pk))
        h.update(note_tree.root())
        nf_tree = IncrementalMerkleTree()
        for nf in sorted(self.nullifiers):
            nf_tree.append(
                hashlib.sha256(b"Mastercoin:NullifierLeaf:v2" + nf).digest()
            )
        h.update(nf_tree.root())
        return h.digest()

    # -- mint / scan ---------------------------------------------------------
    def mint_pegin(
        self,
        recipient: HybridShieldedAddress,
        amount: int,
        asset_id: int,
        memo: bytes = b"",
    ) -> NoteRecord:
        """Peg funds in as a blinded-asset M2 note with a Hybrid PQ envelope."""
        if asset_id not in self.allowed_assets:
            raise ValueError(f"asset_id {asset_id} not allowed in this pool")
        c_out, p_out, _spec = derive_blinded_pq_output(recipient, amount, asset_id, memo)
        note = NoteRecord(
            index=len(self.notes),
            commitment=crypto.point_to_bytes(c_out),
            note_pk=crypto.point_to_bytes(p_out),
            envelope=_spec.envelope,
            created_at=time.time(),
            source="pegin:m2",
        )
        self.notes.append(note)
        return note

    def scan_owned_notes(
        self,
        pq_view_sk: HybridPQSecretKey,
        spend_sk: int,
        spend_pk: crypto.Point,
    ) -> List[Tuple[int, int, int, int, int]]:
        """Return (index, amount, asset_id, total_blinding, note_sk) for every
        pool note decryptable with the given PQ view key that is not already
        spent. Spentness is checked against both nullifier forms: the v1
        ring nullifier `sk * H_p(P)` and the Triptych linking tag
        `sk^-1 * U` (U as in poc-rs triptych.rs `generator_u`)."""
        u_pt = crypto.hash_to_curve(b"Mastercoin:Triptych:U:v1", b"secp256k1")
        owned: List[Tuple[int, int, int, int, int]] = []
        for note in self.notes:
            p_pt = crypto.bytes_to_point(note.note_pk)
            dec = try_decrypt_envelope_pq(
                pq_view_sk,
                spend_pk,
                crypto.bytes_to_point(note.commitment),
                p_pt,
                note.envelope,  # type: ignore[arg-type]
            )
            if dec is None:
                continue
            amount, asset_id, total_blinding, _memo, tweak = dec
            note_sk = (spend_sk + tweak) % crypto.N
            nf_linear = crypto.point_to_bytes(crypto.compute_nullifier(note_sk, p_pt))
            nf_triptych = crypto.point_to_bytes(
                crypto.scalar_mul(pow(note_sk, -1, crypto.N), u_pt)
            )
            if nf_linear in self.nullifiers or nf_triptych in self.nullifiers:
                continue
            owned.append((note.index, amount, asset_id, total_blinding, note_sk))
        return owned

    # -- transfers -----------------------------------------------------------
    def build_transfer(
        self,
        inputs: Sequence[Tuple[int, int, int, int, int]],
        outputs: Sequence[Tuple[HybridShieldedAddress, int, int, bytes]],
        exits: Sequence[ExitSpecV2] = (),
    ) -> bytes:
        """Build a ShieldedTransferM2 spending owned notes.

        `inputs`: (note_index, amount, asset_id, total_blinding, note_sk)
        as returned by `scan_owned_notes`. `outputs`: (recipient, amount,
        asset_id, memo). Decoy rings of `self.decoy_ring_size` are selected
        per input (power-of-two sizes take the Triptych path in Rust).
        """
        witnesses: List[DecoyInputWitnessM2] = []
        pool_size = len(self.notes)
        for note_index, amount, asset_id, blinding, note_sk in inputs:
            ring_indices, pos = select_decoy_ring(pool_size, note_index, self.decoy_ring_size)
            witnesses.append(
                DecoyInputWitnessM2(
                    ring_indices=ring_indices,
                    secret_pos_in_ring=pos,
                    amount=amount,
                    asset_id=asset_id,
                    blinding=blinding,
                    note_sk=note_sk,
                )
            )
        specs: List[BlindedOutputSpecM2] = []
        for recipient, amount, asset_id, memo in outputs:
            _c, _p, spec = derive_blinded_pq_output(recipient, amount, asset_id, memo)
            specs.append(spec)
        return rust_prove_m2(
            pool_id=self.pool_id,
            allowed_assets=self.allowed_assets,
            pool_notes=self.ring_bytes(),
            inputs=witnesses,
            outputs=specs,
            exits=exits,
            rust_bin=self.rust_bin,
        )

    def submit_transfer(self, tx_bytes: bytes) -> List[int]:
        """Verify (via Rust) and apply a ShieldedTransferM2; returns the new
        note indices. Raises ValueError on any verification/state failure."""
        ok, info = rust_verify_m2(
            pool_id=self.pool_id,
            allowed_assets=self.allowed_assets,
            pool_notes=self.ring_bytes(),
            tx_bytes=tx_bytes,
            rust_bin=self.rust_bin,
        )
        if not ok:
            raise ValueError(f"M2 transfer rejected by Rust verifier: {info}")
        parsed = parse_transfer_m2(tx_bytes)
        if parsed.pool_id != self.pool_id:
            raise ValueError("M2 transfer pool_id mismatch")
        for nf in parsed.nullifiers:
            if nf in self.nullifiers:
                raise ValueError("M2 transfer replays a spent nullifier")
        new_indices: List[int] = []
        for c_out, _a_tag, p_out, env in parsed.outputs:
            note = NoteRecord(
                index=len(self.notes),
                commitment=c_out,
                note_pk=p_out,
                envelope=env,
                created_at=time.time(),
                source="transfer:m2",
            )
            self.notes.append(note)
            new_indices.append(note.index)
        self.nullifiers.update(parsed.nullifiers)
        return new_indices
