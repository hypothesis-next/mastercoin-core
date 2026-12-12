"""Live L1 OP_RETURN Checkpoint Anchoring & Anti-Equivocation Verifier (Milestone 4, M4.1).

Anchors quorum-signed Mastercoin shielded pool state roots directly onto Bitcoin/Omni L1
(Signet, Testnet, Regtest, or Mainnet) using standard `OP_RETURN` outputs:

  ScriptPubKey (50 bytes): 0x6a (OP_RETURN) || 0x30 (PUSHBYTES_48) || payload (48 bytes)
  Payload      (48 bytes): b"MSC1" (4 B) || pool_tag (8 B) || epoch (u32 BE, 4 B) || state_root (32 B)

M4.1: the payload binds the pool via `pool_tag = SHA256("Mastercoin:CheckpointPoolTag:v1"
|| pool_id)[:8]` — the legacy 40-byte payload carried no pool binding, so anchors from
different pools collided at the same epoch. Legacy 40-byte scripts remain parseable
(pool_tag = None) and are tracked separately from pool-bound anchors. Equivocation is
detected per (pool_tag, epoch), not per epoch alone.

Strictly within Omni Core's default `MAX_OP_RETURN_RELAY = 83` bytes (zero consensus or
mempool policy changes required).

Checkpoint signatures use the v2 signing context
`b"Mastercoin:Checkpoint:v2" || pool_id || be32(epoch) || state_root`
(see `PoolCheckpoint.signing_context` in poc/v2.py).
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from .bridge import OmniRPC
from .v2 import (
    CHECKPOINT_MAGIC,
    CHECKPOINT_PAYLOAD_LEN,
    LEGACY_CHECKPOINT_PAYLOAD_LEN,
    PoolCheckpoint,
    compute_pool_tag,
)

OP_RETURN_OPCODE = 0x6A
MAX_OP_RETURN_RELAY = 83


class EquivocationError(RuntimeError):
    """Raised when two conflicting state roots are anchored on L1 for the same epoch."""


def build_opreturn_script(checkpoint: PoolCheckpoint) -> bytes:
    """Build the 50-byte Bitcoin OP_RETURN scriptPubKey for a 48-byte MSC1 checkpoint."""
    payload = checkpoint.encode_opreturn_payload()
    if len(payload) != CHECKPOINT_PAYLOAD_LEN:
        raise ValueError(f"Expected {CHECKPOINT_PAYLOAD_LEN}-byte payload, got {len(payload)}")
    script = bytes([OP_RETURN_OPCODE, len(payload)]) + payload
    if len(script) > MAX_OP_RETURN_RELAY:
        raise ValueError(f"Script {len(script)} B exceeds MAX_OP_RETURN_RELAY ({MAX_OP_RETURN_RELAY})")
    return script


def parse_opreturn_script(
    script: bytes,
) -> Optional[Tuple[Optional[bytes], int, bytes]]:
    """Parse an MSC1 OP_RETURN scriptPubKey -> (pool_tag | None, epoch, state_root)
    or None if not MSC1. Accepts both the 48-byte pool-bound form and the
    legacy 40-byte form (pool_tag None)."""
    if len(script) not in (2 + CHECKPOINT_PAYLOAD_LEN, 2 + LEGACY_CHECKPOINT_PAYLOAD_LEN):
        return None
    if script[0] != OP_RETURN_OPCODE or script[1] != len(script) - 2:
        return None
    payload = script[2:]
    if payload[:4] != CHECKPOINT_MAGIC:
        return None
    return PoolCheckpoint.decode_opreturn_payload(payload)


@dataclass(frozen=True)
class AnchoredCheckpoint:
    txid: str
    block_height: int
    epoch: int
    state_root: bytes
    pool_tag: Optional[bytes] = None  # 8-byte pool tag; None for legacy 40-byte anchors
    block_hash: str = ""  # L1 block hash anchoring this checkpoint (for reorg detection, P4-F9)


class L1CheckpointAnchorer:
    """Broadcasts 48-byte MSC1 OP_RETURN checkpoints to Bitcoin/Omni Core via JSON-RPC."""

    def __init__(self, rpc: OmniRPC) -> None:
        self.rpc = rpc

    def broadcast_checkpoint(
        self,
        checkpoint: PoolCheckpoint,
        operator_pubkeys: Dict[str, bytes],
        quorum: int,
        fee_rate_btc_per_kvb: Optional[float] = None,
    ) -> Tuple[str, str]:
        """Verify M-of-N quorum on `checkpoint`, build an OP_RETURN tx, sign, and broadcast.

        Returns `(txid, opreturn_payload_hex)`.
        """
        if not checkpoint.verify_quorum(operator_pubkeys, quorum):
            raise PermissionError("Refusing to anchor checkpoint without valid M-of-N quorum")

        payload_hex = checkpoint.encode_opreturn_payload().hex()
        # Standard Bitcoin Core `createrawtransaction` accepts {"data": "<hex>"} for OP_RETURN
        raw_unsigned = self.rpc.call("createrawtransaction", [], [{"data": payload_hex}])
        fund_opts: Dict[str, Any] = {}
        if fee_rate_btc_per_kvb is not None:
            fund_opts["feeRate"] = fee_rate_btc_per_kvb
        funded = self.rpc.call("fundrawtransaction", raw_unsigned, fund_opts)
        signed = self.rpc.call("signrawtransactionwithwallet", funded["hex"])
        if not signed.get("complete"):
            raise RuntimeError(f"Failed to sign L1 anchor transaction: {signed}")
        txid = self.rpc.call("sendrawtransaction", signed["hex"])
        return txid, payload_hex


class L1AnchorVerifier:
    """Tracks anchored MSC1 checkpoints from L1 transactions and detects equivocation.

    Anchors are keyed by (pool_tag, epoch): two pools anchoring at the same
    epoch no longer collide, and equivocation (two different roots for the
    same pool at the same epoch) is detected per pool. Legacy 40-byte
    anchors carry pool_tag=None and form their own key space.

    P4-F9 (reorg safety): tracks active-chain `block_hashes[height]` so that
    `scan_new_blocks` detects Bitcoin L1 chain reorganizations, prunes anchors
    from orphaned blocks via `rollback_to_height`, and rescans from the fork
    point without raising false equivocation errors. Optional `min_confirmations`
    enforces finality depth before `verify_checkpoint_matches_l1` returns True.
    """

    def __init__(self, min_confirmations: int = 0) -> None:
        self.anchored: Dict[Tuple[Optional[bytes], int], AnchoredCheckpoint] = {}
        self.block_hashes: Dict[int, str] = {}
        self.last_scanned_height: int = -1
        self.min_confirmations: int = min_confirmations

    @property
    def anchored_by_epoch(self) -> Dict[int, AnchoredCheckpoint]:
        """Legacy view: epoch -> anchor for pool-bound (M4.1) anchors only,
        kept for callers that tracked a single pool."""
        return {
            epoch: rec
            for (tag, epoch), rec in self.anchored.items()
            if tag is not None
        }

    def rollback_to_height(self, height: int) -> int:
        """Prune all tracked block hashes and anchors strictly above `height`.

        Returns the number of orphaned anchors removed.
        """
        stale_heights = [h for h in self.block_hashes if h > height]
        for h in stale_heights:
            del self.block_hashes[h]

        stale_keys = [k for k, rec in self.anchored.items() if rec.block_height > height]
        for k in stale_keys:
            del self.anchored[k]

        if self.last_scanned_height > height:
            self.last_scanned_height = height
        return len(stale_keys)

    def ingest_decoded_tx(
        self,
        decoded_tx: Dict[str, Any],
        block_height: int = 0,
        block_hash: str = "",
    ) -> List[AnchoredCheckpoint]:
        """Inspect all vouts of a decoded Bitcoin transaction for MSC1 OP_RETURN anchors."""
        found: List[AnchoredCheckpoint] = []
        txid = str(decoded_tx.get("txid", ""))
        for vout in decoded_tx.get("vout", []):
            spk = vout.get("scriptPubKey", {})
            hex_str = spk.get("hex", "")
            if not hex_str:
                continue
            parsed = parse_opreturn_script(bytes.fromhex(hex_str))
            if parsed is None:
                continue
            pool_tag, epoch, state_root = parsed
            key = (pool_tag, epoch)
            existing = self.anchored.get(key)
            if existing is not None and existing.state_root != state_root:
                raise EquivocationError(
                    f"Federation equivocation detected for pool_tag "
                    f"{pool_tag.hex() if pool_tag else 'legacy'} at epoch {epoch}: "
                    f"anchored {existing.state_root.hex()} (tx {existing.txid}) != "
                    f"conflicting {state_root.hex()} (tx {txid})"
                )
            rec = AnchoredCheckpoint(
                txid=txid,
                block_height=block_height,
                epoch=epoch,
                state_root=state_root,
                pool_tag=pool_tag,
                block_hash=block_hash,
            )
            self.anchored[key] = rec
            found.append(rec)
        return found

    def scan_rpc(
        self,
        rpc: OmniRPC,
        start_height: int = 0,
        end_height: Optional[int] = None,
    ) -> int:
        """Scan blocks [start_height, end_height] (inclusive; default: chain
        tip) via the node's JSON-RPC and ingest every transaction. Returns
        the number of MSC1 anchors found. Updates `last_scanned_height`
        and `block_hashes`."""
        tip = int(rpc.call("getblockcount"))
        last = tip if end_height is None else min(end_height, tip)
        found = 0
        for height in range(start_height, last + 1):
            block_hash = str(rpc.call("getblockhash", height))
            block = rpc.call("getblock", block_hash, 2)
            for tx in block.get("tx", []):
                found += len(
                    self.ingest_decoded_tx(tx, block_height=height, block_hash=block_hash)
                )
            self.block_hashes[height] = block_hash
            self.last_scanned_height = height
        return found

    def scan_new_blocks(self, rpc: OmniRPC) -> int:
        """Reorg-safe incremental scan up to the current chain tip (P4-F9).

        Walks back from `last_scanned_height` if any previously scanned block
        hash no longer matches the node's active chain, prunes orphaned anchors
        above the fork point, and rescans forward to tip.
        """
        tip = int(rpc.call("getblockcount"))
        # If the chain shortened (deep reorg to lower height), cap rewind start at tip.
        check_h = min(self.last_scanned_height, tip)
        if check_h < self.last_scanned_height:
            self.rollback_to_height(check_h)

        # Walk backward while tracked block hashes disagree with the active chain.
        while check_h >= 0 and check_h in self.block_hashes:
            active_hash = str(rpc.call("getblockhash", check_h))
            if active_hash == self.block_hashes[check_h]:
                break
            check_h -= 1

        if check_h < self.last_scanned_height:
            self.rollback_to_height(check_h)

        return self.scan_rpc(rpc, start_height=self.last_scanned_height + 1)

    def checkpoint_confirmations(self, checkpoint: PoolCheckpoint) -> int:
        """Return active-chain confirmations for `checkpoint` (0 if unanchored)."""
        rec = self.anchored.get((compute_pool_tag(checkpoint.pool_id), checkpoint.epoch))
        if rec is None or rec.state_root != checkpoint.state_root:
            return 0
        if self.last_scanned_height < rec.block_height:
            return 0
        return (self.last_scanned_height - rec.block_height) + 1

    def verify_checkpoint_matches_l1(
        self,
        checkpoint: PoolCheckpoint,
        min_confirmations: Optional[int] = None,
    ) -> bool:
        """Return True iff this pool's (pool_tag, epoch) is anchored on L1
        with the exact same state_root and at least `min_confirmations` depth."""
        rec = self.anchored.get((compute_pool_tag(checkpoint.pool_id), checkpoint.epoch))
        if rec is None or rec.state_root != checkpoint.state_root:
            return False
        need = self.min_confirmations if min_confirmations is None else min_confirmations
        if need <= 0:
            return True
        return self.checkpoint_confirmations(checkpoint) >= need


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Anchor or verify a 48-byte Mastercoin MSC1 OP_RETURN checkpoint on Signet/Regtest."
    )
    parser.add_argument("--rpc-url", default="http://127.0.0.1:38332", help="Bitcoin/Omni Core RPC URL")
    parser.add_argument("--rpc-user", required=True)
    parser.add_argument("--rpc-password", required=True)
    parser.add_argument("--verify-txid", help="Verify an already-broadcast L1 anchor txid")
    args = parser.parse_args(argv)

    rpc = OmniRPC(args.rpc_url, args.rpc_user, args.rpc_password)
    if args.verify_txid:
        decoded = rpc.call("getrawtransaction", args.verify_txid, True)
        verifier = L1AnchorVerifier()
        anchors = verifier.ingest_decoded_tx(decoded)
        print(
            json.dumps(
                [
                    {
                        "txid": a.txid,
                        "pool_tag": a.pool_tag.hex() if a.pool_tag else None,
                        "epoch": a.epoch,
                        "state_root": a.state_root.hex(),
                    }
                    for a in anchors
                ],
                indent=2,
            )
        )
        return 0 if anchors else 1
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
