"""End-to-end tests for Milestone 4:
- Live 40-byte L1 OP_RETURN checkpoint script encoding, RPC broadcast flow, and anti-equivocation
- Hardened Mastercoin-Qt localhost wallet proxy (Hybrid PQ info, vaults, L1 checkpoint verification)
"""

from __future__ import annotations

import hashlib
import unittest
from typing import Any, Dict, List

from . import crypto
from .l1_anchor import (
    MAX_OP_RETURN_RELAY,
    EquivocationError,
    L1AnchorVerifier,
    L1CheckpointAnchorer,
    build_opreturn_script,
    parse_opreturn_script,
)
from .operator_node import (
    OperatorSignerServer,
    QuorumCoordinator,
    RemoteOperatorEndpoint,
)
from .qt_proxy import MastercoinQtProxy, QtProxyClient
from .v2 import PoolCheckpoint


class _FakeOmniRPC:
    """In-memory mock of Bitcoin/Omni Core JSON-RPC for L1 OP_RETURN anchor testing."""

    def __init__(self) -> None:
        self.calls: List[str] = []
        self.last_data_hex: str = ""

    def call(self, method: str, *params: Any) -> Any:
        self.calls.append(method)
        if method == "createrawtransaction":
            outputs = params[1]
            self.last_data_hex = outputs[0]["data"]
            return "02000000_unsigned_" + self.last_data_hex
        if method == "fundrawtransaction":
            return {"hex": params[0] + "_funded", "fee": 0.00000250}
        if method == "signrawtransactionwithwallet":
            return {"hex": params[0] + "_signed", "complete": True}
        if method == "sendrawtransaction":
            return hashlib.sha256(params[0].encode("utf-8")).hexdigest()
        raise ValueError(f"Unexpected RPC method: {method}")


class TestMilestone4SignetAndQtProxy(unittest.TestCase):
    def test_l1_opreturn_anchor_broadcast_and_equivocation_detection(self) -> None:
        pool_id = b"\x88" * 32
        root_1 = hashlib.sha256(b"epoch-1-root").digest()
        root_evil = hashlib.sha256(b"epoch-1-equivocated-root").digest()

        ops = []
        op_pks: Dict[str, bytes] = {}
        for i in range(1, 4):
            sk = crypto.random_scalar()
            pk = crypto.point_to_bytes(crypto.mul_G(sk))
            ops.append((f"op{i}", sk))
            op_pks[f"op{i}"] = pk

        cp = PoolCheckpoint(pool_id=pool_id, epoch=1, state_root=root_1)
        # Under-quorum checkpoint must be refused before hitting RPC
        rpc = _FakeOmniRPC()
        anchorer = L1CheckpointAnchorer(rpc)  # type: ignore[arg-type]
        with self.assertRaises(PermissionError):
            anchorer.broadcast_checkpoint(cp, op_pks, quorum=2)
        self.assertEqual(rpc.calls, [])

        # Sign with 2-of-3 operators and broadcast
        ctx = cp.signing_context()
        for op_id, sk in ops[:2]:
            cp.attestations[op_id] = crypto.prove_schnorr(sk, ctx).serialize().hex()

        txid, payload_hex = anchorer.broadcast_checkpoint(cp, op_pks, quorum=2, fee_rate_btc_per_kvb=0.00002)
        self.assertEqual(len(txid), 64)
        # M4.1: payload is 48 bytes (magic || pool_tag || epoch || state_root)
        self.assertEqual(len(bytes.fromhex(payload_hex)), 48)
        self.assertEqual(
            rpc.calls,
            ["createrawtransaction", "fundrawtransaction", "signrawtransactionwithwallet", "sendrawtransaction"],
        )

        # Build exact Bitcoin OP_RETURN script (50 bytes <= 83 B MAX_OP_RETURN_RELAY)
        script = build_opreturn_script(cp)
        self.assertEqual(len(script), 50)
        self.assertLessEqual(len(script), MAX_OP_RETURN_RELAY)
        parsed = parse_opreturn_script(script)
        self.assertEqual(parsed, (cp.pool_tag(), 1, root_1))

        # Verify L1AnchorVerifier accepts valid anchor and rejects conflicting root at same epoch
        verifier = L1AnchorVerifier()
        decoded_ok = {"txid": txid, "vout": [{"n": 0, "scriptPubKey": {"hex": script.hex()}}]}
        anchors = verifier.ingest_decoded_tx(decoded_ok, block_height=210_000)
        self.assertEqual(len(anchors), 1)
        self.assertTrue(verifier.verify_checkpoint_matches_l1(cp))

        cp_evil = PoolCheckpoint(pool_id=pool_id, epoch=1, state_root=root_evil)
        decoded_evil = {
            "txid": "ff" * 32,
            "vout": [{"n": 0, "scriptPubKey": {"hex": build_opreturn_script(cp_evil).hex()}}],
        }
        with self.assertRaises(EquivocationError):
            verifier.ingest_decoded_tx(decoded_evil, block_height=210_001)

    def test_qt_proxy_security_vault_ux_and_end_to_end_l1_checkpoint_verify(self) -> None:
        # Must refuse non-localhost bind
        with self.assertRaises(ValueError):
            MastercoinQtProxy("BadBind", b"seed", auth_token="tok", host="0.0.0.0")

        token = "qt-proxy-secret-token"
        proxy = MastercoinQtProxy("MastercoinQt-Alice", b"qt-alice-seed", auth_token=token, initial_epoch=5)
        proxy.start()

        # Spin up 3 isolated operator signer daemons
        op_servers = []
        op_endpoints = []
        for i in range(1, 4):
            sk = crypto.random_scalar()
            otok = f"m4-op{i}-tok"
            srv = OperatorSignerServer(f"op{i}", sk, otok)
            srv.start()
            op_servers.append(srv)
            op_endpoints.append(RemoteOperatorEndpoint(srv.operator_id, srv.base_url, otok, srv.attest_pk))

        try:
            # Unauthorized request gets 401
            bad_client = QtProxyClient(proxy.base_url, auth_token="wrong")
            with self.assertRaises(RuntimeError) as cm:
                bad_client.request("GET", "/wallet/info")
            self.assertIn("401", str(cm.exception))

            client = QtProxyClient(proxy.base_url, auth_token=token)
            info = client.request("GET", "/wallet/info")
            self.assertEqual(info["wallet_name"], "MastercoinQt-Alice")
            self.assertEqual(info["mlkem768_ek_bytes"], 1184)
            self.assertNotIn("spend_sk", info)

            audit = client.request("GET", "/wallet/audit-key")
            self.assertTrue(audit["read_only"])
            self.assertEqual(audit["mlkem768_dk_bytes"], 2400)
            self.assertNotIn("spend_sk", audit)

            # Create Savings/Guardian Vault via Qt proxy and test rate limit
            guardian_pk = crypto.point_to_bytes(crypto.mul_G(crypto.random_scalar())).hex()
            created = client.request(
                "POST",
                "/wallet/vault/create",
                {
                    "label": "cold-omni-savings",
                    "asset_id": 1,
                    "guardian_pk": guardian_pk,
                    "delay_epochs": 2,
                    "epoch_limit": 50_000,
                    "initial_amount": 500_000,
                },
            )
            self.assertTrue(created["ok"])
            vid = created["vault_id"]

            # Within rate limit succeeds
            w_ok = client.request("POST", "/wallet/vault/withdraw", {"vault_id": vid, "amount": 40_000})
            self.assertTrue(w_ok["ok"])
            self.assertEqual(w_ok["unlock_epoch"], 7)

            # Exceeding remaining epoch limit gets 403
            with self.assertRaises(RuntimeError) as cm2:
                client.request("POST", "/wallet/vault/withdraw", {"vault_id": vid, "amount": 20_000})
            self.assertIn("403", str(cm2.exception))

            # End-to-end: 3 isolated operators sign checkpoint -> anchored on L1 -> Qt proxy verifies BOTH!
            pool_id = b"\x99" * 32
            state_root = hashlib.sha256(b"m4-final-state-root").digest()
            coord = QuorumCoordinator(op_endpoints, quorum=2)
            cp, errs = coord.collect_checkpoint(pool_id, epoch=5, state_root=state_root)
            self.assertEqual(errs, [])

            # Simulate L1 block confirmation of the 40-byte OP_RETURN anchor
            proxy.l1_verifier.ingest_decoded_tx(
                {"txid": "ab" * 32, "vout": [{"n": 0, "scriptPubKey": {"hex": build_opreturn_script(cp).hex()}}]},
                block_height=250_000,
            )

            verified = client.request(
                "POST",
                "/wallet/checkpoint/verify",
                {
                    "pool_id": pool_id.hex(),
                    "epoch": 5,
                    "state_root": state_root.hex(),
                    "attestations": cp.attestations,
                    "operator_pubkeys": {ep.operator_id: ep.attest_pk.hex() for ep in op_endpoints},
                    "quorum": 2,
                },
            )
            self.assertTrue(verified["ok"])
            self.assertTrue(verified["quorum_verified"])
            self.assertTrue(verified["l1_anchor_verified"])
            self.assertEqual(len(bytes.fromhex(verified["opreturn_hex"])), 48)
        finally:
            proxy.stop()
            for srv in op_servers:
                srv.stop()

    def test_p4_f9_reorg_rollback_and_finality_depth(self) -> None:
        pool_id = b"\x77" * 32
        root_ep1 = hashlib.sha256(b"p4-f9-epoch1").digest()
        root_ep2_orphan = hashlib.sha256(b"p4-f9-epoch2-orphan").digest()
        root_ep2_canon = hashlib.sha256(b"p4-f9-epoch2-canon").digest()

        cp1 = PoolCheckpoint(pool_id=pool_id, epoch=1, state_root=root_ep1, attestations={})
        cp2_orphan = PoolCheckpoint(pool_id=pool_id, epoch=2, state_root=root_ep2_orphan, attestations={})
        cp2_canon = PoolCheckpoint(pool_id=pool_id, epoch=2, state_root=root_ep2_canon, attestations={})

        def _tx(txid: str, cp: PoolCheckpoint) -> dict:
            return {
                "txid": txid,
                "vout": [{"n": 0, "scriptPubKey": {"hex": build_opreturn_script(cp).hex()}}],
            }

        # Fake RPC representing an active chain that experiences a 1-block reorg at height 101
        class _ReorgRPC:
            def __init__(self) -> None:
                self.chain = {
                    100: ("hash_100", [_tx("aa" * 32, cp1)]),
                    101: ("hash_101_orphan", [_tx("bb" * 32, cp2_orphan)]),
                }

            def call(self, method: str, *params):  # type: ignore[no-untyped-def]
                if method == "getblockcount":
                    return max(self.chain.keys())
                if method == "getblockhash":
                    return self.chain[int(params[0])][0]
                if method == "getblock":
                    bh = params[0]
                    for h, (h_hash, txs) in self.chain.items():
                        if h_hash == bh:
                            return {"hash": bh, "height": h, "tx": txs}
                    raise KeyError(bh)
                raise NotImplementedError(method)

        rpc = _ReorgRPC()
        verifier = L1AnchorVerifier(min_confirmations=2)
        verifier.scan_rpc(rpc, start_height=100)  # type: ignore[arg-type]

        # At tip 101: cp1 (height 100) has 2 confs (finalized); cp2_orphan (height 101) has 1 conf (not finalized)
        self.assertTrue(verifier.verify_checkpoint_matches_l1(cp1))
        self.assertFalse(verifier.verify_checkpoint_matches_l1(cp2_orphan))
        self.assertEqual(verifier.checkpoint_confirmations(cp2_orphan), 1)

        # Simulate 1-block reorg replacing height 101 and extending to height 102
        rpc.chain[101] = ("hash_101_canon", [_tx("cc" * 32, cp2_canon)])
        rpc.chain[102] = ("hash_102_canon", [])

        # scan_new_blocks MUST roll back orphaned height 101 cleanly (NO false EquivocationError!)
        verifier.scan_new_blocks(rpc)  # type: ignore[arg-type]
        self.assertEqual(verifier.last_scanned_height, 102)
        self.assertFalse(verifier.verify_checkpoint_matches_l1(cp2_orphan, min_confirmations=0))
        self.assertTrue(verifier.verify_checkpoint_matches_l1(cp2_canon))
        self.assertEqual(verifier.checkpoint_confirmations(cp2_canon), 2)


if __name__ == "__main__":
    unittest.main()
