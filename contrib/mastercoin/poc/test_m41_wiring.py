"""M4.1 doc-vs-code wiring tests.

Group 1 (Python side): Merkle-tree state roots in the v2 pool and the
minimal M2 pool consumer (`ShieldedPoolM2`). Rust-side Triptych wiring is
covered by the poc-rs unit tests (test_v2_triptych_wired_for_power_of_two_rings,
test_v2_non_power_of_two_uses_padded_triptych_single_nullifier,
test_m2_triptych_wired_for_power_of_two_decoy_ring).
"""

from __future__ import annotations

import hashlib
import unittest

from . import crypto, pq_kem
from .m2 import IncrementalMerkleTree, hash_note_leaf, verify_merkle_proof
from .m2_pool import ShieldedPoolM2
from .v2 import HybridShieldedAddress, MultiAssetShieldedPool
from .wallet import ShieldedWallet


def _make_pq_wallet(name: str, seed: bytes):
    w = ShieldedWallet(name, seed)
    pq_sk = pq_kem.derive_hybrid_pq_keypair(seed)
    pq_addr = HybridShieldedAddress(spend_pk=w.address.spend_pk, pq_view_pk=pq_sk.public_key())
    return w, pq_sk, pq_addr


class TestM41MerkleStateRoot(unittest.TestCase):
    def test_pool_state_root_uses_merkle_note_tree(self) -> None:
        operators = []
        pool = MultiAssetShieldedPool(
            pool_id=b"\x41" * 32, allowed_assets=[1], operators=operators, quorum=1
        )
        alice, _sk, _addr = _make_pq_wallet("Alice", b"m41-merkle-alice")
        for i in range(5):
            pool.mint_pegin(1, alice.address, 10_000 + i, source=f"test:{i}")

        # Independent recomputation of the documented construction
        tree = IncrementalMerkleTree()
        for n in pool.notes:
            tree.append(hash_note_leaf(n.commitment, n.note_pk))
        nf_tree = IncrementalMerkleTree()
        h = hashlib.sha256()
        h.update(b"Mastercoin:PoolRoot:v2")
        h.update(pool.pool_id)
        import struct

        for aid in sorted(pool.allowed_assets):
            h.update(
                struct.pack(
                    ">IQQ",
                    aid,
                    pool.pegged_in_by_asset.get(aid, 0),
                    pool.pegged_out_by_asset.get(aid, 0),
                )
            )
        h.update(tree.root())
        h.update(nf_tree.root())
        self.assertEqual(pool.compute_state_root(), h.digest())
        self.assertEqual(pool.note_tree_root(), tree.root())

        # Inclusion proof for a note verifies against the pool's tree root
        proof = pool.prove_note_inclusion(3)
        leaf = hash_note_leaf(pool.notes[3].commitment, pool.notes[3].note_pk)
        self.assertTrue(verify_merkle_proof(leaf, proof, pool.note_tree_root()))


class TestM41M2PoolConsumer(unittest.TestCase):
    def test_mint_scan_spend_chain(self) -> None:
        pool_id = b"\x42" * 32
        pool = ShieldedPoolM2(pool_id, [1, 31], decoy_ring_size=8)
        alice, alice_pq_sk, alice_addr = _make_pq_wallet("Alice", b"m41-m2-alice")
        bob, bob_pq_sk, bob_addr = _make_pq_wallet("Bob", b"m41-m2-bob")

        root0 = pool.compute_state_root()
        alice_note = None
        for i in range(8):
            if i == 3:
                alice_note = pool.mint_pegin(alice_addr, 1_000_000, 1, b"m41:alice")
            else:
                pool.mint_pegin(bob_addr, 500 + i, 1, b"m41:dummy")
        self.assertNotEqual(pool.compute_state_root(), root0)
        assert alice_note is not None

        owned = pool.scan_owned_notes(alice_pq_sk, alice.spend_sk, alice.spend_pk_pt)
        self.assertEqual(len(owned), 1)
        idx, amount, asset_id, _bl, _sk = owned[0]
        self.assertEqual((idx, amount, asset_id), (alice_note.index, 1_000_000, 1))

        tx_bytes = pool.build_transfer(
            inputs=owned,
            outputs=[
                (bob_addr, 400_000, 1, b"m41:pay"),
                (alice_addr, 600_000, 1, b"m41:chg"),
            ],
        )
        new_indices = pool.submit_transfer(tx_bytes)
        self.assertEqual(len(new_indices), 2)

        bob_owned = pool.scan_owned_notes(bob_pq_sk, bob.spend_sk, bob.spend_pk_pt)
        bob_amounts = sorted(a for _i, a, _aid, _b, _s in bob_owned)
        self.assertIn(400_000, bob_amounts)
        alice_owned2 = pool.scan_owned_notes(alice_pq_sk, alice.spend_sk, alice.spend_pk_pt)
        self.assertEqual([a for _i, a, _aid, _b, _s in alice_owned2], [600_000])

        # Replay of the same transfer must be rejected (nullifier spent)
        with self.assertRaises(ValueError):
            pool.submit_transfer(tx_bytes)


class TestM41PQEnvelopes(unittest.TestCase):
    def test_long_memo_block_padding_and_roundtrip(self) -> None:
        from .v2 import (
            PQ_ENVELOPE_TOTAL_BYTES,
            HybridPQEnvelope,
            derive_stealth_output_pq,
            try_decrypt_envelope_pq,
        )

        _w, pq_sk, pq_addr = _make_pq_wallet("PQ", b"m41-pq-long-memo")
        # Short memo: legacy one-block size is preserved exactly
        c1, p1, _b1, env1 = derive_stealth_output_pq(pq_addr, 123_456, 1, b"short")
        self.assertEqual(len(env1.serialize()), PQ_ENVELOPE_TOTAL_BYTES)
        # 200-byte memo: no ValueError; envelope grows by whole 80 B blocks
        long_memo = bytes(range(200))
        c2, p2, _b2, env2 = derive_stealth_output_pq(pq_addr, 654_321, 1, long_memo)
        raw = env2.serialize()
        self.assertGreater(len(raw), PQ_ENVELOPE_TOTAL_BYTES)
        self.assertEqual((len(raw) - PQ_ENVELOPE_TOTAL_BYTES) % 80, 0)
        env2_rt = HybridPQEnvelope.deserialize(raw)
        self.assertEqual(env2_rt.serialize(), raw)
        w = _w
        dec = try_decrypt_envelope_pq(pq_sk, w.spend_pk_pt, c2, p2, env2_rt)
        self.assertIsNotNone(dec)
        assert dec is not None
        self.assertEqual((dec[0], dec[1], dec[3]), (654_321, 1, long_memo))
        dec1 = try_decrypt_envelope_pq(pq_sk, w.spend_pk_pt, c1, p1, env1)
        self.assertIsNotNone(dec1)

    def test_mint_pegin_pq_path_and_wal_replay(self) -> None:
        import os
        import tempfile

        from .v2 import HybridPQEnvelope, try_decrypt_envelope_pq

        w, pq_sk, pq_addr = _make_pq_wallet("Peg", b"m41-pq-pegin")
        with tempfile.TemporaryDirectory() as td:
            wal = os.path.join(td, "wal.jsonl")
            pool = MultiAssetShieldedPool(
                pool_id=b"\x43" * 32, allowed_assets=[1], operators=[], quorum=1, wal_path=wal
            )
            rec = pool.mint_pegin(1, pq_addr, 777_000, source="pegin-pq-test")
            self.assertIsInstance(rec.envelope, HybridPQEnvelope)
            dec = try_decrypt_envelope_pq(
                pq_sk,
                w.spend_pk_pt,
                crypto.bytes_to_point(rec.commitment),
                crypto.bytes_to_point(rec.note_pk),
                rec.envelope,
            )
            self.assertIsNotNone(dec)
            assert dec is not None
            self.assertEqual(dec[0], 777_000)
            root = pool.compute_state_root()

            replayed = MultiAssetShieldedPool.replay_from_wal(
                wal, pool_id=b"\x43" * 32, allowed_assets=[1], operators=[], quorum=1
            )
            self.assertEqual(len(replayed.notes), 1)
            self.assertIsInstance(replayed.notes[0].envelope, HybridPQEnvelope)
            self.assertEqual(replayed.compute_state_root(), root)

    def test_audit_key_returns_usable_mlkem_dk(self) -> None:
        from .qt_proxy import MastercoinQtProxy, QtProxyClient
        from .v2 import derive_stealth_output_pq, try_decrypt_envelope_pq

        proxy = MastercoinQtProxy(
            "M41-Audit", b"m41-audit-seed", auth_token="<redacted>", initial_epoch=1
        )
        try:
            proxy.start()
            client = QtProxyClient(proxy.base_url, auth_token="<redacted>")
            audit = client.request("GET", "/wallet/audit-key")
            self.assertEqual(audit["mlkem768_dk_bytes"], 2400)
            self.assertEqual(len(bytes.fromhex(audit["mlkem768_dk"])), 2400)
            self.assertNotIn("spend_sk", audit)
            # Reconstruct an auditor secret key purely from the response
            auditor_sk = pq_kem.HybridPQSecretKey(
                x25519_sk=bytes.fromhex(audit["x25519_view_sk"]),
                x25519_pk=proxy.pq_addr.pq_view_pk.x25519_pk,
                mlkem768_dk=bytes.fromhex(audit["mlkem768_dk"]),
                mlkem768_ek=proxy.pq_addr.pq_view_pk.mlkem768_ek,
            )
            c, p, _b, env = derive_stealth_output_pq(proxy.pq_addr, 42_000, 1, b"audit-me")
            dec = try_decrypt_envelope_pq(
                auditor_sk, proxy.wallet.spend_pk_pt, c, p, env
            )
            self.assertIsNotNone(dec)
            assert dec is not None
            self.assertEqual(dec[0], 42_000)
        finally:
            proxy.stop()


class TestM41VaultPoolSettlement(unittest.TestCase):
    def _pool_and_engine(self):
        from .v2 import MultiAssetShieldedPool
        from .vault import SavingsVaultEngine

        pool = MultiAssetShieldedPool(
            pool_id=b"\x44" * 32, allowed_assets=[1], operators=[], quorum=1
        )
        dummy, _sk, _addr = _make_pq_wallet("Dummy", b"m41-vault-dummy")
        for i in range(3):
            pool.mint_pegin(1, dummy.address, 1_000 + i, source=f"seed:{i}")
        engine = SavingsVaultEngine(initial_epoch=1, pool=pool)
        return pool, engine

    def test_finalize_and_clawback_consume_pool_nullifiers(self) -> None:
        from .vault import VaultPolicy

        pool, engine = self._pool_and_engine()
        owner, _osk, owner_pq_addr = _make_pq_wallet("Owner", b"m41-vault-owner")
        guardian = ShieldedWallet("Guardian", b"m41-vault-guardian")
        policy = VaultPolicy(
            vault_id=b"\x51" * 32,
            asset_id=1,
            owner_spend_pk=owner.address.spend_pk,
            guardian_pk=guardian.address.spend_pk,
            delay_epochs=2,
            epoch_limit=10_000_000,
        )
        rec = engine.create_vault(policy, 500_000)
        self.assertIsNotNone(rec.escrow_note_index)
        escrow_idx = rec.escrow_note_index
        self.assertEqual(len(pool.notes), 4)  # 3 seeds + escrow

        ctx = engine.withdraw_auth_context(policy, 200_000, owner_pq_addr.spend_pk, 1)
        sig = crypto.prove_schnorr(owner.spend_sk, ctx)
        pw = engine.initiate_withdrawal(policy.vault_id, 200_000, owner_pq_addr, sig)
        engine.advance_epoch(2)
        nf_before = len(pool.nullifiers)
        note = engine.finalize_withdrawal(policy.vault_id, pw.withdrawal_id)
        self.assertEqual(note.reason, "withdrawal")
        # Settlement consumed exactly one nullifier (the old escrow note)
        self.assertEqual(len(pool.nullifiers), nf_before + 1)
        # The recipient note is a real pool note; the change escrow exists
        self.assertIsNotNone(rec.escrow_note_index)
        self.assertNotEqual(rec.escrow_note_index, escrow_idx)
        self.assertEqual(len(pool.notes), 6)  # + recipient + change escrow
        recip = [n for n in pool.notes if n.commitment == note.commitment]
        self.assertEqual(len(recip), 1)

        # Second vault: guardian clawback sweeps the escrow through the pool
        policy2 = VaultPolicy(
            vault_id=b"\x52" * 32,
            asset_id=1,
            owner_spend_pk=owner.address.spend_pk,
            guardian_pk=guardian.address.spend_pk,
            delay_epochs=5,
            epoch_limit=10_000_000,
        )
        rec2 = engine.create_vault(policy2, 300_000)
        ctx2 = engine.withdraw_auth_context(policy2, 100_000, owner_pq_addr.spend_pk, 3)
        sig2 = crypto.prove_schnorr(owner.spend_sk, ctx2)
        engine.initiate_withdrawal(policy2.vault_id, 100_000, owner_pq_addr, sig2)
        recovery, _rsk, recovery_addr = _make_pq_wallet("Recovery", b"m41-vault-recovery")
        cctx = engine.clawback_auth_context(policy2, recovery_addr.spend_pk, 3)
        gsig = crypto.prove_schnorr(guardian.spend_sk, cctx)
        nf_before2 = len(pool.nullifiers)
        recovered, cnote = engine.guardian_clawback(policy2.vault_id, recovery_addr, gsig)
        self.assertEqual(recovered, 300_000)
        self.assertEqual(cnote.reason, "guardian_clawback")
        self.assertEqual(len(pool.nullifiers), nf_before2 + 1)
        self.assertIsNone(rec2.escrow_note_index)
        self.assertTrue(rec2.frozen)


class TestM41CFDAlignment(unittest.TestCase):
    def _spec(self):
        from .cfd import CFDContractSpec, OracleFeed

        feed = OracleFeed("oracle-1", b"m41-cfd-oracle")
        long_w, _ls, long_addr = _make_pq_wallet("Long", b"m41-cfd-long")
        short_w, _ss, short_addr = _make_pq_wallet("Short", b"m41-cfd-short")
        spec = CFDContractSpec(
            contract_id=b"\x61" * 32,
            asset_id=1,
            collateral_long=400_000,
            collateral_short=600_000,
            strike_price_e8=100_000_00000000,
            expiry_epoch=3,
            timeout_epoch=9,
            oracle_pk=feed.oracle_pk,
            long_address=long_addr,
            short_address=short_addr,
        )
        return feed, long_w, short_w, spec

    def test_contract_hash_commits_to_documented_fields(self) -> None:
        import hashlib as _hl
        import struct as _st

        _feed, _lw, _sw, spec = self._spec()
        h = _hl.sha256()
        h.update(b"Mastercoin:CFDContract:v2")
        h.update(spec.oracle_pk)
        h.update(spec.contract_id)
        h.update(_st.pack(">Q", spec.expiry_epoch))
        h.update(spec.payout_curve_hash())
        h.update(spec.long_address.pq_view_pk.x25519_pk + spec.long_address.pq_view_pk.mlkem768_ek)
        h.update(spec.short_address.pq_view_pk.x25519_pk + spec.short_address.pq_view_pk.mlkem768_ek)
        h.update(_st.pack(">IQ", spec.asset_id, spec.timeout_epoch))
        self.assertEqual(spec.contract_hash(), h.digest())
        # Payout curve hash binds the strike: a different strike is a different contract
        from dataclasses import replace

        spec2 = replace(spec, strike_price_e8=spec.strike_price_e8 + 1)
        self.assertNotEqual(spec.contract_hash(), spec2.contract_hash())

    def test_oracle_settle_and_cooperative_close(self) -> None:
        from .cfd import ShieldedCFDEngine

        feed, long_w, short_w, spec = self._spec()
        engine = ShieldedCFDEngine(initial_epoch=1)
        engine.open_contract(spec)
        engine.advance_epoch(2)  # epoch 3 == expiry
        att = feed.sign_price(spec.contract_id, 3, 110_000_00000000)  # +10%
        (payout_long, payout_short), outputs = engine.settle_with_oracle(att)
        self.assertEqual(payout_long + payout_short, spec.total_collateral)
        self.assertGreater(payout_long, spec.collateral_long)
        self.assertEqual(len(outputs), 2)

        # Cooperative close on a fresh contract: both signatures required
        _f2, _l2, _s2, spec2 = self._spec()
        from dataclasses import replace

        spec2 = replace(spec2, contract_id=b"\x62" * 32)
        engine2 = ShieldedCFDEngine(initial_epoch=1)
        engine2.open_contract(spec2)
        ctx = engine2.close_auth_context(spec2, 1)
        long_sig = crypto.prove_schnorr(long_w.spend_sk, ctx)
        bad_sig = crypto.prove_schnorr(short_w.spend_sk, b"wrong-context")
        with self.assertRaises(PermissionError):
            engine2.cooperative_close(spec2.contract_id, long_sig, bad_sig)
        short_sig = crypto.prove_schnorr(short_w.spend_sk, ctx)
        outs = engine2.cooperative_close(spec2.contract_id, long_sig, short_sig)
        self.assertEqual(len(outs), 2)
        with self.assertRaises(ValueError):
            engine2.cooperative_close(spec2.contract_id, long_sig, short_sig)


class TestM41QtProxyRoutes(unittest.TestCase):
    def test_vault_finalize_clawback_and_cfd_routes(self) -> None:
        from .cfd import OracleFeed
        from .qt_proxy import MastercoinQtProxy, QtProxyClient

        guardian = ShieldedWallet("Guardian", b"m41-proxy-guardian")
        proxy = MastercoinQtProxy(
            "M41-Proxy", b"m41-proxy-seed", auth_token="<redacted>", initial_epoch=5
        )
        try:
            proxy.start()
            client = QtProxyClient(proxy.base_url, auth_token="<redacted>")
            created = client.request(
                "POST",
                "/wallet/vault/create",
                {
                    "label": "m41-vault",
                    "asset_id": 1,
                    "guardian_pk": guardian.address.spend_pk.hex(),
                    "delay_epochs": 2,
                    "epoch_limit": 10_000_000,
                    "initial_amount": 250_000,
                },
            )
            self.assertTrue(created["ok"])
            vid = created["vault_id"]
            wd = client.request(
                "POST", "/wallet/vault/withdraw", {"vault_id": vid, "amount": 100_000}
            )
            self.assertTrue(wd["ok"])
            client.request("POST", "/wallet/epoch/advance", {"delta": 2})
            fin = client.request(
                "POST",
                "/wallet/vault/finalize",
                {"vault_id": vid, "withdrawal_id": wd["withdrawal_id"]},
            )
            self.assertTrue(fin["ok"])
            self.assertEqual(fin["reason"], "withdrawal")

            # Guardian clawback route on a second vault
            created2 = client.request(
                "POST",
                "/wallet/vault/create",
                {
                    "label": "m41-vault-2",
                    "asset_id": 1,
                    "guardian_pk": guardian.address.spend_pk.hex(),
                    "delay_epochs": 3,
                    "epoch_limit": 10_000_000,
                    "initial_amount": 90_000,
                },
            )
            vid2 = created2["vault_id"]
            rec2 = proxy.vault_engine.vaults[bytes.fromhex(vid2)]
            cctx = proxy.vault_engine.clawback_auth_context(
                rec2.policy, proxy.pq_addr.spend_pk, proxy.vault_engine.current_epoch
            )
            gsig = crypto.prove_schnorr(guardian.spend_sk, cctx)
            claw = client.request(
                "POST",
                "/wallet/vault/clawback",
                {"vault_id": vid2, "guardian_sig_hex": gsig.serialize().hex()},
            )
            self.assertTrue(claw["ok"])
            self.assertEqual(claw["recovered"], 90_000)

            # CFD open + settle routes
            _sw, _ssk, short_addr = _make_pq_wallet("Short", b"m41-proxy-short")
            feed = OracleFeed("oracle-1", b"m41-proxy-oracle")
            opened = client.request(
                "POST",
                "/wallet/cfd/open",
                {
                    "label": "m41-cfd",
                    "asset_id": 1,
                    "collateral_long": 100_000,
                    "collateral_short": 100_000,
                    "strike_price_e8": 100_000_00000000,
                    "expiry_epoch": 5,
                    "timeout_epoch": 12,
                    "oracle_pk": feed.oracle_pk.hex(),
                    "short_spend_pk": short_addr.spend_pk.hex(),
                    "short_x25519_pk": short_addr.pq_view_pk.x25519_pk.hex(),
                    "short_mlkem768_ek": short_addr.pq_view_pk.mlkem768_ek.hex(),
                },
            )
            self.assertTrue(opened["ok"])
            cid = opened["contract_id"]
            att = feed.sign_price(bytes.fromhex(cid), 7, 100_000_00000000)
            settled = client.request(
                "POST",
                "/wallet/cfd/settle",
                {
                    "contract_id": cid,
                    "epoch": 7,
                    "price_e8": 100_000_00000000,
                    "oracle_sig_hex": att.signature.serialize().hex(),
                },
            )
            self.assertTrue(settled["ok"])
            self.assertEqual(settled["payout_long"] + settled["payout_short"], 200_000)
            listing = client.request("GET", "/wallet/cfds")
            self.assertEqual(len(listing["contracts"]), 1)
            self.assertTrue(listing["contracts"][0]["settled"])
        finally:
            proxy.stop()


class _FakeChainRPC:
    """Minimal OmniRPC-shaped fake serving getblockcount/getblockhash/getblock."""

    def __init__(self, blocks):
        self.blocks = blocks  # list of list of decoded txs

    def call(self, method, *params):
        if method == "getblockcount":
            return len(self.blocks) - 1
        if method == "getblockhash":
            return f"hash{params[0]}"
        if method == "getblock":
            height = int(str(params[0]).removeprefix("hash"))
            return {"tx": self.blocks[height]}
        raise ValueError(f"unexpected RPC {method}")


class TestM41L1AnchorPoolBinding(unittest.TestCase):
    def _cp(self, pool_id: bytes, epoch: int, root: bytes):
        from .v2 import PoolCheckpoint

        return PoolCheckpoint(pool_id=pool_id, epoch=epoch, state_root=root)

    def test_pool_bound_anchors_do_not_collide_across_pools(self) -> None:
        from .l1_anchor import (
            EquivocationError,
            L1AnchorVerifier,
            build_opreturn_script,
            parse_opreturn_script,
        )

        pool_a, pool_b = b"\x71" * 32, b"\x72" * 32
        root_a, root_b = b"\xa1" * 32, b"\xb2" * 32
        cp_a = self._cp(pool_a, 7, root_a)
        cp_b = self._cp(pool_b, 7, root_b)  # same epoch, different pool+root

        verifier = L1AnchorVerifier()
        for cp in (cp_a, cp_b):
            tx = {
                "txid": "cd" * 32,
                "vout": [{"n": 0, "scriptPubKey": {"hex": build_opreturn_script(cp).hex()}}],
            }
            verifier.ingest_decoded_tx(tx, block_height=100)
        self.assertTrue(verifier.verify_checkpoint_matches_l1(cp_a))
        self.assertTrue(verifier.verify_checkpoint_matches_l1(cp_b))
        # A checkpoint from pool A carrying pool B's root must not verify
        self.assertFalse(verifier.verify_checkpoint_matches_l1(self._cp(pool_a, 7, root_b)))

        # Same pool, same epoch, different root -> equivocation
        cp_evil = self._cp(pool_a, 7, root_b)
        tx_evil = {
            "txid": "ef" * 32,
            "vout": [{"n": 0, "scriptPubKey": {"hex": build_opreturn_script(cp_evil).hex()}}],
        }
        with self.assertRaises(EquivocationError):
            verifier.ingest_decoded_tx(tx_evil, block_height=101)

        # Legacy 40-byte scripts still parse (pool_tag None)
        import struct as _st

        from .v2 import CHECKPOINT_MAGIC

        legacy_payload = CHECKPOINT_MAGIC + _st.pack(">I", 3) + root_a
        legacy_script = bytes([0x6A, len(legacy_payload)]) + legacy_payload
        self.assertEqual(parse_opreturn_script(legacy_script), (None, 3, root_a))

    def test_rpc_block_scanning_ingestion(self) -> None:
        from .l1_anchor import L1AnchorVerifier, build_opreturn_script

        pool_id = b"\x73" * 32
        root = b"\xc3" * 32
        cp = self._cp(pool_id, 1, root)
        anchor_tx = {
            "txid": "ab" * 32,
            "vout": [{"n": 0, "scriptPubKey": {"hex": build_opreturn_script(cp).hex()}}],
        }
        plain_tx = {"txid": "00" * 32, "vout": [{"n": 0, "scriptPubKey": {"hex": "0014" + "11" * 20}}]}
        rpc = _FakeChainRPC(blocks=[[plain_tx], [], [anchor_tx]])
        verifier = L1AnchorVerifier()
        self.assertFalse(verifier.verify_checkpoint_matches_l1(cp))
        found = verifier.scan_rpc(rpc)  # type: ignore[arg-type]
        self.assertEqual(found, 1)
        self.assertEqual(verifier.last_scanned_height, 2)
        self.assertTrue(verifier.verify_checkpoint_matches_l1(cp))
        # Incremental scan finds nothing new
        self.assertEqual(verifier.scan_new_blocks(rpc), 0)  # type: ignore[arg-type]

    def test_server_v2_routes(self) -> None:
        import time as _time

        from .bridge import FederationPool, NoteRecord, Operator
        from .server import FederationHTTPServer, RemotePoolClient
        from .v2 import MultiAssetShieldedPool

        operators = []
        for i in range(1, 4):
            sk = crypto.random_scalar()
            operators.append(
                Operator(
                    operator_id=f"op{i}",
                    pubkey_hex="02" + "00" * 32,
                    privkey_wif="",
                    attest_sk=sk,
                    attest_pk=crypto.point_to_bytes(crypto.mul_G(sk)),
                    online=True,
                )
            )
        pool_v1 = FederationPool(
            rpc=None,  # type: ignore[arg-type]
            property_id=3,
            divisible=True,
            bridge_address="2NTestBridge",
            redeem_script="",
            script_pubkey="",
            operators=operators,
            quorum=2,
        )
        pool_v2 = MultiAssetShieldedPool(
            pool_id=b"\x74" * 32, allowed_assets=[1], operators=operators, quorum=2
        )
        alice, _sk, _addr = _make_pq_wallet("V2Srv", b"m41-server-v2")
        pool_v2.mint_pegin(1, alice.address, 12_345, source="srv:test")

        srv = FederationHTTPServer(pool_v1, auth_token="<redacted>", pool_v2=pool_v2)
        srv.start()
        try:
            client = RemotePoolClient(srv.base_url, auth_token="<redacted>")
            status = client._request("GET", "/v2/status")
            self.assertEqual(status["pool_id"], pool_v2.pool_id.hex())
            self.assertEqual(status["notes"], 1)
            self.assertEqual(status["state_root"], pool_v2.compute_state_root().hex())
            cp_json = client._request("GET", "/v2/checkpoint")
            self.assertEqual(cp_json["pool_id"], pool_v2.pool_id.hex())
            self.assertEqual(cp_json["opreturn_bytes"], 48)
            self.assertEqual(len(cp_json["attestations"]), 3)
            # v1 routes still serve the v1 pool
            v1_status = client._request("GET", "/status")
            self.assertEqual(v1_status["property_id"], 3)
        finally:
            srv.stop()


if __name__ == "__main__":
    unittest.main()
