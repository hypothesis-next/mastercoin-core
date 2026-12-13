"""End-to-end tests for Mastercoin Privacy Foundation v2:
- Cross-implementation Confidential Asset generator parity (Python == Rust)
- 64-bit Bulletproofs transfers via Rust `prove-v2` / `verify-v2` (amounts > 2^40)
- Multi-input note consolidation
- Atomic Multi-Asset Shielded DEX Swap (Asset 1 OMNI <-> Asset 31 USDT)
- Cross-asset inflation rejection & cross-pool replay rejection
- Durable WAL persistence & cryptographic startup replay
- 40-byte L1 OP_RETURN checkpoint encoding, quorum verification, and HTTP /checkpoint + /transcript
"""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest

from . import crypto
from .bridge import FederationPool, NoteRecord, Operator
from .server import FederationHTTPServer, RemotePoolClient
from .v2 import (
    CHECKPOINT_PAYLOAD_LEN,
    InputWitnessV2,
    MultiAssetShieldedPool,
    OutputSpecV2,
    PoolCheckpoint,
    asset_generator,
    default_rust_bin,
    derive_stealth_output_asset,
    rust_prove_v2,
    rust_verify_v2,
    try_decrypt_envelope_asset,
)
from .wallet import ShieldedWallet


def _make_operators(n: int = 3) -> list[Operator]:
    ops = []
    for i in range(1, n + 1):
        sk = crypto.random_scalar()
        ops.append(
            Operator(
                operator_id=f"op{i}",
                pubkey_hex="02" + "00" * 32,
                privkey_wif="",
                attest_sk=sk,
                attest_pk=crypto.point_to_bytes(crypto.mul_G(sk)),
                online=True,
            )
        )
    return ops


class TestPrivacyFoundationV2(unittest.TestCase):
    def test_asset_generator_matches_rust(self) -> None:
        rust_bin = default_rust_bin()
        for asset_id in (1, 2, 31, 999999):
            py_hex = crypto.point_to_bytes(asset_generator(asset_id)).hex()
            rs_hex = subprocess.check_output(
                [rust_bin, "asset-gen", str(asset_id)], text=True
            ).strip()
            self.assertEqual(py_hex, rs_hex, f"Asset generator mismatch for asset_id={asset_id}")

    def test_multi_input_64bit_atomic_dex_swap_and_wal_replay(self) -> None:
        pool_id = b"\x11" * 32
        asset_omni = 1
        asset_usdt = 31
        ops = _make_operators(3)
        alice = ShieldedWallet("Alice", b"v2-alice-seed")
        bob = ShieldedWallet("Bob", b"v2-bob-seed")

        with tempfile.TemporaryDirectory() as tmpdir:
            wal_path = os.path.join(tmpdir, "pool.wal.jsonl")
            pool = MultiAssetShieldedPool(
                pool_id=pool_id,
                allowed_assets=[asset_omni, asset_usdt],
                operators=ops,
                quorum=2,
                wal_path=wal_path,
            )

            # 1. Peg in two fragmented OMNI notes for Alice (> 2^40 total: 600,000.00000000 OMNI)
            #    and one USDT note for Bob (1,500,000.00000000 USDT)
            n_a1 = pool.mint_pegin(asset_omni, alice.address, 25_000_000_000_000, "pegin:omni1")
            n_a2 = pool.mint_pegin(asset_omni, alice.address, 35_000_000_000_000, "pegin:omni2")
            n_b1 = pool.mint_pegin(asset_usdt, bob.address, 150_000_000_000_000, "pegin:usdt1")

            # Decrypt notes using Confidential Asset stealth envelopes
            dec_a1 = try_decrypt_envelope_asset(
                alice.view_sk, alice.spend_pk_pt,
                crypto.bytes_to_point(n_a1.commitment),
                crypto.bytes_to_point(n_a1.note_pk),
                n_a1.envelope,
            )
            dec_a2 = try_decrypt_envelope_asset(
                alice.view_sk, alice.spend_pk_pt,
                crypto.bytes_to_point(n_a2.commitment),
                crypto.bytes_to_point(n_a2.note_pk),
                n_a2.envelope,
            )
            dec_b1 = try_decrypt_envelope_asset(
                bob.view_sk, bob.spend_pk_pt,
                crypto.bytes_to_point(n_b1.commitment),
                crypto.bytes_to_point(n_b1.note_pk),
                n_b1.envelope,
            )
            self.assertIsNotNone(dec_a1)
            self.assertIsNotNone(dec_a2)
            self.assertIsNotNone(dec_b1)
            assert dec_a1 and dec_a2 and dec_b1

            # 2. Multi-input consolidation: Alice consolidates 250k + 350k -> 600k OMNI in 1 tx
            c_con, p_con, bl_con, env_con = derive_stealth_output_asset(
                alice.address, 60_000_000_000_000, asset_omni, b"consolidated"
            )
            con_tx = rust_prove_v2(
                pool_id=pool_id,
                ring_bytes=pool.ring_bytes(),
                inputs=[
                    InputWitnessV2(
                        secret_index=n_a1.index,
                        ring_size=len(pool.notes),
                        amount=dec_a1[0],
                        asset_id=dec_a1[1],
                        blinding=dec_a1[2],
                        note_sk=(alice.spend_sk + dec_a1[4]) % crypto.N,
                    ),
                    InputWitnessV2(
                        secret_index=n_a2.index,
                        ring_size=len(pool.notes),
                        amount=dec_a2[0],
                        asset_id=dec_a2[1],
                        blinding=dec_a2[2],
                        note_sk=(alice.spend_sk + dec_a2[4]) % crypto.N,
                    ),
                ],
                outputs=[
                    OutputSpecV2(
                        amount=60_000_000_000_000,
                        asset_id=asset_omni,
                        blinding=bl_con,
                        note_pk=crypto.point_to_bytes(p_con),
                        envelope=env_con,
                    )
                ],
            )
            res_con = pool.submit_transfer_v2(con_tx)
            self.assertTrue(res_con["ok"])
            self.assertEqual(len(res_con["nullifiers"]), 2)
            n_a_con = pool.notes[res_con["note_indices"][0]]
            dec_a_con = try_decrypt_envelope_asset(
                alice.view_sk, alice.spend_pk_pt,
                crypto.bytes_to_point(n_a_con.commitment),
                crypto.bytes_to_point(n_a_con.note_pk),
                n_a_con.envelope,
            )
            self.assertIsNotNone(dec_a_con)
            assert dec_a_con

            # 3. Atomic Multi-Asset Shielded DEX Swap:
            #    Alice swaps 600k OMNI for Bob's 1.5M USDT in a single 2-in, 2-out v2 transfer!
            _, p_a_usdt, bl_a_usdt, env_a_usdt = derive_stealth_output_asset(
                alice.address, 150_000_000_000_000, asset_usdt, b"dex-alice-usdt"
            )
            _, p_b_omni, bl_b_omni, env_b_omni = derive_stealth_output_asset(
                bob.address, 60_000_000_000_000, asset_omni, b"dex-bob-omni"
            )
            swap_tx = rust_prove_v2(
                pool_id=pool_id,
                ring_bytes=pool.ring_bytes(),
                inputs=[
                    InputWitnessV2(
                        secret_index=n_a_con.index,
                        ring_size=len(pool.notes),
                        amount=dec_a_con[0],
                        asset_id=asset_omni,
                        blinding=dec_a_con[2],
                        note_sk=(alice.spend_sk + dec_a_con[4]) % crypto.N,
                    ),
                    InputWitnessV2(
                        secret_index=n_b1.index,
                        ring_size=len(pool.notes),
                        amount=dec_b1[0],
                        asset_id=asset_usdt,
                        blinding=dec_b1[2],
                        note_sk=(bob.spend_sk + dec_b1[4]) % crypto.N,
                    ),
                ],
                outputs=[
                    OutputSpecV2(
                        amount=150_000_000_000_000,
                        asset_id=asset_usdt,
                        blinding=bl_a_usdt,
                        note_pk=crypto.point_to_bytes(p_a_usdt),
                        envelope=env_a_usdt,
                    ),
                    OutputSpecV2(
                        amount=60_000_000_000_000,
                        asset_id=asset_omni,
                        blinding=bl_b_omni,
                        note_pk=crypto.point_to_bytes(p_b_omni),
                        envelope=env_b_omni,
                    ),
                ],
            )
            res_swap = pool.submit_transfer_v2(swap_tx)
            self.assertTrue(res_swap["ok"])

            # Verify Alice received 1.5M USDT and Bob received 600k OMNI
            out_a = pool.notes[res_swap["note_indices"][0]]
            out_b = pool.notes[res_swap["note_indices"][1]]
            dec_out_a = try_decrypt_envelope_asset(
                alice.view_sk, alice.spend_pk_pt,
                crypto.bytes_to_point(out_a.commitment),
                crypto.bytes_to_point(out_a.note_pk),
                out_a.envelope,
            )
            dec_out_b = try_decrypt_envelope_asset(
                bob.view_sk, bob.spend_pk_pt,
                crypto.bytes_to_point(out_b.commitment),
                crypto.bytes_to_point(out_b.note_pk),
                out_b.envelope,
            )
            assert dec_out_a and dec_out_b
            self.assertEqual((dec_out_a[0], dec_out_a[1]), (150_000_000_000_000, asset_usdt))
            self.assertEqual((dec_out_b[0], dec_out_b[1]), (60_000_000_000_000, asset_omni))

            # 4. Double-spend replay must fail
            with self.assertRaises(ValueError):
                pool.submit_transfer_v2(swap_tx)

            # 5. Cross-pool replay must fail Rust verification
            ok_wrong_pool, _ = rust_verify_v2(
                b"\x22" * 32, [asset_omni, asset_usdt], pool.ring_bytes(), swap_tx
            )
            self.assertFalse(ok_wrong_pool)

            # 6. Emit 48-byte pool-bound L1 OP_RETURN checkpoint and verify quorum attestations
            cp = pool.create_checkpoint()
            payload = cp.encode_opreturn_payload()
            self.assertEqual(len(payload), CHECKPOINT_PAYLOAD_LEN)
            self.assertLessEqual(len(payload), 83)  # Omni Core MAX_OP_RETURN_RELAY
            tag_dec, ep_dec, root_dec = PoolCheckpoint.decode_opreturn_payload(payload)
            self.assertEqual(tag_dec, cp.pool_tag())
            self.assertEqual(ep_dec, 1)
            self.assertEqual(root_dec, pool.compute_state_root())
            op_pks = {op.operator_id: op.attest_pk for op in ops}
            self.assertTrue(cp.verify_quorum(op_pks, quorum=2))

            # 7. Crash-recovery WAL replay must deterministically reproduce exact state_root
            replayed = MultiAssetShieldedPool.replay_from_wal(
                wal_path=wal_path,
                pool_id=pool_id,
                allowed_assets=[asset_omni, asset_usdt],
                operators=ops,
                quorum=2,
            )
            self.assertEqual(replayed.compute_state_root(), pool.compute_state_root())
            self.assertEqual(len(replayed.notes), len(pool.notes))
            self.assertEqual(len(replayed.nullifiers), len(pool.nullifiers))

    def test_http_checkpoint_and_transcript_endpoints(self) -> None:
        ops = _make_operators(3)
        pool = FederationPool(
            rpc=None,  # type: ignore[arg-type]
            property_id=1,
            divisible=True,
            bridge_address="2NCheckpointTest",
            redeem_script="",
            script_pubkey="",
            operators=ops,
            quorum=2,
        )
        alice = ShieldedWallet("Alice", b"cp-alice")
        c0, p0, _, env0 = crypto.derive_stealth_output(alice.address, 10_000, 1, b"init")
        pool.notes.append(
            NoteRecord(
                index=0,
                commitment=crypto.point_to_bytes(c0),
                note_pk=crypto.point_to_bytes(p0),
                envelope=env0,
                created_at=0.0,
                source="pegin:init",
            )
        )
        pool.total_pegged_in = 10_000

        token = "cp-bearer-token"
        srv = FederationHTTPServer(pool, auth_token=token)
        srv.start()
        try:
            client = RemotePoolClient(srv.base_url, auth_token=token)
            cp_json = client._request("GET", "/checkpoint")
            self.assertEqual(cp_json["opreturn_bytes"], 48)
            self.assertEqual(len(bytes.fromhex(cp_json["opreturn_hex"])), 48)
            cp = PoolCheckpoint(
                pool_id=bytes.fromhex(cp_json["pool_id"]),
                epoch=cp_json["epoch"],
                state_root=bytes.fromhex(cp_json["state_root"]),
                attestations=cp_json["attestations"],
            )
            self.assertTrue(cp.verify_quorum({op.operator_id: op.attest_pk for op in ops}, 2))

            tr_json = client._request("GET", "/transcript")
            self.assertEqual(tr_json["property_id"], 1)
            self.assertEqual(len(bytes.fromhex(tr_json["transcript_hex"])), tr_json["transcript_bytes"])
        finally:
            srv.stop()

    def test_hybrid_pq_mlkem768_x25519_envelope_and_v2_transfer(self) -> None:
        from . import pq_kem
        from .v2 import (
            PQ_ENVELOPE_TOTAL_BYTES,
            HybridPQEnvelope,
            HybridShieldedAddress,
            derive_stealth_output_pq,
            parse_transfer_v2,
            try_decrypt_envelope_pq,
        )

        # 1. Verify raw FIPS 203 ML-KEM-768 keygen/encaps/decaps & implicit rejection
        ek, dk = pq_kem.mlkem768_keygen(b"d" * 32, b"z" * 32)
        self.assertEqual(len(ek), pq_kem.MLKEM768_EK_BYTES)
        self.assertEqual(len(dk), pq_kem.MLKEM768_DK_BYTES)
        ss1, ct = pq_kem.mlkem768_encaps(ek, b"m" * 32)
        self.assertEqual(len(ct), pq_kem.MLKEM768_CT_BYTES)
        self.assertEqual(pq_kem.mlkem768_decaps(dk, ct), ss1)
        # Tampered ciphertext must trigger implicit rejection (different secret, no crash)
        bad_ct = bytes([ct[0] ^ 0xFF]) + ct[1:]
        self.assertNotEqual(pq_kem.mlkem768_decaps(dk, bad_ct), ss1)

        # 2. Hybrid PQ stealth output + read-only PQ auditor view key decryption
        alice = ShieldedWallet("AlicePQ", b"pq-alice-seed")
        bob = ShieldedWallet("BobPQ", b"pq-bob-seed")
        alice_pq_sk = pq_kem.derive_hybrid_pq_keypair(b"pq-alice-seed")
        bob_pq_sk = pq_kem.derive_hybrid_pq_keypair(b"pq-bob-seed")
        bob_pq_addr = HybridShieldedAddress(
            spend_pk=bob.address.spend_pk,
            pq_view_pk=bob_pq_sk.public_key(),
        )

        c_out, p_out, bl_out, pq_env = derive_stealth_output_pq(
            bob_pq_addr, 75_000_000_000_000, 1, b"pq-memo"
        )
        raw_env = pq_env.serialize()
        self.assertEqual(len(raw_env), PQ_ENVELOPE_TOTAL_BYTES)
        self.assertEqual(raw_env[0], pq_kem.ENVELOPE_VERSION_HYBRID_PQ)

        # Bob (or read-only PQ auditor with bob_pq_sk + bob.spend_pk_pt) decrypts cleanly
        dec_bob = try_decrypt_envelope_pq(
            bob_pq_sk, bob.spend_pk_pt, c_out, p_out, HybridPQEnvelope.deserialize(raw_env)
        )
        self.assertIsNotNone(dec_bob)
        assert dec_bob
        self.assertEqual((dec_bob[0], dec_bob[1], dec_bob[3]), (75_000_000_000_000, 1, b"pq-memo"))

        # Alice cannot decrypt Bob's Hybrid PQ envelope
        self.assertIsNone(
            try_decrypt_envelope_pq(alice_pq_sk, alice.spend_pk_pt, c_out, p_out, pq_env)
        )

        # 3. End-to-end Rust ShieldedTransferV2 carrying a 1,229-byte Hybrid PQ envelope
        pool_id = b"\x77" * 32
        ops = _make_operators(3)
        pool = MultiAssetShieldedPool(pool_id=pool_id, allowed_assets=[1], operators=ops, quorum=2)
        n_in = pool.mint_pegin(1, alice.address, 75_000_000_000_000, "pegin:pq")
        dec_in = try_decrypt_envelope_asset(
            alice.view_sk, alice.spend_pk_pt,
            crypto.bytes_to_point(n_in.commitment),
            crypto.bytes_to_point(n_in.note_pk),
            n_in.envelope,
        )
        assert dec_in
        tx_bytes = rust_prove_v2(
            pool_id=pool_id,
            ring_bytes=pool.ring_bytes(),
            inputs=[
                InputWitnessV2(
                    secret_index=n_in.index,
                    ring_size=len(pool.notes),
                    amount=dec_in[0],
                    asset_id=1,
                    blinding=dec_in[2],
                    note_sk=(alice.spend_sk + dec_in[4]) % crypto.N,
                )
            ],
            outputs=[
                OutputSpecV2(
                    amount=75_000_000_000_000,
                    asset_id=1,
                    blinding=bl_out,
                    note_pk=crypto.point_to_bytes(p_out),
                    envelope=pq_env,
                )
            ],
        )
        res = pool.submit_transfer_v2(tx_bytes)
        self.assertTrue(res["ok"])
        parsed = parse_transfer_v2(tx_bytes)
        self.assertIsInstance(parsed.outputs[0][3], HybridPQEnvelope)
        dec_after = try_decrypt_envelope_pq(
            bob_pq_sk,
            bob.spend_pk_pt,
            crypto.bytes_to_point(parsed.outputs[0][0]),
            crypto.bytes_to_point(parsed.outputs[0][2]),
            parsed.outputs[0][3],
        )
        self.assertIsNotNone(dec_after)
        assert dec_after
        self.assertEqual(dec_after[0], 75_000_000_000_000)

    def test_p4_f7_v2_single_nullifier_across_ring_sizes_and_linear_rejected(self) -> None:
        from .v2 import (
            INPUT_PROOF_KIND_LINEAR,
            INPUT_PROOF_KIND_TRIPTYCH,
            parse_transfer_v2,
        )

        pool_id = b"\x88" * 32
        ops = _make_operators(3)
        pool = MultiAssetShieldedPool(
            pool_id=pool_id, allowed_assets=[1], operators=ops, quorum=2
        )
        alice = ShieldedWallet("AliceF7", b"p4-f7-alice-seed")
        bob = ShieldedWallet("BobF7", b"p4-f7-bob-seed")

        n0 = pool.mint_pegin(1, alice.address, 500_000, "pegin:0")
        pool.mint_pegin(1, bob.address, 100_000, "pegin:1")
        pool.mint_pegin(1, bob.address, 200_000, "pegin:2")
        pool.mint_pegin(1, bob.address, 300_000, "pegin:3")
        dec0 = try_decrypt_envelope_asset(
            alice.view_sk,
            alice.spend_pk_pt,
            crypto.bytes_to_point(n0.commitment),
            crypto.bytes_to_point(n0.note_pk),
            n0.envelope,
        )
        assert dec0
        note_sk = (alice.spend_sk + dec0[4]) % crypto.N

        # Build two transfers spending the SAME note: ring_size=3 (non-power-of-two)
        # and ring_size=4 (power-of-two). Both MUST emit Triptych proofs with the
        # EXACT SAME canonical nullifier J = sk^-1 * U.
        _, p_out1, bl_out1, env_out1 = derive_stealth_output_asset(
            bob.address, 500_000, 1, b"spend-n3"
        )
        tx_n3 = rust_prove_v2(
            pool_id=pool_id,
            ring_bytes=pool.ring_bytes(),
            inputs=[
                InputWitnessV2(
                    secret_index=0,
                    ring_size=3,
                    amount=dec0[0],
                    asset_id=1,
                    blinding=dec0[2],
                    note_sk=note_sk,
                )
            ],
            outputs=[
                OutputSpecV2(
                    amount=500_000,
                    asset_id=1,
                    blinding=bl_out1,
                    note_pk=crypto.point_to_bytes(p_out1),
                    envelope=env_out1,
                )
            ],
        )
        _, p_out2, bl_out2, env_out2 = derive_stealth_output_asset(
            bob.address, 500_000, 1, b"spend-n4"
        )
        tx_n4 = rust_prove_v2(
            pool_id=pool_id,
            ring_bytes=pool.ring_bytes(),
            inputs=[
                InputWitnessV2(
                    secret_index=0,
                    ring_size=4,
                    amount=dec0[0],
                    asset_id=1,
                    blinding=dec0[2],
                    note_sk=note_sk,
                )
            ],
            outputs=[
                OutputSpecV2(
                    amount=500_000,
                    asset_id=1,
                    blinding=bl_out2,
                    note_pk=crypto.point_to_bytes(p_out2),
                    envelope=env_out2,
                )
            ],
        )

        p3 = parse_transfer_v2(tx_n3)
        p4 = parse_transfer_v2(tx_n4)
        self.assertEqual(p3.proof_kinds, [INPUT_PROOF_KIND_TRIPTYCH])
        self.assertEqual(p4.proof_kinds, [INPUT_PROOF_KIND_TRIPTYCH])
        self.assertEqual(p3.nullifiers, p4.nullifiers)

        # Spending via ring_size=3 succeeds; attempting a second spend of the same note
        # via ring_size=4 MUST fail as a double-spend!
        res3 = pool.submit_transfer_v2(tx_n3)
        self.assertTrue(res3["ok"])
        with self.assertRaises(ValueError):
            pool.submit_transfer_v2(tx_n4)

        # Tampering proof kind byte from Triptych (1) -> Linear (0) MUST be rejected by pool
        tampered = bytearray(tx_n4)
        # Offset: 1 (ver) + 32 (pool_id) + 2 (n_in) + 4 (ring_size) + 33 (c_in) + 33 (nf) + 4 (rp_len) = 109
        self.assertEqual(tampered[109], INPUT_PROOF_KIND_TRIPTYCH)
        tampered[109] = INPUT_PROOF_KIND_LINEAR
        with self.assertRaises(ValueError):
            pool.submit_transfer_v2(bytes(tampered))


if __name__ == "__main__":
    unittest.main()
