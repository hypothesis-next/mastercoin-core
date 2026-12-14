#!/usr/bin/env python3
# Copyright (c) 2026 The Mastercoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Unit tests for 8-way (dual-on-curve r + compressed/uncompressed) QSB recovery in qsb_signet_grind.py."""

import sys
import unittest
from pathlib import Path
from unittest import mock

QSB_DIR = Path(__file__).resolve().parent
if str(QSB_DIR) not in sys.path:
    sys.path.insert(0, str(QSB_DIR))

import qsb_cloud_gpu as qcg  # noqa: E402
import qsb_signet_grind as qsg  # noqa: E402


def _encode_min_der(r_val: int, s_val: int, ht: int = 0x01) -> bytes:
    return bytes([0x30, 0x06, 0x02, 0x01, r_val, 0x02, 0x01, s_val, ht])


class TestQSBSignetGrind8Way(unittest.TestCase):
    def test_dual_on_curve_r_yields_8_encodings_vs_4_on_single_curve_r(self):
        sighash = bytes.fromhex("11" * 32)

        # Dual-on-curve r in {2, 4, 6} -> 4 recids (0, 1, 2, 3) -> 4 compressed + 4 uncompressed = 8 tries
        for r_val, s_val in [(2, 42), (4, 99), (6, 100)]:
            sig = _encode_min_der(r_val, s_val, 0x01)
            comp_only = qsg.recover_pubkeys(sighash, sig, include_uncompressed=False)
            both = qsg.recover_pubkeys(sighash, sig, include_uncompressed=True)
            self.assertEqual([rec for rec, _ in comp_only], [0, 1, 2, 3])
            self.assertEqual(len(both), 8)
            self.assertEqual(len({pk for _, pk in both}), 8)
            self.assertEqual(sum(1 for _, pk in both if len(pk) == 33), 4)
            self.assertEqual(sum(1 for _, pk in both if len(pk) == 65 and pk[0] == 0x04), 4)

            ec_const = qsg.compute_gpu_ec_constants_for_sig(sig)
            self.assertTrue(ec_const["r_plus_n_on_curve"])
            self.assertTrue(ec_const["allow_uncompressed_key_nonce"])
            self.assertIn("u2R_n_x", ec_const)
            self.assertIn("u2R_n_y", ec_const)

            # Verify u2R_n matches recid=2/3 affine addition Z +/- u2R_n
            z = int.from_bytes(sighash, "big")
            neg_z_rinv = (z * int(ec_const["neg_r_inv"], 16)) % qsg.SECP_N
            z_pt = qsg._point_mul(neg_z_rinv, qsg.SECP_G)
            u2rn = (int(ec_const["u2R_n_x"], 16), int(ec_const["u2R_n_y"], 16))
            q2 = qsg._point_add(z_pt, u2rn)
            q3 = qsg._point_add(z_pt, (u2rn[0], qsg.SECP_P - u2rn[1]))
            recovered_33 = {pk for rec, pk in comp_only if rec in (2, 3)}
            self.assertEqual(recovered_33, {qsg.compress_pubkey(q2), qsg.compress_pubkey(q3)})

        # Legacy r=1 and r=3 have r+N off-curve -> only recid 0, 1 (4 encodings total)
        for r_off in (1, 3):
            sig_off = _encode_min_der(r_off, 42, 0x01)
            both_off = qsg.recover_pubkeys(sighash, sig_off, include_uncompressed=True)
            self.assertEqual([rec for rec, _ in both_off], [0, 0, 1, 1])
            ec_off = qsg.compute_gpu_ec_constants_for_sig(sig_off)
            self.assertFalse(ec_off["r_plus_n_on_curve"])
            self.assertNotIn("u2R_n_x", ec_off)

    def test_gpu_ec_constants_pass_public_bundle_zero_secret_audit(self):
        bundle = {
            "contains_preimages": False,
            "funding_txid": "ab" * 32,
            "funding_vout": 0,
            "dest_address": "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
            "pin_sig": _encode_min_der(2, 42, 0x01).hex(),
            "sig_r1": _encode_min_der(4, 99, 0x01).hex(),
            "sig_r2": _encode_min_der(6, 100, 0x01).hex(),
            "gpu_ec_constants": {
                "pin": qsg.compute_gpu_ec_constants_for_sig(_encode_min_der(2, 42, 0x01)),
                "round1": qsg.compute_gpu_ec_constants_for_sig(_encode_min_der(4, 99, 0x01)),
                "round2": qsg.compute_gpu_ec_constants_for_sig(_encode_min_der(6, 100, 0x01)),
            },
        }
        ok, errs = qcg.audit_public_bundle(bundle)
        self.assertTrue(ok, f"Public bundle audit unexpectedly failed: {errs}")

    def test_verify_solution_accepts_uncompressed_recid3_hits(self):
        # Build a minimal valid 2-key bundle with dual-on-curve r in {2, 4, 6}
        pin_sig = _encode_min_der(2, 42, 0x01)
        sig_r1 = _encode_min_der(4, 99, 0x01)
        sig_r2 = _encode_min_der(6, 100, 0x01)
        d1 = [_encode_min_der(8, 1, 0x03), _encode_min_der(12, 2, 0x03)]
        d2 = [_encode_min_der(13, 3, 0x03), _encode_min_der(14, 4, 0x03)]
        script = (
            qsg.push_data_bytes(pin_sig)
            + qsg.push_data_bytes(sig_r1)
            + qsg.push_data_bytes(d1[0])
            + qsg.push_data_bytes(d1[1])
            + qsg.push_data_bytes(sig_r2)
            + qsg.push_data_bytes(d2[0])
            + qsg.push_data_bytes(d2[1])
        )
        bundle = {
            "tx_version": 1,
            "input_count": 2,
            "vout_count": 1,
            "qsb_input_index": 1,
            "txin0_preimage_hex": ("11" * 36) + "00" + "feffffff",
            "txin1_prefix_hex": "22" * 36,
            "serialized_output_hex": "a086010000000000" + "0151",
            "full_script_hex": script.hex(),
            "pin_sig": pin_sig.hex(),
            "sig_r1": sig_r1.hex(),
            "sig_r2": sig_r2.hex(),
            "round1_dummy_sigs": [x.hex() for x in d1],
            "round2_dummy_sigs": [x.hex() for x in d2],
            "t1_signed": 2,
            "t1_bonus": 0,
            "t2_signed": 2,
            "t2_bonus": 0,
            "hash_mode": "sha256",
        }

        seq, lt = 0xFFFFFFFE, 710000
        r1_idx, r2_idx = [0, 1], [0, 1]

        # Extract ONLY the recid=3 uncompressed (65-byte) puzzle hashes for each stage
        pin_sh = qsg.compute_legacy_sighash_all(bundle, qsg.find_and_delete(script, pin_sig), seq, lt)
        r1_sc = qsg.find_and_delete(qsg.find_and_delete(qsg.find_and_delete(script, sig_r1), d1[0]), d1[1])
        r2_sc = qsg.find_and_delete(qsg.find_and_delete(qsg.find_and_delete(script, sig_r2), d2[0]), d2[1])
        r1_sh = qsg.compute_legacy_sighash_all(bundle, r1_sc, seq, lt)
        r2_sh = qsg.compute_legacy_sighash_all(bundle, r2_sc, seq, lt)

        def _recid3_uncomp_hash(sh, sig):
            matches = [pk for rec, pk in qsg.recover_pubkeys(sh, sig, include_uncompressed=True) if rec == 3 and len(pk) == 65]
            self.assertEqual(len(matches), 1)
            return qsg.puzzle_hash(matches[0], "sha256")

        allowed_uncomp_hashes = {
            _recid3_uncomp_hash(pin_sh, pin_sig),
            _recid3_uncomp_hash(r1_sh, sig_r1),
            _recid3_uncomp_hash(r2_sh, sig_r2),
        }

        # Stub _check_puzzle_recoverable to accept ONLY the 3 recid=3 65-byte uncompressed hashes:
        # proves verify_solution reaches recid=3 uncompressed candidates in all 3 stages!
        with mock.patch.object(
            qsg,
            "_check_puzzle_recoverable",
            side_effect=lambda b, fs, ph, s, l: ph in allowed_uncomp_hashes,
        ):
            ok, msg = qsg.verify_solution(bundle, seq, lt, r1_idx, r2_idx)
            self.assertTrue(ok, msg)
            self.assertIn("pin recid=3", msg)


if __name__ == "__main__":
    unittest.main()
