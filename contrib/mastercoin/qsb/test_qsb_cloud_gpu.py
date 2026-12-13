#!/usr/bin/env python3
# Copyright (c) 2026 The Mastercoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Unit tests for contrib/mastercoin/qsb/qsb_cloud_gpu.py and qsb_colab_grinder.ipynb."""

import json
import sys
import unittest
from pathlib import Path

QSB_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(QSB_DIR))

import qsb_cloud_gpu as qcg  # noqa: E402


SAMPLE_PUBLIC_BUNDLE = {
    "funding_txid": "a" * 64,
    "funding_vout": 0,
    "funding_value_sat": 100000,
    "helper_txid": "b" * 64,
    "helper_vout": 1,
    "helper_value_sat": 50000,
    "dest_address": "qst1exampledestination",
    "dest_is_qsb": True,
    "output_value_sat": 119000,
    "fee_sat": 31000,
    "pin_sig": "300602010102010101",
    "sig_r1": "300602010102010101",
    "sig_r2": "300602010102010101",
    "txin0_preimage_hex": "00" * 40,
    "helpers_preimage_hex": "00" * 40,
    "contains_preimages": False,
}


class TestQsbCloudGpu(unittest.TestCase):
    def test_valid_public_bundle_passes_audit(self):
        ok, errs = qcg.audit_public_bundle(SAMPLE_PUBLIC_BUNDLE)
        self.assertTrue(ok, errs)
        self.assertEqual(errs, [])

    def test_rejects_secret_fields_top_level_and_nested(self):
        for bad_key in ("hors_preimages", "privkey", "wallet_secret", "mnemonic", "seed_hex", "wif"):
            poisoned = dict(SAMPLE_PUBLIC_BUNDLE)
            poisoned[bad_key] = "deadbeef"
            ok, errs = qcg.audit_public_bundle(poisoned)
            self.assertFalse(ok, f"expected {bad_key} to be rejected")
            self.assertTrue(any("REFUSED" in e for e in errs))

        nested = dict(SAMPLE_PUBLIC_BUNDLE)
        nested["extra"] = {"inner": [{"private_key": "0x1234"}]}
        ok, errs = qcg.audit_public_bundle(nested)
        self.assertFalse(ok)
        self.assertTrue(any("private_key" in e for e in errs))

        flagged = dict(SAMPLE_PUBLIC_BUNDLE)
        flagged["contains_preimages"] = True
        ok, errs = qcg.audit_public_bundle(flagged)
        self.assertFalse(ok)
        self.assertTrue(any("contains_preimages" in e for e in errs))

    def test_rejects_missing_or_malformed_txid(self):
        bad = dict(SAMPLE_PUBLIC_BUNDLE)
        bad["funding_txid"] = "not-hex"
        ok, _ = qcg.audit_public_bundle(bad)
        self.assertFalse(ok)

    def test_compact_token_roundtrip_and_refusal(self):
        tok = qcg.encode_bundle_token(SAMPLE_PUBLIC_BUNDLE)
        self.assertTrue(tok.startswith("QSB1:"))
        decoded = qcg.decode_bundle_token(tok)
        self.assertEqual(decoded["funding_txid"], SAMPLE_PUBLIC_BUNDLE["funding_txid"])
        self.assertEqual(decoded["dest_address"], SAMPLE_PUBLIC_BUNDLE["dest_address"])

        with self.assertRaises(ValueError):
            qcg.decode_bundle_token("INVALID:abc")

        poisoned = dict(SAMPLE_PUBLIC_BUNDLE)
        poisoned["preimage_0"] = "ff"
        with self.assertRaises(ValueError):
            qcg.encode_bundle_token(poisoned)

    def test_copy_paste_commands_for_colab_and_generic(self):
        colab_cmd = qcg.build_copy_paste_command(SAMPLE_PUBLIC_BUNDLE, provider="colab")
        self.assertIn("colab.research.google.com", colab_cmd)
        self.assertIn("QSB1:", colab_cmd)

        runpod_cmd = qcg.build_copy_paste_command(SAMPLE_PUBLIC_BUNDLE, provider="generic")
        self.assertIn("grind_bundle.json", runpod_cmd)

    def test_colab_notebook_is_valid_json_with_secret_guard(self):
        nb_path = QSB_DIR / "qsb_colab_grinder.ipynb"
        nb = json.loads(nb_path.read_text(encoding="utf-8"))
        self.assertEqual(nb.get("nbformat"), 4)
        self.assertGreaterEqual(len(nb.get("cells", [])), 4)
        joined = "\n".join("".join(c.get("source", [])) for c in nb["cells"])
        self.assertIn("SECURITY STOP", joined)
        self.assertIn("helpers_preimage_hex", joined)
        self.assertIn("QSB1:", joined)
        self.assertIn("ENABLE_DRIVE_CHECKPOINT", joined)
        self.assertIn("qsb-grind-checkpoint-v1", joined)

    def test_checkpoint_init_idempotent_and_bundle_binding(self):
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            ckpt_path = Path(td) / "nested" / "grind_checkpoint.json"
            ckpt1 = qcg.init_checkpoint(SAMPLE_PUBLIC_BUNDLE, ckpt_path)
            self.assertTrue(ckpt_path.exists())
            self.assertEqual(ckpt1["schema"], qcg.CHECKPOINT_SCHEMA)
            self.assertEqual(ckpt1["stage1_pinning"]["status"], "pending")

            # Idempotent reload for the exact same bundle
            ckpt2 = qcg.init_checkpoint(SAMPLE_PUBLIC_BUNDLE, ckpt_path)
            self.assertEqual(ckpt2["bundle_sha256"], ckpt1["bundle_sha256"])

            # Different bundle must be refused against existing checkpoint
            other = dict(SAMPLE_PUBLIC_BUNDLE)
            other["funding_vout"] = 99
            with self.assertRaises(ValueError):
                qcg.init_checkpoint(other, ckpt_path)

    def test_checkpoint_non_overlapping_ranges_and_stage_gating(self):
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            ckpt_path = Path(td) / "grind_checkpoint.json"
            ckpt = qcg.init_checkpoint(SAMPLE_PUBLIC_BUNDLE, ckpt_path)

            # Cannot claim round1/round2 before pinning is solved
            with self.assertRaises(ValueError):
                qcg.claim_non_overlapping_range(ckpt, "round1", 1000, ckpt_path=ckpt_path)
            with self.assertRaises(ValueError):
                qcg.claim_non_overlapping_range(ckpt, "round2", 1000, ckpt_path=ckpt_path)
            with self.assertRaises(ValueError):
                qcg.claim_non_overlapping_range(ckpt, "pinning", 0, ckpt_path=ckpt_path)
            with self.assertRaises(ValueError):
                qcg.claim_non_overlapping_range(ckpt, "pinning", True, ckpt_path=ckpt_path)

            # Sequential non-overlapping range claims across restarts/workers
            self.assertEqual(
                qcg.claim_non_overlapping_range(ckpt, "pinning", 1000, worker="colab-1", ckpt_path=ckpt_path),
                (0, 1000),
            )
            self.assertEqual(
                qcg.claim_non_overlapping_range(ckpt, "pinning", 2500, worker="rtx4060", ckpt_path=ckpt_path),
                (1000, 3500),
            )

            # Reload from disk (simulating crash/reboot) and verify cursor persisted
            reloaded = qcg.load_checkpoint(ckpt_path)
            self.assertEqual(
                qcg.claim_non_overlapping_range(reloaded, "pinning", 500, worker="runpod-1", ckpt_path=ckpt_path),
                (3500, 4000),
            )

    def test_checkpoint_full_resume_lifecycle_parallel_stages_and_assemble_cmd(self):
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            ckpt_path = Path(td) / "grind_checkpoint.json"
            ckpt = qcg.init_checkpoint(SAMPLE_PUBLIC_BUNDLE, ckpt_path)

            # Cannot assemble before all 3 stages solved
            with self.assertRaises(ValueError):
                qcg.build_assemble_command(ckpt)

            # Reject bool or out-of-range sequence/locktime
            with self.assertRaises(ValueError):
                qcg.record_stage_hit(ckpt, "pinning", sequence=True, locktime=10)
            with self.assertRaises(ValueError):
                qcg.record_stage_hit(ckpt, "pinning", sequence=-1, locktime=10)

            # Solve Stage 1 (Pinning)
            qcg.record_stage_hit(
                ckpt, "pinning", sequence=42, locktime=9001, worker="colab-a100", wall_secs=120.5, ckpt_path=ckpt_path
            )
            s1 = qcg.summarize_checkpoint(ckpt)
            self.assertEqual(s1["completed_stages"], 1)
            self.assertTrue(s1["can_run_round1_round2_in_parallel"])
            self.assertEqual(s1["next_stages"], ["round1", "round2"])
            self.assertFalse(s1["ready_to_assemble"])

            # Pinning already solved -> claiming pinning range rejected
            with self.assertRaises(ValueError):
                qcg.claim_non_overlapping_range(ckpt, "pinning", 100)

            # Round 1 & Round 2 ranges can now be claimed independently
            self.assertEqual(qcg.claim_non_overlapping_range(ckpt, "round1", 500, ckpt_path=ckpt_path), (0, 500))
            self.assertEqual(qcg.claim_non_overlapping_range(ckpt, "round2", 800, ckpt_path=ckpt_path), (0, 800))

            # Validate HORS indices (must be 9 distinct ints in [0, 149])
            for bad_indices in (
                [0, 1, 2],  # too few
                [0, 0, 1, 2, 3, 4, 5, 6, 7],  # duplicate
                [0, 1, 2, 3, 4, 5, 6, 7, 150],  # out of range
                [0, 1, 2, 3, 4, 5, 6, 7, True],  # bool
            ):
                with self.assertRaises(ValueError):
                    qcg.record_stage_hit(ckpt, "round1", indices=bad_indices)

            # Solve Round 1 and Round 2
            qcg.record_stage_hit(
                ckpt, "round1", indices=[0, 1, 2, 3, 4, 5, 6, 7, 8], worker="gpu-a", ckpt_path=ckpt_path
            )
            qcg.record_stage_hit(
                ckpt, "round2", indices=[10, 20, 30, 40, 50, 60, 70, 80, 90], worker="gpu-b", ckpt_path=ckpt_path
            )

            reloaded = qcg.load_checkpoint(ckpt_path)
            final_summary = qcg.summarize_checkpoint(reloaded)
            self.assertTrue(final_summary["ready_to_assemble"])
            self.assertEqual(final_summary["completed_stages"], 3)
            self.assertEqual(final_summary["next_stages"], [])

            cmd = qcg.build_assemble_command(reloaded, bundle_path="my bundle.json")
            self.assertIn("--bundle 'my bundle.json'", cmd)
            self.assertIn("--sequence 42", cmd)
            self.assertIn("--locktime 9001", cmd)
            self.assertIn("--round1-indices '[0,1,2,3,4,5,6,7,8]'", cmd)
            self.assertIn("--round2-indices '[10,20,30,40,50,60,70,80,90]'", cmd)
            self.assertIn("--test-accept", cmd)

    def test_checkpoint_refuses_secret_fields_on_save(self):
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            ckpt_path = Path(td) / "grind_checkpoint.json"
            ckpt = qcg.init_checkpoint(SAMPLE_PUBLIC_BUNDLE, ckpt_path)
            ckpt["leaked_privkey"] = "deadbeef"
            with self.assertRaises(ValueError):
                qcg.save_checkpoint_atomic(ckpt_path, ckpt)


if __name__ == "__main__":
    unittest.main()
