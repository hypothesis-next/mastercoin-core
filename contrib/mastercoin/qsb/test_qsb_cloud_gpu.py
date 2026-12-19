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

    def test_parse_worker_specs_valid_and_negative_cases(self):
        specs = qcg.parse_worker_specs(
            "local:rtx4090:2, runpod:8x4090:8, colab:a100:2, peer:david-4060:1, morpheus, gpu_box"
        )
        self.assertEqual(
            [(s["id"], s["provider"], s["weight"]) for s in specs],
            [
                ("local:rtx4090", "local", 2),
                ("runpod:8x4090", "runpod", 8),
                ("colab:a100", "colab", 2),
                ("peer:david-4060", "peer", 1),
                ("morpheus:morpheus-1", "morpheus", 1),
                ("local:gpu_box", "local", 1),
            ],
        )

        for bad in (
            "",
            "   ",
            "local:a,local:a",  # duplicate
            "unknowncloud:box1:1",  # unknown provider
            "local:box1:0",  # non-positive weight
            "local:box1:-2",  # negative weight
            "local:box1:9999",  # exceeds MAX_WORKER_WEIGHT
            "local:box1:abc",  # non-int weight
            "local:bad label:1",  # whitespace in label
            "local:box;rm:1",  # shell metachar
            "local:my_privkey:1",  # secret-like label
            "a:b:1:extra",  # too many colons
        ):
            with self.assertRaises(ValueError, msg=f"expected ValueError for {bad!r}"):
                qcg.parse_worker_specs(bad)

    def test_fleet_plan_lifecycle_pinning_to_parallel_rounds_to_complete(self):
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            ckpt_path = Path(td) / "grind_checkpoint.json"
            ckpt = qcg.init_checkpoint(SAMPLE_PUBLIC_BUNDLE, ckpt_path)
            workers = qcg.parse_worker_specs(
                "local:rtx4090:2,runpod:8x4090:8,colab:a100:2,peer:david-4060:1"
            )

            # Phase 1: Pinning — all workers get weighted non-overlapping ranges
            plan1 = qcg.plan_multi_gpu_fleet(
                SAMPLE_PUBLIC_BUNDLE, ckpt, workers, base_size=1000, ckpt_path=ckpt_path
            )
            self.assertEqual(plan1["phase"], "pinning")
            self.assertEqual(len(plan1["assignments"]), 4)
            ranges = [(a["worker"], a["stage"], a["range_start"], a["range_end"]) for a in plan1["assignments"]]
            self.assertEqual(
                ranges,
                [
                    ("local:rtx4090", "pinning", 0, 2000),
                    ("runpod:8x4090", "pinning", 2000, 10000),
                    ("colab:a100", "pinning", 10000, 12000),
                    ("peer:david-4060", "pinning", 12000, 13000),
                ],
            )
            # Check provider-specific launch cards
            by_worker = {a["worker"]: a for a in plan1["assignments"]}
            self.assertIn("colab.research.google.com", by_worker["colab:a100"]["launch_instructions"])
            self.assertIn("QSB1:", by_worker["colab:a100"]["launch_instructions"])
            self.assertIn("grind_bundle.json", by_worker["runpod:8x4090"]["launch_instructions"])
            self.assertIn("QSB1:", by_worker["peer:david-4060"]["launch_instructions"])
            rendered = qcg.format_fleet_plan_text(plan1)
            self.assertIn("ZERO PRIVATE KEYS", rendered)
            self.assertIn("local:rtx4090", rendered)

            # Pinning solved -> Phase 2 automatically splits workers across round1 & round2 in parallel
            qcg.record_stage_hit(
                ckpt, "pinning", sequence=12345, locktime=67890, worker="runpod:8x4090", ckpt_path=ckpt_path
            )
            plan2 = qcg.plan_multi_gpu_fleet(
                SAMPLE_PUBLIC_BUNDLE, ckpt, workers, base_size=500, ckpt_path=ckpt_path
            )
            self.assertEqual(plan2["phase"], "round1_and_round2_parallel")
            self.assertEqual(plan2["fixed_sequence"], 12345)
            self.assertEqual(plan2["fixed_locktime"], 67890)
            stages = {a["worker"]: a["stage"] for a in plan2["assignments"]}
            # Greedy weight balance: runpod(8) -> round1; local(2), colab(2), peer(1) -> round2 (total 5)
            self.assertEqual(stages["runpod:8x4090"], "round1")
            self.assertEqual(stages["local:rtx4090"], "round2")
            self.assertEqual(stages["colab:a100"], "round2")
            self.assertEqual(stages["peer:david-4060"], "round2")
            # Ranges within round2 must be strictly non-overlapping
            r2_ranges = [
                (a["range_start"], a["range_end"])
                for a in plan2["assignments"]
                if a["stage"] == "round2"
            ]
            self.assertEqual(r2_ranges, [(0, 1000), (1000, 2000), (2000, 2500)])
            colab_r2 = [a for a in plan2["assignments"] if a["worker"] == "colab:a100"][0]
            self.assertIn("QSB_FIXED_SEQUENCE = 12345", colab_r2["launch_instructions"])
            self.assertIn("QSB_FIXED_LOCKTIME = 67890", colab_r2["launch_instructions"])

            # Solve round1 -> Phase 3 assigns all workers to round2_only
            qcg.record_stage_hit(
                ckpt, "round1", indices=[0, 1, 2, 3, 4, 5, 6, 7, 8], worker="runpod:8x4090", ckpt_path=ckpt_path
            )
            plan3 = qcg.plan_multi_gpu_fleet(
                SAMPLE_PUBLIC_BUNDLE, ckpt, qcg.parse_worker_specs("local:rtx4090:1,colab:a100:1"),
                base_size=500, ckpt_path=ckpt_path
            )
            self.assertEqual(plan3["phase"], "round2_only")
            self.assertTrue(all(a["stage"] == "round2" for a in plan3["assignments"]))
            self.assertEqual(
                [(a["range_start"], a["range_end"]) for a in plan3["assignments"]],
                [(2500, 3000), (3000, 3500)],
            )

            # Solve round2 -> Phase 4 complete with export-solution and assemble commands
            qcg.record_stage_hit(
                ckpt, "round2", indices=[10, 20, 30, 40, 50, 60, 70, 80, 90], worker="colab:a100", ckpt_path=ckpt_path
            )
            plan4 = qcg.plan_multi_gpu_fleet(
                SAMPLE_PUBLIC_BUNDLE, ckpt, workers, base_size=500, ckpt_path=ckpt_path
            )
            self.assertEqual(plan4["phase"], "complete")
            self.assertEqual(plan4["assignments"], [])
            self.assertIn("export-solution", plan4["export_solution_cmd"])
            self.assertIn("--sequence 12345", plan4["assemble_cmd"])
            self.assertIn("Load GPU Solution JSON", qcg.format_fleet_plan_text(plan4))

    def test_fleet_plan_pinning_cursor_domain_and_atomic_failure(self):
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            ckpt_path = Path(td) / "grind_checkpoint.json"
            ckpt = qcg.init_checkpoint(SAMPLE_PUBLIC_BUNDLE, ckpt_path)
            domain = qcg.pinning_cursor_domain()
            # The sanctioned pinning domain is far past the old u32 cursor cap.
            self.assertGreater(domain, qcg.U32_MAX + 1)
            # Pre-seed near the end of the sanctioned domain so worker 1 clamps
            # to the domain bound and worker 2 fails cleanly.
            ckpt["stage1_pinning"]["ranges_claimed"].append(
                {"start": 0, "end": domain - 10, "worker": "prev", "claimed_utc": "2026-12-13T00:00:00Z"}
            )
            workers = qcg.parse_worker_specs("local:gpu1:1,colab:gpu2:1")
            before_count = len(ckpt["stage1_pinning"]["ranges_claimed"])
            with self.assertRaises(ValueError):
                qcg.plan_multi_gpu_fleet(
                    SAMPLE_PUBLIC_BUNDLE, ckpt, workers, base_size=100, ckpt_path=ckpt_path
                )
            # Original checkpoint must not be partially mutated on error
            self.assertEqual(len(ckpt["stage1_pinning"]["ranges_claimed"]), before_count)

            # Single worker succeeds and clamps cleanly to the domain bound
            # (a range end far past U32_MAX + 1, across the old 2^32 wall).
            plan_ok = qcg.plan_multi_gpu_fleet(
                SAMPLE_PUBLIC_BUNDLE, ckpt, qcg.parse_worker_specs("local:gpu1:1"),
                base_size=100, ckpt_path=ckpt_path
            )
            self.assertEqual(plan_ok["assignments"][0]["range_start"], domain - 10)
            self.assertEqual(plan_ok["assignments"][0]["range_end"], domain)

    def test_pinning_cursor_past_u32_boundary_and_domain(self):
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            ckpt_path = Path(td) / "grind_checkpoint.json"
            ckpt = qcg.init_checkpoint(SAMPLE_PUBLIC_BUNDLE, ckpt_path)
            two32 = 2 ** 32

            # A pinning claim can start past 2^32 and is not clamped to U32_MAX + 1.
            ckpt["stage1_pinning"]["ranges_claimed"].append(
                {"start": 0, "end": two32, "worker": "prev", "claimed_utc": "2026-12-13T00:00:00Z"}
            )
            self.assertEqual(
                qcg.claim_non_overlapping_range(ckpt, "pinning", 50_000_000, worker="gpu-1", ckpt_path=ckpt_path),
                (two32, two32 + 50_000_000),
            )
            # Non-overlapping claims still hold across the old 2^32 boundary.
            self.assertEqual(
                qcg.claim_non_overlapping_range(ckpt, "pinning", 1000, worker="gpu-2", ckpt_path=ckpt_path),
                (two32 + 50_000_000, two32 + 50_001_000),
            )

            # Exhaustion raises only past the true sanctioned domain bound,
            # and a claim straddling the bound clamps to it.
            domain = qcg.pinning_cursor_domain()
            self.assertEqual(domain, (0xFFFFFFFE - 0x80000000 + 1) * 1_000_000_000)
            ckpt2 = qcg.init_checkpoint(SAMPLE_PUBLIC_BUNDLE, Path(td) / "ckpt2.json")
            ckpt2["stage1_pinning"]["ranges_claimed"].append(
                {"start": 0, "end": domain - 10, "worker": "prev", "claimed_utc": "2026-12-13T00:00:00Z"}
            )
            self.assertEqual(
                qcg.claim_non_overlapping_range(ckpt2, "pinning", 100, worker="gpu-1"),
                (domain - 10, domain),
            )
            with self.assertRaises(ValueError):
                qcg.claim_non_overlapping_range(ckpt2, "pinning", 100, worker="gpu-2")

            # A non-default lt_span scales the domain correspondingly.
            small_domain = qcg.pinning_cursor_domain(lt_span=10)
            self.assertEqual(small_domain, (0xFFFFFFFE - 0x80000000 + 1) * 10)
            self.assertEqual(qcg.pinning_cursor_domain(seq_base=0xFFFFFFFE, lt_span=7), 7)
            ckpt3 = qcg.init_checkpoint(SAMPLE_PUBLIC_BUNDLE, Path(td) / "ckpt3.json")
            ckpt3["stage1_pinning"]["ranges_claimed"].append(
                {"start": 0, "end": small_domain - 5, "worker": "prev", "claimed_utc": "2026-12-13T00:00:00Z"}
            )
            self.assertEqual(
                qcg.claim_non_overlapping_range(ckpt3, "pinning", 100, worker="gpu-1", lt_span=10),
                (small_domain - 5, small_domain),
            )
            with self.assertRaises(ValueError):
                qcg.claim_non_overlapping_range(ckpt3, "pinning", 100, worker="gpu-2", lt_span=10)

    def test_merge_checkpoints_combines_mixed_providers_and_enforces_pinning_binding(self):
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            c_pc = qcg.init_checkpoint(SAMPLE_PUBLIC_BUNDLE, tdp / "pc.json")
            qcg.claim_non_overlapping_range(c_pc, "pinning", 1000, worker="local:rtx4090")
            qcg.record_stage_hit(c_pc, "pinning", sequence=777, locktime=888, worker="local:rtx4090")

            c_colab = qcg.init_checkpoint(SAMPLE_PUBLIC_BUNDLE, tdp / "colab.json")
            qcg.claim_non_overlapping_range(c_colab, "pinning", 2000, worker="colab:a100")
            qcg.record_stage_hit(c_colab, "pinning", sequence=777, locktime=888, worker="local:rtx4090")
            qcg.claim_non_overlapping_range(c_colab, "round1", 500, worker="colab:a100")
            qcg.record_stage_hit(c_colab, "round1", indices=[1, 2, 3, 4, 5, 6, 7, 8, 9], worker="colab:a100")

            c_runpod = qcg.init_checkpoint(SAMPLE_PUBLIC_BUNDLE, tdp / "runpod.json")
            qcg.record_stage_hit(c_runpod, "pinning", sequence=777, locktime=888, worker="local:rtx4090")
            qcg.claim_non_overlapping_range(c_runpod, "round2", 800, worker="runpod:8x4090")
            qcg.record_stage_hit(
                c_runpod, "round2", indices=[11, 22, 33, 44, 55, 66, 77, 88, 99], worker="runpod:8x4090"
            )

            merged_path = tdp / "merged.json"
            merged = qcg.merge_checkpoints([c_pc, c_colab, c_runpod], out_path=merged_path)
            summary = qcg.summarize_checkpoint(merged)
            self.assertTrue(summary["ready_to_assemble"])
            self.assertEqual(merged["stage1_pinning"]["sequence"], 777)
            self.assertEqual(merged["stage1_pinning"]["locktime"], 888)
            self.assertEqual(merged["stage2_round1"]["indices"], [1, 2, 3, 4, 5, 6, 7, 8, 9])
            self.assertEqual(merged["stage3_round2"]["indices"], [11, 22, 33, 44, 55, 66, 77, 88, 99])
            self.assertEqual(len(merged["stage1_pinning"]["ranges_claimed"]), 2)
            self.assertTrue(merged_path.exists())

            # Negative 1: Mismatched bundle_sha256 rejected
            other_bundle = dict(SAMPLE_PUBLIC_BUNDLE)
            other_bundle["funding_vout"] = 7
            c_other = qcg.init_checkpoint(other_bundle, tdp / "other.json")
            with self.assertRaises(ValueError):
                qcg.merge_checkpoints([c_pc, c_other])

            # Negative 2: Conflicting pinning rejected by default; prefer_first MUST drop mismatched round1/round2!
            c_alt = qcg.init_checkpoint(SAMPLE_PUBLIC_BUNDLE, tdp / "alt.json")
            qcg.record_stage_hit(c_alt, "pinning", sequence=999, locktime=111, worker="peer:david")
            qcg.record_stage_hit(c_alt, "round1", indices=[0, 2, 4, 6, 8, 10, 12, 14, 16], worker="peer:david")
            qcg.record_stage_hit(c_alt, "round2", indices=[1, 3, 5, 7, 9, 11, 13, 15, 17], worker="peer:david")

            with self.assertRaises(ValueError):
                qcg.merge_checkpoints([c_pc, c_alt])

            merged_pref = qcg.merge_checkpoints([c_pc, c_alt], prefer_first=True)
            self.assertEqual(merged_pref["stage1_pinning"]["sequence"], 777)
            self.assertEqual(merged_pref["stage1_pinning"]["locktime"], 888)
            # Round 1 & Round 2 from c_alt (bound to 999/111) MUST NOT be imported!
            self.assertEqual(merged_pref["stage2_round1"]["status"], "pending")
            self.assertIsNone(merged_pref["stage2_round1"]["indices"])
            self.assertEqual(merged_pref["stage3_round2"]["status"], "pending")
            self.assertIsNone(merged_pref["stage3_round2"]["indices"])

            # Negative 3: Conflicting round1 indices (same pinning) rejected by default, resolved with prefer_first
            c_colab_alt = qcg.init_checkpoint(SAMPLE_PUBLIC_BUNDLE, tdp / "colab_alt.json")
            qcg.record_stage_hit(c_colab_alt, "pinning", sequence=777, locktime=888, worker="local:rtx4090")
            qcg.record_stage_hit(
                c_colab_alt, "round1", indices=[2, 4, 6, 8, 10, 12, 14, 16, 18], worker="vast:box1"
            )
            with self.assertRaises(ValueError):
                qcg.merge_checkpoints([c_colab, c_colab_alt])
            merged_r1_pref = qcg.merge_checkpoints([c_colab, c_colab_alt], prefer_first=True)
            self.assertEqual(merged_r1_pref["stage2_round1"]["indices"], [1, 2, 3, 4, 5, 6, 7, 8, 9])

            # Negative 4: Secret injection rejected
            poisoned = dict(c_pc)
            poisoned["wallet_secret"] = "leaked"
            with self.assertRaises(ValueError):
                qcg.merge_checkpoints([c_pc, poisoned])

    def test_export_qt_solution_and_cli_e2e(self):
        import subprocess
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            bundle_path = tdp / "grind_bundle.json"
            bundle_path.write_text(json.dumps(SAMPLE_PUBLIC_BUNDLE), encoding="utf-8")
            script = str(QSB_DIR / "qsb_cloud_gpu.py")

            # Incomplete checkpoint refuses export-solution cleanly on CLI (exit 1, no traceback)
            ckpt_a = tdp / "a.json"
            ckpt_b = tdp / "b.json"
            res = subprocess.run(
                [
                    sys.executable, script, "fleet", "plan",
                    "--bundle", str(bundle_path),
                    "--checkpoint", str(ckpt_a),
                    "--workers", "local:rtx4090:2,colab:a100:2",
                    "--size", "1000",
                    "--json",
                ],
                capture_output=True, text=True, check=True,
            )
            plan_json = json.loads(res.stdout)
            self.assertEqual(plan_json["phase"], "pinning")
            self.assertEqual(len(plan_json["assignments"]), 2)

            bad_cli = subprocess.run(
                [sys.executable, script, "checkpoint", "export-solution", "--checkpoint", str(ckpt_a)],
                capture_output=True, text=True,
            )
            self.assertEqual(bad_cli.returncode, 1)
            self.assertIn("ERROR:", bad_cli.stderr)
            self.assertNotIn("Traceback", bad_cli.stderr)

            with self.assertRaises(ValueError):
                qcg.export_qt_solution(qcg.load_checkpoint(ckpt_a))

            # Record pinning + round1 on ckpt_a, pinning + round2 on ckpt_b, merge, then export-solution
            subprocess.run(
                [
                    sys.executable, script, "checkpoint", "record-hit",
                    "--checkpoint", str(ckpt_a), "--stage", "pinning",
                    "--sequence", "4242", "--locktime", "90001", "--worker", "local:rtx4090",
                ],
                check=True, capture_output=True, text=True,
            )
            subprocess.run(
                [
                    sys.executable, script, "checkpoint", "record-hit",
                    "--checkpoint", str(ckpt_a), "--stage", "round1",
                    "--indices", "[0,1,2,3,4,5,6,7,8]", "--worker", "colab:a100",
                ],
                check=True, capture_output=True, text=True,
            )
            subprocess.run(
                [sys.executable, script, "checkpoint", "init", "--bundle", str(bundle_path), "--checkpoint", str(ckpt_b)],
                check=True, capture_output=True, text=True,
            )
            subprocess.run(
                [
                    sys.executable, script, "checkpoint", "record-hit",
                    "--checkpoint", str(ckpt_b), "--stage", "pinning",
                    "--sequence", "4242", "--locktime", "90001", "--worker", "local:rtx4090",
                ],
                check=True, capture_output=True, text=True,
            )
            subprocess.run(
                [
                    sys.executable, script, "checkpoint", "record-hit",
                    "--checkpoint", str(ckpt_b), "--stage", "round2",
                    "--indices", "[10,20,30,40,50,60,70,80,90]", "--worker", "runpod:8x4090",
                ],
                check=True, capture_output=True, text=True,
            )

            merged_path = tdp / "merged.json"
            res_merge = subprocess.run(
                [
                    sys.executable, script, "checkpoint", "merge",
                    "--out", str(merged_path), str(ckpt_a), str(ckpt_b),
                ],
                check=True, capture_output=True, text=True,
            )
            self.assertTrue(json.loads(res_merge.stdout)["ready_to_assemble"])

            sol_path = tdp / "gpu_solution.json"
            res_sol = subprocess.run(
                [
                    sys.executable, script, "checkpoint", "export-solution",
                    "--checkpoint", str(merged_path), "--out", str(sol_path),
                ],
                check=True, capture_output=True, text=True,
            )
            self.assertIn("Load GPU Solution JSON", res_sol.stdout)
            sol = json.loads(sol_path.read_text(encoding="utf-8"))
            self.assertEqual(sol["schema"], qcg.SOLUTION_SCHEMA)
            self.assertEqual(sol["locktime"], 90001)
            self.assertEqual(sol["sequence"], 4242)
            self.assertEqual(sol["round1_indices"], [0, 1, 2, 3, 4, 5, 6, 7, 8])
            self.assertEqual(sol["round2_indices"], [10, 20, 30, 40, 50, 60, 70, 80, 90])
            # Must not emit conflicting Qt alias keys
            for alias in ("nLockTime", "qsb_sequence", "r1", "r2"):
                self.assertNotIn(alias, sol)


if __name__ == "__main__":
    unittest.main()
