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
        self.assertGreaterEqual(len(nb.get("cells", [])), 3)
        joined = "\n".join("".join(c.get("source", [])) for c in nb["cells"])
        self.assertIn("SECURITY STOP", joined)
        self.assertIn("QSB1:", joined)


if __name__ == "__main__":
    unittest.main()
