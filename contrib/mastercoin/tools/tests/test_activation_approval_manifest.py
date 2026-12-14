"""Unit & adversarial tests for activation_approval_manifest.py.

Adopted from Ductor (github.com/ductor-io/ductor, PRs #175, #186, #201) by Alex Gibson (realtydev), Apache-2.0, re-implemented for mastercoin-core.
"""
import copy
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import activation_approval_manifest as aam  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[4]
VALID_REPLAY_SHA256 = "a1b2c3d4" * 8


def _valid_stm_manifest():
    return {
        "schema": "mastercoin.activation-approval-manifest/v1",
        "network": "mainnet",
        "target_gate": "MSC_SEND_TO_MANY_BLOCK",
        "feature_id": 19,
        "activation_block": 930000,
        "min_client_version": 12000100,
        "stage0_replay_sha256": VALID_REPLAY_SHA256,
        "approvals": [
            {
                "actor_id": "steward-alice",
                "actor_roles": ["steward-multisig-signer", "release-maintainer"],
                "approved_at_utc": "2026-12-14T01:30:00Z",
                "decision": "approve",
            }
        ],
    }


class TestActivationApprovalManifest(unittest.TestCase):
    def _make_counter_callback(self):
        state = {"calls": 0, "payloads": []}

        def _cb(manifest):
            state["calls"] += 1
            state["payloads"].append(copy.deepcopy(manifest))
            return {"signed": True, "gate": manifest["target_gate"]}

        return state, _cb

    def test_valid_planned_feature_gate_executes_callback_once(self):
        state, cb = self._make_counter_callback()
        manifest = _valid_stm_manifest()
        result = aam.authorize_and_execute_signing(
            manifest=manifest,
            expected_network="mainnet",
            repo_root=REPO_ROOT,
            sign_callback=cb,
            required_quorum=1,
        )
        self.assertEqual(state["calls"], 1)
        self.assertEqual(result, {"signed": True, "gate": "MSC_SEND_TO_MANY_BLOCK"})

    def test_valid_planned_height_only_gate_with_null_feature_id(self):
        state, cb = self._make_counter_callback()
        manifest = _valid_stm_manifest()
        manifest["target_gate"] = "AUTHORITY_ROTATION_BLOCK"
        manifest["feature_id"] = None
        manifest["approvals"].append({
            "actor_id": "steward-bob",
            "actor_roles": ["steward-multisig-signer"],
            "approved_at_utc": "2026-12-14T01:35:00+00:00",
            "decision": "approve",
        })
        result = aam.authorize_and_execute_signing(
            manifest=manifest,
            expected_network="mainnet",
            repo_root=REPO_ROOT,
            sign_callback=cb,
            required_quorum=2,
        )
        self.assertEqual(state["calls"], 1)
        self.assertEqual(result["gate"], "AUTHORITY_ROTATION_BLOCK")

    def test_network_mismatch_refused_before_inventory_or_callback(self):
        state, cb = self._make_counter_callback()
        manifest = _valid_stm_manifest()
        manifest["network"] = "testnet"
        # Pass a non-existent repo_root to prove the #186 scope check fires FIRST
        # before even touching rules.h / rules.cpp or sign_callback.
        with self.assertRaises(aam.ApprovalScopeError):
            aam.authorize_and_execute_signing(
                manifest=manifest,
                expected_network="mainnet",
                repo_root=Path("/nonexistent/repo/root"),
                sign_callback=cb,
            )
        self.assertEqual(state["calls"], 0)

    def test_retired_gates_refused_on_all_networks_with_zero_callback_calls(self):
        retired_vectors = [
            ("FEES_FEATURE_BLOCK", 9),
            ("MSC_BET_BLOCK", 3),
        ]
        for gate_name, feat_id in retired_vectors:
            for net in ("mainnet", "testnet", "regtest"):
                with self.subTest(gate=gate_name, network=net):
                    state, cb = self._make_counter_callback()
                    manifest = _valid_stm_manifest()
                    manifest["network"] = net
                    manifest["target_gate"] = gate_name
                    manifest["feature_id"] = feat_id
                    with self.assertRaises(aam.ApprovalScopeError):
                        aam.authorize_and_execute_signing(
                            manifest=manifest,
                            expected_network=net,
                            repo_root=REPO_ROOT,
                            sign_callback=cb,
                        )
                    self.assertEqual(state["calls"], 0)

    def test_active_and_undecided_gates_refused_on_mainnet(self):
        # 1. ACTIVE gate on mainnet (NULLDATA_BLOCK = FEATURE_CLASS_C = 1)
        state, cb = self._make_counter_callback()
        manifest = _valid_stm_manifest()
        manifest["target_gate"] = "NULLDATA_BLOCK"
        manifest["feature_id"] = 1
        with self.assertRaises(aam.ApprovalScopeError):
            aam.authorize_and_execute_signing(
                manifest=manifest,
                expected_network="mainnet",
                repo_root=REPO_ROOT,
                sign_callback=cb,
            )
        self.assertEqual(state["calls"], 0)

        # 2. UNDECIDED gate on mainnet (synthetic rules tree with unowned NEVER gate)
        synth_h = """\
namespace mastercore {
const uint16_t FEATURE_MYSTERY = 77;
class CConsensusParams {
public:
    int MYSTERY_FEATURE_BLOCK;
};
}
"""
        synth_cpp = """\
static constexpr int NEVER_ACTIVATED_BLOCK = std::numeric_limits<int>::max();
CMainConsensusParams::CMainConsensusParams() { MYSTERY_FEATURE_BLOCK = NEVER_ACTIVATED_BLOCK; }
CTestNetConsensusParams::CTestNetConsensusParams() { MYSTERY_FEATURE_BLOCK = 0; }
CRegTestConsensusParams::CRegTestConsensusParams() { MYSTERY_FEATURE_BLOCK = 0; }
bool ActivateFeature(uint16_t featureId, int activationBlock, uint32_t minClientVersion, int transactionBlock) {
    switch (featureId) {
        case FEATURE_MYSTERY:
            MutableConsensusParams().MYSTERY_FEATURE_BLOCK = activationBlock;
        break;
    }
}
bool DeactivateFeature(uint16_t featureId, int transactionBlock) {}
"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "src/omnicore").mkdir(parents=True)
            (root / "src/omnicore/rules.h").write_text(synth_h, encoding="utf-8")
            (root / "src/omnicore/rules.cpp").write_text(synth_cpp, encoding="utf-8")
            manifest2 = _valid_stm_manifest()
            manifest2["target_gate"] = "MYSTERY_FEATURE_BLOCK"
            manifest2["feature_id"] = 77
            with self.assertRaises(aam.ApprovalScopeError):
                aam.authorize_and_execute_signing(
                    manifest=manifest2,
                    expected_network="mainnet",
                    repo_root=root,
                    sign_callback=cb,
                )
        self.assertEqual(state["calls"], 0)

    def test_unknown_gate_and_feature_id_mismatch_refused(self):
        state, cb = self._make_counter_callback()

        # Unknown gate
        m_unknown = _valid_stm_manifest()
        m_unknown["target_gate"] = "UNKNOWN_IMAGINARY_BLOCK"
        with self.assertRaises(aam.ManifestValidationError):
            aam.authorize_and_execute_signing(m_unknown, "mainnet", REPO_ROOT, cb)
        self.assertEqual(state["calls"], 0)

        # Wrong integer feature_id for MSC_SEND_TO_MANY_BLOCK (rules.h says 19)
        m_wrong_fid = _valid_stm_manifest()
        m_wrong_fid["feature_id"] = 20
        with self.assertRaises(aam.ManifestValidationError):
            aam.authorize_and_execute_signing(m_wrong_fid, "mainnet", REPO_ROOT, cb)
        self.assertEqual(state["calls"], 0)

        # Null feature_id for a gate that HAS a FEATURE_* constant
        m_null_fid = _valid_stm_manifest()
        m_null_fid["feature_id"] = None
        with self.assertRaises(aam.ManifestValidationError):
            aam.authorize_and_execute_signing(m_null_fid, "mainnet", REPO_ROOT, cb)
        self.assertEqual(state["calls"], 0)

        # Non-null feature_id for AUTHORITY_ROTATION_BLOCK (height-only gate)
        m_extra_fid = _valid_stm_manifest()
        m_extra_fid["target_gate"] = "AUTHORITY_ROTATION_BLOCK"
        m_extra_fid["feature_id"] = 19
        with self.assertRaises(aam.ManifestValidationError):
            aam.authorize_and_execute_signing(m_extra_fid, "mainnet", REPO_ROOT, cb)
        self.assertEqual(state["calls"], 0)

    def test_actor_roles_bounds_1d_non_empty_no_duplicates_max_16(self):
        bad_role_payloads = [
            [],  # 0 roles
            [f"role-{i}" for i in range(17)],  # > 16 roles
            [""],  # empty string
            ["   "],  # whitespace-only string
            ["steward\nadmin"],  # control character
            [None],  # null element
            [123],  # integer element
            [True],  # boolean element
            [["steward-multisig-signer"]],  # nested 2D role array
            ["steward", ["nested-role"]],  # mixed nested 2D role array
            ["steward", "steward"],  # duplicate role
            "steward-multisig-signer",  # bare string instead of list
        ]
        for bad_roles in bad_role_payloads:
            with self.subTest(bad_roles=bad_roles):
                state, cb = self._make_counter_callback()
                manifest = _valid_stm_manifest()
                manifest["approvals"][0]["actor_roles"] = bad_roles
                with self.assertRaises(aam.ManifestValidationError):
                    aam.authorize_and_execute_signing(
                        manifest=manifest,
                        expected_network="mainnet",
                        repo_root=REPO_ROOT,
                        sign_callback=cb,
                    )
                self.assertEqual(state["calls"], 0)

        # Exactly 16 distinct roles succeeds
        state_ok, cb_ok = self._make_counter_callback()
        m_16 = _valid_stm_manifest()
        m_16["approvals"][0]["actor_roles"] = [f"role-{i}" for i in range(16)]
        aam.authorize_and_execute_signing(m_16, "mainnet", REPO_ROOT, cb_ok)
        self.assertEqual(state_ok["calls"], 1)

    def test_rejected_decision_and_insufficient_or_replayed_quorum(self):
        state, cb = self._make_counter_callback()

        # Single reject
        m_reject = _valid_stm_manifest()
        m_reject["approvals"][0]["decision"] = "reject"
        with self.assertRaises(aam.ManifestValidationError):
            aam.authorize_and_execute_signing(m_reject, "mainnet", REPO_ROOT, cb)
        self.assertEqual(state["calls"], 0)

        # Multi-signer where quorum of 2 approve exists, but 3rd co-signer vetoes ("reject")
        m_veto = _valid_stm_manifest()
        m_veto["approvals"].extend([
            {
                "actor_id": "steward-bob",
                "actor_roles": ["steward-multisig-signer"],
                "approved_at_utc": "2026-12-14T01:31:00Z",
                "decision": "approve",
            },
            {
                "actor_id": "steward-carol",
                "actor_roles": ["security-auditor"],
                "approved_at_utc": "2026-12-14T01:32:00Z",
                "decision": "reject",
            },
        ])
        with self.assertRaises(aam.ManifestValidationError):
            aam.authorize_and_execute_signing(
                m_veto, "mainnet", REPO_ROOT, cb, required_quorum=2
            )
        self.assertEqual(state["calls"], 0)

        # Insufficient quorum (1 distinct approver when required_quorum=2)
        m_short = _valid_stm_manifest()
        with self.assertRaises(aam.ManifestValidationError):
            aam.authorize_and_execute_signing(
                m_short, "mainnet", REPO_ROOT, cb, required_quorum=2
            )
        self.assertEqual(state["calls"], 0)

        # Replay attack: same actor_id duplicated twice to fake required_quorum=2
        m_replay = _valid_stm_manifest()
        m_replay["approvals"].append(copy.deepcopy(m_replay["approvals"][0]))
        with self.assertRaises(aam.ManifestValidationError):
            aam.authorize_and_execute_signing(
                m_replay, "mainnet", REPO_ROOT, cb, required_quorum=2
            )
        self.assertEqual(state["calls"], 0)

        # Invalid required_quorum=0 or bool True rejected
        for bad_q in (0, -1, True):
            with self.assertRaises(aam.ManifestValidationError):
                aam.authorize_and_execute_signing(
                    _valid_stm_manifest(), "mainnet", REPO_ROOT, cb, required_quorum=bad_q
                )
            self.assertEqual(state["calls"], 0)

    def test_stage0_replay_sha256_and_numeric_schema_bounds(self):
        state, cb = self._make_counter_callback()

        bad_digests = [
            "0" * 64,  # all-zero forbidden on mainnet
            "A" * 64,  # uppercase hex forbidden
            "a" * 63,  # too short
            "a" * 65,  # too long
            "g" * 64,  # non-hex
            12345,  # non-string
        ]
        for bad_sha in bad_digests:
            with self.subTest(bad_sha=bad_sha):
                m = _valid_stm_manifest()
                m["stage0_replay_sha256"] = bad_sha
                with self.assertRaises(aam.ManifestValidationError):
                    aam.authorize_and_execute_signing(m, "mainnet", REPO_ROOT, cb)
                self.assertEqual(state["calls"], 0)

        # Malformed activation_block, min_client_version, schema, timestamp, unknown key
        mutations = [
            lambda m: m.update({"activation_block": 0}),
            lambda m: m.update({"activation_block": -10}),
            lambda m: m.update({"activation_block": 2147483647}),
            lambda m: m.update({"activation_block": True}),
            lambda m: m.update({"min_client_version": -1}),
            lambda m: m.update({"min_client_version": False}),
            lambda m: m.update({"schema": "mastercoin.activation-approval-manifest/v0"}),
            lambda m: m.update({"unexpected_override": True}),
            lambda m: m["approvals"][0].update({"actor_id": "   "}),
            lambda m: m["approvals"][0].update({"approved_at_utc": "2026-02-30T00:00:00Z"}),
            lambda m: m["approvals"][0].update({"approved_at_utc": "not-a-timestamp"}),
            lambda m: m["approvals"][0].update({"decision": "maybe"}),
        ]
        for idx, mutate in enumerate(mutations):
            with self.subTest(mutation=idx):
                m = _valid_stm_manifest()
                mutate(m)
                with self.assertRaises(aam.ManifestValidationError):
                    aam.authorize_and_execute_signing(m, "mainnet", REPO_ROOT, cb)
                self.assertEqual(state["calls"], 0)

    def test_cli_mode_exit_codes_and_diagnostics(self):
        with tempfile.TemporaryDirectory() as td:
            ok_path = Path(td) / "valid_manifest.json"
            ok_path.write_text(json.dumps(_valid_stm_manifest()), encoding="utf-8")

            out_buf = io.StringIO()
            err_buf = io.StringIO()
            with redirect_stdout(out_buf), redirect_stderr(err_buf):
                rc = aam.main([
                    "--manifest", str(ok_path),
                    "--network", "mainnet",
                    "--quorum", "1",
                    "--repo-root", str(REPO_ROOT),
                ])
            self.assertEqual(rc, 0, msg=err_buf.getvalue())
            parsed = json.loads(out_buf.getvalue())
            self.assertTrue(parsed["authorized"])
            self.assertEqual(parsed["target_gate"], "MSC_SEND_TO_MANY_BLOCK")

            # Refused on retired gate via CLI -> nonzero exit + clear stderr diagnostic
            bad = _valid_stm_manifest()
            bad["target_gate"] = "FEES_FEATURE_BLOCK"
            bad["feature_id"] = 9
            bad_path = Path(td) / "retired_manifest.json"
            bad_path.write_text(json.dumps(bad), encoding="utf-8")

            out_buf2 = io.StringIO()
            err_buf2 = io.StringIO()
            with redirect_stdout(out_buf2), redirect_stderr(err_buf2):
                rc_bad = aam.main([
                    "--manifest", str(bad_path),
                    "--network", "mainnet",
                    "--repo-root", str(REPO_ROOT),
                ])
            self.assertNotEqual(rc_bad, 0)
            self.assertIn("RETIRED", err_buf2.getvalue())

    def test_trailing_newline_and_whitespace_padding_sybil_bypasses_refused(self):
        state, cb = self._make_counter_callback()

        # 1. Trailing '\n' on ZERO_SHA256, valid SHA-256, and ISO-8601 timestamp must all fail with 0 calls.
        for bad_mut in (
            lambda m: m.update({"stage0_replay_sha256": ("0" * 64) + "\n"}),
            lambda m: m.update({"stage0_replay_sha256": ("a" * 64) + "\n"}),
            lambda m: m["approvals"][0].update({"approved_at_utc": "2026-12-14T01:30:00Z\n"}),
            lambda m: m["approvals"][0].update({"actor_roles": ["steward", " steward "]}),
            lambda m: m["approvals"][0].update({"actor_id": "steward-alice "}),
        ):
            m = _valid_stm_manifest()
            bad_mut(m)
            with self.assertRaises(aam.ManifestValidationError):
                aam.authorize_and_execute_signing(m, "mainnet", REPO_ROOT, cb)
            self.assertEqual(state["calls"], 0)

        # 2. Whitespace-padded single co-signer attempting to satisfy required_quorum=3 must fail with 0 calls.
        sybil = _valid_stm_manifest()
        base_rec = dict(sybil["approvals"][0])
        sybil["approvals"] = [
            dict(base_rec, actor_id="steward-alice"),
            dict(base_rec, actor_id="steward-alice "),
            dict(base_rec, actor_id=" steward-alice"),
        ]
        with self.assertRaises(aam.ManifestValidationError):
            aam.authorize_and_execute_signing(
                sybil, "mainnet", REPO_ROOT, cb, required_quorum=3
            )
        self.assertEqual(state["calls"], 0)


if __name__ == "__main__":
    unittest.main()
