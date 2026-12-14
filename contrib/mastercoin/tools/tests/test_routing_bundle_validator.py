"""Unit and adversarial tests for routing_bundle_validator.py and example-fast-lane-routing.yaml.

Adopted from Ductor (github.com/ductor-io/ductor, PR #188) by Alex Gibson (realtydev), Apache-2.0, re-implemented in stdlib Python for mastercoin-core.
Adopted from Ductor (github.com/ductor-io/ductor) by Alex Gibson (realtydev), Apache-2.0, re-implemented for mastercoin-core.
"""
from __future__ import annotations

from collections import Counter
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

TOOLS_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS_DIR))
import routing_bundle_validator as rbv  # noqa: E402

EXAMPLE_BUNDLE_PATH = TOOLS_DIR / "example-fast-lane-routing.yaml"


MINIMAL_VALID_YAML = """\
schema: "mastercoin.routing-bundle/v1"
pools:
  - name: "default-pool"
    strategy: "weighted_round_robin"
    claim_budget_max_unreleased: 2
recipients:
  - name: "worker-1"
    id: "w1"
    pool_name: "default-pool"
    weight: 1
    cpu_pct: 20
rules:
  - name: "catch-all"
    priority: 999
    pool_name: "default-pool"
    expression: "true"
"""


class TestExampleFastLaneBundle(unittest.TestCase):
    """Verify the checked-in Mastercoin production routing bundle across all 5 scenarios."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.bundle = rbv.load_and_validate_bundle_file(EXAMPLE_BUNDLE_PATH)

    def test_example_bundle_structure_and_workflows(self) -> None:
        self.assertEqual(self.bundle.schema, "mastercoin.routing-bundle/v1")
        self.assertEqual(len(self.bundle.pools), 5)
        self.assertEqual(len(self.bundle.rules), 5)
        self.assertEqual(len(self.bundle.workflows), 5)
        self.assertEqual(
            [r.priority for r in self.bundle.rules],
            [10, 50, 100, 200, 999],
        )
        for wf in self.bundle.workflows:
            self.assertEqual(wf.version, "1")

    def test_scenario_1_consensus_and_ci_direct_hold(self) -> None:
        # Touches src/ -> direct_hold at priority 10, even if ready_for_qa or qsb_grind is also set.
        decision = rbv.route_request(
            self.bundle,
            {
                "touches_src": True,
                "touches_ci_release": False,
                "stage": "ready_for_qa",
                "kind": "qsb_grind",
                "author_id": "agent-alpha",
            },
        )
        self.assertEqual(decision.selected_rule, "consensus-and-ci-hold")
        self.assertEqual(decision.selected_rule_priority, 10)
        self.assertEqual(decision.selected_pool, "maintainer-consensus-gate")
        self.assertEqual(decision.strategy, "direct_hold")
        self.assertTrue(decision.hold)
        self.assertEqual(decision.hold_reason, "direct_hold_strategy")
        self.assertIsNone(decision.selected_recipient)
        self.assertEqual(decision.eligible_recipients, [])
        self.assertEqual(
            decision.workflow,
            {"family_slug": "consensus-maintainer-gate", "version": "1"},
        )
        self.assertEqual(decision.claim_lease.claim_state, "held")
        self.assertFalse(decision.claim_lease.requires_explicit_claim)

        # Touches CI/release -> also held at priority 10.
        ci_decision = rbv.route_request(
            self.bundle,
            {"touches_ci_release": True},
        )
        self.assertEqual(ci_decision.selected_pool, "maintainer-consensus-gate")
        self.assertTrue(ci_decision.hold)

    def test_scenario_2_qsb_cuda_grinders_and_cpu_headroom(self) -> None:
        # Default runtime: cpu-standby-grinder (cuda=false) is excluded; A100 (weight 4) wins over 4090 (weight 3).
        decision = rbv.route_request(
            self.bundle,
            {"kind": "qsb_grind"},
        )
        self.assertEqual(decision.selected_rule, "qsb-cuda-grind")
        self.assertEqual(decision.selected_rule_priority, 50)
        self.assertEqual(decision.selected_pool, "qsb-cuda-grinders")
        self.assertFalse(decision.hold)
        self.assertEqual(
            decision.eligible_recipients,
            ["cuda-grinder-a100", "cuda-grinder-rtx4090"],
        )
        self.assertEqual(decision.selected_recipient, "cuda-grinder-a100")

        # When cuda-grinder-a100 is saturated at cpu_pct=90 (> 85), it is skipped in favor of rtx4090.
        overloaded_decision = rbv.route_request(
            self.bundle,
            {"kind": "qsb_grind"},
            {"cuda-grinder-a100": {"cpu_pct": 90}},
        )
        self.assertEqual(
            overloaded_decision.eligible_recipients,
            ["cuda-grinder-rtx4090"],
        )
        self.assertEqual(
            overloaded_decision.selected_recipient, "cuda-grinder-rtx4090"
        )

    def test_scenario_3_independent_qa_rejects_self_qa_and_overloaded_nodes(self) -> None:
        # PR authored by agent-alpha: qa-reviewer-alpha (id="agent-alpha") MUST be rejected!
        decision = rbv.route_request(
            self.bundle,
            {"stage": "ready_for_qa", "author_id": "agent-alpha"},
        )
        self.assertEqual(decision.selected_rule, "independent-qa-gate")
        self.assertEqual(decision.selected_rule_priority, 100)
        self.assertEqual(decision.selected_pool, "independent-qa")
        self.assertFalse(decision.hold)
        self.assertEqual(decision.eligible_recipients, ["qa-reviewer-beta"])
        self.assertEqual(decision.selected_recipient, "qa-reviewer-beta")

        # If qa-reviewer-beta is simultaneously at cpu_pct=90 (> 85), request MUST hold in
        # independent-qa rather than allowing self-QA or falling through to general workers.
        held_qa = rbv.route_request(
            self.bundle,
            {"stage": "ready_for_qa", "author_id": "agent-alpha"},
            {"qa-reviewer-beta": {"cpu_pct": 90}},
        )
        self.assertEqual(held_qa.selected_rule, "independent-qa-gate")
        self.assertEqual(held_qa.selected_pool, "independent-qa")
        self.assertTrue(held_qa.hold)
        self.assertEqual(held_qa.hold_reason, "no_eligible_recipients")
        self.assertIsNone(held_qa.selected_recipient)

    def test_scenario_3_adversarial_runtime_id_spoof_cannot_bypass_self_qa(self) -> None:
        # Compromised worker telemetry attempting to spoof `id` to bypass `recipient.id != routable.author_id`
        decision = rbv.route_request(
            self.bundle,
            {"stage": "ready_for_qa", "author_id": "agent-alpha"},
            {
                "qa-reviewer-alpha": {"id": "spoofed-different-id", "cpu_pct": 10},
                "qa-reviewer-beta": {"cpu_pct": 95},
            },
        )
        self.assertTrue(decision.hold)
        self.assertIsNone(decision.selected_recipient)
        self.assertEqual(decision.eligible_recipients, [])

    def test_scenario_3_missing_author_id_fails_closed(self) -> None:
        # Omitting `author_id` on a ready_for_qa request must fail closed on `recipient.id != routable.author_id`.
        decision = rbv.route_request(
            self.bundle,
            {"stage": "ready_for_qa"},
        )
        self.assertEqual(decision.selected_pool, "independent-qa")
        self.assertTrue(decision.hold)
        self.assertIsNone(decision.selected_recipient)

    def test_scenario_4_wot_arbiter_pool_filters_role_and_msc_bond(self) -> None:
        # wot-observer-underbonded has weight=5 and cpu_pct=15, but msc_bond_sats=50_000_000 < 100_000_000.
        decision = rbv.route_request(
            self.bundle,
            {"kind": "escrow_dispute"},
        )
        self.assertEqual(decision.selected_rule, "wot-escrow-dispute")
        self.assertEqual(decision.selected_rule_priority, 200)
        self.assertEqual(decision.selected_pool, "wot-arbiter-pool")
        self.assertFalse(decision.hold)
        self.assertEqual(
            decision.eligible_recipients,
            ["wot-arbiter-1", "wot-arbiter-2"],
        )
        self.assertNotIn("wot-observer-underbonded", decision.eligible_recipients)
        self.assertEqual(decision.selected_recipient, "wot-arbiter-1")

        # Demoting wot-arbiter-1's runtime role to 'mediator' excludes it immediately.
        demoted = rbv.route_request(
            self.bundle,
            {"kind": "escrow_dispute"},
            {"wot-arbiter-1": {"wot_role": "mediator"}},
        )
        self.assertEqual(demoted.eligible_recipients, ["wot-arbiter-2"])
        self.assertEqual(demoted.selected_recipient, "wot-arbiter-2")

    def test_scenario_5_catchall_rust_contrib_workers_and_context_separation(self) -> None:
        decision = rbv.route_request(
            self.bundle,
            {"kind": "rust_crate_task", "touches_src": False},
            {"rust-worker-alpha": {"cpu_pct": 90}},  # 90 > 85 -> skipped
        )
        self.assertEqual(decision.selected_rule, "fast-lane-catchall")
        self.assertEqual(decision.selected_rule_priority, 999)
        self.assertEqual(decision.selected_pool, "rust-contrib-workers")
        self.assertFalse(decision.hold)
        self.assertEqual(decision.eligible_recipients, ["rust-worker-gamma"])
        self.assertEqual(decision.selected_recipient, "rust-worker-gamma")

        # Verify Ductor CONTEXT.md four-stage separation in ClaimLeaseMetadata.
        lease = decision.claim_lease
        self.assertEqual(lease.routing_stage, "decided")
        self.assertEqual(lease.claim_state, "pending_claim")
        self.assertTrue(lease.requires_explicit_claim)
        self.assertEqual(lease.lease_ttl_secs, 180)
        self.assertEqual(lease.claim_budget_max_unreleased, 4)
        self.assertEqual(lease.recipient_unreleased_claims, 0)
        self.assertEqual(lease.delivery_state, "not_dispatched")
        self.assertEqual(
            lease.unknown_delivery_policy,
            "retain_claim_until_lease_expiry_or_idempotent_ack",
        )
        self.assertEqual(lease.business_outcome, "pending")

    def test_cli_check_and_json_modes(self) -> None:
        out = io.StringIO()
        with mock.patch("sys.stdout", out):
            rc = rbv.main(["--check", str(EXAMPLE_BUNDLE_PATH)])
        self.assertEqual(rc, 0)
        self.assertIn("OK:", out.getvalue())

        json_out = io.StringIO()
        with mock.patch("sys.stdout", json_out):
            rc_json = rbv.main(
                [
                    "--check",
                    str(EXAMPLE_BUNDLE_PATH),
                    "--json",
                    "--route",
                    '{"stage": "ready_for_qa", "author_id": "agent-alpha"}',
                ]
            )
        self.assertEqual(rc_json, 0)
        payload = json.loads(json_out.getvalue())
        self.assertTrue(payload["valid"])
        self.assertEqual(payload["schema"], "mastercoin.routing-bundle/v1")
        self.assertEqual(payload["summary"]["pools"], 5)
        self.assertEqual(
            payload["routing_decision"]["selected_recipient"],
            "qa-reviewer-beta",
        )

    def test_json_roundtrip_parity(self) -> None:
        as_json = json.dumps(self.bundle.to_dict())
        from_json = rbv.load_and_validate_bundle(as_json)
        d_yaml = rbv.route_request(
            self.bundle, {"stage": "ready_for_qa", "author_id": "agent-alpha"}
        )
        d_json = rbv.route_request(
            from_json, {"stage": "ready_for_qa", "author_id": "agent-alpha"}
        )
        self.assertEqual(d_yaml.to_dict(), d_json.to_dict())


class TestLiteralBundleRejections(unittest.TestCase):
    """Verify Ductor #188 parse-time and schema-time negative invariants."""

    def test_rejects_secret_env_interpolation_in_yaml_and_json(self) -> None:
        quoted_yaml = MINIMAL_VALID_YAML.replace(
            '"default-pool"', '"${SECRETS.KEY}"', 1
        )
        with self.assertRaisesRegex(rbv.BundleParseError, r"interpolation"):
            rbv.load_and_validate_bundle(quoted_yaml)

        unquoted_yaml = MINIMAL_VALID_YAML + "description: ${ENV.TOKEN}\n"
        with self.assertRaisesRegex(rbv.BundleParseError, r"interpolation"):
            rbv.load_and_validate_bundle(unquoted_yaml)

        raw_obj = rbv.parse_raw_bundle(MINIMAL_VALID_YAML)
        raw_obj["description"] = "Bearer ${SECRETS.KEY}"
        with self.assertRaisesRegex(rbv.BundleParseError, r"interpolation"):
            rbv.load_and_validate_bundle(json.dumps(raw_obj))

    def test_rejects_yaml_include_and_double_bang_tags(self) -> None:
        include_yaml = (
            'schema: "mastercoin.routing-bundle/v1"\n'
            "pools: !include common-pools.yaml\n"
        )
        with self.assertRaisesRegex(rbv.BundleParseError, r"YAML tags"):
            rbv.load_and_validate_bundle(include_yaml)

        double_bang_yaml = (
            MINIMAL_VALID_YAML
            + "workflows:\n"
            + '  - family_slug: "wf"\n'
            + "    version: !!str 1\n"
        )
        with self.assertRaisesRegex(rbv.BundleParseError, r"YAML tags"):
            rbv.load_and_validate_bundle(double_bang_yaml)

        tagged_yaml = MINIMAL_VALID_YAML.replace(
            '"worker-1"', '!!python/object/apply:os.system ["id"]'
        )
        with self.assertRaisesRegex(rbv.BundleParseError, r"YAML tags"):
            rbv.load_and_validate_bundle(tagged_yaml)

    def test_rejects_yaml_anchors_and_aliases(self) -> None:
        anchor_yaml = (
            'schema: "mastercoin.routing-bundle/v1"\n'
            "pools:\n"
            '  - &default_pool\n'
            '    name: "default-pool"\n'
            '    strategy: "direct_hold"\n'
        )
        with self.assertRaisesRegex(rbv.BundleParseError, r"YAML anchors"):
            rbv.load_and_validate_bundle(anchor_yaml)

        alias_yaml = (
            'schema: "mastercoin.routing-bundle/v1"\n'
            "pools:\n"
            "  - *default_pool\n"
        )
        with self.assertRaisesRegex(rbv.BundleParseError, r"YAML aliases"):
            rbv.load_and_validate_bundle(alias_yaml)

    def test_rejects_duplicate_mapping_keys_in_yaml_and_json(self) -> None:
        dup_yaml = MINIMAL_VALID_YAML + 'schema: "mastercoin.routing-bundle/v1"\n'
        with self.assertRaisesRegex(rbv.BundleParseError, r"duplicate mapping key"):
            rbv.load_and_validate_bundle(dup_yaml)

        dup_json = '{"schema": "mastercoin.routing-bundle/v1", "schema": "mastercoin.routing-bundle/v1"}'
        with self.assertRaisesRegex(rbv.BundleParseError, r"Duplicate JSON key"):
            rbv.load_and_validate_bundle(dup_json)

    def test_rejects_tab_indentation_and_bad_dedent(self) -> None:
        tab_yaml = MINIMAL_VALID_YAML.replace("  - name:", "\t- name:", 1)
        with self.assertRaisesRegex(rbv.BundleParseError, r"tab indentation"):
            rbv.load_and_validate_bundle(tab_yaml)

        bad_dedent = (
            'schema: "mastercoin.routing-bundle/v1"\n'
            "pools:\n"
            '    - name: "p1"\n'
            '      strategy: "direct_hold"\n'
            "  recipients: []\n"
        )
        with self.assertRaises(rbv.BundleParseError):
            rbv.load_and_validate_bundle(bad_dedent)

    def test_rejects_unknown_keys_at_every_level(self) -> None:
        # Top-level unknown key
        base = rbv.parse_raw_bundle(MINIMAL_VALID_YAML)
        with self.assertRaisesRegex(rbv.BundleValidationError, r"Unknown key.*top-level"):
            rbv.validate_bundle({**base, "unexpected_top_key": True})

        # Pool unknown key
        bad_pool = rbv.parse_raw_bundle(MINIMAL_VALID_YAML)
        bad_pool["pools"][0]["bogus_pool_key"] = 123
        with self.assertRaisesRegex(rbv.BundleValidationError, r"Unknown key.*pools\[0\]"):
            rbv.validate_bundle(bad_pool)

        # Recipient unknown key
        bad_rec = rbv.parse_raw_bundle(MINIMAL_VALID_YAML)
        bad_rec["recipients"][0]["bogus_recipient_key"] = "x"
        with self.assertRaisesRegex(rbv.BundleValidationError, r"Unknown key.*recipients\[0\]"):
            rbv.validate_bundle(bad_rec)

        # Rule unknown key
        bad_rule = rbv.parse_raw_bundle(MINIMAL_VALID_YAML)
        bad_rule["rules"][0]["bogus_rule_key"] = "x"
        with self.assertRaisesRegex(rbv.BundleValidationError, r"Unknown key.*rules\[0\]"):
            rbv.validate_bundle(bad_rule)

        # Workflow unknown key
        bad_wf = rbv.parse_raw_bundle(MINIMAL_VALID_YAML)
        bad_wf["workflows"] = [
            {"family_slug": "wf-a", "version": "1", "extra_wf_key": True}
        ]
        with self.assertRaisesRegex(rbv.BundleValidationError, r"Unknown key.*workflows\[0\]"):
            rbv.validate_bundle(bad_wf)

        # Rule workflow reference unknown key
        bad_wf_ref = rbv.parse_raw_bundle(MINIMAL_VALID_YAML)
        bad_wf_ref["workflows"] = [{"family_slug": "wf-a", "version": "1"}]
        bad_wf_ref["rules"][0]["workflow"] = {
            "family_slug": "wf-a",
            "version": "1",
            "extra": "bad",
        }
        with self.assertRaisesRegex(rbv.BundleValidationError, r"Unknown key"):
            rbv.validate_bundle(bad_wf_ref)

    def test_rejects_unregistered_strategy(self) -> None:
        bad = rbv.parse_raw_bundle(MINIMAL_VALID_YAML)
        bad["pools"][0]["strategy"] = "weighted"
        with self.assertRaisesRegex(
            rbv.BundleValidationError, r"Unregistered strategy 'weighted'"
        ):
            rbv.validate_bundle(bad)

    def test_rejects_non_numeric_workflow_versions(self) -> None:
        for bad_version in ("v1", "1.0", "", "v2", "-1", 1):
            bad = rbv.parse_raw_bundle(MINIMAL_VALID_YAML)
            bad["workflows"] = [
                {"family_slug": "fast-lane", "version": bad_version}
            ]
            with self.assertRaisesRegex(
                rbv.BundleValidationError, r"Invalid 'version'"
            ):
                rbv.validate_bundle(bad)

    def test_rejects_duplicate_handles_and_workflows(self) -> None:
        # Duplicate pool handle
        dup_pool = rbv.parse_raw_bundle(MINIMAL_VALID_YAML)
        dup_pool["pools"].append(
            {"name": "default-pool", "strategy": "direct_hold"}
        )
        with self.assertRaisesRegex(
            rbv.BundleValidationError, r"Duplicate pool name handle"
        ):
            rbv.validate_bundle(dup_pool)

        # Duplicate recipient handle
        dup_rec = rbv.parse_raw_bundle(MINIMAL_VALID_YAML)
        dup_rec["recipients"].append(
            {"name": "worker-1", "id": "w2", "pool_name": "default-pool"}
        )
        with self.assertRaisesRegex(
            rbv.BundleValidationError, r"Duplicate recipient name handle"
        ):
            rbv.validate_bundle(dup_rec)

        # Duplicate rule handle
        dup_rule = rbv.parse_raw_bundle(MINIMAL_VALID_YAML)
        dup_rule["rules"].append(
            {
                "name": "catch-all",
                "priority": 100,
                "pool_name": "default-pool",
                "expression": "routable.flag == true",
            }
        )
        with self.assertRaisesRegex(
            rbv.BundleValidationError, r"Duplicate rule name handle"
        ):
            rbv.validate_bundle(dup_rule)

        # Duplicate workflow (family_slug, version)
        dup_wf = rbv.parse_raw_bundle(MINIMAL_VALID_YAML)
        dup_wf["workflows"] = [
            {"family_slug": "qa-flow", "version": "1"},
            {"family_slug": "qa-flow", "version": "1"},
        ]
        with self.assertRaisesRegex(
            rbv.BundleValidationError, r"Duplicate workflow"
        ):
            rbv.validate_bundle(dup_wf)

    def test_referential_integrity_and_claim_budget_bounds(self) -> None:
        # Recipient points to missing pool
        bad_rec_pool = rbv.parse_raw_bundle(MINIMAL_VALID_YAML)
        bad_rec_pool["recipients"][0]["pool_name"] = "nonexistent-pool"
        with self.assertRaisesRegex(
            rbv.BundleValidationError, r"Referential integrity error"
        ):
            rbv.validate_bundle(bad_rec_pool)

        # Rule points to missing pool
        bad_rule_pool = rbv.parse_raw_bundle(MINIMAL_VALID_YAML)
        bad_rule_pool["rules"][0]["pool_name"] = "nonexistent-pool"
        with self.assertRaisesRegex(
            rbv.BundleValidationError, r"Referential integrity error"
        ):
            rbv.validate_bundle(bad_rule_pool)

        # Enabled non-direct_hold pool with zero enabled recipients
        empty_pool = rbv.parse_raw_bundle(MINIMAL_VALID_YAML)
        empty_pool["recipients"][0]["enabled"] = False
        with self.assertRaisesRegex(
            rbv.BundleValidationError, r"zero enabled recipients"
        ):
            rbv.validate_bundle(empty_pool)

        # Invalid claim_budget_max_unreleased (0, -1, True)
        for bad_budget in (0, -1, True):
            bad_b = rbv.parse_raw_bundle(MINIMAL_VALID_YAML)
            bad_b["pools"][0]["claim_budget_max_unreleased"] = bad_budget
            with self.assertRaisesRegex(
                rbv.BundleValidationError, r"claim_budget_max_unreleased"
            ):
                rbv.validate_bundle(bad_b)

    def test_priority_and_catchall_invariants(self) -> None:
        # Missing priority 999 catch-all
        no_catchall = rbv.parse_raw_bundle(MINIMAL_VALID_YAML)
        no_catchall["rules"][0]["priority"] = 500
        with self.assertRaisesRegex(
            rbv.BundleValidationError, r"priority: 999"
        ):
            rbv.validate_bundle(no_catchall)

        # Priority 999 rule with conditional expression rejected by default
        cond_catchall = rbv.parse_raw_bundle(MINIMAL_VALID_YAML)
        cond_catchall["rules"][0]["expression"] = "routable.kind == 'normal'"
        with self.assertRaisesRegex(
            rbv.BundleValidationError, r"unconditional"
        ):
            rbv.validate_bundle(cond_catchall)

        # Allowed when require_unconditional_catchall is explicitly False
        bundle_guarded = rbv.validate_bundle(
            cond_catchall, require_unconditional_catchall=False
        )
        self.assertFalse(bundle_guarded.require_unconditional_catchall)

        # Out-of-range priority (0 and 1000)
        for bad_prio in (0, 1000, -10, True):
            bad_p = rbv.parse_raw_bundle(MINIMAL_VALID_YAML)
            bad_p["rules"].insert(
                0,
                {
                    "name": "bad-prio",
                    "priority": bad_prio,
                    "pool_name": "default-pool",
                    "expression": "routable.x == 1",
                },
            )
            with self.assertRaisesRegex(
                rbv.BundleValidationError, r"'priority'"
            ):
                rbv.validate_bundle(bad_p)

        # Duplicate priority across enabled rules
        dup_prio = rbv.parse_raw_bundle(MINIMAL_VALID_YAML)
        dup_prio["rules"].extend(
            [
                {
                    "name": "r1",
                    "priority": 50,
                    "pool_name": "default-pool",
                    "expression": "routable.x == 1",
                },
                {
                    "name": "r2",
                    "priority": 50,
                    "pool_name": "default-pool",
                    "expression": "routable.x == 2",
                },
            ]
        )
        with self.assertRaisesRegex(
            rbv.BundleValidationError, r"Duplicate priority 50"
        ):
            rbv.validate_bundle(dup_prio)

    def test_cli_returns_exit_code_1_on_invalid_bundle(self) -> None:
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".yaml", encoding="utf-8", delete=False
        ) as tf:
            tf.write(MINIMAL_VALID_YAML.replace('"weighted_round_robin"', '"weighted"'))
            tmp_path = Path(tf.name)
        try:
            err_buf = io.StringIO()
            with mock.patch("sys.stderr", err_buf):
                rc = rbv.main(["--check", str(tmp_path)])
            self.assertEqual(rc, 1)
            self.assertIn("Unregistered strategy", err_buf.getvalue())

            json_buf = io.StringIO()
            with mock.patch("sys.stdout", json_buf):
                rc_json = rbv.main(["--check", str(tmp_path), "--json"])
            self.assertEqual(rc_json, 1)
            err_payload = json.loads(json_buf.getvalue())
            self.assertFalse(err_payload["valid"])
        finally:
            tmp_path.unlink(missing_ok=True)


class TestCelSubsetParserAndStrategies(unittest.TestCase):
    """Test CEL-subset AST validator, negative security cases, and all strategies."""

    def test_cel_rejects_disallowed_identifiers_functions_and_syntax_errors(self) -> None:
        invalid_expressions = [
            "",
            "   ",
            "unknown_var == 1",
            "env.SECRET == 'abc'",
            "routable == true",
            "recipient",
            "routable.__class__ == 'dict'",
            "eval('1 == 1')",
            "size(routable.kind) == 3",
            "routable.kind.startsWith('qsb')",
            "has()",
            "has('routable.kind')",
            "has(env.SECRET)",
            "has(routable)",
            "has(routable.attributes.a, routable.attributes.b)",
            "1 < routable.count < 10",
            "true < false",
            "'5' == 5",
            "42",
            "'not_a_bool'",
            "routable.count == 01",
            "(routable.kind == 'a'",
            "routable.kind == 'unterminated",
            "routable.kind == 'a' routable.kind == 'b'",
            "routable.a & routable.b",
        ]
        for expr in invalid_expressions:
            with self.subTest(expr=expr):
                with self.assertRaises(rbv.CelError):
                    rbv.parse_cel_expression(expr)

    def test_cel_has_presence_and_boolean_precedence(self) -> None:
        expr = (
            "has(routable.attributes.tier) && "
            "(routable.attributes.tier == 'gold' || !routable.attributes.restricted) && "
            "has(recipient.attributes.gpu) && recipient.delta >= -5"
        )
        ast = rbv.parse_cel_expression(expr)
        self.assertTrue(
            rbv.evaluate_cel(
                ast,
                routable={"attributes": {"tier": "gold", "restricted": True}},
                recipient={"attributes": {"gpu": "A100"}, "delta": -3},
            )
        )
        self.assertFalse(
            rbv.evaluate_cel(
                ast,
                routable={"attributes": {"restricted": False}},
                recipient={"attributes": {"gpu": "A100"}, "delta": 0},
            )
        )
        # Python bool vs int strictness: True != 1 and True <= 85 is False.
        self.assertFalse(
            rbv.evaluate_cel(
                "recipient.cpu_pct <= 85",
                recipient={"cpu_pct": True},
            )
        )

    def test_strategies_wrr_least_claimed_geographic_and_claim_budget(self) -> None:
        yaml_bundle = """\
schema: "mastercoin.routing-bundle/v1"
pools:
  - name: "geo-pool"
    strategy: "geographic_fallback"
    fallback_regions: ["eu-west", "us-east"]
    claim_budget_max_unreleased: 2
  - name: "least-pool"
    strategy: "least_claimed"
    claim_budget_max_unreleased: 3
  - name: "wrr-pool"
    strategy: "weighted_round_robin"
    claim_budget_max_unreleased: 5
recipients:
  - name: "geo-us"
    pool_name: "geo-pool"
    region: "us-east"
    weight: 1
  - name: "geo-eu"
    pool_name: "geo-pool"
    region: "eu-west"
    weight: 1
  - name: "lc-1"
    pool_name: "least-pool"
    weight: 2
  - name: "lc-2"
    pool_name: "least-pool"
    weight: 1
  - name: "wrr-heavy"
    pool_name: "wrr-pool"
    weight: 3
  - name: "wrr-light"
    pool_name: "wrr-pool"
    weight: 1
rules:
  - name: "catch-all"
    priority: 999
    pool_name: "wrr-pool"
    expression: "true"
  - name: "geo-rule"
    priority: 20
    pool_name: "geo-pool"
    expression: "routable.mode == 'geo'"
  - name: "least-rule"
    priority: 30
    pool_name: "least-pool"
    expression: "routable.mode == 'least'"
"""
        bundle = rbv.load_and_validate_bundle(yaml_bundle)
        # Rules declared out-of-order in YAML are sorted ascending: 20, 30, 999.
        self.assertEqual([r.priority for r in bundle.rules], [20, 30, 999])

        # Geographic fallback: request asks for ap-south (absent) -> falls back to first fallback_region 'eu-west'.
        d_geo = rbv.route_request(
            bundle, {"mode": "geo", "region": "ap-south"}
        )
        self.assertEqual(d_geo.selected_recipient, "geo-eu")

        # When geo-eu hits its unreleased claim budget (2 >= 2), fails over to geo-us!
        d_geo_failover = rbv.route_request(
            bundle,
            {"mode": "geo", "region": "ap-south"},
            {"geo-eu": {"unreleased_claims": 2}},
        )
        self.assertEqual(d_geo_failover.selected_recipient, "geo-us")

        # Least claimed picks lc-2 when lc-1 has 2 unreleased claims vs lc-2's 0.
        d_least = rbv.route_request(
            bundle,
            {"mode": "least"},
            {"lc-1": {"unreleased_claims": 2}, "lc-2": {"unreleased_claims": 0}},
        )
        self.assertEqual(d_least.selected_recipient, "lc-2")

        # Smooth WRR over 4 steps distributes 3:1 between wrr-heavy (weight 3) and wrr-light (weight 1).
        counts = Counter(
            rbv.route_request(bundle, {}, rr_index=i).selected_recipient
            for i in range(4)
        )
        self.assertEqual(counts["wrr-heavy"], 3)
        self.assertEqual(counts["wrr-light"], 1)

    def test_adversarial_untrusted_input_bounds(self) -> None:
        # 64-bit signed integer overflow in CEL
        with self.assertRaisesRegex(rbv.CelSyntaxError, r"overflows 64-bit"):
            rbv.parse_cel_expression("routable.x == 9223372036854775808")
        with self.assertRaisesRegex(rbv.CelSyntaxError, r"overflows 64-bit"):
            rbv.parse_cel_expression("routable.x == -9223372036854775809")
        # Exact int64 min/max boundaries succeed
        self.assertIsNotNone(
            rbv.parse_cel_expression(
                "routable.x >= -9223372036854775808 && routable.x <= 9223372036854775807"
            )
        )

        # Deeply nested CEL parentheses rejected cleanly without RecursionError
        deep_cel = "(" * 80 + "true" + ")" * 80
        with self.assertRaisesRegex(rbv.CelSyntaxError, r"nesting depth"):
            rbv.parse_cel_expression(deep_cel)

        # Deeply nested YAML inline lists rejected cleanly without RecursionError
        deep_yaml = "a: " + "[" * 40 + "1" + "]" * 40 + "\n"
        with self.assertRaisesRegex(rbv.BundleParseError, r"nesting depth"):
            rbv.parse_literal_yaml(deep_yaml)

        # 64-bit integer overflow and float rejection in YAML & JSON
        with self.assertRaisesRegex(rbv.BundleParseError, r"overflows 64-bit"):
            rbv.parse_literal_yaml("x: 999999999999999999999999999\n")
        with self.assertRaisesRegex(rbv.BundleParseError, r"floating-point"):
            rbv.parse_literal_yaml("x: 3.14\n")
        with self.assertRaisesRegex(rbv.BundleParseError, r"floating-point"):
            rbv.parse_literal_json('{"x": 3.14}')

        # Pathological recipient weight rejected to prevent WRR loop DoS
        huge_weight = rbv.parse_raw_bundle(MINIMAL_VALID_YAML)
        huge_weight["recipients"][0]["weight"] = 1_000_000
        with self.assertRaisesRegex(rbv.BundleValidationError, r"'weight'"):
            rbv.validate_bundle(huge_weight)

        # JSON trailing '\n' in handle / recipient id / pool name must be rejected (no self-QA bypass)
        for mutate_nl in (
            lambda b: b.update({"bundle_id": "bad-slug\n"}),
            lambda b: b["pools"][0].update({"name": "p1\n"}),
            lambda b: b["recipients"][0].update({"id": "agent-alpha\n"}),
            lambda b: b["recipients"][0].update({"name": "agent-alpha\n"}),
        ):
            nl_raw = rbv.parse_raw_bundle(MINIMAL_VALID_YAML)
            mutate_nl(nl_raw)
            with self.assertRaises(rbv.BundleValidationError):
                rbv.validate_bundle(rbv.parse_literal_json(json.dumps(nl_raw)))


if __name__ == "__main__":
    unittest.main()
