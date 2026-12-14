"""Unit tests for operator_config_inventory.py (synthetic & live-repo invariants).

Adopted from Ductor (github.com/ductor-io/ductor, PR #189) by Alex Gibson (realtydev), Apache-2.0, re-implemented in stdlib Python for mastercoin-core.
"""
import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import operator_config_inventory as inv  # noqa: E402


SYNTHETIC_OMNICORE_H = """\
#ifndef BITCOIN_OMNICORE_OMNICORE_H
#define BITCOIN_OMNICORE_OMNICORE_H
int const DONT_STORE_MAINNET_STATE_UNTIL = 770000;
#endif
"""

SYNTHETIC_INIT_CPP = """\
void SetupServerArgs(ArgsManager& argsman)
{
    // Commented flag should never be extracted:
    // argsman.AddArg("-omnicommentedghost", "Should not appear (default: 9)", false, OptionsCategory::OMNI);
    /* argsman.AddArg("-omniblockghost", "Should not appear", false, OptionsCategory::OMNI); */
    argsman.AddArg("-omniprogressfrequency", "Time in seconds after which progress is reported (default: 30)", false, OptionsCategory::OMNI);
    argsman.AddArg("-omniseedblockfilter", "Set skipping of blocks without Omni txs (default: 1)", false, OptionsCategory::OMNI);
    argsman.AddArg("-omniskipstoringstate", "Skip storing state until block n (default: 770000)", false, OptionsCategory::OMNI);
    argsman.AddArg("-omnidebug=<category>", "Enable an Omni log category", false, OptionsCategory::OMNI);
    argsman.AddArg("-omnialertallowsender", "Whitelist senders of alerts", false, OptionsCategory::OMNI);
    argsman.AddArg("-omnialertignoresender", "Ignore senders of alerts", false, OptionsCategory::OMNI);
    argsman.AddArg("-omniactivationallowsender", "Whitelist senders of activations", false, OptionsCategory::OMNI);
    argsman.AddArg("-omniactivationignoresender", "Ignore senders of activations", false, OptionsCategory::OMNI);
    argsman.AddArg("-omnisecrettoken", "Synthetic secret daemon token (default: top_secret_default_val)", false, OptionsCategory::OMNI);
}
"""

SYNTHETIC_OMNICORE_CPP = """\
void InitOmni()
{
    int freq = gArgs.GetIntArg("-omniprogressfrequency", 30);
    bool seedFilter = gArgs.GetBoolArg("-omniseedblockfilter", MainNet());
    int skipUntil = gArgs.GetIntArg("-omniskipstoringstate", MainNet() ? DONT_STORE_MAINNET_STATE_UNTIL : 0);
    const std::vector<std::string>& dbg = gArgs.GetArgs("-omnidebug");
    if (gArgs.IsArgSet("-omniactivationallowsender")) {
        auto s = gArgs.GetArgs("-omniactivationallowsender");
    }
    if (gArgs.IsArgSet("-omniactivationignoresender")) {
        auto s = gArgs.GetArgs("-omniactivationignoresender");
    }
    if (gArgs.IsArgSet("-omnialertallowsender")) {
        auto s = gArgs.GetArgs("-omnialertallowsender");
    }
    if (gArgs.IsArgSet("-omnialertignoresender")) {
        auto s = gArgs.GetArgs("-omnialertignoresender");
    }
    std::string tok = gArgs.GetArg("-omnisecrettoken", "top_secret_default_val");
}
"""

SYNTHETIC_MCP_LIB_RS = """\
const FORBIDDEN_SECRET_SUBSTRINGS: &[&str] = &[
    "preimage",
    "privkey",
    "private_key",
    "secret",
    "mnemonic",
    "seed",
    "wif",
    "xprv",
    "passphrase",
    "password",
];

const ALLOWED_PUBLIC_PREIMAGE_KEYS: &[&str] = &["txin0_preimage_hex", "contains_preimages"];

/// Synthetic MCP config with braces {"json": true} in doc comment.
#[derive(Debug, Clone)]
pub struct McpConfig {
    /// Target Bitcoin/Mastercoin network name.
    pub network: String,
    /// Secret covered by FORBIDDEN_SECRET_SUBSTRINGS ("secret").
    pub client_secret: String,
    /// Secret NOT covered by FORBIDDEN_SECRET_SUBSTRINGS.
    pub raw_bearer_cred: Option<String>,
    /// Public compressed secp256k1 key (must remain public).
    pub node_pubkey: [u8; 33],
    /// Public allowlisted QSB preimage hex (must remain public).
    pub txin0_preimage_hex: String,
    /// Complex generic tuple type with inner comma.
    pub endpoint_pair: Option<(String, u16)>,
    /// Hot-reloadable rate ceiling. @scope: dynamic/policy
    pub dynamic_rate_cap: u32,
    internal_counter: usize,
}

impl Default for McpConfig {
    fn default() -> Self {
        Self {
            network: "signet".to_string(),
            client_secret: "never_leak_this_secret_literal".to_string(),
            raw_bearer_cred: None,
            node_pubkey: [0u8; 33],
            txin0_preimage_hex: String::new(),
            endpoint_pair: None,
            dynamic_rate_cap: 100,
            internal_counter: 0,
        }
    }
}
"""


class TestOperatorConfigInventory(unittest.TestCase):
    def test_attribution_and_schema_constants(self):
        self.assertEqual(inv.SCHEMA_VERSION, "mastercoin.operator-config-inventory/v1")
        self.assertIn(
            "Adopted from Ductor (github.com/ductor-io/ductor, PR #189) by Alex Gibson (realtydev), "
            "Apache-2.0, re-implemented in stdlib Python for mastercoin-core.",
            inv.ATTRIBUTION,
        )

    def test_sensitivity_classifier_positive_negative_and_token_bounds(self):
        secret_names = (
            "rpc_pass",
            "user_password",
            "wallet_passphrase",
            "client_secret",
            "shielded_token_hex",
            "proxy_api_key",
            "operator_privkey",
            "issuer_private_key",
            "wallet_seed",
            "recovery_mnemonic",
            "sponsor_wif",
            "master_xprv",
            "secret_preimage",
            "internal_sk",
            "hors_sk",
            "spend_sk",
            "backend_rpc_auth",
            "basic_auth",
            "expected_auth",
            "raw_bearer_cred",
            "-omnipassword",
            "-omnisecret",
            "-omnitoken",
            "-omniseed",
        )
        for name in secret_names:
            with self.subTest(secret=name):
                self.assertEqual(inv.classify_sensitivity(name), "secret")

        public_names = (
            "-omniseedblockfilter",
            "-omniskipstoringstate",
            "-omnidebug",
            "-omnisafeaddresses",
            "bypass_cache",
            "allow_passthrough",
            "pubkey_bytes",
            "issuer_public_key",
            "refund_xonly",
            "xmr_view_pk",
            "master_xpub",
            "txin0_preimage_hex",
            "contains_preimages",
            "key_hash",
            "allowed_properties",
            "max_sponsor_cost_sats",
        )
        for name in public_names:
            with self.subTest(public=name):
                self.assertEqual(inv.classify_sensitivity(name), "public")

    def test_cpp_omni_flags_authority_isolation_defaults_and_comments(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "src/omnicore").mkdir(parents=True)
            (root / "src/init.cpp").write_text(SYNTHETIC_INIT_CPP, encoding="utf-8")
            (root / "src/omnicore/omnicore.h").write_text(SYNTHETIC_OMNICORE_H, encoding="utf-8")
            (root / "src/omnicore/omnicore.cpp").write_text(SYNTHETIC_OMNICORE_CPP, encoding="utf-8")

            result = inv.build_inventory(root)

        self.assertEqual(result["unparsed"], [])
        by_flag = {f["flag"]: f for f in result["cpp_omni_flags"]}

        # Commented-out flags must not appear.
        self.assertNotIn("-omnicommentedghost", by_flag)
        self.assertNotIn("-omniblockghost", by_flag)

        # Exact 4 authority-override flags isolated.
        auth_flags = {f["flag"] for f in result["cpp_omni_flags"] if f["authority_override"]}
        self.assertEqual(
            auth_flags,
            {
                "-omniactivationallowsender",
                "-omniactivationignoresender",
                "-omnialertallowsender",
                "-omnialertignoresender",
            },
        )
        for af in auth_flags:
            self.assertTrue(by_flag[af]["restart_required"])
            self.assertEqual(by_flag[af]["scope"], "static/startup/restart-required")
            self.assertEqual(by_flag[af]["sensitivity"], "public")

        # Benign general flags.
        self.assertFalse(by_flag["-omniseedblockfilter"]["authority_override"])
        self.assertEqual(by_flag["-omniseedblockfilter"]["sensitivity"], "public")
        self.assertEqual(by_flag["-omniseedblockfilter"]["default"], "1 (mainnet), 0 (other)")
        self.assertEqual(by_flag["-omniskipstoringstate"]["default"], "770000 (mainnet), 0 (other)")
        self.assertEqual(by_flag["-omnidebug"]["syntax"], "-omnidebug=<category>")
        self.assertEqual(by_flag["-omnidebug"]["kind"], "multi_string")

        # Secret C++ flag has its default redacted and never leaks into JSON or Markdown.
        sec = by_flag["-omnisecrettoken"]
        self.assertEqual(sec["sensitivity"], "secret")
        self.assertEqual(sec["default"], "<REDACTED>")
        self.assertTrue(sec["default_redacted"])
        rendered_json = json.dumps(result)
        rendered_md = inv.render_markdown(result)
        self.assertNotIn("top_secret_default_val", rendered_json)
        self.assertNotIn("top_secret_default_val", rendered_md)

    def test_rust_struct_covered_vs_uncovered_secrets_and_require_redaction_gate(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mcp_dir = root / "rust/crates/mastercoin-mcp/src"
            mcp_dir.mkdir(parents=True)
            mcp_file = mcp_dir / "lib.rs"
            mcp_file.write_text(SYNTHETIC_MCP_LIB_RS, encoding="utf-8")

            result = inv.build_inventory(root)
            self.assertEqual(result["unparsed"], [])
            self.assertEqual(len(result["rust_config_structs"]), 1)
            st = result["rust_config_structs"][0]
            by_field = {f["name"]: f for f in st["fields"]}

            # Private internal field excluded from public operator config surface.
            self.assertNotIn("internal_counter", by_field)

            # Covered secret: client_secret -> matches "secret", default redacted.
            cs = by_field["client_secret"]
            self.assertEqual(cs["sensitivity"], "secret")
            self.assertEqual(cs["default"], "<REDACTED>")
            self.assertTrue(cs["default_redacted"])
            self.assertTrue(cs["mcp_redaction_covered"])
            self.assertIn("secret", cs["matched_mcp_substrings"])

            # Uncovered secret: raw_bearer_cred -> sensitivity secret, NOT covered by MCP guard.
            rb = by_field["raw_bearer_cred"]
            self.assertEqual(rb["sensitivity"], "secret")
            self.assertEqual(rb["default"], "<REDACTED>")
            self.assertFalse(rb["mcp_redaction_covered"])
            self.assertEqual(
                [u["qualified"] for u in result["unredacted_secret_fields"]],
                ["McpConfig.raw_bearer_cred"],
            )

            # Public fields & tuple generic with inner comma.
            self.assertEqual(by_field["node_pubkey"]["sensitivity"], "public")
            self.assertEqual(by_field["txin0_preimage_hex"]["sensitivity"], "public")
            self.assertEqual(by_field["endpoint_pair"]["rust_type"], "Option<(String, u16)>")
            self.assertEqual(by_field["dynamic_rate_cap"]["scope"], "dynamic/policy")
            self.assertFalse(by_field["dynamic_rate_cap"]["restart_required"])

            # Secret literal never appears in JSON or Markdown.
            md = inv.render_markdown(result)
            self.assertNotIn("never_leak_this_secret_literal", json.dumps(result))
            self.assertNotIn("never_leak_this_secret_literal", md)
            self.assertIn("**SECRET**", md)
            self.assertIn("COVERED (`secret`)", md)
            self.assertIn("UNCOVERED (needs `bearer`)", md)

            # --require-mcp-redaction must exit 1 while raw_bearer_cred is uncovered.
            out_buf, err_buf = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                rc_fail = inv.main(["--repo-root", str(root), "--require-mcp-redaction", "--markdown"])
            self.assertEqual(rc_fail, 1)
            self.assertIn("McpConfig.raw_bearer_cred", err_buf.getvalue())

            # Once "bearer" is added to FORBIDDEN_SECRET_SUBSTRINGS, --require-mcp-redaction exits 0.
            updated_rs = SYNTHETIC_MCP_LIB_RS.replace(
                '"password",\n];',
                '"password",\n    "bearer",\n];',
            )
            mcp_file.write_text(updated_rs, encoding="utf-8")
            out_buf2, err_buf2 = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out_buf2), contextlib.redirect_stderr(err_buf2):
                rc_ok = inv.main(["--repo-root", str(root), "--require-mcp-redaction", "--markdown"])
            self.assertEqual(rc_ok, 0)
            self.assertEqual(err_buf2.getvalue(), "")

    def test_unparsed_adversarial_inputs_flagged_never_guessed(self):
        bad_cpp = """\
void BadOmni()
{
    int x = gArgs.GetIntArg("-omnidynamic", ComputeDynamicDefault(a, b));
    std::string y = gArgs.GetArg("-omni$$badflag", "abc");
    std::string z = gArgs.GetArg("-omniunclosed", "abc"
"""
        bad_mcp_rs = """\
const FORBIDDEN_SECRET_SUBSTRINGS: &[&str] = &["secret", NON_LITERAL_CONST];

pub struct McpConfig {
    pub ok_field: u32,
    inject_hidden_fields!(secret_macro);
}
"""
        unclosed_rs = """\
pub struct BrokenConfig {
    pub listen_port: u16,
"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "src/omnicore").mkdir(parents=True)
            (root / "src/omnicore/bad.cpp").write_text(bad_cpp, encoding="utf-8")
            (root / "rust/crates/mastercoin-mcp/src").mkdir(parents=True)
            (root / "rust/crates/mastercoin-mcp/src/lib.rs").write_text(bad_mcp_rs, encoding="utf-8")
            (root / "rust/crates/custom-svc/src").mkdir(parents=True)
            (root / "rust/crates/custom-svc/src/lib.rs").write_text(unclosed_rs, encoding="utf-8")

            result = inv.build_inventory(root)

        reasons = [u["reason"] for u in result["unparsed"]]
        items = [u["item"] for u in result["unparsed"]]

        # Dynamic C++ default is not guessed (default is None) and is flagged under unparsed.
        by_flag = {f["flag"]: f for f in result["cpp_omni_flags"]}
        self.assertIsNone(by_flag["-omnidynamic"]["default"])
        self.assertIn("-omnidynamic", items)
        self.assertIn("-omni$$badflag", items)
        self.assertTrue(any("unclosed C++ argument call" in r for r in reasons))
        self.assertIn("FORBIDDEN_SECRET_SUBSTRINGS", items)
        self.assertIn("McpConfig::<field>", items)
        self.assertIn("custom-svc::BrokenConfig", items)

        md = inv.render_markdown(result)
        self.assertIn("## UNPARSED", md)
        self.assertIn("`-omnidynamic`", md)
        self.assertIn("`McpConfig::<field>`", md)

    def test_markdown_check_drift_detection_and_missing_file(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "src/omnicore").mkdir(parents=True)
            (root / "src/init.cpp").write_text(SYNTHETIC_INIT_CPP, encoding="utf-8")
            (root / "src/omnicore/omnicore.h").write_text(SYNTHETIC_OMNICORE_H, encoding="utf-8")
            (root / "src/omnicore/omnicore.cpp").write_text(SYNTHETIC_OMNICORE_CPP, encoding="utf-8")

            doc_path = root / "OPERATOR-CONFIG.md"
            doc_path.write_text(inv.render_markdown(inv.build_inventory(root)), encoding="utf-8")

            # Clean sync -> exit 0
            out_ok, err_ok = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out_ok), contextlib.redirect_stderr(err_ok):
                rc_sync = inv.main(["--repo-root", str(root), "--check", str(doc_path)])
            self.assertEqual(rc_sync, 0)

            # Mutated markdown (tampered sensitivity label) -> exit 1 with unified diff on stderr
            tampered = doc_path.read_text(encoding="utf-8").replace("**SECRET**", "public", 1)
            doc_path.write_text(tampered, encoding="utf-8")
            out_drift, err_drift = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out_drift), contextlib.redirect_stderr(err_drift):
                rc_drift = inv.main(["--repo-root", str(root), "--check", str(doc_path)])
            self.assertEqual(rc_drift, 1)
            self.assertIn("DRIFT", err_drift.getvalue())
            self.assertIn("---", err_drift.getvalue())
            self.assertIn("+++", err_drift.getvalue())

            # Nonexistent target file -> exit 2
            out_miss, err_miss = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out_miss), contextlib.redirect_stderr(err_miss):
                rc_missing = inv.main(["--repo-root", str(root), "--check", str(root / "NOPE.md")])
            self.assertEqual(rc_missing, 2)

    def test_live_repo_zero_unparsed_invariants_and_doc_in_sync(self):
        repo_root = Path(__file__).resolve().parents[4]
        result = inv.build_inventory(repo_root)
        self.assertEqual(result["schema"], "mastercoin.operator-config-inventory/v1")
        self.assertEqual(result["unparsed"], [])

        # C++ -omni* authority-override isolation on live repo.
        by_flag = {f["flag"]: f for f in result["cpp_omni_flags"]}
        expected_auth = {
            "-omniactivationallowsender",
            "-omniactivationignoresender",
            "-omnialertallowsender",
            "-omnialertignoresender",
        }
        actual_auth = {f["flag"] for f in result["cpp_omni_flags"] if f["authority_override"]}
        self.assertEqual(actual_auth, expected_auth)
        for benign in (
            "-omnidebug",
            "-omnilogfile",
            "-omniprogressfrequency",
            "-omnisafeaddresses",
            "-omniseedblockfilter",
            "-omniskipstoringstate",
            "-omniuiwalletscope",
            "-omniuseragent",
        ):
            self.assertIn(benign, by_flag)
            self.assertFalse(by_flag[benign]["authority_override"])
            self.assertEqual(by_flag[benign]["sensitivity"], "public")
            self.assertTrue(by_flag[benign]["restart_required"])

        # Rust structs dynamically parsed (resilient to concurrent field additions).
        by_struct = {s["struct"]: s for s in result["rust_config_structs"]}
        for required_struct in (
            "McpConfig",
            "SponsorPolicy",
            "ProxyConfig",
            "LimitsConfig",
            "BroadcastConfig",
            "EpochFlushPolicy",
            "OperatorEndpoint",
            "OmniRpcClient",
            "ServerConfig",
        ):
            self.assertIn(required_struct, by_struct)

        mcp_fields = {f["name"]: f for f in by_struct["McpConfig"]["fields"]}
        for secret_field in ("rpc_pass", "proxy_api_key", "shielded_token_hex"):
            self.assertIn(secret_field, mcp_fields)
            self.assertEqual(mcp_fields[secret_field]["sensitivity"], "secret")
            self.assertEqual(mcp_fields[secret_field]["default"], "<REDACTED>")
            self.assertTrue(mcp_fields[secret_field]["default_redacted"])

        sponsor_fields = {f["name"]: f for f in by_struct["SponsorPolicy"]["fields"]}
        self.assertIn("allowed_properties", sponsor_fields)
        self.assertIn("max_sponsor_cost_sats", sponsor_fields)

        proxy_fields = {f["name"]: f for f in by_struct["ProxyConfig"]["fields"]}
        self.assertEqual(proxy_fields["backend_rpc_auth"]["sensitivity"], "secret")

        # Verify unredacted_secret_fields parity invariant dynamically against FORBIDDEN_SECRET_SUBSTRINGS.
        forbidden = result["mcp_secret_guard"]["forbidden_secret_substrings"]
        allowed_pub = {k.lower() for k in result["mcp_secret_guard"]["allowed_public_preimage_keys"]}
        expected_unredacted = []
        for st in result["rust_config_structs"]:
            for fld in st["fields"]:
                if fld["sensitivity"] == "secret":
                    lower = fld["name"].lower()
                    covered = (lower not in allowed_pub) and any(sub in lower for sub in forbidden)
                    self.assertEqual(fld["mcp_redaction_covered"], covered)
                    if not covered:
                        expected_unredacted.append(f"{st['struct']}.{fld['name']}")
        self.assertEqual(
            [u["qualified"] for u in result["unredacted_secret_fields"]],
            expected_unredacted,
        )

        # Verify committed OPERATOR-CONFIG.md is byte-for-byte in sync.
        out_sync, err_sync = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out_sync), contextlib.redirect_stderr(err_sync):
            rc = inv.main([
                "--repo-root",
                str(repo_root),
                "--check",
                str(repo_root / "doc/mastercoin/OPERATOR-CONFIG.md"),
            ])
        self.assertEqual(rc, 0, msg=err_sync.getvalue())

    def test_rust_cross_module_constant_and_derived_default_resolution(self):
        consts_rs = """\
pub const DEFAULT_ACTOR_NAME: &str = "steward-bot";
pub const DEFAULT_BUDGET_SATS: u64 = 250_000;
pub const SECRET_DEFAULT_TOK: &str = "do_not_expose_const_secret";
"""
        policy_rs = """\
#[derive(Clone, Debug, Default)]
pub struct DerivedBatchPolicy {
    pub batch_only: bool,
    pub min_batch: usize,
    pub tags: Vec<String>,
    pub api_key_opt: Option<String>,
}

pub struct SponsorPolicy {
    pub actor: String,
    pub budget_sats: u64,
    pub admin_token: String,
}

impl Default for SponsorPolicy {
    fn default() -> Self {
        Self {
            actor: DEFAULT_ACTOR_NAME.to_string(),
            budget_sats: DEFAULT_BUDGET_SATS,
            admin_token: SECRET_DEFAULT_TOK.to_string(),
        }
    }
}
"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sdir = root / "rust/crates/mastercoin-sponsor/src"
            sdir.mkdir(parents=True)
            (sdir / "consts.rs").write_text(consts_rs, encoding="utf-8")
            (sdir / "policy.rs").write_text(policy_rs, encoding="utf-8")

            result = inv.build_inventory(root)

        self.assertEqual(result["unparsed"], [])
        by_struct = {s["struct"]: s for s in result["rust_config_structs"]}
        self.assertIn("DerivedBatchPolicy", by_struct)
        self.assertIn("SponsorPolicy", by_struct)

        sp_fields = {f["name"]: f for f in by_struct["SponsorPolicy"]["fields"]}
        self.assertEqual(sp_fields["actor"]["default"], '"steward-bot"')
        self.assertEqual(sp_fields["budget_sats"]["default"], "250_000")
        self.assertEqual(sp_fields["admin_token"]["sensitivity"], "secret")
        self.assertEqual(sp_fields["admin_token"]["default"], "<REDACTED>")
        self.assertNotIn("do_not_expose_const_secret", json.dumps(result))
        self.assertNotIn("do_not_expose_const_secret", inv.render_markdown(result))

        db_fields = {f["name"]: f for f in by_struct["DerivedBatchPolicy"]["fields"]}
        self.assertEqual(db_fields["batch_only"]["default"], "false")
        self.assertEqual(db_fields["min_batch"]["default"], "0")
        self.assertEqual(db_fields["tags"]["default"], "[]")
        self.assertEqual(db_fields["api_key_opt"]["sensitivity"], "secret")
        self.assertEqual(db_fields["api_key_opt"]["default"], "<REDACTED>")

    def test_json_cli_stdout_mode_and_summary_accounting(self):
        repo_root = Path(__file__).resolve().parents[4]
        out_json, err_json = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out_json), contextlib.redirect_stderr(err_json):
            rc = inv.main(["--repo-root", str(repo_root)])
        self.assertEqual(rc, 0)
        payload = json.loads(out_json.getvalue())
        self.assertEqual(payload["schema"], "mastercoin.operator-config-inventory/v1")
        s = payload["summary"]
        self.assertEqual(
            s["cpp_authority_override_count"] + s["cpp_general_flag_count"],
            s["cpp_flag_count"],
        )
        self.assertEqual(
            s["secret_setting_count"] + s["public_setting_count"],
            s["cpp_flag_count"] + s["rust_field_count"],
        )
        self.assertEqual(s["unparsed_count"], 0)


if __name__ == "__main__":
    unittest.main()
