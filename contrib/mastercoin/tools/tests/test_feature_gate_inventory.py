"""Unit tests for feature_gate_inventory.py on synthetic rules snippets."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import feature_gate_inventory as inv  # noqa: E402

HEADER = """\
namespace mastercore
{
//! Feature identifier to enable Class C transaction parsing and processing
const uint16_t FEATURE_CLASS_C = 1;
//! Feature identifier to enable widget mode
const uint16_t FEATURE_WIDGET = 99;

class CConsensusParams
{
public:
    //! First block of the Exodus crowdsale
    int GENESIS_BLOCK;
    //! Block to enable OP_RETURN based encoding
    int NULLDATA_BLOCK;
    //! Block to enable widget transactions
    int MSC_WIDGET_BLOCK;
    //! Block at which the authority sets rotate
    int AUTHORITY_ROTATION_BLOCK;
};
}
"""

CPP = """\
static constexpr int NEVER_ACTIVATED_BLOCK = std::numeric_limits<int>::max();

CMainConsensusParams::CMainConsensusParams()
{
    GENESIS_BLOCK = 249498;
    NULLDATA_BLOCK = 395000;
    MSC_WIDGET_BLOCK = NEVER_ACTIVATED_BLOCK;
    AUTHORITY_ROTATION_BLOCK = NEVER_ACTIVATED_BLOCK;
}

CTestNetConsensusParams::CTestNetConsensusParams()
{
    GENESIS_BLOCK = 263000;
    NULLDATA_BLOCK = 0;
    MSC_WIDGET_BLOCK = 0;
    AUTHORITY_ROTATION_BLOCK = 0;
}

CRegTestConsensusParams::CRegTestConsensusParams()
{
    GENESIS_BLOCK = 101;
    NULLDATA_BLOCK = SOME_UNPARSED_EXPR;
    MSC_WIDGET_BLOCK = std::numeric_limits<int>::max();
    AUTHORITY_ROTATION_BLOCK = 0;
}

bool ActivateFeature(uint16_t featureId, int activationBlock, uint32_t minClientVersion, int transactionBlock)
{
    switch (featureId) {
        case FEATURE_CLASS_C:
            MutableConsensusParams().NULLDATA_BLOCK = activationBlock;
        break;
        default:
            supported = false;
        break;
    }
}

bool DeactivateFeature(uint16_t featureId, int transactionBlock)
{
}
"""


class TestParsers(unittest.TestCase):
    def test_feature_constants(self):
        feats = inv.parse_feature_constants(HEADER)
        self.assertEqual(feats["FEATURE_CLASS_C"]["id"], 1)
        self.assertIn("Class C", feats["FEATURE_CLASS_C"]["description"])
        self.assertEqual(feats["FEATURE_WIDGET"]["id"], 99)

    def test_gate_fields_exclude_exodus_bounds(self):
        fields = inv.parse_gate_fields(HEADER)
        self.assertIn("NULLDATA_BLOCK", fields)
        self.assertIn("MSC_WIDGET_BLOCK", fields)
        self.assertIn("AUTHORITY_ROTATION_BLOCK", fields)
        self.assertNotIn("GENESIS_BLOCK", fields)

    def test_assignments_and_never_sentinel(self):
        assigns, unparsed = inv.parse_assignments(CPP)
        self.assertEqual(assigns["mainnet"]["NULLDATA_BLOCK"]["value"], 395000)
        self.assertFalse(assigns["mainnet"]["NULLDATA_BLOCK"]["never"])
        self.assertTrue(assigns["mainnet"]["MSC_WIDGET_BLOCK"]["never"])
        self.assertIsNone(assigns["mainnet"]["MSC_WIDGET_BLOCK"]["value"])
        # std::numeric_limits<int>::max() is the same NEVER sentinel
        self.assertTrue(assigns["regtest"]["MSC_WIDGET_BLOCK"]["never"])

    def test_unparsed_expression_is_flagged_not_guessed(self):
        assigns, unparsed = inv.parse_assignments(CPP)
        self.assertNotIn("NULLDATA_BLOCK", assigns["regtest"])
        flagged = [u for u in unparsed if u["item"] == "NULLDATA_BLOCK"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0]["network"], "regtest")

    def test_activation_map(self):
        mapping = inv.parse_activation_map(CPP)
        self.assertEqual(mapping["FEATURE_CLASS_C"]["parameter"], "NULLDATA_BLOCK")
        self.assertNotIn("FEATURE_WIDGET", mapping)

    def test_inventory_end_to_end(self, tmp=None):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "src/omnicore").mkdir(parents=True)
            (root / "src/omnicore/rules.h").write_text(HEADER)
            (root / "src/omnicore/rules.cpp").write_text(CPP)
            result = inv.build_inventory(root)
        by_param = {g["parameter"]: g for g in result["gates"]}
        self.assertEqual(by_param["NULLDATA_BLOCK"]["feature"]["constant"],
                         "FEATURE_CLASS_C")
        self.assertEqual(by_param["NULLDATA_BLOCK"]["heights"]["mainnet"]["value"],
                         395000)
        # regtest NULLDATA assignment was unparsable -> height None + UNPARSED entry
        self.assertIsNone(by_param["NULLDATA_BLOCK"]["heights"]["regtest"])
        # FEATURE_WIDGET has no ActivateFeature case -> UNPARSED, not invented
        self.assertTrue(any(u["item"] == "FEATURE_WIDGET" for u in result["unparsed"]))
        # MSC_WIDGET_BLOCK is NEVER on mainnet with no Phase 1 disposition -> flagged
        self.assertEqual(by_param["MSC_WIDGET_BLOCK"]["disposition"]["status"], "UNDECIDED")
        self.assertTrue(any(
            u["item"] == "MSC_WIDGET_BLOCK" and "Phase 1 disposition" in u["reason"]
            for u in result["unparsed"]
        ))
        # AUTHORITY_ROTATION_BLOCK is NEVER on mainnet and has an explicit PLANNED disposition
        self.assertEqual(by_param["AUTHORITY_ROTATION_BLOCK"]["disposition"]["status"], "PLANNED")
        md = inv.render_markdown(result)
        self.assertIn("NEVER (INT_MAX)", md)
        self.assertIn("UNPARSED", md)
        self.assertIn("Phase 1 — Mainnet `NEVER_ACTIVATED_BLOCK` Dispositions", md)

    def test_live_repo_has_zero_unparsed_and_doc_in_sync(self):
        repo_root = Path(__file__).resolve().parents[4]
        result = inv.build_inventory(repo_root)
        self.assertEqual(result["unparsed"], [])
        by_param = {g["parameter"]: g for g in result["gates"]}
        self.assertEqual(by_param["MSC_BET_BLOCK"]["disposition"]["status"], "RETIRED")
        self.assertEqual(by_param["FEES_FEATURE_BLOCK"]["disposition"]["status"], "RETIRED")
        self.assertEqual(by_param["MSC_SEND_TO_MANY_BLOCK"]["disposition"]["status"], "PLANNED")
        # FEATURE_FREEDEX (15): NEVER in the mainnet constructor, but activated on
        # mainnet by an on-chain feature activation at block 627250 (April 2020).
        freedex = by_param["FREEDEX_FEATURE_BLOCK"]
        self.assertTrue(freedex["heights"]["mainnet"]["never"])
        self.assertEqual(freedex["disposition"]["status"], "ACTIVE")
        self.assertEqual(freedex["onchain_activation"]["block"], 627250)
        rc = inv.main([
            "--repo-root", str(repo_root),
            "--check", str(repo_root / "doc/mastercoin/FEATURE-GATES.md"),
        ])
        self.assertEqual(rc, 0)


SPEC = """\
# Mastercoin Protocol Specification

### 3.1 Consensus Feature Gate Registry (`FEATURE_*` & Height Gates)

| ID | Identifier / Parameter | Mainnet Height | Disposition | Specification / Source |
|---|---|---|---|---|
| `1` | `FEATURE_CLASS_C` (`NULLDATA_BLOCK`) | `395000` | **LIVE** | `rules.h:23` |
| `99` | `FEATURE_WIDGET` (`MSC_WIDGET_BLOCK`) | `NEVER` | **BUILT (Gated)** | `rules.h:24` |
| `22` | `FEATURE_PEGGED` (`PEGGED_FEATURE_BLOCK`) | `NEVER` | **SPECIFIED** | `PEG-DESIGN.md` |
| — | `AUTHORITY_ROTATION_BLOCK` | `NEVER` | **BUILT (Gated)** | `rules.cpp:27` |

### 3.2 Transaction Type Registry (`0..65535`)

| Type(s) | Constant / Name | Status | Layer / Notes |
|---|---|---|---|
| `0` | `MSC_TYPE_SIMPLE_SEND` | **LIVE** (`249498`) | `tx.cpp` |
"""


def _inventory(header=HEADER, cpp=CPP):
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / "src/omnicore").mkdir(parents=True)
        (root / "src/omnicore/rules.h").write_text(header)
        (root / "src/omnicore/rules.cpp").write_text(cpp)
        return inv.build_inventory(root)


class TestSpecRegistry(unittest.TestCase):
    """§3.1 cross-check, driven by the synthetic rules fixtures above."""

    def _findings(self, spec_text):
        return inv.cross_check_spec(
            _inventory(), inv.parse_spec_registry(spec_text),
            inv.parse_feature_constants(HEADER))

    def _errors(self, spec_text):
        return [f for f in self._findings(spec_text) if f["severity"] == "error"]

    def test_in_sync_spec_has_no_errors(self):
        self.assertEqual(self._errors(SPEC), [])
        # A row for an unimplemented SPECIFIED id is allowed, not a note.
        self.assertFalse(any(f["code"] == "feature-unknown" for f in self._findings(SPEC)))

    def test_gate_id_mutation_is_detected(self):
        mutated = SPEC.replace("| `1` | `FEATURE_CLASS_C`", "| `7` | `FEATURE_CLASS_C`")
        errors = self._errors(mutated)
        self.assertEqual([f["code"] for f in errors], ["feature-id-mismatch"])
        self.assertIn("FEATURE_CLASS_C", errors[0]["message"])

    def test_mainnet_height_mutation_is_detected(self):
        mutated = SPEC.replace("| `395000` | **LIVE**", "| `395001` | **LIVE**")
        errors = self._errors(mutated)
        self.assertEqual([f["code"] for f in errors], ["height-mismatch"])
        self.assertIn("395001", errors[0]["message"])
        self.assertIn("395000", errors[0]["message"])

    def test_feature_row_removed_is_detected(self):
        mutated = SPEC.replace(
            "| `1` | `FEATURE_CLASS_C` (`NULLDATA_BLOCK`) | `395000` | **LIVE** | `rules.h:23` |\n", "")
        self.assertNotIn("FEATURE_CLASS_C", mutated)
        self.assertEqual([f["code"] for f in self._errors(mutated)], ["feature-missing"])

    def test_unimplemented_feature_is_allowed_only_when_specified(self):
        live = SPEC.replace("**SPECIFIED**", "**LIVE**")
        self.assertEqual([f["code"] for f in self._errors(live)], ["feature-unknown"])

    def test_wrong_parenthesised_parameter_is_detected(self):
        mutated = SPEC.replace("`FEATURE_CLASS_C` (`NULLDATA_BLOCK`)",
                               "`FEATURE_CLASS_C` (`MSC_WIDGET_BLOCK`)")
        errors = self._errors(mutated)
        # Renaming the parameter to one another row already owns is also a duplicate,
        # so both findings land: the mismatch on this row and the collision it creates.
        self.assertEqual([f["code"] for f in errors],
                         ["parameter-mismatch", "duplicate-parameter"])
        self.assertIn("MSC_WIDGET_BLOCK", errors[0]["message"])

    def test_unknown_gate_parameter_is_detected(self):
        mutated = SPEC.replace("| — | `AUTHORITY_ROTATION_BLOCK`",
                               "| — | `AUTHORITY_ROTATION_GATE`")
        self.assertEqual([f["code"] for f in self._errors(mutated)], ["gate-missing"])

    def test_unreadable_row_is_reported_not_guessed(self):
        mutated = SPEC.replace("| `NEVER` | **BUILT (Gated)** | `rules.h:24` |",
                               "| someday | **BUILT (Gated)** | `rules.h:24` |")
        codes = [f["code"] for f in self._findings(mutated)]
        self.assertIn("row-unparsed", codes)

    def test_unreadable_row_is_an_error_not_a_note(self):
        """A malformed §3.1 row must fail the gate, not pass it with exit 0."""
        mutated = SPEC.replace("| `NEVER` | **BUILT (Gated)** | `rules.h:24` |",
                               "| someday | **BUILT (Gated)** | `rules.h:24` |")
        errors = self._errors(mutated)
        self.assertIn("row-unparsed", [f["code"] for f in errors])
        self.assertFalse(any(f["code"] == "row-unparsed"
                             for f in self._findings(mutated)
                             if f["severity"] == "note"))

    def test_malformed_height_missing_backticks_is_an_error(self):
        """TBD for a numeric height: the row is unreadable and must exit non-zero."""
        mutated = SPEC.replace("`AUTHORITY_ROTATION_BLOCK` | `NEVER` |",
                               "`AUTHORITY_ROTATION_BLOCK` | TBD |")
        errors = self._errors(mutated)
        self.assertIn("row-unparsed", [f["code"] for f in errors])

    def test_duplicate_feature_row_is_detected(self):
        """A bogus duplicate FEATURE_* row above the valid one must not exit 0."""
        dup = "| — | `FEATURE_WIDGET` | `NEVER` | **SPECIFIED** | `PEG-DESIGN.md` |\n"
        mutated = SPEC.replace("| `1` | `FEATURE_CLASS_C`", dup + "| `1` | `FEATURE_CLASS_C`")
        errors = self._errors(mutated)
        # The duplicate is flagged, and because the earlier row now owns the lookup it
        # also carries no id where rules.h has one — both are real findings.
        self.assertEqual([f["code"] for f in errors],
                         ["feature-id-mismatch", "duplicate-feature"])
        self.assertIn("FEATURE_WIDGET", errors[1]["message"])

    def test_duplicate_parameter_is_detected(self):
        dup = "| — | `MSC_WIDGET_BLOCK` | `NEVER` | **BUILT (Gated)** | `rules.h:24` |\n"
        mutated = SPEC.replace("| — | `AUTHORITY_ROTATION_BLOCK`", dup + "| — | `AUTHORITY_ROTATION_BLOCK`")
        errors = self._errors(mutated)
        self.assertEqual([f["code"] for f in errors], ["duplicate-parameter"])
        self.assertIn("MSC_WIDGET_BLOCK", errors[0]["message"])

    def test_duplicate_numeric_id_is_detected(self):
        """§3.1's non-collision guarantee: two rows sharing an id must fail."""
        mutated = SPEC.replace("| `22` | `FEATURE_PEGGED`", "| `1` | `FEATURE_PEGGED`")
        errors = self._errors(mutated)
        self.assertEqual([f["code"] for f in errors], ["duplicate-id"])
        self.assertIn("1", errors[0]["message"])

    def test_unspecified_specified_row_must_stay_never(self):
        """An unimplemented SPECIFIED feature may not claim a real mainnet height."""
        mutated = SPEC.replace(
            "| `22` | `FEATURE_PEGGED` (`PEGGED_FEATURE_BLOCK`) | `NEVER` |",
            "| `22` | `FEATURE_PEGGED` (`PEGGED_FEATURE_BLOCK`) | `400000` |")
        errors = self._errors(mutated)
        self.assertEqual([f["code"] for f in errors], ["specified-not-never"])
        self.assertIn("FEATURE_PEGGED", errors[0]["message"])

    def test_extra_parameter_on_feature_row_is_detected(self):
        """A bogus second parameter next to the real one must not slip through."""
        mutated = SPEC.replace("`FEATURE_CLASS_C` (`NULLDATA_BLOCK`)",
                               "`FEATURE_CLASS_C` (`NULLDATA_BLOCK`) (`MSC_WIDGET_BLOCK`)")
        codes = [f["code"] for f in self._errors(mutated)]
        self.assertIn("parameter-mismatch", codes)

    def test_section_scan_stops_at_a_higher_heading(self):
        """Rows below an H1-H3 heading outside §3.1 are not part of the table."""
        mutated = SPEC.replace(
            "| — | `AUTHORITY_ROTATION_BLOCK` | `NEVER` | **BUILT (Gated)** | `rules.cpp:27` |\n",
            "| — | `AUTHORITY_ROTATION_BLOCK` | `NEVER` | **BUILT (Gated)** | `rules.cpp:27` |\n"
            "\n## Appendix\n\n"
            "| `77` | `FEATURE_APPENDIX` | `NEVER` | **SPECIFIED** | `x.md` |\n")
        registry = inv.parse_spec_registry(mutated)
        self.assertNotIn("FEATURE_APPENDIX", registry["by_feature"])

    def test_check_and_check_spec_are_mutually_exclusive(self):
        """--check must not be silently skipped when --check-spec is also passed."""
        with self.assertRaises(SystemExit) as cm:
            inv.main(["--repo-root", ".", "--check", "doc/mastercoin/FEATURE-GATES.md",
                      "--check-spec", "doc/mastercoin/MASTERCOIN-SPEC.md"])
        self.assertEqual(cm.exception.code, 2)

    def test_unlisted_gates_are_a_note_not_drift(self):
        notes = [f for f in self._findings(SPEC) if f["severity"] == "note"]
        self.assertEqual(notes, [])
        with_missing_row = SPEC.replace("| — | `AUTHORITY_ROTATION_BLOCK` | `NEVER` | "
                                        "**BUILT (Gated)** | `rules.cpp:27` |\n", "")
        codes = [f["code"] for f in self._findings(with_missing_row) if f["severity"] == "note"]
        self.assertEqual(codes, ["gates-unlisted"])

    def test_live_repo_spec_is_in_sync(self):
        repo_root = Path(__file__).resolve().parents[4]
        rc = inv.main(["--repo-root", str(repo_root), "--check-spec",
                       str(repo_root / "doc/mastercoin/MASTERCOIN-SPEC.md")])
        self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
