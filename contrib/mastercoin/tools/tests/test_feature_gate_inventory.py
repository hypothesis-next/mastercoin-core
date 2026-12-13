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
        rc = inv.main([
            "--repo-root", str(repo_root),
            "--check", str(repo_root / "doc/mastercoin/FEATURE-GATES.md"),
        ])
        self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
