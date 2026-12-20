"""Unit tests for `check_doc_links.py` (nightly repo-hygiene link scan)."""

import tempfile
import unittest
from pathlib import Path

from contrib.mastercoin.tools.check_doc_links import check, github_slug


class TestCheckDocLinks(unittest.TestCase):
    def test_github_slug(self) -> None:
        self.assertEqual(github_slug("AI-assisted contributions"), "ai-assisted-contributions")
        self.assertEqual(github_slug("Track A: Rust & `poc-rs/`"), "track-a-rust--poc-rs")

    def test_resolving_and_broken_links(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "a.md").write_text(
                "# Title\n\n[ok](b.md#hello-world) [bad](missing.md) "
                "[badanchor](b.md#nope) [ext](https://example.com/x.md)\n",
                encoding="utf-8",
            )
            (root / "b.md").write_text("# Hello World\n", encoding="utf-8")
            errors = check(root)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(any("missing.md" in e for e in errors))
            self.assertTrue(any("nope" in e for e in errors))

    def test_clean_tree_and_setext_anchor_pass(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "a.md").write_text("[ok](b.md#some-heading)\n", encoding="utf-8")
            (root / "b.md").write_text("Some Heading\n------------\n", encoding="utf-8")
            self.assertEqual(check(root), [])


if __name__ == "__main__":
    unittest.main()
