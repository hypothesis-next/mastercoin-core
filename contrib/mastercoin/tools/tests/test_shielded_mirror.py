"""Tests for check_shielded_mirror.py (#243).

`TestLiveRepoParity` asserts parity on the real tree, so the existing
`shielded-ci.yml` step that runs `unittest discover` over this directory
enforces the mirror on every PR without touching `.github/workflows/`.
The other cases run the checker against synthetic trees.
"""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
import check_shielded_mirror as mirror  # noqa: E402

REPO_ROOT = TOOLS.parents[2]


class SyntheticTree:
    """A temporary repo root with the two mirror directories."""

    def __init__(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.poc = self.root / mirror.POC_DIR
        self.crate = self.root / mirror.CRATE_DIR
        self.poc.mkdir(parents=True)
        self.crate.mkdir(parents=True)

    def both(self, name, data=b"fn f() {}\n"):
        (self.poc / name).write_bytes(data)
        (self.crate / name).write_bytes(data)

    def close(self):
        self._tmp.cleanup()


class TestCheck(unittest.TestCase):
    def setUp(self):
        self.t = SyntheticTree()
        self.addCleanup(self.t.close)

    def run_check(self, mirrored=("a.rs", "b.rs"), allowed=()):
        return mirror.check(self.t.root, mirrored, allowed)

    def test_identical_files_pass(self):
        self.t.both("a.rs")
        self.t.both("b.rs", b"// other\n")
        rep = self.run_check()
        self.assertTrue(rep.ok)
        self.assertEqual(rep.checked, ["a.rs", "b.rs"])

    def test_one_byte_drift_fails_and_names_file_and_line(self):
        self.t.both("a.rs")
        self.t.both("b.rs", b"line1\nline2\n")
        (self.t.crate / "b.rs").write_bytes(b"line1\nline3\n")
        rep = self.run_check()
        self.assertFalse(rep.ok)
        self.assertEqual([d["file"] for d in rep.drifted], ["b.rs"])
        self.assertEqual(rep.drifted[0]["first_diff_line"], 2)

    def test_trailing_newline_only_drift_fails(self):
        self.t.both("a.rs")
        self.t.both("b.rs", b"x\n")
        (self.t.crate / "b.rs").write_bytes(b"x\n\n")
        self.assertFalse(self.run_check().ok)

    def test_crlf_drift_fails(self):
        self.t.both("a.rs")
        self.t.both("b.rs", b"x\n")
        (self.t.crate / "b.rs").write_bytes(b"x\r\n")
        self.assertFalse(self.run_check().ok)

    def test_missing_copy_fails(self):
        self.t.both("a.rs")
        (self.t.poc / "b.rs").write_bytes(b"x\n")
        rep = self.run_check()
        self.assertFalse(rep.ok)
        self.assertEqual(rep.missing, [(mirror.CRATE_DIR / "b.rs").as_posix()])

    def test_unregistered_shared_file_fails(self):
        self.t.both("a.rs")
        self.t.both("b.rs")
        self.t.both("new_mirror.rs")
        rep = self.run_check()
        self.assertFalse(rep.ok)
        self.assertEqual(rep.unregistered, ["new_mirror.rs"])

    def test_allowed_divergent_file_may_differ(self):
        self.t.both("a.rs")
        self.t.both("b.rs")
        (self.t.poc / "lib.rs").write_bytes(b"poc\n")
        (self.t.crate / "lib.rs").write_bytes(b"crate\n")
        self.assertTrue(self.run_check(allowed=("lib.rs",)).ok)

    def test_file_in_one_tree_only_is_ignored(self):
        self.t.both("a.rs")
        self.t.both("b.rs")
        (self.t.poc / "main.rs").write_bytes(b"fn main() {}\n")
        self.assertTrue(self.run_check().ok)

    def test_symlinked_copy_fails(self):
        self.t.both("a.rs")
        (self.t.poc / "b.rs").write_bytes(b"x\n")
        (self.t.crate / "b.rs").symlink_to(self.t.poc / "b.rs")
        rep = self.run_check()
        self.assertFalse(rep.ok)
        self.assertEqual(rep.symlinks, [(mirror.CRATE_DIR / "b.rs").as_posix()])
        self.assertIn("must be a regular file", mirror._render(rep))

    def test_unregistered_shared_file_in_subdirectory_fails(self):
        self.t.both("a.rs")
        self.t.both("b.rs")
        (self.t.poc / "sub").mkdir()
        (self.t.crate / "sub").mkdir()
        self.t.both("sub/x.rs")
        self.assertEqual(self.run_check().unregistered, ["sub/x.rs"])
        self.assertTrue(self.run_check(mirrored=("a.rs", "b.rs", "sub/x.rs")).ok)

    def test_case_only_rename_of_unregistered_file_fails(self):
        self.t.both("a.rs")
        self.t.both("b.rs")
        (self.t.poc / "case.rs").write_bytes(b"one\n")
        (self.t.crate / "Case.rs").write_bytes(b"two\n")
        self.assertEqual(self.run_check().unregistered, ["case.rs"])

    def test_case_only_rename_of_registered_copy_fails(self):
        self.t.both("a.rs")
        (self.t.poc / "b.rs").write_bytes(b"x\n")
        (self.t.crate / "B.rs").write_bytes(b"x\n")
        rep = self.run_check()
        self.assertFalse(rep.ok)
        self.assertEqual(rep.missing, [(mirror.CRATE_DIR / "b.rs").as_posix()])

    def test_registry_overlap_and_duplicates_fail(self):
        self.t.both("a.rs")
        self.t.both("b.rs")
        self.assertFalse(self.run_check(allowed=("a.rs",)).ok)
        self.assertFalse(self.run_check(mirrored=("a.rs", "a.rs", "b.rs")).ok)

    def test_missing_directory_fails(self):
        with tempfile.TemporaryDirectory() as empty:
            self.assertFalse(mirror.check(Path(empty)).ok)

    def test_cli_exit_codes(self):
        self.t.both("a.rs")
        self.t.both("b.rs")
        script = str(TOOLS / "check_shielded_mirror.py")
        # Real registry against a synthetic tree: every MIRRORED file missing.
        r = subprocess.run([sys.executable, script, "--root", str(self.t.root)],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("missing mirrored file", r.stdout)
        for name in mirror.MIRRORED:
            self.t.both(name)
        (self.t.poc / "a.rs").unlink()
        (self.t.poc / "b.rs").unlink()
        ok = subprocess.run([sys.executable, script, "--json", "--root", str(self.t.root)],
                            capture_output=True, text=True)
        self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
        self.assertTrue(json.loads(ok.stdout)["ok"])
        bad = subprocess.run([sys.executable, script, "--nope"], capture_output=True, text=True)
        self.assertEqual(bad.returncode, 2)


class TestRegistry(unittest.TestCase):
    def test_documented_seven_are_registered(self):
        documented = {"pq_kem.rs", "wal.rs", "keccak.rs", "triptych.rs",
                      "shielded_m2.rs", "shielded_v2.rs", "secp256k1.rs"}
        self.assertLessEqual(documented, set(mirror.MIRRORED))


class TestLiveRepoParity(unittest.TestCase):
    def test_repo_mirror_in_parity(self):
        rep = mirror.check(REPO_ROOT)
        self.assertTrue(rep.ok, mirror._render(rep))
        self.assertEqual(len(rep.checked), len(mirror.MIRRORED))


if __name__ == "__main__":
    unittest.main()
