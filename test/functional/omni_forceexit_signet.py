#!/usr/bin/env python3
# Copyright (c) 2026 The Mastercoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Signet end-to-end for the #306 production force-exit path.

All transaction construction lives in the production Rust crates;
this functional test is the repeatable driver. It runs the Rust
signet e2e (`exit_l1_signet_e2e`), which stands up its own
custom-signet `omnicored` in a fresh datadir, deposits signet BTC
into a force-exit vault through the production peg-in plan,
circulates the note holder-to-holder through on-chain rotations
plus the #494 registry rebind, deletes every operator key, waits
out the matured CLTV timelock, and exits alone through the #495
L1 exit serializer. Every broadcast is first proven
mempool-standard with `testmempoolaccept` inside the Rust e2e.

The run mines several thousand custom-signet blocks, so it is
opt-in: it executes only with REQUIRE_EXIT_L1_SIGNET=1 (otherwise
it skips, keeping the default suite fast). Run directly:

    REQUIRE_EXIT_L1_SIGNET=1 test/functional/omni_forceexit_signet.py

or through cargo:

    OMNICORED=$PWD/src/omnicored REQUIRE_EXIT_L1_SIGNET=1 \\
      cargo test --release -p mastercoin-shielded \\
      --test exit_l1_signet_e2e -- --nocapture

Knobs (forwarded to the Rust e2e): SIGNET_EXIT_ROTATIONS,
EXIT_L1_SIGNET_DATADIR, EXIT_L1_SIGNET_KEEP_DATADIR,
EXIT_L1_SIGNET_EVIDENCE_FILE.
"""

import os
import shutil
import subprocess
import sys

from test_framework.test_framework import BitcoinTestFramework, SkipTest
from test_framework.util import assert_equal


class OmniForceExitSignetTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "signet"
        self.num_nodes = 0  # the Rust e2e owns its node lifecycle
        self.setup_clean_chain = True

    def skip_test_if_missing_module(self):
        if not os.environ.get("REQUIRE_EXIT_L1_SIGNET"):
            raise SkipTest(
                "opt-in long-running signet e2e; set REQUIRE_EXIT_L1_SIGNET=1 to run"
            )
        if shutil.which("cargo") is None and not os.path.exists(
            os.path.expanduser("~/.cargo/bin/cargo")
        ):
            raise SkipTest("cargo not found (needed for the Rust signet e2e)")

    def run_test(self):
        srcdir = self.config["environment"]["SRCDIR"]
        builddir = self.config["environment"]["BUILDDIR"]
        omnicored = os.environ.get(
            "OMNICORED", os.path.join(builddir, "src", "omnicored")
        )
        assert os.path.isfile(omnicored), f"omnicored not found at {omnicored}"

        evidence_file = os.path.join(self.options.tmpdir, "signet-evidence.txt")
        env = dict(os.environ)
        env["OMNICORED"] = omnicored
        env["REQUIRE_EXIT_L1_SIGNET"] = "1"
        env.setdefault("EXIT_L1_SIGNET_EVIDENCE_FILE", evidence_file)
        cargo = shutil.which("cargo") or os.path.expanduser("~/.cargo/bin/cargo")

        cmd = [
            cargo,
            "test",
            "--release",
            "--manifest-path",
            os.path.join(srcdir, "rust", "Cargo.toml"),
            "-p",
            "mastercoin-shielded",
            "--test",
            "exit_l1_signet_e2e",
            "--",
            "--nocapture",
        ]
        self.log.info("Running Rust signet e2e: %s", " ".join(cmd))
        proc = subprocess.run(
            cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, timeout=7200,
        )
        sys.stdout.write(proc.stdout)
        assert_equal(proc.returncode, 0)

        with open(evidence_file) as f:
            evidence = f.read()
        for marker in (
            "chain=signet",
            "deposit_txid=",
            "db1_unrotated_recipient_exit=BadHolderKey",
            "operators_killed=true",
            "exit_mempool_accepted=true",
            "evidence_produced",
            "import=ok",
            "reconcile",
            "DONE",
        ):
            assert marker in evidence, f"missing evidence marker {marker!r}:\n{evidence}"
        self.log.info("Signet force-exit evidence:\n%s", evidence)


if __name__ == "__main__":
    OmniForceExitSignetTest().main()
