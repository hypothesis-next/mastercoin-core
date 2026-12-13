#!/usr/bin/env python3
# Copyright (c) 2026 The Mastercoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test Omni Layer consensus parameters and startup/persistence on signet."""

from feature_signet import signet_blocks
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

EXODUS_TESTNET_ADDRESS = "mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv"


class OmniSignetTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "signet"
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [[]]  # default public signet

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        assert_equal(node.getblockchaininfo()["chain"], "signet")

        # Signet uses the non-mainnet Exodus address for OMNI/TOMNI properties
        assert_equal(node.omni_getproperty(1)["issuer"], EXODUS_TESTNET_ADDRESS)
        assert_equal(node.omni_getproperty(2)["issuer"], EXODUS_TESTNET_ADDRESS)

        node.createwallet(wallet_name="w0", descriptors=True)
        wallet = node.get_wallet_rpc("w0")
        p2wpkh_addr = wallet.getnewaddress("", "bech32")
        p2tr_addr = wallet.getnewaddress("", "bech32m")

        # Signet uses testnet-compatible Omni Bech32 HRO ("to"), not mainnet ("o")
        assert p2wpkh_addr.startswith("tb1")
        assert p2tr_addr.startswith("tb1p")
        assert node.omni_encodeaddress(p2wpkh_addr).startswith("to1")
        assert node.omni_encodeaddress(p2tr_addr).startswith("to1p")

        # Connect real default-signet blocks (GENESIS_BLOCK == 1 on signet) and
        # verify Omni tracks the chain, computes a consensus hash, and persists cleanly.
        for height, block in enumerate(signet_blocks[:3], start=1):
            assert_equal(node.submitblock(block), None)
            assert_equal(node.getblockcount(), height)

        assert_equal(node.omni_getinfo()["block"], 3)
        assert_equal(node.omni_getinfo()["alerts"], [])
        assert_equal(node.omni_getcurrentconsensushash()["block"], 3)

        # Restart node and verify persisted Omni state reloads cleanly on signet
        self.restart_node(0)
        assert_equal(node.omni_getinfo()["block"], 3)
        assert_equal(node.omni_getinfo()["alerts"], [])
        assert_equal(node.omni_getcurrentconsensushash()["block"], 3)


if __name__ == "__main__":
    OmniSignetTest().main()
