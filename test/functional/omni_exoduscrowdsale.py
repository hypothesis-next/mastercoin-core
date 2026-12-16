#!/usr/bin/env python3
# Copyright (c) 2026 The Mastercoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test omni_getcrowdsale for the initial Exodus crowdsale.

The purchases are reconstructed from blocks and cached. The cached result
must follow new blocks and reorganizations, and must be the same as the
result after a restart, which starts with an empty cache.
"""

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

FIRST_BLOCK = 101
EXODUS_CROWDSALE_ADDRESS = "moneyqMan7uh8FqdCA2BV5yZ8qVrc9ikLP"


class OmniExodusCrowdsaleTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def purchase(self, amount):
        return self.nodes[0].sendtoaddress(EXODUS_CROWDSALE_ADDRESS, amount)

    def purchase_with_change_of(self, txid, amount):
        """Spend the change of an earlier purchase.

        The sender is only reported, if the spent transaction is known to the
        Omni transaction database, which includes earlier purchases.
        """
        node = self.nodes[0]
        outputs = node.gettransaction(txid, True, True)["decoded"]["vout"]
        change = next(out for out in outputs if out["scriptPubKey"]["address"] != EXODUS_CROWDSALE_ADDRESS)
        result = node.send(outputs={EXODUS_CROWDSALE_ADDRESS: amount},
                           options={"inputs": [{"txid": txid, "vout": change["n"]}], "add_inputs": False})
        self.senders[result["txid"]] = change["scriptPubKey"]["address"]
        return result["txid"]

    def check_crowdsale(self, purchases):
        """Check both properties against a list of (txid, amount)."""
        node = self.nodes[0]
        raised = sum(Decimal(amount) for _, amount in purchases)

        for property_id in (1, 2):
            summary = node.omni_getcrowdsale(property_id)
            assert "participanttransactions" not in summary
            assert_equal(summary["propertyid"], property_id)
            assert_equal(Decimal(summary["amountraised"]), raised)
            assert_equal(Decimal(summary["tokensissued"]), raised * 100)
            assert_equal(summary["starttime"], node.getblockheader(node.getblockhash(FIRST_BLOCK))["time"])

            # Repeated calls are the same
            result = node.omni_getcrowdsale(property_id, True)
            assert_equal(node.omni_getcrowdsale(property_id, True), result)

            transactions = result.pop("participanttransactions")
            assert_equal(result, summary)
            assert_equal(sorted((tx["txid"], Decimal(tx["amountsent"])) for tx in transactions),
                         sorted((txid, Decimal(amount)) for txid, amount in purchases))
            for tx in transactions:
                wallet_tx = node.gettransaction(tx["txid"], True, True)
                assert_equal(tx["block"], wallet_tx["blockheight"])
                assert_equal(tx["blocktime"], wallet_tx["blocktime"])
                assert_equal(tx["sendingaddress"], self.senders.get(tx["txid"], ""))
                assert_equal(Decimal(tx["participanttokens"]), Decimal(tx["amountsent"]) * 100)

    def run_test(self):
        node = self.nodes[0]
        self.senders = {}
        node.createwallet(wallet_name="w0", descriptors=True)
        # Legacy addresses, because the sender must be able to hold tokens
        miner = node.getnewaddress("", "legacy")
        self.generatetoaddress(node, 110, miner)

        self.log.info("No purchases yet")
        self.check_crowdsale([])

        self.log.info("New purchases are added to the cached result")
        purchases = [(self.purchase("1"), "1"), (self.purchase("2.5"), "2.5")]
        self.check_crowdsale([])  # not confirmed yet
        self.generatetoaddress(node, 1, miner)
        self.check_crowdsale(purchases)

        purchases.append((self.purchase_with_change_of(purchases[0][0], "4"), "4"))
        block = self.generatetoaddress(node, 1, miner)[0]
        self.generatetoaddress(node, 2, miner)
        self.check_crowdsale(purchases)

        self.log.info("Purchases are removed and added again by a reorg")
        # An empty block replaces the one with the purchase
        node.invalidateblock(block)
        self.generateblock(node, miner, [])
        self.check_crowdsale(purchases[:2])
        # The purchase is still in the mempool, and is confirmed by the next block
        self.generatetoaddress(node, 1, miner)
        self.check_crowdsale(purchases)

        self.log.info("The result is the same after a restart")
        before = node.omni_getcrowdsale(1, True)
        self.restart_node(0)
        node.loadwallet("w0")
        assert_equal(node.omni_getcrowdsale(1, True), before)
        self.check_crowdsale(purchases)


if __name__ == '__main__':
    OmniExodusCrowdsaleTest().main()
