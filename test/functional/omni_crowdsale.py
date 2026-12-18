#!/usr/bin/env python3
# Copyright (c) 2017-2018 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test crowdsale lifecycle (issuance, participation, close)."""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


class OmniCrowdsale(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [['-omniactivationallowsender=any']]

    def run_test(self):
        self.log.info("Test crowdsale lifecycle")
        self.skip_if_no_wallet()

        node = self.nodes[0]
        node.createwallet(wallet_name="w0", descriptors=self.options.descriptors, load_on_startup=True)

        # Obtaining addresses to work with
        issuer_address = node.getnewaddress()
        participant_address = node.getnewaddress()
        coinbase_address = node.getnewaddress()

        # Preparing some mature Bitcoins
        self.generatetoaddress(node, 110, coinbase_address)

        # Funding the addresses with some BTC for fees
        node.sendmany("", {issuer_address: 5, participant_address: 5})
        self.generatetoaddress(node, 1, coinbase_address)

        # Creating a fixed-supply property to serve as the token eligible
        # to participate in the crowdsale (property 3 on a clean chain)
        node.omni_sendissuancefixed(issuer_address, 1, 2, 0, "TestCat", "TestSubCat", "TestDesired", "TestURL", "TestData", "1000000")
        self.generatetoaddress(node, 1, coinbase_address)

        # Launching a variable-supply crowdsale (property 4 on a clean chain):
        # 100 tokens per unit invested, no early bird bonus, 10% issuer bonus
        deadline = node.getblockchaininfo()["mediantime"] + 365 * 24 * 60 * 60
        txid = node.omni_sendissuancecrowdsale(issuer_address, 1, 2, 0, "TestCat", "TestSubCat", "TestCrowdsale", "TestURL", "TestData", 3, "100", deadline, 0, 10)
        self.generatetoaddress(node, 1, coinbase_address)
        assert_equal(node.omni_gettransaction(txid)["valid"], True)

        # The crowdsale is reported as active with the right parameters
        active = node.omni_getactivecrowdsales()
        assert_equal(len(active), 1)
        assert_equal(active[0]["propertyid"], 4)
        assert_equal(active[0]["name"], "TestCrowdsale")
        assert_equal(active[0]["issuer"], issuer_address)
        assert_equal(active[0]["propertyiddesired"], 3)
        assert_equal(active[0]["tokensperunit"], "100.00000000")
        assert_equal(active[0]["earlybonus"], 0)
        assert_equal(active[0]["percenttoissuer"], 10)
        assert_equal(active[0]["deadline"], deadline)

        info = node.omni_getcrowdsale(4)
        assert_equal(info["active"], True)
        assert_equal(info["issuer"], issuer_address)
        assert_equal(info["propertyiddesired"], 3)
        assert_equal(info["tokensperunit"], "100.00000000")
        assert_equal(info["earlybonus"], 0)
        assert_equal(info["percenttoissuer"], 10)
        assert_equal(info["deadline"], deadline)

        # Funding the participant with tokens eligible for the crowdsale
        node.omni_send(issuer_address, participant_address, 3, "1000")
        self.generatetoaddress(node, 1, coinbase_address)

        # Participating: sending 10 units to the issuer mints 10 * 100 = 1000
        # tokens for the participant plus a 10% issuer bonus of 100 tokens
        # (see calculateFundraiser in src/omnicore/sp.cpp)
        txid = node.omni_send(participant_address, issuer_address, 3, "10")
        self.generatetoaddress(node, 1, coinbase_address)
        assert_equal(node.omni_gettransaction(txid)["valid"], True)
        assert_equal(node.omni_getbalance(participant_address, 4)["balance"], "1000.00000000")
        assert_equal(node.omni_getbalance(issuer_address, 4)["balance"], "100.00000000")

        # The participation is recorded on the crowdsale
        info = node.omni_getcrowdsale(4, True)
        assert_equal(info["active"], True)
        assert_equal(info["amountraised"], "10.00000000")
        assert_equal(info["tokensissued"], "1100.00000000")
        assert_equal(info["issuerbonustokens"], "100.00000000")
        assert_equal(len(info["participanttransactions"]), 1)
        assert_equal(info["participanttransactions"][0]["txid"], txid)
        assert_equal(info["participanttransactions"][0]["amountsent"], "10.00000000")
        assert_equal(info["participanttransactions"][0]["participanttokens"], "1000.00000000")
        assert_equal(info["participanttransactions"][0]["issuertokens"], "100.00000000")

        # A non-issuer cannot close the crowdsale
        assert_raises_rpc_error(-3, "Sender is not authorized to manage the property",
                               node.omni_sendclosecrowdsale, participant_address, 4)
        assert_equal(node.omni_getcrowdsale(4)["active"], True)

        # The issuer closes the crowdsale
        txid = node.omni_sendclosecrowdsale(issuer_address, 4)
        self.generatetoaddress(node, 1, coinbase_address)
        assert_equal(node.omni_gettransaction(txid)["valid"], True)

        assert_equal(node.omni_getactivecrowdsales(), [])
        info = node.omni_getcrowdsale(4)
        assert_equal(info["active"], False)
        assert_equal(info["closedearly"], True)
        assert_equal(info["closetx"], txid)
        assert_equal(info["addedissuertokens"], "0.00000000")

        participant_balance = node.omni_getbalance(participant_address, 4)["balance"]
        issuer_balance = node.omni_getbalance(issuer_address, 4)["balance"]

        # Sends after the close no longer mint crowdsale tokens
        txid = node.omni_send(participant_address, issuer_address, 3, "10")
        self.generatetoaddress(node, 1, coinbase_address)
        assert_equal(node.omni_gettransaction(txid)["valid"], True)
        assert_equal(node.omni_getbalance(participant_address, 4)["balance"], participant_balance)
        assert_equal(node.omni_getbalance(issuer_address, 4)["balance"], issuer_balance)
        assert_equal(node.omni_getcrowdsale(4)["tokensissued"], "1100.00000000")


if __name__ == '__main__':
    OmniCrowdsale().main()
