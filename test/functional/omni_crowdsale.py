#!/usr/bin/env python3
# Copyright (c) 2017-2018 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test crowdsale lifecycle (issuance, participation, close).

Covers the Type 51 (issuance crowdsale) and Type 53 (close crowdsale)
lifecycle on regtest:

- Type 51 creation and omni_getactivecrowdsales / omni_getcrowdsale queries
- rejection of a second active crowdsale from the same issuer (on-chain)
- participation minting with issuer-bonus math (see calculateFundraiser
  in src/omnicore/sp.cpp), including cumulative multi-participant totals
- early-bird bonus minting at a pinned block time (50 %/week, one week left)
- non-issuer Type 53 close rejection, issuer Type 53 close, double-close
  rejection, and no minting after a manual close
- deadline expiry (eraseExpiredCrowdsale): the crowdsale leaves the active
  set without closedearly, and sends after expiry no longer mint

Not exercised on regtest (reported rather than faked): a crowdsale whose
desired property is BTC (property 0, participation via a raw BTC payment
rather than an Omni Simple Send), an indivisible crowdsale property, a
test-ecosystem (ecosystem 2) crowdsale, and closing by reaching the
max-int64 token cap (eraseMaxedCrowdsale) -- the last would require
issuing ~9.2e18 tokens within one regtest run.
"""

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
        issuer2_address = node.getnewaddress()
        issuer3_address = node.getnewaddress()
        participant_address = node.getnewaddress()
        participant2_address = node.getnewaddress()
        coinbase_address = node.getnewaddress()

        # Preparing some mature Bitcoins
        self.generatetoaddress(node, 110, coinbase_address)

        # Funding the addresses with some BTC for fees
        node.sendmany("", {issuer_address: 5, issuer2_address: 5, issuer3_address: 5,
                           participant_address: 5, participant2_address: 5})
        self.generatetoaddress(node, 1, coinbase_address)

        # Creating a fixed-supply property to serve as the token eligible
        # to participate in the crowdsale (property 3 on a clean chain)
        node.omni_sendissuancefixed(issuer_address, 1, 2, 0, "TestCat", "TestSubCat", "TestDesired", "TestURL", "TestData", "1000000")
        self.generatetoaddress(node, 1, coinbase_address)

        # A Type 51 issuance for a desired property that does not exist
        # is rejected at the RPC layer and creates nothing.
        assert_raises_rpc_error(-8, "Property identifier does not exist",
                                node.omni_sendissuancecrowdsale, issuer_address, 1, 2, 0,
                                "TestCat", "TestSubCat", "NoSuchDesired", "TestURL", "TestData",
                                999, "100", node.getblockchaininfo()["mediantime"] + 365 * 24 * 60 * 60, 0, 10)
        assert_equal(node.omni_getactivecrowdsales(), [])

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

        # An issuer with an already active crowdsale cannot start a second
        # one: the Type 51 transaction is built, but rejected on-chain
        # ("sender has an active crowdsale" in logicMath_CreatePropertyVariable),
        # so no new property is created and the active set is unchanged.
        txid = node.omni_sendissuancecrowdsale(issuer_address, 1, 2, 0, "TestCat", "TestSubCat", "SecondCrowdsale", "TestURL", "TestData", 3, "100", deadline, 0, 10)
        self.generatetoaddress(node, 1, coinbase_address)
        assert_equal(node.omni_gettransaction(txid)["valid"], False)
        assert_equal(len(node.omni_getactivecrowdsales()), 1)
        assert_equal(node.omni_getactivecrowdsales()[0]["propertyid"], 4)

        # Funding the participants with tokens eligible for the crowdsale
        node.omni_send(issuer_address, participant_address, 3, "1000")
        node.omni_send(issuer_address, participant2_address, 3, "1000")
        self.generatetoaddress(node, 1, coinbase_address)

        # Participating: sending 10 units to the issuer mints 10 * 100 = 1000
        # tokens for the participant plus a 10% issuer bonus of 100 tokens
        # (see calculateFundraiser in src/omnicore/sp.cpp)
        txid = node.omni_send(participant_address, issuer_address, 3, "10")
        self.generatetoaddress(node, 1, coinbase_address)
        assert_equal(node.omni_gettransaction(txid)["valid"], True)
        assert_equal(node.omni_getbalance(participant_address, 4)["balance"], "1000.00000000")
        assert_equal(node.omni_getbalance(issuer_address, 4)["balance"], "100.00000000")

        # A second participant investing 5 units mints 500 more tokens plus
        # a further 50 issuer-bonus tokens; the crowdsale totals accumulate.
        txid2 = node.omni_send(participant2_address, issuer_address, 3, "5")
        self.generatetoaddress(node, 1, coinbase_address)
        assert_equal(node.omni_gettransaction(txid2)["valid"], True)
        assert_equal(node.omni_getbalance(participant2_address, 4)["balance"], "500.00000000")
        assert_equal(node.omni_getbalance(issuer_address, 4)["balance"], "150.00000000")

        # The participations are recorded on the crowdsale
        info = node.omni_getcrowdsale(4, True)
        assert_equal(info["active"], True)
        assert_equal(info["amountraised"], "15.00000000")
        assert_equal(info["tokensissued"], "1650.00000000")
        assert_equal(info["issuerbonustokens"], "150.00000000")
        assert_equal(len(info["participanttransactions"]), 2)
        by_txid = {tx["txid"]: tx for tx in info["participanttransactions"]}
        assert_equal(by_txid[txid]["amountsent"], "10.00000000")
        assert_equal(by_txid[txid]["participanttokens"], "1000.00000000")
        assert_equal(by_txid[txid]["issuertokens"], "100.00000000")
        assert_equal(by_txid[txid2]["amountsent"], "5.00000000")
        assert_equal(by_txid[txid2]["participanttokens"], "500.00000000")
        assert_equal(by_txid[txid2]["issuertokens"], "50.00000000")

        # A non-issuer cannot close the crowdsale
        assert_raises_rpc_error(-3, "Sender is not authorized to manage the property",
                               node.omni_sendclosecrowdsale, participant_address, 4)
        assert_equal(node.omni_getcrowdsale(4)["active"], True)

        # The issuer closes the crowdsale (Type 53)
        txid = node.omni_sendclosecrowdsale(issuer_address, 4)
        self.generatetoaddress(node, 1, coinbase_address)
        assert_equal(node.omni_gettransaction(txid)["valid"], True)

        assert_equal(node.omni_getactivecrowdsales(), [])
        info = node.omni_getcrowdsale(4)
        assert_equal(info["active"], False)
        assert_equal(info["closedearly"], True)
        assert_equal(info["closetx"], txid)
        assert_equal(info["addedissuertokens"], "0.00000000")

        # Closing an already closed crowdsale is rejected at the RPC layer
        assert_raises_rpc_error(-3, "Property identifier does not refer to an active crowdsale",
                                node.omni_sendclosecrowdsale, issuer_address, 4)

        participant_balance = node.omni_getbalance(participant_address, 4)["balance"]
        issuer_balance = node.omni_getbalance(issuer_address, 4)["balance"]

        # Sends after the close no longer mint crowdsale tokens
        txid = node.omni_send(participant_address, issuer_address, 3, "10")
        self.generatetoaddress(node, 1, coinbase_address)
        assert_equal(node.omni_gettransaction(txid)["valid"], True)
        assert_equal(node.omni_getbalance(participant_address, 4)["balance"], participant_balance)
        assert_equal(node.omni_getbalance(issuer_address, 4)["balance"], issuer_balance)
        assert_equal(node.omni_getcrowdsale(4)["tokensissued"], "1650.00000000")

        self.log.info("Test early-bird bonus crowdsale")
        # A second crowdsale (property 5) from a different issuer, with a
        # 50 %/week early-bird bonus and no issuer bonus. Pinning the
        # participation block exactly one week before the deadline makes
        # the bonus exactly 50 %: 10 units * 100 * 1.5 = 1500 tokens.
        deadline = node.getblockchaininfo()["mediantime"] + 2 * 7 * 24 * 60 * 60
        txid = node.omni_sendissuancecrowdsale(issuer2_address, 1, 2, 0, "TestCat", "TestSubCat", "EarlyBirdCrowdsale", "TestURL", "TestData", 3, "100", deadline, 50, 0)
        self.generatetoaddress(node, 1, coinbase_address)
        assert_equal(node.omni_gettransaction(txid)["valid"], True)
        active = node.omni_getactivecrowdsales()
        assert_equal(len(active), 1)
        assert_equal(active[0]["propertyid"], 5)
        assert_equal(active[0]["earlybonus"], 50)
        assert_equal(active[0]["percenttoissuer"], 0)

        txid = node.omni_send(participant_address, issuer2_address, 3, "10")
        node.setmocktime(deadline - 7 * 24 * 60 * 60)
        self.generatetoaddress(node, 1, coinbase_address)
        node.setmocktime(0)
        assert_equal(node.omni_gettransaction(txid)["valid"], True)
        assert_equal(node.omni_getbalance(participant_address, 5)["balance"], "1500.00000000")
        assert_equal(node.omni_getbalance(issuer2_address, 5)["balance"], "0.00000000")
        info = node.omni_getcrowdsale(5, True)
        assert_equal(info["amountraised"], "10.00000000")
        assert_equal(info["tokensissued"], "1500.00000000")
        assert_equal(len(info["participanttransactions"]), 1)
        assert_equal(info["participanttransactions"][0]["participanttokens"], "1500.00000000")

        # The issuer closes the early-bird crowdsale (Type 53)
        txid = node.omni_sendclosecrowdsale(issuer2_address, 5)
        self.generatetoaddress(node, 1, coinbase_address)
        assert_equal(node.omni_gettransaction(txid)["valid"], True)
        assert_equal(node.omni_getactivecrowdsales(), [])
        assert_equal(node.omni_getcrowdsale(5)["closedearly"], True)

        self.log.info("Test deadline expiry crowdsale")
        # A third crowdsale (property 6) that is never closed manually:
        # it expires once a block is mined past its deadline
        # (eraseExpiredCrowdsale in src/omnicore/sp.cpp).
        deadline = node.getblockchaininfo()["mediantime"] + 60 * 60
        txid = node.omni_sendissuancecrowdsale(issuer3_address, 1, 2, 0, "TestCat", "TestSubCat", "ExpiringCrowdsale", "TestURL", "TestData", 3, "100", deadline, 0, 10)
        self.generatetoaddress(node, 1, coinbase_address)
        assert_equal(node.omni_gettransaction(txid)["valid"], True)
        assert_equal(node.omni_getcrowdsale(6)["active"], True)

        # Participating before the deadline still mints as usual
        txid = node.omni_send(participant_address, issuer3_address, 3, "10")
        self.generatetoaddress(node, 1, coinbase_address)
        assert_equal(node.omni_gettransaction(txid)["valid"], True)
        assert_equal(node.omni_getbalance(participant_address, 6)["balance"], "1000.00000000")
        assert_equal(node.omni_getbalance(issuer3_address, 6)["balance"], "100.00000000")

        # Mining a block past the deadline expires the crowdsale. Expiry
        # is not an early close: closedearly stays false and there is no
        # closing transaction; the already-credited issuer bonus leaves
        # no missed tokens to add.
        node.setmocktime(deadline + 1)
        self.generatetoaddress(node, 1, coinbase_address)
        node.setmocktime(0)
        assert_equal(node.omni_getactivecrowdsales(), [])
        info = node.omni_getcrowdsale(6)
        assert_equal(info["active"], False)
        assert_equal(info["closedearly"], False)
        assert_equal(info["maxtokens"], False)
        assert_equal(info["addedissuertokens"], "0.00000000")
        assert_equal(info["tokensissued"], "1100.00000000")
        assert "closetx" not in info

        # An expired crowdsale can no longer be closed manually
        assert_raises_rpc_error(-3, "Property identifier does not refer to an active crowdsale",
                                node.omni_sendclosecrowdsale, issuer3_address, 6)

        # Sends after expiry no longer mint crowdsale tokens
        participant_balance = node.omni_getbalance(participant_address, 6)["balance"]
        issuer_balance = node.omni_getbalance(issuer3_address, 6)["balance"]
        txid = node.omni_send(participant_address, issuer3_address, 3, "10")
        self.generatetoaddress(node, 1, coinbase_address)
        assert_equal(node.omni_gettransaction(txid)["valid"], True)
        assert_equal(node.omni_getbalance(participant_address, 6)["balance"], participant_balance)
        assert_equal(node.omni_getbalance(issuer3_address, 6)["balance"], issuer_balance)
        assert_equal(node.omni_getcrowdsale(6)["tokensissued"], "1100.00000000")


if __name__ == '__main__':
    OmniCrowdsale().main()
