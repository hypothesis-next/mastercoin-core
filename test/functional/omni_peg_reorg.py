#!/usr/bin/env python3
# Copyright (c) 2026 The Mastercoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test pegged-currency lifecycle, restart persistence, and multi-block reorg across epoch settlement."""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class OmniPegReorgTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [
            ['-omniactivationallowsender=any'],
            ['-omniactivationallowsender=any'],
        ]

    def skip_test_if_missing_module(self):
        self.skip_if_no_bdb()

    def run_test(self):
        self.log.info("Testing pegged-currency lifecycle, persistence, and epoch-boundary reorg")

        self.nodes[0].createwallet(wallet_name="w0", descriptors=False)
        self.nodes[1].createwallet(wallet_name="w1", descriptors=False)

        coinbase = self.nodes[0].getnewaddress()
        self.generatetoaddress(self.nodes[0], 110, coinbase)

        bond_creator = self.nodes[0].getnewaddress(address_type='bech32')
        issuer = self.nodes[0].getnewaddress(address_type='bech32')
        depositor2 = self.nodes[0].getnewaddress(address_type='bech32')
        holder = self.nodes[1].getnewaddress(address_type='bech32')

        for addr in (bond_creator, issuer, depositor2, holder):
            self.nodes[0].sendtoaddress(addr, 5)
            self.nodes[0].sendtoaddress(addr, 5)
        self.generatetoaddress(self.nodes[0], 1, coinbase)
        self.sync_all()

        # Activate FEATURE_PEGGED (feature ID 22)
        activation_block = self.nodes[0].getblockcount() + 8
        act_tx = self.nodes[0].omni_sendactivation(issuer, 22, activation_block, 0)
        self.generatetoaddress(self.nodes[0], 1, coinbase)
        assert_equal(self.nodes[0].omni_gettransaction(act_tx)["valid"], True)
        self.generatetoaddress(self.nodes[0], 10, coinbase)
        self.sync_all()

        # Create fixed-supply divisible bond token (1000.0 BOND) from a distinct issuer
        bond_tx = self.nodes[0].omni_sendissuancefixed(
            bond_creator, 1, 2, 0, "", "", "BOND", "", "", "1000"
        )
        self.generatetoaddress(self.nodes[0], 1, coinbase)
        bond_info = self.nodes[0].omni_gettransaction(bond_tx)
        assert_equal(bond_info["valid"], True)
        bond_id = bond_info["propertyid"]

        self.nodes[0].omni_send(bond_creator, issuer, bond_id, "500")
        self.nodes[0].omni_send(bond_creator, depositor2, bond_id, "200")
        self.generatetoaddress(self.nodes[0], 1, coinbase)
        self.sync_all()

        # Create Phase A pegged property (1:1 ratio, epoch_blocks=4, min_redeem=1.0, withdraw_delay=2)
        peg_payload = self.nodes[0].omni_createpayload_issuancepegged(
            1, 2, 0, "Finance", "InKind", "PEGA", "", "",
            1, bond_id, 1, 1, 0, 4, "1.0", 2, 0, []
        )
        peg_tx = self.nodes[0].omni_sendrawtx(issuer, peg_payload)
        self.generatetoaddress(self.nodes[0], 1, coinbase)
        peg_tx_info = self.nodes[0].omni_gettransaction(peg_tx)
        assert_equal(peg_tx_info["valid"], True)
        peg_id = peg_tx_info["propertyid"]
        creation_block = peg_tx_info["block"]
        self.sync_all()

        # Type 57 dust floor: 0.5 BOND < par(min_redeem=1.0) must be invalid
        dust_dep_payload = self.nodes[0].omni_createpayload_bonddeposit(peg_id, "0.5")
        dust_dep_tx = self.nodes[0].omni_sendrawtx(issuer, dust_dep_payload)
        self.generatetoaddress(self.nodes[0], 1, coinbase)
        assert_equal(self.nodes[0].omni_gettransaction(dust_dep_tx)["valid"], False)

        # Valid bond deposits from two depositors (100.0 each -> 200.0 total)
        dep1_payload = self.nodes[0].omni_createpayload_bonddeposit(peg_id, "100.0")
        dep1_tx = self.nodes[0].omni_sendrawtx(issuer, dep1_payload)
        dep2_tx = self.nodes[0].omni_sendrawtx(depositor2, dep1_payload)
        self.generatetoaddress(self.nodes[0], 1, coinbase)
        assert_equal(self.nodes[0].omni_gettransaction(dep1_tx)["valid"], True)
        assert_equal(self.nodes[0].omni_gettransaction(dep2_tx)["valid"], True)

        # Issue 100.0 PEGA against bond and send 40.0 PEGA to holder on node1
        issue_payload = self.nodes[0].omni_createpayload_issueagainstbond(peg_id, "100.0")
        issue_tx = self.nodes[0].omni_sendrawtx(issuer, issue_payload)
        self.generatetoaddress(self.nodes[0], 1, coinbase)
        assert_equal(self.nodes[0].omni_gettransaction(issue_tx)["valid"], True)

        send_tx = self.nodes[0].omni_send(issuer, holder, peg_id, "40.0")
        self.generatetoaddress(self.nodes[0], 1, coinbase)
        assert_equal(self.nodes[0].omni_gettransaction(send_tx)["valid"], True)
        self.sync_all()

        # Align cleanly to the start of a fresh epoch (posInEpoch == 0) so we have
        # plenty of blocks before the final block of the epoch.
        while (self.nodes[0].getblockcount() - creation_block) % 4 != 0:
            self.generatetoaddress(self.nodes[0], 1, coinbase)
        self.sync_all()

        # Queue 40.0 PEGA redemption from holder (lands at posInEpoch == 1 of 4)
        redeem_payload = self.nodes[1].omni_createpayload_redeemrequest(peg_id, "40.0")
        redeem_tx = self.nodes[1].omni_sendrawtx(holder, redeem_payload)
        self.generatetoaddress(self.nodes[1], 1, holder)
        self.sync_all()
        assert_equal(self.nodes[0].omni_gettransaction(redeem_tx)["valid"], True)
        assert_equal(self.nodes[0].omni_getbalance(holder, peg_id)["balance"], "0.00000000")

        # Persistence check 1: restart node0 with queued redemption & bond tranches
        pre_restart_hash = self.nodes[0].omni_getcurrentconsensushash()["consensushash"]
        self.restart_node(0, extra_args=self.extra_args[0])
        self.connect_nodes(0, 1)
        assert_equal(
            self.nodes[0].omni_getcurrentconsensushash()["consensushash"],
            pre_restart_hash,
        )
        assert_equal(
            self.nodes[0].omni_getcurrentconsensushash()["consensushash"],
            self.nodes[1].omni_getcurrentconsensushash()["consensushash"],
        )

        # Disconnect nodes before epoch boundary (currently at posInEpoch == 1 of 4)
        self.disconnect_nodes(0, 1)

        # Fork A (node0): mine 4 blocks so the epoch boundary settles holder's 40.0 PEGA -> 40.0 BOND
        self.generatetoaddress(self.nodes[0], 4, coinbase, sync_fun=self.no_op)
        assert_equal(self.nodes[0].omni_getbalance(holder, bond_id)["balance"], "40.00000000")
        peg_info_settled = self.nodes[0].omni_getpeginfo(peg_id)
        assert_equal(peg_info_settled["bondtotal"], "160.00000000")
        assert_equal(peg_info_settled["supply"], "60.00000000")

        # Persistence check 2: restart node0 after settlement and confirm state persists
        settled_hash = self.nodes[0].omni_getcurrentconsensushash()["consensushash"]
        self.restart_node(0, extra_args=self.extra_args[0])
        assert_equal(
            self.nodes[0].omni_getcurrentconsensushash()["consensushash"],
            settled_hash,
        )
        assert_equal(self.nodes[0].omni_getbalance(holder, bond_id)["balance"], "40.00000000")
        assert_equal(self.nodes[0].omni_getpeginfo(peg_id)["bondtotal"], "160.00000000")

        # Fork B (node1): cancel the redemption before the final block (posInEpoch == 2 of 4)
        # and mine a longer chain (6 blocks > 4 blocks on node0)
        cancel_payload = self.nodes[1].omni_createpayload_redeemrequest(peg_id, "0")
        cancel_tx = self.nodes[1].omni_sendrawtx(holder, cancel_payload)
        self.generatetoaddress(self.nodes[1], 6, holder, sync_fun=self.no_op)
        assert_equal(self.nodes[1].omni_gettransaction(cancel_tx)["valid"], True)
        assert_equal(self.nodes[1].omni_getbalance(holder, peg_id)["balance"], "40.00000000")
        assert_equal(self.nodes[1].omni_getbalance(holder, bond_id)["balance"], "0.00000000")
        assert_equal(self.nodes[1].omni_getpeginfo(peg_id)["bondtotal"], "200.00000000")

        # Reconnect: node0 must reorg across the settled epoch boundary onto Fork B
        self.connect_nodes(0, 1)
        self.sync_all()

        assert_equal(self.nodes[0].getbestblockhash(), self.nodes[1].getbestblockhash())
        assert_equal(
            self.nodes[0].omni_getcurrentconsensushash()["consensushash"],
            self.nodes[1].omni_getcurrentconsensushash()["consensushash"],
        )
        assert_equal(self.nodes[0].omni_getbalance(holder, peg_id)["balance"], "40.00000000")
        assert_equal(self.nodes[0].omni_getbalance(holder, bond_id)["balance"], "0.00000000")
        peg_info_reorged = self.nodes[0].omni_getpeginfo(peg_id)
        assert_equal(peg_info_reorged["bondtotal"], "200.00000000")
        assert_equal(peg_info_reorged["supply"], "100.00000000")


if __name__ == '__main__':
    OmniPegReorgTest().main()
