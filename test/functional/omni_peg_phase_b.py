#!/usr/bin/env python3
# Copyright (c) 2026 The Mastercoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test Phase B (USD-parity) peg lifecycle: multi-oracle rounds, OSM delay, conservative pricing, bridge tripwire, Type 62 rotation, and persistence."""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class OmniPegPhaseBTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [
            ['-omniactivationallowsender=any', '-datacarriersize=512'],
            ['-omniactivationallowsender=any', '-datacarriersize=512'],
        ]

    def skip_test_if_missing_module(self):
        self.skip_if_no_bdb()

    def run_test(self):
        self.log.info("Testing Phase B pegged currency end-to-end on regtest")

        self.nodes[0].createwallet(wallet_name="w0", descriptors=False)
        self.nodes[1].createwallet(wallet_name="w1", descriptors=False)

        coinbase = self.nodes[0].getnewaddress()
        self.generatetoaddress(self.nodes[0], 110, coinbase)

        bond_issuer = self.nodes[0].getnewaddress(address_type='bech32')
        peg_issuer = self.nodes[0].getnewaddress(address_type='bech32')
        oracle1 = self.nodes[0].getnewaddress(address_type='bech32')
        oracle2 = self.nodes[0].getnewaddress(address_type='bech32')
        oracle3 = self.nodes[0].getnewaddress(address_type='bech32')
        oracle4 = self.nodes[1].getnewaddress(address_type='bech32')

        self.nodes[0].sendmany(
            "",
            {addr: 10 for addr in (bond_issuer, peg_issuer, oracle1, oracle2, oracle3, oracle4)},
        )
        self.generatetoaddress(self.nodes[0], 1, coinbase)
        self.sync_all()

        # Activate FEATURE_PEGGED (feature ID 22)
        activation_block = self.nodes[0].getblockcount() + 8
        act_tx = self.nodes[0].omni_sendactivation(peg_issuer, 22, activation_block, 0)
        self.generatetoaddress(self.nodes[0], 1, coinbase)
        assert_equal(self.nodes[0].omni_gettransaction(act_tx)["valid"], True)
        self.generatetoaddress(self.nodes[0], 10, coinbase)
        self.sync_all()

        # Create managed divisible bridge-bond token from a distinct issuer and grant 1000.0
        bond_tx = self.nodes[0].omni_sendissuancemanaged(
            bond_issuer, 1, 2, 0, "", "", "WBTCBOND", "", ""
        )
        self.generatetoaddress(self.nodes[0], 1, coinbase)
        bond_info = self.nodes[0].omni_gettransaction(bond_tx)
        assert_equal(bond_info["valid"], True)
        bond_id = bond_info["propertyid"]

        grant_tx = self.nodes[0].omni_sendgrant(bond_issuer, peg_issuer, bond_id, "1000.0")
        self.generatetoaddress(self.nodes[0], 1, coinbase)
        assert_equal(self.nodes[0].omni_gettransaction(grant_tx)["valid"], True)
        self.sync_all()

        # Create Phase B pegged property:
        # pegmode=2, buffer=12000 bps (120%), epoch_blocks=4, min_redeem=1.0, withdraw_delay=4, 2-of-3 oracles
        peg_payload = self.nodes[0].omni_createpayload_issuancepegged(
            1, 2, 0, "Finance", "USD", "USDM", "", "",
            2, bond_id, 0, 0, 12000, 4, "1.0", 4, 2, [oracle1, oracle2, oracle3]
        )
        peg_tx = self.nodes[0].omni_sendrawtx(peg_issuer, peg_payload)
        self.generatetoaddress(self.nodes[0], 1, coinbase)
        peg_tx_info = self.nodes[0].omni_gettransaction(peg_tx)
        assert_equal(peg_tx_info["valid"], True)
        peg_id = peg_tx_info["propertyid"]
        self.sync_all()

        # Deposit 120.0 BOND into BOND_RESERVE
        dep_payload = self.nodes[0].omni_createpayload_bonddeposit(peg_id, "120.0")
        dep_tx = self.nodes[0].omni_sendrawtx(peg_issuer, dep_payload)
        self.generatetoaddress(self.nodes[0], 1, coinbase)
        assert_equal(self.nodes[0].omni_gettransaction(dep_tx)["valid"], True)

        # Before any promoted price, Type 58 issuance must be rejected
        pre_issue_tx = self.nodes[0].omni_sendrawtx(
            peg_issuer, self.nodes[0].omni_createpayload_issueagainstbond(peg_id, "50.0")
        )
        self.generatetoaddress(self.nodes[0], 1, coinbase)
        assert_equal(self.nodes[0].omni_gettransaction(pre_issue_tx)["valid"], False)

        # Round 1: 2-of-3 oracles attest $1.00 / BOND and backed_supply = 1000.0 (activates bridge tripwire)
        att1_payload = self.nodes[0].omni_createpayload_priceattestation(peg_id, "1.0", "1000.0")
        att1_tx = self.nodes[0].omni_sendrawtx(oracle1, att1_payload)
        att2_tx = self.nodes[0].omni_sendrawtx(oracle2, att1_payload)
        self.generatetoaddress(self.nodes[0], 1, coinbase)
        assert_equal(self.nodes[0].omni_gettransaction(att1_tx)["valid"], True)
        assert_equal(self.nodes[0].omni_gettransaction(att2_tx)["valid"], True)

        info_pending = self.nodes[0].omni_getpeginfo(peg_id)
        assert_equal(info_pending["pegmodelabel"], "usd-parity")
        assert_equal(info_pending["isbridgebond"], True)
        assert_equal(info_pending["activebackedsupply"], "1000.00000000")
        assert_equal(info_pending["pendingprice"], "1.00000000")
        assert_equal(info_pending["lastprice"], "0.00000000")

        # Advance past OSM promotion boundary (2 epochs = 8 blocks)
        self.generatetoaddress(self.nodes[0], 8, coinbase)
        info_active = self.nodes[0].omni_getpeginfo(peg_id)
        assert_equal(info_active["lastprice"], "1.00000000")
        assert_equal(info_active["pendingprice"], "0.00000000")

        # Issue 90.0 USDM against 120.0 BOND @ $1.00 (coverage = 13333 bps >= 12000 bps -> OPEN)
        issue_tx = self.nodes[0].omni_sendrawtx(
            peg_issuer, self.nodes[0].omni_createpayload_issueagainstbond(peg_id, "90.0")
        )
        self.generatetoaddress(self.nodes[0], 1, coinbase)
        assert_equal(self.nodes[0].omni_gettransaction(issue_tx)["valid"], True)
        assert_equal(self.nodes[0].omni_getpeginfo(peg_id)["regime"], "OPEN")

        # Conservative OSM price drop ($1.00 -> $0.80 pending):
        # At $0.80, 120 BOND = $96; issuing 10 more USDM (supply=100) gives 9600 bps < 10000 -> MUST FAIL immediately!
        drop_payload = self.nodes[0].omni_createpayload_priceattestation(peg_id, "0.8", "1000.0")
        self.nodes[0].omni_sendrawtx(oracle1, drop_payload)
        self.nodes[0].omni_sendrawtx(oracle2, drop_payload)
        self.generatetoaddress(self.nodes[0], 1, coinbase)
        assert_equal(self.nodes[0].omni_getpeginfo(peg_id)["pendingprice"], "0.80000000")
        assert_equal(self.nodes[0].omni_getpeginfo(peg_id)["coveragebps"], 10666)  # floor(96/90 * 10000)

        frontrun_tx = self.nodes[0].omni_sendrawtx(
            peg_issuer, self.nodes[0].omni_createpayload_issueagainstbond(peg_id, "10.0")
        )
        self.generatetoaddress(self.nodes[0], 1, coinbase)
        assert_equal(self.nodes[0].omni_gettransaction(frontrun_tx)["valid"], False)

        # Restore price to $1.00 after advancing past pending drop so we can test Busy-Bridge tripwire cleanly
        self.generatetoaddress(self.nodes[0], 8, coinbase)
        restore_payload = self.nodes[0].omni_createpayload_priceattestation(peg_id, "1.0", "1000.0")
        self.nodes[0].omni_sendrawtx(oracle1, restore_payload)
        self.nodes[0].omni_sendrawtx(oracle2, restore_payload)
        self.generatetoaddress(self.nodes[0], 9, coinbase)
        assert_equal(self.nodes[0].omni_getpeginfo(peg_id)["lastprice"], "1.00000000")

        # Busy-Bridge tripwire: bond issuer grants 50.0 new BOND (total supply 1050 > active_backed_supply 1000)
        # Type 58 issuance must be halted until oracles attest backed_supply >= 1050.
        self.nodes[0].omni_sendgrant(bond_issuer, peg_issuer, bond_id, "50.0")
        self.generatetoaddress(self.nodes[0], 1, coinbase)
        blocked_tx = self.nodes[0].omni_sendrawtx(
            peg_issuer, self.nodes[0].omni_createpayload_issueagainstbond(peg_id, "5.0")
        )
        self.generatetoaddress(self.nodes[0], 1, coinbase)
        assert_equal(self.nodes[0].omni_gettransaction(blocked_tx)["valid"], False)

        # Oracles attest updated backed_supply = 1050.0 -> Type 58 issuance resumes immediately
        att_bridge_payload = self.nodes[0].omni_createpayload_priceattestation(peg_id, "1.0", "1050.0")
        self.nodes[0].omni_sendrawtx(oracle1, att_bridge_payload)
        self.nodes[0].omni_sendrawtx(oracle2, att_bridge_payload)
        self.generatetoaddress(self.nodes[0], 1, coinbase)
        resumed_tx = self.nodes[0].omni_sendrawtx(
            peg_issuer, self.nodes[0].omni_createpayload_issueagainstbond(peg_id, "5.0")
        )
        self.generatetoaddress(self.nodes[0], 1, coinbase)
        assert_equal(self.nodes[0].omni_gettransaction(resumed_tx)["valid"], True)

        # Type 62 timelocked oracle-set update: rotate to [oracle3, oracle4] with threshold=2 (delay=4 blocks)
        rot_payload = self.nodes[0].omni_createpayload_oraclesetupdate(peg_id, 2, [oracle3, oracle4])
        rot_tx = self.nodes[0].omni_sendrawtx(peg_issuer, rot_payload)
        self.generatetoaddress(self.nodes[0], 1, coinbase)
        assert_equal(self.nodes[0].omni_gettransaction(rot_tx)["valid"], True)
        self.sync_all()

        # Before timelock expires, oracle4 is NOT yet an active oracle
        early_att_tx = self.nodes[1].omni_sendrawtx(oracle4, att_bridge_payload)
        self.generatetoaddress(self.nodes[1], 1, oracle4)
        self.sync_all()
        assert_equal(self.nodes[0].omni_gettransaction(early_att_tx)["valid"], False)

        # Advance past withdraw_delay_blocks (4 blocks) -> new oracle set activates
        self.generatetoaddress(self.nodes[0], 5, coinbase)
        self.sync_all()
        info_rot = self.nodes[0].omni_getpeginfo(peg_id)
        assert_equal(info_rot["oracles"], [oracle3, oracle4])
        assert_equal(info_rot["oraclethreshold"], 2)

        # Now oracle4's attestation is valid and oracle1's is rejected
        new_att_tx = self.nodes[1].omni_sendrawtx(oracle4, att_bridge_payload)
        old_att_tx = self.nodes[0].omni_sendrawtx(oracle1, att_bridge_payload)
        self.sync_mempools()
        self.generatetoaddress(self.nodes[0], 1, coinbase)
        self.sync_all()
        assert_equal(self.nodes[0].omni_gettransaction(new_att_tx)["valid"], True)
        assert_equal(self.nodes[0].omni_gettransaction(old_att_tx)["valid"], False)

        # Restart persistence & consensus hash parity across both nodes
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


if __name__ == '__main__':
    OmniPegPhaseBTest().main()
