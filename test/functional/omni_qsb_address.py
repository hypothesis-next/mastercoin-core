#!/usr/bin/env python3
# Copyright (c) 2026 The Mastercoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test QSB Bech32 (qs1/qst1/qsrt1) address validation and non-payable RPC safety (PR-2)."""

from test_framework.descriptors import descsum_create
from test_framework.segwit_addr import bech32_encode, convertbits, Encoding
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


def encode_qsb(hrp, payload_bytes, version=0, spec=Encoding.BECH32):
    data = [version] + convertbits(payload_bytes, 8, 5, pad=True)
    return bech32_encode(spec, hrp, data)


class OmniQSBAddressTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        node.createwallet(wallet_name="w0", descriptors=True)
        wallet = node.get_wallet_rpc("w0")

        miner_addr = wallet.getnewaddress()
        self.generatetoaddress(node, 110, miner_addr)

        qsb_payload = bytes([0x42 + i for i in range(20)])
        qsb_regtest = encode_qsb("qsrt", qsb_payload)
        qsb_mainnet = encode_qsb("qs", qsb_payload)
        qsb_testnet = encode_qsb("qst", qsb_payload)
        qsb_bech32m = encode_qsb("qsrt", qsb_payload, spec=Encoding.BECH32M)
        qsb_bad_ver = encode_qsb("qsrt", qsb_payload, version=1)
        qsb_bad_len = encode_qsb("qsrt", qsb_payload[:19])
        qsb_empty_data = bech32_encode(Encoding.BECH32, "qsrt", [])

        # 1. validateaddress reports QSB consistently with DescribeAddress
        val = node.validateaddress(qsb_regtest)
        assert_equal(val["isvalid"], True)
        assert_equal(val["address"], qsb_regtest)
        assert_equal(val["isqsb"], True)
        assert_equal(val["isscript"], False)
        assert_equal(val["iswitness"], False)
        assert_equal(val["qsb_hash"], qsb_payload.hex())
        assert_equal(val["scriptPubKey"], "")

        # Uppercase QSB normalizes to lowercase
        val_upper = node.validateaddress(qsb_regtest.upper())
        assert_equal(val_upper["isvalid"], True)
        assert_equal(val_upper["address"], qsb_regtest)
        assert_equal(val_upper["isqsb"], True)

        # 2. Cross-network & malformed QSB addresses are rejected cleanly
        for bad_addr in [qsb_mainnet, qsb_testnet, qsb_bech32m, qsb_bad_ver, qsb_bad_len, qsb_empty_data]:
            bad_val = node.validateaddress(bad_addr)
            assert_equal(bad_val["isvalid"], False)
            assert "error" in bad_val and len(bad_val["error"]) > 0

        # 3. getaddressinfo reports isqsb=True, ismine=False, solvable=False
        info = wallet.getaddressinfo(qsb_regtest)
        assert_equal(info["address"], qsb_regtest)
        assert_equal(info["isqsb"], True)
        assert_equal(info["qsb_hash"], qsb_payload.hex())
        assert_equal(info["ismine"], False)
        assert_equal(info["solvable"], False)
        assert_equal(info["scriptPubKey"], "")

        # 4. omni_encodeaddress refuses QSB rather than returning empty string
        assert_raises_rpc_error(-1, "QSB", node.omni_encodeaddress, qsb_regtest)

        # 5. QSB destination must NEVER be silently payable (empty anyone-can-spend script)
        assert_raises_rpc_error(-5, "QSB", wallet.sendtoaddress, qsb_regtest, 1.0)
        assert_raises_rpc_error(-5, "QSB", wallet.sendmany, "", {qsb_regtest: 1.0})
        assert_raises_rpc_error(-5, "QSB", wallet.send, [{qsb_regtest: 1.0}])
        assert_raises_rpc_error(-5, "QSB", wallet.sendall, [qsb_regtest])
        assert_raises_rpc_error(-5, "QSB", node.createrawtransaction, [], [{qsb_regtest: 1.0}])
        assert_raises_rpc_error(-5, "QSB", node.createpsbt, [], [{qsb_regtest: 1.0}])
        assert_raises_rpc_error(-5, "QSB", self.generatetoaddress, node, 1, qsb_regtest)
        assert_raises_rpc_error(-5, "QSB", self.generateblock, node, qsb_regtest, [])

        # Change address option must also refuse QSB
        other_addr = wallet.getnewaddress()
        raw_base = node.createrawtransaction([], [{other_addr: 1.0}])
        assert_raises_rpc_error(-5, "QSB", wallet.fundrawtransaction, raw_base, {"changeAddress": qsb_regtest})

        # 6. Omni rawtx & wallet builders must refuse QSB rather than emit empty scripts
        utxo = wallet.listunspent()[0]
        raw_with_in = node.createrawtransaction([{"txid": utxo["txid"], "vout": utxo["vout"]}], [{other_addr: 1.0}])
        assert_raises_rpc_error(-5, "QSB", node.omni_createrawtx_reference, raw_with_in, qsb_regtest)
        prevtxs = [{
            "txid": utxo["txid"],
            "vout": utxo["vout"],
            "scriptPubKey": utxo["scriptPubKey"],
            "value": utxo["amount"],
        }]
        assert_raises_rpc_error(-5, "QSB", node.omni_createrawtx_change, raw_with_in, prevtxs, qsb_regtest, 0.0001)

        # Fund Omni on miner_addr, then verify omni_send refuses QSB recipient loudly
        wallet.sendmany("", {"moneyqMan7uh8FqdCA2BV5yZ8qVrc9ikLP": 1, miner_addr: 1})
        self.generatetoaddress(node, 1, miner_addr)
        assert_equal(node.omni_getbalance(miner_addr, 1)["balance"], "100.00000000")
        assert_raises_rpc_error(-214, "Address type is not yet supported", wallet.omni_send, miner_addr, qsb_regtest, 1, "1")

        # 7. Legacy wallet importaddress must also refuse QSB
        node.createwallet(wallet_name="legacy_w", descriptors=False)
        legacy_w = node.get_wallet_rpc("legacy_w")
        assert_raises_rpc_error(-5, "QSB", legacy_w.importaddress, qsb_regtest, "", False)

        # 8. Descriptors addr(qsrt1...) must refuse QSB (cannot construct anyone-can-spend empty script)
        qsb_desc = f"addr({qsb_regtest})"
        qsb_desc_csum = descsum_create(qsb_desc)
        assert_raises_rpc_error(-5, "QSB", node.getdescriptorinfo, qsb_desc)
        assert_raises_rpc_error(-5, "QSB", node.deriveaddresses, qsb_desc_csum)
        assert_raises_rpc_error(-5, "QSB", self.generatetodescriptor, node, 1, qsb_desc_csum)
        assert_raises_rpc_error(-5, "Invalid address or descriptor", self.generateblock, node, qsb_desc_csum, [])
        import_res = wallet.importdescriptors([{"desc": qsb_desc_csum, "timestamp": "now"}])
        assert_equal(import_res[0]["success"], False)
        assert "QSB" in import_res[0]["error"]["message"]


if __name__ == "__main__":
    OmniQSBAddressTest().main()
