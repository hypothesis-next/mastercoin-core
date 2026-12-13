#!/usr/bin/env python3
# Copyright (c) 2026 The Mastercoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test QSB PR-3 RPC tooling end-to-end on regtest:
qsbpoolstatus, createqsbaddress, fundqsbaddress, registerqsbfunding, createqsbspend.
"""

import os

from test_framework.messages import CTransaction, CTxOut, COIN
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


class OmniQSBRoundtripTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-txindex=1", "-acceptnonstdtxn=0"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        node.createwallet(wallet_name="w0", descriptors=True)
        wallet = node.get_wallet_rpc("w0")

        miner_addr = wallet.getnewaddress()
        self.generatetoaddress(node, 110, miner_addr)

        # 1. qsbpoolstatus initializes and populates the background pre-gen pool
        status = wallet.qsbpoolstatus()
        assert_equal(status["running"], True)
        assert_equal(status["target"], 5)
        assert_equal(status["config"]["hors_num_keys"], 150)

        self.wait_until(lambda: wallet.qsbpoolstatus()["ready"] >= 2, timeout=30)

        # 2. createqsbaddress returns a valid qsrt1... address, ~9.78 KB Config A bare script, and RAM-only warning
        assert_raises_rpc_error(-8, "Unsupported QSB config", wallet.createqsbaddress, "Config_Invalid")
        created = wallet.createqsbaddress()
        qsb_addr = created["address"]
        qsb_script_hex = created["scriptPubKey"]
        assert qsb_addr.startswith("qsrt1"), f"Unexpected QSB address prefix: {qsb_addr}"
        assert 5000 <= created["script_size"] <= 10000, f"Unexpected script size: {created['script_size']}"
        assert_equal(created["status"], "ready")
        assert "warnings" in created and len(created["warnings"]) > 0

        # decodescript recognizes the Config A scriptPubKey and resolves the same qsrt1 address
        decoded_script = node.decodescript(qsb_script_hex)
        assert_equal(decoded_script["type"], "qsb_bare")
        assert_equal(decoded_script["address"], qsb_addr)

        # 3. fundqsbaddress edge cases: non-QSB address, zero/dust amount, insufficient funds
        assert_raises_rpc_error(-5, "not a QSB address", wallet.fundqsbaddress, miner_addr, 1.0)
        assert_raises_rpc_error(-3, "Invalid amount", wallet.fundqsbaddress, qsb_addr, 0)
        assert_raises_rpc_error(-8, "dust", wallet.fundqsbaddress, qsb_addr, 0.000001)
        assert_raises_rpc_error(-6, "Insufficient funds", wallet.fundqsbaddress, qsb_addr, 999999.0)

        # Pending material must remain intact after failed fund attempts, so real funding succeeds
        funded = wallet.fundqsbaddress(qsb_addr, 1.0)
        assert_equal(funded["status"], "success")
        assert_equal(funded["script_size"], created["script_size"])
        assert_equal(float(funded["amount"]), 1.0)
        assert float(funded["fee"]) > 0
        assert "warnings" in funded and len(funded["warnings"]) > 0
        fund_txid = funded["txid"]
        fund_vout = funded["vout"]

        # Confirm funding tx and verify the on-chain output carries the exact QSB script
        self.generatetoaddress(node, 1, miner_addr)
        fund_tx = node.getrawtransaction(fund_txid, True)
        qsb_out = fund_tx["vout"][fund_vout]
        assert_equal(qsb_out["scriptPubKey"]["hex"], qsb_script_hex)
        assert_equal(qsb_out["scriptPubKey"]["type"], "qsb_bare")
        assert_equal(qsb_out["scriptPubKey"]["address"], qsb_addr)

        # Attempting to fund the same QSB address a second time must fail (one-time material consumed)
        assert_raises_rpc_error(-1, "No pending QSB material", wallet.fundqsbaddress, qsb_addr, 1.0)

        # 4. registerqsbfunding: rejects mismatched scriptPubKey on unrelated outpoint
        created2 = wallet.createqsbaddress()
        qsb_addr2 = created2["address"]
        qsb_script2 = bytes.fromhex(created2["scriptPubKey"])
        assert_raises_rpc_error(
            -5,
            "does not match the pending QSB material",
            wallet.registerqsbfunding,
            qsb_addr2,
            fund_txid,
            fund_vout,
        )

        # Positive path for registerqsbfunding: externally fund qsb_addr2 via raw tx, then register it
        tx_ext = CTransaction()
        tx_ext.vout = [CTxOut(int(0.5 * COIN), qsb_script2)]
        funded_ext = wallet.fundrawtransaction(tx_ext.serialize().hex())
        signed_ext = wallet.signrawtransactionwithwallet(funded_ext["hex"])
        assert_equal(signed_ext["complete"], True)
        ext_txid = node.sendrawtransaction(signed_ext["hex"])
        self.generatetoaddress(node, 1, miner_addr)

        ext_decoded = node.getrawtransaction(ext_txid, True)
        ext_vout = next(
            o["n"] for o in ext_decoded["vout"] if o["scriptPubKey"]["hex"] == created2["scriptPubKey"]
        )
        reg = wallet.registerqsbfunding(qsb_addr2, ext_txid, ext_vout)
        assert_equal(reg["status"], "registered")
        assert_equal(reg["outpoint"], f"{ext_txid}:{ext_vout}")

        # 5. createqsbspend: validates index counts, bounds, uniqueness, locktime, fail-closed puzzle default,
        #    helper signing, and one-time HORS reuse protection
        dest_addr = wallet.getnewaddress()

        # Wrong round index counts fail cleanly
        assert_raises_rpc_error(
            -1,
            "Round 1 index count mismatch",
            wallet.createqsbspend,
            fund_txid,
            fund_vout,
            dest_addr,
            700000,
            [0, 1],
            [0, 1, 2, 3, 4, 5, 6, 7, 8],
        )

        # Out-of-range and duplicate HORS indices must fail cleanly without crashing
        assert_raises_rpc_error(
            -1,
            "out of range",
            wallet.createqsbspend,
            fund_txid,
            fund_vout,
            dest_addr,
            700000,
            [0, 1, 2, 3, 4, 5, 6, 7, 999],
            [0, 1, 2, 3, 4, 5, 6, 7, 8],
        )
        assert_raises_rpc_error(
            -1,
            "duplicate",
            wallet.createqsbspend,
            fund_txid,
            fund_vout,
            dest_addr,
            700000,
            [0, 1, 2, 3, 4, 5, 6, 7, 7],
            [0, 1, 2, 3, 4, 5, 6, 7, 8],
        )

        # Negative / >uint32 locktime rejected
        assert_raises_rpc_error(
            -8,
            "locktime",
            wallet.createqsbspend,
            fund_txid,
            fund_vout,
            dest_addr,
            -1,
            [0, 1, 2, 3, 4, 5, 6, 7, 8],
            [0, 1, 2, 3, 4, 5, 6, 7, 8],
        )

        # Unknown QSB destination (not in pending material) must be rejected;
        # pending QSB address from createqsbaddress IS supported for QSB -> QSB rotation!
        assert_raises_rpc_error(
            -5,
            "no available pending material",
            wallet.createqsbspend,
            fund_txid,
            fund_vout,
            qsb_addr2,  # already registered, no longer pending
            700000,
            [0, 1, 2, 3, 4, 5, 6, 7, 8],
            [0, 1, 2, 3, 4, 5, 6, 7, 8],
        )

        # exportqsbgrind: exports public-only GPU grind bundle (zero preimages) for classical destination
        grind = wallet.exportqsbgrind(fund_txid, fund_vout, dest_addr)
        assert_equal(grind["contains_preimages"], False)
        assert_equal(grind["funding_txid"], fund_txid)
        assert_equal(grind["funding_vout"], fund_vout)
        assert_equal(grind["dest_is_qsb"], False)
        assert_equal(grind["hash_mode"], "sha256")
        assert_equal(grind["n"], 150)
        assert_equal(len(grind["round1_dummy_sigs"]), 150)
        assert_equal(len(grind["round2_dummy_sigs"]), 150)
        # CRYPTO CRITICAL-2: All 300 dummy_sigs across Round 1 and Round 2 must be globally unique
        assert_equal(len(set(grind["round1_dummy_sigs"] + grind["round2_dummy_sigs"])), 300)
        assert_equal(grind["qsb_outpoint_prefix_hex"], grind["txin1_prefix_hex"])
        assert_equal(grind["full_script_hex"], qsb_script_hex)
        assert_equal(len(grind["pin_scriptcode_sha256"]), 64)
        assert len(grind["pin_prefix_hex"]) > 10000

        # CRYPTO HIGH-4: ExodusAddress destination must be rejected fail-closed
        assert_raises_rpc_error(
            -5,
            "Exodus",
            wallet.exportqsbgrind,
            fund_txid,
            fund_vout,
            "mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv",
        )

        # QSB -> pending QSB rotation: create fresh pending destination qsb_addr3,
        # export its grind bundle, and build a QSB -> QSB spend transaction!
        created3 = wallet.createqsbaddress()
        qsb_addr3 = created3["address"]
        grind_q2q = wallet.exportqsbgrind(fund_txid, fund_vout, qsb_addr3, "", None, None, 25000)
        assert_equal(grind_q2q["dest_is_qsb"], True)
        assert_equal(grind_q2q["dest_script_hex"], created3["scriptPubKey"])
        assert_equal(grind_q2q["fee_sat"], 25000)
        assert_equal(grind_q2q["contains_preimages"], False)

        # Passing only helper_txid without helper_vout must be rejected
        assert_raises_rpc_error(
            -8,
            "must be provided together",
            wallet.createqsbspend,
            fund_txid,
            fund_vout,
            dest_addr,
            700000,
            [0, 1, 2, 3, 4, 5, 6, 7, 8],
            [0, 1, 2, 3, 4, 5, 6, 7, 8],
            "",
            fund_txid,
        )

        # Shielded OP_RETURN QSB spend (3 inputs: helper0 + helper1 + QSB at vin[2]; 2 outputs: OP_RETURN + dest)
        h1_addr = wallet.getnewaddress()
        h2_addr = wallet.getnewaddress()
        h1_txid = wallet.sendtoaddress(h1_addr, 0.0001)
        h2_txid = wallet.sendtoaddress(h2_addr, 0.0001)
        self.generatetoaddress(node, 1, miner_addr)
        h1_vout = next(o["n"] for o in wallet.getrawtransaction(h1_txid, True)["vout"] if abs(float(o["value"]) - 0.0001) < 1e-8)
        h2_vout = next(o["n"] for o in wallet.getrawtransaction(h2_txid, True)["vout"] if abs(float(o["value"]) - 0.0001) < 1e-8)

        # Oversized (>80 byte) OP_RETURN payload must be rejected up front
        assert_raises_rpc_error(
            -1,
            "80-byte",
            wallet.exportqsbgrind,
            fund_txid,
            fund_vout,
            dest_addr,
            "aa" * 81,
            h1_txid,
            h1_vout,
            31000,
            h2_txid,
            h2_vout,
        )

        # Issue #162: On regtest/signet/testnet (QSB_BLOCK == 0), Omni Class C ("omni" / 6f6d6e69)
        # payloads >= 8 bytes ARE supported with 2 helpers (truncated < 8B "omni" payloads rejected).
        assert_raises_rpc_error(
            -1,
            "truncated",
            wallet.exportqsbgrind,
            fund_txid,
            fund_vout,
            dest_addr,
            "6f6d6e690000",
            h1_txid,
            h1_vout,
            31000,
            h2_txid,
            h2_vout,
        )
        omni_payload = "6f6d6e6900000000000000010000000005f5e100"
        grind_omni = wallet.exportqsbgrind(
            fund_txid,
            fund_vout,
            dest_addr,
            omni_payload,
            h1_txid,
            h1_vout,
            31000,
            h2_txid,
            h2_vout,
        )
        assert_equal(grind_omni["contains_preimages"], False)
        assert_equal(grind_omni["input_count"], 3)
        assert_equal(grind_omni["vout_count"], 2)
        assert_equal(grind_omni["qsb_input_index"], 2)
        assert_equal(grind_omni["omni_payload_hex"], omni_payload)

        # Export public-only grind bundle for QSB + 48-byte Shielded Pool MSC1 checkpoint anchor
        msc1_payload = "4d534331" + ("11" * 8) + "00000001" + ("22" * 32)
        grind_msc1 = wallet.exportqsbgrind(
            fund_txid, fund_vout, qsb_addr3, msc1_payload, h1_txid, h1_vout, 31000, h2_txid, h2_vout
        )
        assert_equal(grind_msc1["contains_preimages"], False)
        assert_equal(grind_msc1["dest_is_qsb"], True)
        assert_equal(grind_msc1["input_count"], 3)
        assert_equal(grind_msc1["vout_count"], 2)
        assert_equal(grind_msc1["qsb_input_index"], 2)
        assert_equal(grind_msc1["omni_payload_hex"], msc1_payload)
        assert_equal(grind_msc1["helper_txid"], h1_txid)
        assert_equal(grind_msc1["helper2_txid"], h2_txid)
        assert_equal(len(set(grind_msc1["round1_dummy_sigs"] + grind_msc1["round2_dummy_sigs"])), 300)
        assert len(grind_msc1["helpers_preimage_hex"]) > len(grind_msc1["txin0_preimage_hex"])
        assert len(grind_msc1["serialized_outputs_hex"]) > len(grind_msc1["serialized_output_hex"])

        # Cross-verify contrib/mastercoin/qsb/qsb_signet_grind.py AND qsb_cloud_gpu.py
        # against the live C++ exportqsbgrind bundles (2-input plain & 3-input Shielded MSC1)!
        import importlib.util
        from pathlib import Path
        qsb_dir = Path(__file__).resolve().parents[2] / "contrib" / "mastercoin" / "qsb"
        spec = importlib.util.spec_from_file_location("qsb_signet_grind", str(qsb_dir / "qsb_signet_grind.py"))
        qsb_grind = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(qsb_grind)

        spec_cg = importlib.util.spec_from_file_location("qsb_cloud_gpu", str(qsb_dir / "qsb_cloud_gpu.py"))
        qsb_cloud = importlib.util.module_from_spec(spec_cg)
        spec_cg.loader.exec_module(qsb_cloud)

        # Verify SIGHASH_ALL pinning sighash + Cloud GPU audit pass for BOTH 2-input and 3-input bundles
        for b in (grind, grind_msc1):
            ok_audit, audit_errs = qsb_cloud.audit_public_bundle(b)
            assert ok_audit, f"qsb_cloud_gpu rejected live exportqsbgrind bundle: {audit_errs}"
            tok = qsb_cloud.encode_bundle_token(b)
            assert tok.startswith("QSB1:")
            assert_equal(qsb_cloud.decode_bundle_token(tok)["funding_txid"], b["funding_txid"])

            full_sc = bytes.fromhex(b["full_script_hex"])
            pin_sc = qsb_grind.find_and_delete(full_sc, bytes.fromhex(b["pin_sig"]))
            sh_via_func = qsb_grind.compute_legacy_sighash(
                b, pin_sc, 0xfffffffe, 700000, 1
            )
            sh_via_prefix = qsb_grind.dsha256(
                bytes.fromhex(b["pin_prefix_hex"])
                + (0xfffffffe).to_bytes(4, "little")
                + qsb_grind.encode_varint(b["vout_count"])
                + bytes.fromhex(b["serialized_outputs_hex"])
                + (700000).to_bytes(4, "little")
                + (1).to_bytes(4, "little")
            )
            assert_equal(sh_via_func, sh_via_prefix)
            # Verify SIGHASH_SINGLE bug (input_index >= vout_count => sighash == 0x0100...00)
            r1_sc = qsb_grind.find_and_delete(full_sc, bytes.fromhex(b["round1_dummy_sigs"][0]))
            sh_single = qsb_grind.compute_legacy_sighash(
                b, r1_sc, 0xfffffffe, 700000, 3
            )
            assert_equal(sh_single, b"\x01" + b"\x00" * 31)

        # Default (allow_unsolved_template=False) fails closed when locktime does not solve the DER puzzle
        assert_raises_rpc_error(
            -1,
            "puzzle EC recovery failed",
            wallet.createqsbspend,
            fund_txid,
            fund_vout,
            dest_addr,
            700000,
            [0, 1, 2, 3, 4, 5, 6, 7, 8],
            [0, 1, 2, 3, 4, 5, 6, 7, 8],
        )

        # Explicit allow_unsolved_template=True builds spend tx AND signs helper vin[0] with wallet
        spend = wallet.createqsbspend(
            fund_txid,
            fund_vout,
            dest_addr,
            700000,
            [149, 0, 148, 73, 12, 99, 1, 42, 147],
            [149, 148, 0, 5, 88, 130, 17, 64, 146],
            "",
            None,
            None,
            0xfffffffe,
            False,
            True,
        )
        assert_equal(spend["status"], "success")
        assert_equal(spend["helper_signed"], True)
        assert spend["size"] > 500
        decoded_spend = node.decoderawtransaction(spend["rawtx"])
        assert_equal(len(decoded_spend["vin"]), 2)
        helper_in = decoded_spend["vin"][0]
        qsb_in = decoded_spend["vin"][1]
        assert helper_in["txid"] != "0" * 64
        assert (helper_in["txid"], helper_in["vout"]) != (fund_txid, fund_vout)
        # Helper input must carry a wallet signature (txinwitness for bech32 or non-empty scriptSig)
        assert len(helper_in.get("txinwitness", [])) > 0 or len(helper_in["scriptSig"]["hex"]) > 0
        assert_equal(qsb_in["txid"], fund_txid)
        assert_equal(qsb_in["vout"], fund_vout)
        assert_equal(len(decoded_spend["vout"]), 1)
        assert_equal(decoded_spend["vout"][0]["scriptPubKey"]["address"], dest_addr)

        # Second createqsbspend on the same HORS key material must be refused unless allow_reuse=True
        assert_raises_rpc_error(
            -1,
            "already used",
            wallet.createqsbspend,
            fund_txid,
            fund_vout,
            dest_addr,
            700001,
            [0, 1, 2, 3, 4, 5, 6, 7, 8],
            [0, 1, 2, 3, 4, 5, 6, 7, 8],
            "",
            None,
            None,
            0xfffffffe,
            False,
            True,
        )

        # With allow_reuse=True, rebuilding is explicitly permitted
        spend_reuse = wallet.createqsbspend(
            fund_txid,
            fund_vout,
            dest_addr,
            700001,
            [0, 1, 2, 3, 4, 5, 6, 7, 8],
            [0, 1, 2, 3, 4, 5, 6, 7, 8],
            "",
            None,
            None,
            0xfffffffe,
            True,
            True,
        )
        assert_equal(spend_reuse["status"], "success")
        assert_equal(spend_reuse["helper_signed"], True)

        # Build & sign BOTH helper inputs (vin[0], vin[1]) for a 3-input / 2-output QSB + Shielded MSC1 spend
        spend_msc1 = wallet.createqsbspend(
            fund_txid,
            fund_vout,
            qsb_addr3,
            700002,
            [0, 1, 2, 3, 4, 5, 6, 7, 8],
            [0, 1, 2, 3, 4, 5, 6, 7, 8],
            msc1_payload,
            h1_txid,
            h1_vout,
            0xfffffffe,
            True,
            True,
            31000,
            h2_txid,
            h2_vout,
        )
        assert_equal(spend_msc1["helper_signed"], True)
        assert_equal(spend_msc1["qsb_input_index"], 2)
        assert_equal(spend_msc1["dest_is_qsb"], True)
        assert_equal(spend_msc1["dest_qsb_vout"], 1)
        decoded_msc1 = node.decoderawtransaction(spend_msc1["rawtx"])
        assert_equal(len(decoded_msc1["vin"]), 3)
        assert_equal(len(decoded_msc1["vout"]), 2)
        assert_equal(decoded_msc1["vout"][0]["scriptPubKey"]["type"], "nulldata")
        assert_equal(decoded_msc1["vout"][1]["scriptPubKey"]["type"], "qsb_bare")
        assert_equal(decoded_msc1["vout"][1]["scriptPubKey"]["address"], qsb_addr3)

        # Issue #162: createqsbspend with an Omni Class C payload on regtest (QSB_BLOCK == 0)
        # builds a 3-input ([helper0, helper1, qsb]), 2-output ([OP_RETURN "omni...", dest_addr])
        # transaction whose Omni sendingaddress is attributed to qsb_addr (vin[2]), NOT helper0!
        spend_omni = wallet.createqsbspend(
            fund_txid,
            fund_vout,
            dest_addr,
            700003,
            [0, 1, 2, 3, 4, 5, 6, 7, 8],
            [0, 1, 2, 3, 4, 5, 6, 7, 8],
            omni_payload,
            h1_txid,
            h1_vout,
            0xfffffffe,
            True,
            True,
            31000,
            h2_txid,
            h2_vout,
        )
        assert_equal(spend_omni["helper_signed"], True)
        assert_equal(spend_omni["qsb_input_index"], 2)
        decoded_omni_rpc = wallet.omni_decodetransaction(spend_omni["rawtx"])
        assert_equal(decoded_omni_rpc["sendingaddress"], qsb_addr)
        assert_equal(decoded_omni_rpc["referenceaddress"], dest_addr)
        assert_equal(decoded_omni_rpc["type_int"], 0)
        assert_equal(decoded_omni_rpc["propertyid"], 1)
        assert_equal(decoded_omni_rpc["amount"], "1.00000000")

        # Negative consensus parser checks via omni_decodetransaction:
        # (a) 2 QSB inputs ([helper0, qsb1, qsb2]) -> rejected as ambiguous (-111 -> not Omni protocol)
        from test_framework.messages import COutPoint, CTxIn
        tx_two_qsb = CTransaction()
        tx_two_qsb.vin = [
            CTxIn(COutPoint(int(h1_txid, 16), h1_vout), b"", 0xfffffffe),
            CTxIn(COutPoint(int(fund_txid, 16), fund_vout), b"", 0xfffffffe),
            CTxIn(COutPoint(int(ext_txid, 16), ext_vout), b"", 0xfffffffe),
        ]
        raw_spend_omni = CTransaction()
        from io import BytesIO
        raw_spend_omni.deserialize(BytesIO(bytes.fromhex(spend_omni["rawtx"])))
        tx_two_qsb.vout = list(raw_spend_omni.vout)
        assert_raises_rpc_error(-5, "No Omni Layer Protocol transaction", wallet.omni_decodetransaction, tx_two_qsb.serialize().hex())

        # (b) QSB at vin[1] with 2 outputs (qsb_vin_idx=1 < vout.size()=2) -> rejected (-112 -> not Omni protocol)
        tx_bad_layout = CTransaction()
        tx_bad_layout.vin = [
            CTxIn(COutPoint(int(h1_txid, 16), h1_vout), b"", 0xfffffffe),
            CTxIn(COutPoint(int(fund_txid, 16), fund_vout), b"", 0xfffffffe),
        ]
        tx_bad_layout.vout = list(raw_spend_omni.vout)
        assert_raises_rpc_error(-5, "No Omni Layer Protocol transaction", wallet.omni_decodetransaction, tx_bad_layout.serialize().hex())

        # CRYPTO HIGH-2: Test Taproot (bech32m) helper signing on a CONFIRMED registerqsbfunding UTXO!
        # Previously BIP 341 Taproot signing failed when qsbOut wasn't in mempool/wallet mapWallet.
        tap_addr = wallet.getnewaddress("", "bech32m")
        tap_txid = wallet.sendtoaddress(tap_addr, 0.001)
        self.generatetoaddress(node, 1, miner_addr)
        tap_vout = next(
            o["n"] for o in wallet.getrawtransaction(tap_txid, True)["vout"]
            if o["scriptPubKey"].get("address") == tap_addr
        )
        spend2 = wallet.createqsbspend(
            ext_txid,
            ext_vout,
            dest_addr,
            500000,
            [0, 1, 2, 3, 4, 5, 6, 7, 8],
            [0, 1, 2, 3, 4, 5, 6, 7, 8],
            "",
            tap_txid,
            tap_vout,
            0xfffffffe,
            False,
            True,
        )
        assert_equal(spend2["status"], "success")
        assert_equal(spend2["helper_signed"], True)
        decoded_spend2 = node.decoderawtransaction(spend2["rawtx"])
        assert_equal(decoded_spend2["vin"][0]["txid"], tap_txid)
        assert_equal(decoded_spend2["vin"][0]["vout"], tap_vout)
        assert_equal(len(decoded_spend2["vin"][0]["txinwitness"]), 1)  # Schnorr Taproot witness!
        assert_equal(decoded_spend2["vin"][1]["txid"], ext_txid)
        assert_equal(decoded_spend2["vin"][1]["vout"], ext_vout)
        assert_equal(len(decoded_spend2["vout"]), 1)

        # QSB -> pending QSB spend (pure post-quantum output rotation, custom fee_sat=25000)
        spend_q2q = wallet.createqsbspend(
            ext_txid,
            ext_vout,
            qsb_addr3,
            500001,
            [0, 1, 2, 3, 4, 5, 6, 7, 8],
            [0, 1, 2, 3, 4, 5, 6, 7, 8],
            "",
            tap_txid,
            tap_vout,
            0xfffffffe,
            True,   # allow_reuse (template test on ext_txid)
            True,   # allow_unsolved_template
            25000,  # custom fee_sat matching grind_q2q
        )
        assert_equal(spend_q2q["status"], "success")
        assert_equal(spend_q2q["helper_signed"], True)
        assert_equal(spend_q2q["dest_is_qsb"], True)
        assert_equal(spend_q2q["dest_is_own_qsb"], True)
        assert_equal(spend_q2q["dest_qsb_vout"], 0)
        decoded_q2q = node.decoderawtransaction(spend_q2q["rawtx"])
        assert_equal(len(decoded_q2q["vout"]), 1)
        assert_equal(decoded_q2q["vout"][0]["scriptPubKey"]["type"], "qsb_bare")
        assert_equal(decoded_q2q["vout"][0]["scriptPubKey"]["address"], qsb_addr3)
        assert_equal(decoded_q2q["vout"][0]["scriptPubKey"]["hex"], created3["scriptPubKey"])

        # 5b. Two-wallet JSON-free QSB Payment Code (qsbrt1...) funding + QSB-to-external-QSB spend
        assert created3["payment_code"].startswith("qsbrt1")
        node.createwallet("w1")
        w1 = node.get_wallet_rpc("w1")
        self.wait_until(lambda: w1.qsbpoolstatus()["ready"] >= 2, timeout=30)
        w1_created = w1.createqsbaddress("Config_A")
        w1_addr = w1_created["address"]
        w1_paycode = w1_created["payment_code"]
        assert w1_paycode.startswith("qsbrt1")
        assert "{" not in w1_paycode and '"' not in w1_paycode

        # Sender w0 funds recipient w1 directly via w1's single-string payment code (no JSON!)
        ext_fund = wallet.fundqsbaddress(w1_paycode, 0.002)
        assert_equal(ext_fund["external"], True)
        assert_equal(ext_fund["address"], w1_addr)
        self.generatetoaddress(node, 1, miner_addr)

        # Recipient w1 registers the received funding outpoint using its own pending QSB address
        w1_reg = w1.registerqsbfunding(w1_addr, ext_fund["txid"], ext_fund["vout"])
        assert_equal(w1_reg["status"], "registered")

        # Sender w0 exports grind bundle & builds QSB->external-QSB spend to a second w1 payment code
        w1_created2 = w1.createqsbaddress("Config_A")
        w1_addr2 = w1_created2["address"]
        w1_paycode2 = w1_created2["payment_code"]
        grind_ext_q2q = wallet.exportqsbgrind(
            ext_txid, ext_vout, w1_paycode2, "", tap_txid, tap_vout, 25000
        )
        assert_equal(grind_ext_q2q["contains_preimages"], False)
        assert_equal(grind_ext_q2q["dest_is_qsb"], True)
        assert_equal(grind_ext_q2q["dest_is_own_qsb"], False)
        assert_equal(grind_ext_q2q["dest_address"], w1_addr2)
        assert_equal(grind_ext_q2q["dest_payment_code"], w1_paycode2)
        assert_equal(grind_ext_q2q["dest_script_hex"], w1_created2["scriptPubKey"])
        ok_ext_audit, ext_audit_errs = qsb_cloud.audit_public_bundle(grind_ext_q2q)
        assert ok_ext_audit, f"qsb_cloud_gpu rejected external QSB payment-code bundle: {ext_audit_errs}"

        spend_ext_q2q = wallet.createqsbspend(
            ext_txid,
            ext_vout,
            w1_paycode2,
            500002,
            [0, 1, 2, 3, 4, 5, 6, 7, 8],
            [0, 1, 2, 3, 4, 5, 6, 7, 8],
            "",
            tap_txid,
            tap_vout,
            0xfffffffe,
            True,   # allow_reuse (template test on ext_txid)
            True,   # allow_unsolved_template
            25000,
        )
        assert_equal(spend_ext_q2q["dest_is_qsb"], True)
        assert_equal(spend_ext_q2q["dest_is_own_qsb"], False)
        assert_equal(spend_ext_q2q["dest_address"], w1_addr2)
        assert_equal(spend_ext_q2q["dest_qsb_vout"], 0)
        decoded_ext_q2q = node.decoderawtransaction(spend_ext_q2q["rawtx"])
        assert_equal(decoded_ext_q2q["vout"][0]["scriptPubKey"]["type"], "qsb_bare")
        assert_equal(decoded_ext_q2q["vout"][0]["scriptPubKey"]["address"], w1_addr2)
        assert_equal(decoded_ext_q2q["vout"][0]["scriptPubKey"]["hex"], w1_created2["scriptPubKey"])

        # Negative cases: corrupted payment code checksum and wrong-network prefix (qsbt1 on regtest)
        corrupted_pc = w1_paycode2[:20] + ("p" if w1_paycode2[20] == "q" else "q") + w1_paycode2[21:]
        assert_raises_rpc_error(-5, "checksum", wallet.fundqsbaddress, corrupted_pc, 0.001)
        wrong_net_pc = "qsbt1" + w1_paycode2[len("qsbrt1"):]
        assert_raises_rpc_error(-5, "network", wallet.fundqsbaddress, wrong_net_pc, 0.001)
        node.unloadwallet("w1")

        # 6. QSB PR-4 durable wallet.dat persistence across wallet reload, encryptwallet migration,
        #    full omnicored restart (locked vs unlocked), and backupwallet/restorewallet!
        node.unloadwallet("w0")
        node.loadwallet("w0")
        reloaded = node.get_wallet_rpc("w0")
        status2 = reloaded.qsbpoolstatus()
        assert_equal(status2["running"], True)

        # 6a. One-time HORS spend_built latch on fund_txid:fund_vout AND ext_txid:ext_vout MUST survive reload
        assert_raises_rpc_error(
            -1,
            "already used",
            reloaded.createqsbspend,
            fund_txid,
            fund_vout,
            dest_addr,
            700002,
            [0, 1, 2, 3, 4, 5, 6, 7, 8],
            [0, 1, 2, 3, 4, 5, 6, 7, 8],
            "",
            None,
            None,
            0xfffffffe,
            False,
            True,
        )
        assert_raises_rpc_error(
            -1,
            "already used",
            reloaded.createqsbspend,
            ext_txid,
            ext_vout,
            dest_addr,
            500002,
            [0, 1, 2, 3, 4, 5, 6, 7, 8],
            [0, 1, 2, 3, 4, 5, 6, 7, 8],
            "",
            tap_txid,
            tap_vout,
            0xfffffffe,
            False,
            True,
        )

        # 6b. Pending QSB material (qsb_addr3 created before unload) MUST survive reload and be fundable
        funded3 = reloaded.fundqsbaddress(qsb_addr3, 0.75)
        assert_equal(funded3["status"], "success")
        fund3_txid = funded3["txid"]
        fund3_vout = funded3["vout"]
        self.generatetoaddress(node, 1, miner_addr)

        # Also create one more pending QSB address (qsb_addr4) before encrypting the wallet
        self.wait_until(lambda: reloaded.qsbpoolstatus()["ready"] >= 1, timeout=30)
        created4 = reloaded.createqsbaddress()
        qsb_addr4 = created4["address"]

        # 6c. Back up unspent funded3 wallet state, then encrypt wallet in-place (migrating funded3 + pending4)
        backup_path = os.path.join(self.options.tmpdir, "w0_pre_encrypt_qsb.bak")
        reloaded.backupwallet(backup_path)

        passphrase = "qsb-pr4-regtest-passphrase"
        reloaded.encryptwallet(passphrase)

        # 6d. Full omnicored process restart with encrypted wallet (starts LOCKED)
        self.restart_node(0)
        if "w0" not in node.listwallets():
            node.loadwallet("w0")
        enc_wallet = node.get_wallet_rpc("w0")
        winfo = enc_wallet.getwalletinfo()
        assert_equal(winfo["unlocked_until"], 0)

        # Public-only exportqsbgrind (even to pending QSB destination qsb_addr4!) works while LOCKED
        grind_locked = enc_wallet.exportqsbgrind(fund3_txid, fund3_vout, qsb_addr4, "", None, None, 25000)
        assert_equal(grind_locked["contains_preimages"], False)
        assert_equal(grind_locked["dest_is_qsb"], True)
        assert_equal(grind_locked["dest_script_hex"], created4["scriptPubKey"])

        # Secret-touching RPCs (createqsbaddress, createqsbspend) fail closed while wallet is LOCKED
        assert_raises_rpc_error(-13, "walletpassphrase", enc_wallet.createqsbaddress)
        assert_raises_rpc_error(
            -13,
            "walletpassphrase",
            enc_wallet.createqsbspend,
            fund3_txid,
            fund3_vout,
            dest_addr,
            600000,
            [0, 1, 2, 3, 4, 5, 6, 7, 8],
            [0, 1, 2, 3, 4, 5, 6, 7, 8],
            "",
            None,
            None,
            0xfffffffe,
            False,
            True,
        )

        # Unlock encrypted wallet -> createqsbspend decrypts persisted HORS preimages and signs helper vin[0]!
        enc_wallet.walletpassphrase(passphrase, 120)
        spend3 = enc_wallet.createqsbspend(
            fund3_txid,
            fund3_vout,
            dest_addr,
            600000,
            [0, 1, 2, 3, 4, 5, 6, 7, 8],
            [0, 1, 2, 3, 4, 5, 6, 7, 8],
            "",
            None,
            None,
            0xfffffffe,
            False,
            True,
        )
        assert_equal(spend3["status"], "success")
        assert_equal(spend3["helper_signed"], True)

        # Restart node a second time and verify spend3's spend_built=True latch persisted in encrypted wallet.dat!
        self.restart_node(0)
        if "w0" not in node.listwallets():
            node.loadwallet("w0")
        enc_wallet2 = node.get_wallet_rpc("w0")
        enc_wallet2.walletpassphrase(passphrase, 120)
        assert_raises_rpc_error(
            -1,
            "already used",
            enc_wallet2.createqsbspend,
            fund3_txid,
            fund3_vout,
            dest_addr,
            600001,
            [0, 1, 2, 3, 4, 5, 6, 7, 8],
            [0, 1, 2, 3, 4, 5, 6, 7, 8],
            "",
            None,
            None,
            0xfffffffe,
            False,
            True,
        )

        # 6e. Restore backupwallet snapshot into w0_restored and verify persisted QSB material restores cleanly
        node.restorewallet("w0_restored", backup_path)
        restored = node.get_wallet_rpc("w0_restored")
        spend_restored = restored.createqsbspend(
            fund3_txid,
            fund3_vout,
            dest_addr,
            600002,
            [0, 1, 2, 3, 4, 5, 6, 7, 8],
            [0, 1, 2, 3, 4, 5, 6, 7, 8],
            "",
            None,
            None,
            0xfffffffe,
            False,
            True,
        )
        assert_equal(spend_restored["status"], "success")
        assert_equal(spend_restored["helper_signed"], True)


if __name__ == "__main__":
    OmniQSBRoundtripTest().main()
