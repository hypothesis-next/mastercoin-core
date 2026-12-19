#!/usr/bin/env python3
# Copyright (c) 2026 The Mastercoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Death drill for the #306 shielded force-exit vault on regtest.

This is the on-node counterpart of the in-crate harness in
`rust/crates/mastercoin-shielded/src/force_exit.rs` (`L1Harness` +
`e2e_exit_with_all_operators_absent`). The crate harness models
signatures as pubkey-identity possession; this drill upgrades the
evidence to consensus-verified ECDSA: the vaults are real P2WSH
outputs funded through the node, and the exits are real
BIP143-signed holder-only spends mined by the node.

Drill steps (job 20261218-0821, #306):
  (a) create shielded vaults / peg-in through the node: a direct-
      to-vault funding transaction (one tx, three denomination
      outputs) is built as a raw transaction, funded and signed by
      the node wallet (`fundrawtransaction` +
      `signrawtransactionwithwallet`, the same pattern as
      `omni_qsb_roundtrip.py`), broadcast and mined. Each vault's
      exit package (preimage + nullifier) is minted alongside in
      this test process -- no vault exists without its package,
      mirroring `plan_direct_pegin` / `assert_pegin_mints_exit_alongside`.
  (b) stop all operator-side processes: the three operator keys are
      external test `ECKey`s never imported into any wallet, and
      node1 stands in for operator infrastructure. The drill stops
      node1 and deletes the operator key objects. After this point
      the cooperative path is unspendable by construction.
  (c) construct, sign (holder key only), broadcast and mine the
      force-exit: after the CLTV height the ELSE branch is spent
      with witness `[holder_sig, preimage, ""]` (minimal OP_IF false), nLockTime at the
      vault CLTV, payout + `MCEX||nullifier` OP_RETURN + 1000-sat
      CPFP anchor (mirrors `build_unilateral_exit`).
  (d) assert the BTC arrived at the holder's destination: exact
      satoshi assertions via `gettxout` on payout and anchor
      outputs, vault UTXOs spent, OP_RETURN payload exact.

Parity with `force_exit.rs` (byte-for-byte where it matters):
  - witnessScript is exactly `VaultDescriptor::witness_script`:
    OP_IF <holder> CHECKSIGVERIFY 2 <op1..op3> 3 CHECKMULTISIG
    OP_ELSE <cltv> CHECKLOCKTIMEVERIFY DROP SHA256 <hash>
    EQUALVERIFY <holder> CHECKSIG OP_ENDIF, with minimal-length
    script-number encoding for the CLTV operand.
  - outer form is P2WSH (`VaultOuterForm::P2wsh`, OP_0 <SHA256(script)>).
  - CLTV = funding_height + 26208 (`CLTV_INITIAL_DELAY`); the drill
    really mines those ~26k regtest blocks.
  - denominations 10_000 / 100_000 / 1_000_000 sats are drawn from
    `DENOMINATIONS_SATS`; the 10k vault proves the cooperative path
    while operators live, the other two are the death-drill exits.
  - anchor = 1000 sats (`CPFP_ANCHOR_SATS`); OP_RETURN marker is
    `EXIT_MARKER` ("MCEX") followed by the 32-byte nullifier.

Supersession extension (jobs 20261219-0321 / 20261219-1134, #306;
re-based onto the force-exit module as merged on main by PR #416,
merge 2a709dd0b9): a fourth vault is
funded alongside the original three and ROTATED while operators live
-- a cooperative (IF-branch) spend of the old vault into a new vault
for a new holder, mirroring `plan_rotation` / `VaultDescriptor::rebind`
(same denomination and operators, new holder + new preimage hash,
CLTV decremented by `CLTV_DECREMENT_STEP` = 1008), verified in-test
against the current `verify_rotation_outputs` contract (caller must
name the expected recipient holder and preimage hash). The rotation
fee comes from a separate holder-controlled fee-pot input so the
rotated denomination is preserved exactly. After the rotation has
`ROTATION_CONFIRMATIONS` (6) confirmations the operators are killed
as in the base drill; after the (old) CLTV matures and node0 has been
restarted, holder-only exits are attempted against the SUPERSEDED
state (old outpoint with the old package; old material against the
rotated vault) and must be refused by the node over RPC, then the
exit against the CURRENT (rotated) state must succeed for the exact
amount, and a second exit of that same (now spent) rotated position
must then be refused. The base drill's two exits and five negatives then run
unchanged. On-node, supersession is UTXO consumption plus the
rotated script's own hashlock/holder binding (force_exit.rs: rotation,
not the CLTV ladder, is the primary supersession); note/nullifier
pair derivation and the binding registry remain Rust-layer only.

Keys are deterministic synthetic regtest-only secrets (SHA256 of
labelled strings). Never use them outside regtest drills.
"""

import hashlib
from decimal import Decimal

from test_framework.key import ECKey, ECPubKey
from test_framework.messages import (
    COIN,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
)
from test_framework.script import (
    OP_2,
    OP_3,
    OP_CHECKLOCKTIMEVERIFY,
    OP_CHECKMULTISIG,
    OP_CHECKSIG,
    OP_CHECKSIGVERIFY,
    OP_DROP,
    OP_ELSE,
    OP_ENDIF,
    OP_EQUALVERIFY,
    OP_IF,
    OP_RETURN,
    OP_SHA256,
    CScript,
    SIGHASH_ALL,
    SegwitV0SignatureHash,
    bn2vch,
)
from test_framework.authproxy import JSONRPCException
from test_framework.script_util import (
    key_to_p2pkh_script,
    key_to_p2wpkh_script,
    script_to_p2wsh_script,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

CLTV_INITIAL_DELAY = 26_208  # force_exit.rs CLTV_INITIAL_DELAY
CLTV_DECREMENT_STEP = 1_008  # force_exit.rs CLTV_DECREMENT_STEP (per rebind)
ROTATION_CONFIRMATIONS = 6  # force_exit.rs ROTATION_CONFIRMATIONS
CPFP_ANCHOR_SATS = 1_000  # force_exit.rs CPFP_ANCHOR_SATS
EXIT_FEE_SATS = 2_000  # drill-chosen exact fee; payout = denom - fee - anchor
EXIT_MARKER = b"MCEX"  # force_exit.rs EXIT_MARKER
SEQUENCE_NOT_FINAL = 0xFFFFFFFE  # force_exit.rs EXIT_SEQUENCE (CLTV needs non-final)
DENOMINATIONS = [10_000, 100_000, 1_000_000]  # coop proof + two drill exits
ROTATION_DENOM = 100_000  # fourth vault, rotated while operators live
ROTATION_FEE_SATS = 2_000  # paid from the fee pot, never from the denomination
FEE_POT_SATS = 10_000  # holder-controlled P2WPKH input funding the rotation fee


def synthetic_eckey(label):
    """Deterministic valid secp256k1 key from a label (test-only)."""
    order = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    secret = int.from_bytes(hashlib.sha256(label).digest(), "big") % (order - 1) + 1
    key = ECKey()
    key.set(secret.to_bytes(32, "big"), True)
    assert key.is_valid
    return key


def sha256(data):
    return hashlib.sha256(data).digest()


def build_vault_script(holder_pub, operator_pubs, cltv_height, preimage_hash):
    """Byte-identical to VaultDescriptor::witness_script in force_exit.rs."""
    return bytes(CScript([
        OP_IF,
        holder_pub,
        OP_CHECKSIGVERIFY,
        OP_2,
        operator_pubs[0],
        operator_pubs[1],
        operator_pubs[2],
        OP_3,
        OP_CHECKMULTISIG,
        OP_ELSE,
        bn2vch(cltv_height),
        OP_CHECKLOCKTIMEVERIFY,
        OP_DROP,
        OP_SHA256,
        preimage_hash,
        OP_EQUALVERIFY,
        holder_pub,
        OP_CHECKSIG,
        OP_ENDIF,
    ]))


def sign_bip143(tx, in_idx, witness_script, amount_sats, key):
    sighash = SegwitV0SignatureHash(witness_script, tx, in_idx, SIGHASH_ALL, amount_sats)
    return key.sign_ecdsa(sighash, True, True) + bytes([SIGHASH_ALL]), sighash


class OmniForceExitDrillTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [["-txindex=1"], ["-txindex=1"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    # -- helpers -----------------------------------------------------

    def mine(self, n_blocks, address):
        blocks = self.nodes[0].generatetoaddress(n_blocks, address, invalid_call=False)
        if self.nodes[1].running:
            self.sync_all()
        return blocks

    def advance_to_height(self, target, address):
        while True:
            tip = self.nodes[0].getblockcount()
            if tip >= target:
                return tip
            self.mine(min(200, target - tip), address)

    def assert_utxo(self, txid, vout, expected_sats, expected_scriptpubkey):
        out = self.nodes[0].gettxout(txid, vout)
        assert out is not None, f"UTXO {txid}:{vout} missing (expected {expected_sats} sats)"
        assert_equal(int(Decimal(str(out["value"])) * COIN), expected_sats)
        assert_equal(out["scriptPubKey"]["hex"], bytes(expected_scriptpubkey).hex())
        return out

    def mempool_accepted(self, tx):
        tx.rehash()
        res = self.nodes[0].testmempoolaccept([tx.serialize().hex()])[0]
        return res["allowed"], res.get("reject-reason", "")

    def assert_mempool_reject(self, tx, what):
        allowed, reason = self.mempool_accepted(tx)
        self.log.info(f"negative check [{what}]: allowed={allowed} reason={reason!r}")
        assert not allowed, f"{what} must be rejected by the mempool, was accepted"
        return reason

    # -- vault / spend construction ----------------------------------

    def make_vault(self, idx, denom, holder_pub, operator_pubs, cltv_height):
        preimage = sha256(b"306-regtest-drill/preimage/" + str(idx).encode())
        nullifier = sha256(b"306-regtest-drill/nullifier/" + str(idx).encode())
        witness_script = build_vault_script(
            holder_pub, operator_pubs, cltv_height, sha256(preimage)
        )
        return {
            "index": idx,
            "denom": denom,
            "witness_script": witness_script,
            "scriptpubkey": bytes(script_to_p2wsh_script(witness_script)),
            "preimage": preimage,
            "preimage_hash": sha256(preimage),
            "nullifier": nullifier,
            "cltv_height": cltv_height,
            "holder_pub": holder_pub,
            "operator_pubs": list(operator_pubs),
            "funding_height": cltv_height - CLTV_INITIAL_DELAY,
            "rebind_count": 0,
        }

    def make_rotated_vault(self, old, new_holder_pub):
        """Rebind `old` to a new holder, mirroring VaultDescriptor::rebind:
        same denomination/operators/funding height, new preimage hash,
        CLTV decremented by exactly one step."""
        preimage = sha256(b"306-regtest-drill/rotated-preimage/" + str(old["index"]).encode())
        nullifier = sha256(b"306-regtest-drill/rotated-nullifier/" + str(old["index"]).encode())
        cltv_height = old["cltv_height"] - CLTV_DECREMENT_STEP
        witness_script = build_vault_script(
            new_holder_pub, old["operator_pubs"], cltv_height, sha256(preimage)
        )
        return {
            "index": f"{old['index']}r",
            "denom": old["denom"],
            "witness_script": witness_script,
            "scriptpubkey": bytes(script_to_p2wsh_script(witness_script)),
            "preimage": preimage,
            "preimage_hash": sha256(preimage),
            "nullifier": nullifier,
            "cltv_height": cltv_height,
            "holder_pub": new_holder_pub,
            "operator_pubs": list(old["operator_pubs"]),
            "funding_height": old["funding_height"],
            "rebind_count": old["rebind_count"] + 1,
        }

    def verify_rotation_outputs_mirror(self, old, new, expected_holder, expected_preimage_hash):
        """Python mirror of the current force_exit.rs verify_rotation_outputs:
        the co-signer must name the intended recipient, and nothing but
        holder/preimage/CLTV/rebind-count may change."""
        assert_equal(new["denom"], old["denom"])
        assert_equal(new["holder_pub"], expected_holder)
        assert_equal(new["preimage_hash"], expected_preimage_hash)
        assert_equal(new["operator_pubs"], old["operator_pubs"])
        assert_equal(new["funding_height"], old["funding_height"])
        assert_equal(new["rebind_count"], old["rebind_count"] + 1)
        assert_equal(new["cltv_height"], old["cltv_height"] - CLTV_DECREMENT_STEP)

    def make_exit_tx(self, vault, funding_txid, vout, dest_script, anchor_script,
                     holder_key, preimage=None):
        """Holder-only ELSE-branch exit, mirroring build_unilateral_exit."""
        payout = vault["denom"] - EXIT_FEE_SATS - CPFP_ANCHOR_SATS
        assert payout > 0
        tx = CTransaction()
        tx.nLockTime = vault["cltv_height"]
        tx.vin = [CTxIn(COutPoint(int(funding_txid, 16), vout), b"", SEQUENCE_NOT_FINAL)]
        tx.vout = [
            CTxOut(payout, dest_script),
            CTxOut(0, CScript([OP_RETURN, EXIT_MARKER + vault["nullifier"]])),
            CTxOut(CPFP_ANCHOR_SATS, anchor_script),
        ]
        tx.wit.vtxinwit = [CTxInWitness()]
        sig, sighash = sign_bip143(
            tx, 0, vault["witness_script"], vault["denom"], holder_key
        )
        # Offline self-check: real ECDSA over the BIP143 digest.
        pub = ECPubKey()
        pub.set(holder_key.get_pubkey().get_bytes())
        assert pub.verify_ecdsa(sig[:-1], sighash), "holder ECDSA self-check failed"
        tx.wit.vtxinwit[0].scriptWitness.stack = [
            sig,
            vault["preimage"] if preimage is None else preimage,
            b"",
            vault["witness_script"],
        ]
        tx.rehash()
        return tx

    def make_coop_tx(self, vault, funding_txid, vout, dest_script,
                     holder_key, operator_keys, n_operator_sigs):
        """IF-branch spend: holder CHECKSIGVERIFY + 2-of-3 CHECKMULTISIG."""
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(int(funding_txid, 16), vout), b"")]
        tx.vout = [CTxOut(vault["denom"] - EXIT_FEE_SATS, dest_script)]
        tx.wit.vtxinwit = [CTxInWitness()]
        op_sigs = [
            sign_bip143(tx, 0, vault["witness_script"], vault["denom"], k)[0]
            for k in operator_keys[:n_operator_sigs]
        ]
        holder_sig = sign_bip143(
            tx, 0, vault["witness_script"], vault["denom"], holder_key
        )[0]
        tx.wit.vtxinwit[0].scriptWitness.stack = (
            [b""] + op_sigs + [holder_sig, b"\x01", vault["witness_script"]]
        )
        tx.rehash()
        return tx

    def make_rotation_tx(self, old_vault, funding_txid, vout, new_vault,
                         fee_pot_txid, fee_pot_vout, fee_key, fee_script,
                         holder_key, operator_keys):
        """Rotation: cooperative IF-branch spend of the old vault into the
        rotated vault at the SAME denomination. A second, holder-controlled
        P2WPKH fee-pot input pays the fee (change returned), so the rotated
        output is never shaved -- `verify_rotation_outputs` demands the
        denomination survive the rebind exactly."""
        tx = CTransaction()
        tx.vin = [
            CTxIn(COutPoint(int(funding_txid, 16), vout), b""),
            CTxIn(COutPoint(int(fee_pot_txid, 16), fee_pot_vout), b""),
        ]
        tx.vout = [
            CTxOut(new_vault["denom"], new_vault["scriptpubkey"]),
            CTxOut(FEE_POT_SATS - ROTATION_FEE_SATS, fee_script),
        ]
        tx.wit.vtxinwit = [CTxInWitness(), CTxInWitness()]
        op_sigs = [
            sign_bip143(tx, 0, old_vault["witness_script"], old_vault["denom"], k)[0]
            for k in operator_keys[:2]
        ]
        holder_sig = sign_bip143(
            tx, 0, old_vault["witness_script"], old_vault["denom"], holder_key
        )[0]
        tx.wit.vtxinwit[0].scriptWitness.stack = (
            [b""] + op_sigs + [holder_sig, b"\x01", old_vault["witness_script"]]
        )
        fee_pub = fee_key.get_pubkey().get_bytes()
        fee_sig = sign_bip143(
            tx, 1, bytes(key_to_p2pkh_script(fee_pub)), FEE_POT_SATS, fee_key
        )[0]
        tx.wit.vtxinwit[1].scriptWitness.stack = [fee_sig, fee_pub]
        tx.rehash()
        return tx

    # -- the drill -----------------------------------------------------

    def run_test(self):
        node = self.nodes[0]
        node.createwallet(wallet_name="w0", descriptors=True)
        wallet = node.get_wallet_rpc("w0")

        miner_addr = wallet.getnewaddress()
        self.mine(110, miner_addr)
        assert_equal(wallet.getbalance() >= 50, True)

        # Synthetic regtest-only keys. Holder and operator keys are
        # never imported into any wallet; signing happens in this
        # test process and only finished transactions touch the node.
        holder_key = synthetic_eckey(b"306-regtest-drill/holder")
        operator_keys = [
            synthetic_eckey(b"306-regtest-drill/operator-1"),
            synthetic_eckey(b"306-regtest-drill/operator-2"),
            synthetic_eckey(b"306-regtest-drill/operator-3"),
        ]
        dest_key = synthetic_eckey(b"306-regtest-drill/holder-dest")
        anchor_key = synthetic_eckey(b"306-regtest-drill/holder-anchor")
        # Rotation recipient (holder-B) and the holder-controlled fee pot.
        holder_b_key = synthetic_eckey(b"306-regtest-drill/holder-b")
        fee_key = synthetic_eckey(b"306-regtest-drill/rotation-fee-pot")
        dest_script = bytes(key_to_p2wpkh_script(dest_key.get_pubkey().get_bytes()))
        anchor_script = bytes(key_to_p2wpkh_script(anchor_key.get_pubkey().get_bytes()))
        fee_script = bytes(key_to_p2wpkh_script(fee_key.get_pubkey().get_bytes()))
        holder_pub = holder_key.get_pubkey().get_bytes()
        holder_b_pub = holder_b_key.get_pubkey().get_bytes()
        operator_pubs = [k.get_pubkey().get_bytes() for k in operator_keys]

        # (a) Direct-to-vault peg-in through the node. The funding
        # block height is predictable (next block mined), so the
        # CLTV operand can be baked into the vault scripts now.
        funding_height = node.getblockcount() + 1
        cltv_height = funding_height + CLTV_INITIAL_DELAY
        vaults = [
            self.make_vault(i, d, holder_pub, operator_pubs, cltv_height)
            for i, d in enumerate(DENOMINATIONS)
        ]
        # Fourth vault: rotated to holder-B while the system is alive.
        rotation_vault = self.make_vault(
            len(DENOMINATIONS), ROTATION_DENOM, holder_pub, operator_pubs, cltv_height
        )
        all_vaults = vaults + [rotation_vault]
        for v in all_vaults:
            self.log.info(
                f"vault[{v['index']}] denom={v['denom']} sats "
                f"scriptPubKey={v['scriptpubkey'].hex()} "
                f"witness_script_len={len(v['witness_script'])}"
            )

        fund_tx = CTransaction()
        fund_tx.vout = [CTxOut(v["denom"], v["scriptpubkey"]) for v in all_vaults] + [
            CTxOut(FEE_POT_SATS, fee_script)
        ]
        funded = wallet.fundrawtransaction(fund_tx.serialize().hex())
        signed_fund = wallet.signrawtransactionwithwallet(funded["hex"])
        assert_equal(signed_fund["complete"], True)
        funding_txid = node.sendrawtransaction(signed_fund["hex"])
        self.mine(1, miner_addr)
        assert_equal(node.getblockcount(), funding_height)
        fund_raw = node.getrawtransaction(funding_txid, True)
        assert_equal(node.getblock(fund_raw["blockhash"])["height"], funding_height)
        # Discover each vault's vout by its scriptPubKey rather than
        # assuming fundrawtransaction kept our output order.
        for v in all_vaults:
            v["vout"] = next(
                o["n"] for o in fund_raw["vout"]
                if o["scriptPubKey"]["hex"] == v["scriptpubkey"].hex()
            )
            self.assert_utxo(funding_txid, v["vout"], v["denom"], v["scriptpubkey"])
        fee_pot_vout = next(
            o["n"] for o in fund_raw["vout"]
            if o["scriptPubKey"]["hex"] == fee_script.hex()
        )
        self.assert_utxo(funding_txid, fee_pot_vout, FEE_POT_SATS, fee_script)
        self.log.info(
            f"funding txid={funding_txid} height={funding_height} "
            f"cltv_height={cltv_height} denominations={DENOMINATIONS}"
        )

        coop_vault, exit_vaults = vaults[0], vaults[1:]

        # Negative: unilateral exit before CLTV maturity (correct
        # holder signature and preimage, immature locktime).
        early_exit = self.make_exit_tx(
            exit_vaults[0], funding_txid, exit_vaults[0]["vout"],
            dest_script, anchor_script, holder_key,
        )
        self.assert_mempool_reject(early_exit, "exit before CLTV")

        # Negative: cooperative branch with only 1-of-3 operators
        # (holder-mandatory 2-of-3 quorum must fail).
        underquorum = self.make_coop_tx(
            exit_vaults[1], funding_txid, exit_vaults[1]["vout"], dest_script,
            holder_key, operator_keys, n_operator_sigs=1,
        )
        self.assert_mempool_reject(underquorum, "cooperative with 1-of-3 operators")

        # Negative: operator-only attempt (2 operator sigs, no holder
        # sig) must fail at the holder CHECKSIGVERIFY.
        op_only = CTransaction()
        op_only.vin = [CTxIn(COutPoint(int(funding_txid, 16), exit_vaults[1]["vout"]), b"")]
        op_only.vout = [CTxOut(exit_vaults[1]["denom"] - EXIT_FEE_SATS, dest_script)]
        op_only.wit.vtxinwit = [CTxInWitness()]
        op_only.wit.vtxinwit[0].scriptWitness.stack = [b""] + [
            sign_bip143(op_only, 0, exit_vaults[1]["witness_script"],
                        exit_vaults[1]["denom"], k)[0]
            for k in operator_keys[:2]
        ] + [b"\x01", exit_vaults[1]["witness_script"]]
        op_only.rehash()
        self.assert_mempool_reject(op_only, "operator-only sweep")

        # Positive control while operators live: the 10_000-sat vault
        # spends cooperatively (holder + 2-of-3 operators). This
        # proves the IF branch is real before the drill kills it.
        coop_tx = self.make_coop_tx(
            coop_vault, funding_txid, coop_vault["vout"], dest_script,
            holder_key, operator_keys, n_operator_sigs=2,
        )
        coop_txid = node.sendrawtransaction(coop_tx.serialize().hex())
        assert_equal(coop_txid, coop_tx.hash)
        self.mine(1, miner_addr)
        coop_height = node.getblockcount()
        assert node.gettxout(funding_txid, coop_vault["vout"]) is None, \
            "coop vault UTXO must be spent"
        self.assert_utxo(coop_txid, 0, coop_vault["denom"] - EXIT_FEE_SATS, dest_script)
        self.log.info(f"cooperative spend txid={coop_txid} height={coop_height}")

        # Rotation (while the system is alive): supersede the fourth
        # vault's state. The sender verifies the rotation outputs in
        # full against the named recipient before co-signing, then the
        # old vault is spent cooperatively into the rotated vault.
        rotated_vault = self.make_rotated_vault(rotation_vault, holder_b_pub)
        self.verify_rotation_outputs_mirror(
            rotation_vault, rotated_vault, holder_b_pub, rotated_vault["preimage_hash"]
        )
        # The mirror must also REFUSE a rotation naming the old holder /
        # old preimage (the F4 recipient-binding check at PR #416 head).
        try:
            self.verify_rotation_outputs_mirror(
                rotation_vault, rotated_vault, holder_pub, rotation_vault["preimage_hash"]
            )
            raise AssertionError("rotation to the old holder must be refused by the mirror")
        except AssertionError as e:
            if "must be refused" in str(e):
                raise
            self.log.info(f"rotation mirror refused old-holder recipient: {e}")
        rotation_tx = self.make_rotation_tx(
            rotation_vault, funding_txid, rotation_vault["vout"], rotated_vault,
            funding_txid, fee_pot_vout, fee_key, fee_script,
            holder_key, operator_keys,
        )
        rotation_txid = node.sendrawtransaction(rotation_tx.serialize().hex())
        assert_equal(rotation_txid, rotation_tx.hash)
        self.mine(1, miner_addr)
        rotation_height = node.getblockcount()
        assert node.gettxout(funding_txid, rotation_vault["vout"]) is None, \
            "superseded vault UTXO must be spent by the rotation"
        rotation_raw = node.getrawtransaction(rotation_txid, True)
        rotated_vault["vout"] = next(
            o["n"] for o in rotation_raw["vout"]
            if o["scriptPubKey"]["hex"] == rotated_vault["scriptpubkey"].hex()
        )
        self.assert_utxo(
            rotation_txid, rotated_vault["vout"],
            rotated_vault["denom"], rotated_vault["scriptpubkey"],
        )
        change_outs = [
            o for o in rotation_raw["vout"] if o["scriptPubKey"]["hex"] == fee_script.hex()
        ]
        assert_equal(len(change_outs), 1)
        self.assert_utxo(
            rotation_txid, change_outs[0]["n"], FEE_POT_SATS - ROTATION_FEE_SATS, fee_script
        )
        self.mine(ROTATION_CONFIRMATIONS - 1, miner_addr)
        assert_equal(
            node.getrawtransaction(rotation_txid, True)["confirmations"],
            ROTATION_CONFIRMATIONS,
        )
        self.log.info(
            f"ROTATION txid={rotation_txid} height={rotation_height} "
            f"old_outpoint={funding_txid}:{rotation_vault['vout']} "
            f"new_outpoint={rotation_txid}:{rotated_vault['vout']} "
            f"denom={rotated_vault['denom']} old_cltv={rotation_vault['cltv_height']} "
            f"new_cltv={rotated_vault['cltv_height']} "
            f"confirmations={ROTATION_CONFIRMATIONS} final=True"
        )

        # (b) Kill every operator-side process: stop the operator
        # node and delete the operator key material. From here the
        # cooperative branch cannot be satisfied by anyone.
        self.stop_node(1)
        del operator_keys
        self.log.info("operators killed: node1 stopped, operator keys deleted")

        # Advance past the CLTV maturity height (the real 26,208
        # block delay). One extra block so exit locktimes are final
        # for the next mined block.
        self.advance_to_height(cltv_height + 1, miner_addr)
        self.log.info(f"advanced to tip={node.getblockcount()} (cltv={cltv_height})")

        # Restart node0 so the supersession refusals below are issued by
        # a restarted node answering over RPC from its persisted chain
        # state, not by the process that mined the rotation.
        self.restart_node(0)
        node = self.nodes[0]
        assert_equal(node.getblockcount(), cltv_height + 1)
        assert node.gettxout(funding_txid, rotation_vault["vout"]) is None, \
            "restarted node must still show the superseded UTXO spent"
        self.assert_utxo(
            rotation_txid, rotated_vault["vout"],
            rotated_vault["denom"], rotated_vault["scriptpubkey"],
        )
        self.log.info(f"node0 restarted at tip={node.getblockcount()} for supersession checks")

        # Supersession (a): holder-only exit against the SUPERSEDED
        # state -- the old package (holder-A key, old preimage, old
        # witness script) spending the old outpoint, valid in every way
        # except that rotation consumed its backing. The node must
        # refuse it; both RPC surfaces are recorded.
        stale_exit = self.make_exit_tx(
            rotation_vault, funding_txid, rotation_vault["vout"],
            dest_script, anchor_script, holder_key,
        )
        stale_reason = self.assert_mempool_reject(stale_exit, "stale exit against superseded vault")
        try:
            node.sendrawtransaction(stale_exit.serialize().hex())
            raise AssertionError("stale exit must be refused by sendrawtransaction")
        except JSONRPCException as e:
            self.log.info(
                f"SUPERSEDED EXIT REFUSED sendrawtransaction code={e.error.get('code')} "
                f"message={e.error.get('message')!r} testmempoolaccept_reason={stale_reason!r} "
                f"stale_txid={stale_exit.hash}"
            )
            assert "missingorspent" in str(e.error.get("message", "")) or \
                "Missing inputs" in str(e.error.get("message", "")), e.error

        # Supersession (b): previous-holder material against the
        # ROTATED vault (redteam supersession_previous_holder_...).
        # b1: old witness script presented for the new outpoint --
        # the P2WSH program itself refuses (hash mismatch).
        forged_script_exit = self.make_exit_tx(
            rotation_vault, rotation_txid, rotated_vault["vout"],
            dest_script, anchor_script, holder_key,
        )
        self.assert_mempool_reject(
            forged_script_exit, "old witness script against rotated vault"
        )
        # b2: correct rotated script, but signed by holder-A with
        # holder-A's preimage -- the rotated hashlock refuses.
        prev_holder_exit = self.make_exit_tx(
            rotated_vault, rotation_txid, rotated_vault["vout"],
            dest_script, anchor_script, holder_key,
            preimage=rotation_vault["preimage"],
        )
        self.assert_mempool_reject(
            prev_holder_exit, "previous-holder material against rotated vault"
        )
        # Neither attempt consumed the current backing.
        self.assert_utxo(
            rotation_txid, rotated_vault["vout"],
            rotated_vault["denom"], rotated_vault["scriptpubkey"],
        )

        # Exit against the CURRENT state: holder-B alone, new preimage,
        # new nullifier -- must succeed for the exact amount.
        current_exit = self.make_exit_tx(
            rotated_vault, rotation_txid, rotated_vault["vout"],
            dest_script, anchor_script, holder_b_key,
        )
        current_exit_txid = node.sendrawtransaction(current_exit.serialize().hex())
        assert_equal(current_exit_txid, current_exit.hash)
        self.mine(1, miner_addr)
        current_exit_height = node.getblockcount()
        current_payout = rotated_vault["denom"] - EXIT_FEE_SATS - CPFP_ANCHOR_SATS
        assert node.gettxout(rotation_txid, rotated_vault["vout"]) is None, \
            "rotated vault UTXO must be spent by the current-state exit"
        self.assert_utxo(current_exit_txid, 0, current_payout, dest_script)
        self.assert_utxo(current_exit_txid, 2, CPFP_ANCHOR_SATS, anchor_script)
        current_opreturn = node.getrawtransaction(current_exit_txid, True)["vout"][1][
            "scriptPubKey"]["hex"]
        assert_equal(
            current_opreturn, "6a24" + EXIT_MARKER.hex() + rotated_vault["nullifier"].hex()
        )
        self.log.info(
            f"CURRENT-STATE EXIT denom={rotated_vault['denom']} txid={current_exit_txid} "
            f"height={current_exit_height} payout_sats={current_payout} "
            f"fee_sats={EXIT_FEE_SATS} anchor_sats={CPFP_ANCHOR_SATS}"
        )

        # Step 6: a second exit of the same (rotated) position must be
        # refused. Two forms: replaying the confirmed exit byte-for-byte,
        # and a freshly built holder-B exit spending the same outpoint.
        # Both name an input the confirmed exit already spent, so the
        # node must refuse them and the payout above must stay intact.
        second_reason = self.assert_mempool_reject(
            current_exit, "replayed current-state (rotated) exit"
        )
        # Distinct from the confirmed exit (payout/anchor destinations
        # swapped): signing is RFC6979-deterministic, so rebuilding the
        # identical exit would only reproduce the same txid.
        second_exit = self.make_exit_tx(
            rotated_vault, rotation_txid, rotated_vault["vout"],
            anchor_script, dest_script, holder_b_key,
        )
        assert second_exit.hash != current_exit.hash
        second_fresh_reason = self.assert_mempool_reject(
            second_exit, "second fresh exit of the rotated position"
        )
        try:
            node.sendrawtransaction(second_exit.serialize().hex())
            raise AssertionError("second exit must be refused by sendrawtransaction")
        except JSONRPCException as e:
            self.log.info(
                f"SECOND EXIT REFUSED sendrawtransaction code={e.error.get('code')} "
                f"message={e.error.get('message')!r} "
                f"replay_reason={second_reason!r} fresh_reason={second_fresh_reason!r} "
                f"second_txid={second_exit.hash}"
            )
            msg = str(e.error.get("message", ""))
            assert "missingorspent" in msg or "Missing inputs" in msg or \
                "already in block chain" in msg, e.error
        self.assert_utxo(current_exit_txid, 0, current_payout, dest_script)
        self.assert_utxo(current_exit_txid, 2, CPFP_ANCHOR_SATS, anchor_script)

        results = []
        for offset, vault in enumerate(exit_vaults):
            vout = vault["vout"]

            # Negative (first exit only): wrong preimage must fail
            # the SHA256 EQUALVERIFY in the ELSE branch.
            if offset == 0:
                bad_exit = self.make_exit_tx(
                    vault, funding_txid, vout, dest_script, anchor_script,
                    holder_key, preimage=b"\x00" * 32,
                )
                self.assert_mempool_reject(bad_exit, "exit with wrong preimage")

            # (c) Holder-only exit: signed with the holder key alone,
            # broadcast through node0, mined by node0. No operator
            # key, signature, or process participates.
            exit_tx = self.make_exit_tx(
                vault, funding_txid, vout, dest_script, anchor_script, holder_key
            )
            exit_txid = node.sendrawtransaction(exit_tx.serialize().hex())
            assert_equal(exit_txid, exit_tx.hash)
            self.mine(1, miner_addr)
            exit_height = node.getblockcount()

            # (d) Exact balance assertions at the holder destination.
            expected_payout = vault["denom"] - EXIT_FEE_SATS - CPFP_ANCHOR_SATS
            assert node.gettxout(funding_txid, vout) is None, "vault UTXO must be spent"
            self.assert_utxo(exit_txid, 0, expected_payout, dest_script)
            self.assert_utxo(exit_txid, 2, CPFP_ANCHOR_SATS, anchor_script)
            opreturn_hex = node.getrawtransaction(exit_txid, True)["vout"][1][
                "scriptPubKey"]["hex"]
            assert_equal(
                opreturn_hex, "6a24" + EXIT_MARKER.hex() + vault["nullifier"].hex()
            )
            # Replaying the confirmed exit must be refused (spent input).
            self.assert_mempool_reject(exit_tx, "replayed confirmed exit")
            results.append((vault["denom"], exit_txid, exit_height, expected_payout))
            self.log.info(
                f"FORCE-EXIT denom={vault['denom']} txid={exit_txid} "
                f"height={exit_height} payout_sats={expected_payout} "
                f"fee_sats={EXIT_FEE_SATS} anchor_sats={CPFP_ANCHOR_SATS}"
            )

        # Final summary for the drill report (also in the test log).
        summary = "; ".join(
            f"denom={d} exit_txid={t} mined_height={h} payout_sats={p}"
            for d, t, h, p in results
        )
        self.log.info(
            f"DEATH DRILL COMPLETE funding_txid={funding_txid} "
            f"funding_height={funding_height} cltv_height={cltv_height} | {summary} | "
            f"rotation_txid={rotation_txid} rotation_height={rotation_height} "
            f"rotated_cltv={rotated_vault['cltv_height']} "
            f"current_exit_txid={current_exit_txid} "
            f"current_exit_height={current_exit_height} "
            f"current_payout_sats={current_payout}"
        )


if __name__ == "__main__":
    OmniForceExitDrillTest().main()
