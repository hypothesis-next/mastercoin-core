"""End-to-end tests for Milestone 8:
- Pure-Python RFC 8032 Ed25519 group laws & point encoding
- Cross-Curve DLEQ proof (secp256k1 <-> Ed25519, zero modular-wrap) & tamper rejection
- secp256k1 Schnorr Adaptor Signatures (pre-sign, pre-verify, complete, extract)
- Trustless XMR (L1) <-> Mastercoin L2 Atomic Swap (claim into Hybrid PQ note + timeout refund)
"""

from __future__ import annotations

import hashlib
import os
import struct
import unittest
from unittest import mock

from . import crypto, pq_kem
from .v2 import HybridShieldedAddress, try_decrypt_envelope_pq
from .wallet import ShieldedWallet
from .xmr_swap import (
    ED_G,
    ED_IDENTITY,
    ED_L,
    ED_P,
    CrossCurveDLEQProof,
    SwapAlreadySettledError,
    XMRMastercoinSwapEngine,
    XMRSwapSpec,
    adaptor_complete,
    adaptor_extract,
    adaptor_pre_sign,
    adaptor_pre_verify,
    ed_add,
    ed_bytes_to_point,
    ed_equal,
    ed_mul_g,
    ed_point_to_bytes,
    ed_scalar_mul,
    enforce_test_only_environment,
    generate_adaptor_secret,
    prove_cross_curve_dleq,
    verify_completed_adaptor_sig,
    verify_cross_curve_dleq,
)


def _make_pq_wallet(name: str, seed: bytes):
    w = ShieldedWallet(name, seed)
    pq_sk = pq_kem.derive_hybrid_pq_keypair(seed)
    pq_addr = HybridShieldedAddress(spend_pk=w.address.spend_pk, pq_view_pk=pq_sk.public_key())
    return w, pq_sk, pq_addr


class TestMilestone8XMRAdaptorSwap(unittest.TestCase):
    def test_ed25519_group_laws_and_cross_curve_dleq(self) -> None:
        p1 = ed_mul_g(123456)
        p2 = ed_mul_g(789012)
        p_sum = ed_mul_g(123456 + 789012)
        self.assertTrue(ed_equal(ed_add(p1, p2), p_sum))
        enc = ed_point_to_bytes(p_sum)
        self.assertEqual(len(enc), 32)
        self.assertTrue(ed_equal(ed_bytes_to_point(enc), p_sum))

        # Valid Cross-Curve DLEQ (secp256k1 <-> Ed25519)
        t, _, _ = generate_adaptor_secret()
        t_secp, t_ed, proof = prove_cross_curve_dleq(t, context=b"swap-ctx-1")
        self.assertTrue(verify_cross_curve_dleq(t_secp, t_ed, proof, context=b"swap-ctx-1"))

        # Wrong context must fail
        self.assertFalse(verify_cross_curve_dleq(t_secp, t_ed, proof, context=b"wrong-ctx"))

        # Mismatched Ed25519 point (different secret t2) must fail
        _, _, t_ed_other = generate_adaptor_secret()
        self.assertFalse(verify_cross_curve_dleq(t_secp, t_ed_other, proof, context=b"swap-ctx-1"))

    def test_xmr_to_mastercoin_l2_adaptor_swap_and_timeout_refund(self) -> None:
        maker, maker_pq_sk, maker_addr = _make_pq_wallet("Maker-L2", b"m8-xmr-maker")
        taker, taker_pq_sk, taker_addr = _make_pq_wallet("Taker-XMR", b"m8-xmr-taker")

        engine = XMRMastercoinSwapEngine(initial_epoch=50)
        swap_id = hashlib.sha256(b"xmr-usdt-swap-001").digest()

        # 1. Generate cross-curve adaptor secret t and DLEQ proof (T_secp <-> T_ed)
        t, _, _ = generate_adaptor_secret()
        t_secp, t_ed, dleq = prove_cross_curve_dleq(t, context=swap_id)

        spec = XMRSwapSpec(
            swap_id=swap_id,
            l2_asset_id=31,                  # USDT on Mastercoin L2
            l2_amount=500_000_000_000,       # 5,000.00000000 USDT
            xmr_piconeros=25_000_000_000_000, # 25.0 XMR on Monero L1
            t_secp_bytes=t_secp,
            t_ed_bytes=t_ed,
            maker_pk=maker.address.spend_pk,
            taker_address=taker_addr,
            maker_refund_address=maker_addr,
            refund_epoch=60,
        )

        # 2. Maker creates secp256k1 adaptor pre-signature and locks L2 escrow
        pre_sig = adaptor_pre_sign(maker.spend_sk, t_secp, spec.claim_message())
        self.assertTrue(adaptor_pre_verify(maker.address.spend_pk, t_secp, spec.claim_message(), pre_sig))
        engine.lock_l2_escrow(spec, dleq, pre_sig)

        # 3. Maker claims XMR on Monero L1 (revealing t); Taker completes adaptor signature
        #    and atomically claims a fresh Blinded + 1,229B Hybrid PQ note on Mastercoin L2!
        completed_sig = adaptor_complete(pre_sig, t, t_secp)
        self.assertTrue(verify_completed_adaptor_sig(maker.address.spend_pk, spec.claim_message(), completed_sig))
        self.assertEqual(
            adaptor_extract(pre_sig, completed_sig, maker.address.spend_pk, spec.claim_message(), t_secp, t_ed),
            t,
        )

        t_extracted, claim_note = engine.claim_l2_with_adaptor(swap_id, completed_sig)
        self.assertEqual(t_extracted, t)
        dec_taker = try_decrypt_envelope_pq(
            taker_pq_sk,
            taker.spend_pk_pt,
            crypto.bytes_to_point(claim_note.commitment),
            crypto.bytes_to_point(claim_note.note_pk),
            claim_note.envelope,
        )
        assert dec_taker
        self.assertEqual((dec_taker[0], dec_taker[1], dec_taker[3]), (500_000_000_000, 31, b"xmr-swap:claim"))

        # Double-claim must fail
        with self.assertRaises(ValueError):
            engine.claim_l2_with_adaptor(swap_id, completed_sig)

        # 4. Timeout refund scenario when counterparty never locks XMR
        swap_id_to = hashlib.sha256(b"xmr-usdt-swap-timeout").digest()
        t2, _, _ = generate_adaptor_secret()
        t2_secp, t2_ed, dleq2 = prove_cross_curve_dleq(t2, context=swap_id_to)
        spec_to = XMRSwapSpec(
            swap_id=swap_id_to,
            l2_asset_id=1,                    # OMNI
            l2_amount=10_000_000_000,         # 100 OMNI
            xmr_piconeros=5_000_000_000_000,  # 5 XMR
            t_secp_bytes=t2_secp,
            t_ed_bytes=t2_ed,
            maker_pk=maker.address.spend_pk,
            taker_address=taker_addr,
            maker_refund_address=maker_addr,
            refund_epoch=65,
        )
        pre_sig2 = adaptor_pre_sign(maker.spend_sk, t2_secp, spec_to.claim_message())
        engine.lock_l2_escrow(spec_to, dleq2, pre_sig2)

        ref_ctx = spec_to.refund_message()
        ref_sig = crypto.prove_schnorr(maker.spend_sk, ref_ctx)

        # Premature refund at epoch 50 must fail
        with self.assertRaises(PermissionError):
            engine.refund_maker_after_timeout(swap_id_to, ref_sig)

        # Refund at epoch 65 succeeds into a fresh Hybrid PQ note for Maker
        engine.advance_epoch(15)  # epoch = 65
        ref_note = engine.refund_maker_after_timeout(swap_id_to, ref_sig)
        dec_ref = try_decrypt_envelope_pq(
            maker_pq_sk,
            maker.spend_pk_pt,
            crypto.bytes_to_point(ref_note.commitment),
            crypto.bytes_to_point(ref_note.note_pk),
            ref_note.envelope,
        )
        assert dec_ref
        self.assertEqual((dec_ref[0], dec_ref[1], dec_ref[3]), (10_000_000_000, 1, b"xmr-swap:refund"))


def _rfc8032_expand_secret(secret: bytes) -> int:
    """RFC 8032 section 5.1.5: SHA-512 the seed, clamp the first half."""
    h = hashlib.sha512(secret).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a


# RFC 8032 section 7.1 test vectors (Ed25519): (name, secret, public, message, signature)
_RFC8032_VECTORS = [
    (
        "TEST 1",
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "TEST 2",
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        "TEST 3",
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
        "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
    (
        "TEST SHA(abc)",
        "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
        "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
        "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b589"
        "09351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704",
    ),
]


class TestRFC8032KnownAnswers(unittest.TestCase):
    """Ed25519 arithmetic vs the RFC 8032 section 7.1 test vectors.

    xmr_swap.py implements point arithmetic only (no EdDSA sign/verify), so
    each vector is checked two ways with the module's own arithmetic:
    (a) key derivation — the clamped expanded secret times the basepoint
        must equal the vector public key;
    (b) the RFC verification equation [S]B = R + [H(R || A || M)]A must
        hold for the vector signature, with S < L.
    """

    def test_basepoint_and_identity_encodings(self) -> None:
        # RFC 8032 section 5.1: basepoint compressed encoding starts 0x58, rest 0x66.
        self.assertEqual(
            ed_point_to_bytes(ED_G).hex(),
            "5866666666666666666666666666666666666666666666666666666666666666",
        )
        self.assertEqual(ed_point_to_bytes(ED_IDENTITY), b"\x01" + b"\x00" * 31)
        self.assertTrue(ed_equal(ed_mul_g(ED_L), ED_IDENTITY))
        self.assertTrue(ed_equal(ed_mul_g(0), ED_IDENTITY))

    def test_rfc8032_key_derivation_vectors(self) -> None:
        for name, secret, public, _msg, _sig in _RFC8032_VECTORS:
            with self.subTest(vector=name):
                a = _rfc8032_expand_secret(bytes.fromhex(secret))
                self.assertEqual(ed_point_to_bytes(ed_mul_g(a)).hex(), public)

    def test_rfc8032_signature_equation_vectors(self) -> None:
        for name, _secret, public, message, signature in _RFC8032_VECTORS:
            with self.subTest(vector=name):
                pk = bytes.fromhex(public)
                msg = bytes.fromhex(message)
                sig = bytes.fromhex(signature)
                r_enc, s = sig[:32], int.from_bytes(sig[32:], "little")
                self.assertLess(s, ED_L)
                k = int.from_bytes(hashlib.sha512(r_enc + pk + msg).digest(), "little")
                lhs = ed_scalar_mul(s)
                rhs = ed_add(ed_bytes_to_point(r_enc), ed_scalar_mul(k, ed_bytes_to_point(pk)))
                self.assertTrue(ed_equal(lhs, rhs))


class TestEd25519EncodingEdges(unittest.TestCase):
    def test_identity_and_small_order_encodings_rejected(self) -> None:
        # M8 audit F3: the identity (order 1), the order-2 point (y = p-1)
        # and the order-4 points (y = 0, either sign) all decoded before
        # the fix; decoding must now reject every small-order encoding.
        small_order = [
            (1).to_bytes(32, "little"),               # identity, order 1
            (ED_P - 1).to_bytes(32, "little"),        # y = -1, x = 0, order 2
            (0).to_bytes(32, "little"),               # y = 0, sign 0, order 4
            (1 << 255).to_bytes(32, "little"),        # y = 0, sign 1, order 4
        ]
        for enc in small_order:
            with self.subTest(enc=enc.hex()[:16]):
                with self.assertRaises(ValueError):
                    ed_bytes_to_point(enc)

    def test_rejects_wrong_length(self) -> None:
        with self.assertRaises(ValueError):
            ed_bytes_to_point(b"\x00" * 31)
        with self.assertRaises(ValueError):
            ed_bytes_to_point(b"\x00" * 33)

    def test_rejects_non_canonical_and_invalid_encodings(self) -> None:
        # 0xff * 32 masks to y = 2**255 - 1 >= p: not a field element.
        with self.assertRaises(ValueError):
            ed_bytes_to_point(b"\xff" * 32)

    def test_scalar_reduction_semantics(self) -> None:
        # The Ed layer reduces scalars mod L rather than rejecting them
        # (audit finding F12); the DLEQ prover is the layer that range-checks.
        self.assertTrue(ed_equal(ed_mul_g(ED_L + 1), ED_G))
        self.assertTrue(ed_equal(ed_scalar_mul(ED_L + 12345), ed_mul_g(12345)))

    def test_ed_mul_g_high_bit_scalars_do_not_crash(self) -> None:
        # Regression for audit finding F1: scalars whose reduction mod L has
        # bit 252 set (k in [2**252, L)) used to raise IndexError because the
        # precomputed table had only 252 entries.
        for k in (1 << 252, ED_L - 1, ED_L - 2):
            with self.subTest(k_bits=k.bit_length()):
                self.assertTrue(ed_equal(ed_mul_g(k), ed_scalar_mul(k)))


class TestCrossCurveDLEQNegative(unittest.TestCase):
    ROUNDS = 128  # fixed 128-round soundness (Issue #96)

    def _proof(self, t: int, context: bytes = b"neg-ctx"):
        return prove_cross_curve_dleq(t, context=context, rounds=self.ROUNDS)

    def test_mismatched_secrets_rejected(self) -> None:
        t1, _, _ = generate_adaptor_secret()
        _t2, t2_secp, t2_ed = generate_adaptor_secret()
        t1_secp, t1_ed, proof = self._proof(t1)
        # Proof made for t1 must not verify against t2's points on either curve.
        self.assertFalse(verify_cross_curve_dleq(t2_secp, t1_ed, proof, context=b"neg-ctx"))
        self.assertFalse(verify_cross_curve_dleq(t1_secp, t2_ed, proof, context=b"neg-ctx"))

    def test_tampered_response_rejected(self) -> None:
        t, _, _ = generate_adaptor_secret()
        t_secp, t_ed, proof = self._proof(t)
        bad = CrossCurveDLEQProof(
            rounds=proof.rounds,
            r_secp=proof.r_secp,
            r_ed=proof.r_ed,
            responses=[proof.responses[0] + 1] + list(proof.responses[1:]),
        )
        self.assertFalse(verify_cross_curve_dleq(t_secp, t_ed, bad, context=b"neg-ctx"))

    def test_tampered_commitment_rejected(self) -> None:
        t, _, _ = generate_adaptor_secret()
        t_secp, t_ed, proof = self._proof(t)
        flipped = bytes([proof.r_secp[0][0] ^ 1]) + proof.r_secp[0][1:]
        bad = CrossCurveDLEQProof(
            rounds=proof.rounds,
            r_secp=[flipped] + list(proof.r_secp[1:]),
            r_ed=proof.r_ed,
            responses=proof.responses,
        )
        self.assertFalse(verify_cross_curve_dleq(t_secp, t_ed, bad, context=b"neg-ctx"))

    def test_replay_against_different_context_rejected(self) -> None:
        # The implementation DOES bind the caller-supplied context into the
        # Fiat-Shamir challenge, so a proof replayed under another swap
        # context must fail (the engine passes swap_id as the context).
        t, _, _ = generate_adaptor_secret()
        t_secp, t_ed, proof = self._proof(t, context=b"swap-A")
        self.assertTrue(verify_cross_curve_dleq(t_secp, t_ed, proof, context=b"swap-A"))
        self.assertFalse(verify_cross_curve_dleq(t_secp, t_ed, proof, context=b"swap-B"))
        self.assertFalse(verify_cross_curve_dleq(t_secp, t_ed, proof, context=b""))

    def test_round_floor_and_response_range_enforced(self) -> None:
        t, _, _ = generate_adaptor_secret()
        t_secp, t_ed, proof = self._proof(t)
        low = CrossCurveDLEQProof(
            rounds=16,
            r_secp=proof.r_secp[:16],
            r_ed=proof.r_ed[:16],
            responses=proof.responses[:16],
        )
        self.assertFalse(verify_cross_curve_dleq(t_secp, t_ed, low, context=b"neg-ctx"))
        oor = CrossCurveDLEQProof(
            rounds=proof.rounds,
            r_secp=proof.r_secp,
            r_ed=proof.r_ed,
            responses=[(1 << 251) + 5] + list(proof.responses[1:]),
        )
        self.assertFalse(verify_cross_curve_dleq(t_secp, t_ed, oor, context=b"neg-ctx"))

    def test_garbage_points_return_false_not_crash(self) -> None:
        t, _, _ = generate_adaptor_secret()
        t_secp, t_ed, proof = self._proof(t)
        self.assertFalse(verify_cross_curve_dleq(b"\xff" * 33, t_ed, proof, context=b"neg-ctx"))
        self.assertFalse(verify_cross_curve_dleq(t_secp, b"\xff" * 32, proof, context=b"neg-ctx"))

    def test_prove_rejects_out_of_range_secret(self) -> None:
        for bad_t in (0, -1, 1 << 192):
            with self.subTest(bad_t=bad_t):
                with self.assertRaises(ValueError):
                    prove_cross_curve_dleq(bad_t, context=b"neg-ctx", rounds=self.ROUNDS)


class TestAdaptorSignatureNegative(unittest.TestCase):
    def setUp(self) -> None:
        self.sk = 98765432109876543210987654321
        self.pk = crypto.point_to_bytes(crypto.mul_G(self.sk))
        self.msg = b"adaptor-negative-msg"
        self.t, self.t_secp, _ = generate_adaptor_secret()
        self.pre_sig = adaptor_pre_sign(self.sk, self.t_secp, self.msg)

    def test_extract_with_tampered_signature_does_not_yield_secret(self) -> None:
        completed = adaptor_complete(self.pre_sig, self.t, self.t_secp)
        tampered = crypto.SchnorrProof(
            r_point=completed.r_point, s=(completed.s + 1) % crypto.N
        )
        # The completed-signature verifier rejects the tampered signature...
        self.assertFalse(verify_completed_adaptor_sig(self.pk, self.msg, tampered))
        # ...and since the F2 fix, adaptor_extract validates internally and
        # raises instead of returning a (wrong) scalar.
        t_ed = ed_point_to_bytes(ed_mul_g(self.t))
        with self.assertRaises(ValueError):
            adaptor_extract(self.pre_sig, tampered, self.pk, self.msg, self.t_secp, t_ed)

    def test_complete_with_wrong_secret_fails_verification(self) -> None:
        # Since the F6 fix, completing with a secret that does not match
        # the committed adaptor point is an error at completion time.
        with self.assertRaises(ValueError):
            adaptor_complete(self.pre_sig, self.t + 1, self.t_secp)

    def test_pre_verify_binds_message_and_adaptor_point(self) -> None:
        self.assertTrue(adaptor_pre_verify(self.pk, self.t_secp, self.msg, self.pre_sig))
        self.assertFalse(adaptor_pre_verify(self.pk, self.t_secp, b"other-msg", self.pre_sig))
        _t2, t2_secp, _ = generate_adaptor_secret()
        self.assertFalse(adaptor_pre_verify(self.pk, t2_secp, self.msg, self.pre_sig))

    def test_garbage_points_return_false_not_crash(self) -> None:
        self.assertFalse(adaptor_pre_verify(self.pk, b"\xff" * 33, self.msg, self.pre_sig))
        bad_sig = crypto.SchnorrProof(r_point=b"\xff" * 33, s=5)
        self.assertFalse(verify_completed_adaptor_sig(self.pk, self.msg, bad_sig))


class TestM8AuditFixes0524(unittest.TestCase):
    """Fail-before / pass-after tests for the M8 audit fixes (job 0524).

    Every test in this class fails against the base branch
    muse/20261211-1757-m8-security-audit and passes with the fixes,
    except the F9 exclusivity tests, whose SwapAlreadySettledError type
    is the new part (the base raised a plain ValueError).
    """

    ROUNDS = 128

    def setUp(self) -> None:
        self.sk = 123456789012345678901234567890
        self.pk = crypto.point_to_bytes(crypto.mul_G(self.sk))
        self.msg = b"audit-fixes-msg"
        self.t, self.t_secp, self.t_ed = generate_adaptor_secret()
        self.pre_sig = adaptor_pre_sign(self.sk, self.t_secp, self.msg)

    # F2 — adaptor_extract validates internally
    def test_f2_extract_rejects_wrong_points_and_bad_sig(self) -> None:
        completed = adaptor_complete(self.pre_sig, self.t, self.t_secp)
        self.assertEqual(
            adaptor_extract(self.pre_sig, completed, self.pk, self.msg, self.t_secp, self.t_ed),
            self.t,
        )
        _t2, t2_secp, t2_ed = generate_adaptor_secret()
        with self.assertRaises(ValueError):
            adaptor_extract(self.pre_sig, completed, self.pk, self.msg, t2_secp, self.t_ed)
        with self.assertRaises(ValueError):
            adaptor_extract(self.pre_sig, completed, self.pk, self.msg, self.t_secp, t2_ed)
        with self.assertRaises(ValueError):
            adaptor_extract(self.pre_sig, completed, self.pk, b"other-msg", self.t_secp, self.t_ed)
        tampered = crypto.SchnorrProof(r_point=completed.r_point, s=(completed.s + 1) % crypto.N)
        with self.assertRaises(ValueError):
            adaptor_extract(self.pre_sig, tampered, self.pk, self.msg, self.t_secp, self.t_ed)

    # F3 — small-order decode rejection also protects DLEQ verification
    def test_f3_dleq_rejects_small_order_t_ed(self) -> None:
        t_secp, t_ed, proof = prove_cross_curve_dleq(self.t, context=b"f3-ctx", rounds=self.ROUNDS)
        identity_enc = (1).to_bytes(32, "little")
        self.assertFalse(verify_cross_curve_dleq(t_secp, identity_enc, proof, context=b"f3-ctx"))
        self.assertTrue(verify_cross_curve_dleq(t_secp, t_ed, proof, context=b"f3-ctx"))

    # F4 — Fiat-Shamir transcript is length-prefixed with a v2 domain
    def test_f4_challenge_bits_match_length_prefixed_v2(self) -> None:
        _ts, _te, proof = prove_cross_curve_dleq(self.t, context=b"f4-ctx", rounds=self.ROUNDS)
        t_secp = crypto.point_to_bytes(crypto.mul_G(self.t))
        t_ed = ed_point_to_bytes(ed_mul_g(self.t))
        # Independent recomputation of the v2 length-prefixed transcript.
        h = hashlib.sha256()
        for field in [b"Mastercoin:CrossCurveDLEQ:v2", b"f4-ctx", t_secp, t_ed] + [
            x for pair in zip(proof.r_secp, proof.r_ed) for x in pair
        ]:
            h.update(struct.pack(">Q", len(field)))
            h.update(field)
        stream = hashlib.shake_256(h.digest()).digest((proof.rounds + 7) // 8)
        expected = [(stream[i >> 3] >> (i & 7)) & 1 for i in range(proof.rounds)]
        self.assertEqual(proof.challenge_bits(t_secp, t_ed, b"f4-ctx"), expected)
        # And the legacy v1 raw-concatenation transcript gives different bits.
        h1 = hashlib.sha256()
        h1.update(b"Mastercoin:CrossCurveDLEQ:v1")
        h1.update(b"f4-ctx")
        h1.update(t_secp)
        h1.update(t_ed)
        for rs, re in zip(proof.r_secp, proof.r_ed):
            h1.update(rs)
            h1.update(re)
        stream1 = hashlib.shake_256(h1.digest()).digest((proof.rounds + 7) // 8)
        legacy = [(stream1[i >> 3] >> (i & 7)) & 1 for i in range(proof.rounds)]
        self.assertNotEqual(proof.challenge_bits(t_secp, t_ed, b"f4-ctx"), legacy)

    # F5 — context is mandatory
    def test_f5_context_mandatory(self) -> None:
        with self.assertRaises(ValueError):
            prove_cross_curve_dleq(self.t, context=b"", rounds=self.ROUNDS)
        with self.assertRaises(TypeError):
            prove_cross_curve_dleq(self.t, rounds=self.ROUNDS)  # type: ignore[call-arg]
        t_secp, t_ed, proof = prove_cross_curve_dleq(self.t, context=b"f5-ctx", rounds=self.ROUNDS)
        self.assertFalse(verify_cross_curve_dleq(t_secp, t_ed, proof, context=b""))

    # F6 — adaptor_complete validates t
    def test_f6_complete_validates_t(self) -> None:
        for bad_t in (0, -1, crypto.N, crypto.N + 5):
            with self.subTest(bad_t=bad_t):
                with self.assertRaises(ValueError):
                    adaptor_complete(self.pre_sig, bad_t, self.t_secp)

    # F7 — hedged nonces: same adaptor, different randomness, both valid
    def test_f7_hedged_nonce_completions_differ_and_verify(self) -> None:
        pre_a = adaptor_pre_sign(self.sk, self.t_secp, self.msg)
        pre_b = adaptor_pre_sign(self.sk, self.t_secp, self.msg)
        self.assertNotEqual(pre_a.r_point, pre_b.r_point)
        comp_a = adaptor_complete(pre_a, self.t, self.t_secp)
        comp_b = adaptor_complete(pre_b, self.t, self.t_secp)
        self.assertNotEqual(comp_a.r_point, comp_b.r_point)
        self.assertTrue(verify_completed_adaptor_sig(self.pk, self.msg, comp_a))
        self.assertTrue(verify_completed_adaptor_sig(self.pk, self.msg, comp_b))
        with self.assertRaises(ValueError):
            adaptor_pre_sign(0, self.t_secp, self.msg)
        with self.assertRaises(ValueError):
            adaptor_pre_sign(crypto.N, self.t_secp, self.msg)

    def _engine_with_locked_swap(self, refund_epoch: int = 60, current_epoch: int = 50):
        maker, _msk, maker_addr = _make_pq_wallet("Maker-F", b"m8-fixes-maker")
        taker, _tsk, taker_addr = _make_pq_wallet("Taker-F", b"m8-fixes-taker")
        engine = XMRMastercoinSwapEngine(initial_epoch=current_epoch)
        swap_id = hashlib.sha256(b"audit-fixes-swap").digest()
        t, _t_secp0, _t_ed0 = generate_adaptor_secret()
        t_secp2, t_ed2, dleq = prove_cross_curve_dleq(t, context=swap_id)
        spec = XMRSwapSpec(
            swap_id=swap_id,
            l2_asset_id=31,
            l2_amount=1_000_000,
            xmr_piconeros=1_000_000_000,
            t_secp_bytes=t_secp2,
            t_ed_bytes=t_ed2,
            maker_pk=maker.address.spend_pk,
            taker_address=taker_addr,
            maker_refund_address=maker_addr,
            refund_epoch=refund_epoch,
        )
        pre_sig = adaptor_pre_sign(maker.spend_sk, t_secp2, spec.claim_message())
        return engine, maker, spec, dleq, pre_sig, t

    # F8 — lock rejects refund_epoch <= current_epoch
    def test_f8_lock_rejects_expired_refund_epoch(self) -> None:
        for bad_epoch in (50, 49):
            engine, _m, spec, dleq, pre_sig, _t = self._engine_with_locked_swap(
                refund_epoch=bad_epoch, current_epoch=50
            )
            with self.subTest(bad_epoch=bad_epoch):
                with self.assertRaises(ValueError):
                    engine.lock_l2_escrow(spec, dleq, pre_sig)
        engine, _m, spec, dleq, pre_sig, _t = self._engine_with_locked_swap(
            refund_epoch=51, current_epoch=50
        )
        engine.lock_l2_escrow(spec, dleq, pre_sig)  # future epoch locks fine

    # F9 — claim/refund exclusivity, both orders
    def test_f9_settle_by_claim_then_refund_attempt_errors(self) -> None:
        engine, maker, spec, dleq, pre_sig, t = self._engine_with_locked_swap()
        engine.lock_l2_escrow(spec, dleq, pre_sig)
        completed = adaptor_complete(pre_sig, t, spec.t_secp_bytes)
        engine.claim_l2_with_adaptor(spec.swap_id, completed)
        ref_ctx = spec.refund_message()
        ref_sig = crypto.prove_schnorr(maker.spend_sk, ref_ctx)
        engine.advance_epoch(10)
        with self.assertRaises(SwapAlreadySettledError):
            engine.refund_maker_after_timeout(spec.swap_id, ref_sig)

    def test_f9_settle_by_refund_then_claim_attempt_errors(self) -> None:
        engine, maker, spec, dleq, pre_sig, t = self._engine_with_locked_swap()
        engine.lock_l2_escrow(spec, dleq, pre_sig)
        ref_ctx = spec.refund_message()
        ref_sig = crypto.prove_schnorr(maker.spend_sk, ref_ctx)
        engine.advance_epoch(10)
        engine.refund_maker_after_timeout(spec.swap_id, ref_sig)
        completed = adaptor_complete(pre_sig, t, spec.t_secp_bytes)
        with self.assertRaises(SwapAlreadySettledError):
            engine.claim_l2_with_adaptor(spec.swap_id, completed)

    # F11 — runtime guard refuses live/mainnet environments
    def test_f11_engine_refuses_live_environment(self) -> None:
        with mock.patch.dict(os.environ, {"MASTERCOIN_POC_ENV": "mainnet"}):
            with self.assertRaises(RuntimeError):
                XMRMastercoinSwapEngine()
            with self.assertRaises(RuntimeError):
                enforce_test_only_environment()
        with mock.patch.dict(os.environ, {"MASTERCOIN_ALLOW_LIVE_SECRETS": "1"}):
            with self.assertRaises(RuntimeError):
                XMRMastercoinSwapEngine()
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("MASTERCOIN_POC_ENV", None)
            os.environ.pop("MASTERCOIN_ALLOW_LIVE_SECRETS", None)
            XMRMastercoinSwapEngine()  # default test environment is fine


class TestIssue96SecurityFixes(unittest.TestCase):
    """Fail-before / pass-after regression tests for Issue #96 (PR #54 post-merge review)."""

    def setUp(self) -> None:
        self.sk = 11223344556677889900112233445566778899
        self.pk = crypto.point_to_bytes(crypto.mul_G(self.sk))
        self.msg = b"issue96-regression-msg"
        self.t, self.t_secp, self.t_ed = generate_adaptor_secret()

    def test_issue96_1_negative_delta_dleq_and_extraction(self) -> None:
        # Adversarial prover sets Delta = -1: T_secp = -G_secp, T_ed = -G_ed
        # and computes s_i = k_i - b_i * 1 with k_i in [1, 2^250).
        u = 1
        t_secp_neg = crypto.point_to_bytes(crypto.mul_G(crypto.N - u))
        t_ed_neg = ed_point_to_bytes(ed_mul_g(ED_L - u))
        ctx = b"issue96-neg-delta"
        rounds = 128
        nonces = [100 + i * 7919 for i in range(rounds)]
        r_secp = [crypto.point_to_bytes(crypto.mul_G(k)) for k in nonces]
        r_ed = [ed_point_to_bytes(ed_mul_g(k)) for k in nonces]
        shell = CrossCurveDLEQProof(rounds=rounds, r_secp=r_secp, r_ed=r_ed, responses=[])
        bits = shell.challenge_bits(t_secp_neg, t_ed_neg, ctx)
        responses = [nonces[i] if bits[i] == 0 else nonces[i] - u for i in range(rounds)]
        proof = CrossCurveDLEQProof(rounds=rounds, r_secp=r_secp, r_ed=r_ed, responses=responses)
        self.assertTrue(verify_cross_curve_dleq(t_secp_neg, t_ed_neg, proof, ctx))

        # Now pre-sign locked to T_secp = -G and complete with t_secp = N - 1.
        pre = adaptor_pre_sign(self.sk, t_secp_neg, self.msg)
        r_final = crypto.point_add(crypto.bytes_to_point(pre.r_point), crypto.bytes_to_point(t_secp_neg))
        completed = crypto.SchnorrProof(
            r_point=crypto.point_to_bytes(r_final),
            s=(pre.s_hat + (crypto.N - u)) % crypto.N,
        )
        self.assertTrue(verify_completed_adaptor_sig(self.pk, self.msg, completed))

        # Extraction MUST succeed and recover signed -u, giving exact Ed25519 scalar ED_L - u.
        delta = adaptor_extract(pre, completed, self.pk, self.msg, t_secp_neg, t_ed_neg)
        self.assertEqual(delta, -u)
        self.assertEqual(crypto.point_to_bytes(crypto.mul_G(delta)), t_secp_neg)
        self.assertEqual(ed_point_to_bytes(ed_mul_g(delta)), t_ed_neg)

    def test_issue96_2_fixed_rounds_rejects_prover_chosen(self) -> None:
        from . import xmr_swap as xm

        self.assertEqual(xm.DEFAULT_DLEQ_ROUNDS, 128)
        for bad_rounds in (32, 64, 127, 129, 256):
            with self.subTest(bad_rounds=bad_rounds):
                with self.assertRaises(ValueError):
                    prove_cross_curve_dleq(self.t, context=b"issue96-rounds", rounds=bad_rounds)

        # Even a manually constructed 32-round or 64-round proof must be rejected by verifier.
        t_secp, t_ed, proof128 = prove_cross_curve_dleq(self.t, context=b"issue96-rounds")
        self.assertEqual(proof128.rounds, 128)
        self.assertTrue(verify_cross_curve_dleq(t_secp, t_ed, proof128, context=b"issue96-rounds"))
        for bad_r in (32, 64):
            nonces = [1000 + i for i in range(bad_r)]
            rs = [crypto.point_to_bytes(crypto.mul_G(k)) for k in nonces]
            re = [ed_point_to_bytes(ed_mul_g(k)) for k in nonces]
            sh = CrossCurveDLEQProof(rounds=bad_r, r_secp=rs, r_ed=re, responses=[])
            bits = sh.challenge_bits(t_secp, t_ed, b"issue96-rounds")
            resp = [nonces[i] if bits[i] == 0 else nonces[i] + self.t for i in range(bad_r)]
            p_bad = CrossCurveDLEQProof(rounds=bad_r, r_secp=rs, r_ed=re, responses=resp)
            self.assertFalse(verify_cross_curve_dleq(t_secp, t_ed, p_bad, context=b"issue96-rounds"))

    def test_issue96_3_point_at_infinity_adaptor_and_schnorr_rejected(self) -> None:
        inf = b"\x00" * 33
        # Zero-lock pre-sign must raise ValueError.
        with self.assertRaises(ValueError):
            adaptor_pre_sign(self.sk, inf, self.msg)
        # All-zero universal completed adaptor signature forgery must return False.
        self.assertFalse(
            verify_completed_adaptor_sig(inf, self.msg, crypto.SchnorrProof(r_point=inf, s=0))
        )
        # Out-of-range s >= N must return False.
        pre = adaptor_pre_sign(self.sk, self.t_secp, self.msg)
        comp = adaptor_complete(pre, self.t, self.t_secp)
        self.assertFalse(
            verify_completed_adaptor_sig(
                self.pk, self.msg, crypto.SchnorrProof(r_point=comp.r_point, s=comp.s + crypto.N)
            )
        )
        # Infinity in pre-verify (pub, T, or R) must return False.
        self.assertFalse(adaptor_pre_verify(inf, self.t_secp, self.msg, pre))
        self.assertFalse(adaptor_pre_verify(self.pk, inf, self.msg, pre))
        self.assertFalse(
            adaptor_pre_verify(self.pk, self.t_secp, self.msg, type(pre)(r_point=inf, s_hat=0))
        )
        # crypto.verify_schnorr must reject pub = None (infinity).
        self.assertFalse(crypto.verify_schnorr(None, crypto.SchnorrProof(r_point=comp.r_point, s=0), self.msg))

    def test_issue96_4_binds_maker_refund_and_taker_pq_view_pk(self) -> None:
        maker, _msk, maker_addr = _make_pq_wallet("Maker-96", b"issue96-maker")
        taker, _tsk, taker_addr = _make_pq_wallet("Taker-96", b"issue96-taker")
        attacker, _ask, attacker_addr = _make_pq_wallet("Attacker-96", b"issue96-attacker")
        swap_id = hashlib.sha256(b"issue96-binding-swap").digest()

        spec_base = XMRSwapSpec(
            swap_id=swap_id,
            l2_asset_id=31,
            l2_amount=1_000_000,
            xmr_piconeros=2_000_000,
            t_secp_bytes=self.t_secp,
            t_ed_bytes=self.t_ed,
            maker_pk=maker.address.spend_pk,
            taker_address=taker_addr,
            maker_refund_address=maker_addr,
            refund_epoch=70,
        )
        # Swapping maker_refund_address must change claim_message and refund_message.
        spec_evil_refund = XMRSwapSpec(
            swap_id=swap_id,
            l2_asset_id=31,
            l2_amount=1_000_000,
            xmr_piconeros=2_000_000,
            t_secp_bytes=self.t_secp,
            t_ed_bytes=self.t_ed,
            maker_pk=maker.address.spend_pk,
            taker_address=taker_addr,
            maker_refund_address=attacker_addr,
            refund_epoch=70,
        )
        self.assertNotEqual(spec_base.claim_message(), spec_evil_refund.claim_message())
        self.assertNotEqual(spec_base.refund_message(), spec_evil_refund.refund_message())

        # Corrupting taker_address.pq_view_pk must change claim_message.
        corrupted_taker = HybridShieldedAddress(
            spend_pk=taker_addr.spend_pk,
            pq_view_pk=attacker_addr.pq_view_pk,
        )
        spec_evil_taker_pq = XMRSwapSpec(
            swap_id=swap_id,
            l2_asset_id=31,
            l2_amount=1_000_000,
            xmr_piconeros=2_000_000,
            t_secp_bytes=self.t_secp,
            t_ed_bytes=self.t_ed,
            maker_pk=maker.address.spend_pk,
            taker_address=corrupted_taker,
            maker_refund_address=maker_addr,
            refund_epoch=70,
        )
        self.assertNotEqual(spec_base.claim_message(), spec_evil_taker_pq.claim_message())

        # swap_id length != 32 must be rejected.
        with self.assertRaises(ValueError):
            XMRSwapSpec(
                swap_id=b"short",
                l2_asset_id=31,
                l2_amount=1_000_000,
                xmr_piconeros=2_000_000,
                t_secp_bytes=self.t_secp,
                t_ed_bytes=self.t_ed,
                maker_pk=maker.address.spend_pk,
                taker_address=taker_addr,
                maker_refund_address=maker_addr,
                refund_epoch=70,
            )

    def test_issue96_5_mixed_order_ed25519_rejected(self) -> None:
        # T_2 = (0, p - 1) has order 2; G_ed + T_2 has mixed order 2*L (not in prime-order subgroup).
        t2 = (0, ED_P - 1, 1, 0)
        mixed = ed_add(ED_G, t2)
        mixed_enc = ed_point_to_bytes(mixed)
        with self.assertRaises(ValueError):
            ed_bytes_to_point(mixed_enc)

    def test_issue96_6_f11_guard_blocks_stagenet_signet_true_and_direct_calls(self) -> None:
        for env_patch in (
            {"MASTERCOIN_POC_ENV": "stagenet"},
            {"MASTERCOIN_POC_ENV": "signet"},
            {"MASTERCOIN_ALLOW_LIVE_SECRETS": "true"},
        ):
            with self.subTest(env_patch=env_patch):
                with mock.patch.dict(os.environ, env_patch):
                    with self.assertRaises(RuntimeError):
                        enforce_test_only_environment()
                    with self.assertRaises(RuntimeError):
                        adaptor_pre_sign(self.sk, self.t_secp, self.msg)
                    with self.assertRaises(RuntimeError):
                        prove_cross_curve_dleq(self.t, context=b"f11-test")

    def test_issue96_7_adaptor_complete_rejects_t_ge_2_192(self) -> None:
        t_high = (1 << 192) + 42
        t_high_secp = crypto.point_to_bytes(crypto.mul_G(t_high))
        pre = adaptor_pre_sign(self.sk, t_high_secp, self.msg)
        with self.assertRaises(ValueError):
            adaptor_complete(pre, t_high, t_high_secp)


if __name__ == "__main__":
    unittest.main()
