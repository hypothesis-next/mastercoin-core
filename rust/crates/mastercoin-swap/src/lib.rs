//! `mastercoin-swap` — Zero-dependency pair-agnostic atomic swap crate for Mastercoin.
//!
//! Implements Issue #30 Stage C:
//! - [`swap_leg`]: pair-agnostic [`SwapLeg`](swap_leg::SwapLeg) trait and
//!   [`SwapSession`](swap_leg::SwapSession) coordinator state machine.
//! - [`secp340`]: constant-time BIP-340 Schnorr, BIP-341 Taproot tweaks, parity-aware
//!   BIP-340 adaptor signatures, and BIP-350 Bech32m P2TR address encoding.
//! - [`taproot_leg`]: production [`BitcoinTaprootLeg`](taproot_leg::BitcoinTaprootLeg)
//!   P2TR key-path adaptor claim + CSV Tapscript refund adapter.
//! - [`monero_leg`]: Stage C [`MoneroAdapterLeg`](monero_leg::MoneroAdapterLeg),
//!   zero-dependency HTTP/1.1 `monero-wallet-rpc` JSON-RPC 2.0 client, original
//!   Keccak-256 (`0x01` pad), and Monero Base58 standard address encoder.

pub mod btc_rpc;
pub mod daemon;
pub mod dest_rule;
pub mod dleq;
pub mod journal;
pub mod live;
pub mod monero_leg;
pub mod omni_leg;
pub mod omni_p2sh_leg;
pub mod omni_p2sh_spend;
pub mod secp340;
pub mod shielded_leg;
pub mod swap_leg;
pub mod taproot_leg;
pub mod utxo_leg;

#[cfg(test)]
mod tests {
    use mastercoin_wire::hash::sha256;
    use mastercoin_wire::hex;

    use crate::monero_leg::{encode_monero_standard_address, keccak256, MoneroNetwork};
    use crate::secp340::{
        bip340_adaptor_complete, bip340_adaptor_extract, bip340_adaptor_presign,
        bip340_adaptor_preverify, bip340_sign, bip340_verify, encode_bech32m_p2tr, mul_g_ct,
        tapleaf_hash, taproot_tweak_pubkey, taproot_tweak_seckey, Scalar,
    };
    use crate::taproot_leg::{
        build_csv_refund_tapscript, push_script_num, TaprootLockDescriptor, TaprootNetwork,
    };

    #[test]
    fn test_bip340_sign_and_verify() {
        let sk = Scalar::from_be_bytes_mod_n(&sha256(b"mastercoin-bip340-sk"));
        let pk_x = mul_g_ct(sk).x_only_bytes();
        let msg = sha256(b"hello taproot");
        let aux = sha256(b"aux-entropy");
        let sig = bip340_sign(sk, &msg, &aux).expect("bip340_sign");
        assert!(bip340_verify(&pk_x, &msg, &sig));

        // Flipping a bit in msg must fail verification
        let mut bad_msg = msg;
        bad_msg[0] ^= 1;
        assert!(!bip340_verify(&pk_x, &bad_msg, &sig));
    }

    #[test]
    fn test_bip340_adaptor_both_parities() {
        let sk = Scalar::from_be_bytes_mod_n(&sha256(b"adaptor-signer-sk"));
        let pk_x = mul_g_ct(sk).x_only_bytes();
        let t = Scalar::from_be_bytes_mod_n(&sha256(b"adaptor-secret-t"));
        let t_pt = mul_g_ct(t);
        let msg = sha256(b"taproot-sighash");

        let mut saw_even = false;
        let mut saw_odd = false;
        for i in 0u8..32 {
            let seed = sha256(&[b'n', i]);
            let pre = bip340_adaptor_presign(sk, t_pt, &msg, &seed).expect("presign");
            assert!(bip340_adaptor_preverify(&pk_x, t_pt, &msg, &pre));

            let sig = bip340_adaptor_complete(&pre, t, t_pt).expect("complete");
            assert!(
                bip340_verify(&pk_x, &msg, &sig),
                "completed BIP-340 sig failed for negated_t={}",
                pre.negated_t
            );
            let extracted = bip340_adaptor_extract(&pre, &sig).expect("extract");
            assert_eq!(extracted, t);

            if pre.negated_t {
                saw_odd = true;
            } else {
                saw_even = true;
            }
            if saw_even && saw_odd {
                break;
            }
        }
        assert!(saw_even && saw_odd, "should cover both R+T parities");
    }

    #[test]
    fn test_taproot_tweak_and_bech32m_p2tr() {
        let internal_sk = Scalar::from_be_bytes_mod_n(&sha256(b"internal-key"));
        let internal_x = mul_g_ct(internal_sk).x_only_bytes();
        let maker_sk = Scalar::from_be_bytes_mod_n(&sha256(b"maker-refund-key"));
        let maker_x = mul_g_ct(maker_sk).x_only_bytes();

        let script = build_csv_refund_tapscript(144, &maker_x);
        let root = tapleaf_hash(&script);
        let (q_pt, _tweak, _odd) = taproot_tweak_pubkey(&internal_x, Some(&root)).unwrap();
        let (q_sk, q_x) = taproot_tweak_seckey(internal_sk, Some(&root)).unwrap();
        assert_eq!(q_pt.x_only_bytes(), q_x);
        assert_eq!(mul_g_ct(q_sk).x_only_bytes(), q_x);
        assert!(!mul_g_ct(q_sk).is_odd_y());

        // BIP-350 known test vector for witness v1:
        // All-zero 32-byte key on mainnet -> bc1pqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqm20s6z
        // Verify prefix and length (62 chars for bc1p/tb1p, 64 chars for bcrt1p)
        let desc = TaprootLockDescriptor::derive(TaprootNetwork::Signet, internal_x, maker_x, 144)
            .expect("derive");
        assert!(desc.address.starts_with("tb1p"));
        assert_eq!(desc.address.len(), 62);
        assert_eq!(desc.script_pubkey[0], 0x51);
        assert_eq!(desc.script_pubkey[1], 0x20);
        assert_eq!(&desc.script_pubkey[2..34], &q_x);

        let mainnet_zero = encode_bech32m_p2tr("bc", &[0u8; 32]);
        assert!(mainnet_zero.starts_with("bc1p"));
        assert_eq!(mainnet_zero.len(), 62);
    }

    #[test]
    fn test_push_script_num_minimal() {
        assert_eq!(push_script_num(0), vec![0x00]);
        assert_eq!(push_script_num(1), vec![0x51]);
        assert_eq!(push_script_num(16), vec![0x60]);
        assert_eq!(push_script_num(17), vec![0x01, 0x11]);
        assert_eq!(push_script_num(127), vec![0x01, 0x7f]);
        assert_eq!(push_script_num(128), vec![0x02, 0x80, 0x00]);
        assert_eq!(push_script_num(144), vec![0x02, 0x90, 0x00]);
    }

    #[test]
    fn test_keccak256_original_vectors() {
        // Original Keccak-256 (0x01 pad, used by Monero & Ethereum)
        assert_eq!(
            hex::encode(&keccak256(b"")),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
        assert_eq!(
            hex::encode(&keccak256(b"abc")),
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
        );
    }

    #[test]
    fn test_monero_standard_address_encoding() {
        let spend_pk = [0x11u8; 32];
        let view_pk = [0x22u8; 32];
        let stagenet = encode_monero_standard_address(MoneroNetwork::Stagenet, &spend_pk, &view_pk);
        let mainnet = encode_monero_standard_address(MoneroNetwork::Mainnet, &spend_pk, &view_pk);
        let testnet = encode_monero_standard_address(MoneroNetwork::Testnet, &spend_pk, &view_pk);

        assert_eq!(stagenet.len(), 95);
        assert!(stagenet.starts_with('5'));
        assert_eq!(mainnet.len(), 95);
        assert!(mainnet.starts_with('4'));
        assert_eq!(testnet.len(), 95);
        assert!(testnet.starts_with('9'));
    }
}
