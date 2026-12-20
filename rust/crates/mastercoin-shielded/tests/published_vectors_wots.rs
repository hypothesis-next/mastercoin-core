//! Differential + negative coverage for WOTS+-SHA256 hash-only one-time
//! signatures (implemented in `mastercoin-wire::pq_hash`, consumed by the
//! shielded stack; exercised here through this crate's dependency).
//!
//! Published-vector status: WOTS+ parameters (w = 16, n = 32, len = 67)
//! match the XMSS family of RFC 8391, and RFC 8391 appendix test material
//! covers `XMSS-SHA2_10_256`. Those vectors cannot apply byte-for-byte:
//! this implementation uses its own domain-separated tweakable chain hash
//! (`Mastercoin:WOTS+:Chain:v1` with pub-seed/leaf/chain/step addressing)
//! and HMAC-SHA256 chain-key derivation, whereas RFC 8391 derives chain
//! keys with PRF keyed hashes under XMSS addresses and bitmask generators
//! keyed differently. The base-16 checksum *arithmetic* (RFC 8391
//! section 3.1.1: csum = sum(15 - msg_i), 3 checksum digits) is identical
//! and is pinned by the max/min-digest cases below.
//!
//! Differential source: an independent pure-Python reimplementation of
//! the scheme (CPython `hashlib`/`hmac`, written from the algorithm in
//! `pq_hash.rs`) run on 2026-12-20. The frozen `pk_digest` and signature
//! digests below come from that second implementation, so any drift in
//! chain addressing, endianness, or checksum encoding fails here.

use mastercoin_shielded::sha256::sha256;
use mastercoin_wire::pq_hash::{
    wots_recover_pk_digest, WotsPlusPublicKey, WotsPlusSecretKey, WotsPlusSignature, WOTS_LEN,
    WOTS_SIG_BYTES,
};

fn hex32(s: &str) -> [u8; 32] {
    assert_eq!(s.len(), 64);
    let mut o = [0u8; 32];
    for i in 0..32 {
        o[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex");
    }
    o
}
fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

struct WotsKat {
    sk_seed: &'static str,
    pub_seed: &'static str,
    leaf: u32,
    msg_hash: &'static str,
    pk_digest: &'static str,
    sig_sha256: &'static str,
    sig_first32: &'static str,
    sig_last32: &'static str,
}

const KATS: [WotsKat; 3] = [
    WotsKat {
        sk_seed: "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
        pub_seed: "65666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f8081828384",
        leaf: 0,
        msg_hash: "7df82f3a8c5d9ed43cbc7d6325d4773fcd321264dc573ca28abf034ad96ffddd",
        pk_digest: "054f058bf645d6cb061a9370b31702aa531f3f387e770a3d36a7d6a21dbb8f83",
        sig_sha256: "b8fce23d1e827a40933bcf497757ac07d405e1aede623d0a6420b08f8c3b45e6",
        sig_first32: "74516706c6a0e4c5593207b7cdbc205298b1da32ff5c76b375c5795d89514e1f",
        sig_last32: "c0bbe8c9f8d4f46f19c42c642ebce2f13b8c5a232af89540d1894f71b6e5bbef",
    },
    // All-zero digest: every message digit 0, checksum = 960 = 0x3c0
    // (checksum digits 3, 12, 0) - the RFC 8391 maximal-checksum corner.
    WotsKat {
        sk_seed: "482be8c920388b7aebe15186f40e724c42dfc739488c05eee0dc505b982da49e",
        pub_seed: "6367e4f054a9bb0f504b9c24f3dbab252dd4b8de4f3a7c87b0f0d0b88aa3d9bd",
        leaf: 7,
        msg_hash: "0000000000000000000000000000000000000000000000000000000000000000",
        pk_digest: "2bde5345aa076e92f7346577a461aab70a887c8e5a0ec5110a4906a41f7b22ff",
        sig_sha256: "90772a5acfd6b9554b17589aff8abbdc3dbd7f8fb687490fde508745bc52f556",
        sig_first32: "a15ecae0ee476d073aa13be8dd46306dd09c6407abbca9f42676ad3f308245d2",
        sig_last32: "9a14e96b83b070248677f0d60a227382c022e6ed74b52929d73673da9628d4e2",
    },
    // All-0xff digest: every message digit 15, checksum = 0, and a maximal
    // leaf index to pin the big-endian u32 addressing.
    WotsKat {
        sk_seed: "833ff8bb1c9543f147bb7d2dba22bb916106820b45b480072971e086e0e2d93a",
        pub_seed: "91476cdec9931bdabd44ba28ab65be0931caac5ddc64df9ba47580667204ac70",
        leaf: 0xffff_ffff,
        msg_hash: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        pk_digest: "feb0189fe26730722162f4f4c6854563f28982cc08ae5dabc7f4813660150d52",
        sig_sha256: "9d06cd551224e3980421204a4111fdacf260e03e7162f76004a60e1f08f672c4",
        sig_first32: "8a6ba83851cbadd1b29db1ced4bd1a7e9344bcc6638b7751f4ad3f5dd487becd",
        sig_last32: "0ad190bcf94a3c307c05c07fd465f61a33559889afb04795d4d922eaccce1c25",
    },
];

#[test]
fn wots_plus_differential_vectors_vs_independent_impl() {
    for (i, kat) in KATS.iter().enumerate() {
        let mut sk =
            WotsPlusSecretKey::from_seeds(hex32(kat.sk_seed), hex32(kat.pub_seed), kat.leaf)
                .expect("keygen");
        let pk = sk.public_key();
        assert_eq!(to_hex(&pk.pk_digest), kat.pk_digest, "case {i} pk_digest");
        assert_eq!(pk.leaf_index, kat.leaf);
        assert_eq!(pk.pub_seed, hex32(kat.pub_seed));
        let msg = hex32(kat.msg_hash);
        let sig = sk.sign_once(&msg).expect("sign");
        let bytes = sig.to_bytes();
        assert_eq!(bytes.len(), WOTS_SIG_BYTES);
        assert_eq!(bytes.len(), 2144);
        assert_eq!(
            to_hex(&sha256(&bytes)),
            kat.sig_sha256,
            "case {i} signature digest"
        );
        assert_eq!(to_hex(&bytes[..32]), kat.sig_first32, "case {i} chain 0");
        assert_eq!(
            to_hex(&bytes[bytes.len() - 32..]),
            kat.sig_last32,
            "case {i} last chain"
        );
        assert!(pk.verify(&msg, &sig), "case {i} verifies");
        // The public recovery function agrees with the cached pk digest.
        assert_eq!(
            wots_recover_pk_digest(&pk.pub_seed, pk.leaf_index, &msg, &sig),
            pk.pk_digest
        );
        // public_key() is stable even though sign_once scrubbed the seed.
        assert_eq!(sk.public_key(), pk);
    }
}

#[test]
fn wots_plus_one_time_latch_and_seed_validation() {
    // All-zero secret seed is a clean error at key construction.
    assert!(WotsPlusSecretKey::from_seeds([0u8; 32], [1u8; 32], 0).is_err());
    let mut sk = WotsPlusSecretKey::from_seeds([9u8; 32], [8u8; 32], 3).unwrap();
    let msg = sha256(b"latch-message");
    let _sig = sk.sign_once(&msg).expect("first sign");
    // Second signing attempts - same or different digest - are latched out.
    assert!(sk.sign_once(&msg).is_err(), "second sign same msg");
    assert!(
        sk.sign_once(&sha256(b"other")).is_err(),
        "second sign other msg"
    );
}

#[test]
fn wots_plus_tamper_and_wrong_key_negatives() {
    let kat = &KATS[0];
    let mut sk =
        WotsPlusSecretKey::from_seeds(hex32(kat.sk_seed), hex32(kat.pub_seed), kat.leaf).unwrap();
    let pk = sk.public_key();
    let msg = hex32(kat.msg_hash);
    let sig = sk.sign_once(&msg).unwrap();
    // Wrong message digests.
    let mut bad_msg = msg;
    bad_msg[0] ^= 1;
    assert!(!pk.verify(&bad_msg, &sig), "msg bit flip");
    assert!(!pk.verify(&[0u8; 32], &sig));
    assert!(!pk.verify(&[0xff; 32], &sig));
    // Single-byte corruption in a message chain, a middle chain, and a
    // checksum chain (index 66) must each break verification.
    for chain in [0usize, 1, 32, 63, 64, 65, WOTS_LEN - 1] {
        let mut bad = sig.clone();
        bad.chains[chain][0] ^= 0x80;
        assert!(!pk.verify(&msg, &bad), "chain {chain} tamper");
    }
    // Swapping two chains (address confusion) must not verify.
    let mut swapped = sig.clone();
    swapped.chains.swap(0, 1);
    assert!(!pk.verify(&msg, &swapped), "chain swap");
    // Wrong addressing in the public key.
    let bad_pk = WotsPlusPublicKey {
        leaf_index: kat.leaf + 1,
        ..pk
    };
    assert!(!bad_pk.verify(&msg, &sig), "leaf + 1");
    let bad_pk = WotsPlusPublicKey {
        pub_seed: [0u8; 32],
        ..pk
    };
    assert!(!bad_pk.verify(&msg, &sig), "zero pub_seed");
    let bad_pk = WotsPlusPublicKey {
        pk_digest: [0u8; 32],
        ..pk
    };
    assert!(!bad_pk.verify(&msg, &sig), "zero pk_digest");
    // A signature from a different key (same addressing) must not verify.
    let mut other =
        WotsPlusSecretKey::from_seeds([2u8; 32], hex32(kat.pub_seed), kat.leaf).unwrap();
    let other_sig = other.sign_once(&msg).unwrap();
    assert!(!pk.verify(&msg, &other_sig), "foreign key signature");
    assert!(other.public_key().verify(&msg, &other_sig));
}

#[test]
fn wots_plus_checksum_blocks_chain_increment_forgery() {
    // The canonical WOTS forgery without a checksum: hash a revealed
    // chain value *forward* to sign a digest whose digits are all >= the
    // signed ones. The checksum digits move the other way, so the forged
    // target must reject. Sign the all-zero digest (digits 0, checksum
    // maximal); every other digest has some digit > 0 and a smaller
    // checksum, which cannot be reached by hashing forward.
    let kat = &KATS[1];
    let mut sk =
        WotsPlusSecretKey::from_seeds(hex32(kat.sk_seed), hex32(kat.pub_seed), kat.leaf).unwrap();
    let pk = sk.public_key();
    let sig = sk.sign_once(&[0u8; 32]).unwrap();
    assert!(pk.verify(&[0u8; 32], &sig));
    for target in [[0xffu8; 32], sha256(b"forgery target"), sha256(b"another")] {
        assert!(!pk.verify(&target, &sig), "increment forgery must fail");
    }
    // And the converse: a signature on the all-0xff digest (checksum 0)
    // cannot be rewound to the all-zero digest.
    let kat = &KATS[2];
    let mut sk =
        WotsPlusSecretKey::from_seeds(hex32(kat.sk_seed), hex32(kat.pub_seed), kat.leaf).unwrap();
    let pk = sk.public_key();
    let sig = sk.sign_once(&[0xffu8; 32]).unwrap();
    assert!(pk.verify(&[0xffu8; 32], &sig));
    assert!(!pk.verify(&[0u8; 32], &sig));
}

#[test]
fn wots_plus_signature_codec_negatives_no_panic() {
    let kat = &KATS[0];
    let mut sk =
        WotsPlusSecretKey::from_seeds(hex32(kat.sk_seed), hex32(kat.pub_seed), kat.leaf).unwrap();
    let msg = hex32(kat.msg_hash);
    let sig = sk.sign_once(&msg).unwrap();
    let bytes = sig.to_bytes();
    let decoded = WotsPlusSignature::from_bytes(&bytes).expect("decode");
    assert_eq!(decoded, sig);
    for bad_len in [
        0usize,
        1,
        32,
        WOTS_SIG_BYTES - 1,
        WOTS_SIG_BYTES + 1,
        2 * WOTS_SIG_BYTES,
    ] {
        assert!(
            WotsPlusSignature::from_bytes(&vec![0u8; bad_len]).is_err(),
            "len {bad_len}"
        );
    }
    // All-zero signature of the right length decodes but never verifies.
    let zero_sig = WotsPlusSignature::from_bytes(&vec![0u8; WOTS_SIG_BYTES]).unwrap();
    assert!(!sk.public_key().verify(&msg, &zero_sig));
}
