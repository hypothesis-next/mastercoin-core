//! Published test vectors + differential coverage for the hash and curve
//! primitives in `mastercoin-shielded`: SHA-256 (`sha256`), Keccak/SHA3/SHAKE
//! (`keccak`), secp256k1 field/scalar/point helpers (`secp256k1`), and the
//! negative length/validation surface of ML-KEM-768 + X25519 (`pq_kem`).
//!
//! Vector sources (cited per section):
//! - SHA-256: NIST FIPS 180-4 worked examples (empty/`abc`/56-byte/112-byte
//!   messages); block-boundary lengths cross-checked against CPython
//!   `hashlib.sha256` (OpenSSL-backed) on 2026-12-20, which agrees with the
//!   FIPS examples at every overlapping message.
//! - SHA3/SHAKE: NIST FIPS 202 examples (SHA3-256("")/("abc") etc., also
//!   asserted in `keccak.rs` unit tests); rate-boundary and long-message
//!   values cross-checked against CPython `hashlib.sha3_*` / `shake_*`.
//! - secp256k1: SEC 2 parameters and the standard small multiples of G;
//!   large-scalar multiples and point-arithmetic oracles computed with an
//!   independent pure-Python bignum EC implementation on 2026-12-20 (agrees
//!   with the standard values at k = 1..=10 and (N-1)*G = -G).
//! - ML-KEM-768 positive ACVP vectors live in `crypto_reference_kats.rs`
//!   (NIST FIPS 203); this file adds the FIPS 203 section 7 negative cases.

use mastercoin_shielded::keccak::{sha3_256, sha3_512, shake128, shake256, Shake128Xof};
use mastercoin_shielded::pq_kem::{
    derive_hybrid_pq_keypair, hybrid_decaps, hybrid_encaps_deterministic, mlkem768_decaps,
    mlkem768_encaps, mlkem768_keygen, validate_mlkem768_ek, x25519, MLKEM768_CT_BYTES,
    MLKEM768_DK_BYTES, MLKEM768_EK_BYTES,
};
use mastercoin_shielded::secp256k1::{
    asset_generator, from_be_bytes as limbs_from_be, generator_h, hash_to_curve, mul_g, mul_g_ct,
    mul_h, pedersen_commit, pedersen_commit_asset, point_add, point_add_ct, point_sub, scalar_mul,
    scalar_mul_ct, to_be_bytes as limbs_to_be, AffinePoint, Fe, Scalar, GX, GY, N, P,
};
use mastercoin_shielded::sha256::{sha256, Sha256};

fn from_hex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}
fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}
fn hex32(s: &str) -> [u8; 32] {
    let v = from_hex(s);
    let mut o = [0u8; 32];
    o.copy_from_slice(&v);
    o
}
/// Deterministic xorshift64 PRNG so the randomized differential loops are
/// byte-for-byte reproducible in CI.
struct XorShift(u64);
impl XorShift {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

// ---------------------------------------------------------------------------
// SHA-256 - FIPS 180-4 examples + hashlib block-boundary differential
// ---------------------------------------------------------------------------

#[test]
fn sha256_fips180_4_examples() {
    let cases: [(&[u8], &str); 5] = [
        (b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        (b"a", "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb"),
        (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
        (
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        ),
        (
            b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
            "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1",
        ),
    ];
    for (msg, want) in cases {
        assert_eq!(to_hex(&sha256(msg)), want, "sha256 len {}", msg.len());
    }
}

#[test]
fn sha256_block_boundaries_and_streaming_splits() {
    // (len of b"a"*len, hashlib sha256) at every padding/block boundary.
    let table: [(usize, &str); 12] = [
        (
            55,
            "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318",
        ),
        (
            56,
            "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a",
        ),
        (
            57,
            "f13b2d724659eb3bf47f2dd6af1accc87b81f09f59f2b75e5c0bed6589dfe8c6",
        ),
        (
            63,
            "7d3e74a05d7db15bce4ad9ec0658ea98e3f06eeecf16b4c6fff2da457ddc2f34",
        ),
        (
            64,
            "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb",
        ),
        (
            65,
            "635361c48bb9eab14198e76ea8ab7f1a41685d6ad62aa9146d301d4f17eb0ae0",
        ),
        (
            119,
            "31eba51c313a5c08226adf18d4a359cfdfd8d2e816b13f4af952f7ea6584dcfb",
        ),
        (
            120,
            "2f3d335432c70b580af0e8e1b3674a7c020d683aa5f73aaaedfdc55af904c21c",
        ),
        (
            127,
            "c57e9278af78fa3cab38667bef4ce29d783787a2f731d4e12200270f0c32320a",
        ),
        (
            128,
            "6836cf13bac400e9105071cd6af47084dfacad4e5e302c94bfed24e013afb73e",
        ),
        (
            129,
            "c12cb024a2e5551cca0e08fce8f1c5e314555cc3fef6329ee994a3db752166ae",
        ),
        (
            1000,
            "41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3",
        ),
    ];
    let mut rng = XorShift(0x9e3779b97f4a7c15);
    for (n, want) in table {
        let msg = vec![b'a'; n];
        assert_eq!(to_hex(&sha256(&msg)), want, "one-shot len {n}");
        // Streaming: feed the same message in irregular deterministic chunks;
        // the incremental hasher must land on the published value too.
        let mut h = Sha256::new();
        let mut pos = 0;
        while pos < msg.len() {
            let take = 1 + (rng.next() % 67) as usize;
            let end = (pos + take).min(msg.len());
            h.update(&msg[pos..end]);
            pos = end;
        }
        assert_eq!(to_hex(&h.finalize()), want, "streamed len {n}");
    }
    assert_eq!(
        to_hex(&sha256(&[0u8; 64])),
        "f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b"
    );
    let seq: Vec<u8> = (0u8..=255).collect();
    assert_eq!(
        to_hex(&sha256(&seq)),
        "40aff2e9d2d8922e47afd4648e6967497158785fbd1da870e7110266bf944880"
    );
    // finalize on an untouched hasher equals the empty-message vector, and
    // empty updates are inert (no panic, no length drift).
    let mut h = Sha256::new();
    h.update(b"");
    h.update(b"");
    assert_eq!(h.finalize(), sha256(b""));
}

// ---------------------------------------------------------------------------
// Keccak - FIPS 202 SHA3/SHAKE rate-boundary differential (vs hashlib)
// ---------------------------------------------------------------------------

/// The python-side message generator: byte i = (7*i + 1) mod 256.
fn pattern_msg(n: usize) -> Vec<u8> {
    (0..n).map(|i| ((i * 7 + 1) % 256) as u8).collect()
}

#[test]
fn keccak_sha3_256_rate_boundaries() {
    // SHA3-256 rate = 136 bytes; lengths probe rate-1/rate/rate+1, the
    // SHA3-512 rate (72) and SHAKE128 rate (168), plus empty and long inputs.
    let table: [(usize, &str); 14] = [
        (
            0,
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
        ),
        (
            1,
            "2767f15c8af2f2c7225d5273fdd683edc714110a987d1054697c348aed4e6cc7",
        ),
        (
            3,
            "87006fc41b38735b9f02c804367b5db7528b5a28004fe212cbc92fa817b2d2b1",
        ),
        (
            71,
            "011bceddb2f6891d5d155f631ed9683708c9279af96ca3fff2919982c600fc77",
        ),
        (
            72,
            "2339b942c2cc2d0692692225dab7d21d9e4ece5a8d494fbfa29284703b46ba8b",
        ),
        (
            73,
            "6948bd84d8af02e3344df5b36f037adf79c706f5de5c15fde9930b138e95e2e3",
        ),
        (
            135,
            "64ccd300c1cf3d3846046bd588a1613e5ba619c09d45d4b7cc9afa093af29e19",
        ),
        (
            136,
            "f106d1024a855c6a20d300bb53ec5472a1bae126fa630fee78219b51add7d768",
        ),
        (
            137,
            "fa4d0b0141ec2c69a5dc314ed611a0819b920e95d13d586df89f370809e9465a",
        ),
        (
            167,
            "efc51752a4430461de9d24deb879a74111e5bb79f64fcbb062d6f46dfcc85cc5",
        ),
        (
            168,
            "540e671ba7be531582a34cc35331c4c18ff0d51e6320c1099f627b086e580780",
        ),
        (
            169,
            "db61a982e1918f1069ed6cef8fc28f0592d042d032cb7fd7c333411fb7ceda1a",
        ),
        (
            200,
            "1bea1a85c82f141d118988be6f7a7c0875a45c1a9820f2e1d7797061d2b3d86a",
        ),
        (
            1000,
            "f52bb9a061de5033072addecb5d5087c4025b22d80f64829998ac8254f59fa81",
        ),
    ];
    for (n, want) in table {
        assert_eq!(to_hex(&sha3_256(&pattern_msg(n))), want, "sha3_256 len {n}");
    }
}

#[test]
fn keccak_sha3_512_and_shake_differential() {
    let sha512: [(usize, &str); 6] = [
        (0, "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"),
        (71, "9e4dee6367de5a2369552f7bc5984aa66c4ddec980d907592834fc194af9cc9965bcb79292faeedcc93471ecc5b3d33983beb5549e29126074ffccc59af809b8"),
        (72, "574f819c848e9d6f492f03847055180317740ce2f8473374e9c59255d9e2f5fc456eef18ed169f36b74e82a03e4164694c102389c0781483838c8840890c429e"),
        (73, "96836c50a2d824ff0eb228e5060e0b88efd30e10b366347e95ace6909bda65b23fa8d268ecf88ad5e53cc3492280389200015556d8c2ee3e3fbaa5bce3db678b"),
        (168, "b5068a39e88a3558741b2a7ac4a714c27f904aaea5b4439796a5ce465fc6afd16e6f023e76b7268827065a54abdfef0cf6ebaa04e4b2516df22e1a8ccc6434d2"),
        (1000, "5a2579e04d14f237802922f8cbe47bcbd98bf2124dcd79b83f9250d8b5f082da995f3d72f3288873628cef5df802b32505ff4c6fd06bd5ae3f29abdcf3c8f7b1"),
    ];
    for (n, want) in sha512 {
        assert_eq!(to_hex(&sha3_512(&pattern_msg(n))), want, "sha3_512 len {n}");
    }
    let s128: [(usize, &str); 6] = [
        (
            0,
            "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26",
        ),
        (
            135,
            "54c4065e4762175c0be525175f9a308b639c8d66091a47ae230732f5cb44169f",
        ),
        (
            167,
            "f556a4f5ec6d8c971f1d0ca3c0dc1a33f4c2878b8c54d313560a66be26b6266f",
        ),
        (
            168,
            "0a0378144caa796f9bc4af37b5329eefbf846dd0f089d87ce1f0665e033f7d26",
        ),
        (
            169,
            "66469aa3d4eee62f2073f88dedd39e88c41bda26cd5989d02d74de48c57910a7",
        ),
        (
            1000,
            "94b2645c171eef80383c651f59f8654f9d3ce2550d173da2ac15aa2253322cea",
        ),
    ];
    for (n, want) in s128 {
        assert_eq!(
            to_hex(&shake128(&pattern_msg(n), 32)),
            want,
            "shake128 len {n}"
        );
    }
    let s256: [(usize, &str); 6] = [
        (
            0,
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f",
        ),
        (
            135,
            "d2fbe0a6ded494501cc37fd4f5da330b23e16601b12e4c37f332fdeb44311e63",
        ),
        (
            136,
            "982c21d1d328ea0c182357958a9f776ca6a1811bf0f2c64b14262edef5d201c6",
        ),
        (
            137,
            "aca65e9d4a27361044d570d20712ab5d6f8a43bfc0f9d4ef0b6f52ff7e607527",
        ),
        (
            168,
            "b6c1260b0e36ebd9c301335e52a3b118364511b533f209639e7638b14aa20313",
        ),
        (
            1000,
            "b58908d0c32a253084ef718e7f6b188eabd171c1ed2f3e72cbeaa7804ee33822",
        ),
    ];
    for (n, want) in s256 {
        assert_eq!(
            to_hex(&shake256(&pattern_msg(n), 32)),
            want,
            "shake256 len {n}"
        );
    }
    // Long squeeze (512 B > 3x rate) against hashlib, shake128("abc").
    let long = shake128(b"abc", 512);
    assert_eq!(long.len(), 512);
    assert_eq!(
        long,
        from_hex(SHAKE128_ABC_512),
        "shake128 512-byte squeeze"
    );
    // Zero-length squeeze is a clean empty output, never a panic.
    assert!(shake128(b"abc", 0).is_empty());
    assert!(shake256(b"", 0).is_empty());
    // Streaming XOF must reproduce the one-shot stream under odd chunking.
    let mut xof = Shake128Xof::new(b"abc");
    let mut streamed = Vec::new();
    let mut chunk = [0u8; 7];
    while streamed.len() < 512 {
        xof.squeeze(&mut chunk);
        streamed.extend_from_slice(&chunk);
    }
    streamed.truncate(512);
    assert_eq!(streamed, long);
    let mut none = [0u8; 0];
    xof.squeeze(&mut none); // zero-length squeeze: no panic, state intact
}

const SHAKE128_ABC_512: &str = "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc844c50af32acd3f2cdd066568706f509bc1bdde58295dae3f891a9a0fca5783789a41f8611214ce612394df286a62d1a2252aa94db9c538956c717dc2bed4f232a0294c857c730aa16067ac1062f1201fb0d377cfb9cde4c63599b27f3462bba4a0ed296c801f9ff7f57302bb3076ee145f97a32ae68e76ab66c48d51675bd49acc29082f5647584e6aa01b3f5af057805f973ff8ecb8b226ac32ada6f01c1fcd4818cb006aa5b4cdb3611eb1e533c8964cacfdf31012cd3fb744d02225b988b475375faad996eb1b9176ecb0f8b2871723d6dbb804e23357e50732f5cfc904b1319795000d7361d9e5e1b77b4b8f5774aa1482cfa58f83096bdb2e06a3eed543a38919b57ecbec737f4086be007f8ef80094ceea8807193d46e9be540b6e99b4c1c71507095028a024e8d39aa8f4c5854cedd50d30a223e7d54e9a24f0a2526b31002afbd1b4ebea69c8400c3deb4c1c35d6dbb75651b284076f5fde47b4a0586ee173e30bd4d08f2bc59c6114bdd745d20876bee2bf800bd7d8b5e51536c844c73256f7d1ada1870c7bbaf83af10a6fdd7c02967811815459cfd02d67b936e975c6007c63ea7ae087f0a6b0a1319668bb61788eaa3d3b78e3f2061adcdead407085901803ec6f17f0ec650a292198275211a56bf13f0bf7241268b50d3f1ec8";

// ---------------------------------------------------------------------------
// secp256k1 - SEC 2 multiples of G + bignum differential + invalid encodings
// ---------------------------------------------------------------------------

/// (k, compressed k*G). k = 1..=10 are the standard SEC 2 / BIP-340-era
/// values; the rest are independent bignum-EC oracles.
const KG_TABLE: [(&str, &str); 18] = [
    (
        "0000000000000000000000000000000000000000000000000000000000000001",
        "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    ),
    (
        "0000000000000000000000000000000000000000000000000000000000000002",
        "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
    ),
    (
        "0000000000000000000000000000000000000000000000000000000000000003",
        "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
    ),
    (
        "0000000000000000000000000000000000000000000000000000000000000004",
        "02e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13",
    ),
    (
        "0000000000000000000000000000000000000000000000000000000000000005",
        "022f8bde4d1a07209355b4a7250a5c5128e88b84bddc619ab7cba8d569b240efe4",
    ),
    (
        "0000000000000000000000000000000000000000000000000000000000000006",
        "03fff97bd5755eeea420453a14355235d382f6472f8568a18b2f057a1460297556",
    ),
    (
        "0000000000000000000000000000000000000000000000000000000000000007",
        "025cbdf0646e5db4eaa398f365f2ea7a0e3d419b7e0330e39ce92bddedcac4f9bc",
    ),
    (
        "0000000000000000000000000000000000000000000000000000000000000008",
        "022f01e5e15cca351daff3843fb70f3c2f0a1bdd05e5af888a67784ef3e10a2a01",
    ),
    (
        "0000000000000000000000000000000000000000000000000000000000000009",
        "03acd484e2f0c7f65309ad178a9f559abde09796974c57e714c35f110dfc27ccbe",
    ),
    (
        "000000000000000000000000000000000000000000000000000000000000000a",
        "03a0434d9e47f3c86235477c7b1ae6ae5d3442d49b1943c2b752a68e2a47e247c7",
    ),
    (
        "0000000000000000000000000000000100000000000000000000000000000000",
        "028f68b9d2f63b5f339239c1ad981f162ee88c5678723ea3351b7b444c9ec4c0da",
    ),
    (
        "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed",
        "03e13f6e65283b14d25838eed8ce3353c0ff20692112eeff9d167249826bc40986",
    ),
    (
        "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140",
        "0379be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    ),
    (
        "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd036413f",
        "03c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
    ),
    (
        "7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0",
        "0300000000000000000000003b78ce563f89a0ed9414f5aa28ad0d96d6795f9c63",
    ),
    (
        "e274ed4c3c84d8e481d1ab8967fe827eb69625b314f755aa6e326b79bd24577e",
        "032b0045d3f331c3a62e859180b24c28e2da76d85c1a76e790c1b84b65e6d28b20",
    ),
    (
        "e03276aaae55a3fd58fa185e84a4d0608970c612ea3c6dcdd0546d14c3139ab9",
        "03cda0fdb43862b88f4c7db1a01854c61eab7a7e5e4e2d73bb1f5ffdc881bb3a09",
    ),
    (
        "9a0b9e876ed26cc0f9b088cef657bbba6352450b9384e915cd4d5a67aa9b42a1",
        "02466972b1f4ce03b70803b6faac8e6ba7455dcf4ae108e235816c84004ed876ef",
    ),
];

fn scalar_from_hex(s: &str) -> Scalar {
    Scalar::from_be_bytes_exact(&hex32(s)).expect("scalar < N")
}

#[test]
fn secp256k1_kg_table_all_mul_paths() {
    // SEC 2 base point sanity: G itself must be the published generator.
    assert_eq!(AffinePoint::G.x, Fe(GX));
    assert_eq!(AffinePoint::G.y, Fe(GY));
    assert!(AffinePoint::G.is_on_curve());
    for (k_hex, want) in KG_TABLE {
        let k = scalar_from_hex(k_hex);
        assert_eq!(to_hex(&mul_g(k).to_bytes()), want, "mul_g k={k_hex}");
        assert_eq!(to_hex(&mul_g_ct(k).to_bytes()), want, "mul_g_ct k={k_hex}");
        assert_eq!(
            to_hex(&scalar_mul(k, AffinePoint::G).to_bytes()),
            want,
            "scalar_mul k={k_hex}"
        );
        assert_eq!(
            to_hex(&scalar_mul_ct(k, AffinePoint::G).to_bytes()),
            want,
            "scalar_mul_ct k={k_hex}"
        );
        // Compressed encoding must round-trip through the strict parser.
        let bytes = from_hex(want);
        let pt = AffinePoint::from_bytes(&bytes).expect("published point parses");
        assert!(pt.is_on_curve());
        assert_eq!(to_hex(&pt.to_bytes()), want);
    }
    // Zero scalar / infinity base: point at infinity on every path.
    assert_eq!(mul_g(Scalar::ZERO), AffinePoint::INFINITY);
    assert_eq!(mul_g_ct(Scalar::ZERO), AffinePoint::INFINITY);
    assert_eq!(
        scalar_mul(Scalar::ZERO, AffinePoint::G),
        AffinePoint::INFINITY
    );
    assert_eq!(
        scalar_mul_ct(Scalar::ONE, AffinePoint::INFINITY),
        AffinePoint::INFINITY
    );
    assert_eq!(AffinePoint::INFINITY.to_bytes(), [0u8; 33]);
}

#[test]
fn secp256k1_point_arithmetic_oracles() {
    let a = AffinePoint::from_bytes(&from_hex(KG_TABLE[15].1)).unwrap();
    let b = AffinePoint::from_bytes(&from_hex(KG_TABLE[16].1)).unwrap();
    let c = scalar_from_hex(KG_TABLE[17].0);
    assert_eq!(
        to_hex(&point_add(a, b).to_bytes()),
        "02c4dca19b1a59f6928dc7eeb5fadf645406b4c62114be6fb6e0afc7360e5d5d9f",
        "A+B"
    );
    assert_eq!(point_add_ct(a, b), point_add(a, b), "CT add parity");
    assert_eq!(
        to_hex(&point_sub(a, b).to_bytes()),
        "02685726c1a23cbc96d1bc5d4c3e83d882ea8adf85eaa7156d5171f7752f4c6f45",
        "A-B"
    );
    assert_eq!(
        to_hex(&point_add(a, a).to_bytes()),
        "03140b227b8e50f5f50dd0886e955f10107eb29dbdcd4dd0c9263d98855d265f84",
        "2A (double)"
    );
    assert_eq!(
        to_hex(&a.neg().to_bytes()),
        "022b0045d3f331c3a62e859180b24c28e2da76d85c1a76e790c1b84b65e6d28b20",
        "-A"
    );
    assert_eq!(
        to_hex(&scalar_mul(c, a).to_bytes()),
        "02e9c8a340cf871e68dea6796d7edf432774f33af9bfee2dbc50fa3405d6bf17e7",
        "c*A"
    );
    assert_eq!(scalar_mul_ct(c, a), scalar_mul(c, a), "CT mul parity");
    // Group identities, including the exceptional branches of both adders.
    assert_eq!(point_add(a, AffinePoint::INFINITY), a);
    assert_eq!(point_add(AffinePoint::INFINITY, a), a);
    assert_eq!(point_add_ct(a, AffinePoint::INFINITY), a);
    assert_eq!(
        point_add_ct(AffinePoint::INFINITY, AffinePoint::INFINITY),
        AffinePoint::INFINITY
    );
    assert_eq!(point_add(a, a.neg()), AffinePoint::INFINITY, "A + (-A)");
    assert_eq!(
        point_add_ct(a, a.neg()),
        AffinePoint::INFINITY,
        "CT A + (-A)"
    );
    assert_eq!(point_sub(a, a), AffinePoint::INFINITY);
    assert!(
        !AffinePoint::INFINITY.is_on_curve(),
        "infinity is not on curve by API contract"
    );
    // mul_h agrees with the generic ladder on the NUMS H generator.
    let h = generator_h();
    assert!(h.is_on_curve());
    assert_eq!(mul_h(c), scalar_mul(c, h));
}

#[test]
fn secp256k1_field_and_scalar_boundaries() {
    let n_bytes = limbs_to_be(&N);
    let p_bytes = limbs_to_be(&P);
    // Exact parsers reject the modulus itself and everything above it.
    assert!(
        Scalar::from_be_bytes_exact(&n_bytes).is_none(),
        "N rejected"
    );
    assert!(
        Scalar::from_be_bytes_exact(&[0xff; 32]).is_none(),
        "2^256-1 rejected"
    );
    assert!(Fe::from_be_bytes(&p_bytes).is_none(), "P rejected");
    assert!(Fe::from_be_bytes(&[0xff; 32]).is_none());
    let n_minus_1 = Scalar::ZERO.sub(Scalar::ONE);
    assert_eq!(
        Scalar::from_be_bytes_exact(&n_minus_1.to_be_bytes()),
        Some(n_minus_1)
    );
    // The mod-N parser reduces (single conditional subtraction is not
    // assumed: N maps to 0; values below N pass through unchanged).
    assert_eq!(Scalar::from_be_bytes_mod_n(&n_bytes), Scalar::ZERO);
    assert_eq!(
        Scalar::from_be_bytes_mod_n(&hex32(KG_TABLE[15].0)),
        scalar_from_hex(KG_TABLE[15].0)
    );
    // Modular wrap identities at the boundary.
    assert_eq!(n_minus_1.add(Scalar::ONE), Scalar::ZERO);
    assert_eq!(n_minus_1.add(Scalar::from_u64(2)), Scalar::ONE);
    assert_eq!(Scalar::ZERO.sub(Scalar::ONE), n_minus_1);
    assert_eq!(n_minus_1.mul(n_minus_1), Scalar::ONE, "(-1)^2 mod N");
    assert_eq!(
        Scalar::from_u64(2).inv().mul(Scalar::from_u64(2)),
        Scalar::ONE
    );
    // inv(0) is defined as 0 by the pow ladder: must not panic.
    assert_eq!(Scalar::ZERO.inv(), Scalar::ZERO);
    assert_eq!(Fe::ZERO.inv(), Fe::ZERO);
    let p_minus_1 = Fe::ZERO.sub(Fe::ONE);
    assert_eq!(p_minus_1.add(Fe::ONE), Fe::ZERO);
    assert_eq!(p_minus_1.mul(p_minus_1), Fe::ONE, "(-1)^2 mod P");
    assert_eq!(Fe::from_u64(7).inv().mul(Fe::from_u64(7)), Fe::ONE);
    assert_eq!(Fe::ZERO.neg(), Fe::ZERO);
    // sqrt: 4 has roots +-2; 7 is a quadratic non-residue mod P (Legendre
    // symbol -1 by the bignum oracle), so sqrt must return None.
    let r = Fe::from_u64(4).sqrt().expect("sqrt(4)");
    assert!(r == Fe::from_u64(2) || r == Fe::from_u64(2).neg());
    assert_eq!(Fe::from_u64(7).sqrt(), None);
    assert_eq!(Fe::ZERO.sqrt(), Some(Fe::ZERO));
    // Limb codec round-trip at the extremes.
    assert_eq!(limbs_from_be(&limbs_to_be(&N)), N);
    assert_eq!(limbs_from_be(&limbs_to_be(&P)), P);
}

#[test]
fn secp256k1_small_value_differential_vs_u128() {
    // For operands < 2^63 every product fits in u128 and stays below both
    // moduli, so plain integer arithmetic is a fully independent oracle
    // for the limb code over randomized inputs.
    fn fe_low128(v: Fe) -> u128 {
        (v.0[0] as u128) | ((v.0[1] as u128) << 64)
    }
    fn sc_low128(v: Scalar) -> u128 {
        (v.0[0] as u128) | ((v.0[1] as u128) << 64)
    }
    let mut rng = XorShift(0x243f6a8885a308d3);
    for i in 0..512 {
        let x = rng.next() >> 1;
        let y = rng.next() >> 1;
        let (fx, fy) = (Fe::from_u64(x), Fe::from_u64(y));
        let sum = fx.add(fy);
        assert_eq!(fe_low128(sum), x as u128 + y as u128, "Fe add #{i}");
        assert_eq!((sum.0[2], sum.0[3]), (0, 0), "Fe add high limbs #{i}");
        let prod = fx.mul(fy);
        assert_eq!(fe_low128(prod), x as u128 * y as u128, "Fe mul #{i}");
        assert_eq!((prod.0[2], prod.0[3]), (0, 0), "Fe mul high limbs #{i}");
        let (sx, sy) = (Scalar::from_u64(x), Scalar::from_u64(y));
        assert_eq!(
            sc_low128(sx.add(sy)),
            x as u128 + y as u128,
            "Scalar add #{i}"
        );
        assert_eq!(
            sc_low128(sx.mul(sy)),
            x as u128 * y as u128,
            "Scalar mul #{i}"
        );
        // Subtraction staying non-negative in the integer oracle.
        if x >= y {
            assert_eq!(fx.sub(fy), Fe::from_u64(x - y), "Fe sub #{i}");
            assert_eq!(sx.sub(sy), Scalar::from_u64(x - y), "Scalar sub #{i}");
        }
    }
}

#[test]
fn secp256k1_invalid_point_encodings_rejected() {
    // Wrong lengths.
    assert!(AffinePoint::from_bytes(&[]).is_err());
    assert!(AffinePoint::from_bytes(&[0x02; 32]).is_err());
    assert!(AffinePoint::from_bytes(&[0x02; 34]).is_err());
    assert!(AffinePoint::from_bytes(&[0x02; 65]).is_err());
    // Bad prefix on an otherwise valid x.
    let mut bad = from_hex(KG_TABLE[0].1);
    bad[0] = 0x04;
    assert!(AffinePoint::from_bytes(&bad).is_err(), "0x04 prefix");
    bad[0] = 0x00;
    assert!(
        AffinePoint::from_bytes(&bad).is_err(),
        "0x00 prefix on nonzero x"
    );
    // x = P (out of field range) and x = 2^256 - 1.
    let mut xp = vec![0x02u8];
    xp.extend_from_slice(&limbs_to_be(&P));
    assert!(AffinePoint::from_bytes(&xp).is_err(), "x == P");
    let mut xf = vec![0x03u8];
    xf.extend_from_slice(&[0xff; 32]);
    assert!(AffinePoint::from_bytes(&xf).is_err(), "x == 2^256-1");
    // x = 0: y^2 = 7 is a non-residue mod P, so no point exists there.
    let mut x0 = vec![0x02u8];
    x0.extend_from_slice(&[0u8; 32]);
    assert!(AffinePoint::from_bytes(&x0).is_err(), "x == 0 non-residue");
    // The all-zero 33-byte string is this codec's infinity encoding.
    assert_eq!(
        AffinePoint::from_bytes(&[0u8; 33]),
        Ok(AffinePoint::INFINITY)
    );
    // Flipping the parity bit must yield the negation, not an error.
    let g = AffinePoint::from_bytes(&from_hex(KG_TABLE[0].1)).unwrap();
    let mut flipped = from_hex(KG_TABLE[0].1);
    flipped[0] = 0x03;
    assert_eq!(AffinePoint::from_bytes(&flipped).unwrap(), g.neg());
}

#[test]
fn secp256k1_pedersen_and_hash_to_curve_relations() {
    // Pedersen homomorphism is an independent algebraic relation between
    // the commitment helper and point addition.
    let r1 = scalar_from_hex(KG_TABLE[15].0);
    let r2 = scalar_from_hex(KG_TABLE[16].0);
    let lhs = point_add(pedersen_commit(40, r1), pedersen_commit(2, r2));
    assert_eq!(
        lhs,
        pedersen_commit(42, r1.add(r2)),
        "Pedersen homomorphism"
    );
    assert_eq!(pedersen_commit(0, Scalar::ZERO), AffinePoint::INFINITY);
    // Asset generators are distinct NUMS points per asset id.
    let g1 = asset_generator(1);
    let g2 = asset_generator(2);
    assert!(g1.is_on_curve() && g2.is_on_curve());
    assert_ne!(g1, g2);
    assert_ne!(
        pedersen_commit_asset(7, r1, 1),
        pedersen_commit_asset(7, r1, 2),
        "asset binding"
    );
    assert_eq!(
        pedersen_commit_asset(7, r1, 1),
        point_add(scalar_mul(Scalar::from_u64(7), g1), mul_g(r1)),
        "asset commitment expansion via non-CT path"
    );
    // hash_to_curve: deterministic, on-curve, domain-separated.
    let a1 = hash_to_curve(b"domain-a", b"data");
    let a2 = hash_to_curve(b"domain-a", b"data");
    let b1 = hash_to_curve(b"domain-b", b"data");
    assert_eq!(a1, a2);
    assert_ne!(a1, b1);
    assert!(a1.is_on_curve() && !a1.y.is_odd(), "even-y convention");
}

// ---------------------------------------------------------------------------
// ML-KEM-768 / X25519 - FIPS 203 section 7 + RFC 7748 negative surface
// (positive ACVP/X-Wing/RFC vectors: see crypto_reference_kats.rs)
// ---------------------------------------------------------------------------

#[test]
fn mlkem768_wrong_length_inputs_are_clean_errors() {
    let (ek, dk) = mlkem768_keygen(&[7u8; 32], &[9u8; 32]);
    let m = [3u8; 32];
    let (k, ct) = mlkem768_encaps(&ek, &m).expect("valid encaps");
    for bad_len in [
        0usize,
        1,
        MLKEM768_EK_BYTES - 1,
        MLKEM768_EK_BYTES + 1,
        2 * MLKEM768_EK_BYTES,
    ] {
        let bad = vec![0u8; bad_len];
        assert!(
            validate_mlkem768_ek(&bad).is_err(),
            "validate ek len {bad_len}"
        );
        assert!(
            mlkem768_encaps(&bad, &m).is_err(),
            "encaps ek len {bad_len}"
        );
    }
    for bad_len in [0usize, 1, MLKEM768_DK_BYTES - 1, MLKEM768_DK_BYTES + 1] {
        assert!(
            mlkem768_decaps(&vec![0u8; bad_len], &ct).is_err(),
            "decaps dk len {bad_len}"
        );
    }
    for bad_len in [0usize, 1, MLKEM768_CT_BYTES - 1, MLKEM768_CT_BYTES + 1] {
        assert!(
            mlkem768_decaps(&dk, &vec![0u8; bad_len]).is_err(),
            "decaps ct len {bad_len}"
        );
    }
    // Modulus check: an ek whose first coefficients encode >= Q (3329).
    let mut bad_ek = ek.clone();
    bad_ek[0] = 0xff;
    bad_ek[1] = 0x0f; // d1 = 0xff + 256*0x0f = 4095 >= 3329
    assert!(
        validate_mlkem768_ek(&bad_ek).is_err(),
        "coeff >= Q rejected"
    );
    assert!(mlkem768_encaps(&bad_ek, &m).is_err());
    // All-zero dk of correct length: embedded H(ek) check (FIPS 203 7.3)
    // must reject cleanly rather than returning a garbage secret.
    assert!(
        mlkem768_decaps(&vec![0u8; MLKEM768_DK_BYTES], &ct).is_err(),
        "zero dk"
    );
    // Tampering with the ek copy embedded in dk also breaks H(ek).
    let mut bad_dk = dk.clone();
    bad_dk[MLKEM768_DK_BYTES - 1] ^= 1; // inside trailing z seed: still Ok path? no - z is last 32
    let _ = mlkem768_decaps(&bad_dk, &ct); // must not panic either way
    let mut bad_dk2 = dk.clone();
    bad_dk2[384 * 3] ^= 1; // first byte of embedded ek
    assert!(
        mlkem768_decaps(&bad_dk2, &ct).is_err(),
        "embedded ek tamper"
    );
    // Keygen determinism (same seeds, same keys) anchors ACVP-style use.
    let (ek2, dk2) = mlkem768_keygen(&[7u8; 32], &[9u8; 32]);
    assert_eq!(ek, ek2);
    assert_eq!(dk, dk2);
    assert_eq!(mlkem768_decaps(&dk2, &ct).unwrap(), k);
}

#[test]
fn mlkem768_implicit_rejection_is_deterministic() {
    // FIPS 203: a modified ciphertext decapsulates to a pseudorandom
    // rejection secret - Ok(...), deterministic, and != the real secret.
    let (ek, dk) = mlkem768_keygen(&[11u8; 32], &[13u8; 32]);
    let (k, ct) = mlkem768_encaps(&ek, &[5u8; 32]).unwrap();
    for pos in [0usize, 1, MLKEM768_CT_BYTES / 2, MLKEM768_CT_BYTES - 1] {
        let mut bad = ct.clone();
        bad[pos] ^= 0x40;
        let r1 = mlkem768_decaps(&dk, &bad).expect("implicit rejection returns Ok");
        let r2 = mlkem768_decaps(&dk, &bad).unwrap();
        assert_eq!(r1, r2, "deterministic rejection secret at {pos}");
        assert_ne!(r1, k, "rejection secret differs at {pos}");
    }
    let zero_ct = vec![0u8; MLKEM768_CT_BYTES];
    let rz = mlkem768_decaps(&dk, &zero_ct).expect("zero ct: implicit rejection, no panic");
    assert_ne!(rz, k);
}

#[test]
fn pq_kem_hybrid_and_low_order_x25519_negatives() {
    let kp = derive_hybrid_pq_keypair(b"hybrid-vector-seed");
    let eph_sk = [21u8; 32];
    let (ss, eph_pk, ct) =
        hybrid_encaps_deterministic(&kp.x25519_pk, &kp.mlkem768_ek, &eph_sk, &[8u8; 32])
            .expect("valid hybrid encaps");
    assert_eq!(hybrid_decaps(&kp, &eph_pk, &ct).unwrap(), ss);
    // Wrong-length ML-KEM parts are clean errors through the hybrid layer.
    assert!(hybrid_decaps(&kp, &eph_pk, &ct[..ct.len() - 1]).is_err());
    assert!(hybrid_encaps_deterministic(
        &kp.x25519_pk,
        &kp.mlkem768_ek[..100],
        &eph_sk,
        &[8u8; 32]
    )
    .is_err());
    // RFC 7748 low-order points: the raw function yields the all-zero
    // output (per RFC), and the hybrid layer must reject it.
    assert_eq!(x25519(&eph_sk, &[0u8; 32]), [0u8; 32], "u = 0");
    let mut u1 = [0u8; 32];
    u1[0] = 1;
    assert_eq!(
        x25519(&eph_sk, &u1),
        [0u8; 32],
        "u = 1 (order-4 twist point)"
    );
    assert!(
        hybrid_encaps_deterministic(&[0u8; 32], &kp.mlkem768_ek, &eph_sk, &[8u8; 32]).is_err(),
        "low-order recipient pk rejected at encaps"
    );
    assert!(
        hybrid_decaps(&kp, &[0u8; 32], &ct).is_err(),
        "low-order ephemeral pk rejected at decaps"
    );
}
