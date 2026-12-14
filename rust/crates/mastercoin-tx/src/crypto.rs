//! Pure-Rust secp256k1 ECDSA (RFC 6979 deterministic k, BIP 62 low-S DER, WIF decoding,
//! and signature verification). Zero external dependencies.

use mastercoin_wire::base58;
use mastercoin_wire::hash::{hmac_sha256, sha256};
use mastercoin_wire::Network;

/// 256-bit unsigned integer stored as 4 little-endian u64 limbs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct U256([u64; 4]);

// secp256k1 field prime p = 2^256 - 2^32 - 977
const P: U256 = U256([
    0xFFFF_FFFE_FFFF_FC2F,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
]);

// secp256k1 group order n
const N: U256 = U256([
    0xBFD2_5E8C_D036_4141,
    0xBAAE_DCE6_AF48_A03B,
    0xFFFF_FFFF_FFFF_FFFE,
    0xFFFF_FFFF_FFFF_FFFF,
]);

// n / 2 (for BIP 62 low-S normalization)
const HALF_N: U256 = U256([
    0xDFE9_2F46_681B_20A0,
    0x5D57_6E73_57A4_501D,
    0xFFFF_FFFF_FFFF_FFFF,
    0x7FFF_FFFF_FFFF_FFFF,
]);

const GX: U256 = U256([
    0x59F2_815B_16F8_1798,
    0x029B_FCDB_2DCE_28D9,
    0x55A0_6295_CE87_0B07,
    0x79BE_667E_F9DC_BBAC,
]);

const GY: U256 = U256([
    0x9C47_D08F_FB10_D4B8,
    0xFD17_B448_A685_5419,
    0x5DA4_FBFC_0E11_08A8,
    0x483A_DA77_26A3_C465,
]);

impl U256 {
    const ZERO: U256 = U256([0, 0, 0, 0]);
    const ONE: U256 = U256([1, 0, 0, 0]);

    fn from_be_bytes(b: &[u8; 32]) -> Self {
        U256([
            u64::from_be_bytes([b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31]]),
            u64::from_be_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]),
            u64::from_be_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
            u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
        ])
    }

    fn to_be_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&self.0[3].to_be_bytes());
        out[8..16].copy_from_slice(&self.0[2].to_be_bytes());
        out[16..24].copy_from_slice(&self.0[1].to_be_bytes());
        out[24..32].copy_from_slice(&self.0[0].to_be_bytes());
        out
    }

    fn is_zero(&self) -> bool {
        self.0 == [0, 0, 0, 0]
    }

    fn is_odd(&self) -> bool {
        (self.0[0] & 1) == 1
    }

    fn bit(&self, i: usize) -> bool {
        ((self.0[i / 64] >> (i % 64)) & 1) == 1
    }

    fn cmp_u256(&self, other: &Self) -> std::cmp::Ordering {
        for i in (0..4).rev() {
            if self.0[i] != other.0[i] {
                return self.0[i].cmp(&other.0[i]);
            }
        }
        std::cmp::Ordering::Equal
    }

    fn add_raw(a: U256, b: U256) -> (U256, bool) {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for i in 0..4 {
            let sum = (a.0[i] as u128) + (b.0[i] as u128) + carry;
            out[i] = sum as u64;
            carry = sum >> 64;
        }
        (U256(out), carry != 0)
    }

    fn sub_raw(a: U256, b: U256) -> (U256, bool) {
        let mut out = [0u64; 4];
        let mut borrow = 0u128;
        for i in 0..4 {
            let ai = a.0[i] as u128;
            let bi = (b.0[i] as u128) + borrow;
            if ai >= bi {
                out[i] = (ai - bi) as u64;
                borrow = 0;
            } else {
                out[i] = ((1u128 << 64) + ai - bi) as u64;
                borrow = 1;
            }
        }
        (U256(out), borrow != 0)
    }

    fn add_mod(a: U256, b: U256, m: U256) -> U256 {
        let (sum, carry) = Self::add_raw(a, b);
        if carry || sum.cmp_u256(&m) != std::cmp::Ordering::Less {
            Self::sub_raw(sum, m).0
        } else {
            sum
        }
    }

    fn sub_mod(a: U256, b: U256, m: U256) -> U256 {
        let (diff, borrow) = Self::sub_raw(a, b);
        if borrow {
            Self::add_raw(diff, m).0
        } else {
            diff
        }
    }

    fn mul_mod(a: U256, b: U256, m: U256) -> U256 {
        // Double-and-add modulo m: simple, exact, and plenty fast for signing/verification.
        let mut res = U256::ZERO;
        let mut base = if a.cmp_u256(&m) != std::cmp::Ordering::Less {
            Self::sub_raw(a, m).0
        } else {
            a
        };
        for i in 0..256 {
            if b.bit(i) {
                res = Self::add_mod(res, base, m);
            }
            base = Self::add_mod(base, base, m);
        }
        res
    }

    fn pow_mod(mut base: U256, exp: U256, m: U256) -> U256 {
        let mut res = U256::ONE;
        for i in 0..256 {
            if exp.bit(i) {
                res = Self::mul_mod(res, base, m);
            }
            base = Self::mul_mod(base, base, m);
        }
        res
    }

    fn inv_mod(a: U256, m: U256) -> U256 {
        // Fermat's little theorem: a^(m-2) mod m (valid for prime P and prime N).
        let (exp, _) = Self::sub_raw(m, U256([2, 0, 0, 0]));
        Self::pow_mod(a, exp, m)
    }

    fn reduce_mod(mut a: U256, m: U256) -> U256 {
        while a.cmp_u256(&m) != std::cmp::Ordering::Less {
            a = Self::sub_raw(a, m).0;
        }
        a
    }
}

#[derive(Clone, Copy, Debug)]
struct Point {
    x: U256,
    y: U256,
    z: U256,
    infinity: bool,
}

impl Point {
    const INFINITY: Point = Point {
        x: U256::ZERO,
        y: U256::ONE,
        z: U256::ZERO,
        infinity: true,
    };

    fn generator() -> Self {
        Point {
            x: GX,
            y: GY,
            z: U256::ONE,
            infinity: false,
        }
    }

    fn from_compressed(bytes: &[u8; 33]) -> Result<Self, String> {
        let prefix = bytes[0];
        if prefix != 0x02 && prefix != 0x03 {
            return Err("invalid compressed pubkey prefix".to_string());
        }
        let mut x_bytes = [0u8; 32];
        x_bytes.copy_from_slice(&bytes[1..33]);
        let x = U256::from_be_bytes(&x_bytes);
        if x.cmp_u256(&P) != std::cmp::Ordering::Less {
            return Err("pubkey x >= p".to_string());
        }
        // y^2 = x^3 + 7 mod p
        let x2 = U256::mul_mod(x, x, P);
        let x3 = U256::mul_mod(x2, x, P);
        let rhs = U256::add_mod(x3, U256([7, 0, 0, 0]), P);
        // p ≡ 3 (mod 4), so sqrt(rhs) = rhs^((p+1)/4) mod p
        let exp = U256([
            0xFFFF_FFFF_BFFF_FF0C,
            0xFFFF_FFFF_FFFF_FFFF,
            0xFFFF_FFFF_FFFF_FFFF,
            0x3FFF_FFFF_FFFF_FFFF,
        ]);
        let mut y = U256::pow_mod(rhs, exp, P);
        if U256::mul_mod(y, y, P) != rhs {
            return Err("point not on secp256k1 curve".to_string());
        }
        let want_odd = prefix == 0x03;
        if y.is_odd() != want_odd {
            y = U256::sub_mod(U256::ZERO, y, P);
        }
        Ok(Point {
            x,
            y,
            z: U256::ONE,
            infinity: false,
        })
    }

    fn double(&self) -> Self {
        if self.infinity || self.y.is_zero() {
            return Point::INFINITY;
        }
        let y2 = U256::mul_mod(self.y, self.y, P);
        let s = U256::mul_mod(U256([4, 0, 0, 0]), U256::mul_mod(self.x, y2, P), P);
        let x2 = U256::mul_mod(self.x, self.x, P);
        let m = U256::mul_mod(U256([3, 0, 0, 0]), x2, P);
        let m2 = U256::mul_mod(m, m, P);
        let two_s = U256::add_mod(s, s, P);
        let x3 = U256::sub_mod(m2, two_s, P);
        let y4 = U256::mul_mod(y2, y2, P);
        let eight_y4 = U256::mul_mod(U256([8, 0, 0, 0]), y4, P);
        let y3 = U256::sub_mod(U256::mul_mod(m, U256::sub_mod(s, x3, P), P), eight_y4, P);
        let z3 = U256::mul_mod(U256([2, 0, 0, 0]), U256::mul_mod(self.y, self.z, P), P);
        Point {
            x: x3,
            y: y3,
            z: z3,
            infinity: false,
        }
    }

    fn add(&self, other: &Self) -> Self {
        if self.infinity {
            return *other;
        }
        if other.infinity {
            return *self;
        }
        let z1z1 = U256::mul_mod(self.z, self.z, P);
        let z2z2 = U256::mul_mod(other.z, other.z, P);
        let u1 = U256::mul_mod(self.x, z2z2, P);
        let u2 = U256::mul_mod(other.x, z1z1, P);
        let s1 = U256::mul_mod(self.y, U256::mul_mod(other.z, z2z2, P), P);
        let s2 = U256::mul_mod(other.y, U256::mul_mod(self.z, z1z1, P), P);
        if u1 == u2 {
            if s1 == s2 {
                return self.double();
            } else {
                return Point::INFINITY;
            }
        }
        let h = U256::sub_mod(u2, u1, P);
        let r = U256::sub_mod(s2, s1, P);
        let h2 = U256::mul_mod(h, h, P);
        let h3 = U256::mul_mod(h2, h, P);
        let u1h2 = U256::mul_mod(u1, h2, P);
        let x3 = U256::sub_mod(
            U256::sub_mod(U256::mul_mod(r, r, P), h3, P),
            U256::add_mod(u1h2, u1h2, P),
            P,
        );
        let y3 = U256::sub_mod(
            U256::mul_mod(r, U256::sub_mod(u1h2, x3, P), P),
            U256::mul_mod(s1, h3, P),
            P,
        );
        let z3 = U256::mul_mod(U256::mul_mod(self.z, other.z, P), h, P);
        Point {
            x: x3,
            y: y3,
            z: z3,
            infinity: false,
        }
    }

    fn mul_scalar(&self, k: U256) -> Self {
        let mut res = Point::INFINITY;
        let mut acc = *self;
        for i in 0..256 {
            if k.bit(i) {
                res = res.add(&acc);
            }
            acc = acc.double();
        }
        res
    }

    fn to_affine(&self) -> Option<(U256, U256)> {
        if self.infinity || self.z.is_zero() {
            return None;
        }
        let z_inv = U256::inv_mod(self.z, P);
        let z_inv2 = U256::mul_mod(z_inv, z_inv, P);
        let z_inv3 = U256::mul_mod(z_inv2, z_inv, P);
        let x = U256::mul_mod(self.x, z_inv2, P);
        let y = U256::mul_mod(self.y, z_inv3, P);
        Some((x, y))
    }

    fn to_compressed(&self) -> Option<[u8; 33]> {
        let (x, y) = self.to_affine()?;
        let mut out = [0u8; 33];
        out[0] = if y.is_odd() { 0x03 } else { 0x02 };
        out[1..33].copy_from_slice(&x.to_be_bytes());
        Some(out)
    }

    fn to_uncompressed(&self) -> Option<[u8; 65]> {
        let (x, y) = self.to_affine()?;
        let mut out = [0u8; 65];
        out[0] = 0x04;
        out[1..33].copy_from_slice(&x.to_be_bytes());
        out[33..65].copy_from_slice(&y.to_be_bytes());
        Some(out)
    }

    fn from_sec1(bytes: &[u8]) -> Result<Self, String> {
        match bytes.len() {
            33 => {
                let mut arr = [0u8; 33];
                arr.copy_from_slice(bytes);
                Self::from_compressed(&arr)
            }
            65 if bytes[0] == 0x04 => {
                let mut xb = [0u8; 32];
                let mut yb = [0u8; 32];
                xb.copy_from_slice(&bytes[1..33]);
                yb.copy_from_slice(&bytes[33..65]);
                let x = U256::from_be_bytes(&xb);
                let y = U256::from_be_bytes(&yb);
                if x.cmp_u256(&P) != std::cmp::Ordering::Less
                    || y.cmp_u256(&P) != std::cmp::Ordering::Less
                {
                    return Err("uncompressed pubkey coordinate >= p".to_string());
                }
                let x2 = U256::mul_mod(x, x, P);
                let x3 = U256::mul_mod(x2, x, P);
                let rhs = U256::add_mod(x3, U256([7, 0, 0, 0]), P);
                if U256::mul_mod(y, y, P) != rhs {
                    return Err("uncompressed point not on secp256k1 curve".to_string());
                }
                Ok(Point {
                    x,
                    y,
                    z: U256::ONE,
                    infinity: false,
                })
            }
            _ => Err("invalid SEC1 public key encoding".to_string()),
        }
    }
}

/// Validate that a 33-byte SEC1 compressed public key lies on the secp256k1 curve.
pub fn validate_compressed_pubkey(pubkey: &[u8; 33]) -> Result<(), String> {
    Point::from_compressed(pubkey).map(|_| ())
}

/// Validate a 33-byte compressed or 65-byte uncompressed SEC1 `secp256k1` public key and derive
/// its canonical `(compressed_33, uncompressed_65, bip86_taproot_xonly)` encodings.
pub fn expand_sec1_pubkey_derivations(
    sec1: &[u8],
) -> Result<([u8; 33], [u8; 65], Option<[u8; 32]>), String> {
    let pt = Point::from_sec1(sec1)?;
    let comp = pt.to_compressed().ok_or("pubkey point at infinity")?;
    let uncomp = pt.to_uncompressed().ok_or("pubkey point at infinity")?;
    let mut even_pk33 = [0u8; 33];
    even_pk33[0] = 0x02;
    even_pk33[1..33].copy_from_slice(&comp[1..33]);
    let taproot_xonly = if let Ok(p_even) = Point::from_compressed(&even_pk33) {
        let tweak = U256::from_be_bytes(&tagged_hash("TapTweak", &comp[1..33]));
        if tweak.cmp_u256(&N) == std::cmp::Ordering::Less {
            p_even
                .add(&Point::generator().mul_scalar(tweak))
                .to_affine()
                .map(|(qx, _)| qx.to_be_bytes())
        } else {
            None
        }
    } else {
        None
    };
    Ok((comp, uncomp, taproot_xonly))
}

/// Decoded Bitcoin private key (redacted `Debug`, zeroized on `Drop`).
#[derive(Clone)]
pub struct SecretKey {
    bytes: [u8; 32],
    pub compressed: bool,
    pub network: Network,
}

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretKey")
            .field("bytes", &"<redacted>")
            .field("compressed", &self.compressed)
            .field("network", &self.network)
            .finish()
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        for b in &mut self.bytes {
            // SAFETY: `&mut self.bytes` is valid and aligned for `u8`.
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

impl SecretKey {
    pub fn from_bytes(bytes: [u8; 32], network: Network) -> Result<Self, String> {
        let s = U256::from_be_bytes(&bytes);
        if s.is_zero() || s.cmp_u256(&N) != std::cmp::Ordering::Less {
            return Err("secret key out of range [1, n-1]".to_string());
        }
        Ok(Self {
            bytes,
            compressed: true,
            network,
        })
    }

    /// Decode a Bitcoin WIF private key (compressed or uncompressed, mainnet or testnet/regtest).
    pub fn from_wif(wif: &str) -> Result<Self, String> {
        let raw = base58::decode_check(wif).map_err(|e| format!("invalid WIF: {}", e))?;
        let (network, compressed) = match (raw.first().copied(), raw.len()) {
            (Some(0x80), 34) if raw[33] == 0x01 => (Network::Mainnet, true),
            (Some(0x80), 33) => (Network::Mainnet, false),
            (Some(0xef), 34) if raw[33] == 0x01 => (Network::Testnet, true),
            (Some(0xef), 33) => (Network::Testnet, false),
            _ => return Err("unsupported WIF version or length".to_string()),
        };
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&raw[1..33]);
        let s = U256::from_be_bytes(&bytes);
        if s.is_zero() || s.cmp_u256(&N) != std::cmp::Ordering::Less {
            return Err("WIF key scalar out of range".to_string());
        }
        Ok(Self {
            bytes,
            compressed,
            network,
        })
    }

    pub fn to_wif(&self) -> String {
        let mut buf = Vec::with_capacity(34);
        buf.push(self.network.wif_version());
        buf.extend_from_slice(&self.bytes);
        if self.compressed {
            buf.push(0x01);
        }
        let wif = base58::encode_check(&buf);
        for b in &mut buf {
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        wif
    }

    pub fn compressed_pubkey(&self) -> [u8; 33] {
        let sk = U256::from_be_bytes(&self.bytes);
        Point::generator()
            .mul_scalar(sk)
            .to_compressed()
            .expect("valid secret key produces valid pubkey")
    }

    pub fn uncompressed_pubkey(&self) -> [u8; 65] {
        let sk = U256::from_be_bytes(&self.bytes);
        Point::generator()
            .mul_scalar(sk)
            .to_uncompressed()
            .expect("valid secret key produces valid pubkey")
    }

    /// Return the SEC1 public key bytes matching `self.compressed` (33 bytes or 65 bytes).
    pub fn sec1_pubkey_bytes(&self) -> Vec<u8> {
        if self.compressed {
            self.compressed_pubkey().to_vec()
        } else {
            self.uncompressed_pubkey().to_vec()
        }
    }

    /// Deterministic RFC 6979 ECDSA signing with BIP 62 low-S normalization, returning DER bytes.
    pub fn sign_ecdsa_der(&self, msg_hash: &[u8; 32]) -> Vec<u8> {
        let d = U256::from_be_bytes(&self.bytes);
        let z = U256::reduce_mod(U256::from_be_bytes(msg_hash), N);
        let h1 = z.to_be_bytes();

        let mut v = [0x01u8; 32];
        let mut k_mac = [0x00u8; 32];

        let mut msg = Vec::with_capacity(32 + 1 + 32 + 32);
        msg.extend_from_slice(&v);
        msg.push(0x00);
        msg.extend_from_slice(&self.bytes);
        msg.extend_from_slice(&h1);
        k_mac = hmac_sha256(&k_mac, &msg);
        v = hmac_sha256(&k_mac, &v);

        msg.clear();
        msg.extend_from_slice(&v);
        msg.push(0x01);
        msg.extend_from_slice(&self.bytes);
        msg.extend_from_slice(&h1);
        k_mac = hmac_sha256(&k_mac, &msg);
        v = hmac_sha256(&k_mac, &v);
        for b in &mut msg {
            unsafe { std::ptr::write_volatile(b, 0) };
        }

        loop {
            v = hmac_sha256(&k_mac, &v);
            let k = U256::from_be_bytes(&v);
            if !k.is_zero() && k.cmp_u256(&N) == std::cmp::Ordering::Less {
                if let Some((rx, _)) = Point::generator().mul_scalar(k).to_affine() {
                    let r = U256::reduce_mod(rx, N);
                    if !r.is_zero() {
                        let k_inv = U256::inv_mod(k, N);
                        let rd = U256::mul_mod(r, d, N);
                        let z_plus_rd = U256::add_mod(z, rd, N);
                        let mut s = U256::mul_mod(k_inv, z_plus_rd, N);
                        if !s.is_zero() {
                            // BIP 62 low-S canonicalization
                            if s.cmp_u256(&HALF_N) == std::cmp::Ordering::Greater {
                                s = U256::sub_raw(N, s).0;
                            }
                            return encode_der_sig(&r.to_be_bytes(), &s.to_be_bytes());
                        }
                    }
                }
            }
            let mut retry = [0u8; 33];
            retry[..32].copy_from_slice(&v);
            retry[32] = 0x00;
            k_mac = hmac_sha256(&k_mac, &retry);
            v = hmac_sha256(&k_mac, &v);
        }
    }

    /// Derive the BIP-341 / BIP-86 Taproot key-path tweaked 32-byte x-only output public key
    /// (`Q = P_even + tagged_hash("TapTweak", P_x) * G`).
    pub fn taproot_output_xonly(&self) -> [u8; 32] {
        let d = U256::from_be_bytes(&self.bytes);
        let (px, py) = Point::generator()
            .mul_scalar(d)
            .to_affine()
            .expect("valid secret key produces valid pubkey");
        let d0 = if py.is_odd() { U256::sub_raw(N, d).0 } else { d };
        let px_bytes = px.to_be_bytes();
        let tweak = U256::from_be_bytes(&tagged_hash("TapTweak", &px_bytes));
        assert!(
            tweak.cmp_u256(&N) == std::cmp::Ordering::Less,
            "TapTweak scalar out of range"
        );
        let d_tweaked = U256::add_mod(d0, tweak, N);
        assert!(!d_tweaked.is_zero(), "tweaked Taproot key is zero");
        let (qx, _) = Point::generator()
            .mul_scalar(d_tweaked)
            .to_affine()
            .expect("valid tweaked key produces valid point");
        qx.to_be_bytes()
    }

    /// Sign a 32-byte BIP-341 sighash using the BIP-341 key-path tweaked secret key
    /// and deterministic BIP-340 Schnorr (`aux_rand = [0u8; 32]`), returning a 64-byte signature.
    pub fn sign_bip340_taproot_keypath(&self, msg: &[u8; 32]) -> Result<[u8; 64], String> {
        let d = U256::from_be_bytes(&self.bytes);
        let (px, py) = Point::generator()
            .mul_scalar(d)
            .to_affine()
            .ok_or("invalid internal secret key")?;
        let d0 = if py.is_odd() { U256::sub_raw(N, d).0 } else { d };
        let px_bytes = px.to_be_bytes();
        let tweak = U256::from_be_bytes(&tagged_hash("TapTweak", &px_bytes));
        if tweak.cmp_u256(&N) != std::cmp::Ordering::Less {
            return Err("TapTweak scalar >= n".to_string());
        }
        let d_tweaked_raw = U256::add_mod(d0, tweak, N);
        if d_tweaked_raw.is_zero() {
            return Err("tweaked Taproot secret key is zero".to_string());
        }
        let (qx, qy) = Point::generator()
            .mul_scalar(d_tweaked_raw)
            .to_affine()
            .ok_or("tweaked Taproot point at infinity")?;
        let d_eff = if qy.is_odd() {
            U256::sub_raw(N, d_tweaked_raw).0
        } else {
            d_tweaked_raw
        };
        let qx_bytes = qx.to_be_bytes();
        let mut d_bytes = d_eff.to_be_bytes();

        // BIP-340 deterministic nonce with aux_rand = 0^32
        let aux_hash = tagged_hash("BIP0340/aux", &[0u8; 32]);
        let mut t_xor = [0u8; 32];
        for i in 0..32 {
            t_xor[i] = d_bytes[i] ^ aux_hash[i];
        }
        for b in &mut d_bytes {
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);

        let mut nonce_pre = [0u8; 96];
        nonce_pre[..32].copy_from_slice(&t_xor);
        nonce_pre[32..64].copy_from_slice(&qx_bytes);
        nonce_pre[64..96].copy_from_slice(msg);
        let rand = tagged_hash("BIP0340/nonce", &nonce_pre);
        for b in &mut t_xor {
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        for b in &mut nonce_pre[..32] {
            unsafe { std::ptr::write_volatile(b, 0) };
        }

        let k0 = U256::reduce_mod(U256::from_be_bytes(&rand), N);
        if k0.is_zero() {
            return Err("BIP-340 nonce k0 == 0".to_string());
        }
        let (rx, ry) = Point::generator()
            .mul_scalar(k0)
            .to_affine()
            .ok_or("BIP-340 R at infinity")?;
        let k = if ry.is_odd() { U256::sub_raw(N, k0).0 } else { k0 };
        let rx_bytes = rx.to_be_bytes();

        let mut chal_pre = [0u8; 96];
        chal_pre[..32].copy_from_slice(&rx_bytes);
        chal_pre[32..64].copy_from_slice(&qx_bytes);
        chal_pre[64..96].copy_from_slice(msg);
        let e = U256::reduce_mod(U256::from_be_bytes(&tagged_hash("BIP0340/challenge", &chal_pre)), N);

        let ed = U256::mul_mod(e, d_eff, N);
        let s = U256::add_mod(k, ed, N);
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&rx_bytes);
        sig[32..].copy_from_slice(&s.to_be_bytes());
        Ok(sig)
    }

    /// Derive an additive tweaked secret key `d' = (d + tweak) mod n` (BIP-32 / stealth style).
    /// Matches [`tweak_compressed_pubkey_add`] non-interactively so counterparties can derive
    /// fresh per-trade pubkeys from a static pubkey while only the key holder derives `d'`.
    pub fn tweak_add(&self, tweak: &[u8; 32]) -> Result<Self, String> {
        let t = U256::from_be_bytes(tweak);
        if t.is_zero() || t.cmp_u256(&N) != std::cmp::Ordering::Less {
            return Err("tweak scalar out of range [1, n-1]".to_string());
        }
        let d = U256::from_be_bytes(&self.bytes);
        let d_prime = U256::add_mod(d, t, N);
        if d_prime.is_zero() {
            return Err("tweaked secret key reduced to zero".to_string());
        }
        let mut out_bytes = d_prime.to_be_bytes();
        let res = Self {
            bytes: out_bytes,
            compressed: self.compressed,
            network: self.network,
        };
        for b in &mut out_bytes {
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        Ok(res)
    }

    /// Compute a domain-separated secp256k1 ECDH shared secret `tagged_hash("Mastercoin/ECDH/v1", d * Q)`.
    pub fn ecdh_shared_secret(&self, peer_pubkey: &[u8; 33]) -> Result<[u8; 32], String> {
        let peer_pt = Point::from_compressed(peer_pubkey)?;
        let d = U256::from_be_bytes(&self.bytes);
        let mut shared_compressed = peer_pt
            .mul_scalar(d)
            .to_compressed()
            .ok_or_else(|| "ECDH shared point at infinity".to_string())?;
        let secret = tagged_hash("Mastercoin/ECDH/v1", &shared_compressed);
        for b in &mut shared_compressed {
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        Ok(secret)
    }

    /// Blind Schnorr issuer signing step: `s = (k + blinded_c * d) mod n`.
    ///
    /// Consumes `nonce_sk` (`k`) by value to enforce single-use via Rust move semantics and
    /// immediate `Drop` zeroization. Issuers must still process blind signing sessions
    /// sequentially (no concurrent open nonces) to prevent ROS / Wagner concurrency attacks.
    pub fn blind_schnorr_sign(
        &self,
        nonce_sk: SecretKey,
        blinded_c: &[u8; 32],
    ) -> Result<[u8; 32], String> {
        let c = U256::from_be_bytes(blinded_c);
        if c.is_zero() || c.cmp_u256(&N) != std::cmp::Ordering::Less {
            return Err("blinded challenge out of range [1, n-1]".to_string());
        }
        let mut k = U256::from_be_bytes(&nonce_sk.bytes);
        let mut d = U256::from_be_bytes(&self.bytes);
        // Pass public `c` as the multiplier so the double-and-add bit loop depends on `c`, not `d`.
        let mut cd = U256::mul_mod(d, c, N);
        let s = U256::add_mod(k, cd, N);
        // Zeroize sensitive stack scalars before returning (and `nonce_sk` drops/zeroizes here).
        unsafe {
            std::ptr::write_volatile(&mut k, U256::ZERO);
            std::ptr::write_volatile(&mut d, U256::ZERO);
            std::ptr::write_volatile(&mut cd, U256::ZERO);
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        if s.is_zero() {
            return Err("blind Schnorr signature scalar reduced to zero".to_string());
        }
        Ok(s.to_be_bytes())
    }
}

/// Blind Schnorr requester blinding step:
/// computes `R' = R + alpha*G + beta*P`, `c' = H("Mastercoin/BlindSchnorr/v1", R' || P || msg_hash) mod n`,
/// and returns `(R', blinded_c = (c' + beta) mod n)`.
pub fn blind_schnorr_blind_challenge(
    issuer_pubkey: &[u8; 33],
    issuer_r: &[u8; 33],
    msg_hash: &[u8; 32],
    alpha: &[u8; 32],
    beta: &[u8; 32],
) -> Result<([u8; 33], [u8; 32]), String> {
    let p_pt = Point::from_compressed(issuer_pubkey)?;
    let r_pt = Point::from_compressed(issuer_r)?;
    let mut a = U256::from_be_bytes(alpha);
    let mut b = U256::from_be_bytes(beta);
    let clear = |a: &mut U256, b: &mut U256| {
        unsafe {
            std::ptr::write_volatile(a, U256::ZERO);
            std::ptr::write_volatile(b, U256::ZERO);
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    };
    if a.is_zero() || a.cmp_u256(&N) != std::cmp::Ordering::Less {
        clear(&mut a, &mut b);
        return Err("blinding factor alpha out of range [1, n-1]".to_string());
    }
    if b.is_zero() || b.cmp_u256(&N) != std::cmp::Ordering::Less {
        clear(&mut a, &mut b);
        return Err("blinding factor beta out of range [1, n-1]".to_string());
    }
    let r_prime_pt = r_pt
        .add(&Point::generator().mul_scalar(a))
        .add(&p_pt.mul_scalar(b));
    let Some(r_prime) = r_prime_pt.to_compressed() else {
        clear(&mut a, &mut b);
        return Err("blinded nonce R' is point at infinity".to_string());
    };

    let mut pre = [0u8; 33 + 33 + 32];
    pre[0..33].copy_from_slice(&r_prime);
    pre[33..66].copy_from_slice(issuer_pubkey);
    pre[66..98].copy_from_slice(msg_hash);
    let c_prime = U256::reduce_mod(
        U256::from_be_bytes(&tagged_hash("Mastercoin/BlindSchnorr/v1", &pre)),
        N,
    );
    let blinded_c = U256::add_mod(c_prime, b, N);
    clear(&mut a, &mut b);
    if c_prime.is_zero() {
        return Err("unblinded challenge c' reduced to zero".to_string());
    }
    if blinded_c.is_zero() {
        return Err("blinded challenge c reduced to zero".to_string());
    }
    Ok((r_prime, blinded_c.to_be_bytes()))
}

/// Blind Schnorr requester unblinding step: `s' = (s + alpha) mod n`.
pub fn blind_schnorr_unblind(blind_s: &[u8; 32], alpha: &[u8; 32]) -> Result<[u8; 32], String> {
    let s = U256::from_be_bytes(blind_s);
    let mut a = U256::from_be_bytes(alpha);
    if s.is_zero() || s.cmp_u256(&N) != std::cmp::Ordering::Less {
        unsafe { std::ptr::write_volatile(&mut a, U256::ZERO) };
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        return Err("blind signature scalar s out of range [1, n-1]".to_string());
    }
    if a.is_zero() || a.cmp_u256(&N) != std::cmp::Ordering::Less {
        unsafe { std::ptr::write_volatile(&mut a, U256::ZERO) };
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        return Err("blinding factor alpha out of range [1, n-1]".to_string());
    }
    let s_prime = U256::add_mod(s, a, N);
    unsafe { std::ptr::write_volatile(&mut a, U256::ZERO) };
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    if s_prime.is_zero() {
        return Err("unblinded signature scalar s' reduced to zero".to_string());
    }
    Ok(s_prime.to_be_bytes())
}

/// Verifies an unblinded Blind Schnorr signature `(r_prime, s_prime)` against `issuer_pubkey` and `msg_hash`:
/// checks `s' * G == R' + c' * P` where `c' = H("Mastercoin/BlindSchnorr/v1", R' || P || msg_hash) mod n`.
pub fn verify_blind_schnorr(
    issuer_pubkey: &[u8; 33],
    msg_hash: &[u8; 32],
    r_prime: &[u8; 33],
    s_prime: &[u8; 32],
) -> Result<bool, String> {
    let p_pt = Point::from_compressed(issuer_pubkey)?;
    let r_pt = Point::from_compressed(r_prime)?;
    let s = U256::from_be_bytes(s_prime);
    if s.is_zero() || s.cmp_u256(&N) != std::cmp::Ordering::Less {
        return Ok(false);
    }

    let mut pre = [0u8; 33 + 33 + 32];
    pre[0..33].copy_from_slice(r_prime);
    pre[33..66].copy_from_slice(issuer_pubkey);
    pre[66..98].copy_from_slice(msg_hash);
    let c_prime = U256::reduce_mod(
        U256::from_be_bytes(&tagged_hash("Mastercoin/BlindSchnorr/v1", &pre)),
        N,
    );
    if c_prime.is_zero() {
        return Ok(false);
    }

    let lhs = Point::generator().mul_scalar(s).to_compressed();
    let rhs = r_pt.add(&p_pt.mul_scalar(c_prime)).to_compressed();
    Ok(lhs.is_some() && lhs == rhs)
}

/// Derive a tweaked compressed public key `P' = P + tweak * G` non-interactively.
/// Rejects off-curve inputs, out-of-range tweaks, and the point at infinity.
pub fn tweak_compressed_pubkey_add(
    pubkey: &[u8; 33],
    tweak: &[u8; 32],
) -> Result<[u8; 33], String> {
    let t = U256::from_be_bytes(tweak);
    if t.is_zero() || t.cmp_u256(&N) != std::cmp::Ordering::Less {
        return Err("tweak scalar out of range [1, n-1]".to_string());
    }
    let p = Point::from_compressed(pubkey)?;
    let tg = Point::generator().mul_scalar(t);
    p.add(&tg)
        .to_compressed()
        .ok_or_else(|| "tweaked public key is point at infinity".to_string())
}

/// BIP-340 / BIP-341 tagged SHA-256 hash: `SHA256(SHA256(tag) || SHA256(tag) || data)`.
pub fn tagged_hash(tag: &str, data: &[u8]) -> [u8; 32] {
    let tag_hash = sha256(tag.as_bytes());
    let mut pre = Vec::with_capacity(64 + data.len());
    pre.extend_from_slice(&tag_hash);
    pre.extend_from_slice(&tag_hash);
    pre.extend_from_slice(data);
    let out = sha256(&pre);
    for b in &mut pre {
        // SAFETY: `b` is a valid, aligned mutable reference to a `u8`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    out
}

/// Verify a 64-byte BIP-340 Schnorr signature against a 32-byte x-only public key and 32-byte message.
pub fn verify_bip340_schnorr(
    xonly_pubkey: &[u8; 32],
    msg: &[u8; 32],
    sig: &[u8; 64],
) -> Result<bool, String> {
    let mut comp = [0u8; 33];
    comp[0] = 0x02; // even Y lift per BIP-340
    comp[1..].copy_from_slice(xonly_pubkey);
    let pk_pt = Point::from_compressed(&comp)?;

    let mut r_bytes = [0u8; 32];
    let mut s_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&sig[..32]);
    s_bytes.copy_from_slice(&sig[32..]);
    let r = U256::from_be_bytes(&r_bytes);
    let s = U256::from_be_bytes(&s_bytes);
    if r.cmp_u256(&P) != std::cmp::Ordering::Less {
        return Ok(false);
    }
    if s.cmp_u256(&N) != std::cmp::Ordering::Less {
        return Ok(false);
    }

    let mut chal_pre = [0u8; 96];
    chal_pre[..32].copy_from_slice(&r_bytes);
    chal_pre[32..64].copy_from_slice(xonly_pubkey);
    chal_pre[64..96].copy_from_slice(msg);
    let e = U256::reduce_mod(U256::from_be_bytes(&tagged_hash("BIP0340/challenge", &chal_pre)), N);

    // R = s*G - e*P = s*G + (N - e)*P
    let sg = Point::generator().mul_scalar(s);
    let r_pt = if e.is_zero() {
        sg
    } else {
        let neg_e = U256::sub_raw(N, e).0;
        sg.add(&pk_pt.mul_scalar(neg_e))
    };
    let Some((rx, ry)) = r_pt.to_affine() else {
        return Ok(false);
    };
    Ok(!ry.is_odd() && rx == r)
}

fn encode_der_int(be: &[u8; 32]) -> Vec<u8> {
    let mut start = 0;
    while start < 31 && be[start] == 0 {
        start += 1;
    }
    let slice = &be[start..];
    let need_pad = (slice[0] & 0x80) != 0;
    let mut out = Vec::with_capacity(2 + slice.len() + usize::from(need_pad));
    out.push(0x02);
    out.push((slice.len() + usize::from(need_pad)) as u8);
    if need_pad {
        out.push(0x00);
    }
    out.extend_from_slice(slice);
    out
}

pub fn encode_der_sig(r: &[u8; 32], s: &[u8; 32]) -> Vec<u8> {
    let dr = encode_der_int(r);
    let ds = encode_der_int(s);
    let mut out = Vec::with_capacity(2 + dr.len() + ds.len());
    out.push(0x30);
    out.push((dr.len() + ds.len()) as u8);
    out.extend_from_slice(&dr);
    out.extend_from_slice(&ds);
    out
}

fn decode_der_sig(der: &[u8]) -> Result<(U256, U256), String> {
    // Strict BIP-66 DER validation
    if der.len() < 8 || der.len() > 72 || der[0] != 0x30 || (der[1] as usize) + 2 != der.len() {
        return Err("malformed BIP66 DER sequence".to_string());
    }
    let mut pos = 2;
    let read_int = |pos: &mut usize| -> Result<U256, String> {
        if *pos + 2 > der.len() || der[*pos] != 0x02 {
            return Err("expected DER integer".to_string());
        }
        let len = der[*pos + 1] as usize;
        *pos += 2;
        if len == 0 || *pos + len > der.len() {
            return Err("invalid DER integer length".to_string());
        }
        let slice = &der[*pos..*pos + len];
        *pos += len;
        if (slice[0] & 0x80) != 0 {
            return Err("negative DER integer is invalid under BIP66".to_string());
        }
        if slice[0] == 0x00 && (slice.len() == 1 || (slice[1] & 0x80) == 0) {
            return Err("non-minimal leading zero in BIP66 DER integer".to_string());
        }
        let trimmed = if slice[0] == 0x00 { &slice[1..] } else { slice };
        if trimmed.len() > 32 {
            return Err("DER integer > 32 bytes".to_string());
        }
        let mut buf = [0u8; 32];
        buf[32 - trimmed.len()..].copy_from_slice(trimmed);
        Ok(U256::from_be_bytes(&buf))
    };
    let r = read_int(&mut pos)?;
    let s = read_int(&mut pos)?;
    if pos != der.len() {
        return Err("trailing bytes in DER signature".to_string());
    }
    Ok((r, s))
}

/// Verify a strict BIP-66 + BIP-62/146 low-S DER ECDSA signature against a SEC1 pubkey (33 or 65 bytes).
pub fn verify_ecdsa_der_sec1(
    pubkey: &[u8],
    msg_hash: &[u8; 32],
    der: &[u8],
) -> Result<bool, String> {
    let (r, s) = decode_der_sig(der)?;
    if r.is_zero()
        || s.is_zero()
        || r.cmp_u256(&N) != std::cmp::Ordering::Less
        || s.cmp_u256(&HALF_N) == std::cmp::Ordering::Greater
    {
        return Ok(false);
    }
    let q = Point::from_sec1(pubkey)?;
    let z = U256::reduce_mod(U256::from_be_bytes(msg_hash), N);
    let w = U256::inv_mod(s, N);
    let u1 = U256::mul_mod(z, w, N);
    let u2 = U256::mul_mod(r, w, N);
    let p = Point::generator().mul_scalar(u1).add(&q.mul_scalar(u2));
    match p.to_affine() {
        Some((x, _)) => Ok(U256::reduce_mod(x, N) == r),
        None => Ok(false),
    }
}

/// Verify a strict BIP-66 + BIP-62/146 low-S DER-encoded secp256k1 ECDSA signature against a compressed pubkey.
pub fn verify_ecdsa_der(pubkey: &[u8; 33], msg_hash: &[u8; 32], der: &[u8]) -> Result<bool, String> {
    verify_ecdsa_der_sec1(pubkey, msg_hash, der)
}

/// Domain tag for Chaum-Pedersen DLEQ proof in multiplicative secp256k1 ECDSA adaptor signatures.
pub const ECDSA_ADAPTOR_DLEQ_TAG: &str = "Mastercoin:ECDSA:Adaptor:DLEQ:v1";

/// Multiplicative secp256k1 ECDSA adaptor signature with Chaum-Pedersen DLEQ proof
/// (`doc/mastercoin/L2-CONDITIONAL-CONTRACTS.md` §2.1 & §3.2 Mode A1).
///
/// Proves `R = k * G`, `R' = k * T`, and `s_hat = k^-1 * (z + x(R') * sk) mod n`.
/// Revealing `t` (`T = t * G`) decrypts `s = s_hat * t^-1 mod n` (BIP-62 low-S normalized)
/// into a standard valid Bitcoin ECDSA DER signature accepted by Bitcoin Core & `omnicored`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EcdsaAdaptorSig {
    /// Unadapted nonce point `R = k * G` (33-byte compressed SEC1).
    pub r_point: [u8; 33],
    /// Adapted nonce point `R' = k * T` (33-byte compressed SEC1).
    pub r_adapted: [u8; 33],
    /// Pre-signature scalar `s_hat = k^-1 * (z + r * sk) mod n`.
    pub s_hat: [u8; 32],
    /// Chaum-Pedersen DLEQ challenge scalar `c`.
    pub dleq_c: [u8; 32],
    /// Chaum-Pedersen DLEQ response scalar `z = (w + c * k) mod n`.
    pub dleq_z: [u8; 32],
}

fn parse_nonzero_scalar_lt_n(bytes: &[u8; 32], label: &str) -> Result<U256, String> {
    let v = U256::from_be_bytes(bytes);
    if v.is_zero() || v.cmp_u256(&N) != std::cmp::Ordering::Less {
        return Err(format!("{} must be in 1..n", label));
    }
    Ok(v)
}

fn dleq_challenge(
    t_bytes: &[u8; 33],
    r_bytes: &[u8; 33],
    r_adapted_bytes: &[u8; 33],
    a1_bytes: &[u8; 33],
    a2_bytes: &[u8; 33],
) -> U256 {
    let g_bytes = Point::generator()
        .to_compressed()
        .expect("generator is finite");
    let mut preimage = Vec::with_capacity(33 * 6);
    preimage.extend_from_slice(&g_bytes);
    preimage.extend_from_slice(t_bytes);
    preimage.extend_from_slice(r_bytes);
    preimage.extend_from_slice(r_adapted_bytes);
    preimage.extend_from_slice(a1_bytes);
    preimage.extend_from_slice(a2_bytes);
    let h = tagged_hash(ECDSA_ADAPTOR_DLEQ_TAG, &preimage);
    U256::reduce_mod(U256::from_be_bytes(&h), N)
}

fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned mutable reference to a `u8`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Produce a deterministic secp256k1 ECDSA adaptor signature encrypted under `adaptor_point_t` (`T = t * G`).
pub fn ecdsa_adaptor_sign(
    sk: &SecretKey,
    msg_hash: &[u8; 32],
    adaptor_point_t: &[u8; 33],
) -> Result<EcdsaAdaptorSig, String> {
    let t_pt = Point::from_compressed(adaptor_point_t)?;
    let d = U256::from_be_bytes(&sk.bytes);
    let z_msg = U256::reduce_mod(U256::from_be_bytes(msg_hash), N);

    for counter in 0u32..1024 {
        let mut nonce_in = Vec::with_capacity(34 + 32 + 33 + 4);
        nonce_in.extend_from_slice(b"Mastercoin:ECDSA:Adaptor:Nonce:v1\0");
        nonce_in.extend_from_slice(msg_hash);
        nonce_in.extend_from_slice(adaptor_point_t);
        nonce_in.extend_from_slice(&counter.to_be_bytes());
        let mut k_bytes = hmac_sha256(&sk.bytes, &nonce_in);
        let k = U256::from_be_bytes(&k_bytes);
        if k.is_zero() || k.cmp_u256(&N) != std::cmp::Ordering::Less {
            zeroize_bytes(&mut k_bytes);
            continue;
        }

        let r_pt = Point::generator().mul_scalar(k);
        let r_adapted_pt = t_pt.mul_scalar(k);
        let (Some(r_bytes), Some(r_adapted_bytes), Some((rx_prime, _))) = (
            r_pt.to_compressed(),
            r_adapted_pt.to_compressed(),
            r_adapted_pt.to_affine(),
        ) else {
            zeroize_bytes(&mut k_bytes);
            continue;
        };
        let r = U256::reduce_mod(rx_prime, N);
        if r.is_zero() {
            zeroize_bytes(&mut k_bytes);
            continue;
        }

        let k_inv = U256::inv_mod(k, N);
        let s_hat = U256::mul_mod(k_inv, U256::add_mod(z_msg, U256::mul_mod(r, d, N), N), N);
        if s_hat.is_zero() {
            zeroize_bytes(&mut k_bytes);
            continue;
        }

        // Chaum-Pedersen DLEQ proof: log_G(R) == log_T(R')
        for w_ctr in 0u32..64 {
            let mut w_in = Vec::with_capacity(38 + 32 + 33 * 3 + 4);
            w_in.extend_from_slice(b"Mastercoin:ECDSA:Adaptor:DLEQNonce:v1\0");
            w_in.extend_from_slice(&k_bytes);
            w_in.extend_from_slice(adaptor_point_t);
            w_in.extend_from_slice(&r_bytes);
            w_in.extend_from_slice(&r_adapted_bytes);
            w_in.extend_from_slice(&w_ctr.to_be_bytes());
            let mut w_bytes = hmac_sha256(&sk.bytes, &w_in);
            zeroize_bytes(&mut w_in);
            let w = U256::from_be_bytes(&w_bytes);
            zeroize_bytes(&mut w_bytes);
            if w.is_zero() || w.cmp_u256(&N) != std::cmp::Ordering::Less {
                continue;
            }
            let a1 = Point::generator().mul_scalar(w);
            let a2 = t_pt.mul_scalar(w);
            let (Some(a1_bytes), Some(a2_bytes)) = (a1.to_compressed(), a2.to_compressed()) else {
                continue;
            };
            let c = dleq_challenge(adaptor_point_t, &r_bytes, &r_adapted_bytes, &a1_bytes, &a2_bytes);
            if c.is_zero() {
                continue;
            }
            let dleq_z = U256::add_mod(w, U256::mul_mod(c, k, N), N);
            if dleq_z.is_zero() {
                continue;
            }
            zeroize_bytes(&mut k_bytes);
            return Ok(EcdsaAdaptorSig {
                r_point: r_bytes,
                r_adapted: r_adapted_bytes,
                s_hat: s_hat.to_be_bytes(),
                dleq_c: c.to_be_bytes(),
                dleq_z: dleq_z.to_be_bytes(),
            });
        }
        zeroize_bytes(&mut k_bytes);
    }
    Err("failed to derive non-degenerate ECDSA adaptor signature".to_string())
}

/// Verify an `EcdsaAdaptorSig` (both Chaum-Pedersen DLEQ proof and ECDSA pre-signature equation).
pub fn ecdsa_adaptor_verify(
    pubkey: &[u8; 33],
    msg_hash: &[u8; 32],
    adaptor_point_t: &[u8; 33],
    sig: &EcdsaAdaptorSig,
) -> Result<bool, String> {
    let p_pt = Point::from_compressed(pubkey)?;
    let t_pt = Point::from_compressed(adaptor_point_t)?;
    let r_pt = Point::from_compressed(&sig.r_point)?;
    let r_adapted_pt = Point::from_compressed(&sig.r_adapted)?;

    let s_hat = match parse_nonzero_scalar_lt_n(&sig.s_hat, "s_hat") {
        Ok(v) => v,
        Err(_) => return Ok(false),
    };
    let c = match parse_nonzero_scalar_lt_n(&sig.dleq_c, "dleq_c") {
        Ok(v) => v,
        Err(_) => return Ok(false),
    };
    let dleq_z = match parse_nonzero_scalar_lt_n(&sig.dleq_z, "dleq_z") {
        Ok(v) => v,
        Err(_) => return Ok(false),
    };

    let Some((rx_prime, _)) = r_adapted_pt.to_affine() else {
        return Ok(false);
    };
    let r = U256::reduce_mod(rx_prime, N);
    if r.is_zero() {
        return Ok(false);
    }

    // 1. Verify Chaum-Pedersen DLEQ: A1 = z*G - c*R, A2 = z*T - c*R'
    let neg_c = U256::sub_mod(U256::ZERO, c, N);
    let a1 = Point::generator()
        .mul_scalar(dleq_z)
        .add(&r_pt.mul_scalar(neg_c));
    let a2 = t_pt
        .mul_scalar(dleq_z)
        .add(&r_adapted_pt.mul_scalar(neg_c));
    let (Some(a1_bytes), Some(a2_bytes)) = (a1.to_compressed(), a2.to_compressed()) else {
        return Ok(false);
    };
    let expected_c = dleq_challenge(
        adaptor_point_t,
        &sig.r_point,
        &sig.r_adapted,
        &a1_bytes,
        &a2_bytes,
    );
    if expected_c != c {
        return Ok(false);
    }

    // 2. Verify pre-signature point equality: s_hat^-1 * (z_msg * G + r * P) == R
    let z_msg = U256::reduce_mod(U256::from_be_bytes(msg_hash), N);
    let s_hat_inv = U256::inv_mod(s_hat, N);
    let u1 = U256::mul_mod(z_msg, s_hat_inv, N);
    let u2 = U256::mul_mod(r, s_hat_inv, N);
    let r_check = Point::generator().mul_scalar(u1).add(&p_pt.mul_scalar(u2));
    Ok(r_check.to_compressed() == Some(sig.r_point))
}

/// Decrypt an `EcdsaAdaptorSig` using `adaptor_secret_t` (`T = t * G`) into a strict BIP-66
/// low-S DER-encoded Bitcoin ECDSA signature, failing closed if the secret or signature is invalid.
pub fn ecdsa_adaptor_decrypt(
    pubkey: &[u8; 33],
    msg_hash: &[u8; 32],
    adaptor_point_t: &[u8; 33],
    sig: &EcdsaAdaptorSig,
    adaptor_secret_t: &[u8; 32],
) -> Result<Vec<u8>, String> {
    let t = parse_nonzero_scalar_lt_n(adaptor_secret_t, "adaptor_secret")?;
    let derived_t = Point::generator().mul_scalar(t).to_compressed();
    if derived_t != Some(*adaptor_point_t) {
        return Err("adaptor secret does not match adaptor_point_t".to_string());
    }
    if !ecdsa_adaptor_verify(pubkey, msg_hash, adaptor_point_t, sig)? {
        return Err("ECDSA adaptor signature failed verification before decrypt".to_string());
    }
    let r_adapted_pt = Point::from_compressed(&sig.r_adapted)?;
    let (rx_prime, _) = r_adapted_pt
        .to_affine()
        .ok_or("adapted nonce point is infinity")?;
    let r = U256::reduce_mod(rx_prime, N);
    let s_hat = parse_nonzero_scalar_lt_n(&sig.s_hat, "s_hat")?;
    let mut s = U256::mul_mod(s_hat, U256::inv_mod(t, N), N);
    if s.is_zero() {
        return Err("decrypted ECDSA s scalar is zero".to_string());
    }
    // BIP-62 / BIP-146 low-S normalization
    if s.cmp_u256(&HALF_N) == std::cmp::Ordering::Greater {
        s = U256::sub_mod(U256::ZERO, s, N);
    }
    let der = encode_der_sig(&r.to_be_bytes(), &s.to_be_bytes());
    if !verify_ecdsa_der(pubkey, msg_hash, &der)? {
        return Err("decrypted ECDSA DER signature failed self-verification".to_string());
    }
    Ok(der)
}

/// Extract the adaptor secret `t` (`T = t * G`) from an adaptor pre-signature and its
/// corresponding published final Bitcoin DER signature.
pub fn ecdsa_adaptor_extract(
    sig: &EcdsaAdaptorSig,
    final_der_sig: &[u8],
    adaptor_point_t: &[u8; 33],
) -> Result<[u8; 32], String> {
    let _ = Point::from_compressed(adaptor_point_t)?;
    let r_adapted_pt = Point::from_compressed(&sig.r_adapted)?;
    let (rx_prime, _) = r_adapted_pt
        .to_affine()
        .ok_or("adapted nonce point is infinity")?;
    let expected_r = U256::reduce_mod(rx_prime, N);
    if expected_r.is_zero() {
        return Err("adapted nonce x-coordinate reduced to zero mod n".to_string());
    }
    let s_hat = parse_nonzero_scalar_lt_n(&sig.s_hat, "s_hat")?;
    let (r_fin, s_fin) = decode_der_sig(final_der_sig)?;
    if r_fin != expected_r || s_fin.is_zero() || s_fin.cmp_u256(&N) != std::cmp::Ordering::Less {
        return Err("final DER signature does not match adaptor pre-signature r".to_string());
    }

    let t_cand = U256::mul_mod(s_hat, U256::inv_mod(s_fin, N), N);
    if !t_cand.is_zero()
        && Point::generator().mul_scalar(t_cand).to_compressed() == Some(*adaptor_point_t)
    {
        return Ok(t_cand.to_be_bytes());
    }
    let t_neg = U256::sub_mod(U256::ZERO, t_cand, N);
    if !t_neg.is_zero()
        && Point::generator().mul_scalar(t_neg).to_compressed() == Some(*adaptor_point_t)
    {
        return Ok(t_neg.to_be_bytes());
    }
    Err("failed to extract adaptor secret matching adaptor_point_t".to_string())
}

/// Compute `scalar * G` as a 33-byte compressed secp256k1 point (rejecting `scalar == 0 || >= n`).
pub fn secp_point_from_scalar(scalar: &[u8; 32]) -> Result<[u8; 33], String> {
    let k = parse_nonzero_scalar_lt_n(scalar, "scalar")?;
    Point::generator()
        .mul_scalar(k)
        .to_compressed()
        .ok_or_else(|| "scalar multiplication yielded point at infinity".to_string())
}

/// Add two 33-byte compressed secp256k1 points (`A + B`), rejecting the point at infinity.
pub fn secp_point_add(a: &[u8; 33], b: &[u8; 33]) -> Result<[u8; 33], String> {
    let pa = Point::from_compressed(a)?;
    let pb = Point::from_compressed(b)?;
    pa.add(&pb)
        .to_compressed()
        .ok_or_else(|| "secp256k1 point addition yielded point at infinity".to_string())
}

/// Compute Schnorr DLC anticipated outcome point `S_i = R_O + e_i * P_O`
/// (`doc/mastercoin/L2-CONDITIONAL-CONTRACTS.md` §3.1).
pub fn secp_schnorr_outcome_point(
    nonce_pub_r: &[u8; 33],
    oracle_pub_p: &[u8; 33],
    challenge_e: &[u8; 32],
) -> Result<[u8; 33], String> {
    let r_pt = Point::from_compressed(nonce_pub_r)?;
    let p_pt = Point::from_compressed(oracle_pub_p)?;
    let e = U256::reduce_mod(U256::from_be_bytes(challenge_e), N);
    if e.is_zero() {
        return Err("Schnorr oracle challenge reduced to zero mod n".to_string());
    }
    r_pt.add(&p_pt.mul_scalar(e))
        .to_compressed()
        .ok_or_else(|| "anticipated outcome point S_i is point at infinity".to_string())
}

/// Compute Schnorr DLC oracle attestation scalar `s_i = (r_O + e_i * sk_O) mod n`
/// (`doc/mastercoin/L2-CONDITIONAL-CONTRACTS.md` §3.3).
pub fn secp_schnorr_attest_scalar(
    nonce_sk_r: &[u8; 32],
    oracle_sk: &SecretKey,
    challenge_e: &[u8; 32],
) -> Result<[u8; 32], String> {
    let r = parse_nonzero_scalar_lt_n(nonce_sk_r, "nonce_sk")?;
    let d = parse_nonzero_scalar_lt_n(&oracle_sk.bytes, "oracle_sk")?;
    let e = U256::reduce_mod(U256::from_be_bytes(challenge_e), N);
    if e.is_zero() {
        return Err("Schnorr oracle challenge reduced to zero mod n".to_string());
    }
    let s = U256::add_mod(r, U256::mul_mod(e, d, N), N);
    if s.is_zero() {
        return Err("oracle attestation scalar reduced to zero".to_string());
    }
    Ok(s.to_be_bytes())
}

/// Sum one or more non-zero secp256k1 scalars modulo `n` (for `t`-of-`n` oracle quorum aggregation).
pub fn secp_scalar_add_mod_n(scalars: &[[u8; 32]]) -> Result<[u8; 32], String> {
    if scalars.is_empty() {
        return Err("cannot sum empty scalar list".to_string());
    }
    let mut acc = U256::ZERO;
    for sc in scalars {
        let v = parse_nonzero_scalar_lt_n(sc, "scalar")?;
        acc = U256::add_mod(acc, v, N);
    }
    if acc.is_zero() {
        return Err("summed scalar reduced to zero mod n".to_string());
    }
    Ok(acc.to_be_bytes())
}

/// Extract a dishonest oracle's private key `sk_O = (s_1 - s_2) * (e_1 - e_2)^-1 mod n`
/// from two conflicting valid attestations signed under the same event nonce `R_O`
/// (`doc/mastercoin/L2-CONDITIONAL-CONTRACTS.md` §5.2).
pub fn secp_extract_equivocation_key(
    e1: &[u8; 32],
    s1: &[u8; 32],
    e2: &[u8; 32],
    s2: &[u8; 32],
    expected_pubkey: &[u8; 33],
) -> Result<[u8; 32], String> {
    let _ = Point::from_compressed(expected_pubkey)?;
    let e1_n = U256::reduce_mod(U256::from_be_bytes(e1), N);
    let e2_n = U256::reduce_mod(U256::from_be_bytes(e2), N);
    if e1_n == e2_n {
        return Err("equivocation extraction requires distinct challenges e1 != e2".to_string());
    }
    let s1_n = parse_nonzero_scalar_lt_n(s1, "s1")?;
    let s2_n = parse_nonzero_scalar_lt_n(s2, "s2")?;
    let ds = U256::sub_mod(s1_n, s2_n, N);
    let de = U256::sub_mod(e1_n, e2_n, N);
    let sk = U256::mul_mod(ds, U256::inv_mod(de, N), N);
    if sk.is_zero() {
        return Err("extracted equivocation scalar is zero".to_string());
    }
    if Point::generator().mul_scalar(sk).to_compressed() != Some(*expected_pubkey) {
        return Err("extracted scalar does not match oracle public key".to_string());
    }
    Ok(sk.to_be_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastercoin_wire::{hash::sha256, hex};

    #[test]
    fn test_generator_pubkey_and_ecdsa_sign_verify() {
        // Private key = 1 -> pubkey = G (0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)
        let mut one = [0u8; 32];
        one[31] = 1;
        let sk = SecretKey::from_bytes(one, Network::Mainnet).unwrap();
        let pk = sk.compressed_pubkey();
        assert_eq!(
            hex::encode(&pk),
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        );

        let wif = sk.to_wif();
        let parsed = SecretKey::from_wif(&wif).unwrap();
        assert_eq!(parsed.compressed_pubkey(), pk);

        let digest = sha256(b"mastercoin offline tx test");
        let sig = sk.sign_ecdsa_der(&digest);
        assert!(sig.len() <= 72);
        assert!(verify_ecdsa_der(&pk, &digest, &sig).unwrap());

        let mut bad_digest = digest;
        bad_digest[0] ^= 0x01;
        assert!(!verify_ecdsa_der(&pk, &bad_digest, &sig).unwrap());

        // Debug format must never leak private key bytes
        let dbg = format!("{:?}", sk);
        assert!(dbg.contains("<redacted>"));

        // High-S malleable twin (N - s) must be rejected under BIP-62/146
        let (r, s) = decode_der_sig(&sig).unwrap();
        let high_s = U256::sub_raw(N, s).0;
        let malleable_der = encode_der_sig(&r.to_be_bytes(), &high_s.to_be_bytes());
        assert!(!verify_ecdsa_der(&pk, &digest, &malleable_der).unwrap());

        // Non-minimal leading zero in DER integer must fail BIP-66 check
        let bad_der = [0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01];
        assert!(verify_ecdsa_der(&pk, &digest, &bad_der).is_err());

        // Off-curve compressed pubkey must fail validate_compressed_pubkey
        let mut bad_pk = [0u8; 33];
        bad_pk[0] = 0x02; // x = 0: y^2 = 7 has no root mod secp256k1 P
        assert!(validate_compressed_pubkey(&bad_pk).is_err());
    }

    #[test]
    fn test_tweak_add_and_ecdh_edge_cases() {
        let mut d1_bytes = [0u8; 32];
        d1_bytes[31] = 7;
        let sk1 = SecretKey::from_bytes(d1_bytes, Network::Mainnet).unwrap();
        let pk1 = sk1.compressed_pubkey();

        let mut d2_bytes = [0u8; 32];
        d2_bytes[31] = 19;
        let sk2 = SecretKey::from_bytes(d2_bytes, Network::Mainnet).unwrap();
        let pk2 = sk2.compressed_pubkey();

        // Standard additive tweak consistency: (d + t)*G == P + t*G
        let mut tweak = [0u8; 32];
        tweak[31] = 42;
        let sk1_t = sk1.tweak_add(&tweak).unwrap();
        let pk1_t = tweak_compressed_pubkey_add(&pk1, &tweak).unwrap();
        assert_eq!(sk1_t.compressed_pubkey(), pk1_t);

        // Doubling branch: tweak == d1 -> P + P = 2*P
        let sk1_dbl = sk1.tweak_add(&d1_bytes).unwrap();
        let pk1_dbl = tweak_compressed_pubkey_add(&pk1, &d1_bytes).unwrap();
        assert_eq!(sk1_dbl.compressed_pubkey(), pk1_dbl);

        // Zero tweak and >= N tweak rejected
        assert!(sk1.tweak_add(&[0u8; 32]).is_err());
        assert!(tweak_compressed_pubkey_add(&pk1, &[0u8; 32]).is_err());
        let n_bytes = N.to_be_bytes();
        assert!(sk1.tweak_add(&n_bytes).is_err());
        assert!(tweak_compressed_pubkey_add(&pk1, &n_bytes).is_err());

        // Additive inverse tweak (N - d1) reduces to zero / point at infinity -> rejected
        let neg_d1 = U256::sub_raw(N, U256::from_be_bytes(&d1_bytes)).0.to_be_bytes();
        assert!(sk1.tweak_add(&neg_d1).is_err());
        assert!(tweak_compressed_pubkey_add(&pk1, &neg_d1).is_err());

        // Off-curve pubkey rejected in tweak and ECDH
        let mut bad_pk = [0u8; 33];
        bad_pk[0] = 0x02;
        assert!(tweak_compressed_pubkey_add(&bad_pk, &tweak).is_err());
        assert!(sk1.ecdh_shared_secret(&bad_pk).is_err());

        // ECDH symmetry: ecdh(sk1, pk2) == ecdh(sk2, pk1)
        let ss12 = sk1.ecdh_shared_secret(&pk2).unwrap();
        let ss21 = sk2.ecdh_shared_secret(&pk1).unwrap();
        assert_eq!(ss12, ss21);
        assert_ne!(ss12, [0u8; 32]);
    }

    #[test]
    fn test_blind_schnorr_roundtrip_and_tamper_rejection() {
        let mut issuer_b = [0u8; 32];
        issuer_b[31] = 17;
        let issuer_sk = SecretKey::from_bytes(issuer_b, Network::Mainnet).unwrap();
        let issuer_pk = issuer_sk.compressed_pubkey();

        let mut nonce_b = [0u8; 32];
        nonce_b[31] = 29;
        let nonce_sk = SecretKey::from_bytes(nonce_b, Network::Mainnet).unwrap();
        let issuer_r = nonce_sk.compressed_pubkey();

        let mut alpha = [0u8; 32];
        alpha[31] = 53;
        let mut beta = [0u8; 32];
        beta[31] = 89;

        let msg_hash = sha256(b"anonymous-wot-review-token-001");
        let (r_prime, blinded_c) =
            blind_schnorr_blind_challenge(&issuer_pk, &issuer_r, &msg_hash, &alpha, &beta)
                .unwrap();

        // Blinded R' is unlinkable to issuer's R
        assert_ne!(r_prime, issuer_r);

        let blind_s = issuer_sk.blind_schnorr_sign(nonce_sk, &blinded_c).unwrap();
        let s_prime = blind_schnorr_unblind(&blind_s, &alpha).unwrap();
        assert_ne!(s_prime, blind_s);

        assert!(verify_blind_schnorr(&issuer_pk, &msg_hash, &r_prime, &s_prime).unwrap());

        // Tampered message, tampered s', wrong issuer key rejected
        let bad_msg = sha256(b"anonymous-wot-review-token-002");
        assert!(!verify_blind_schnorr(&issuer_pk, &bad_msg, &r_prime, &s_prime).unwrap());

        let mut bad_s = s_prime;
        bad_s[31] ^= 0x01;
        assert!(!verify_blind_schnorr(&issuer_pk, &msg_hash, &r_prime, &bad_s).unwrap());

        assert!(!verify_blind_schnorr(&issuer_r, &msg_hash, &r_prime, &s_prime).unwrap());

        // Zero blinding factors rejected
        assert!(
            blind_schnorr_blind_challenge(&issuer_pk, &issuer_r, &msg_hash, &[0u8; 32], &beta)
                .is_err()
        );
        assert!(
            blind_schnorr_blind_challenge(&issuer_pk, &issuer_r, &msg_hash, &alpha, &[0u8; 32])
                .is_err()
        );
    }

    #[test]
    fn test_ecdsa_adaptor_dleq_roundtrip_tamper_rejection_and_extraction() {
        let mut sk_bytes = [0u8; 32];
        sk_bytes[31] = 0x2a;
        let sk = SecretKey::from_bytes(sk_bytes, Network::Regtest).unwrap();
        let pk = sk.compressed_pubkey();

        let mut t_bytes = [0u8; 32];
        t_bytes[0] = 0x77;
        t_bytes[31] = 0x3b;
        let t_pt = secp_point_from_scalar(&t_bytes).unwrap();
        let msg_hash = sha256(b"mastercoin-dlc-cet-sighash-001");

        let sig = ecdsa_adaptor_sign(&sk, &msg_hash, &t_pt).unwrap();
        assert!(ecdsa_adaptor_verify(&pk, &msg_hash, &t_pt, &sig).unwrap());

        // Tampered DLEQ challenge / response / s_hat / wrong msg / wrong adaptor point all rejected
        let mut bad_c = sig.clone();
        bad_c.dleq_c[31] ^= 0x01;
        assert!(!ecdsa_adaptor_verify(&pk, &msg_hash, &t_pt, &bad_c).unwrap());

        let mut bad_z = sig.clone();
        bad_z.dleq_z[31] ^= 0x01;
        assert!(!ecdsa_adaptor_verify(&pk, &msg_hash, &t_pt, &bad_z).unwrap());

        let mut bad_s = sig.clone();
        bad_s.s_hat[31] ^= 0x01;
        assert!(!ecdsa_adaptor_verify(&pk, &msg_hash, &t_pt, &bad_s).unwrap());

        let wrong_msg = sha256(b"mastercoin-dlc-cet-sighash-002");
        assert!(!ecdsa_adaptor_verify(&pk, &wrong_msg, &t_pt, &sig).unwrap());

        let mut wrong_t = t_bytes;
        wrong_t[31] ^= 0x01;
        let wrong_t_pt = secp_point_from_scalar(&wrong_t).unwrap();
        assert!(!ecdsa_adaptor_verify(&pk, &msg_hash, &wrong_t_pt, &sig).unwrap());
        assert!(ecdsa_adaptor_decrypt(&pk, &msg_hash, &t_pt, &sig, &wrong_t).is_err());

        // Decrypt with t -> valid strict BIP-66 low-S Bitcoin DER ECDSA signature
        let der = ecdsa_adaptor_decrypt(&pk, &msg_hash, &t_pt, &sig, &t_bytes).unwrap();
        assert!(verify_ecdsa_der(&pk, &msg_hash, &der).unwrap());

        // Extract t back from (sig, der, T) — exercise BOTH low-S unflipped and low-S flipped branches!
        let extracted = ecdsa_adaptor_extract(&sig, &der, &t_pt).unwrap();
        assert_eq!(extracted, t_bytes);

        let mut saw_unflipped = false;
        let mut saw_flipped = false;
        for idx in 0u8..32 {
            let mh = sha256(&[b'm', idx]);
            let s_i = ecdsa_adaptor_sign(&sk, &mh, &t_pt).unwrap();
            let der_i = ecdsa_adaptor_decrypt(&pk, &mh, &t_pt, &s_i, &t_bytes).unwrap();
            let s_hat_u = U256::from_be_bytes(&s_i.s_hat);
            let t_u = U256::from_be_bytes(&t_bytes);
            let raw_s = U256::mul_mod(s_hat_u, U256::inv_mod(t_u, N), N);
            if raw_s.cmp_u256(&HALF_N) == std::cmp::Ordering::Greater {
                saw_flipped = true;
            } else {
                saw_unflipped = true;
            }
            assert_eq!(ecdsa_adaptor_extract(&s_i, &der_i, &t_pt).unwrap(), t_bytes);
            if saw_unflipped && saw_flipped {
                break;
            }
        }
        assert!(saw_unflipped && saw_flipped, "expected both low-S branches covered");
    }
}
