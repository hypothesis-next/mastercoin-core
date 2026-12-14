//! Pure-Rust Hybrid Post-Quantum KEM (FIPS 203 ML-KEM-768 + RFC 7748 X25519),
//! byte-for-byte compatible with `contrib/mastercoin/poc/pq_kem.py`.

#![allow(dead_code)]

use crate::keccak::{sha3_256, sha3_512, shake256, Shake128Xof};
use std::sync::OnceLock;

#[inline(never)]
fn zeroize_bytes_local(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned, uniquely borrowed `&mut u8`.
        unsafe { core::ptr::write_volatile(b, 0u8) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

#[inline(never)]
fn zeroize_i32s_local(buf: &mut [i32]) {
    for w in buf.iter_mut() {
        // SAFETY: `w` is a valid, aligned, uniquely borrowed `&mut i32`.
        unsafe { core::ptr::write_volatile(w, 0i32) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

// ---------------------------------------------------------------------------
// RFC 7748 X25519 (Curve25519 Montgomery Ladder over GF(2^255 - 19))
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct Fe([i64; 16]);

impl Fe {
    const ZERO: Fe = Fe([0; 16]);
    const ONE: Fe = Fe([1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);

    fn from_bytes(s: &[u8; 32]) -> Self {
        let mut o = [0i64; 16];
        for i in 0..16 {
            o[i] = (s[2 * i] as i64) + ((s[2 * i + 1] as i64) << 8);
        }
        o[15] &= 0x7fff;
        Fe(o)
    }

    fn carry(o: &mut [i64; 16]) {
        for i in 0..16 {
            o[i] += 1 << 16;
            let c = o[i] >> 16;
            o[(i + 1) * usize::from(i < 15)] += c - 1 + 37 * (c - 1) * i64::from(i == 15);
            o[i] -= c << 16;
        }
    }

    fn add(a: Fe, b: Fe) -> Fe {
        let mut o = [0i64; 16];
        for i in 0..16 {
            o[i] = a.0[i] + b.0[i];
        }
        Fe(o)
    }

    fn sub(a: Fe, b: Fe) -> Fe {
        let mut o = [0i64; 16];
        for i in 0..16 {
            o[i] = a.0[i] - b.0[i];
        }
        Fe(o)
    }

    fn mul(a: Fe, b: Fe) -> Fe {
        let mut t = [0i64; 31];
        for i in 0..16 {
            for j in 0..16 {
                t[i + j] += a.0[i] * b.0[j];
            }
        }
        for i in 0..15 {
            t[i] += 38 * t[i + 16];
        }
        let mut o = [0i64; 16];
        o.copy_from_slice(&t[..16]);
        Self::carry(&mut o);
        Self::carry(&mut o);
        Fe(o)
    }

    fn sq(a: Fe) -> Fe {
        Self::mul(a, a)
    }

    fn inv(z: Fe) -> Fe {
        let mut c = z;
        for a in (0..=253).rev() {
            c = Self::sq(c);
            if a != 2 && a != 4 {
                c = Self::mul(c, z);
            }
        }
        c
    }

    fn cswap(p: &mut Fe, q: &mut Fe, b: i64) {
        let c = core::hint::black_box(!(b - 1));
        for i in 0..16 {
            let t = c & (p.0[i] ^ q.0[i]);
            p.0[i] ^= t;
            q.0[i] ^= t;
        }
    }

    fn to_bytes(self) -> [u8; 32] {
        let mut t = self.0;
        Self::carry(&mut t);
        Self::carry(&mut t);
        Self::carry(&mut t);
        let mut m = [0i64; 16];
        for _ in 0..2 {
            m[0] = t[0] - 0xffed;
            for i in 1..15 {
                m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
                m[i - 1] &= 0xffff;
            }
            m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
            let b = (m[15] >> 16) & 1;
            m[14] &= 0xffff;
            let mut tf = Fe(t);
            let mut mf = Fe(m);
            Self::cswap(&mut tf, &mut mf, 1 - b);
            t = tf.0;
        }
        let mut out = [0u8; 32];
        for i in 0..16 {
            out[2 * i] = (t[i] & 0xff) as u8;
            out[2 * i + 1] = ((t[i] >> 8) & 0xff) as u8;
        }
        out
    }
}

/// RFC 7748 X25519 scalar multiplication.
pub fn x25519(scalar: &[u8; 32], u_bytes: &[u8; 32]) -> [u8; 32] {
    let mut z = *scalar;
    z[0] &= 248;
    z[31] &= 127;
    z[31] |= 64;

    let x = Fe::from_bytes(u_bytes);
    let mut a = Fe::ONE;
    let mut b = x;
    let mut c = Fe::ZERO;
    let mut d = Fe::ONE;
    let _121665 = Fe([0xdb41, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);

    for i in (0..=254).rev() {
        let r = ((z[i >> 3] >> (i & 7)) & 1) as i64;
        Fe::cswap(&mut a, &mut b, r);
        Fe::cswap(&mut c, &mut d, r);
        let e = Fe::add(a, c);
        a = Fe::sub(a, c);
        c = Fe::add(b, d);
        b = Fe::sub(b, d);
        d = Fe::sq(e);
        let f = Fe::sq(a);
        a = Fe::mul(c, a);
        c = Fe::mul(b, e);
        let e = Fe::add(a, c);
        a = Fe::sub(a, c);
        b = Fe::sq(a);
        c = Fe::sub(d, f);
        a = Fe::mul(c, _121665);
        a = Fe::add(a, d);
        c = Fe::mul(c, a);
        a = Fe::mul(d, f);
        d = Fe::mul(b, x);
        b = Fe::sq(e);
        Fe::cswap(&mut a, &mut b, r);
        Fe::cswap(&mut c, &mut d, r);
    }
    zeroize_bytes_local(&mut z);
    Fe::mul(a, Fe::inv(c)).to_bytes()
}

pub fn x25519_base(scalar: &[u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    x25519(scalar, &base)
}

// ---------------------------------------------------------------------------
// FIPS 203 ML-KEM-768
// ---------------------------------------------------------------------------

const Q: i32 = 3329;
const N: usize = 256;
const K: usize = 3;
const DU: usize = 10;
const DV: usize = 4;
const INV_128_MOD_Q: i32 = 3303;

pub const MLKEM768_EK_BYTES: usize = 384 * K + 32; // 1,184
pub const MLKEM768_DK_BYTES: usize = 768 * K + 96; // 2,400
pub const MLKEM768_CT_BYTES: usize = 32 * (DU * K + DV); // 1,088

type Poly = [i32; N];

/// Branchless reduction of `x in [0, 2*Q - 1]` into `[0, Q - 1]`.
#[inline(always)]
fn cond_sub_q(x: i32) -> i32 {
    let d = x - Q;
    let mask = core::hint::black_box(d >> 31);
    d + (Q & mask)
}

/// Branchless reduction of `x in [-Q, Q - 1]` into `[0, Q - 1]`.
#[inline(always)]
fn cond_add_q(x: i32) -> i32 {
    let mask = core::hint::black_box(x >> 31);
    x + (Q & mask)
}

/// Division-free branchless Barrett reduction modulo `Q = 3329` for `x in [0, 25_000_000]`.
///
/// `BARRETT_MUL_Q = floor(2^36 / 3329) = 20_642_678`. For all `x <= 25_000_000`
/// (above the max `multiply_ntts` sum `2 * 3328^2 = 22_151_168`), `q_est` is
/// either `floor(x / Q)` or `floor(x / Q) - 1`, so `r in [0, 2*Q - 1]` and a
/// single branchless `cond_sub_q` produces exact `x % Q`.
#[inline(always)]
fn barrett_mod_q(x: u32) -> i32 {
    const BARRETT_MUL_Q: u64 = 20_642_678;
    let q_est = ((x as u64) * BARRETT_MUL_Q) >> 36;
    let r = (x as i32) - (q_est as i32) * Q;
    cond_sub_q(r)
}

fn pow_mod_q(mut base: i32, mut exp: u32) -> i32 {
    let mut res = 1i32;
    base = cond_add_q(base);
    while exp > 0 {
        if (exp & 1) == 1 {
            res = barrett_mod_q((res as u32) * (base as u32));
        }
        base = barrett_mod_q((base as u32) * (base as u32));
        exp >>= 1;
    }
    res
}

fn bit_rev_7(mut x: u32) -> u32 {
    let mut r = 0u32;
    for _ in 0..7 {
        r = (r << 1) | (x & 1);
        x >>= 1;
    }
    r
}

fn zetas() -> &'static [i32; 128] {
    static Z: OnceLock<[i32; 128]> = OnceLock::new();
    Z.get_or_init(|| {
        let mut z = [0i32; 128];
        for i in 0..128 {
            z[i] = pow_mod_q(17, bit_rev_7(i as u32));
        }
        z
    })
}

fn gammas() -> &'static [i32; 128] {
    static G: OnceLock<[i32; 128]> = OnceLock::new();
    G.get_or_init(|| {
        let mut g = [0i32; 128];
        for i in 0..128 {
            g[i] = pow_mod_q(17, 2 * bit_rev_7(i as u32) + 1);
        }
        g
    })
}

fn ntt(f: &Poly) -> Poly {
    let z = zetas();
    let mut a = *f;
    let mut k = 1usize;
    let mut length = 128usize;
    while length >= 2 {
        let mut start = 0;
        while start < N {
            let zeta = z[k];
            k += 1;
            for j in start..start + length {
                let t = barrett_mod_q((zeta as u32) * (a[j + length] as u32));
                a[j + length] = cond_add_q(a[j] - t);
                a[j] = cond_sub_q(a[j] + t);
            }
            start += 2 * length;
        }
        length >>= 1;
    }
    a
}

fn inv_ntt(f: &Poly) -> Poly {
    let z = zetas();
    let mut a = *f;
    let mut k = 127usize;
    let mut length = 2usize;
    while length <= 128 {
        let mut start = 0;
        while start < N {
            let zeta = z[k];
            k = k.saturating_sub(1);
            for j in start..start + length {
                let t = a[j];
                a[j] = cond_sub_q(t + a[j + length]);
                let diff = cond_add_q(a[j + length] - t);
                a[j + length] = barrett_mod_q((zeta as u32) * (diff as u32));
            }
            start += 2 * length;
        }
        length <<= 1;
    }
    for x in &mut a {
        *x = barrett_mod_q((*x as u32) * (INV_128_MOD_Q as u32));
    }
    a
}

fn multiply_ntts(f: &Poly, g: &Poly) -> Poly {
    let gam = gammas();
    let mut h = [0i32; N];
    for i in 0..128 {
        let (a0, a1) = (f[2 * i] as u32, f[2 * i + 1] as u32);
        let (b0, b1) = (g[2 * i] as u32, g[2 * i + 1] as u32);
        let gamma = gam[i] as u32;
        let a1b1 = barrett_mod_q(a1 * b1) as u32;
        h[2 * i] = barrett_mod_q(a0 * b0 + a1b1 * gamma);
        h[2 * i + 1] = barrett_mod_q(a0 * b1 + a1 * b0);
    }
    h
}

fn poly_add(a: &Poly, b: &Poly) -> Poly {
    let mut out = [0i32; N];
    for i in 0..N {
        out[i] = cond_sub_q(a[i] + b[i]);
    }
    out
}

fn poly_sub(a: &Poly, b: &Poly) -> Poly {
    let mut out = [0i32; N];
    for i in 0..N {
        out[i] = cond_add_q(a[i] - b[i]);
    }
    out
}

/// Division-free branchless FIPS 203 `Compress_d(x)` (KyberSlash-hardened).
///
/// Uses `DIV_Q_CEIL_2P36 = ceil(2^36 / 3329) = 20_642_679`. For every `x in 0..3329`
/// and `d in 1..=11`, `n = (x << d) + 1664 <= 6_817_408` satisfies
/// `(n * DIV_Q_CEIL_2P36) >> 36 == n / 3329` identically with zero division instructions.
#[inline(always)]
fn compress(x: i32, d: usize) -> i32 {
    const DIV_Q_CEIL_2P36: u64 = 20_642_679;
    let n = ((x as u64) << d) + ((Q as u64) >> 1);
    let q = (n * DIV_Q_CEIL_2P36) >> 36;
    (q as i32) & ((1 << d) - 1)
}

/// Benchmark hook for `tests/timing_harness.rs` to directly measure the
/// division-free `barrett_mod_q` + `compress` hot paths on a 256-coeff polynomial.
#[doc(hidden)]
pub fn _bench_barrett_compress_poly(coeffs: &[i32; 256]) -> i32 {
    let mut acc = 0i32;
    for &c in coeffs {
        let m = barrett_mod_q((c as u32) * 3303);
        acc ^= compress(m, 1) ^ compress(m, 4) ^ compress(m, 10);
    }
    acc
}

fn decompress(y: i32, d: usize) -> i32 {
    (((y as i64) * (Q as i64) + (1i64 << (d - 1))) >> d) as i32
}

fn byte_encode(f: &Poly, d: usize) -> Vec<u8> {
    let mask = (1u32 << d) - 1;
    let mut bit_buf = 0u64;
    let mut bit_len = 0usize;
    let mut out = Vec::with_capacity(32 * d);
    for &coeff in f {
        bit_buf |= ((coeff as u32 & mask) as u64) << bit_len;
        bit_len += d;
        while bit_len >= 8 {
            out.push((bit_buf & 0xff) as u8);
            bit_buf >>= 8;
            bit_len -= 8;
        }
    }
    out
}

fn byte_decode(b: &[u8], d: usize) -> Poly {
    let mask = (1u64 << d) - 1;
    let mut out = [0i32; N];
    let mut idx = 0usize;
    let mut bit_buf = 0u64;
    let mut bit_len = 0usize;
    for &byte in b {
        bit_buf |= (byte as u64) << bit_len;
        bit_len += 8;
        while bit_len >= d && idx < N {
            let val = (bit_buf & mask) as i32;
            // For d == 12, val is in [0, 4095] < 2*Q so cond_sub_q is exact val % Q without division.
            out[idx] = if d == 12 { cond_sub_q(val) } else { val };
            idx += 1;
            bit_buf >>= d;
            bit_len -= d;
        }
    }
    out
}

/// FIPS 203 Algorithm 7 (`SampleNTT`) with unbounded streaming SHAKE128 XOF.
fn sample_ntt(rho: &[u8; 32], j_byte: u8, i_byte: u8) -> Poly {
    let mut seed = [0u8; 34];
    seed[..32].copy_from_slice(rho);
    seed[32] = j_byte;
    seed[33] = i_byte;
    let mut xof = Shake128Xof::new(&seed);
    let mut a = [0i32; N];
    let mut count = 0usize;
    let mut chunk = [0u8; 3];
    while count < N {
        xof.squeeze(&mut chunk);
        let b0 = chunk[0] as i32;
        let b1 = chunk[1] as i32;
        let b2 = chunk[2] as i32;
        let d1 = b0 + 256 * (b1 & 0x0f);
        let d2 = (b1 >> 4) + 16 * b2;
        if d1 < Q {
            a[count] = d1;
            count += 1;
        }
        if d2 < Q && count < N {
            a[count] = d2;
            count += 1;
        }
    }
    a
}

fn sample_poly_cbd2(sigma: &[u8; 32], nonce: u8) -> Poly {
    let mut seed = [0u8; 33];
    seed[..32].copy_from_slice(sigma);
    seed[32] = nonce;
    let mut buf = shake256(&seed, 128);
    let mut f = [0i32; N];
    for i in 0..N {
        let bit_idx = 4 * i;
        let byte = buf[bit_idx >> 3];
        let shift = bit_idx & 7;
        let bits = (byte >> shift) & 0x0f;
        let x = ((bits & 1) + ((bits >> 1) & 1)) as i32;
        let y = (((bits >> 2) & 1) + ((bits >> 3) & 1)) as i32;
        f[i] = cond_add_q(x - y);
    }
    zeroize_bytes_local(&mut seed);
    zeroize_bytes_local(&mut buf);
    f
}

fn kpke_keygen(d: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
    let mut g_in = [0u8; 33];
    g_in[..32].copy_from_slice(d);
    g_in[32] = K as u8;
    let mut g = sha3_512(&g_in);
    let mut rho = [0u8; 32];
    let mut sigma = [0u8; 32];
    rho.copy_from_slice(&g[..32]);
    sigma.copy_from_slice(&g[32..64]);

    let mut a_hat = [[[0i32; N]; K]; K];
    for i in 0..K {
        for j in 0..K {
            a_hat[i][j] = sample_ntt(&rho, j as u8, i as u8);
        }
    }

    let mut s_hat = [[0i32; N]; K];
    let mut e_hat = [[0i32; N]; K];
    for i in 0..K {
        let mut s_poly = sample_poly_cbd2(&sigma, i as u8);
        let mut e_poly = sample_poly_cbd2(&sigma, (K + i) as u8);
        s_hat[i] = ntt(&s_poly);
        e_hat[i] = ntt(&e_poly);
        zeroize_i32s_local(&mut s_poly);
        zeroize_i32s_local(&mut e_poly);
    }

    let mut ek_pke = Vec::with_capacity(MLKEM768_EK_BYTES);
    let mut dk_pke = Vec::with_capacity(384 * K);
    for i in 0..K {
        let mut acc = [0i32; N];
        for j in 0..K {
            let mut prod = multiply_ntts(&a_hat[i][j], &s_hat[j]);
            acc = poly_add(&acc, &prod);
            zeroize_i32s_local(&mut prod);
        }
        let t_hat_i = poly_add(&acc, &e_hat[i]);
        ek_pke.extend_from_slice(&byte_encode(&t_hat_i, 12));
        dk_pke.extend_from_slice(&byte_encode(&s_hat[i], 12));
        zeroize_i32s_local(&mut acc);
    }
    ek_pke.extend_from_slice(&rho);

    zeroize_bytes_local(&mut g_in);
    zeroize_bytes_local(&mut g);
    zeroize_bytes_local(&mut sigma);
    for p in &mut s_hat {
        zeroize_i32s_local(p);
    }
    for p in &mut e_hat {
        zeroize_i32s_local(p);
    }
    (ek_pke, dk_pke)
}

fn kpke_encrypt(ek_pke: &[u8], m: &[u8; 32], r_seed: &[u8; 32]) -> Vec<u8> {
    let mut t_hat = [[0i32; N]; K];
    for i in 0..K {
        t_hat[i] = byte_decode(&ek_pke[384 * i..384 * (i + 1)], 12);
    }
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&ek_pke[384 * K..384 * K + 32]);

    let mut a_hat_t = [[[0i32; N]; K]; K];
    for i in 0..K {
        for j in 0..K {
            a_hat_t[i][j] = sample_ntt(&rho, i as u8, j as u8);
        }
    }

    let mut r_hat = [[0i32; N]; K];
    let mut e1 = [[0i32; N]; K];
    for i in 0..K {
        let mut r_poly = sample_poly_cbd2(r_seed, i as u8);
        r_hat[i] = ntt(&r_poly);
        zeroize_i32s_local(&mut r_poly);
        e1[i] = sample_poly_cbd2(r_seed, (K + i) as u8);
    }
    let mut e2 = sample_poly_cbd2(r_seed, (2 * K) as u8);

    let mut ct = Vec::with_capacity(MLKEM768_CT_BYTES);
    for i in 0..K {
        let mut acc = [0i32; N];
        for j in 0..K {
            let mut prod = multiply_ntts(&a_hat_t[i][j], &r_hat[j]);
            acc = poly_add(&acc, &prod);
            zeroize_i32s_local(&mut prod);
        }
        let mut u_i = poly_add(&inv_ntt(&acc), &e1[i]);
        let mut comp = [0i32; N];
        for c in 0..N {
            comp[c] = compress(u_i[c], DU);
        }
        ct.extend_from_slice(&byte_encode(&comp, DU));
        zeroize_i32s_local(&mut acc);
        zeroize_i32s_local(&mut u_i);
    }

    let mut m_bits = byte_decode(m, 1);
    let mut mu = [0i32; N];
    for i in 0..N {
        mu[i] = decompress(m_bits[i], 1);
    }
    let mut v_acc = [0i32; N];
    for i in 0..K {
        let mut prod = multiply_ntts(&t_hat[i], &r_hat[i]);
        v_acc = poly_add(&v_acc, &prod);
        zeroize_i32s_local(&mut prod);
    }
    let mut v = poly_add(&poly_add(&inv_ntt(&v_acc), &e2), &mu);
    let mut v_comp = [0i32; N];
    for c in 0..N {
        v_comp[c] = compress(v[c], DV);
    }
    ct.extend_from_slice(&byte_encode(&v_comp, DV));

    for p in &mut r_hat {
        zeroize_i32s_local(p);
    }
    for p in &mut e1 {
        zeroize_i32s_local(p);
    }
    zeroize_i32s_local(&mut e2);
    zeroize_i32s_local(&mut m_bits);
    zeroize_i32s_local(&mut mu);
    zeroize_i32s_local(&mut v_acc);
    zeroize_i32s_local(&mut v);
    ct
}

fn kpke_decrypt(dk_pke: &[u8], ct: &[u8]) -> [u8; 32] {
    let c1_len = 32 * DU * K;
    let (c1, c2) = (&ct[..c1_len], &ct[c1_len..]);

    let mut u_hat = [[0i32; N]; K];
    let mut s_hat = [[0i32; N]; K];
    for i in 0..K {
        let u_dec = byte_decode(&c1[32 * DU * i..32 * DU * (i + 1)], DU);
        let mut u_i = [0i32; N];
        for c in 0..N {
            u_i[c] = decompress(u_dec[c], DU);
        }
        u_hat[i] = ntt(&u_i);
        s_hat[i] = byte_decode(&dk_pke[384 * i..384 * (i + 1)], 12);
    }

    let v_dec = byte_decode(c2, DV);
    let mut v = [0i32; N];
    for c in 0..N {
        v[c] = decompress(v_dec[c], DV);
    }

    let mut acc = [0i32; N];
    for i in 0..K {
        let mut prod = multiply_ntts(&s_hat[i], &u_hat[i]);
        acc = poly_add(&acc, &prod);
        zeroize_i32s_local(&mut prod);
    }
    let mut inv_acc = inv_ntt(&acc);
    let mut w = poly_sub(&v, &inv_acc);
    let mut m_bits = [0i32; N];
    for c in 0..N {
        m_bits[c] = compress(w[c], 1);
    }
    let mut m_vec = byte_encode(&m_bits, 1);
    let mut out = [0u8; 32];
    out.copy_from_slice(&m_vec);

    for p in &mut s_hat {
        zeroize_i32s_local(p);
    }
    zeroize_i32s_local(&mut acc);
    zeroize_i32s_local(&mut inv_acc);
    zeroize_i32s_local(&mut w);
    zeroize_i32s_local(&mut m_bits);
    zeroize_bytes_local(&mut m_vec);
    out
}

pub fn mlkem768_keygen(seed_d: &[u8; 32], seed_z: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
    let (ek_pke, dk_pke) = kpke_keygen(seed_d);
    let h_ek = sha3_256(&ek_pke);
    let mut dk = Vec::with_capacity(MLKEM768_DK_BYTES);
    dk.extend_from_slice(&dk_pke);
    dk.extend_from_slice(&ek_pke);
    dk.extend_from_slice(&h_ek);
    dk.extend_from_slice(seed_z);
    (ek_pke, dk)
}

/// FIPS 203 §7.2 modulus check on an ML-KEM-768 encapsulation key: every 12-bit
/// coefficient in `ek[..384 * K]` must be `< Q` (3329).
pub fn validate_mlkem768_ek(ek: &[u8]) -> Result<(), String> {
    if ek.len() != MLKEM768_EK_BYTES {
        return Err(format!("invalid ML-KEM-768 ek length: {}", ek.len()));
    }
    for chunk in ek[..384 * K].chunks_exact(3) {
        let b0 = chunk[0] as i32;
        let b1 = chunk[1] as i32;
        let b2 = chunk[2] as i32;
        let d1 = b0 + 256 * (b1 & 0x0f);
        let d2 = (b1 >> 4) + 16 * b2;
        if d1 >= Q || d2 >= Q {
            return Err("FIPS 203 §7.2 ML-KEM-768 ek modulus check failed (coeff >= 3329)".into());
        }
    }
    Ok(())
}

fn ct_eq_slice(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    std::hint::black_box(diff) == 0
}

fn ct_is_zero_32(b: &[u8; 32]) -> bool {
    let mut acc = 0u8;
    for &x in b {
        acc |= x;
    }
    std::hint::black_box(acc) == 0
}

pub fn mlkem768_encaps(ek: &[u8], msg: &[u8; 32]) -> Result<([u8; 32], Vec<u8>), String> {
    validate_mlkem768_ek(ek)?;
    let h_ek = sha3_256(ek);
    let mut kr_in = [0u8; 64];
    kr_in[..32].copy_from_slice(msg);
    kr_in[32..64].copy_from_slice(&h_ek);
    let mut kr = sha3_512(&kr_in);
    let mut k_shared = [0u8; 32];
    let mut r_seed = [0u8; 32];
    k_shared.copy_from_slice(&kr[..32]);
    r_seed.copy_from_slice(&kr[32..64]);
    let ct = kpke_encrypt(ek, msg, &r_seed);
    zeroize_bytes_local(&mut kr_in);
    zeroize_bytes_local(&mut kr);
    zeroize_bytes_local(&mut r_seed);
    Ok((k_shared, ct))
}

pub fn mlkem768_decaps(dk: &[u8], ct: &[u8]) -> Result<[u8; 32], String> {
    if dk.len() != MLKEM768_DK_BYTES {
        return Err(format!("invalid ML-KEM-768 dk length: {}", dk.len()));
    }
    if ct.len() != MLKEM768_CT_BYTES {
        return Err(format!("invalid ML-KEM-768 ct length: {}", ct.len()));
    }
    let dk_pke = &dk[..384 * K];
    let ek_pke = &dk[384 * K..768 * K + 32];
    let h_ek = &dk[768 * K + 32..768 * K + 64];
    let z = &dk[768 * K + 64..768 * K + 96];

    // FIPS 203 §7.3 decapsulation key input validation: check embedded ek modulus and H(ek)
    validate_mlkem768_ek(ek_pke)?;
    let expected_h_ek = sha3_256(ek_pke);
    if !ct_eq_slice(&expected_h_ek, h_ek) {
        return Err("FIPS 203 §7.3 ML-KEM-768 dk hash check H(ek) failed".to_string());
    }

    let mut m_prime = kpke_decrypt(dk_pke, ct);
    let mut kr_in = [0u8; 64];
    kr_in[..32].copy_from_slice(&m_prime);
    kr_in[32..64].copy_from_slice(h_ek);
    let mut kr_prime = sha3_512(&kr_in);
    let mut k_prime = [0u8; 32];
    let mut r_prime = [0u8; 32];
    k_prime.copy_from_slice(&kr_prime[..32]);
    r_prime.copy_from_slice(&kr_prime[32..64]);

    let mut kbar_in = Vec::with_capacity(32 + ct.len());
    kbar_in.extend_from_slice(z);
    kbar_in.extend_from_slice(ct);
    let mut k_bar_vec = shake256(&kbar_in, 32);

    let mut ct_prime = kpke_encrypt(ek_pke, &m_prime, &r_prime);
    // Branchless constant-time implicit-rejection selection:
    // diff == 0 -> (0u16.wrapping_sub(1)) >> 8 == 0xff; diff != 0 -> 0x00
    let mut diff: u8 = 0;
    for i in 0..MLKEM768_CT_BYTES {
        diff |= ct[i] ^ ct_prime[i];
    }
    let mask = (((std::hint::black_box(diff) as u16).wrapping_sub(1)) >> 8) as u8;
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = (k_prime[i] & mask) | (k_bar_vec[i] & !mask);
    }

    zeroize_bytes_local(&mut m_prime);
    zeroize_bytes_local(&mut kr_in);
    zeroize_bytes_local(&mut kr_prime);
    zeroize_bytes_local(&mut k_prime);
    zeroize_bytes_local(&mut r_prime);
    zeroize_bytes_local(&mut kbar_in);
    zeroize_bytes_local(&mut k_bar_vec);
    zeroize_bytes_local(&mut ct_prime);
    Ok(out)
}

// ---------------------------------------------------------------------------
// Hybrid PQ KEM: X25519 + ML-KEM-768 (matches contrib/mastercoin/poc/pq_kem.py)
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct HybridPQKeypair {
    pub x25519_sk: [u8; 32],
    pub x25519_pk: [u8; 32],
    pub mlkem768_ek: Vec<u8>,
    pub mlkem768_dk: Vec<u8>,
}

impl Drop for HybridPQKeypair {
    fn drop(&mut self) {
        for b in &mut self.x25519_sk {
            // SAFETY: `&mut self.x25519_sk` elements are valid and aligned `u8`s.
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        for b in &mut self.mlkem768_dk {
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

pub fn derive_hybrid_pq_keypair(seed: &[u8]) -> HybridPQKeypair {
    let mut x_in = b"Mastercoin:HybridKEM:X25519:v1".to_vec();
    x_in.extend_from_slice(seed);
    let x25519_sk = sha3_256(&x_in);
    let x25519_pk = x25519_base(&x25519_sk);

    let mut d_in = b"Mastercoin:HybridKEM:MLKEM768:d:v1".to_vec();
    d_in.extend_from_slice(seed);
    let mut d_seed = sha3_256(&d_in);

    let mut z_in = b"Mastercoin:HybridKEM:MLKEM768:z:v1".to_vec();
    z_in.extend_from_slice(seed);
    let mut z_seed = sha3_256(&z_in);

    let (mlkem768_ek, mlkem768_dk) = mlkem768_keygen(&d_seed, &z_seed);

    zeroize_bytes_local(&mut x_in);
    zeroize_bytes_local(&mut d_in);
    zeroize_bytes_local(&mut z_in);
    zeroize_bytes_local(&mut d_seed);
    zeroize_bytes_local(&mut z_seed);

    HybridPQKeypair {
        x25519_sk,
        x25519_pk,
        mlkem768_ek,
        mlkem768_dk,
    }
}

fn combine_hybrid_secret(
    ss_mlkem: &[u8; 32],
    ss_x25519: &[u8; 32],
    mlkem_ct: &[u8],
    eph_x25519_pk: &[u8; 32],
    recipient_x25519_pk: &[u8; 32],
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(40 + 32 + 32 + mlkem_ct.len() + 32 + 32);
    buf.extend_from_slice(b"Mastercoin:HybridKEM:X25519-MLKEM768:v1");
    buf.extend_from_slice(ss_mlkem);
    buf.extend_from_slice(ss_x25519);
    buf.extend_from_slice(mlkem_ct);
    buf.extend_from_slice(eph_x25519_pk);
    buf.extend_from_slice(recipient_x25519_pk);
    let out = sha3_256(&buf);
    zeroize_bytes_local(&mut buf);
    out
}

pub fn hybrid_encaps_deterministic(
    recipient_x25519_pk: &[u8; 32],
    recipient_mlkem_ek: &[u8],
    eph_x25519_sk: &[u8; 32],
    mlkem_msg: &[u8; 32],
) -> Result<([u8; 32], [u8; 32], Vec<u8>), String> {
    let eph_pk = x25519_base(eph_x25519_sk);
    let mut ss_x25519 = x25519(eph_x25519_sk, recipient_x25519_pk);
    // RFC 7748 §6.1: reject low-order / all-zero X25519 shared secret
    if ct_is_zero_32(&ss_x25519) {
        zeroize_bytes_local(&mut ss_x25519);
        return Err("RFC 7748 X25519 low-order public key produced all-zero shared secret".into());
    }
    let (mut ss_mlkem, mlkem_ct) = match mlkem768_encaps(recipient_mlkem_ek, mlkem_msg) {
        Ok(res) => res,
        Err(e) => {
            zeroize_bytes_local(&mut ss_x25519);
            return Err(e);
        }
    };
    let ss_hybrid = combine_hybrid_secret(
        &ss_mlkem,
        &ss_x25519,
        &mlkem_ct,
        &eph_pk,
        recipient_x25519_pk,
    );
    zeroize_bytes_local(&mut ss_x25519);
    zeroize_bytes_local(&mut ss_mlkem);
    Ok((ss_hybrid, eph_pk, mlkem_ct))
}

pub fn hybrid_decaps(
    kp: &HybridPQKeypair,
    eph_x25519_pk: &[u8; 32],
    mlkem_ct: &[u8],
) -> Result<[u8; 32], String> {
    let mut ss_x25519 = x25519(&kp.x25519_sk, eph_x25519_pk);
    if ct_is_zero_32(&ss_x25519) {
        zeroize_bytes_local(&mut ss_x25519);
        return Err("RFC 7748 X25519 low-order ephemeral public key rejected".into());
    }
    let mut ss_mlkem = match mlkem768_decaps(&kp.mlkem768_dk, mlkem_ct) {
        Ok(ss) => ss,
        Err(e) => {
            zeroize_bytes_local(&mut ss_x25519);
            return Err(e);
        }
    };
    let out = combine_hybrid_secret(
        &ss_mlkem,
        &ss_x25519,
        mlkem_ct,
        eph_x25519_pk,
        &kp.x25519_pk,
    );
    zeroize_bytes_local(&mut ss_x25519);
    zeroize_bytes_local(&mut ss_mlkem);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{:02x}", x)).collect()
    }

    #[test]
    fn test_x25519_rfc7748_vector() {
        // RFC 7748 Section 6.1 Alice scalar -> pubkey
        let alice_sk: [u8; 32] = [
            0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d,
            0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45,
            0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a,
            0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a,
        ];
        let alice_pk = x25519_base(&alice_sk);
        assert_eq!(
            hex(&alice_pk),
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        );
    }

    #[test]
    fn test_hybrid_pq_roundtrip_and_implicit_rejection() {
        let kp = derive_hybrid_pq_keypair(b"mastercoin-pq-test-seed");
        assert_eq!(kp.mlkem768_ek.len(), MLKEM768_EK_BYTES);
        assert_eq!(kp.mlkem768_dk.len(), MLKEM768_DK_BYTES);

        let eph_sk = [0x42u8; 32];
        let msg = [0x99u8; 32];
        let (ss_enc, eph_pk, mut ct) =
            hybrid_encaps_deterministic(&kp.x25519_pk, &kp.mlkem768_ek, &eph_sk, &msg).unwrap();
        assert_eq!(ct.len(), MLKEM768_CT_BYTES);

        let ss_dec = hybrid_decaps(&kp, &eph_pk, &ct).unwrap();
        assert_eq!(ss_enc, ss_dec);

        // Tampered ciphertext triggers FIPS 203 implicit rejection (different shared secret)
        ct[0] ^= 0x01;
        let ss_bad = hybrid_decaps(&kp, &eph_pk, &ct).unwrap();
        assert_ne!(ss_enc, ss_bad);

        // FIPS 203 §7.2: ek with out-of-range 12-bit coefficient 0xfff (>= 3329) MUST fail encaps
        let mut bad_ek = kp.mlkem768_ek.clone();
        bad_ek[0] = 0xff;
        bad_ek[1] |= 0x0f;
        assert!(mlkem768_encaps(&bad_ek, &msg).is_err());
        assert!(hybrid_encaps_deterministic(&kp.x25519_pk, &bad_ek, &eph_sk, &msg).is_err());

        // RFC 7748 §6.1: all-zero low-order X25519 public key MUST be rejected
        let zero_pk = [0u8; 32];
        assert!(hybrid_encaps_deterministic(&zero_pk, &kp.mlkem768_ek, &eph_sk, &msg).is_err());
        assert!(hybrid_decaps(&kp, &zero_pk, &ct).is_err());

        // FIPS 203 §7.3: corrupted H(ek) inside dk MUST fail decaps
        let mut bad_dk = kp.mlkem768_dk.clone();
        bad_dk[768 * K + 32] ^= 0x01;
        assert!(mlkem768_decaps(&bad_dk, &ct).is_err());
    }

    #[test]
    fn test_barrett_mod_q_and_compress_ct_exhaustive_parity() {
        // Exhaustively verify division-free compress(x, d) against exact FIPS 203 formula
        for d in [1usize, 4, 10, 11] {
            let mask = (1i32 << d) - 1;
            for x in 0..Q {
                let ref_val = ((((x as i64) << d) + (Q as i64 / 2)) / (Q as i64)) as i32 & mask;
                assert_eq!(compress(x, d), ref_val, "compress mismatch at x={x}, d={d}");
            }
        }
        // Verify cond_sub_q over full [0, 2*Q - 1] and cond_add_q over full [-Q, Q - 1]
        for x in 0..(2 * Q) {
            assert_eq!(cond_sub_q(x), x % Q);
        }
        for x in (-Q)..Q {
            assert_eq!(cond_add_q(x), x.rem_euclid(Q));
        }
        // Verify barrett_mod_q at every multiple boundary k*Q +/- 1 across [0, 25_000_000]
        // plus dense sweeps at 0..=100_000 and around max multiply_ntts sum (22_151_168).
        for x in 0u32..=100_000 {
            assert_eq!(barrett_mod_q(x), (x % (Q as u32)) as i32);
        }
        for x in 22_100_000u32..=22_200_000 {
            assert_eq!(barrett_mod_q(x), (x % (Q as u32)) as i32);
        }
        for k in 1u32..=7_510 {
            let m = k * (Q as u32);
            for x in [m - 1, m, m + 1] {
                if x <= 25_000_000 {
                    assert_eq!(barrett_mod_q(x), (x % (Q as u32)) as i32);
                }
            }
        }
    }

    #[test]
    fn test_ntt_and_barrett_extremal_boundary_polynomials() {
        // Exact schoolbook polynomial multiplication in R_q = Z_q[X] / (X^256 + 1)
        // using i64 arithmetic (zero Barrett/NTT shortcuts) as differential oracle.
        fn schoolbook_mul_rq(f: &Poly, g: &Poly) -> Poly {
            let mut acc = [0i64; N];
            for i in 0..N {
                let fi = f[i] as i64;
                if fi == 0 {
                    continue;
                }
                for j in 0..N {
                    let prod = fi * (g[j] as i64);
                    if i + j < N {
                        acc[i + j] += prod;
                    } else {
                        acc[i + j - N] -= prod;
                    }
                }
            }
            let mut out = [0i32; N];
            for i in 0..N {
                out[i] = acc[i].rem_euclid(Q as i64) as i32;
            }
            out
        }

        let mut alt_0_qm1 = [0i32; N];
        let mut alt_qm1_0 = [0i32; N];
        let mut half_q = [0i32; N];
        let mut impulse_0 = [0i32; N];
        let mut impulse_255 = [0i32; N];
        let mut biased_rand = [0i32; N];
        impulse_0[0] = Q - 1;
        impulse_255[N - 1] = Q - 1;
        let boundary_vals = [0i32, 1, 2, (Q - 1) / 2, (Q + 1) / 2, Q - 2, Q - 1];
        let mut rng = 0xD1B5_4A32_D192_ED03u64;
        for i in 0..N {
            alt_0_qm1[i] = if i % 2 == 0 { 0 } else { Q - 1 };
            alt_qm1_0[i] = if i % 2 == 0 { Q - 1 } else { 0 };
            half_q[i] = if i % 2 == 0 { 1664 } else { 1665 };
            rng ^= rng >> 12;
            rng ^= rng << 25;
            rng ^= rng >> 27;
            let r = rng.wrapping_mul(0x2545_F491_4F6C_DD1D);
            biased_rand[i] = if (r & 0x7) < 6 {
                boundary_vals[(r >> 3) as usize % boundary_vals.len()]
            } else {
                ((r >> 8) as i32).rem_euclid(Q)
            };
        }

        let polys: [(&str, Poly); 9] = [
            ("all_zero", [0i32; N]),
            ("all_one", [1i32; N]),
            ("all_q_minus_1", [Q - 1; N]),
            ("all_q_minus_2", [Q - 2; N]),
            ("alt_0_qm1", alt_0_qm1),
            ("alt_qm1_0", alt_qm1_0),
            ("half_q_1664_1665", half_q),
            ("impulse_0_qm1", impulse_0),
            ("impulse_255_qm1", impulse_255),
        ];

        // 1. NTT -> inv_ntt exact roundtrip + canonical range [0, Q - 1] on every extremal poly
        for (name, f) in &polys {
            let f_hat = ntt(f);
            assert!(
                f_hat.iter().all(|&c| (0..Q).contains(&c)),
                "ntt({name}) produced out-of-range coeff"
            );
            let rt = inv_ntt(&f_hat);
            assert_eq!(&rt, f, "inv_ntt(ntt({name})) roundtrip mismatch");
        }
        assert_eq!(inv_ntt(&ntt(&biased_rand)), biased_rand);

        // 2. Full pairwise R_q multiplication parity against exact i64 schoolbook oracle
        for (na, a) in &polys {
            let a_hat = ntt(a);
            for (nb, b) in &polys {
                let b_hat = ntt(b);
                let prod_ntt = inv_ntt(&multiply_ntts(&a_hat, &b_hat));
                let prod_ref = schoolbook_mul_rq(a, b);
                assert_eq!(
                    prod_ntt, prod_ref,
                    "NTT multiply mismatch vs schoolbook for ({na}, {nb})"
                );
            }
            let prod_b = inv_ntt(&multiply_ntts(&a_hat, &ntt(&biased_rand)));
            assert_eq!(prod_b, schoolbook_mul_rq(a, &biased_rand));
        }

        // 3. Direct worst-case NTT-domain multiply_ntts boundary checks:
        //    (a) [q-1; 256] * [q-1; 256]: odd term a0*b1 + a1*b0 hits exact max
        //        2 * (Q - 1)^2 = 22_151_168 (even term has a1*b1 % Q = 1 -> ~11.08M).
        //    (b) Even-term worst case: a0 = b0 = a1 = Q - 1, b1 = 1 -> a1*b1 % Q = Q - 1,
        //        driving a0*b0 + (a1*b1 % Q)*gamma up to 22_097_920 (at max gamma = 3312).
        let max_hat = [Q - 1; N];
        let direct = multiply_ntts(&max_hat, &max_hat);
        let gam = gammas();
        for i in 0..128 {
            let a0 = (Q - 1) as i64;
            let g = gam[i] as i64;
            let exp0 = (a0 * a0 + ((a0 * a0) % (Q as i64)) * g).rem_euclid(Q as i64) as i32;
            let exp1 = (2 * a0 * a0).rem_euclid(Q as i64) as i32;
            assert_eq!(direct[2 * i], exp0, "direct max multiply_ntts even idx {i}");
            assert_eq!(direct[2 * i + 1], exp1, "direct max multiply_ntts odd idx {i}");
        }
        let mut even_max_b = [Q - 1; N];
        for i in 0..128 {
            even_max_b[2 * i + 1] = 1;
        }
        let direct_even = multiply_ntts(&max_hat, &even_max_b);
        for i in 0..128 {
            let a0 = (Q - 1) as i64;
            let g = gam[i] as i64;
            let exp0 = (a0 * a0 + a0 * g).rem_euclid(Q as i64) as i32;
            let exp1 = (a0 + a0 * a0).rem_euclid(Q as i64) as i32;
            assert_eq!(direct_even[2 * i], exp0, "direct even-max multiply_ntts even idx {i}");
            assert_eq!(direct_even[2 * i + 1], exp1, "direct even-max multiply_ntts odd idx {i}");
        }

        // 4. Extremal poly_add / poly_sub boundaries
        let z = [0i32; N];
        let m = [Q - 1; N];
        assert_eq!(poly_add(&m, &m), [Q - 2; N]);
        assert_eq!(poly_sub(&z, &m), [1i32; N]);
        assert_eq!(poly_sub(&m, &m), z);
    }
}
