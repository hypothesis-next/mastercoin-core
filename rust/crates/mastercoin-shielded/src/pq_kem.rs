//! Pure-Rust Hybrid Post-Quantum KEM (FIPS 203 ML-KEM-768 + RFC 7748 X25519),
//! byte-for-byte compatible with `contrib/mastercoin/poc/pq_kem.py`.

#![allow(dead_code)]

use crate::keccak::{sha3_256, sha3_512, shake128, shake256};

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
        let c = !(b - 1);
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

fn mod_q(x: i32) -> i32 {
    x.rem_euclid(Q)
}

fn pow_mod_q(mut base: i32, mut exp: u32) -> i32 {
    let mut res = 1i32;
    base = mod_q(base);
    while exp > 0 {
        if (exp & 1) == 1 {
            res = (res * base) % Q;
        }
        base = (base * base) % Q;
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

fn zetas() -> [i32; 128] {
    let mut z = [0i32; 128];
    for i in 0..128 {
        z[i] = pow_mod_q(17, bit_rev_7(i as u32));
    }
    z
}

fn gammas() -> [i32; 128] {
    let mut g = [0i32; 128];
    for i in 0..128 {
        g[i] = pow_mod_q(17, 2 * bit_rev_7(i as u32) + 1);
    }
    g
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
                let t = (zeta * a[j + length]) % Q;
                a[j + length] = mod_q(a[j] - t);
                a[j] = mod_q(a[j] + t);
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
                a[j] = mod_q(t + a[j + length]);
                a[j + length] = mod_q(zeta * mod_q(a[j + length] - t));
            }
            start += 2 * length;
        }
        length <<= 1;
    }
    for x in &mut a {
        *x = (*x * INV_128_MOD_Q) % Q;
    }
    a
}

fn multiply_ntts(f: &Poly, g: &Poly) -> Poly {
    let gam = gammas();
    let mut h = [0i32; N];
    for i in 0..128 {
        let (a0, a1) = (f[2 * i], f[2 * i + 1]);
        let (b0, b1) = (g[2 * i], g[2 * i + 1]);
        let gamma = gam[i];
        h[2 * i] = (a0 * b0 + ((a1 * b1) % Q) * gamma) % Q;
        h[2 * i + 1] = (a0 * b1 + a1 * b0) % Q;
    }
    h
}

fn poly_add(a: &Poly, b: &Poly) -> Poly {
    let mut out = [0i32; N];
    for i in 0..N {
        out[i] = mod_q(a[i] + b[i]);
    }
    out
}

fn poly_sub(a: &Poly, b: &Poly) -> Poly {
    let mut out = [0i32; N];
    for i in 0..N {
        out[i] = mod_q(a[i] - b[i]);
    }
    out
}

fn compress(x: i32, d: usize) -> i32 {
    ((((x as i64) << d) + (Q as i64 / 2)) / (Q as i64)) as i32 & ((1 << d) - 1)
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
    let m = if d == 12 { Q } else { 1 << d };
    let mask = (1u64 << d) - 1;
    let mut out = [0i32; N];
    let mut idx = 0usize;
    let mut bit_buf = 0u64;
    let mut bit_len = 0usize;
    for &byte in b {
        bit_buf |= (byte as u64) << bit_len;
        bit_len += 8;
        while bit_len >= d && idx < N {
            out[idx] = ((bit_buf & mask) as i32) % m;
            idx += 1;
            bit_buf >>= d;
            bit_len -= d;
        }
    }
    out
}

fn sample_ntt(rho: &[u8; 32], j_byte: u8, i_byte: u8) -> Poly {
    let mut seed = [0u8; 34];
    seed[..32].copy_from_slice(rho);
    seed[32] = j_byte;
    seed[33] = i_byte;
    let stream = shake128(&seed, 840);
    let mut a = [0i32; N];
    let mut count = 0usize;
    let mut pos = 0usize;
    while count < N {
        let b0 = stream[pos] as i32;
        let b1 = stream[pos + 1] as i32;
        let b2 = stream[pos + 2] as i32;
        pos += 3;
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
    let buf = shake256(&seed, 128);
    let mut f = [0i32; N];
    for i in 0..N {
        let bit_idx = 4 * i;
        let byte = buf[bit_idx >> 3];
        let shift = bit_idx & 7;
        let bits = (byte >> shift) & 0x0f;
        let x = ((bits & 1) + ((bits >> 1) & 1)) as i32;
        let y = (((bits >> 2) & 1) + ((bits >> 3) & 1)) as i32;
        f[i] = mod_q(x - y);
    }
    f
}

fn kpke_keygen(d: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
    let mut g_in = [0u8; 33];
    g_in[..32].copy_from_slice(d);
    g_in[32] = K as u8;
    let g = sha3_512(&g_in);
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
        s_hat[i] = ntt(&sample_poly_cbd2(&sigma, i as u8));
        e_hat[i] = ntt(&sample_poly_cbd2(&sigma, (K + i) as u8));
    }

    let mut ek_pke = Vec::with_capacity(MLKEM768_EK_BYTES);
    let mut dk_pke = Vec::with_capacity(384 * K);
    for i in 0..K {
        let mut acc = [0i32; N];
        for j in 0..K {
            let prod = multiply_ntts(&a_hat[i][j], &s_hat[j]);
            acc = poly_add(&acc, &prod);
        }
        let t_hat_i = poly_add(&acc, &e_hat[i]);
        ek_pke.extend_from_slice(&byte_encode(&t_hat_i, 12));
        dk_pke.extend_from_slice(&byte_encode(&s_hat[i], 12));
    }
    ek_pke.extend_from_slice(&rho);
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
        r_hat[i] = ntt(&sample_poly_cbd2(r_seed, i as u8));
        e1[i] = sample_poly_cbd2(r_seed, (K + i) as u8);
    }
    let e2 = sample_poly_cbd2(r_seed, (2 * K) as u8);

    let mut ct = Vec::with_capacity(MLKEM768_CT_BYTES);
    for i in 0..K {
        let mut acc = [0i32; N];
        for j in 0..K {
            let prod = multiply_ntts(&a_hat_t[i][j], &r_hat[j]);
            acc = poly_add(&acc, &prod);
        }
        let u_i = poly_add(&inv_ntt(&acc), &e1[i]);
        let mut comp = [0i32; N];
        for c in 0..N {
            comp[c] = compress(u_i[c], DU);
        }
        ct.extend_from_slice(&byte_encode(&comp, DU));
    }

    let m_bits = byte_decode(m, 1);
    let mut mu = [0i32; N];
    for i in 0..N {
        mu[i] = decompress(m_bits[i], 1);
    }
    let mut v_acc = [0i32; N];
    for i in 0..K {
        let prod = multiply_ntts(&t_hat[i], &r_hat[i]);
        v_acc = poly_add(&v_acc, &prod);
    }
    let v = poly_add(&poly_add(&inv_ntt(&v_acc), &e2), &mu);
    let mut v_comp = [0i32; N];
    for c in 0..N {
        v_comp[c] = compress(v[c], DV);
    }
    ct.extend_from_slice(&byte_encode(&v_comp, DV));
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
        let prod = multiply_ntts(&s_hat[i], &u_hat[i]);
        acc = poly_add(&acc, &prod);
    }
    let w = poly_sub(&v, &inv_ntt(&acc));
    let mut m_bits = [0i32; N];
    for c in 0..N {
        m_bits[c] = compress(w[c], 1);
    }
    let m_vec = byte_encode(&m_bits, 1);
    let mut out = [0u8; 32];
    out.copy_from_slice(&m_vec);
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
    let kr = sha3_512(&kr_in);
    let mut k_shared = [0u8; 32];
    let mut r_seed = [0u8; 32];
    k_shared.copy_from_slice(&kr[..32]);
    r_seed.copy_from_slice(&kr[32..64]);
    let ct = kpke_encrypt(ek, msg, &r_seed);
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

    let m_prime = kpke_decrypt(dk_pke, ct);
    let mut kr_in = [0u8; 64];
    kr_in[..32].copy_from_slice(&m_prime);
    kr_in[32..64].copy_from_slice(h_ek);
    let kr_prime = sha3_512(&kr_in);
    let mut k_prime = [0u8; 32];
    let mut r_prime = [0u8; 32];
    k_prime.copy_from_slice(&kr_prime[..32]);
    r_prime.copy_from_slice(&kr_prime[32..64]);

    let mut kbar_in = Vec::with_capacity(32 + ct.len());
    kbar_in.extend_from_slice(z);
    kbar_in.extend_from_slice(ct);
    let k_bar_vec = shake256(&kbar_in, 32);

    let ct_prime = kpke_encrypt(ek_pke, &m_prime, &r_prime);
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
    let d_seed = sha3_256(&d_in);

    let mut z_in = b"Mastercoin:HybridKEM:MLKEM768:z:v1".to_vec();
    z_in.extend_from_slice(seed);
    let z_seed = sha3_256(&z_in);

    let (mlkem768_ek, mlkem768_dk) = mlkem768_keygen(&d_seed, &z_seed);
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
    sha3_256(&buf)
}

pub fn hybrid_encaps_deterministic(
    recipient_x25519_pk: &[u8; 32],
    recipient_mlkem_ek: &[u8],
    eph_x25519_sk: &[u8; 32],
    mlkem_msg: &[u8; 32],
) -> Result<([u8; 32], [u8; 32], Vec<u8>), String> {
    let eph_pk = x25519_base(eph_x25519_sk);
    let ss_x25519 = x25519(eph_x25519_sk, recipient_x25519_pk);
    // RFC 7748 §6.1: reject low-order / all-zero X25519 shared secret
    if ct_is_zero_32(&ss_x25519) {
        return Err("RFC 7748 X25519 low-order public key produced all-zero shared secret".into());
    }
    let (ss_mlkem, mlkem_ct) = mlkem768_encaps(recipient_mlkem_ek, mlkem_msg)?;
    let ss_hybrid = combine_hybrid_secret(
        &ss_mlkem,
        &ss_x25519,
        &mlkem_ct,
        &eph_pk,
        recipient_x25519_pk,
    );
    Ok((ss_hybrid, eph_pk, mlkem_ct))
}

pub fn hybrid_decaps(
    kp: &HybridPQKeypair,
    eph_x25519_pk: &[u8; 32],
    mlkem_ct: &[u8],
) -> Result<[u8; 32], String> {
    let ss_x25519 = x25519(&kp.x25519_sk, eph_x25519_pk);
    if ct_is_zero_32(&ss_x25519) {
        return Err("RFC 7748 X25519 low-order ephemeral public key rejected".into());
    }
    let ss_mlkem = mlkem768_decaps(&kp.mlkem768_dk, mlkem_ct)?;
    Ok(combine_hybrid_secret(
        &ss_mlkem,
        &ss_x25519,
        mlkem_ct,
        eph_x25519_pk,
        &kp.x25519_pk,
    ))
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
}
