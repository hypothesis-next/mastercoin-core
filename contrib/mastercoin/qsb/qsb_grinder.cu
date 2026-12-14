// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// Credit: QSB designed and led by David Johnston (OmniLayer/Omni-QSB),
// implemented by Bernardo, based on Config A from the QSB paper by Avihu Levy,
// MIT licence, adopted into mastercoin-core with attribution.
//
// Self-contained dual-target CUDA / C++17 Quantum-Safe Bitcoin (QSB Config A)
// GPU grinder & parity verifier.
//
// Key efficiency optimizations (zero consensus changes):
//   1. SHA-256 midstate caching:
//        - Stage 1 (Pinning): precomputes midstate up to nLockTime (even for
//          ~9.8 KB QSB->QSB outputs!), reducing GPU hashing to 1-2 SHA-256 blocks.
//        - Stage 2 & 3 (Round 1/2): orders 7-subset prefixes in high-tail colex
//          order and caches the SHA-256 midstate up to dummy offset a6, skipping
//          ~70-95% of script_code hashing in the inner (a7, a8) loop.
//   2. 8-bit precomputed affine table for k*G (max 31 mixed additions, 0 doublings).
//   3. 8-way EC pubkey recovery: computes Z = (-z * r^-1)*G once and checks
//      recid=0..3 (Z +/- P0 at x=r, plus Z +/- P2 at x=r+N when dual-on-curve)
//      across BOTH 33-byte compressed and 65-byte uncompressed key_nonce
//      encodings — up to 8 puzzle tries per k*G (~4x throughput).
//   4. Montgomery batch modular inversion (1 fe_inv per 128 points / 256 hashes).
//   5. 3-byte early-exit DER header filter (0x30 0x1d 0x02 / 0x30 0x11 0x02)
//      before strict BIP 66 low-S DER validation.
//   6. Spendable-only Pinning search: qsb_sequence in [0x80000000, 0xFFFFFFFE]
//      (BIP 68 disabled) and locktime in [lt_min, lt_max) (always final).
//
// Build (CUDA GPU):
//   nvcc -O3 -std=c++17 -arch=sm_89 contrib/mastercoin/qsb/qsb_grinder.cu -o qsb_grinder_cuda
// Build (CPU / CI parity & verification):
//   g++ -O3 -std=c++17 -Wall -Wextra -Werror -pthread -x c++ contrib/mastercoin/qsb/qsb_grinder.cu -o qsb_grinder_cpu

#include <algorithm>
#include <atomic>
#include <cinttypes>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#ifdef __CUDACC__
#include <cuda_runtime.h>
#define HD __host__ __device__
#define HDI __host__ __device__ __forceinline__
#else
#define HD
#define HDI inline
#endif

namespace qsb {

// ---------------------------------------------------------------------------
// Portable 64x64->128 multiply & add/sub carry helpers
// ---------------------------------------------------------------------------

HDI void mul64(uint64_t a, uint64_t b, uint64_t& lo, uint64_t& hi) {
    lo = a * b;
#ifdef __CUDA_ARCH__
    hi = __umul64hi(a, b);
#else
    unsigned __int128 p = static_cast<unsigned __int128>(a) * static_cast<unsigned __int128>(b);
    hi = static_cast<uint64_t>(p >> 64);
#endif
}

HDI uint64_t addc64(uint64_t a, uint64_t b, uint64_t& carry) {
    uint64_t s1 = a + b;
    uint64_t c1 = (s1 < a) ? 1ULL : 0ULL;
    uint64_t s2 = s1 + carry;
    uint64_t c2 = (s2 < s1) ? 1ULL : 0ULL;
    carry = c1 + c2;
    return s2;
}

HDI uint64_t subb64(uint64_t a, uint64_t b, uint64_t& borrow) {
    uint64_t d1 = a - b;
    uint64_t b1 = (a < b) ? 1ULL : 0ULL;
    uint64_t d2 = d1 - borrow;
    uint64_t b2 = (d1 < borrow) ? 1ULL : 0ULL;
    borrow = b1 + b2;
    return d2;
}

// ---------------------------------------------------------------------------
// secp256k1 256-bit Field Arithmetic (mod p = 2^256 - 2^32 - 977)
// Little-endian limbs: d[0] is least significant 64 bits.
// ---------------------------------------------------------------------------

struct Fe {
    uint64_t d[4];
};

static constexpr uint64_t FE_P0 = 0xFFFFFFFEFFFFFC2FULL;
static constexpr uint64_t FE_P1 = 0xFFFFFFFFFFFFFFFFULL;
static constexpr uint64_t FE_P2 = 0xFFFFFFFFFFFFFFFFULL;
static constexpr uint64_t FE_P3 = 0xFFFFFFFFFFFFFFFFULL;
static constexpr uint64_t FE_K  = 0x00000001000003D1ULL; // 2^32 + 977

// secp256k1 group order N and K_N = 2^256 - N
static constexpr uint64_t SC_N0 = 0xBFD25E8CD0364141ULL;
static constexpr uint64_t SC_N1 = 0xBAAEDCE6AF48A03BULL;
static constexpr uint64_t SC_N2 = 0xFFFFFFFFFFFFFFFEULL;
static constexpr uint64_t SC_N3 = 0xFFFFFFFFFFFFFFFFULL;

static constexpr uint64_t SC_HN0 = 0xDFE92F46681B20A0ULL; // floor(N/2)
static constexpr uint64_t SC_HN1 = 0x5D576E7357A4501DULL;
static constexpr uint64_t SC_HN2 = 0xFFFFFFFFFFFFFFFFULL;
static constexpr uint64_t SC_HN3 = 0x7FFFFFFFFFFFFFFFULL;

static constexpr uint64_t SC_KN0 = 0x402DA1732FC9BEBFULL;
static constexpr uint64_t SC_KN1 = 0x4551231950B75FC4ULL;
static constexpr uint64_t SC_KN2 = 0x0000000000000001ULL;

HDI void fe_set_zero(Fe& r) { r.d[0] = r.d[1] = r.d[2] = r.d[3] = 0; }
HDI void fe_set_one(Fe& r)  { r.d[0] = 1; r.d[1] = r.d[2] = r.d[3] = 0; }
HDI bool fe_is_zero(const Fe& a) { return (a.d[0] | a.d[1] | a.d[2] | a.d[3]) == 0; }

HDI bool fe_ge_p(const Fe& a) {
    if (a.d[3] != FE_P3) return a.d[3] > FE_P3;
    if (a.d[2] != FE_P2) return a.d[2] > FE_P2;
    if (a.d[1] != FE_P1) return a.d[1] > FE_P1;
    return a.d[0] >= FE_P0;
}

HDI void fe_normalize(Fe& a) {
    if (fe_ge_p(a)) {
        uint64_t b = 0;
        a.d[0] = subb64(a.d[0], FE_P0, b);
        a.d[1] = subb64(a.d[1], FE_P1, b);
        a.d[2] = subb64(a.d[2], FE_P2, b);
        a.d[3] = subb64(a.d[3], FE_P3, b);
    }
}

HDI void fe_add(Fe& r, const Fe& a, const Fe& b) {
    uint64_t c = 0;
    r.d[0] = addc64(a.d[0], b.d[0], c);
    r.d[1] = addc64(a.d[1], b.d[1], c);
    r.d[2] = addc64(a.d[2], b.d[2], c);
    r.d[3] = addc64(a.d[3], b.d[3], c);
    if (c || fe_ge_p(r)) {
        uint64_t br = 0;
        r.d[0] = subb64(r.d[0], FE_P0, br);
        r.d[1] = subb64(r.d[1], FE_P1, br);
        r.d[2] = subb64(r.d[2], FE_P2, br);
        r.d[3] = subb64(r.d[3], FE_P3, br);
    }
}

HDI void fe_sub(Fe& r, const Fe& a, const Fe& b) {
    uint64_t br = 0;
    r.d[0] = subb64(a.d[0], b.d[0], br);
    r.d[1] = subb64(a.d[1], b.d[1], br);
    r.d[2] = subb64(a.d[2], b.d[2], br);
    r.d[3] = subb64(a.d[3], b.d[3], br);
    if (br) {
        uint64_t c = 0;
        r.d[0] = addc64(r.d[0], FE_P0, c);
        r.d[1] = addc64(r.d[1], FE_P1, c);
        r.d[2] = addc64(r.d[2], FE_P2, c);
        r.d[3] = addc64(r.d[3], FE_P3, c);
    }
}

HDI void fe_neg(Fe& r, const Fe& a) {
    if (fe_is_zero(a)) {
        fe_set_zero(r);
        return;
    }
    uint64_t br = 0;
    r.d[0] = subb64(FE_P0, a.d[0], br);
    r.d[1] = subb64(FE_P1, a.d[1], br);
    r.d[2] = subb64(FE_P2, a.d[2], br);
    r.d[3] = subb64(FE_P3, a.d[3], br);
}

HDI void fe_mul(Fe& r, const Fe& a, const Fe& b) {
    uint64_t t[8] = {0, 0, 0, 0, 0, 0, 0, 0};
    for (int i = 0; i < 4; ++i) {
        uint64_t carry = 0;
        for (int j = 0; j < 4; ++j) {
            uint64_t lo, hi;
            mul64(a.d[i], b.d[j], lo, hi);
            uint64_t c1 = 0;
            uint64_t s = addc64(t[i + j], lo, c1);
            uint64_t c2 = 0;
            s = addc64(s, carry, c2);
            t[i + j] = s;
            carry = hi + c1 + c2;
        }
        t[i + 4] += carry;
    }

    // Reduce t[4..7] * (2^32 + 977) into t[0..3]
    uint64_t hi_carry = 0;
    {
        uint64_t carry = 0;
        for (int i = 0; i < 4; ++i) {
            uint64_t lo, hi;
            mul64(t[i + 4], FE_K, lo, hi);
            uint64_t c1 = 0;
            uint64_t s = addc64(t[i], lo, c1);
            uint64_t c2 = 0;
            s = addc64(s, carry, c2);
            t[i] = s;
            carry = hi + c1 + c2;
        }
        hi_carry = carry;
    }

    // Reduce hi_carry * FE_K (at most ~2^66) into t[0..3]
    uint64_t lo, hi;
    mul64(hi_carry, FE_K, lo, hi);
    uint64_t c = 0;
    r.d[0] = addc64(t[0], lo, c);
    r.d[1] = addc64(t[1], hi, c);
    r.d[2] = addc64(t[2], 0, c);
    r.d[3] = addc64(t[3], 0, c);
    if (c) {
        uint64_t c2 = 0;
        r.d[0] = addc64(r.d[0], FE_K, c2);
        r.d[1] = addc64(r.d[1], 0, c2);
        r.d[2] = addc64(r.d[2], 0, c2);
        r.d[3] = addc64(r.d[3], 0, c2);
    }
    fe_normalize(r);
}

HDI void fe_sqr(Fe& r, const Fe& a) { fe_mul(r, a, a); }

// Fermat inversion a^(p-2) mod p using exact 255-sqr + 14-mul addition chain.
HD void fe_inv(Fe& r, const Fe& a) {
    Fe x2, x3, x6, x9, x11, x22, x44, x88, x176, x220, x223, t;
    fe_sqr(x2, a); fe_mul(x2, x2, a);
    fe_sqr(x3, x2); fe_mul(x3, x3, a);

    x6 = x3; for (int i = 0; i < 3; ++i) fe_sqr(x6, x6); fe_mul(x6, x6, x3);
    x9 = x6; for (int i = 0; i < 3; ++i) fe_sqr(x9, x9); fe_mul(x9, x9, x3);
    x11 = x9; for (int i = 0; i < 2; ++i) fe_sqr(x11, x11); fe_mul(x11, x11, x2);
    x22 = x11; for (int i = 0; i < 11; ++i) fe_sqr(x22, x22); fe_mul(x22, x22, x11);
    x44 = x22; for (int i = 0; i < 22; ++i) fe_sqr(x44, x44); fe_mul(x44, x44, x22);
    x88 = x44; for (int i = 0; i < 44; ++i) fe_sqr(x88, x88); fe_mul(x88, x88, x44);
    x176 = x88; for (int i = 0; i < 88; ++i) fe_sqr(x176, x176); fe_mul(x176, x176, x88);
    x220 = x176; for (int i = 0; i < 44; ++i) fe_sqr(x220, x220); fe_mul(x220, x220, x44);
    x223 = x220; for (int i = 0; i < 3; ++i) fe_sqr(x223, x223); fe_mul(x223, x223, x3);

    t = x223;
    for (int i = 0; i < 23; ++i) fe_sqr(t, t);
    fe_mul(t, t, x22);
    for (int i = 0; i < 5; ++i) fe_sqr(t, t);
    fe_mul(t, t, a);
    for (int i = 0; i < 3; ++i) fe_sqr(t, t);
    fe_mul(t, t, x2);
    for (int i = 0; i < 2; ++i) fe_sqr(t, t);
    fe_mul(r, t, a);
}

HDI void fe_from_be32(Fe& r, const uint8_t in[32]) {
    for (int i = 0; i < 4; ++i) {
        const uint8_t* p = in + (3 - i) * 8;
        r.d[i] = (static_cast<uint64_t>(p[0]) << 56) |
                 (static_cast<uint64_t>(p[1]) << 48) |
                 (static_cast<uint64_t>(p[2]) << 40) |
                 (static_cast<uint64_t>(p[3]) << 32) |
                 (static_cast<uint64_t>(p[4]) << 24) |
                 (static_cast<uint64_t>(p[5]) << 16) |
                 (static_cast<uint64_t>(p[6]) << 8)  |
                 (static_cast<uint64_t>(p[7]));
    }
}

HDI void fe_to_be32(uint8_t out[32], const Fe& a) {
    for (int i = 0; i < 4; ++i) {
        uint64_t v = a.d[3 - i];
        out[i * 8 + 0] = static_cast<uint8_t>(v >> 56);
        out[i * 8 + 1] = static_cast<uint8_t>(v >> 48);
        out[i * 8 + 2] = static_cast<uint8_t>(v >> 40);
        out[i * 8 + 3] = static_cast<uint8_t>(v >> 32);
        out[i * 8 + 4] = static_cast<uint8_t>(v >> 24);
        out[i * 8 + 5] = static_cast<uint8_t>(v >> 16);
        out[i * 8 + 6] = static_cast<uint8_t>(v >> 8);
        out[i * 8 + 7] = static_cast<uint8_t>(v);
    }
}

// ---------------------------------------------------------------------------
// Scalar multiplication mod N: r = (a * b) mod N
// ---------------------------------------------------------------------------

HDI bool sc_ge_n(const uint64_t a[4]) {
    if (a[3] != SC_N3) return a[3] > SC_N3;
    if (a[2] != SC_N2) return a[2] > SC_N2;
    if (a[1] != SC_N1) return a[1] > SC_N1;
    return a[0] >= SC_N0;
}

HDI void sc_sub_n(uint64_t a[4]) {
    uint64_t br = 0;
    a[0] = subb64(a[0], SC_N0, br);
    a[1] = subb64(a[1], SC_N1, br);
    a[2] = subb64(a[2], SC_N2, br);
    a[3] = subb64(a[3], SC_N3, br);
}

HD void sc_mul_mod_n(Fe& r, const Fe& a_in, const Fe& b_in) {
    Fe a = a_in;
    Fe b = b_in;
    while (sc_ge_n(a.d)) sc_sub_n(a.d);
    while (sc_ge_n(b.d)) sc_sub_n(b.d);

    // 512-bit product t[0..7]
    uint64_t t[8] = {0, 0, 0, 0, 0, 0, 0, 0};
    for (int i = 0; i < 4; ++i) {
        uint64_t carry = 0;
        for (int j = 0; j < 4; ++j) {
            uint64_t lo, hi;
            mul64(a.d[i], b.d[j], lo, hi);
            uint64_t c1 = 0;
            uint64_t s = addc64(t[i + j], lo, c1);
            uint64_t c2 = 0;
            s = addc64(s, carry, c2);
            t[i + j] = s;
            carry = hi + c1 + c2;
        }
        t[i + 4] += carry;
    }

    // Pass 1: t[0..3] + t[4..7] * K_N (K_N has 3 limbs: SC_KN0, SC_KN1, 1) -> u[0..6]
    const uint64_t kn[3] = {SC_KN0, SC_KN1, SC_KN2};
    uint64_t u[7] = {t[0], t[1], t[2], t[3], 0, 0, 0};
    for (int i = 0; i < 4; ++i) {
        uint64_t carry = 0;
        for (int j = 0; j < 3; ++j) {
            uint64_t lo, hi;
            mul64(t[i + 4], kn[j], lo, hi);
            uint64_t c1 = 0;
            uint64_t s = addc64(u[i + j], lo, c1);
            uint64_t c2 = 0;
            s = addc64(s, carry, c2);
            u[i + j] = s;
            carry = hi + c1 + c2;
        }
        int pos = i + 3;
        while (carry && pos < 7) {
            uint64_t c1 = 0;
            u[pos] = addc64(u[pos], carry, c1);
            carry = c1;
            ++pos;
        }
    }

    // Pass 2: u[0..3] + u[4..6] * K_N -> v[0..5]
    uint64_t v[6] = {u[0], u[1], u[2], u[3], 0, 0};
    for (int i = 0; i < 3; ++i) {
        uint64_t carry = 0;
        for (int j = 0; j < 3; ++j) {
            uint64_t lo, hi;
            mul64(u[i + 4], kn[j], lo, hi);
            uint64_t c1 = 0;
            uint64_t s = addc64(v[i + j], lo, c1);
            uint64_t c2 = 0;
            s = addc64(s, carry, c2);
            v[i + j] = s;
            carry = hi + c1 + c2;
        }
        int pos = i + 3;
        while (carry && pos < 6) {
            uint64_t c1 = 0;
            v[pos] = addc64(v[pos], carry, c1);
            carry = c1;
            ++pos;
        }
    }

    // Pass 3: v[0..3] + v[4..5] * K_N -> w[0..4] (w[4] <= 1)
    uint64_t w[5] = {v[0], v[1], v[2], v[3], 0};
    for (int i = 0; i < 2; ++i) {
        uint64_t carry = 0;
        for (int j = 0; j < 3; ++j) {
            uint64_t lo, hi;
            mul64(v[i + 4], kn[j], lo, hi);
            uint64_t c1 = 0;
            uint64_t s = addc64(w[i + j], lo, c1);
            uint64_t c2 = 0;
            s = addc64(s, carry, c2);
            w[i + j] = s;
            carry = hi + c1 + c2;
        }
        int pos = i + 3;
        while (carry && pos < 5) {
            uint64_t c1 = 0;
            w[pos] = addc64(w[pos], carry, c1);
            carry = c1;
            ++pos;
        }
    }

    // Final fold of w[4] (if nonzero, <= 2)
    while (w[4] > 0) {
        uint64_t mult = w[4];
        w[4] = 0;
        uint64_t carry = 0;
        for (int j = 0; j < 3; ++j) {
            uint64_t lo, hi;
            mul64(mult, kn[j], lo, hi);
            uint64_t c1 = 0;
            uint64_t s = addc64(w[j], lo, c1);
            uint64_t c2 = 0;
            s = addc64(s, carry, c2);
            w[j] = s;
            carry = hi + c1 + c2;
        }
        uint64_t c1 = 0;
        w[3] = addc64(w[3], carry, c1);
        w[4] += c1;
    }

    r.d[0] = w[0]; r.d[1] = w[1]; r.d[2] = w[2]; r.d[3] = w[3];
    while (sc_ge_n(r.d)) sc_sub_n(r.d);
}

// ---------------------------------------------------------------------------
// secp256k1 Elliptic Curve Ops (Jacobian + Affine Mixed Addition & 8-bit Table)
// ---------------------------------------------------------------------------

struct PtAff {
    Fe x;
    Fe y;
};

struct PtJac {
    Fe x;
    Fe y;
    Fe z;
    bool inf;
};

HDI void pt_double(PtJac& r, const PtJac& a) {
    if (a.inf || fe_is_zero(a.y)) {
        r.inf = true;
        return;
    }
    Fe s, m, xx, yy, yyyy, t1, t2;
    fe_sqr(xx, a.x);
    fe_sqr(yy, a.y);
    fe_sqr(yyyy, yy);

    // s = 4 * x * yy
    fe_mul(s, a.x, yy);
    fe_add(s, s, s);
    fe_add(s, s, s);

    // m = 3 * xx
    fe_add(m, xx, xx);
    fe_add(m, m, xx);

    // x3 = m^2 - 2*s
    fe_sqr(r.x, m);
    fe_sub(r.x, r.x, s);
    fe_sub(r.x, r.x, s);

    // y3 = m * (s - x3) - 8 * yyyy
    fe_sub(t1, s, r.x);
    fe_mul(t1, m, t1);
    fe_add(t2, yyyy, yyyy);
    fe_add(t2, t2, t2);
    fe_add(t2, t2, t2);
    fe_sub(r.y, t1, t2);

    // z3 = 2 * y * z
    fe_mul(t1, a.y, a.z);
    fe_add(r.z, t1, t1);
    r.inf = false;
}

// Complete Jacobian + Affine mixed addition: r = a + b (b is non-infinity affine)
HDI void pt_add_mixed(PtJac& r, const PtJac& a, const PtAff& b) {
    if (a.inf) {
        r.x = b.x;
        r.y = b.y;
        fe_set_one(r.z);
        r.inf = false;
        return;
    }
    Fe z1z1, u2, s2, h, hh, hhh, rr, v, t1, t2;
    fe_sqr(z1z1, a.z);
    fe_mul(u2, b.x, z1z1);
    fe_mul(t1, a.z, z1z1);
    fe_mul(s2, b.y, t1);

    fe_sub(h, u2, a.x);
    fe_sub(rr, s2, a.y);

    if (fe_is_zero(h)) {
        if (fe_is_zero(rr)) {
            pt_double(r, a);
        } else {
            r.inf = true;
        }
        return;
    }

    fe_sqr(hh, h);
    fe_mul(hhh, h, hh);
    fe_mul(v, a.x, hh);

    // x3 = rr^2 - hhh - 2*v
    fe_sqr(r.x, rr);
    fe_sub(r.x, r.x, hhh);
    fe_sub(r.x, r.x, v);
    fe_sub(r.x, r.x, v);

    // y3 = rr * (v - x3) - a.y * hhh
    fe_sub(t1, v, r.x);
    fe_mul(t1, rr, t1);
    fe_mul(t2, a.y, hhh);
    fe_sub(r.y, t1, t2);

    // z3 = a.z * h
    fe_mul(r.z, a.z, h);
    r.inf = false;
}

// Build 8-bit precomputed affine table of G: table[w * 255 + (b - 1)] = (b * 2^(8*w)) * G
static void build_g_table(std::vector<PtAff>& table) {
    table.resize(32 * 255);
    PtAff g;
    g.x.d[0] = 0x59F2815B16F81798ULL;
    g.x.d[1] = 0x029BFCDB2DCE28D9ULL;
    g.x.d[2] = 0x55A06295CE870B07ULL;
    g.x.d[3] = 0x79BE667EF9DCBBACULL;
    g.y.d[0] = 0x9C47D08FFB10D4B8ULL;
    g.y.d[1] = 0xFD17B448A6855419ULL;
    g.y.d[2] = 0x5DA4FBFC0E1108A8ULL;
    g.y.d[3] = 0x483ADA7726A3C465ULL;

    PtJac base;
    base.x = g.x; base.y = g.y; fe_set_one(base.z); base.inf = false;

    for (int w = 0; w < 32; ++w) {
        // Convert base to affine
        Fe zi, zi2, zi3;
        fe_inv(zi, base.z);
        fe_sqr(zi2, zi);
        fe_mul(zi3, zi2, zi);
        PtAff base_aff;
        fe_mul(base_aff.x, base.x, zi2);
        fe_mul(base_aff.y, base.y, zi3);

        // Compute 1*base .. 255*base in Jacobian, then batch invert
        std::vector<PtJac> accs(255);
        accs[0].x = base_aff.x;
        accs[0].y = base_aff.y;
        fe_set_one(accs[0].z);
        accs[0].inf = false;
        for (int b = 1; b < 255; ++b) {
            pt_add_mixed(accs[b], accs[b - 1], base_aff);
        }

        // Montgomery batch inversion for 255 points
        std::vector<Fe> pref(255);
        pref[0] = accs[0].z;
        for (int b = 1; b < 255; ++b) {
            fe_mul(pref[b], pref[b - 1], accs[b].z);
        }
        Fe inv;
        fe_inv(inv, pref[254]);
        for (int b = 254; b >= 0; --b) {
            Fe zinv;
            if (b > 0) {
                fe_mul(zinv, inv, pref[b - 1]);
                fe_mul(inv, inv, accs[b].z);
            } else {
                zinv = inv;
            }
            Fe z2, z3;
            fe_sqr(z2, zinv);
            fe_mul(z3, z2, zinv);
            fe_mul(table[w * 255 + b].x, accs[b].x, z2);
            fe_mul(table[w * 255 + b].y, accs[b].y, z3);
        }

        // Next window base = 256 * base = 255*base + base
        pt_add_mixed(base, accs[254], base_aff);
    }
}

HDI void pt_mul_g_table(PtJac& out, const Fe& k, const PtAff* g_table) {
    out.inf = true;
    for (int w = 0; w < 32; ++w) {
        uint32_t byte = static_cast<uint32_t>((k.d[w >> 3] >> ((w & 7) * 8)) & 0xFFULL);
        if (byte != 0) {
            PtJac tmp;
            pt_add_mixed(tmp, out, g_table[w * 255 + (byte - 1)]);
            out = tmp;
        }
    }
}

// ---------------------------------------------------------------------------
// SHA-256 (with Midstate Resume!) and RIPEMD-160
// ---------------------------------------------------------------------------

#ifdef __CUDACC__
__device__ __constant__ uint32_t SHA256_K[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
};
#endif

#ifndef __CUDA_ARCH__
static constexpr uint32_t SHA256_K_HOST[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
};
#endif

HDI uint32_t rotr32(uint32_t x, uint32_t n) { return (x >> n) | (x << (32 - n)); }
HDI uint32_t rotl32(uint32_t x, uint32_t n) { return (x << n) | (x >> (32 - n)); }

HDI void sha256_init(uint32_t s[8]) {
    s[0] = 0x6a09e667U; s[1] = 0xbb67ae85U; s[2] = 0x3c6ef372U; s[3] = 0xa54ff53aU;
    s[4] = 0x510e527fU; s[5] = 0x9b05688cU; s[6] = 0x1f83d9abU; s[7] = 0x5be0cd19U;
}

HDI void sha256_compress(uint32_t s[8], const uint8_t block[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = (static_cast<uint32_t>(block[i * 4 + 0]) << 24) |
               (static_cast<uint32_t>(block[i * 4 + 1]) << 16) |
               (static_cast<uint32_t>(block[i * 4 + 2]) << 8)  |
               (static_cast<uint32_t>(block[i * 4 + 3]));
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = s[0], b = s[1], c = s[2], d = s[3];
    uint32_t e = s[4], f = s[5], g = s[6], h = s[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
#ifdef __CUDA_ARCH__
        uint32_t ki = SHA256_K[i];
#else
        uint32_t ki = SHA256_K_HOST[i];
#endif
        uint32_t temp1 = h + S1 + ch + ki + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;
        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }
    s[0] += a; s[1] += b; s[2] += c; s[3] += d;
    s[4] += e; s[5] += f; s[6] += g; s[7] += h;
}

struct Sha256Ctx {
    uint32_t state[8];
    uint8_t buf[64];
    uint32_t buf_len;
    uint64_t total_len;
};

HDI void sha256_ctx_init(Sha256Ctx& ctx) {
    sha256_init(ctx.state);
    ctx.buf_len = 0;
    ctx.total_len = 0;
}

HDI void sha256_ctx_update(Sha256Ctx& ctx, const uint8_t* data, uint32_t len) {
    ctx.total_len += len;
    uint32_t off = 0;
    if (ctx.buf_len > 0) {
        uint32_t take = 64 - ctx.buf_len;
        if (take > len) take = len;
        for (uint32_t i = 0; i < take; ++i) ctx.buf[ctx.buf_len + i] = data[i];
        ctx.buf_len += take;
        off += take;
        if (ctx.buf_len == 64) {
            sha256_compress(ctx.state, ctx.buf);
            ctx.buf_len = 0;
        }
    }
    while (off + 64 <= len) {
        sha256_compress(ctx.state, data + off);
        off += 64;
    }
    while (off < len) {
        ctx.buf[ctx.buf_len++] = data[off++];
    }
}

HDI void sha256_ctx_final(Sha256Ctx& ctx, uint8_t out[32]) {
    uint64_t bit_len = ctx.total_len * 8ULL;
    ctx.buf[ctx.buf_len++] = 0x80;
    if (ctx.buf_len > 56) {
        while (ctx.buf_len < 64) ctx.buf[ctx.buf_len++] = 0;
        sha256_compress(ctx.state, ctx.buf);
        ctx.buf_len = 0;
    }
    while (ctx.buf_len < 56) ctx.buf[ctx.buf_len++] = 0;
    for (int i = 0; i < 8; ++i) {
        ctx.buf[56 + i] = static_cast<uint8_t>(bit_len >> (56 - i * 8));
    }
    sha256_compress(ctx.state, ctx.buf);
    for (int i = 0; i < 8; ++i) {
        out[i * 4 + 0] = static_cast<uint8_t>(ctx.state[i] >> 24);
        out[i * 4 + 1] = static_cast<uint8_t>(ctx.state[i] >> 16);
        out[i * 4 + 2] = static_cast<uint8_t>(ctx.state[i] >> 8);
        out[i * 4 + 3] = static_cast<uint8_t>(ctx.state[i]);
    }
}

HDI void sha256_32(const uint8_t in[32], uint8_t out[32]) {
    uint32_t s[8];
    sha256_init(s);
    uint8_t blk[64];
    for (int i = 0; i < 32; ++i) blk[i] = in[i];
    blk[32] = 0x80;
    for (int i = 33; i < 62; ++i) blk[i] = 0;
    blk[62] = 0x01; // 256 bits = 0x0100
    blk[63] = 0x00;
    sha256_compress(s, blk);
    for (int i = 0; i < 8; ++i) {
        out[i * 4 + 0] = static_cast<uint8_t>(s[i] >> 24);
        out[i * 4 + 1] = static_cast<uint8_t>(s[i] >> 16);
        out[i * 4 + 2] = static_cast<uint8_t>(s[i] >> 8);
        out[i * 4 + 3] = static_cast<uint8_t>(s[i]);
    }
}

HDI void sha256_33(const uint8_t in[33], uint8_t out[32]) {
    uint32_t s[8];
    sha256_init(s);
    uint8_t blk[64];
    for (int i = 0; i < 33; ++i) blk[i] = in[i];
    blk[33] = 0x80;
    for (int i = 34; i < 62; ++i) blk[i] = 0;
    blk[62] = 0x01; // 264 bits = 0x0108
    blk[63] = 0x08;
    sha256_compress(s, blk);
    for (int i = 0; i < 8; ++i) {
        out[i * 4 + 0] = static_cast<uint8_t>(s[i] >> 24);
        out[i * 4 + 1] = static_cast<uint8_t>(s[i] >> 16);
        out[i * 4 + 2] = static_cast<uint8_t>(s[i] >> 8);
        out[i * 4 + 3] = static_cast<uint8_t>(s[i]);
    }
}

HDI void sha256_65(const uint8_t in[65], uint8_t out[32]) {
    uint32_t s[8];
    sha256_init(s);
    sha256_compress(s, in);
    uint8_t blk[64];
    blk[0] = in[64];
    blk[1] = 0x80;
    for (int i = 2; i < 62; ++i) blk[i] = 0;
    blk[62] = 0x02; // 520 bits = 0x0208
    blk[63] = 0x08;
    sha256_compress(s, blk);
    for (int i = 0; i < 8; ++i) {
        out[i * 4 + 0] = static_cast<uint8_t>(s[i] >> 24);
        out[i * 4 + 1] = static_cast<uint8_t>(s[i] >> 16);
        out[i * 4 + 2] = static_cast<uint8_t>(s[i] >> 8);
        out[i * 4 + 3] = static_cast<uint8_t>(s[i]);
    }
}

#ifdef __CUDACC__
__device__ __constant__ uint8_t RMD_RL[80] = {
    0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,
    7,4,13,1,10,6,15,3,12,0,9,5,2,14,11,8,
    3,10,14,4,9,15,8,1,2,7,0,6,13,11,5,12,
    1,9,11,10,0,8,12,4,13,3,7,15,14,5,6,2,
    4,0,5,9,7,12,2,10,14,1,3,8,11,6,15,13
};
__device__ __constant__ uint8_t RMD_RR[80] = {
    5,14,7,0,9,2,11,4,13,6,15,8,1,10,3,12,
    6,11,3,7,0,13,5,10,14,15,8,12,4,9,1,2,
    15,5,1,3,7,14,6,9,11,8,12,2,10,0,4,13,
    8,6,4,1,3,11,15,0,5,12,2,13,9,7,10,14,
    12,15,10,4,1,5,8,7,6,2,13,14,0,3,9,11
};
__device__ __constant__ uint8_t RMD_SL[80] = {
    11,14,15,12,5,8,7,9,11,13,14,15,6,7,9,8,
    7,6,8,13,11,9,7,15,7,12,15,9,11,7,13,12,
    11,13,6,7,14,9,13,15,14,8,13,6,5,12,7,5,
    11,12,14,15,14,15,9,8,9,14,5,6,8,6,5,12,
    9,15,5,11,6,8,13,12,5,12,13,14,11,8,5,6
};
__device__ __constant__ uint8_t RMD_SR[80] = {
    8,9,9,11,13,15,15,5,7,7,8,11,14,14,12,6,
    9,13,15,7,12,8,9,11,7,7,12,7,6,15,13,11,
    9,7,15,11,8,6,6,14,12,13,5,14,13,13,7,5,
    15,5,8,11,14,14,6,14,6,9,12,9,12,5,15,8,
    8,5,12,9,12,5,14,6,8,13,6,5,15,13,11,11
};
#endif

#ifndef __CUDA_ARCH__
static constexpr uint8_t RMD_RL_HOST[80] = {
    0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,
    7,4,13,1,10,6,15,3,12,0,9,5,2,14,11,8,
    3,10,14,4,9,15,8,1,2,7,0,6,13,11,5,12,
    1,9,11,10,0,8,12,4,13,3,7,15,14,5,6,2,
    4,0,5,9,7,12,2,10,14,1,3,8,11,6,15,13
};
static constexpr uint8_t RMD_RR_HOST[80] = {
    5,14,7,0,9,2,11,4,13,6,15,8,1,10,3,12,
    6,11,3,7,0,13,5,10,14,15,8,12,4,9,1,2,
    15,5,1,3,7,14,6,9,11,8,12,2,10,0,4,13,
    8,6,4,1,3,11,15,0,5,12,2,13,9,7,10,14,
    12,15,10,4,1,5,8,7,6,2,13,14,0,3,9,11
};
static constexpr uint8_t RMD_SL_HOST[80] = {
    11,14,15,12,5,8,7,9,11,13,14,15,6,7,9,8,
    7,6,8,13,11,9,7,15,7,12,15,9,11,7,13,12,
    11,13,6,7,14,9,13,15,14,8,13,6,5,12,7,5,
    11,12,14,15,14,15,9,8,9,14,5,6,8,6,5,12,
    9,15,5,11,6,8,13,12,5,12,13,14,11,8,5,6
};
static constexpr uint8_t RMD_SR_HOST[80] = {
    8,9,9,11,13,15,15,5,7,7,8,11,14,14,12,6,
    9,13,15,7,12,8,9,11,7,7,12,7,6,15,13,11,
    9,7,15,11,8,6,6,14,12,13,5,14,13,13,7,5,
    15,5,8,11,14,14,6,14,6,9,12,9,12,5,15,8,
    8,5,12,9,12,5,14,6,8,13,6,5,15,13,11,11
};
#endif

HD void ripemd160_compress(
    uint32_t& h0, uint32_t& h1, uint32_t& h2, uint32_t& h3, uint32_t& h4,
    const uint8_t blk[64])
{
    uint32_t x[16];
    for (int i = 0; i < 16; ++i) {
        x[i] = static_cast<uint32_t>(blk[i * 4 + 0]) |
               (static_cast<uint32_t>(blk[i * 4 + 1]) << 8) |
               (static_cast<uint32_t>(blk[i * 4 + 2]) << 16) |
               (static_cast<uint32_t>(blk[i * 4 + 3]) << 24);
    }

    uint32_t al = h0, bl = h1, cl = h2, dl = h3, el = h4;
    uint32_t ar = h0, br = h1, cr = h2, dr = h3, er = h4;

    for (int j = 0; j < 80; ++j) {
        uint32_t fl, kl, fr, kr;
        if (j < 16) {
            fl = bl ^ cl ^ dl; kl = 0x00000000U;
            fr = br ^ (cr | (~dr)); kr = 0x50a28be6U;
        } else if (j < 32) {
            fl = (bl & cl) | ((~bl) & dl); kl = 0x5a827999U;
            fr = (br & dr) | (cr & (~dr)); kr = 0x5c4dd124U;
        } else if (j < 48) {
            fl = (bl | (~cl)) ^ dl; kl = 0x6ed9eba1U;
            fr = (br | (~cr)) ^ dr; kr = 0x6d703ef3U;
        } else if (j < 64) {
            fl = (bl & dl) | (cl & (~dl)); kl = 0x8f1bbcdcU;
            fr = (br & cr) | ((~br) & dr); kr = 0x7a6d76e9U;
        } else {
            fl = bl ^ (cl | (~dl)); kl = 0xa953fd4eU;
            fr = br ^ cr ^ dr; kr = 0x00000000U;
        }
#ifdef __CUDA_ARCH__
        uint8_t rlj = RMD_RL[j], rrj = RMD_RR[j], slj = RMD_SL[j], srj = RMD_SR[j];
#else
        uint8_t rlj = RMD_RL_HOST[j], rrj = RMD_RR_HOST[j], slj = RMD_SL_HOST[j], srj = RMD_SR_HOST[j];
#endif
        uint32_t t = rotl32(al + fl + x[rlj] + kl, slj) + el;
        al = el; el = dl; dl = rotl32(cl, 10); cl = bl; bl = t;

        t = rotl32(ar + fr + x[rrj] + kr, srj) + er;
        ar = er; er = dr; dr = rotl32(cr, 10); cr = br; br = t;
    }

    uint32_t t = h1 + cl + dr;
    h1 = h2 + dl + er;
    h2 = h3 + el + ar;
    h3 = h4 + al + br;
    h4 = h0 + bl + cr;
    h0 = t;
}

// RIPEMD-160 of 33-byte compressed pubkey (single 64-byte block) for Config Ar support
HD void ripemd160_33(const uint8_t in[33], uint8_t out[20]) {
    uint8_t blk[64];
    for (int i = 0; i < 33; ++i) blk[i] = in[i];
    blk[33] = 0x80;
    for (int i = 34; i < 56; ++i) blk[i] = 0;
    // 264 bits little-endian
    blk[56] = 0x08; blk[57] = 0x01;
    for (int i = 58; i < 64; ++i) blk[i] = 0;

    uint32_t h0 = 0x67452301U, h1 = 0xefcdab89U, h2 = 0x98badcfeU, h3 = 0x10325476U, h4 = 0xc3d2e1f0U;
    ripemd160_compress(h0, h1, h2, h3, h4, blk);

    uint32_t hs[5] = {h0, h1, h2, h3, h4};
    for (int i = 0; i < 5; ++i) {
        out[i * 4 + 0] = static_cast<uint8_t>(hs[i]);
        out[i * 4 + 1] = static_cast<uint8_t>(hs[i] >> 8);
        out[i * 4 + 2] = static_cast<uint8_t>(hs[i] >> 16);
        out[i * 4 + 3] = static_cast<uint8_t>(hs[i] >> 24);
    }
}

// RIPEMD-160 of 65-byte uncompressed pubkey (two 64-byte blocks) for Config Ar 8-way support
HD void ripemd160_65(const uint8_t in[65], uint8_t out[20]) {
    uint32_t h0 = 0x67452301U, h1 = 0xefcdab89U, h2 = 0x98badcfeU, h3 = 0x10325476U, h4 = 0xc3d2e1f0U;
    ripemd160_compress(h0, h1, h2, h3, h4, in);

    uint8_t blk[64];
    blk[0] = in[64];
    blk[1] = 0x80;
    for (int i = 2; i < 56; ++i) blk[i] = 0;
    // 520 bits (0x0208) little-endian
    blk[56] = 0x08; blk[57] = 0x02;
    for (int i = 58; i < 64; ++i) blk[i] = 0;
    ripemd160_compress(h0, h1, h2, h3, h4, blk);

    uint32_t hs[5] = {h0, h1, h2, h3, h4};
    for (int i = 0; i < 5; ++i) {
        out[i * 4 + 0] = static_cast<uint8_t>(hs[i]);
        out[i * 4 + 1] = static_cast<uint8_t>(hs[i] >> 8);
        out[i * 4 + 2] = static_cast<uint8_t>(hs[i] >> 16);
        out[i * 4 + 3] = static_cast<uint8_t>(hs[i] >> 24);
    }
}

// ---------------------------------------------------------------------------
// Strict BIP 66 Low-S DER Puzzle Check + 3-Byte Early Exit
// Mirrors qsb_signet_grind.is_valid_der_low_s_puzzle & qsb_local_verifier.cpp
// ---------------------------------------------------------------------------

HDI bool is_valid_der_low_s_puzzle(const uint8_t* sig, int len, int test_prefix_bytes) {
    // Optional fast-test mode for CI / E2E pipeline tests (default 0 = full strict BIP 66 low-S DER)
    if (test_prefix_bytes > 0) {
        if (test_prefix_bytes >= 1 && sig[0] != 0x30) return false;
        if (test_prefix_bytes >= 2 && sig[1] != static_cast<uint8_t>(len - 3)) return false;
        if (test_prefix_bytes >= 3 && sig[2] != 0x02) return false;
        return true;
    }

    // Fast 3-byte early-exit header check (rejects 99.999994% in 1 branch!)
    if (sig[0] != 0x30 || sig[1] != static_cast<uint8_t>(len - 3) || sig[2] != 0x02) {
        return false;
    }
    if (len < 9 || len > 73) return false;

    int r_len = sig[3];
    if (r_len <= 0 || r_len > 33 || 5 + r_len >= len) return false;
    const uint8_t* r_ptr = sig + 4;
    if (r_ptr[0] & 0x80) return false;
    if (r_len > 1 && r_ptr[0] == 0x00 && !(r_ptr[1] & 0x80)) return false;
    if (r_len == 33 && r_ptr[0] != 0x00) return false;

    int s_pos = 4 + r_len;
    if (sig[s_pos] != 0x02) return false;
    int s_len = sig[s_pos + 1];
    if (s_len <= 0 || s_len > 33 || r_len + s_len + 7 != len) return false;
    const uint8_t* s_ptr = sig + s_pos + 2;
    if (s_ptr[0] & 0x80) return false;
    if (s_len > 1 && s_ptr[0] == 0x00 && !(s_ptr[1] & 0x80)) return false;
    if (s_len == 33 && s_ptr[0] != 0x00) return false;

    // Decode canonical 32-byte big-endian r and s
    uint8_t r32[32] = {0};
    uint8_t s32[32] = {0};
    if (r_len <= 32) {
        for (int i = 0; i < r_len; ++i) r32[32 - r_len + i] = r_ptr[i];
    } else {
        for (int i = 0; i < 32; ++i) r32[i] = r_ptr[1 + i];
    }
    if (s_len <= 32) {
        for (int i = 0; i < s_len; ++i) s32[32 - s_len + i] = s_ptr[i];
    } else {
        for (int i = 0; i < 32; ++i) s32[i] = s_ptr[1 + i];
    }

    Fe rf, sf;
    fe_from_be32(rf, r32);
    fe_from_be32(sf, s32);
    if (fe_is_zero(rf) || fe_is_zero(sf)) return false;
    if (sc_ge_n(rf.d)) return false;

    // Enforce low-S: s <= floor(N/2)
    if (sf.d[3] != SC_HN3) return sf.d[3] < SC_HN3;
    if (sf.d[2] != SC_HN2) return sf.d[2] < SC_HN2;
    if (sf.d[1] != SC_HN1) return sf.d[1] < SC_HN1;
    return sf.d[0] <= SC_HN0;
}

// ---------------------------------------------------------------------------
// Batched 8-Way EC Pubkey Recovery + Puzzle Check (Montgomery Batch Inv)
// ---------------------------------------------------------------------------

static constexpr int EC_BATCH = 32; // up to 4 * 32 = 128 EC points (256 puzzle hashes) per fe_inv!
static constexpr int MAX_PTS_PER_BATCH = 4 * EC_BATCH;

struct HitResult {
    int found;
    uint32_t seq;
    uint32_t locktime;
    int recid;
    int pubkey_len;
    int indices[9];
    uint8_t pubkey[65];
    uint8_t hash[32];
};

// Given up to `count` (<= EC_BATCH) 32-byte sighashes `z_be[i]` and metadata,
// computes Z_i = (-z_i * r^-1)*G once, checks recid=0..1 (Z_i +/- P0) and
// (when has_p2 is true) recid=2..3 (Z_i +/- P2 at x = r + N) across compressed
// 33-byte and (when allow_uncompressed is true) uncompressed 65-byte key_nonce
// encodings via a single Montgomery batch inversion.
HDI bool eval_sighash_batch(
    const uint8_t z_be[][32],
    int count,
    const Fe& neg_r_inv,
    const PtAff& p0,
    const PtAff& p1,
    bool has_p2,
    const PtAff& p2,
    const PtAff& p3,
    bool allow_uncompressed,
    const PtAff* g_table,
    bool use_ripemd160,
    int test_prefix_bytes,
    int& hit_idx_out,
    int& hit_recid_out,
    int& hit_pk_len_out,
    uint8_t hit_pk_out[65],
    uint8_t hit_hash_out[32])
{
    if (count <= 0 || count > EC_BATCH) return false;

    PtJac pts[MAX_PTS_PER_BATCH];
    Fe pref[MAX_PTS_PER_BATCH];
    const int pts_per_cand = has_p2 ? 4 : 2;

    for (int i = 0; i < count; ++i) {
        Fe z_fe, k;
        fe_from_be32(z_fe, z_be[i]);
        sc_mul_mod_n(k, z_fe, neg_r_inv);
        PtJac Z;
        pt_mul_g_table(Z, k, g_table);
        int base_m = pts_per_cand * i;
        pt_add_mixed(pts[base_m + 0], Z, p0);
        pt_add_mixed(pts[base_m + 1], Z, p1);
        if (has_p2) {
            pt_add_mixed(pts[base_m + 2], Z, p2);
            pt_add_mixed(pts[base_m + 3], Z, p3);
        }
    }

    int total = pts_per_cand * count;
    for (int m = 0; m < total; ++m) {
        if (pts[m].inf || fe_is_zero(pts[m].z)) {
            pts[m].inf = true;
            fe_set_one(pts[m].z);
        }
    }

    pref[0] = pts[0].z;
    for (int m = 1; m < total; ++m) {
        fe_mul(pref[m], pref[m - 1], pts[m].z);
    }

    Fe inv;
    fe_inv(inv, pref[total - 1]);

    const int ph_len = use_ripemd160 ? 20 : 32;
    for (int m = total - 1; m >= 0; --m) {
        Fe zinv;
        if (m > 0) {
            fe_mul(zinv, inv, pref[m - 1]);
            fe_mul(inv, inv, pts[m].z);
        } else {
            zinv = inv;
        }
        if (pts[m].inf) continue;

        Fe z2, z3, ax, ay;
        fe_sqr(z2, zinv);
        fe_mul(z3, z2, zinv);
        fe_mul(ax, pts[m].x, z2);
        fe_mul(ay, pts[m].y, z3);

        uint8_t pk33[33];
        pk33[0] = (ay.d[0] & 1ULL) ? 0x03 : 0x02;
        fe_to_be32(pk33 + 1, ax);

        uint8_t ph[32] = {0};
        if (use_ripemd160) {
            ripemd160_33(pk33, ph);
        } else {
            sha256_33(pk33, ph);
        }

        if (is_valid_der_low_s_puzzle(ph, ph_len, test_prefix_bytes)) {
            hit_idx_out = has_p2 ? (m >> 2) : (m >> 1);
            hit_recid_out = has_p2 ? (m & 3) : (m & 1);
            hit_pk_len_out = 33;
            for (int j = 0; j < 33; ++j) hit_pk_out[j] = pk33[j];
            for (int j = 0; j < 32; ++j) hit_hash_out[j] = ph[j];
            return true;
        }

        if (allow_uncompressed) {
            uint8_t pk65[65];
            pk65[0] = 0x04;
            for (int j = 0; j < 32; ++j) pk65[1 + j] = pk33[1 + j];
            fe_to_be32(pk65 + 33, ay);

            uint8_t ph65[32] = {0};
            if (use_ripemd160) {
                ripemd160_65(pk65, ph65);
            } else {
                sha256_65(pk65, ph65);
            }

            if (is_valid_der_low_s_puzzle(ph65, ph_len, test_prefix_bytes)) {
                hit_idx_out = has_p2 ? (m >> 2) : (m >> 1);
                hit_recid_out = has_p2 ? (m & 3) : (m & 1);
                hit_pk_len_out = 65;
                for (int j = 0; j < 65; ++j) hit_pk_out[j] = pk65[j];
                for (int j = 0; j < 32; ++j) hit_hash_out[j] = ph65[j];
                return true;
            }
        }
    }
    return false;
}

// ---------------------------------------------------------------------------
// Stage 1 (Pinning) Kernel — 1-2 SHA-256 blocks per locktime!
// ---------------------------------------------------------------------------

struct PinningParams {
    uint32_t midstate[8];
    uint8_t rem[64];
    uint32_t rem_len;
    uint64_t prefix_total_len; // length already fed into midstate + rem
    uint32_t qsb_sequence;
    uint32_t lt_start;
    uint32_t lt_count;
    Fe neg_r_inv;
    PtAff p0;
    PtAff p1;
    bool has_p2;
    PtAff p2;
    PtAff p3;
    bool allow_uncompressed;
    bool use_ripemd160;
    int test_prefix_bytes;
};

HDI void compute_pinning_sighash(const PinningParams& p, uint32_t locktime, uint8_t out[32]) {
    Sha256Ctx ctx;
    for (int i = 0; i < 8; ++i) ctx.state[i] = p.midstate[i];
    for (uint32_t i = 0; i < p.rem_len; ++i) ctx.buf[i] = p.rem[i];
    ctx.buf_len = p.rem_len;
    ctx.total_len = p.prefix_total_len;

    uint8_t tail8[8];
    tail8[0] = static_cast<uint8_t>(locktime & 0xFFU);
    tail8[1] = static_cast<uint8_t>((locktime >> 8) & 0xFFU);
    tail8[2] = static_cast<uint8_t>((locktime >> 16) & 0xFFU);
    tail8[3] = static_cast<uint8_t>((locktime >> 24) & 0xFFU);
    tail8[4] = 0x01; tail8[5] = 0x00; tail8[6] = 0x00; tail8[7] = 0x00; // SIGHASH_ALL

    sha256_ctx_update(ctx, tail8, 8);
    uint8_t h1[32];
    sha256_ctx_final(ctx, h1);
    sha256_32(h1, out);
}

#ifdef __CUDACC__
__global__ void pinning_cuda_kernel(
    PinningParams params,
    const PtAff* __restrict__ g_table,
    HitResult* __restrict__ hit_out)
{
    uint64_t tid = static_cast<uint64_t>(blockIdx.x) * blockDim.x + threadIdx.x;
    uint64_t stride = static_cast<uint64_t>(gridDim.x) * blockDim.x;
    uint64_t batch_idx = tid * EC_BATCH;
    uint64_t batch_stride = stride * EC_BATCH;

    uint8_t z_be[EC_BATCH][32];
    for (uint64_t base = batch_idx; base < params.lt_count; base += batch_stride) {
        if (hit_out->found) return;
        uint64_t rem = params.lt_count - base;
        int cnt = static_cast<int>(rem < static_cast<uint64_t>(EC_BATCH) ? rem : static_cast<uint64_t>(EC_BATCH));
        for (int i = 0; i < cnt; ++i) {
            uint32_t lt = params.lt_start + static_cast<uint32_t>(base + i);
            compute_pinning_sighash(params, lt, z_be[i]);
        }
        int hidx = -1, hrec = -1, hpk_len = 33;
        uint8_t hpk[65], hhash[32];
        if (eval_sighash_batch(
                z_be, cnt, params.neg_r_inv, params.p0, params.p1,
                params.has_p2, params.p2, params.p3, params.allow_uncompressed,
                g_table, params.use_ripemd160, params.test_prefix_bytes,
                hidx, hrec, hpk_len, hpk, hhash)) {
            if (atomicCAS(&hit_out->found, 0, 1) == 0) {
                hit_out->seq = params.qsb_sequence;
                hit_out->locktime = params.lt_start + static_cast<uint32_t>(base + hidx);
                hit_out->recid = hrec;
                hit_out->pubkey_len = hpk_len;
                for (int j = 0; j < hpk_len; ++j) hit_out->pubkey[j] = hpk[j];
                for (int j = 0; j < 32; ++j) hit_out->hash[j] = hhash[j];
            }
            return;
        }
    }
}
#endif

// ---------------------------------------------------------------------------
// Stage 2 & 3 (Round 1 / Round 2) Kernel — Midstate Cached up to Dummy a6!
// ---------------------------------------------------------------------------

struct RoundTailParams {
    uint32_t midstate[8];
    uint8_t rem[64];
    uint32_t rem_len;
    uint64_t prefix_total_len;
    uint32_t tail_len;          // length of tail buffer (sc_base after a6 + suffix)
    uint32_t num_candidates;    // m = N - 1 - a6
    uint32_t base_a6_plus_1;    // sorted index of first candidate dummy
    uint32_t total_pairs;       // m * (m - 1) / 2
    int outer_sorted[7];        // sorted indices a0..a6
    Fe neg_r_inv;
    PtAff p0;
    PtAff p1;
    bool has_p2;
    PtAff p2;
    PtAff p3;
    bool allow_uncompressed;
    bool use_ripemd160;
    int test_prefix_bytes;
};

// Map flat pair index p in [0, m*(m-1)/2) -> (j1, j2) with 0 <= j1 < j2 < m
HDI void unrank_pair(uint32_t p, uint32_t m, uint32_t& j1, uint32_t& j2) {
    // Simple exact row scan (m <= 143)
    uint32_t rem = p;
    uint32_t row = 0;
    while (row < m - 1) {
        uint32_t row_len = (m - 1) - row;
        if (rem < row_len) {
            j1 = row;
            j2 = row + 1 + rem;
            return;
        }
        rem -= row_len;
        ++row;
    }
    j1 = 0; j2 = 1;
}

HDI void compute_round_pair_sighash(
    const RoundTailParams& p,
    const uint8_t* tail_buf,
    const uint32_t* rel_off,
    const uint32_t* rel_len,
    uint32_t j1,
    uint32_t j2,
    uint8_t out[32])
{
    Sha256Ctx ctx;
    for (int i = 0; i < 8; ++i) ctx.state[i] = p.midstate[i];
    for (uint32_t i = 0; i < p.rem_len; ++i) ctx.buf[i] = p.rem[i];
    ctx.buf_len = p.rem_len;
    ctx.total_len = p.prefix_total_len;

    uint32_t o1 = rel_off[j1], l1 = rel_len[j1];
    uint32_t o2 = rel_off[j2], l2 = rel_len[j2];

    if (o1 > 0) sha256_ctx_update(ctx, tail_buf, o1);
    uint32_t s2 = o1 + l1;
    if (o2 > s2) sha256_ctx_update(ctx, tail_buf + s2, o2 - s2);
    uint32_t s3 = o2 + l2;
    if (p.tail_len > s3) sha256_ctx_update(ctx, tail_buf + s3, p.tail_len - s3);

    uint8_t h1[32];
    sha256_ctx_final(ctx, h1);
    sha256_32(h1, out);
}

#ifdef __CUDACC__
__global__ void round_cuda_kernel(
    RoundTailParams params,
    const uint8_t* __restrict__ tail_buf,
    const uint32_t* __restrict__ rel_off,
    const uint32_t* __restrict__ rel_len,
    const PtAff* __restrict__ g_table,
    HitResult* __restrict__ hit_out)
{
    uint64_t tid = static_cast<uint64_t>(blockIdx.x) * blockDim.x + threadIdx.x;
    uint64_t stride = static_cast<uint64_t>(gridDim.x) * blockDim.x;
    uint64_t batch_idx = tid * EC_BATCH;
    uint64_t batch_stride = stride * EC_BATCH;

    uint8_t z_be[EC_BATCH][32];
    uint32_t p_j1[EC_BATCH], p_j2[EC_BATCH];

    for (uint64_t base = batch_idx; base < params.total_pairs; base += batch_stride) {
        if (hit_out->found) return;
        uint64_t rem = params.total_pairs - base;
        int cnt = static_cast<int>(rem < static_cast<uint64_t>(EC_BATCH) ? rem : static_cast<uint64_t>(EC_BATCH));
        for (int i = 0; i < cnt; ++i) {
            unrank_pair(static_cast<uint32_t>(base + i), params.num_candidates, p_j1[i], p_j2[i]);
            compute_round_pair_sighash(params, tail_buf, rel_off, rel_len, p_j1[i], p_j2[i], z_be[i]);
        }
        int hidx = -1, hrec = -1, hpk_len = 33;
        uint8_t hpk[65], hhash[32];
        if (eval_sighash_batch(
                z_be, cnt, params.neg_r_inv, params.p0, params.p1,
                params.has_p2, params.p2, params.p3, params.allow_uncompressed,
                g_table, params.use_ripemd160, params.test_prefix_bytes,
                hidx, hrec, hpk_len, hpk, hhash)) {
            if (atomicCAS(&hit_out->found, 0, 1) == 0) {
                hit_out->recid = hrec;
                hit_out->pubkey_len = hpk_len;
                for (int k = 0; k < 7; ++k) hit_out->indices[k] = params.outer_sorted[k];
                hit_out->indices[7] = static_cast<int>(params.base_a6_plus_1 + p_j1[hidx]);
                hit_out->indices[8] = static_cast<int>(params.base_a6_plus_1 + p_j2[hidx]);
                for (int j = 0; j < hpk_len; ++j) hit_out->pubkey[j] = hpk[j];
                for (int j = 0; j < 32; ++j) hit_out->hash[j] = hhash[j];
            }
            return;
        }
    }
}
#endif

// ---------------------------------------------------------------------------
// Host Utilities: Hex, Job File Parser, Combinadic Unranking
// ---------------------------------------------------------------------------

static constexpr size_t MAX_JOB_HEX_BYTES = 16U * 1024U * 1024U;

static std::vector<uint8_t> hex_to_bytes(const std::string& s) {
    if (s.size() % 2 != 0) {
        std::fprintf(stderr, "ERROR: odd-length hex string\n");
        std::exit(2);
    }
    if ((s.size() / 2) > MAX_JOB_HEX_BYTES) {
        std::fprintf(stderr, "ERROR: hex field exceeds %zu-byte limit\n", MAX_JOB_HEX_BYTES);
        std::exit(2);
    }
    std::vector<uint8_t> out(s.size() / 2);
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
        if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
        return -1;
    };
    for (size_t i = 0; i < out.size(); ++i) {
        int hi = nib(s[2 * i]), lo = nib(s[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            std::fprintf(stderr, "ERROR: invalid hex char\n");
            std::exit(2);
        }
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return out;
}

static std::string bytes_to_hex(const uint8_t* p, size_t n) {
    static const char* H = "0123456789abcdef";
    std::string out(n * 2, '0');
    for (size_t i = 0; i < n; ++i) {
        out[2 * i + 0] = H[p[i] >> 4];
        out[2 * i + 1] = H[p[i] & 0x0F];
    }
    return out;
}

static Fe hex32_to_fe(const std::string& hex) {
    auto b = hex_to_bytes(hex);
    if (b.size() != 32) {
        std::fprintf(stderr, "ERROR: expected 32-byte hex scalar/coord, got %zu bytes\n", b.size());
        std::exit(2);
    }
    Fe f;
    fe_from_be32(f, b.data());
    return f;
}

struct JobFile {
    std::string stage;          // "pinning", "round1", "round2"
    std::string hash_mode{"sha256"}; // "sha256" or "ripemd160"
    Fe neg_r_inv{};
    PtAff p0{};
    PtAff p1{};
    bool has_p2{false};
    PtAff p2{};
    PtAff p3{};
    bool allow_uncompressed{false};

    // Pinning layout: pre_seq || u32_le(seq) || post_seq_pre_lt || u32_le(lt) || 01000000
    std::vector<uint8_t> pre_seq;
    std::vector<uint8_t> post_seq_pre_lt;

    // Round 1/2 layout: header_before_sc || sc_after_9_deletes || suffix_after_sc
    std::vector<uint8_t> round_header; // tx_ver + vin_prefix + varint(len_after_9_deletes)
    std::vector<uint8_t> round_sc_base;
    std::vector<uint8_t> round_suffix; // u32_le(seq) + vout_bytes + u32_le(lt) + 01000000
    std::vector<uint32_t> dummy_off;   // sorted ascending by byte offset in round_sc_base
    std::vector<uint32_t> dummy_len;
    std::vector<int> dummy_orig_idx;   // maps sorted index -> original index in bundle
};

static bool pt_aff_is_on_curve(const PtAff& pt) {
    if (fe_ge_p(pt.x) || fe_ge_p(pt.y)) return false;
    Fe x2, x3, rhs, y2, seven;
    fe_set_zero(seven);
    seven.d[0] = 7ULL;
    fe_sqr(x2, pt.x);
    fe_mul(x3, x2, pt.x);
    fe_add(rhs, x3, seven);
    fe_sqr(y2, pt.y);
    return (y2.d[0] == rhs.d[0] && y2.d[1] == rhs.d[1] &&
            y2.d[2] == rhs.d[2] && y2.d[3] == rhs.d[3]);
}

static JobFile load_job_file(const std::string& path) {
    std::ifstream f(path);
    if (!f) {
        std::fprintf(stderr, "ERROR: cannot open job file '%s'\n", path.c_str());
        std::exit(2);
    }
    auto parse_bool01 = [](const char* key, const std::string& val) -> bool {
        if (val == "1" || val == "true") return true;
        if (val == "0" || val == "false") return false;
        std::fprintf(stderr, "ERROR: invalid boolean for %s: '%s'\n", key, val.c_str());
        std::exit(2);
    };

    JobFile job;
    bool got_neg_r_inv = false, got_p0_x = false, got_p0_y = false;
    bool got_p2_x = false, got_p2_y = false;
    std::string line;
    while (std::getline(f, line)) {
        if (line.empty() || line[0] == '#') continue;
        auto eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string k = line.substr(0, eq);
        std::string v = line.substr(eq + 1);
        while (!v.empty() && (v.back() == '\r' || v.back() == '\n')) v.pop_back();

        if (k == "stage") job.stage = v;
        else if (k == "hash_mode") job.hash_mode = v;
        else if (k == "neg_r_inv_hex") { job.neg_r_inv = hex32_to_fe(v); got_neg_r_inv = true; }
        else if (k == "p0_x_hex") { job.p0.x = hex32_to_fe(v); got_p0_x = true; }
        else if (k == "p0_y_hex") { job.p0.y = hex32_to_fe(v); got_p0_y = true; }
        else if (k == "has_p2") job.has_p2 = parse_bool01("has_p2", v);
        else if (k == "p2_x_hex") { job.p2.x = hex32_to_fe(v); got_p2_x = true; }
        else if (k == "p2_y_hex") { job.p2.y = hex32_to_fe(v); got_p2_y = true; }
        else if (k == "allow_uncompressed") job.allow_uncompressed = parse_bool01("allow_uncompressed", v);
        else if (k == "pre_seq_hex") job.pre_seq = hex_to_bytes(v);
        else if (k == "post_seq_pre_lt_hex") job.post_seq_pre_lt = hex_to_bytes(v);
        else if (k == "round_header_hex") job.round_header = hex_to_bytes(v);
        else if (k == "round_sc_base_hex") job.round_sc_base = hex_to_bytes(v);
        else if (k == "round_suffix_hex") job.round_suffix = hex_to_bytes(v);
        else if (k == "dummy") {
            // format: offset,len,orig_idx
            long long off_ll = -1, len_ll = -1, orig_ll = -1;
            char extra = '\0';
            if (std::sscanf(v.c_str(), "%lld,%lld,%lld%c", &off_ll, &len_ll, &orig_ll, &extra) != 3 ||
                off_ll < 0 || len_ll <= 0 || orig_ll < 0 ||
                off_ll > 0x7FFFFFFFLL || len_ll > 0x7FFFFFFFLL || orig_ll > 0x7FFFFFFFLL) {
                std::fprintf(stderr, "ERROR: malformed dummy line '%s'\n", v.c_str());
                std::exit(2);
            }
            job.dummy_off.push_back(static_cast<uint32_t>(off_ll));
            job.dummy_len.push_back(static_cast<uint32_t>(len_ll));
            job.dummy_orig_idx.push_back(static_cast<int>(orig_ll));
        }
    }
    if (job.stage != "pinning" && job.stage != "round1" && job.stage != "round2") {
        std::fprintf(stderr, "ERROR: invalid or missing job stage '%s'\n", job.stage.c_str());
        std::exit(2);
    }
    if (job.hash_mode != "sha256" && job.hash_mode != "ripemd160") {
        std::fprintf(stderr, "ERROR: unsupported hash_mode '%s'\n", job.hash_mode.c_str());
        std::exit(2);
    }
    if (!got_neg_r_inv || !got_p0_x || !got_p0_y || !pt_aff_is_on_curve(job.p0)) {
        std::fprintf(stderr, "ERROR: job file missing or invalid secp256k1 p0 / neg_r_inv\n");
        std::exit(2);
    }
    job.p1.x = job.p0.x;
    fe_neg(job.p1.y, job.p0.y);

    if (job.has_p2) {
        if (!got_p2_x || !got_p2_y || !pt_aff_is_on_curve(job.p2)) {
            std::fprintf(stderr, "ERROR: has_p2=1 requires valid on-curve p2_x_hex and p2_y_hex\n");
            std::exit(2);
        }
        job.p3.x = job.p2.x;
        fe_neg(job.p3.y, job.p2.y);
    }

    if (job.stage == "pinning") {
        if (!job.dummy_off.empty()) {
            std::fprintf(stderr, "ERROR: dummy entries are not valid in pinning stage\n");
            std::exit(2);
        }
    } else {
        if (job.dummy_off.size() < 9 || job.dummy_off.size() > 256) {
            std::fprintf(stderr, "ERROR: round stage requires 9..256 dummy entries (got %zu)\n",
                         job.dummy_off.size());
            std::exit(2);
        }
        for (size_t i = 0; i < job.dummy_off.size(); ++i) {
            uint64_t end_i = static_cast<uint64_t>(job.dummy_off[i]) + static_cast<uint64_t>(job.dummy_len[i]);
            if (end_i > job.round_sc_base.size() ||
                (i > 0 && job.dummy_off[i] < job.dummy_off[i - 1] + job.dummy_len[i - 1])) {
                std::fprintf(stderr, "ERROR: out-of-bounds or overlapping dummy offset at index %zu\n", i);
                std::exit(2);
            }
            for (size_t j = 0; j < i; ++j) {
                if (job.dummy_orig_idx[j] == job.dummy_orig_idx[i]) {
                    std::fprintf(stderr, "ERROR: duplicate dummy orig_idx %d at index %zu\n",
                                 job.dummy_orig_idx[i], i);
                    std::exit(2);
                }
            }
        }
    }
    return job;
}

// Precompute binomial table C(n, k) for n <= 256, k <= 9
static uint64_t g_comb[257][10];
static void init_comb_table() {
    for (int n = 0; n <= 256; ++n) {
        g_comb[n][0] = 1;
        for (int k = 1; k <= 9; ++k) {
            g_comb[n][k] = (k > n) ? 0ULL : (g_comb[n - 1][k - 1] + g_comb[n - 1][k]);
        }
    }
}

// Unrank 7-subset (a0 < a1 < ... < a6) in {0..M-1} in REVERSE colex order
// so rank 0 has the LARGEST a6 (maximizing SHA-256 midstate reuse!).
static bool unrank_7subset_high_tail(uint64_t rank, int M, int out[7]) {
    uint64_t total = g_comb[M][7];
    if (rank >= total) return false;
    uint64_t colex = (total - 1ULL) - rank;
    int c = M - 1;
    for (int k = 7; k >= 1; --k) {
        while (c >= k && g_comb[c][k] > colex) --c;
        out[k - 1] = c;
        colex -= g_comb[c][k];
        --c;
    }
    return true;
}

// Build midstate + tail buffer for a given 7-subset a0..a6
static void prepare_round_tail(
    const JobFile& job,
    const int outer[7],
    RoundTailParams& params,
    std::vector<uint8_t>& tail_buf,
    std::vector<uint32_t>& rel_off,
    std::vector<uint32_t>& rel_len)
{
    Sha256Ctx ctx;
    sha256_ctx_init(ctx);
    sha256_ctx_update(ctx, job.round_header.data(), static_cast<uint32_t>(job.round_header.size()));

    uint32_t cursor = 0;
    for (int k = 0; k < 7; ++k) {
        uint32_t off = job.dummy_off[outer[k]];
        uint32_t len = job.dummy_len[outer[k]];
        if (off > cursor) {
            sha256_ctx_update(ctx, job.round_sc_base.data() + cursor, off - cursor);
        }
        cursor = off + len;
    }

    // Advance midstate cleanly up to the first candidate dummy (a6 + 1)
    int first_cand = outer[6] + 1;
    uint32_t tail_start = job.dummy_off[first_cand];
    if (tail_start > cursor) {
        sha256_ctx_update(ctx, job.round_sc_base.data() + cursor, tail_start - cursor);
    }

    for (int i = 0; i < 8; ++i) params.midstate[i] = ctx.state[i];
    for (uint32_t i = 0; i < ctx.buf_len; ++i) params.rem[i] = ctx.buf[i];
    params.rem_len = ctx.buf_len;
    params.prefix_total_len = ctx.total_len;

    // Tail = sc_base[tail_start..] || round_suffix
    uint32_t sc_tail_len = static_cast<uint32_t>(job.round_sc_base.size()) - tail_start;
    tail_buf.resize(sc_tail_len + job.round_suffix.size());
    std::memcpy(tail_buf.data(), job.round_sc_base.data() + tail_start, sc_tail_len);
    std::memcpy(tail_buf.data() + sc_tail_len, job.round_suffix.data(), job.round_suffix.size());

    int N = static_cast<int>(job.dummy_off.size());
    uint32_t m = static_cast<uint32_t>(N - first_cand);
    rel_off.resize(m);
    rel_len.resize(m);
    for (uint32_t j = 0; j < m; ++j) {
        rel_off[j] = job.dummy_off[first_cand + j] - tail_start;
        rel_len[j] = job.dummy_len[first_cand + j];
    }

    params.tail_len = static_cast<uint32_t>(tail_buf.size());
    params.num_candidates = m;
    params.base_a6_plus_1 = static_cast<uint32_t>(first_cand);
    params.total_pairs = (m * (m - 1)) / 2;
    for (int k = 0; k < 7; ++k) params.outer_sorted[k] = outer[k];
    params.neg_r_inv = job.neg_r_inv;
    params.p0 = job.p0;
    params.p1 = job.p1;
    params.has_p2 = job.has_p2;
    params.p2 = job.p2;
    params.p3 = job.p3;
    params.allow_uncompressed = job.allow_uncompressed;
    params.use_ripemd160 = (job.hash_mode == "ripemd160");
}

// ---------------------------------------------------------------------------
// Parity Evaluation Mode (--eval-pinning / --eval-round)
// Prints exact sighash, recid0..3 compressed & uncompressed pubkeys, puzzle
// hashes & DER check so Python tests can verify 100% bit-for-bit parity!
// ---------------------------------------------------------------------------

static void emit_eval_point(const char* label, const PtJac& q, bool rip) {
    if (q.inf || fe_is_zero(q.z)) return;
    Fe zi, z2, z3, ax, ay;
    fe_inv(zi, q.z); fe_sqr(z2, zi); fe_mul(z3, z2, zi);
    fe_mul(ax, q.x, z2); fe_mul(ay, q.y, z3);

    uint8_t pk33[33];
    pk33[0] = (ay.d[0] & 1ULL) ? 0x03 : 0x02;
    fe_to_be32(pk33 + 1, ax);
    uint8_t ph33[32] = {0};
    if (rip) ripemd160_33(pk33, ph33); else sha256_33(pk33, ph33);
    bool valid33 = is_valid_der_low_s_puzzle(ph33, rip ? 20 : 32, 0);
    std::printf("%s_pubkey=%s\n%s_hash=%s\n%s_der_valid=%d\n",
                label, bytes_to_hex(pk33, 33).c_str(),
                label, bytes_to_hex(ph33, rip ? 20 : 32).c_str(),
                label, valid33 ? 1 : 0);

    uint8_t pk65[65];
    pk65[0] = 0x04;
    std::memcpy(pk65 + 1, pk33 + 1, 32);
    fe_to_be32(pk65 + 33, ay);
    uint8_t ph65[32] = {0};
    if (rip) ripemd160_65(pk65, ph65); else sha256_65(pk65, ph65);
    bool valid65 = is_valid_der_low_s_puzzle(ph65, rip ? 20 : 32, 0);
    std::printf("%s_uncomp_pubkey=%s\n%s_uncomp_hash=%s\n%s_uncomp_der_valid=%d\n",
                label, bytes_to_hex(pk65, 65).c_str(),
                label, bytes_to_hex(ph65, rip ? 20 : 32).c_str(),
                label, valid65 ? 1 : 0);
}

static int run_eval_pinning(const JobFile& job, uint32_t seq, uint32_t lt, const std::vector<PtAff>& g_table) {
    if (job.stage != "pinning") {
        std::fprintf(stderr, "ERROR: --eval-pinning requires stage=pinning job (got '%s')\n", job.stage.c_str());
        return 2;
    }
    Sha256Ctx ctx;
    sha256_ctx_init(ctx);
    sha256_ctx_update(ctx, job.pre_seq.data(), static_cast<uint32_t>(job.pre_seq.size()));
    uint8_t sb[4] = {
        static_cast<uint8_t>(seq & 0xFFU), static_cast<uint8_t>((seq >> 8) & 0xFFU),
        static_cast<uint8_t>((seq >> 16) & 0xFFU), static_cast<uint8_t>((seq >> 24) & 0xFFU)
    };
    sha256_ctx_update(ctx, sb, 4);
    sha256_ctx_update(ctx, job.post_seq_pre_lt.data(), static_cast<uint32_t>(job.post_seq_pre_lt.size()));

    PinningParams p{};
    for (int i = 0; i < 8; ++i) p.midstate[i] = ctx.state[i];
    for (uint32_t i = 0; i < ctx.buf_len; ++i) p.rem[i] = ctx.buf[i];
    p.rem_len = ctx.buf_len;
    p.prefix_total_len = ctx.total_len;

    uint8_t sh[32];
    compute_pinning_sighash(p, lt, sh);

    Fe z_fe, k;
    fe_from_be32(z_fe, sh);
    sc_mul_mod_n(k, z_fe, job.neg_r_inv);
    PtJac Z, q0, q1;
    pt_mul_g_table(Z, k, g_table.data());
    pt_add_mixed(q0, Z, job.p0);
    pt_add_mixed(q1, Z, job.p1);

    bool rip = (job.hash_mode == "ripemd160");
    std::printf("sighash=%s\nhas_p2=%d\nallow_uncompressed=%d\n",
                bytes_to_hex(sh, 32).c_str(), job.has_p2 ? 1 : 0, job.allow_uncompressed ? 1 : 0);
    emit_eval_point("recid0", q0, rip);
    emit_eval_point("recid1", q1, rip);
    if (job.has_p2) {
        PtJac q2, q3;
        pt_add_mixed(q2, Z, job.p2);
        pt_add_mixed(q3, Z, job.p3);
        emit_eval_point("recid2", q2, rip);
        emit_eval_point("recid3", q3, rip);
    }
    return 0;
}

static int run_eval_round(const JobFile& job, const std::vector<int>& orig_indices, const std::vector<PtAff>& g_table) {
    if (job.stage != "round1" && job.stage != "round2") {
        std::fprintf(stderr, "ERROR: --eval-round requires stage=round1 or round2 job (got '%s')\n",
                     job.stage.c_str());
        return 2;
    }
    // Map original indices -> sorted indices
    std::vector<int> sorted;
    for (int oi : orig_indices) {
        int found = -1;
        for (size_t s = 0; s < job.dummy_orig_idx.size(); ++s) {
            if (job.dummy_orig_idx[s] == oi) { found = static_cast<int>(s); break; }
        }
        if (found < 0) {
            std::fprintf(stderr, "ERROR: index %d not found in job\n", oi);
            return 2;
        }
        sorted.push_back(found);
    }
    std::sort(sorted.begin(), sorted.end());
    if (sorted.size() != 9) {
        std::fprintf(stderr, "ERROR: --eval-round requires 9 indices\n");
        return 2;
    }
    for (size_t i = 1; i < sorted.size(); ++i) {
        if (sorted[i] == sorted[i - 1]) {
            std::fprintf(stderr, "ERROR: --eval-round requires 9 distinct indices\n");
            return 2;
        }
    }

    int outer[7];
    for (int i = 0; i < 7; ++i) outer[i] = sorted[i];
    RoundTailParams params{};
    std::vector<uint8_t> tail_buf;
    std::vector<uint32_t> rel_off, rel_len;
    prepare_round_tail(job, outer, params, tail_buf, rel_off, rel_len);

    uint32_t j1 = static_cast<uint32_t>(sorted[7] - static_cast<int>(params.base_a6_plus_1));
    uint32_t j2 = static_cast<uint32_t>(sorted[8] - static_cast<int>(params.base_a6_plus_1));
    uint8_t sh[32];
    compute_round_pair_sighash(params, tail_buf.data(), rel_off.data(), rel_len.data(), j1, j2, sh);

    Fe z_fe, k;
    fe_from_be32(z_fe, sh);
    sc_mul_mod_n(k, z_fe, job.neg_r_inv);
    PtJac Z, q0, q1;
    pt_mul_g_table(Z, k, g_table.data());
    pt_add_mixed(q0, Z, job.p0);
    pt_add_mixed(q1, Z, job.p1);

    bool rip = (job.hash_mode == "ripemd160");
    std::printf("sighash=%s\nhas_p2=%d\nallow_uncompressed=%d\n",
                bytes_to_hex(sh, 32).c_str(), job.has_p2 ? 1 : 0, job.allow_uncompressed ? 1 : 0);
    emit_eval_point("recid0", q0, rip);
    emit_eval_point("recid1", q1, rip);
    if (job.has_p2) {
        PtJac q2, q3;
        pt_add_mixed(q2, Z, job.p2);
        pt_add_mixed(q3, Z, job.p3);
        emit_eval_point("recid2", q2, rip);
        emit_eval_point("recid3", q3, rip);
    }
    return 0;
}

// ---------------------------------------------------------------------------
// Search Drivers (CUDA GPU + Multi-Threaded CPU Fallback)
// ---------------------------------------------------------------------------

static int run_pinning_search(
    const JobFile& job,
    uint64_t range_start,
    uint64_t range_end,
    uint32_t seq_base,
    uint32_t lt_min,
    uint32_t lt_span,
    int threads,
    int device_id,
    int test_prefix_bytes,
    const std::vector<PtAff>& g_table)
{
    if (range_end <= range_start || lt_span == 0) {
        std::printf("STATUS=NO_HIT checked=0\n");
        return 0;
    }

#ifdef __CUDACC__
    int dev_count = 0;
    cudaError_t cerr = cudaGetDeviceCount(&dev_count);
    if (cerr != cudaSuccess || dev_count <= 0) {
        std::fprintf(stderr, "ERROR: no CUDA device available (%s)\n", cudaGetErrorString(cerr));
        return 2;
    }
    if (device_id >= dev_count) device_id = 0;
    cudaSetDevice(device_id);

    PtAff* d_table = nullptr;
    HitResult* d_hit = nullptr;
    cudaMalloc(&d_table, g_table.size() * sizeof(PtAff));
    cudaMemcpy(d_table, g_table.data(), g_table.size() * sizeof(PtAff), cudaMemcpyHostToDevice);
    cudaMalloc(&d_hit, sizeof(HitResult));
    HitResult h_hit{};
    cudaMemcpy(d_hit, &h_hit, sizeof(HitResult), cudaMemcpyHostToDevice);
#else
    (void)device_id;
#endif

    uint64_t total_checked = 0;
    uint64_t cur = range_start;
    HitResult final_hit{};
    final_hit.found = 0;

    while (cur < range_end && !final_hit.found) {
        uint64_t seq_off = cur / lt_span;
        uint32_t lt_off = static_cast<uint32_t>(cur % lt_span);
        uint32_t qsb_seq = seq_base + static_cast<uint32_t>(seq_off);
        // Ensure bit 31 stays set and < 0xFFFFFFFF (BIP 68 disabled, locktime active)
        qsb_seq |= 0x80000000U;
        if (qsb_seq == 0xFFFFFFFFU) qsb_seq = 0xFFFFFFFEU;

        uint64_t rem_in_seq = static_cast<uint64_t>(lt_span) - lt_off;
        uint64_t chunk = std::min(rem_in_seq, range_end - cur);

        // Precompute SHA-256 midstate up to locktime ONCE for this qsb_sequence!
        Sha256Ctx ctx;
        sha256_ctx_init(ctx);
        sha256_ctx_update(ctx, job.pre_seq.data(), static_cast<uint32_t>(job.pre_seq.size()));
        uint8_t sb[4] = {
            static_cast<uint8_t>(qsb_seq & 0xFFU), static_cast<uint8_t>((qsb_seq >> 8) & 0xFFU),
            static_cast<uint8_t>((qsb_seq >> 16) & 0xFFU), static_cast<uint8_t>((qsb_seq >> 24) & 0xFFU)
        };
        sha256_ctx_update(ctx, sb, 4);
        sha256_ctx_update(ctx, job.post_seq_pre_lt.data(), static_cast<uint32_t>(job.post_seq_pre_lt.size()));

        PinningParams params{};
        for (int i = 0; i < 8; ++i) params.midstate[i] = ctx.state[i];
        for (uint32_t i = 0; i < ctx.buf_len; ++i) params.rem[i] = ctx.buf[i];
        params.rem_len = ctx.buf_len;
        params.prefix_total_len = ctx.total_len;
        params.qsb_sequence = qsb_seq;
        params.lt_start = lt_min + lt_off;
        params.lt_count = static_cast<uint32_t>(chunk);
        params.neg_r_inv = job.neg_r_inv;
        params.p0 = job.p0;
        params.p1 = job.p1;
        params.has_p2 = job.has_p2;
        params.p2 = job.p2;
        params.p3 = job.p3;
        params.allow_uncompressed = job.allow_uncompressed;
        params.use_ripemd160 = (job.hash_mode == "ripemd160");
        params.test_prefix_bytes = test_prefix_bytes;

#ifdef __CUDACC__
        int block_sz = 256;
        uint64_t batches = (chunk + EC_BATCH - 1) / EC_BATCH;
        int grid_sz = static_cast<int>(std::min<uint64_t>(4096, (batches + block_sz - 1) / block_sz));
        if (grid_sz < 1) grid_sz = 1;
        pinning_cuda_kernel<<<grid_sz, block_sz>>>(params, d_table, d_hit);
        cudaDeviceSynchronize();
        cudaMemcpy(&final_hit, d_hit, sizeof(HitResult), cudaMemcpyDeviceToHost);
#else
        std::atomic<bool> stop_flag{false};
        std::mutex hit_mu;
        int nthreads = std::max(1, threads);
        std::vector<std::thread> pool;
        pool.reserve(nthreads);
        for (int t = 0; t < nthreads; ++t) {
            pool.emplace_back([&, t]() {
                uint8_t z_be[EC_BATCH][32];
                uint64_t base_step = static_cast<uint64_t>(nthreads) * EC_BATCH;
                for (uint64_t base = static_cast<uint64_t>(t) * EC_BATCH; base < chunk; base += base_step) {
                    if (stop_flag.load(std::memory_order_relaxed)) return;
                    int cnt = static_cast<int>(std::min<uint64_t>(EC_BATCH, chunk - base));
                    for (int i = 0; i < cnt; ++i) {
                        compute_pinning_sighash(params, params.lt_start + static_cast<uint32_t>(base + i), z_be[i]);
                    }
                    int hidx = -1, hrec = -1, hpk_len = 33;
                    uint8_t hpk[65], hhash[32];
                    if (eval_sighash_batch(
                            z_be, cnt, params.neg_r_inv, params.p0, params.p1,
                            params.has_p2, params.p2, params.p3, params.allow_uncompressed,
                            g_table.data(), params.use_ripemd160, params.test_prefix_bytes,
                            hidx, hrec, hpk_len, hpk, hhash)) {
                        std::lock_guard<std::mutex> lk(hit_mu);
                        if (!final_hit.found) {
                            final_hit.found = 1;
                            final_hit.seq = params.qsb_sequence;
                            final_hit.locktime = params.lt_start + static_cast<uint32_t>(base + hidx);
                            final_hit.recid = hrec;
                            final_hit.pubkey_len = hpk_len;
                            std::memcpy(final_hit.pubkey, hpk, static_cast<size_t>(hpk_len));
                            std::memcpy(final_hit.hash, hhash, 32);
                            stop_flag.store(true, std::memory_order_relaxed);
                        }
                        return;
                    }
                }
            });
        }
        for (auto& th : pool) th.join();
#endif
        total_checked += chunk;
        cur += chunk;
    }

#ifdef __CUDACC__
    cudaFree(d_table);
    cudaFree(d_hit);
#endif

    if (final_hit.found) {
        int ph_len = (job.hash_mode == "ripemd160") ? 20 : 32;
        int pk_len = (final_hit.pubkey_len == 65) ? 65 : 33;
        std::printf("STATUS=HIT stage=pinning sequence=%u locktime=%u recid=%d pubkey=%s hash=%s checked=%" PRIu64 "\n",
                    final_hit.seq, final_hit.locktime, final_hit.recid,
                    bytes_to_hex(final_hit.pubkey, static_cast<size_t>(pk_len)).c_str(),
                    bytes_to_hex(final_hit.hash, ph_len).c_str(),
                    total_checked);
    } else {
        std::printf("STATUS=NO_HIT stage=pinning checked=%" PRIu64 "\n", total_checked);
    }
    return 0;
}

static int run_round_search(
    const JobFile& job,
    uint64_t range_start,
    uint64_t range_end,
    int threads,
    int device_id,
    int test_prefix_bytes,
    const std::vector<PtAff>& g_table)
{
    int N = static_cast<int>(job.dummy_off.size());
    if (N < 9 || range_end <= range_start) {
        std::printf("STATUS=NO_HIT stage=%s checked=0\n", job.stage.c_str());
        return 0;
    }
    int M = N - 2; // a6 <= N - 3

#ifdef __CUDACC__
    int dev_count = 0;
    cudaError_t cerr = cudaGetDeviceCount(&dev_count);
    if (cerr != cudaSuccess || dev_count <= 0) {
        std::fprintf(stderr, "ERROR: no CUDA device available (%s)\n", cudaGetErrorString(cerr));
        return 2;
    }
    if (device_id >= dev_count) device_id = 0;
    cudaSetDevice(device_id);

    PtAff* d_table = nullptr;
    HitResult* d_hit = nullptr;
    uint8_t* d_tail = nullptr;
    uint32_t* d_off = nullptr;
    uint32_t* d_len = nullptr;
    size_t max_tail = job.round_sc_base.size() + job.round_suffix.size();
    cudaMalloc(&d_table, g_table.size() * sizeof(PtAff));
    cudaMemcpy(d_table, g_table.data(), g_table.size() * sizeof(PtAff), cudaMemcpyHostToDevice);
    cudaMalloc(&d_hit, sizeof(HitResult));
    cudaMalloc(&d_tail, max_tail);
    cudaMalloc(&d_off, N * sizeof(uint32_t));
    cudaMalloc(&d_len, N * sizeof(uint32_t));
    HitResult h_hit{};
    cudaMemcpy(d_hit, &h_hit, sizeof(HitResult), cudaMemcpyHostToDevice);
#else
    (void)device_id;
    (void)threads;
#endif

    uint64_t total_checked = 0;
    HitResult final_hit{};
    final_hit.found = 0;

    std::vector<uint8_t> tail_buf;
    std::vector<uint32_t> rel_off, rel_len;

    for (uint64_t rank = range_start; rank < range_end && !final_hit.found; ++rank) {
        int outer[7];
        if (!unrank_7subset_high_tail(rank, M, outer)) break;

        RoundTailParams params{};
        prepare_round_tail(job, outer, params, tail_buf, rel_off, rel_len);
        params.test_prefix_bytes = test_prefix_bytes;

#ifdef __CUDACC__
        cudaMemcpy(d_tail, tail_buf.data(), tail_buf.size(), cudaMemcpyHostToDevice);
        cudaMemcpy(d_off, rel_off.data(), rel_off.size() * sizeof(uint32_t), cudaMemcpyHostToDevice);
        cudaMemcpy(d_len, rel_len.data(), rel_len.size() * sizeof(uint32_t), cudaMemcpyHostToDevice);

        int block_sz = 128;
        uint64_t batches = (params.total_pairs + EC_BATCH - 1) / EC_BATCH;
        int grid_sz = static_cast<int>(std::min<uint64_t>(2048, (batches + block_sz - 1) / block_sz));
        if (grid_sz < 1) grid_sz = 1;
        round_cuda_kernel<<<grid_sz, block_sz>>>(params, d_tail, d_off, d_len, d_table, d_hit);
        cudaDeviceSynchronize();
        cudaMemcpy(&final_hit, d_hit, sizeof(HitResult), cudaMemcpyDeviceToHost);
#else
        uint8_t z_be[EC_BATCH][32];
        uint32_t p_j1[EC_BATCH], p_j2[EC_BATCH];
        for (uint32_t base = 0; base < params.total_pairs && !final_hit.found; base += EC_BATCH) {
            int cnt = static_cast<int>(std::min<uint32_t>(EC_BATCH, params.total_pairs - base));
            for (int i = 0; i < cnt; ++i) {
                unrank_pair(base + i, params.num_candidates, p_j1[i], p_j2[i]);
                compute_round_pair_sighash(params, tail_buf.data(), rel_off.data(), rel_len.data(), p_j1[i], p_j2[i], z_be[i]);
            }
            int hidx = -1, hrec = -1, hpk_len = 33;
            uint8_t hpk[65], hhash[32];
            if (eval_sighash_batch(
                    z_be, cnt, params.neg_r_inv, params.p0, params.p1,
                    params.has_p2, params.p2, params.p3, params.allow_uncompressed,
                    g_table.data(), params.use_ripemd160, params.test_prefix_bytes,
                    hidx, hrec, hpk_len, hpk, hhash)) {
                final_hit.found = 1;
                final_hit.recid = hrec;
                final_hit.pubkey_len = hpk_len;
                for (int k = 0; k < 7; ++k) final_hit.indices[k] = params.outer_sorted[k];
                final_hit.indices[7] = static_cast<int>(params.base_a6_plus_1 + p_j1[hidx]);
                final_hit.indices[8] = static_cast<int>(params.base_a6_plus_1 + p_j2[hidx]);
                std::memcpy(final_hit.pubkey, hpk, static_cast<size_t>(hpk_len));
                std::memcpy(final_hit.hash, hhash, 32);
            }
        }
#endif
        total_checked += params.total_pairs;
    }

#ifdef __CUDACC__
    cudaFree(d_table);
    cudaFree(d_hit);
    cudaFree(d_tail);
    cudaFree(d_off);
    cudaFree(d_len);
#endif

    if (final_hit.found) {
        // Map sorted dummy positions back to original bundle indices & sort ascending
        int orig[9];
        for (int k = 0; k < 9; ++k) orig[k] = job.dummy_orig_idx[final_hit.indices[k]];
        std::sort(orig, orig + 9);
        int ph_len = (job.hash_mode == "ripemd160") ? 20 : 32;
        int pk_len = (final_hit.pubkey_len == 65) ? 65 : 33;
        std::printf("STATUS=HIT stage=%s indices=[%d,%d,%d,%d,%d,%d,%d,%d,%d] recid=%d pubkey=%s hash=%s checked=%" PRIu64 "\n",
                    job.stage.c_str(),
                    orig[0], orig[1], orig[2], orig[3], orig[4], orig[5], orig[6], orig[7], orig[8],
                    final_hit.recid,
                    bytes_to_hex(final_hit.pubkey, static_cast<size_t>(pk_len)).c_str(),
                    bytes_to_hex(final_hit.hash, ph_len).c_str(),
                    total_checked);
    } else {
        std::printf("STATUS=NO_HIT stage=%s checked=%" PRIu64 "\n", job.stage.c_str(), total_checked);
    }
    return 0;
}

} // namespace qsb

int main(int argc, char** argv) {
    std::string job_path;
    uint64_t range_start = 0;
    uint64_t range_end = 0;
    uint32_t seq_base = 0x80000000U;
    uint32_t lt_min = 500000000U;
    uint32_t lt_span = 1000000000U;
    int threads = 1;
    int device_id = 0;
    int test_prefix_bytes = 0;
    bool eval_pin = false;
    uint32_t eval_seq = 0, eval_lt = 0;
    std::string eval_round_csv;

    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        auto need = [&](const char* flag) -> std::string {
            if (i + 1 >= argc) {
                std::fprintf(stderr, "ERROR: missing value for %s\n", flag);
                std::exit(2);
            }
            return argv[++i];
        };
        if (a == "--job") job_path = need("--job");
        else if (a == "--start") range_start = std::strtoull(need("--start").c_str(), nullptr, 10);
        else if (a == "--end") range_end = std::strtoull(need("--end").c_str(), nullptr, 10);
        else if (a == "--seq-base") seq_base = static_cast<uint32_t>(std::strtoul(need("--seq-base").c_str(), nullptr, 0));
        else if (a == "--lt-min") lt_min = static_cast<uint32_t>(std::strtoul(need("--lt-min").c_str(), nullptr, 10));
        else if (a == "--lt-span") lt_span = static_cast<uint32_t>(std::strtoul(need("--lt-span").c_str(), nullptr, 10));
        else if (a == "--threads") threads = std::atoi(need("--threads").c_str());
        else if (a == "--device") device_id = std::atoi(need("--device").c_str());
        else if (a == "--test-prefix-bytes") test_prefix_bytes = std::atoi(need("--test-prefix-bytes").c_str());
        else if (a == "--eval-pinning") {
            eval_pin = true;
            eval_seq = static_cast<uint32_t>(std::strtoul(need("--eval-pinning seq").c_str(), nullptr, 0));
            eval_lt = static_cast<uint32_t>(std::strtoul(need("--eval-pinning lt").c_str(), nullptr, 0));
        } else if (a == "--eval-round") {
            eval_round_csv = need("--eval-round");
        } else if (a == "--selftest") {
            // Fast arithmetic & 65-byte hash self-test (field mul/inv, G table, sha256_65, ripemd160_65)
            std::vector<qsb::PtAff> g_table;
            qsb::build_g_table(g_table);
            qsb::Fe a{{0x123456789ABCDEF0ULL, 0xFEDCBA9876543210ULL, 0x0102030405060708ULL, 0x1122334455667788ULL}};
            qsb::Fe ai, prod;
            qsb::fe_inv(ai, a);
            qsb::fe_mul(prod, a, ai);
            if (prod.d[0] != 1 || prod.d[1] != 0 || prod.d[2] != 0 || prod.d[3] != 0) {
                std::fprintf(stderr, "SELFTEST FAIL: fe_inv\n");
                return 1;
            }
            // Verify 1*G == G and 2*G matches known secp256k1 2G
            qsb::Fe k2{{2, 0, 0, 0}};
            qsb::PtJac p2;
            qsb::pt_mul_g_table(p2, k2, g_table.data());
            qsb::Fe zi, z2, ax;
            qsb::fe_inv(zi, p2.z); qsb::fe_sqr(z2, zi); qsb::fe_mul(ax, p2.x, z2);
            // 2*G.x = 0xC6047F9441ED7D6D3045406E95C07CD85C778E4B8CEF3CA7ABAC09B95C709EE5
            if (ax.d[3] != 0xC6047F9441ED7D6DULL || ax.d[2] != 0x3045406E95C07CD8ULL ||
                ax.d[1] != 0x5C778E4B8CEF3CA7ULL || ax.d[0] != 0xABAC09B95C709EE5ULL) {
                std::fprintf(stderr, "SELFTEST FAIL: 2*G mismatch\n");
                return 1;
            }
            // Verify 2-block sha256_65 matches streaming Sha256Ctx and ripemd160_65("a"*65) matches reference
            uint8_t msg65[65];
            for (int j = 0; j < 65; ++j) msg65[j] = static_cast<uint8_t>('a');
            uint8_t sh_fast[32], sh_ref[32];
            qsb::sha256_65(msg65, sh_fast);
            qsb::Sha256Ctx sctx;
            qsb::sha256_ctx_init(sctx);
            qsb::sha256_ctx_update(sctx, msg65, 65);
            qsb::sha256_ctx_final(sctx, sh_ref);
            if (std::memcmp(sh_fast, sh_ref, 32) != 0) {
                std::fprintf(stderr, "SELFTEST FAIL: sha256_65 mismatch\n");
                return 1;
            }
            uint8_t rmd65[20];
            qsb::ripemd160_65(msg65, rmd65);
            static constexpr uint8_t EXP_RMD65[20] = {
                0x99U, 0x72U, 0x4bU, 0xb1U, 0x18U, 0x11U, 0xe7U, 0x16U, 0x6aU, 0xf3U,
                0x8fU, 0x67U, 0x1bU, 0x6aU, 0x08U, 0x2dU, 0x8aU, 0xb4U, 0x96U, 0x0bU
            };
            if (std::memcmp(rmd65, EXP_RMD65, 20) != 0) {
                std::fprintf(stderr, "SELFTEST FAIL: ripemd160_65 mismatch\n");
                return 1;
            }
            std::printf("SELFTEST PASS (target=%s)\n",
#ifdef __CUDACC__
                        "cuda"
#else
                        "cpu"
#endif
            );
            return 0;
        }
    }

    if (job_path.empty()) {
        std::fprintf(stderr, "ERROR: --job <file> is required (or pass --selftest)\n");
        return 2;
    }

    qsb::init_comb_table();
    std::vector<qsb::PtAff> g_table;
    qsb::build_g_table(g_table);
    qsb::JobFile job = qsb::load_job_file(job_path);

    if (eval_pin) {
        return qsb::run_eval_pinning(job, eval_seq, eval_lt, g_table);
    }
    if (!eval_round_csv.empty()) {
        std::vector<int> idxs;
        std::stringstream ss(eval_round_csv);
        std::string item;
        while (std::getline(ss, item, ',')) idxs.push_back(std::atoi(item.c_str()));
        return qsb::run_eval_round(job, idxs, g_table);
    }

    if (job.stage == "pinning") {
        return qsb::run_pinning_search(
            job, range_start, range_end, seq_base, lt_min, lt_span, threads, device_id, test_prefix_bytes, g_table);
    }
    if (job.stage == "round1" || job.stage == "round2") {
        return qsb::run_round_search(job, range_start, range_end, threads, device_id, test_prefix_bytes, g_table);
    }
    std::fprintf(stderr, "ERROR: unknown job stage '%s'\n", job.stage.c_str());
    return 2;
}
