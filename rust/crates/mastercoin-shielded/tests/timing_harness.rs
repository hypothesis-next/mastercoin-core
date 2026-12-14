//! Zero-dependency `dudect`-style Welch's two-sample t-test timing harness
//! for `mastercoin-shielded` primitives hardened toward constant time (Issue #262).
//!
//! Compares execution timing across **fixed vs random secret inputs** (Class A:
//! fixed boundary secret vs Class B: pre-generated pool of random secrets) with
//! interleaved randomized sampling, warmup, and combined-distribution 95th-percentile
//! upper-tail cropping (Reparaz et al., DATE 2017) to filter OS scheduling spikes
//! without biasing one class against the other.
//!
//! Gated behind `#[ignore]` so normal `cargo test` stays fast. Run in `--release`:
//! ```text
//! cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-shielded \
//!     --test timing_harness -- --ignored --nocapture
//! ```
//!
//! Optional strict threshold: set `MASTERCOIN_TIMING_MAX_T=4.5` (on a quiet,
//! dedicated host) to fail the test if any hardened primitive exceeds `|t|_p95 > 4.5`.
//! Both Class A (fixed secret) and Class B (random secret) index into equal-sized
//! heap pools so L1/L2 cache working sets match across classes.
//!
//! NOTE: This is empirical statistical timing evidence, **not** a formal proof of
//! machine-code constant-time execution (which still requires per-target disassembly
//! / `ctgrind` inspection and an independent audit before mainnet).

use std::hint::black_box;
use std::time::Instant;

use mastercoin_shielded::bulletproofs::prove_bulletproof_64;
use mastercoin_shielded::keccak::{sha3_256, shake256};
use mastercoin_shielded::pq_kem::{
    _bench_barrett_compress_poly, mlkem768_decaps, mlkem768_encaps, mlkem768_keygen, x25519,
    x25519_base,
};
use mastercoin_shielded::secp256k1::{
    generator_h, mul_g, mul_g_ct, scalar_mul_ct, Fe, Scalar, P,
};
use mastercoin_shielded::shielded::prove_range;

struct XorShift64(u64);
impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            let n = chunk.len();
            chunk.copy_from_slice(&v[..n]);
        }
    }

    fn next_fe(&mut self) -> Fe {
        loop {
            let mut b = [0u8; 32];
            self.fill_bytes(&mut b);
            if let Some(fe) = Fe::from_be_bytes(&b) {
                if !fe.is_zero() {
                    return fe;
                }
            }
        }
    }

    fn next_scalar(&mut self) -> Scalar {
        loop {
            let mut b = [0u8; 32];
            self.fill_bytes(&mut b);
            let s = Scalar::from_be_bytes_mod_n(&b);
            if !s.is_zero() {
                return s;
            }
        }
    }
}

struct TimingReport {
    name: &'static str,
    n_total: usize,
    n_cropped: usize,
    mean_a_ns: f64,
    mean_b_ns: f64,
    ratio: f64,
    welch_t_cropped: f64,
    welch_t_raw: f64,
}

fn mean_var(slice: &[u64]) -> (f64, f64) {
    let n = slice.len() as f64;
    let mean = slice.iter().map(|&x| x as f64).sum::<f64>() / n;
    let var = slice
        .iter()
        .map(|&x| {
            let d = (x as f64) - mean;
            d * d
        })
        .sum::<f64>()
        / (n - 1.0);
    (mean, var)
}

fn welch_t_from(a: &[u64], b: &[u64]) -> (f64, f64, f64) {
    let (mean_a, var_a) = mean_var(a);
    let (mean_b, var_b) = mean_var(b);
    let denom = ((var_a / (a.len() as f64)) + (var_b / (b.len() as f64))).sqrt();
    let t = if denom > 0.0 {
        (mean_a - mean_b).abs() / denom
    } else {
        0.0
    };
    (mean_a, mean_b, t)
}

/// Measure interleaved fixed (Class A) vs random (Class B) secret inputs and
/// compute Welch's t-statistic on both raw samples and combined-p95 cropped samples.
fn measure_welch<FA, FB>(
    name: &'static str,
    warmup: usize,
    samples_per_class: usize,
    iters_per_sample: usize,
    mut run_fixed: FA,
    mut run_random: FB,
) -> TimingReport
where
    FA: FnMut(usize),
    FB: FnMut(usize),
{
    for w in 0..warmup {
        run_fixed(w);
        run_random(w);
    }

    let mut order = Vec::with_capacity(samples_per_class * 2);
    order.extend(std::iter::repeat(false).take(samples_per_class));
    order.extend(std::iter::repeat(true).take(samples_per_class));

    let mut rng = XorShift64(0x9E37_79B9_7F4A_7C15 ^ ((samples_per_class as u64) << 17));
    for i in (1..order.len()).rev() {
        let j = (rng.next_u64() as usize) % (i + 1);
        order.swap(i, j);
    }

    let mut samples_a = Vec::with_capacity(samples_per_class);
    let mut samples_b = Vec::with_capacity(samples_per_class);
    let mut idx_a = 0usize;
    let mut idx_b = 0usize;

    for is_b in order {
        let t0 = Instant::now();
        if !is_b {
            for k in 0..iters_per_sample {
                run_fixed(idx_a.wrapping_mul(iters_per_sample).wrapping_add(k));
            }
            let dt = t0.elapsed().as_nanos() as u64;
            samples_a.push(dt);
            idx_a += 1;
        } else {
            for k in 0..iters_per_sample {
                run_random(idx_b.wrapping_mul(iters_per_sample).wrapping_add(k));
            }
            let dt = t0.elapsed().as_nanos() as u64;
            samples_b.push(dt);
            idx_b += 1;
        }
    }

    let (_, _, welch_t_raw) = welch_t_from(&samples_a, &samples_b);

    // Combined-distribution 95th-percentile threshold (shared across both classes so
    // cropping removes OS preemption spikes without biasing Class A vs Class B).
    let mut combined = Vec::with_capacity(samples_a.len() + samples_b.len());
    combined.extend_from_slice(&samples_a);
    combined.extend_from_slice(&samples_b);
    combined.sort_unstable();
    let p95_idx = ((combined.len() * 95) / 100).min(combined.len() - 1);
    let cutoff = combined[p95_idx];

    let mut crop_a: Vec<u64> = samples_a.iter().copied().filter(|&x| x <= cutoff).collect();
    let mut crop_b: Vec<u64> = samples_b.iter().copied().filter(|&x| x <= cutoff).collect();
    if crop_a.len() < 2 {
        crop_a = samples_a.clone();
    }
    if crop_b.len() < 2 {
        crop_b = samples_b.clone();
    }

    let (mean_a_batch, mean_b_batch, welch_t_cropped) = welch_t_from(&crop_a, &crop_b);
    let scale = iters_per_sample as f64;
    let mean_a_ns = mean_a_batch / scale;
    let mean_b_ns = mean_b_batch / scale;
    let ratio = if mean_a_ns > 0.0 {
        mean_b_ns / mean_a_ns
    } else {
        1.0
    };

    TimingReport {
        name,
        n_total: samples_a.len() + samples_b.len(),
        n_cropped: crop_a.len() + crop_b.len(),
        mean_a_ns,
        mean_b_ns,
        ratio,
        welch_t_cropped,
        welch_t_raw,
    }
}

#[test]
#[ignore = "Empirical dudect-style timing harness: run in --release with --ignored --nocapture"]
fn test_dudect_welch_timing_hardened_crypto_primitives() {
    let mut rng = XorShift64(0xD0DE_C720_2612_1401);
    let pool = 256usize;

    // Pre-generate equal-sized pools for BOTH Class A (fixed secret copies) and
    // Class B (random secrets) so both classes share identical heap stride and
    // L1/L2 cache working-set footprints (avoiding cache-miss confounds).
    let fe_fixed_val = Fe([P[0] - 2, P[1], P[2], P[3]]);
    let fe_fix_a: Vec<Fe> = vec![fe_fixed_val; pool];
    let fe_fix_b: Vec<Fe> = vec![fe_fixed_val; pool];
    let fe_rand_a: Vec<Fe> = (0..pool).map(|_| rng.next_fe()).collect();
    let fe_rand_b: Vec<Fe> = (0..pool).map(|_| rng.next_fe()).collect();

    let sc_fixed_val = Scalar::from_u64(1);
    let sc_fix_a: Vec<Scalar> = vec![sc_fixed_val; pool];
    let sc_fix_b: Vec<Scalar> = vec![sc_fixed_val; pool];
    let sc_rand_a: Vec<Scalar> = (0..pool).map(|_| rng.next_scalar()).collect();
    let sc_rand_b: Vec<Scalar> = (0..pool).map(|_| rng.next_scalar()).collect();

    let h = generator_h();

    // X25519 fixed vs random scalars (equal-sized pools)
    let x_sk_fix: Vec<[u8; 32]> = vec![[0u8; 32]; pool];
    let x_sk_rands: Vec<[u8; 32]> = (0..pool)
        .map(|_| {
            let mut b = [0u8; 32];
            rng.fill_bytes(&mut b);
            b
        })
        .collect();
    let x_base_pk = x25519_base(&[0x5au8; 32]);

    // ML-KEM-768 Barrett / compress direct polynomial pools (equal-sized 256-entry pools)
    let poly_fix: Vec<[i32; 256]> = vec![[3328i32; 256]; pool];
    let poly_rands: Vec<[i32; 256]> = (0..pool)
        .map(|_| {
            let mut p = [0i32; 256];
            for coeff in &mut p {
                *coeff = (rng.next_u64() % 3329) as i32;
            }
            p
        })
        .collect();

    // ML-KEM-768 decaps pools (equal 32-entry heap pools so Class A & B match cache footprint):
    // (1) fixed key + 32 valid CT copies vs 32 tampered CTs (implicit rejection path)
    // (2) 32 extremal all-zero-secret (dk, CT) pairs vs 32 random-secret (dk, CT) pairs sharing
    //     the EXACT SAME 32 public matrix seeds `rho_i = ek_i[1152..1184]`.
    //     Why match `rho_i`? Inside `mlkem768_decaps`, FIPS 203 FO re-encryption regenerates
    //     matrix A_hat from the PUBLIC encapsulation-key seed `rho` via `SampleNTT` rejection
    //     sampling (`d < 3329`). Comparing 1 fixed `rho` against 32 distinct `rho_i`s conflated
    //     public `SampleNTT` block-count / branch-predictor differences with secret timing.
    //     Pairing `s_hat = 0, e = 0 -> t_hat = 0`, `z = 0`, and `m = 0` with each public `rho_i`
    //     holds the public `SampleNTT(rho_i)` work item-for-item identical while varying every
    //     secret (`s_hat`, `z`, `m'`, `r'`, `s'`, `e1'`, `e2'`).
    let (ek_fix, dk_fix) = mlkem768_keygen(&[0x11u8; 32], &[0x22u8; 32]);
    let (ss_valid, ct_valid) = mlkem768_encaps(&ek_fix, &[0x33u8; 32]).unwrap();
    let ct_valid_pool: Vec<Vec<u8>> = (0..32).map(|_| ct_valid.clone()).collect();
    let ct_tampered_pool: Vec<Vec<u8>> = (0..32)
        .map(|i| {
            let mut c = ct_valid.clone();
            let idx = i % c.len();
            c[idx] ^= 1u8 << (i % 8);
            assert_ne!(mlkem768_decaps(&dk_fix, &c).unwrap(), ss_valid);
            c
        })
        .collect();
    let mut mlkem_fix_pairs: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(32);
    let mut mlkem_rand_pairs: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(32);
    for _ in 0..32 {
        let mut d = [0u8; 32];
        let mut z = [0u8; 32];
        let mut m = [0u8; 32];
        rng.fill_bytes(&mut d);
        rng.fill_bytes(&mut z);
        rng.fill_bytes(&mut m);
        let (ek_rand, dk_rand) = mlkem768_keygen(&d, &z);
        let (ss_rand, ct_rand) = mlkem768_encaps(&ek_rand, &m).unwrap();
        assert_eq!(mlkem768_decaps(&dk_rand, &ct_rand).unwrap(), ss_rand);

        // Build extremal zero-secret keypair sharing the exact same public `rho` (`ek_rand[1152..1184]`):
        // when s = 0 and e = 0, t_hat = A_hat * 0 + 0 = 0 (`ek_zero[0..1152] = 0`).
        let mut ek_zero = vec![0u8; 1184];
        ek_zero[1152..1184].copy_from_slice(&ek_rand[1152..1184]);
        let h_ek_zero = sha3_256(&ek_zero);
        let mut dk_zero = Vec::with_capacity(2400);
        dk_zero.extend_from_slice(&[0u8; 1152]); // s_hat = 0
        dk_zero.extend_from_slice(&ek_zero); // ek (t_hat = 0 || rho_i)
        dk_zero.extend_from_slice(&h_ek_zero); // H(ek)
        dk_zero.extend_from_slice(&[0u8; 32]); // z = 0
        let (ss_zero, ct_zero) = mlkem768_encaps(&ek_zero, &[0u8; 32]).unwrap();
        assert_eq!(mlkem768_decaps(&dk_zero, &ct_zero).unwrap(), ss_zero);

        mlkem_fix_pairs.push((dk_zero, ct_zero));
        mlkem_rand_pairs.push((dk_rand, ct_rand));
    }

    // Keccak absorb (multi-block 256-byte secret inputs, equal-sized pools)
    let keccak_fix: Vec<[u8; 256]> = vec![[0u8; 256]; pool];
    let keccak_rands: Vec<[u8; 256]> = (0..pool)
        .map(|_| {
            let mut b = [0u8; 256];
            rng.fill_bytes(&mut b);
            b
        })
        .collect();

    // Range proof random 40-bit and 64-bit values
    let range_vals: Vec<u64> = (0..64)
        .map(|_| rng.next_u64() & ((1u64 << 40) - 1))
        .collect();
    let bp_vals: Vec<u64> = (0..32).map(|_| rng.next_u64()).collect();
    let blind_fixed = sc_rand_a[0];

    let r_fe_mul = measure_welch(
        "Fe::mul (fixed P-2 vs random)",
        64,
        1000,
        256,
        |k| {
            let i = k & (pool - 1);
            black_box(black_box(fe_fix_a[i]).mul(black_box(fe_fix_b[i])));
        },
        |k| {
            let i = k & (pool - 1);
            black_box(black_box(fe_rand_a[i]).mul(black_box(fe_rand_b[i])));
        },
    );

    let r_fe_inv = measure_welch(
        "Fe::inv (fixed P-2 vs random)",
        32,
        300,
        1,
        |k| {
            black_box(black_box(fe_fix_a[k & (pool - 1)]).inv());
        },
        |k| {
            black_box(black_box(fe_rand_a[k & (pool - 1)]).inv());
        },
    );

    let r_sc_mul = measure_welch(
        "Scalar::mul (fixed 1 vs random)",
        64,
        1000,
        256,
        |k| {
            let i = k & (pool - 1);
            black_box(black_box(sc_fix_a[i]).mul(black_box(sc_fix_b[i])));
        },
        |k| {
            let i = k & (pool - 1);
            black_box(black_box(sc_rand_a[i]).mul(black_box(sc_rand_b[i])));
        },
    );

    let r_sc_inv = measure_welch(
        "Scalar::inv (fixed 1 vs random)",
        32,
        300,
        1,
        |k| {
            black_box(black_box(sc_fix_a[k & (pool - 1)]).inv());
        },
        |k| {
            black_box(black_box(sc_rand_a[k & (pool - 1)]).inv());
        },
    );

    let r_mul_g_ct = measure_welch(
        "mul_g_ct (fixed k=1 vs random)",
        20,
        200,
        1,
        |k| {
            black_box(mul_g_ct(black_box(sc_fix_a[k & (pool - 1)])));
        },
        |k| {
            black_box(mul_g_ct(black_box(sc_rand_a[k & (pool - 1)])));
        },
    );

    let r_smul_ct = measure_welch(
        "scalar_mul_ct (fixed k=1 vs random)",
        20,
        200,
        1,
        |k| {
            black_box(scalar_mul_ct(
                black_box(sc_fix_a[k & (pool - 1)]),
                black_box(h),
            ));
        },
        |k| {
            black_box(scalar_mul_ct(
                black_box(sc_rand_a[k & (pool - 1)]),
                black_box(h),
            ));
        },
    );

    let r_x25519 = measure_welch(
        "x25519 (fixed 0x00 vs random)",
        20,
        200,
        1,
        |k| {
            black_box(x25519(
                black_box(&x_sk_fix[k & (pool - 1)]),
                black_box(&x_base_pk),
            ));
        },
        |k| {
            black_box(x25519(
                black_box(&x_sk_rands[k & (pool - 1)]),
                black_box(&x_base_pk),
            ));
        },
    );

    let r_barrett_compress = measure_welch(
        "mlkem barrett+compress (fixed vs rand)",
        64,
        1000,
        64,
        |k| {
            black_box(_bench_barrett_compress_poly(black_box(
                &poly_fix[k & (pool - 1)],
            )));
        },
        |k| {
            black_box(_bench_barrett_compress_poly(black_box(
                &poly_rands[k & (pool - 1)],
            )));
        },
    );

    let r_mlkem_reject = measure_welch(
        "mlkem768_decaps (valid vs tampered CT)",
        20,
        300,
        1,
        |k| {
            let ct = &ct_valid_pool[k & 31];
            black_box(mlkem768_decaps(black_box(&dk_fix), black_box(ct)).unwrap());
        },
        |k| {
            let ct = &ct_tampered_pool[k & 31];
            black_box(mlkem768_decaps(black_box(&dk_fix), black_box(ct)).unwrap());
        },
    );

    let r_mlkem_rand = measure_welch(
        "mlkem768_decaps (fixed vs random dk/CT)",
        20,
        300,
        1,
        |k| {
            let (dk, ct) = &mlkem_fix_pairs[k & 31];
            black_box(mlkem768_decaps(black_box(dk), black_box(ct)).unwrap());
        },
        |k| {
            let (dk, ct) = &mlkem_rand_pairs[k & 31];
            black_box(mlkem768_decaps(black_box(dk), black_box(ct)).unwrap());
        },
    );

    let r_keccak = measure_welch(
        "keccak absorb 256B (fixed vs random)",
        64,
        1000,
        64,
        |k| {
            let inp = &keccak_fix[k & (pool - 1)];
            let h1 = sha3_256(black_box(inp));
            let h2 = shake256(black_box(inp), 32);
            black_box((h1, h2));
        },
        |k| {
            let inp = &keccak_rands[k & (pool - 1)];
            let h1 = sha3_256(black_box(inp));
            let h2 = shake256(black_box(inp), 32);
            black_box((h1, h2));
        },
    );

    let r_range_v1 = measure_welch(
        "prove_range v1 (val=0 vs random 40b)",
        2,
        32,
        1,
        |_| {
            black_box(prove_range(black_box(0u64), black_box(blind_fixed), b"timing-ctx").unwrap());
        },
        |k| {
            black_box(
                prove_range(
                    black_box(range_vals[k & 63]),
                    black_box(blind_fixed),
                    b"timing-ctx",
                )
                .unwrap(),
            );
        },
    );

    let r_bp64 = measure_welch(
        "prove_bulletproof_64 (val=0 vs rand)",
        1,
        16,
        1,
        |_| {
            black_box(prove_bulletproof_64(
                black_box(0u64),
                black_box(blind_fixed),
                b"timing-ctx",
            ));
        },
        |k| {
            black_box(prove_bulletproof_64(
                black_box(bp_vals[k & 31]),
                black_box(blind_fixed),
                b"timing-ctx",
            ));
        },
    );

    // Deliberate variable-time positive control (verifier-only mul_g) to prove harness sensitivity.
    let r_mul_g_var = measure_welch(
        "mul_g [VAR-TIME CONTROL] (k=1 vs rand)",
        20,
        200,
        1,
        |k| {
            black_box(mul_g(black_box(sc_fix_a[k & (pool - 1)])));
        },
        |k| {
            black_box(mul_g(black_box(sc_rand_a[k & (pool - 1)])));
        },
    );

    let reports = [
        r_fe_mul,
        r_fe_inv,
        r_sc_mul,
        r_sc_inv,
        r_mul_g_ct,
        r_smul_ct,
        r_x25519,
        r_barrett_compress,
        r_mlkem_reject,
        r_mlkem_rand,
        r_keccak,
        r_range_v1,
        r_bp64,
        r_mul_g_var,
    ];

    println!("\n=== dudect-style Welch's t-test Timing Report (fixed vs random, combined p95 crop) ===");
    println!(
        "{:<40} {:>6} {:>6} {:>12} {:>12} {:>8} {:>8} {:>8}",
        "Function", "N_tot", "N_p95", "Fixed (ns)", "Rand (ns)", "Ratio", "|t|_p95", "|t|_raw"
    );
    for r in &reports {
        println!(
            "{:<40} {:>6} {:>6} {:>12.1} {:>12.1} {:>7.3}x {:>8.2} {:>8.2}",
            r.name,
            r.n_total,
            r.n_cropped,
            r.mean_a_ns,
            r.mean_b_ns,
            r.ratio,
            r.welch_t_cropped,
            r.welch_t_raw
        );
    }

    // Positive control MUST trigger strongly so we know our harness catches real leaks.
    let ctrl = reports.last().unwrap();
    assert!(
        ctrl.ratio > 3.0 && ctrl.welch_t_cropped > 10.0,
        "variable-time control mul_g should exhibit >3x ratio and |t|>10, got {:.2}x / |t|={:.2}",
        ctrl.ratio,
        ctrl.welch_t_cropped
    );

    // Optional strict |t|_p95 threshold when running on a quiet host (e.g. MASTERCOIN_TIMING_MAX_T=4.5).
    let max_t_opt: Option<f64> = std::env::var("MASTERCOIN_TIMING_MAX_T")
        .ok()
        .map(|s| {
            s.parse::<f64>()
                .expect("MASTERCOIN_TIMING_MAX_T must be a positive float")
        });

    // Guard against gross algorithmic leaks on every hardened path (tolerant of noisy CI VMs).
    for r in &reports[..reports.len() - 1] {
        assert!(
            r.ratio > 0.5 && r.ratio < 2.0,
            "{} showed gross timing asymmetry: fixed={:.1}ns, rand={:.1}ns, ratio={:.3}x, |t|_p95={:.2}",
            r.name,
            r.mean_a_ns,
            r.mean_b_ns,
            r.ratio,
            r.welch_t_cropped
        );
        if let Some(max_t) = max_t_opt {
            assert!(
                r.welch_t_cropped <= max_t,
                "{} exceeded MASTERCOIN_TIMING_MAX_T={:.2}: |t|_p95={:.2} (ratio={:.3}x)",
                r.name,
                max_t,
                r.welch_t_cropped,
                r.ratio
            );
        }
    }
}
