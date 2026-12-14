//! Zero-dependency `dudect`-style Welch's two-sample t-test timing harness
//! for `mastercoin-shielded` hardened primitives (Issue #262).
//!
//! Compares execution timing across two extreme secret input classes (Class A:
//! minimal/all-zero-bit secrets vs Class B: dense/all-one-bit or implicit-rejection
//! secrets) with interleaved randomized sampling, warmup, and 95th-percentile
//! upper-tail trimming to filter OS scheduling spikes.
//!
//! NOTE: This is an empirical regression & smoke measurement, **not** a formal
//! proof of machine-code constant-time execution (which requires per-target
//! disassembly / `ctgrind` / dedicated-hardware `dudect` runs). Run with
//! `--nocapture` to inspect per-function mean ns, relative delta, and Welch's `|t|`.

use std::hint::black_box;
use std::time::Instant;

use mastercoin_shielded::bulletproofs::prove_bulletproof_64;
use mastercoin_shielded::pq_kem::{
    mlkem768_decaps, mlkem768_encaps, mlkem768_keygen, x25519, x25519_base,
};
use mastercoin_shielded::secp256k1::{
    generator_h, mul_g, mul_g_ct, scalar_mul_ct, Fe, Scalar, N, P,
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
}

struct TimingReport {
    name: &'static str,
    samples_per_class: usize,
    mean_a_ns: f64,
    mean_b_ns: f64,
    welch_t: f64,
    ratio: f64,
}

fn trimmed_stats(samples: &mut [u64]) -> (f64, f64, usize) {
    samples.sort_unstable();
    // Trim top 5% (OS preemption / cache eviction spikes), matching dudect cropping.
    let keep = (samples.len() * 95 / 100).max(2);
    let slice = &samples[..keep];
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
    (mean, var, slice.len())
}

/// Measure interleaved batches of Class A vs Class B and compute Welch's t-statistic.
fn measure_welch<FA, FB>(
    name: &'static str,
    warmup: usize,
    samples_per_class: usize,
    iters_per_sample: usize,
    mut run_a: FA,
    mut run_b: FB,
) -> TimingReport
where
    FA: FnMut(),
    FB: FnMut(),
{
    for _ in 0..warmup {
        run_a();
        run_b();
    }

    let mut order = Vec::with_capacity(samples_per_class * 2);
    order.extend(std::iter::repeat(false).take(samples_per_class));
    order.extend(std::iter::repeat(true).take(samples_per_class));

    // Fisher-Yates shuffle with deterministic PRNG so A/B measurements are interleaved.
    let mut rng = XorShift64(0x9E37_79B9_7F4A_7C15 ^ (samples_per_class as u64));
    for i in (1..order.len()).rev() {
        let j = (rng.next_u64() as usize) % (i + 1);
        order.swap(i, j);
    }

    let mut samples_a = Vec::with_capacity(samples_per_class);
    let mut samples_b = Vec::with_capacity(samples_per_class);

    for is_b in order {
        let t0 = Instant::now();
        if !is_b {
            for _ in 0..iters_per_sample {
                run_a();
            }
        } else {
            for _ in 0..iters_per_sample {
                run_b();
            }
        }
        let dt = t0.elapsed().as_nanos() as u64;
        if !is_b {
            samples_a.push(dt);
        } else {
            samples_b.push(dt);
        }
    }

    let (mean_a_batch, var_a, n_a) = trimmed_stats(&mut samples_a);
    let (mean_b_batch, var_b, n_b) = trimmed_stats(&mut samples_b);
    let denom = ((var_a / (n_a as f64)) + (var_b / (n_b as f64))).sqrt();
    let welch_t = if denom > 0.0 {
        (mean_a_batch - mean_b_batch).abs() / denom
    } else {
        0.0
    };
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
        samples_per_class: n_a,
        mean_a_ns,
        mean_b_ns,
        welch_t,
        ratio,
    }
}

#[test]
fn test_welch_timing_hardened_crypto_primitives() {
    let fe_small = Fe::from_u64(3);
    let fe_dense = Fe([P[0] - 2, P[1], P[2], P[3]]);
    let sc_small = Scalar::from_u64(1);
    let sc_dense = Scalar([N[0] - 2, N[1], N[2], N[3]]);
    let h = generator_h();

    // X25519 classes
    let x_sk_low = [0u8; 32];
    let x_sk_dense = [0xffu8; 32];
    let x_base_pk = x25519_base(&[0x5au8; 32]);

    // ML-KEM-768 valid vs tampered (implicit rejection) ciphertext
    let (ek, dk) = mlkem768_keygen(&[0x11u8; 32], &[0x22u8; 32]);
    let (ss_valid, ct_valid) = mlkem768_encaps(&ek, &[0x33u8; 32]).unwrap();
    let mut ct_bad = ct_valid.clone();
    ct_bad[0] ^= 0x01;
    let ss_bad = mlkem768_decaps(&dk, &ct_bad).unwrap();
    assert_ne!(ss_valid, ss_bad);

    let r_fe = measure_welch(
        "Fe::mul (small vs P-2)",
        100,
        400,
        200,
        || {
            let out = black_box(fe_small).mul(black_box(fe_small));
            black_box(out);
        },
        || {
            let out = black_box(fe_dense).mul(black_box(fe_dense));
            black_box(out);
        },
    );

    let r_sc = measure_welch(
        "Scalar::mul (small vs N-2)",
        100,
        400,
        200,
        || {
            let out = black_box(sc_small).mul(black_box(sc_small));
            black_box(out);
        },
        || {
            let out = black_box(sc_dense).mul(black_box(sc_dense));
            black_box(out);
        },
    );

    let r_mul_g_ct = measure_welch(
        "mul_g_ct (k=1 vs k=N-2)",
        20,
        120,
        1,
        || {
            let pt = mul_g_ct(black_box(sc_small));
            black_box(pt);
        },
        || {
            let pt = mul_g_ct(black_box(sc_dense));
            black_box(pt);
        },
    );

    // Deliberate variable-time control (verifier-only mul_g) for contrast
    let r_mul_g_var = measure_welch(
        "mul_g [VAR-TIME CONTROL] (k=1 vs k=N-2)",
        20,
        120,
        1,
        || {
            let pt = mul_g(black_box(sc_small));
            black_box(pt);
        },
        || {
            let pt = mul_g(black_box(sc_dense));
            black_box(pt);
        },
    );

    let r_smul_ct = measure_welch(
        "scalar_mul_ct (k=1 vs k=N-2)",
        20,
        120,
        1,
        || {
            let pt = scalar_mul_ct(black_box(sc_small), black_box(h));
            black_box(pt);
        },
        || {
            let pt = scalar_mul_ct(black_box(sc_dense), black_box(h));
            black_box(pt);
        },
    );

    let r_x25519 = measure_welch(
        "x25519 (sk=0x00.. vs sk=0xff..)",
        20,
        200,
        1,
        || {
            let ss = x25519(black_box(&x_sk_low), black_box(&x_base_pk));
            black_box(ss);
        },
        || {
            let ss = x25519(black_box(&x_sk_dense), black_box(&x_base_pk));
            black_box(ss);
        },
    );

    let r_mlkem = measure_welch(
        "mlkem768_decaps (valid vs tampered CT)",
        20,
        200,
        1,
        || {
            let ss = mlkem768_decaps(black_box(&dk), black_box(&ct_valid)).unwrap();
            black_box(ss);
        },
        || {
            let ss = mlkem768_decaps(black_box(&dk), black_box(&ct_bad)).unwrap();
            black_box(ss);
        },
    );

    let r_range_v1 = measure_welch(
        "prove_range v1 (val=0 vs val=2^40-1)",
        2,
        16,
        1,
        || {
            let p = prove_range(black_box(0u64), black_box(sc_dense), b"timing-ctx").unwrap();
            black_box(p);
        },
        || {
            let p = prove_range(
                black_box((1u64 << 40) - 1),
                black_box(sc_dense),
                b"timing-ctx",
            )
            .unwrap();
            black_box(p);
        },
    );

    let r_bp64 = measure_welch(
        "prove_bulletproof_64 (val=0 vs u64::MAX)",
        1,
        8,
        1,
        || {
            let p = prove_bulletproof_64(black_box(0u64), black_box(sc_dense), b"timing-ctx");
            black_box(p);
        },
        || {
            let p = prove_bulletproof_64(black_box(u64::MAX), black_box(sc_dense), b"timing-ctx");
            black_box(p);
        },
    );

    let reports = [
        r_fe,
        r_sc,
        r_mul_g_ct,
        r_mul_g_var,
        r_smul_ct,
        r_x25519,
        r_mlkem,
        r_range_v1,
        r_bp64,
    ];

    println!("\n=== Welch's t-test Timing Report (trimmed 95%, interleaved) ===");
    println!(
        "{:<42} {:>6} {:>12} {:>12} {:>8} {:>8}",
        "Function", "n", "Class A (ns)", "Class B (ns)", "Ratio", "|t|"
    );
    for r in &reports {
        println!(
            "{:<42} {:>6} {:>12.1} {:>12.1} {:>7.3}x {:>8.2}",
            r.name, r.samples_per_class, r.mean_a_ns, r.mean_b_ns, r.ratio, r.welch_t
        );
    }

    // Sanity check: the variable-time control `mul_g` MUST show a large timing ratio (>5x)
    // between k=1 (1 addition) and k=N-2 (~255 additions), proving our harness detects real leaks.
    assert!(
        reports[3].ratio > 5.0,
        "variable-time control mul_g should exhibit >5x ratio, got {:.2}x",
        reports[3].ratio
    );

    // Guard against gross algorithmic leaks on every hardened path (tolerant of noisy CI VMs).
    for (idx, r) in reports.iter().enumerate() {
        if idx == 3 {
            continue; // skip variable-time control
        }
        assert!(
            r.ratio > 0.5 && r.ratio < 2.0,
            "{} showed gross timing asymmetry: A={:.1}ns, B={:.1}ns, ratio={:.3}x, |t|={:.2}",
            r.name,
            r.mean_a_ns,
            r.mean_b_ns,
            r.ratio,
            r.welch_t
        );
    }
}
