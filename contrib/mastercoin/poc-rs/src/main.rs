//! CLI entrypoint for the Mastercoin Shielded Layer Rust prover, verifier,
//! and independent pool transcript replayer.
//!
//! Subcommands:
//!   bench [ring_size]         - Benchmark Rust prove & verify times (JSON)
//!   replay-pool <file.bin>    - Independently replay a serialized pool transcript (JSON)
//!   generator-h               - Print compressed hex of Pedersen generator H

mod btc_lock;
mod bulletproofs;
mod keccak;
mod merkle;
mod pq_kem;
mod secp256k1;
mod sha256;
mod shielded;
mod shielded_m2;
mod shielded_v2;
mod surjection;
mod triptych;
mod wal;
mod xmr_swap;
#[cfg(test)]
mod xmr_swap_vectors;

use std::env;
use std::fs;
use std::process::ExitCode;
use std::time::Instant;

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

/// Parse the Merkle stdin wire format shared by `merkle-root` and
/// `merkle-prove`: u32 BE note count || n * (33-byte commitment || 33-byte
/// note_pk). The buffer must contain exactly one frame: truncated input
/// and trailing bytes are both rejected (with checked size arithmetic).
fn merkle_tree_from_stdin(buf: &[u8]) -> Result<merkle::IncrementalMerkleTree, String> {
    if buf.len() < 4 {
        return Err("input too short".to_string());
    }
    let n = u32::from_be_bytes(buf[0..4].try_into().unwrap()) as usize;
    let expected = n
        .checked_mul(66)
        .and_then(|b| b.checked_add(4))
        .ok_or_else(|| "input size overflow".to_string())?;
    if buf.len() < expected {
        return Err("truncated notes".to_string());
    }
    if buf.len() > expected {
        return Err("trailing bytes after notes".to_string());
    }
    let mut tree = merkle::IncrementalMerkleTree::new();
    let mut pos = 4usize;
    for _ in 0..n {
        let c: [u8; 33] = buf[pos..pos + 33].try_into().unwrap();
        pos += 33;
        let p: [u8; 33] = buf[pos..pos + 33].try_into().unwrap();
        pos += 33;
        tree.append(merkle::hash_note_leaf(&c, &p));
    }
    Ok(tree)
}

/// Build the tree from `buf` and produce (leaf, root, proof) for `index`,
/// rejecting out-of-range indices (including an empty tree) without any
/// lossy u64 -> usize cast.
fn merkle_prove_from_stdin(
    index: u64,
    buf: &[u8],
) -> Result<([u8; 32], [u8; 32], merkle::MerkleProof), String> {
    let tree = merkle_tree_from_stdin(buf)?;
    let idx = usize::try_from(index).map_err(|_| "index does not fit in usize".to_string())?;
    if idx >= tree.leaves.len() {
        return Err("index out of bounds".to_string());
    }
    let proof = tree
        .prove(index)
        .ok_or_else(|| "index out of bounds".to_string())?;
    Ok((tree.leaves[idx], tree.root(), proof))
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!(
            "Usage: mastercoin-shielded <bench | bench-bp | bench-v2 | prove-v2 | verify-tx | verify-v2 | replay-pool | generator-h | asset-gen | merkle-root | merkle-prove>"
        );
        return ExitCode::FAILURE;
    }

    match args[1].as_str() {
        "generator-h" => {
            println!("{}", to_hex(&secp256k1::generator_h().to_bytes()));
            ExitCode::SUCCESS
        }
        "asset-gen" => {
            let asset_id: u32 = match args.get(2).and_then(|s| s.parse().ok()) {
                Some(id) => id,
                None => {
                    eprintln!("asset-gen requires a u32 asset_id");
                    return ExitCode::FAILURE;
                }
            };
            println!("{}", to_hex(&secp256k1::asset_generator(asset_id).to_bytes()));
            ExitCode::SUCCESS
        }
        "pq-keygen" => {
            let seed_str = match args.get(2) {
                Some(s) => s,
                None => {
                    eprintln!("pq-keygen requires a UTF-8 seed string");
                    return ExitCode::FAILURE;
                }
            };
            let kp = pq_kem::derive_hybrid_pq_keypair(seed_str.as_bytes());
            println!(
                "{{\"x25519_pk\":\"{}\",\"mlkem768_ek_sha3\":\"{}\",\"mlkem768_dk_sha3\":\"{}\"}}",
                to_hex(&kp.x25519_pk),
                to_hex(&keccak::sha3_256(&kp.mlkem768_ek)),
                to_hex(&keccak::sha3_256(&kp.mlkem768_dk))
            );
            ExitCode::SUCCESS
        }
        "bench" => {
            let ring_size: usize = args
                .get(2)
                .and_then(|s| s.parse().ok())
                .unwrap_or(19);
            // Warm up precomputed tables
            let _ = secp256k1::generator_h();
            let (ring, tx, prove_ms) = shielded::build_bench_transfer(ring_size);
            let serialized = tx.serialize();
            let t0 = Instant::now();
            let res = shielded::verify_shielded_transfer(&ring, &tx);
            let verify_ms = t0.elapsed().as_secs_f64() * 1000.0;
            if let Err(e) = res {
                eprintln!("Benchmark verification failed: {}", e);
                return ExitCode::FAILURE;
            }
            println!(
                "{{\"ring_size\":{},\"prove_ms\":{:.3},\"verify_ms\":{:.3},\"proof_bytes\":{}}}",
                ring_size,
                prove_ms,
                verify_ms,
                serialized.len()
            );
            ExitCode::SUCCESS
        }
        "replay-pool" => {
            let path = match args.get(2) {
                Some(p) => p,
                None => {
                    eprintln!("replay-pool requires a transcript binary path");
                    return ExitCode::FAILURE;
                }
            };
            let data = match fs::read(path) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("Failed to read {}: {}", path, e);
                    return ExitCode::FAILURE;
                }
            };
            let t0 = Instant::now();
            match shielded::replay_pool_transcript(&data) {
                Ok(r) => {
                    let ms = t0.elapsed().as_secs_f64() * 1000.0;
                    println!(
                        "{{\"passed\":true,\"state_root\":\"{}\",\"total_notes\":{},\"total_nullifiers\":{},\"pegged_in\":{},\"pegged_out\":{},\"verified_transfers\":{},\"replay_ms\":{:.3}}}",
                        r.state_root_hex,
                        r.total_notes,
                        r.total_nullifiers,
                        r.pegged_in,
                        r.pegged_out,
                        r.verified_transfers,
                        ms
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("{{\"passed\":false,\"error\":\"{}\"}}", e);
                    ExitCode::FAILURE
                }
            }
        }
        "verify-tx" => {
            use std::io::Read;
            let mut buf = Vec::new();
            if let Err(e) = std::io::stdin().read_to_end(&mut buf) {
                eprintln!("{{\"ok\":false,\"error\":\"stdin read error: {}\"}}", e);
                return ExitCode::FAILURE;
            }
            if buf.len() < 8 {
                eprintln!("{{\"ok\":false,\"error\":\"input too short\"}}");
                return ExitCode::FAILURE;
            }
            let mut pos = 0usize;
            let ring_len = u32::from_be_bytes(buf[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4;
            if pos + ring_len * 66 + 4 > buf.len() {
                eprintln!("{{\"ok\":false,\"error\":\"truncated ring\"}}");
                return ExitCode::FAILURE;
            }
            let mut ring = Vec::with_capacity(ring_len);
            for _ in 0..ring_len {
                let c_pt = match secp256k1::AffinePoint::from_bytes(&buf[pos..pos + 33]) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("{{\"ok\":false,\"error\":\"ring C: {}\"}}", e);
                        return ExitCode::FAILURE;
                    }
                };
                pos += 33;
                let p_pt = match secp256k1::AffinePoint::from_bytes(&buf[pos..pos + 33]) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("{{\"ok\":false,\"error\":\"ring P: {}\"}}", e);
                        return ExitCode::FAILURE;
                    }
                };
                pos += 33;
                ring.push((c_pt, p_pt));
            }
            let tx_len = u32::from_be_bytes(buf[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4;
            if pos + tx_len > buf.len() {
                eprintln!("{{\"ok\":false,\"error\":\"truncated tx\"}}");
                return ExitCode::FAILURE;
            }
            let tx = match shielded::ShieldedTransfer::deserialize(&buf[pos..pos + tx_len]) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("{{\"ok\":false,\"error\":\"deserialize: {}\"}}", e);
                    return ExitCode::FAILURE;
                }
            };
            let t0 = Instant::now();
            match shielded::verify_shielded_transfer(&ring, &tx) {
                Ok(()) => {
                    let ms = t0.elapsed().as_secs_f64() * 1000.0;
                    println!("{{\"ok\":true,\"verify_ms\":{:.3}}}", ms);
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("{{\"ok\":false,\"error\":\"{}\"}}", e);
                    ExitCode::FAILURE
                }
            }
        }
        "bench-bp" => {
            let v: u64 = 123_456_789_012_345;
            let r = secp256k1::random_scalar_from_urandom();
            let c = secp256k1::pedersen_commit(v, r);
            // Warm up generators
            let _ = bulletproofs::prove_bulletproof_64(0, r, b"warmup");
            let t0 = Instant::now();
            let bp = bulletproofs::prove_bulletproof_64(v, r, b"bench-bp");
            let prove_ms = t0.elapsed().as_secs_f64() * 1000.0;
            let bytes = bp.serialize();
            let t1 = Instant::now();
            let ok = bulletproofs::verify_bulletproof_64(c, &bp, b"bench-bp");
            let verify_ms = t1.elapsed().as_secs_f64() * 1000.0;
            if !ok {
                eprintln!("Bulletproof verification failed!");
                return ExitCode::FAILURE;
            }
            println!(
                "{{\"bits\":64,\"prove_ms\":{:.3},\"verify_ms\":{:.3},\"proof_bytes\":{},\"two_output_total_bytes\":{}}}",
                prove_ms,
                verify_ms,
                bytes.len(),
                bytes.len() * 2
            );
            ExitCode::SUCCESS
        }
        "bench-v2" => {
            let ring_size: usize = args
                .get(2)
                .and_then(|s| s.parse().ok())
                .unwrap_or(19);
            // Warm up generators
            let _ = shielded::build_bench_transfer_v2(2, 1, 0);
            let (ring, tx_split, prove_ms) =
                shielded::build_bench_transfer_v2(ring_size, 3_000_000_000, 7_000_000_000);
            let (_, tx_padded, _) =
                shielded::build_bench_transfer_v2(ring_size, 10_000_000_000, 0);
            let bytes_split = tx_split.serialize();
            let bytes_padded = tx_padded.serialize();
            let t0 = Instant::now();
            let res = shielded::verify_shielded_transfer_v2(&ring, &tx_split);
            let verify_ms = t0.elapsed().as_secs_f64() * 1000.0;
            if let Err(e) = res {
                eprintln!("V2 verification failed: {}", e);
                return ExitCode::FAILURE;
            }
            println!(
                "{{\"ring_size\":{},\"prove_ms\":{:.3},\"verify_ms\":{:.3},\"proof_bytes\":{},\"uniform_size_with_dummy_padding\":{}}}",
                ring_size,
                prove_ms,
                verify_ms,
                bytes_split.len(),
                bytes_split.len() == bytes_padded.len()
            );
            ExitCode::SUCCESS
        }
        "bench-triptych" => {
            let depth: usize = args
                .get(2)
                .and_then(|s| s.parse().ok())
                .unwrap_or(6); // default N = 64
            let n = 1usize << depth;
            let secret_idx = n / 3;
            let mut ring = Vec::with_capacity(n);
            let note_sk = secp256k1::random_scalar_from_urandom();
            let input_blind = secp256k1::random_scalar_from_urandom();
            let c_k = secp256k1::pedersen_commit(50_000_000, input_blind);
            let p_k = secp256k1::mul_g(note_sk);
            for i in 0..n {
                if i == secret_idx {
                    ring.push((c_k, p_k));
                } else {
                    ring.push((
                        secp256k1::pedersen_commit(1_000 + i as u64, secp256k1::random_scalar_from_urandom()),
                        secp256k1::mul_g(secp256k1::random_scalar_from_urandom()),
                    ));
                }
            }
            let delta = secp256k1::random_scalar_from_urandom();
            let c_in_blinded = secp256k1::point_add(c_k, secp256k1::mul_g(delta));
            let nf_j = triptych::compute_triptych_nullifier(note_sk);
            // Warm up generators
            let _ = triptych::generator_u();

            let t0 = Instant::now();
            let proof = triptych::prove_triptych(
                &ring,
                depth,
                secret_idx,
                delta,
                note_sk,
                c_in_blinded,
                nf_j,
                b"bench-triptych",
            )
            .unwrap();
            let prove_ms = t0.elapsed().as_secs_f64() * 1000.0;
            let bytes = proof.serialize();
            let t1 = Instant::now();
            let ok = triptych::verify_triptych(&ring, c_in_blinded, nf_j, b"bench-triptych", &proof);
            let verify_ms = t1.elapsed().as_secs_f64() * 1000.0;
            if !ok {
                eprintln!("Triptych verification failed!");
                return ExitCode::FAILURE;
            }
            let linear_ring_bytes = 36 + n * 64;
            let full_tx_v3_bytes = bytes.len() + 2 * bulletproofs::BulletproofRangeProof::BYTE_LEN + 2 * (33 + 33 + 96) + 65 + 70;
            println!(
                "{{\"depth\":{},\"anonymity_set\":{},\"prove_ms\":{:.3},\"verify_ms\":{:.3},\"triptych_bytes\":{},\"linear_ring_bytes\":{},\"size_ratio\":{:.2},\"est_full_v3_tx_bytes\":{}}}",
                depth,
                n,
                prove_ms,
                verify_ms,
                bytes.len(),
                linear_ring_bytes,
                linear_ring_bytes as f64 / bytes.len() as f64,
                full_tx_v3_bytes
            );
            ExitCode::SUCCESS
        }
        "bench-v2-multi" => {
            let ring_size: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(19);
            let num_inputs: usize = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(1);
            // Warm up tables
            let _ = secp256k1::asset_generator(1);
            let (ring, pool_id, tx, prove_ms) =
                shielded_v2::build_bench_transfer_v2(ring_size, num_inputs);
            let serialized = tx.serialize();
            let t0 = Instant::now();
            let res = shielded_v2::verify_transfer_v2(&ring, &pool_id, &[1], &tx);
            let verify_ms = t0.elapsed().as_secs_f64() * 1000.0;
            if let Err(e) = res {
                eprintln!("v2 multi benchmark verification failed: {}", e);
                return ExitCode::FAILURE;
            }
            println!(
                "{{\"version\":2,\"ring_size\":{},\"num_inputs\":{},\"num_outputs\":{},\"prove_ms\":{:.3},\"verify_ms\":{:.3},\"proof_bytes\":{}}}",
                ring_size,
                num_inputs,
                tx.outputs.len(),
                prove_ms,
                verify_ms,
                serialized.len()
            );
            ExitCode::SUCCESS
        }
        "prove-v2" => {
            use std::io::{Read, Write};
            let mut buf = Vec::new();
            if let Err(e) = std::io::stdin().read_to_end(&mut buf) {
                eprintln!("{{\"ok\":false,\"error\":\"stdin read error: {}\"}}", e);
                return ExitCode::FAILURE;
            }
            let req = match shielded_v2::ProveV2Request::deserialize(&buf) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("{{\"ok\":false,\"error\":\"request decode: {}\"}}", e);
                    return ExitCode::FAILURE;
                }
            };
            match shielded_v2::prove_transfer_v2(
                &req.ring,
                req.pool_id,
                &req.inputs,
                &req.outputs,
                &req.exits,
            ) {
                Ok(tx) => {
                    let bytes = tx.serialize();
                    if let Err(e) = std::io::stdout().write_all(&bytes) {
                        eprintln!("{{\"ok\":false,\"error\":\"stdout write error: {}\"}}", e);
                        return ExitCode::FAILURE;
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("{{\"ok\":false,\"error\":\"{}\"}}", e);
                    return ExitCode::FAILURE;
                }
            }
        }
        "verify-v2" => {
            use std::io::Read;
            let mut buf = Vec::new();
            if let Err(e) = std::io::stdin().read_to_end(&mut buf) {
                eprintln!("{{\"ok\":false,\"error\":\"stdin read error: {}\"}}", e);
                return ExitCode::FAILURE;
            }
            if buf.len() < 38 {
                eprintln!("{{\"ok\":false,\"error\":\"input too short\"}}");
                return ExitCode::FAILURE;
            }
            let mut pos = 0usize;
            let pool_id: [u8; 32] = buf[pos..pos + 32].try_into().unwrap();
            pos += 32;
            let allowed_cnt = u16::from_be_bytes(buf[pos..pos + 2].try_into().unwrap()) as usize;
            pos += 2;
            if pos + allowed_cnt * 4 + 4 > buf.len() {
                eprintln!("{{\"ok\":false,\"error\":\"truncated allowed_assets\"}}");
                return ExitCode::FAILURE;
            }
            let mut allowed_assets = Vec::with_capacity(allowed_cnt);
            for _ in 0..allowed_cnt {
                allowed_assets.push(u32::from_be_bytes(buf[pos..pos + 4].try_into().unwrap()));
                pos += 4;
            }
            let ring_len = u32::from_be_bytes(buf[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4;
            if pos + ring_len * 66 + 4 > buf.len() {
                eprintln!("{{\"ok\":false,\"error\":\"truncated ring\"}}");
                return ExitCode::FAILURE;
            }
            let mut ring = Vec::with_capacity(ring_len);
            for _ in 0..ring_len {
                let c_pt = match secp256k1::AffinePoint::from_bytes(&buf[pos..pos + 33]) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("{{\"ok\":false,\"error\":\"ring C: {}\"}}", e);
                        return ExitCode::FAILURE;
                    }
                };
                pos += 33;
                let p_pt = match secp256k1::AffinePoint::from_bytes(&buf[pos..pos + 33]) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("{{\"ok\":false,\"error\":\"ring P: {}\"}}", e);
                        return ExitCode::FAILURE;
                    }
                };
                pos += 33;
                ring.push((c_pt, p_pt));
            }
            let tx_len = u32::from_be_bytes(buf[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4;
            if pos + tx_len > buf.len() {
                eprintln!("{{\"ok\":false,\"error\":\"truncated tx\"}}");
                return ExitCode::FAILURE;
            }
            let tx = match shielded_v2::ShieldedTransferV2::deserialize(&buf[pos..pos + tx_len]) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("{{\"ok\":false,\"error\":\"deserialize: {}\"}}", e);
                    return ExitCode::FAILURE;
                }
            };
            let t0 = Instant::now();
            match shielded_v2::verify_transfer_v2(&ring, &pool_id, &allowed_assets, &tx) {
                Ok(()) => {
                    let ms = t0.elapsed().as_secs_f64() * 1000.0;
                    println!("{{\"ok\":true,\"verify_ms\":{:.3}}}", ms);
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("{{\"ok\":false,\"error\":\"{}\"}}", e);
                    ExitCode::FAILURE
                }
            }
        }
        "bench-m2" => {
            let pool_size: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(1000);
            let ring_k: usize = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(16);
            let pool_id = [0x22u8; 32];
            let assets = [1u32, 31u32, 2u32, 3u32];
            let maker_sk = secp256k1::random_scalar_from_urandom();
            let maker_bl = secp256k1::random_scalar_from_urandom();
            let maker_amt = 50_000_000_000_000u64;
            let mut notes = Vec::with_capacity(pool_size.max(ring_k));
            notes.push((
                secp256k1::pedersen_commit_asset(maker_amt, maker_bl, 1),
                secp256k1::mul_g(maker_sk),
            ));
            for i in 1..pool_size.max(ring_k) {
                notes.push((
                    secp256k1::pedersen_commit_asset(1000 + i as u64, secp256k1::Scalar::from_u64(i as u64 + 7), 1),
                    secp256k1::mul_g(secp256k1::Scalar::from_u64(i as u64 + 13)),
                ));
            }
            let step = (notes.len() / ring_k).max(1);
            let mut ring_indices: Vec<u32> = (0..ring_k).map(|i| (i * step) as u32).collect();
            ring_indices[0] = 0;

            let witnesses = vec![shielded_m2::DecoyInputWitnessM2 {
                ring_indices,
                secret_pos_in_ring: 0,
                amount: maker_amt,
                asset_id: 1,
                blinding: maker_bl,
                note_sk: maker_sk,
            }];
            let out_specs = vec![
                shielded_m2::BlindedOutputSpecM2 {
                    amount: 20_000_000_000_000,
                    asset_id: 1,
                    note_pk: secp256k1::mul_g(secp256k1::random_scalar_from_urandom()).to_bytes(),
                    envelope_bytes: vec![0u8; 96],
                    r_a: None,
                    r_v: None,
                },
                shielded_m2::BlindedOutputSpecM2 {
                    amount: 30_000_000_000_000,
                    asset_id: 1,
                    note_pk: secp256k1::mul_g(secp256k1::random_scalar_from_urandom()).to_bytes(),
                    envelope_bytes: vec![0u8; 96],
                    r_a: None,
                    r_v: None,
                },
            ];
            let t0 = Instant::now();
            let (tx, _) = shielded_m2::prove_transfer_m2(&notes, pool_id, &assets, &witnesses, &out_specs, &[]).unwrap();
            let prove_ms = t0.elapsed().as_secs_f64() * 1000.0;
            let t1 = Instant::now();
            if let Err(e) = shielded_m2::verify_transfer_m2(&notes, &pool_id, &assets, &tx) {
                eprintln!("bench-m2 verify failed: {}", e);
                return ExitCode::FAILURE;
            }
            let verify_ms = t1.elapsed().as_secs_f64() * 1000.0;
            println!(
                "{{\"milestone\":2,\"pool_size\":{},\"decoy_ring\":{},\"asset_set\":{},\"prove_ms\":{:.3},\"verify_ms\":{:.3},\"tx_bytes\":{}}}",
                notes.len(),
                ring_k,
                assets.len(),
                prove_ms,
                verify_ms,
                tx.serialized_size()
            );
            ExitCode::SUCCESS
        }
        "prove-m2" => {
            use std::io::{Read, Write};
            let mut buf = Vec::new();
            if let Err(e) = std::io::stdin().read_to_end(&mut buf) {
                eprintln!("{{\"ok\":false,\"error\":\"stdin read error: {}\"}}", e);
                return ExitCode::FAILURE;
            }
            let req = match shielded_m2::ProveM2Request::deserialize(&buf) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("{{\"ok\":false,\"error\":\"request decode: {}\"}}", e);
                    return ExitCode::FAILURE;
                }
            };
            match shielded_m2::prove_transfer_m2(
                &req.pool_notes,
                req.pool_id,
                &req.allowed_asset_ids,
                &req.inputs,
                &req.outputs,
                &req.exits,
            ) {
                Ok((tx, _)) => {
                    let bytes = tx.serialize();
                    if let Err(e) = std::io::stdout().write_all(&bytes) {
                        eprintln!("{{\"ok\":false,\"error\":\"stdout write error: {}\"}}", e);
                        return ExitCode::FAILURE;
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("{{\"ok\":false,\"error\":\"{}\"}}", e);
                    return ExitCode::FAILURE;
                }
            }
        }
        "verify-m2" => {
            use std::io::Read;
            let mut buf = Vec::new();
            if let Err(e) = std::io::stdin().read_to_end(&mut buf) {
                eprintln!("{{\"ok\":false,\"error\":\"stdin read error: {}\"}}", e);
                return ExitCode::FAILURE;
            }
            if buf.len() < 38 {
                eprintln!("{{\"ok\":false,\"error\":\"input too short\"}}");
                return ExitCode::FAILURE;
            }
            let mut pos = 0usize;
            let pool_id: [u8; 32] = buf[pos..pos + 32].try_into().unwrap();
            pos += 32;
            let allowed_cnt = u16::from_be_bytes(buf[pos..pos + 2].try_into().unwrap()) as usize;
            pos += 2;
            if pos + allowed_cnt * 4 + 4 > buf.len() {
                eprintln!("{{\"ok\":false,\"error\":\"truncated allowed_assets\"}}");
                return ExitCode::FAILURE;
            }
            let mut allowed_assets = Vec::with_capacity(allowed_cnt);
            for _ in 0..allowed_cnt {
                allowed_assets.push(u32::from_be_bytes(buf[pos..pos + 4].try_into().unwrap()));
                pos += 4;
            }
            let notes_len = u32::from_be_bytes(buf[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4;
            if pos + notes_len * 66 + 4 > buf.len() {
                eprintln!("{{\"ok\":false,\"error\":\"truncated pool_notes\"}}");
                return ExitCode::FAILURE;
            }
            let mut pool_notes = Vec::with_capacity(notes_len);
            for _ in 0..notes_len {
                let c_pt = match secp256k1::AffinePoint::from_bytes(&buf[pos..pos + 33]) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("{{\"ok\":false,\"error\":\"note C: {}\"}}", e);
                        return ExitCode::FAILURE;
                    }
                };
                pos += 33;
                let p_pt = match secp256k1::AffinePoint::from_bytes(&buf[pos..pos + 33]) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("{{\"ok\":false,\"error\":\"note P: {}\"}}", e);
                        return ExitCode::FAILURE;
                    }
                };
                pos += 33;
                pool_notes.push((c_pt, p_pt));
            }
            let tx_len = u32::from_be_bytes(buf[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4;
            if pos + tx_len > buf.len() {
                eprintln!("{{\"ok\":false,\"error\":\"truncated tx\"}}");
                return ExitCode::FAILURE;
            }
            let tx = match shielded_m2::ShieldedTransferM2::deserialize(&buf[pos..pos + tx_len]) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("{{\"ok\":false,\"error\":\"deserialize: {}\"}}", e);
                    return ExitCode::FAILURE;
                }
            };
            let t0 = Instant::now();
            match shielded_m2::verify_transfer_m2(&pool_notes, &pool_id, &allowed_assets, &tx) {
                Ok(()) => {
                    let ms = t0.elapsed().as_secs_f64() * 1000.0;
                    println!("{{\"ok\":true,\"verify_ms\":{:.3}}}", ms);
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("{{\"ok\":false,\"error\":\"{}\"}}", e);
                    ExitCode::FAILURE
                }
            }
        }
        "merkle-root" => {
            use std::io::Read;
            let mut buf = Vec::new();
            if let Err(e) = std::io::stdin().read_to_end(&mut buf) {
                eprintln!("{{\"ok\":false,\"error\":\"stdin read error: {}\"}}", e);
                return ExitCode::FAILURE;
            }
            let tree = match merkle_tree_from_stdin(&buf) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("{{\"ok\":false,\"error\":\"{}\"}}", e);
                    return ExitCode::FAILURE;
                }
            };
            let root = tree.root();
            println!("{{\"count\":{},\"root\":\"{}\"}}", tree.leaves.len(), to_hex(&root));
            ExitCode::SUCCESS
        }
        "merkle-prove" => {
            use std::io::Read;
            let index: u64 = match args.get(2).and_then(|s| s.parse().ok()) {
                Some(i) => i,
                None => {
                    eprintln!("{{\"ok\":false,\"error\":\"merkle-prove requires a u64 leaf index\"}}");
                    return ExitCode::FAILURE;
                }
            };
            let mut buf = Vec::new();
            if let Err(e) = std::io::stdin().read_to_end(&mut buf) {
                eprintln!("{{\"ok\":false,\"error\":\"stdin read error: {}\"}}", e);
                return ExitCode::FAILURE;
            }
            let (leaf, root, proof) = match merkle_prove_from_stdin(index, &buf) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("{{\"ok\":false,\"error\":\"{}\"}}", e);
                    return ExitCode::FAILURE;
                }
            };
            if !merkle::verify_merkle_proof(leaf, &proof, &root) {
                eprintln!("{{\"ok\":false,\"error\":\"internal merkle self-check failed\"}}");
                return ExitCode::FAILURE;
            }
            let sibs: Vec<String> = proof.siblings.iter().map(|s| format!("\"{}\"", to_hex(s))).collect();
            println!(
                "{{\"ok\":true,\"index\":{},\"leaf\":\"{}\",\"root\":\"{}\",\"siblings\":[{}]}}",
                index,
                to_hex(&leaf),
                to_hex(&root),
                sibs.join(",")
            );
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("Unknown subcommand: {}", other);
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::bulletproofs::*;
    use super::secp256k1::*;
    use super::shielded::*;
    use super::shielded_v2::{
        prove_transfer_v2, verify_transfer_v2, InputWitnessV2, OutputSpecV2, ShieldedTransferV2,
    };
    use super::triptych::*;

    #[test]
    fn test_secp256k1_group_laws() {
        let g = AffinePoint::G;
        assert!(g.is_on_curve());
        let g2 = point_add(g, g);
        assert_eq!(g2, mul_g(Scalar::from_u64(2)));
        let g3 = point_add(g2, g);
        assert_eq!(g3, mul_g(Scalar::from_u64(3)));
        assert!(point_add(g, g.neg()).infinity);
        let enc = g3.to_bytes();
        let dec = AffinePoint::from_bytes(&enc).unwrap();
        assert_eq!(g3, dec);
        let a = Scalar::from_u64(123456789);
        assert_eq!(a.mul(a.inv()), Scalar::ONE);
    }

    #[test]
    fn test_range_proof_and_tamper() {
        let r = random_scalar_from_urandom();
        let v = 987_654_321u64;
        let c = pedersen_commit(v, r);
        let rp = prove_range(v, r, b"rust-ctx").unwrap();
        assert!(verify_range(c, &rp, b"rust-ctx"));
        assert!(!verify_range(pedersen_commit(v + 1, r), &rp, b"rust-ctx"));
        assert!(!verify_range(c, &rp, b"wrong-ctx"));
    }

    #[test]
    fn test_bulletproof_64_valid_and_tamper() {
        for &v in &[0u64, 1u64, 42_000_000_000u64, u64::MAX] {
            let r = random_scalar_from_urandom();
            let c = pedersen_commit(v, r);
            let bp = prove_bulletproof_64(v, r, b"bp-test");
            let bytes = bp.serialize();
            assert_eq!(bytes.len(), BulletproofRangeProof::BYTE_LEN);
            let bp2 = BulletproofRangeProof::deserialize(&bytes).unwrap();
            assert!(verify_bulletproof_64(c, &bp2, b"bp-test"));
            assert!(!verify_bulletproof_64(pedersen_commit(v.wrapping_add(1), r), &bp2, b"bp-test"));
            assert!(!verify_bulletproof_64(c, &bp2, b"wrong-ctx"));
        }
    }

    #[test]
    fn test_v2_uniform_size_and_bulletproofs() {
        let (ring_a, tx_split, _) = super::shielded::build_bench_transfer_v2(8, 300_000, 700_000);
        let (ring_b, tx_dummy, _) = super::shielded::build_bench_transfer_v2(8, 1_000_000, 0);
        assert!(verify_shielded_transfer_v2(&ring_a, &tx_split).is_ok());
        assert!(verify_shielded_transfer_v2(&ring_b, &tx_dummy).is_ok());
        assert_eq!(tx_split.serialize().len(), tx_dummy.serialize().len());
    }

    #[test]
    fn test_triptych_valid_and_tamper() {
        let depth = 4usize; // N = 16
        let n = 1usize << depth;
        let secret_idx = 11usize;
        let note_sk = random_scalar_from_urandom();
        let blind = random_scalar_from_urandom();
        let c_k = pedersen_commit(77_777, blind);
        let p_k = mul_g(note_sk);
        let mut ring = Vec::with_capacity(n);
        for i in 0..n {
            if i == secret_idx {
                ring.push((c_k, p_k));
            } else {
                ring.push((
                    pedersen_commit(100 + i as u64, random_scalar_from_urandom()),
                    mul_g(random_scalar_from_urandom()),
                ));
            }
        }
        let delta = random_scalar_from_urandom();
        let c_in_blinded = point_add(c_k, mul_g(delta));
        let nf_j = compute_triptych_nullifier(note_sk);
        let proof = prove_triptych(&ring, depth, secret_idx, delta, note_sk, c_in_blinded, nf_j, b"trip").unwrap();
        assert!(verify_triptych(&ring, c_in_blinded, nf_j, b"trip", &proof));
        // Wrong message must fail
        assert!(!verify_triptych(&ring, c_in_blinded, nf_j, b"other", &proof));
        // Wrong nullifier must fail
        let fake_j = compute_triptych_nullifier(random_scalar_from_urandom());
        assert!(!verify_triptych(&ring, c_in_blinded, fake_j, b"trip", &proof));
        // Wrong blinded value commitment must fail
        let fake_c = point_add(c_in_blinded, generator_h());
        assert!(!verify_triptych(&ring, fake_c, nf_j, b"trip", &proof));
    }

    #[test]
    fn test_transfer_roundtrip_and_tamper() {
        let (ring, tx, _) = build_bench_transfer(5);
        let bytes = tx.serialize();
        let tx2 = ShieldedTransfer::deserialize(&bytes).unwrap();
        assert!(verify_shielded_transfer(&ring, &tx2).is_ok());

        let mut bad = tx2.clone();
        bad.exit_amount = 1;
        bad.exit_address = "mFake".to_string();
        assert!(verify_shielded_transfer(&ring, &bad).is_err());
    }

    #[test]
    fn test_v2_multi_input_64bit_and_replay_protection() {
        let (ring, pool_id, tx, _) = super::shielded_v2::build_bench_transfer_v2(8, 2);
        let bytes = tx.serialize();
        // 2 inputs (ring=8) + 2 outputs (64-bit BP) must be far smaller than v1 (~12 KB)
        assert!(bytes.len() < 4000, "unexpected v2 size: {}", bytes.len());
        let tx2 = ShieldedTransferV2::deserialize(&bytes).unwrap();
        assert!(verify_transfer_v2(&ring, &pool_id, &[1], &tx2).is_ok());

        // Cross-pool replay must be rejected
        let wrong_pool = [0x99u8; 32];
        assert!(verify_transfer_v2(&ring, &wrong_pool, &[1], &tx2).is_err());

        // Unauthorized asset_id must be rejected
        assert!(verify_transfer_v2(&ring, &pool_id, &[31], &tx2).is_err());
    }

    #[test]
    fn test_v2_atomic_multi_asset_dex_swap_and_inflation_rejection() {
        let pool_id = [0xABu8; 32];
        let asset_omni = 1u32;
        let asset_usdt = 31u32;

        // Maker has 500,000.00000000 OMNI (> 2^40!); Taker has 2,000,000.00000000 USDT
        let maker_sk = random_scalar_from_urandom();
        let maker_bl = random_scalar_from_urandom();
        let maker_amt = 50_000_000_000_000u64;
        let taker_sk = random_scalar_from_urandom();
        let taker_bl = random_scalar_from_urandom();
        let taker_amt = 200_000_000_000_000u64;

        let ring = vec![
            (pedersen_commit_asset(maker_amt, maker_bl, asset_omni), mul_g(maker_sk)),
            (pedersen_commit_asset(taker_amt, taker_bl, asset_usdt), mul_g(taker_sk)),
            (pedersen_commit_asset(12345, random_scalar_from_urandom(), asset_omni), mul_g(random_scalar_from_urandom())),
            (pedersen_commit_asset(67890, random_scalar_from_urandom(), asset_usdt), mul_g(random_scalar_from_urandom())),
        ];

        let witnesses = vec![
            InputWitnessV2 {
                secret_index: 0,
                ring_size: 4,
                amount: maker_amt,
                asset_id: asset_omni,
                blinding: maker_bl,
                note_sk: maker_sk,
            },
            InputWitnessV2 {
                secret_index: 1,
                ring_size: 4,
                amount: taker_amt,
                asset_id: asset_usdt,
                blinding: taker_bl,
                note_sk: taker_sk,
            },
        ];

        // Atomic swap: Maker receives taker_amt USDT, Taker receives maker_amt OMNI
        let out_specs = vec![
            OutputSpecV2 {
                amount: taker_amt,
                asset_id: asset_usdt,
                blinding: random_scalar_from_urandom(),
                note_pk: mul_g(random_scalar_from_urandom()).to_bytes(),
                envelope_bytes: b"maker-usdt".to_vec(),
            },
            OutputSpecV2 {
                amount: maker_amt,
                asset_id: asset_omni,
                blinding: random_scalar_from_urandom(),
                note_pk: mul_g(random_scalar_from_urandom()).to_bytes(),
                envelope_bytes: b"taker-omni".to_vec(),
            },
        ];

        let swap_tx = prove_transfer_v2(&ring, pool_id, &witnesses, &out_specs, &[]).unwrap();
        assert!(verify_transfer_v2(&ring, &pool_id, &[asset_omni, asset_usdt], &swap_tx).is_ok());

        // Cross-asset inflation attempt: spend OMNI, try to mint equal numeric amount of USDT!
        let bad_specs = vec![OutputSpecV2 {
            amount: maker_amt,
            asset_id: asset_usdt,
            blinding: random_scalar_from_urandom(),
            note_pk: mul_g(random_scalar_from_urandom()).to_bytes(),
            envelope_bytes: b"forged-usdt".to_vec(),
        }];
        let forged_tx =
            prove_transfer_v2(&ring, pool_id, &witnesses[..1], &bad_specs, &[]).unwrap();
        assert!(
            verify_transfer_v2(&ring, &pool_id, &[asset_omni, asset_usdt], &forged_tx).is_err(),
            "cross-asset inflation must fail balance proof"
        );
    }

    #[test]
    fn test_m2_incremental_merkle_tree_and_inclusion_proof() {
        use super::merkle::*;
        let mut tree = IncrementalMerkleTree::new();
        let mut leaves = Vec::new();
        for i in 0..50u64 {
            let c = pedersen_commit_asset(1000 + i, Scalar::from_u64(i + 1), 1).to_bytes();
            let p = mul_g(Scalar::from_u64(i + 100)).to_bytes();
            let leaf = hash_note_leaf(&c, &p);
            let idx = tree.append(leaf);
            assert_eq!(idx, i);
            leaves.push(leaf);
        }
        let root = tree.root();
        for &check_idx in &[0u64, 1, 15, 25, 49] {
            let proof = tree.prove(check_idx).unwrap();
            assert!(verify_merkle_proof(leaves[check_idx as usize], &proof, &root));
            // Tampered leaf must fail
            let mut bad_leaf = leaves[check_idx as usize];
            bad_leaf[0] ^= 0x01;
            assert!(!verify_merkle_proof(bad_leaf, &proof, &root));
        }
    }

    #[test]
    fn test_m2_blinded_asset_surjection_and_decoy_ring_atomic_swap() {
        use super::shielded_m2::*;
        let pool_id = [0xCDu8; 32];
        let assets = [1u32, 31u32, 2u32, 3u32];

        // 64-note pool, spending via 8-member decoy rings (O(1) size)
        let maker_sk = random_scalar_from_urandom();
        let maker_bl = random_scalar_from_urandom();
        let maker_amt = 40_000_000_000_000u64; // OMNI
        let taker_sk = random_scalar_from_urandom();
        let taker_bl = random_scalar_from_urandom();
        let taker_amt = 120_000_000_000_000u64; // USDT

        let mut pool_notes = Vec::with_capacity(64);
        for i in 0..64usize {
            if i == 7 {
                pool_notes.push((pedersen_commit_asset(maker_amt, maker_bl, 1), mul_g(maker_sk)));
            } else if i == 42 {
                pool_notes.push((pedersen_commit_asset(taker_amt, taker_bl, 31), mul_g(taker_sk)));
            } else {
                pool_notes.push((
                    pedersen_commit_asset(500 + i as u64, Scalar::from_u64(i as u64 + 11), 1),
                    mul_g(Scalar::from_u64(i as u64 + 99)),
                ));
            }
        }

        let witnesses = vec![
            DecoyInputWitnessM2 {
                ring_indices: vec![1, 7, 12, 19, 28, 33, 51, 60],
                secret_pos_in_ring: 1,
                amount: maker_amt,
                asset_id: 1,
                blinding: maker_bl,
                note_sk: maker_sk,
            },
            DecoyInputWitnessM2 {
                ring_indices: vec![3, 9, 18, 25, 37, 42, 55, 63],
                secret_pos_in_ring: 5,
                amount: taker_amt,
                asset_id: 31,
                blinding: taker_bl,
                note_sk: taker_sk,
            },
        ];

        let out_specs = vec![
            BlindedOutputSpecM2 {
                amount: taker_amt,
                asset_id: 31,
                note_pk: mul_g(random_scalar_from_urandom()).to_bytes(),
                envelope_bytes: vec![0u8; 96],
                r_a: None,
                r_v: None,
            },
            BlindedOutputSpecM2 {
                amount: maker_amt,
                asset_id: 1,
                note_pk: mul_g(random_scalar_from_urandom()).to_bytes(),
                envelope_bytes: vec![0u8; 96],
                r_a: None,
                r_v: None,
            },
        ];

        let (swap_tx, _) =
            prove_transfer_m2(&pool_notes, pool_id, &assets, &witnesses, &out_specs, &[]).unwrap();
        let swap_bytes = swap_tx.serialize();
        let swap_tx2 = ShieldedTransferM2::deserialize(&swap_bytes).unwrap();
        assert!(verify_transfer_m2(&pool_notes, &pool_id, &assets, &swap_tx2).is_ok());

        // Verify blinded asset tags are unlinkable to raw H_1 and H_31
        let h_omni = asset_generator(1).to_bytes();
        let h_usdt = asset_generator(31).to_bytes();
        for out in &swap_tx2.outputs {
            assert_ne!(out.blinded_asset_tag, h_omni);
            assert_ne!(out.blinded_asset_tag, h_usdt);
        }

        // Cross-asset inflation attempt with blinded tags must fail balance conservation!
        let bad_specs = vec![BlindedOutputSpecM2 {
            amount: maker_amt,
            asset_id: 31, // attempting to turn OMNI into USDT
            note_pk: mul_g(random_scalar_from_urandom()).to_bytes(),
            envelope_bytes: vec![0u8; 96],
            r_a: None,
            r_v: None,
        }];
        let (forged_tx, _) =
            prove_transfer_m2(&pool_notes, pool_id, &assets, &witnesses[..1], &bad_specs, &[])
                .unwrap();
        assert!(verify_transfer_m2(&pool_notes, &pool_id, &assets, &forged_tx).is_err());
    }

    #[test]
    fn test_v2_triptych_wired_for_power_of_two_rings() {
        use super::shielded_v2::InputProofV2;
        let pool_id = [0x77u8; 32];
        let sk = random_scalar_from_urandom();
        let bl = random_scalar_from_urandom();
        let amt = 123_456_789u64;
        let mut ring = Vec::new();
        for i in 0..8usize {
            if i == 3 {
                ring.push((pedersen_commit_asset(amt, bl, 1), mul_g(sk)));
            } else {
                ring.push((
                    pedersen_commit_asset(1000 + i as u64, random_scalar_from_urandom(), 1),
                    mul_g(random_scalar_from_urandom()),
                ));
            }
        }
        let witness = InputWitnessV2 {
            secret_index: 3,
            ring_size: 8,
            amount: amt,
            asset_id: 1,
            blinding: bl,
            note_sk: sk,
        };
        let out = OutputSpecV2 {
            amount: amt,
            asset_id: 1,
            blinding: random_scalar_from_urandom(),
            note_pk: mul_g(random_scalar_from_urandom()).to_bytes(),
            envelope_bytes: vec![0u8; 96],
        };
        let tx = prove_transfer_v2(&ring, pool_id, &[witness], &[out], &[]).unwrap();
        assert!(
            matches!(tx.inputs[0].proof, InputProofV2::Triptych(_)),
            "power-of-two anonymity set must use Triptych"
        );
        // Nullifier is the Triptych linking tag J = sk^-1 * U, not sk * H_p(P)
        assert_eq!(
            tx.inputs[0].nullifier,
            compute_triptych_nullifier(sk).to_bytes()
        );
        assert!(verify_transfer_v2(&ring, &pool_id, &[1], &tx).is_ok());
        let tx2 = ShieldedTransferV2::deserialize(&tx.serialize()).unwrap();
        assert!(matches!(tx2.inputs[0].proof, InputProofV2::Triptych(_)));
        assert!(verify_transfer_v2(&ring, &pool_id, &[1], &tx2).is_ok());
        // Substituting the v1 ring nullifier must break verification
        let mut bad = tx2.clone();
        bad.inputs[0].nullifier = compute_nullifier(sk, ring[3].1).to_bytes();
        assert!(verify_transfer_v2(&ring, &pool_id, &[1], &bad).is_err());
    }

    #[test]
    fn test_v2_linear_ring_fallback_for_non_power_of_two() {
        use super::shielded_v2::InputProofV2;
        let pool_id = [0x78u8; 32];
        let sk = random_scalar_from_urandom();
        let bl = random_scalar_from_urandom();
        let amt = 55_000u64;
        let mut ring = Vec::new();
        for i in 0..5usize {
            if i == 2 {
                ring.push((pedersen_commit_asset(amt, bl, 1), mul_g(sk)));
            } else {
                ring.push((
                    pedersen_commit_asset(2000 + i as u64, random_scalar_from_urandom(), 1),
                    mul_g(random_scalar_from_urandom()),
                ));
            }
        }
        let witness = InputWitnessV2 {
            secret_index: 2,
            ring_size: 5,
            amount: amt,
            asset_id: 1,
            blinding: bl,
            note_sk: sk,
        };
        let out = OutputSpecV2 {
            amount: amt,
            asset_id: 1,
            blinding: random_scalar_from_urandom(),
            note_pk: mul_g(random_scalar_from_urandom()).to_bytes(),
            envelope_bytes: vec![0u8; 96],
        };
        let tx = prove_transfer_v2(&ring, pool_id, &[witness], &[out], &[]).unwrap();
        assert!(
            matches!(tx.inputs[0].proof, InputProofV2::Linear(_)),
            "non-power-of-two ring must keep the linear ring proof"
        );
        assert_eq!(
            tx.inputs[0].nullifier,
            compute_nullifier(sk, ring[2].1).to_bytes()
        );
        let tx2 = ShieldedTransferV2::deserialize(&tx.serialize()).unwrap();
        assert!(verify_transfer_v2(&ring, &pool_id, &[1], &tx2).is_ok());
    }

    #[test]
    fn test_m2_triptych_wired_for_power_of_two_decoy_ring() {
        use super::shielded_m2::*;
        use super::shielded_v2::InputProofV2;
        let pool_id = [0xCEu8; 32];
        let assets = [1u32];
        let sk = random_scalar_from_urandom();
        let bl = random_scalar_from_urandom();
        let amt = 777_000u64;
        let mut pool_notes = Vec::new();
        for i in 0..8usize {
            if i == 5 {
                pool_notes.push((pedersen_commit_asset(amt, bl, 1), mul_g(sk)));
            } else {
                pool_notes.push((
                    pedersen_commit_asset(3000 + i as u64, random_scalar_from_urandom(), 1),
                    mul_g(random_scalar_from_urandom()),
                ));
            }
        }
        let out_spec = BlindedOutputSpecM2 {
            amount: amt,
            asset_id: 1,
            note_pk: mul_g(random_scalar_from_urandom()).to_bytes(),
            envelope_bytes: vec![0u8; 96],
            r_a: None,
            r_v: None,
        };
        // 8-member decoy ring (power of two) -> Triptych + linking-tag nullifier
        let witness = DecoyInputWitnessM2 {
            ring_indices: vec![0, 1, 2, 3, 4, 5, 6, 7],
            secret_pos_in_ring: 5,
            amount: amt,
            asset_id: 1,
            blinding: bl,
            note_sk: sk,
        };
        let (tx, _) =
            prove_transfer_m2(&pool_notes, pool_id, &assets, &[witness], &[out_spec.clone()], &[])
                .unwrap();
        assert!(matches!(tx.inputs[0].proof, InputProofV2::Triptych(_)));
        assert_eq!(
            tx.inputs[0].nullifier,
            compute_triptych_nullifier(sk).to_bytes()
        );
        let tx2 = ShieldedTransferM2::deserialize(&tx.serialize()).unwrap();
        assert!(verify_transfer_m2(&pool_notes, &pool_id, &assets, &tx2).is_ok());

        // 5-member decoy ring -> linear fallback + v1 nullifier
        let witness5 = DecoyInputWitnessM2 {
            ring_indices: vec![0, 1, 2, 5, 6],
            secret_pos_in_ring: 3,
            amount: amt,
            asset_id: 1,
            blinding: bl,
            note_sk: sk,
        };
        let (tx5, _) =
            prove_transfer_m2(&pool_notes, pool_id, &assets, &[witness5], &[out_spec], &[])
                .unwrap();
        assert!(matches!(tx5.inputs[0].proof, InputProofV2::Linear(_)));
        assert_eq!(
            tx5.inputs[0].nullifier,
            compute_nullifier(sk, pool_notes[5].1).to_bytes()
        );
        assert!(verify_transfer_m2(&pool_notes, &pool_id, &assets, &tx5).is_ok());
    }

    fn merkle_stdin_buf(notes: &[([u8; 33], [u8; 33])]) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&(notes.len() as u32).to_be_bytes());
        for (c, p) in notes {
            buf.extend_from_slice(c);
            buf.extend_from_slice(p);
        }
        buf
    }

    #[test]
    fn test_merkle_prove_cli_input_validation() {
        use super::{merkle_prove_from_stdin, merkle_tree_from_stdin};
        let notes = [([0x11u8; 33], [0x22u8; 33]), ([0x33u8; 33], [0x44u8; 33])];
        let buf = merkle_stdin_buf(&notes);

        // Positive: a valid proof verifies against the tree root.
        let (leaf, root, proof) = merkle_prove_from_stdin(1, &buf).expect("valid proof");
        assert!(crate::merkle::verify_merkle_proof(leaf, &proof, &root));
        assert_eq!(proof.index, 1);

        // Out-of-bounds leaf index (== leaf count, and a huge u64 that
        // must not truncate into range).
        assert_eq!(
            merkle_prove_from_stdin(2, &buf).unwrap_err(),
            "index out of bounds"
        );
        assert_eq!(
            merkle_prove_from_stdin(u64::MAX, &buf).unwrap_err(),
            "index out of bounds"
        );

        // Empty tree: any index is out of bounds.
        let empty = merkle_stdin_buf(&[]);
        assert_eq!(
            merkle_prove_from_stdin(0, &empty).unwrap_err(),
            "index out of bounds"
        );

        // Malformed stdin: short header, truncated notes, trailing bytes.
        assert_eq!(
            merkle_tree_from_stdin(&buf[..3]).unwrap_err(),
            "input too short"
        );
        assert_eq!(
            merkle_tree_from_stdin(&buf[..buf.len() - 10]).unwrap_err(),
            "truncated notes"
        );
        let mut trailing = buf.clone();
        trailing.push(0xFF);
        assert_eq!(
            merkle_tree_from_stdin(&trailing).unwrap_err(),
            "trailing bytes after notes"
        );
    }

    #[test]
    fn test_m4_constant_time_scalar_mul_parity() {
        let h_pt = generator_h();
        let edge_scalars = [
            Scalar::ZERO,
            Scalar::ONE,
            Scalar::from_u64(2),
            Scalar::ZERO.sub(Scalar::ONE), // N - 1
            random_scalar_from_urandom(),
            random_scalar_from_urandom(),
        ];
        for &s in &edge_scalars {
            assert_eq!(mul_g_ct(s), mul_g(s));
            assert_eq!(scalar_mul_ct(s, h_pt), scalar_mul(s, h_pt));
        }
    }

    #[test]
    fn test_p4_f1_f2_wire_oom_and_trailing_bytes_rejected() {
        use crate::{shielded_m2, shielded_v2};
        // P4-F1: RingProof allocation bomb (u32::MAX entries in a 36-byte buffer) must error cleanly
        let mut bomb = vec![0xFFu8; 36];
        bomb[4..36].copy_from_slice(&Scalar::ONE.to_be_bytes());
        assert!(RingProof::deserialize(&bomb).is_err());

        // P4-F1: ShieldedTransferV2 / M2 with u16::MAX inputs must error cleanly
        let mut v2_bomb = vec![shielded_v2::WIRE_VERSION_V2];
        v2_bomb.extend_from_slice(&[0x11u8; 32]);
        v2_bomb.extend_from_slice(&u16::MAX.to_be_bytes());
        assert!(ShieldedTransferV2::deserialize(&v2_bomb).is_err());

        let mut m2_bomb = vec![shielded_m2::WIRE_VERSION_M2];
        m2_bomb.extend_from_slice(&[0x11u8; 32]);
        m2_bomb.extend_from_slice(&u16::MAX.to_be_bytes());
        assert!(shielded_m2::ShieldedTransferM2::deserialize(&m2_bomb).is_err());

        // P4-F2: Trailing bytes on valid ShieldedTransferV2 must be rejected
        let (_ring, _pool_id, tx_v2, _) = shielded_v2::build_bench_transfer_v2(4, 1);
        let mut raw_v2 = tx_v2.serialize();
        assert!(ShieldedTransferV2::deserialize(&raw_v2).is_ok());
        raw_v2.push(0x00);
        assert!(ShieldedTransferV2::deserialize(&raw_v2).is_err());
    }

    #[test]
    fn test_p4_f3_rejects_linear_proof_on_power_of_two_ring() {
        use crate::{bulletproofs, shielded_v2};
        // Craft a transfer on a power-of-two ring (N=4) using InputProofV2::Linear
        // with linear nullifier I = sk * H_p(P) instead of Triptych J = sk^-1 * U.
        let pool_id = [0x99u8; 32];
        let asset_id = 1u32;
        let sk = random_scalar_from_urandom();
        let pk = mul_g_ct(sk);
        let bl = random_scalar_from_urandom();
        let amt = 1000u64;
        let c0 = pedersen_commit_asset(amt, bl, asset_id);

        let mut ring = vec![(c0, pk)];
        for i in 1..4 {
            ring.push((
                pedersen_commit_asset(500 + i, random_scalar_from_urandom(), asset_id),
                mul_g_ct(random_scalar_from_urandom()),
            ));
        }

        let delta = random_scalar_from_urandom();
        let c_in = point_add(c0, mul_g_ct(delta));
        let nf_linear = compute_nullifier(sk, pk);

        let out_bl = bl.add(delta);
        let out_pk = mul_g_ct(random_scalar_from_urandom()).to_bytes();
        let c_out = pedersen_commit_asset(amt, out_bl, asset_id);
        let h_a = asset_generator(asset_id);
        let mut rp_ctx = Vec::new();
        rp_ctx.extend_from_slice(&pool_id);
        rp_ctx.extend_from_slice(&nf_linear.to_bytes());
        rp_ctx.extend_from_slice(&0u16.to_be_bytes());
        rp_ctx.extend_from_slice(&out_pk);
        let bp = bulletproofs::prove_bulletproof_64_with_base(amt, out_bl, h_a, &rp_ctx);

        let mut forged = ShieldedTransferV2 {
            version: shielded_v2::WIRE_VERSION_V2,
            pool_id,
            inputs: vec![shielded_v2::ShieldedInputV2 {
                ring_size: 4,
                c_in_blinded: c_in.to_bytes(),
                nullifier: nf_linear.to_bytes(),
                proof: shielded_v2::InputProofV2::Linear(RingProof {
                    c0: Scalar::ONE,
                    responses: vec![],
                }),
            }],
            outputs: vec![shielded_v2::ShieldedOutputV2 {
                commitment: c_out.to_bytes(),
                asset_tag: h_a.to_bytes(),
                note_pk: out_pk,
                envelope_bytes: vec![0u8; 96],
                range_proof: bp,
            }],
            exits: vec![],
            balance_proof: SchnorrProof {
                r_point: [0u8; 33],
                s: Scalar::ZERO,
            },
        };
        let msg = forged.digest();
        let mut inp_msg = Vec::with_capacity(34);
        inp_msg.extend_from_slice(&msg);
        inp_msg.extend_from_slice(&0u16.to_be_bytes());
        forged.inputs[0].proof = shielded_v2::InputProofV2::Linear(prove_ring_spend(
            &ring, 0, delta, sk, c_in, nf_linear, &inp_msg,
        ));
        forged.balance_proof = prove_schnorr(Scalar::ZERO, &msg);

        // Even though the linear ring proof itself is cryptographically valid for N=4,
        // verify_transfer_v2 MUST reject it because N=4 requires Triptych (P4-F3).
        assert!(verify_transfer_v2(&ring, &pool_id, &[asset_id], &forged).is_err());
    }

    #[test]
    fn test_p4_f4_wal_recover_truncate_allows_safe_append() {
        use crate::wal;
        use std::io::Write;
        let tmp = std::env::temp_dir().join("mastercoin_poc_rs_wal_p4_f4_test.bin");
        let _ = std::fs::remove_file(&tmp);

        wal::append_wal_record(&tmp, b"tx-1").unwrap();
        wal::append_wal_record(&tmp, b"tx-2").unwrap();

        // Inject torn crash tail
        let mut f = std::fs::OpenOptions::new().append(true).open(&tmp).unwrap();
        f.write_all(&wal::WAL_MAGIC).unwrap();
        f.write_all(&50u32.to_be_bytes()).unwrap();
        f.write_all(b"half").unwrap();
        drop(f);

        let (recs, torn) = wal::recover_wal_truncate(&tmp).unwrap();
        assert_eq!(recs.len(), 2);
        assert_eq!(torn, 12);

        // Appending after truncate must now succeed and replay cleanly
        wal::append_wal_record(&tmp, b"tx-3").unwrap();
        let (recs_after, tail_after) = wal::replay_wal(&tmp).unwrap();
        assert_eq!(tail_after, 0);
        assert_eq!(
            recs_after,
            vec![b"tx-1".to_vec(), b"tx-2".to_vec(), b"tx-3".to_vec()]
        );
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn test_p4_f5_witness_debug_redacts_secrets() {
        use crate::shielded_m2::DecoyInputWitnessM2;
        let secret = Scalar::from_u64(0x1337_cafe_beef);
        let w_v2 = InputWitnessV2 {
            secret_index: 0,
            ring_size: 4,
            amount: 100,
            asset_id: 1,
            blinding: secret,
            note_sk: secret,
        };
        let dbg_v2 = format!("{:?}", w_v2);
        assert!(dbg_v2.contains("[redacted]"));
        assert!(!dbg_v2.contains("1337"));

        let w_m2 = DecoyInputWitnessM2 {
            ring_indices: vec![0, 1, 2, 3],
            secret_pos_in_ring: 0,
            amount: 100,
            asset_id: 1,
            blinding: secret,
            note_sk: secret,
        };
        let dbg_m2 = format!("{:?}", w_m2);
        assert!(dbg_m2.contains("[redacted]"));
        assert!(!dbg_m2.contains("1337"));
    }
}
