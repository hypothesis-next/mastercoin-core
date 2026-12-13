//! `mastercoin-shielded-pool` — Zero-dependency Rust Shielded Federation Pool Daemon.
//!
//! Supports optional M-of-N federation operator quorum checkpoint signing via repeatable
//! `--operator <id>,<host:port>,<66hex_pubkey>,<64hex_token>` and `--quorum <M>`.

use std::collections::BTreeSet;
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

use mastercoin_shielded::operator::{OperatorEndpoint, QuorumCoordinator};
use mastercoin_shielded::pool_server::{ShieldedPoolServer, ShieldedPoolState};
use mastercoin_shielded::secp256k1::AffinePoint;
use mastercoin_shielded::sha256::sha256;
use mastercoin_wire::hex;

fn usage() -> &'static str {
    "mastercoin-shielded-pool — Rust Shielded Federation Pool Daemon\n\n\
USAGE:\n\
  mastercoin-shielded-pool --bind <127.0.0.1:port> --admin-token-hex <64hex>\n\
                           [--pool-id-hex <64hex>] [--assets 1,31] [--ring-size 16] [--wal <path>]\n\
                           [--operator <id>,<host:port>,<66hex_pubkey>,<64hex_token>]... [--quorum <M>]\n\
  mastercoin-shielded-pool --help\n"
}

fn flag_val(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn flag_vals(args: &[String], name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 1;
    while i + 1 < args.len() {
        if args[i] == name {
            out.push(args[i + 1].clone());
            i += 2;
        } else {
            i += 1;
        }
    }
    out
}

fn parse_operator_spec(spec: &str) -> Result<OperatorEndpoint, String> {
    let parts: Vec<&str> = spec.split(',').collect();
    if parts.len() != 4 {
        return Err(format!(
            "invalid --operator '{spec}': expected '<id>,<host:port>,<66hex_pubkey>,<64hex_token>'"
        ));
    }
    let operator_id = parts[0].trim().to_string();
    let addr = parts[1].trim().to_string();
    let pubkey_hex = parts[2].trim();
    let token_hex = parts[3].trim();

    if operator_id.is_empty() {
        return Err("operator_id must not be empty".to_string());
    }
    if addr.is_empty() || !addr.contains(':') {
        return Err(format!("invalid operator addr '{addr}': expected host:port"));
    }
    let pk_vec = hex::decode(pubkey_hex)
        .map_err(|e| format!("invalid operator pubkey hex for '{operator_id}': {e}"))?;
    let pubkey_bytes: [u8; 33] = pk_vec.try_into().map_err(|_| {
        format!("operator pubkey for '{operator_id}' must be 33 bytes (66 hex chars)")
    })?;
    AffinePoint::from_bytes(&pubkey_bytes)
        .map_err(|e| format!("operator pubkey for '{operator_id}' is not a valid secp256k1 point: {e}"))?;

    let tok_vec = hex::decode(token_hex)
        .map_err(|e| format!("invalid operator bearer token hex for '{operator_id}': {e}"))?;
    if tok_vec.len() != 32 {
        return Err(format!(
            "operator bearer token for '{operator_id}' must be 32 bytes (64 hex chars)"
        ));
    }

    Ok(OperatorEndpoint {
        operator_id,
        addr,
        pubkey_bytes,
        bearer_token_hex: token_hex.to_string(),
    })
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() <= 1 || args.iter().any(|a| a == "-h" || a == "--help") {
        print!("{}", usage());
        return ExitCode::SUCCESS;
    }

    let bind = flag_val(&args, "--bind").unwrap_or_else(|| "127.0.0.1:18700".to_string());
    let Some(tok_hex) = flag_val(&args, "--admin-token-hex") else {
        eprintln!("error: missing --admin-token-hex <64hex>");
        return ExitCode::FAILURE;
    };
    let Ok(tok_v) = hex::decode(&tok_hex) else {
        eprintln!("error: invalid --admin-token-hex");
        return ExitCode::FAILURE;
    };
    if tok_v.len() != 32 {
        eprintln!("error: --admin-token-hex must be 32 bytes");
        return ExitCode::FAILURE;
    }
    let admin_token: [u8; 32] = tok_v.try_into().unwrap();

    let pool_id: [u8; 32] = match flag_val(&args, "--pool-id-hex") {
        Some(h) => match hex::decode(&h).ok().and_then(|v| v.try_into().ok()) {
            Some(arr) => arr,
            None => {
                eprintln!("error: invalid --pool-id-hex");
                return ExitCode::FAILURE;
            }
        },
        None => sha256(b"mastercoin-shielded-pool:signet:v2"),
    };

    let assets: Vec<u32> = match flag_val(&args, "--assets") {
        Some(raw) => {
            let mut out = Vec::new();
            for part in raw.split(',') {
                match part.trim().parse::<u32>() {
                    Ok(v) if v > 0 => out.push(v),
                    _ => {
                        eprintln!("error: invalid asset id '{part}' in --assets");
                        return ExitCode::FAILURE;
                    }
                }
            }
            if out.is_empty() {
                eprintln!("error: --assets must list at least one property id");
                return ExitCode::FAILURE;
            }
            out
        }
        None => vec![1, 31],
    };

    let ring_size: usize = match flag_val(&args, "--ring-size") {
        Some(s) => match s.parse::<usize>() {
            Ok(v) if v >= 2 && v.is_power_of_two() => v,
            _ => {
                eprintln!("error: --ring-size must be a power of two >= 2");
                return ExitCode::FAILURE;
            }
        },
        None => 16,
    };

    // Parse optional repeatable --operator specs & --quorum threshold
    let op_specs = flag_vals(&args, "--operator");
    let quorum_flag = flag_val(&args, "--quorum");
    let coordinator = if op_specs.is_empty() {
        if quorum_flag.is_some() {
            eprintln!("error: --quorum requires at least one --operator");
            return ExitCode::FAILURE;
        }
        None
    } else {
        let mut endpoints = Vec::with_capacity(op_specs.len());
        let mut seen_ids = BTreeSet::new();
        for spec in &op_specs {
            match parse_operator_spec(spec) {
                Ok(ep) => {
                    if !seen_ids.insert(ep.operator_id.clone()) {
                        eprintln!("error: duplicate --operator id '{}'", ep.operator_id);
                        return ExitCode::FAILURE;
                    }
                    endpoints.push(ep);
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            }
        }
        let quorum: usize = match quorum_flag {
            Some(q_str) => match q_str.parse::<usize>() {
                Ok(q) => q,
                Err(_) => {
                    eprintln!("error: invalid --quorum integer '{q_str}'");
                    return ExitCode::FAILURE;
                }
            },
            None => endpoints.len().min(2),
        };
        if quorum == 0 || quorum > endpoints.len() {
            eprintln!(
                "error: --quorum ({quorum}) must be in 1..={} (number of --operator entries)",
                endpoints.len()
            );
            return ExitCode::FAILURE;
        }
        Some(QuorumCoordinator::new(endpoints, quorum))
    };

    let wal_path = flag_val(&args, "--wal").map(PathBuf::from);
    let state = if let Some(ref p) = wal_path {
        if p.exists() {
            match ShieldedPoolState::replay_from_wal(pool_id, assets, ring_size, p) {
                Ok((st, _torn)) => st,
                Err(e) => {
                    eprintln!("error replaying WAL: {e}");
                    return ExitCode::FAILURE;
                }
            }
        } else {
            match ShieldedPoolState::new(pool_id, assets, ring_size, Some(p.clone())) {
                Ok(st) => st,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            }
        }
    } else {
        match ShieldedPoolState::new(pool_id, assets, ring_size, None) {
            Ok(st) => st,
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
        }
    };

    let op_count = coordinator.as_ref().map(|c| c.endpoints.len()).unwrap_or(0);
    let quorum_m = coordinator.as_ref().map(|c| c.quorum).unwrap_or(0);
    let server = match ShieldedPoolServer::start(&bind, state, admin_token, coordinator) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    println!(
        "{{\"status\":\"listening\",\"bind\":\"{}\",\"pool_id\":\"{}\",\"operators\":{},\"quorum\":{}}}",
        server.bind_addr,
        hex::encode(&pool_id),
        op_count,
        quorum_m
    );
    loop {
        thread::sleep(Duration::from_secs(60));
    }
}
