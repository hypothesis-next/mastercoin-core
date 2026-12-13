//! `mastercoin-shielded-pool` — Zero-dependency Rust Shielded Federation Pool Daemon.

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

use mastercoin_shielded::pool_server::{ShieldedPoolServer, ShieldedPoolState};
use mastercoin_shielded::sha256::sha256;
use mastercoin_wire::hex;

fn usage() -> &'static str {
    "mastercoin-shielded-pool — Rust Shielded Federation Pool Daemon\n\n\
USAGE:\n\
  mastercoin-shielded-pool --bind <127.0.0.1:port> --admin-token-hex <64hex> [--pool-id-hex <64hex>] [--assets 1,31] [--ring-size 16] [--wal <path>]\n\
  mastercoin-shielded-pool --help\n"
}

fn flag_val(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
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

    let assets: Vec<u32> = flag_val(&args, "--assets")
        .unwrap_or_else(|| "1,31".to_string())
        .split(',')
        .filter_map(|s| s.trim().parse::<u32>().ok())
        .collect();
    let ring_size: usize = flag_val(&args, "--ring-size")
        .and_then(|s| s.parse().ok())
        .unwrap_or(16);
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

    let server = match ShieldedPoolServer::start(&bind, state, admin_token, None) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    println!(
        "{{\"status\":\"listening\",\"bind\":\"{}\",\"pool_id\":\"{}\"}}",
        server.bind_addr,
        hex::encode(&pool_id)
    );
    loop {
        thread::sleep(Duration::from_secs(60));
    }
}
