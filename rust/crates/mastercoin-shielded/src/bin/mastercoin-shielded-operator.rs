//! `mastercoin-shielded-operator` — Zero-dependency Rust federation operator signer daemon.
//!
//! Retires CPython (`poc/operator_node.py`) from live secret-handling paths (P4-F8).

use std::env;
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

use mastercoin_shielded::operator::{OperatorSigner, OperatorSignerServer};
use mastercoin_shielded::secp256k1::{random_scalar_from_urandom, Scalar};
use mastercoin_shielded::timing::{OperatorTimingPolicy, DEFAULT_OPERATOR_SIGN_PAD_MS};
use mastercoin_wire::hex;

fn usage() -> &'static str {
    "mastercoin-shielded-operator — Rust Federation Operator Signer (P4-F8)\n\n\
USAGE:\n\
  mastercoin-shielded-operator --operator-id <id> --bind <127.0.0.1:port> --token-hex <64hex> [--sk-hex <64hex>]\n\
                               [--response-pad-ms <MS>] [--response-tick-ms <MS>]\n\
  mastercoin-shielded-operator --help\n"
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

    let Some(op_id) = flag_val(&args, "--operator-id") else {
        eprintln!("error: missing --operator-id");
        return ExitCode::FAILURE;
    };
    let bind = flag_val(&args, "--bind").unwrap_or_else(|| "127.0.0.1:18701".to_string());
    let Some(token_hex) = flag_val(&args, "--token-hex") else {
        eprintln!("error: missing --token-hex <64hex>");
        return ExitCode::FAILURE;
    };
    let Ok(tok_vec) = hex::decode(&token_hex) else {
        eprintln!("error: invalid --token-hex");
        return ExitCode::FAILURE;
    };
    if tok_vec.len() != 32 {
        eprintln!("error: --token-hex must be 32 bytes (64 hex chars)");
        return ExitCode::FAILURE;
    }
    let token: [u8; 32] = tok_vec.try_into().unwrap();

    let sk = match flag_val(&args, "--sk-hex") {
        Some(h) => match hex::decode(&h).ok().and_then(|v| {
            let arr: [u8; 32] = v.try_into().ok()?;
            Scalar::from_be_bytes_exact(&arr)
        }) {
            Some(s) => s,
            None => {
                eprintln!("error: invalid --sk-hex");
                return ExitCode::FAILURE;
            }
        },
        None => random_scalar_from_urandom(),
    };

    let sign_pad_ms: u64 = match flag_val(&args, "--response-pad-ms") {
        Some(s) => match s.parse::<u64>() {
            Ok(v) => v,
            Err(_) => {
                eprintln!("error: invalid --response-pad-ms integer '{s}'");
                return ExitCode::FAILURE;
            }
        },
        None => DEFAULT_OPERATOR_SIGN_PAD_MS,
    };
    let tick_ms: u64 = match flag_val(&args, "--response-tick-ms") {
        Some(s) => match s.parse::<u64>() {
            Ok(v) => v,
            Err(_) => {
                eprintln!("error: invalid --response-tick-ms integer '{s}'");
                return ExitCode::FAILURE;
            }
        },
        None => 0,
    };
    let timing = OperatorTimingPolicy {
        sign_pad_ms,
        tick_ms,
    };

    let signer = match OperatorSigner::new(op_id, sk, token) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let server = match OperatorSignerServer::start_with_timing(&bind, signer, timing) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };

    println!(
        "{{\"status\":\"listening\",\"operator_id\":\"{}\",\"bind\":\"{}\",\"pubkey\":\"{}\",\"response_pad_ms\":{},\"response_tick_ms\":{}}}",
        server.operator_id,
        server.bind_addr,
        hex::encode(&server.pubkey_bytes),
        timing.sign_pad_ms,
        timing.tick_ms
    );
    loop {
        thread::sleep(Duration::from_secs(60));
    }
}
