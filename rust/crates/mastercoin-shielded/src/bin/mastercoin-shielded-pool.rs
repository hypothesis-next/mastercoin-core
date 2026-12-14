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
use mastercoin_shielded::pool_server::{EpochFlushPolicy, ShieldedPoolServer, ShieldedPoolState};
use mastercoin_shielded::secp256k1::AffinePoint;
use mastercoin_shielded::sha256::sha256;
use mastercoin_shielded::timing::{
    PoolTimingPolicy, DEFAULT_POOL_ADMIN_PAD_MS, DEFAULT_POOL_TRANSFER_PAD_MS,
};
use mastercoin_wire::hex;

fn usage() -> &'static str {
    "mastercoin-shielded-pool — Rust Shielded Federation Pool Daemon\n\n\
USAGE:\n\
  mastercoin-shielded-pool --bind <127.0.0.1:port> --admin-token-hex <64hex>\n\
                           [--pool-id-hex <64hex>] [--assets 1,31] [--ring-size 16] [--wal <path>]\n\
                           [--operator <id>,<host:port>,<66hex_pubkey>,<64hex_token>]... [--quorum <M>]\n\
                           [--socks5 <127.0.0.1:9050>] [--min-batch-size <N>] [--flush-interval-secs <S>] [--batch-only]\n\
                           [--response-pad-ms <MS>] [--admin-pad-ms <MS>] [--response-tick-ms <MS>]\n\
  mastercoin-shielded-pool --help\n"
}

struct ParsedArgs {
    bind: Option<String>,
    admin_token_hex: Option<String>,
    pool_id_hex: Option<String>,
    assets: Option<String>,
    ring_size: Option<String>,
    wal: Option<String>,
    quorum: Option<String>,
    socks5: Option<String>,
    min_batch_size: Option<String>,
    flush_interval_secs: Option<String>,
    response_pad_ms: Option<String>,
    admin_pad_ms: Option<String>,
    response_tick_ms: Option<String>,
    batch_only: bool,
    operators: Vec<String>,
}

fn set_once(slot: &mut Option<String>, flag: &str, val: String) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!("duplicate flag '{flag}'"));
    }
    *slot = Some(val);
    Ok(())
}

fn parse_args(args: &[String]) -> Result<ParsedArgs, String> {
    let mut out = ParsedArgs {
        bind: None,
        admin_token_hex: None,
        pool_id_hex: None,
        assets: None,
        ring_size: None,
        wal: None,
        quorum: None,
        socks5: None,
        min_batch_size: None,
        flush_interval_secs: None,
        response_pad_ms: None,
        admin_pad_ms: None,
        response_tick_ms: None,
        batch_only: false,
        operators: Vec::new(),
    };
    let mut i = 1;
    while i < args.len() {
        let flag = args[i].as_str();
        let next_val = |idx: &mut usize, name: &str| -> Result<String, String> {
            if *idx + 1 >= args.len() {
                return Err(format!("missing value for flag '{name}'"));
            }
            let v = args[*idx + 1].clone();
            *idx += 2;
            Ok(v)
        };
        match flag {
            "--bind" => {
                let v = next_val(&mut i, "--bind")?;
                set_once(&mut out.bind, "--bind", v)?;
            }
            "--admin-token-hex" => {
                let v = next_val(&mut i, "--admin-token-hex")?;
                set_once(&mut out.admin_token_hex, "--admin-token-hex", v)?;
            }
            "--pool-id-hex" => {
                let v = next_val(&mut i, "--pool-id-hex")?;
                set_once(&mut out.pool_id_hex, "--pool-id-hex", v)?;
            }
            "--assets" => {
                let v = next_val(&mut i, "--assets")?;
                set_once(&mut out.assets, "--assets", v)?;
            }
            "--ring-size" => {
                let v = next_val(&mut i, "--ring-size")?;
                set_once(&mut out.ring_size, "--ring-size", v)?;
            }
            "--wal" => {
                let v = next_val(&mut i, "--wal")?;
                set_once(&mut out.wal, "--wal", v)?;
            }
            "--quorum" => {
                let v = next_val(&mut i, "--quorum")?;
                set_once(&mut out.quorum, "--quorum", v)?;
            }
            "--socks5" => {
                let v = next_val(&mut i, "--socks5")?;
                set_once(&mut out.socks5, "--socks5", v)?;
            }
            "--min-batch-size" => {
                let v = next_val(&mut i, "--min-batch-size")?;
                set_once(&mut out.min_batch_size, "--min-batch-size", v)?;
            }
            "--flush-interval-secs" => {
                let v = next_val(&mut i, "--flush-interval-secs")?;
                set_once(&mut out.flush_interval_secs, "--flush-interval-secs", v)?;
            }
            "--response-pad-ms" => {
                let v = next_val(&mut i, "--response-pad-ms")?;
                set_once(&mut out.response_pad_ms, "--response-pad-ms", v)?;
            }
            "--admin-pad-ms" => {
                let v = next_val(&mut i, "--admin-pad-ms")?;
                set_once(&mut out.admin_pad_ms, "--admin-pad-ms", v)?;
            }
            "--response-tick-ms" => {
                let v = next_val(&mut i, "--response-tick-ms")?;
                set_once(&mut out.response_tick_ms, "--response-tick-ms", v)?;
            }
            "--batch-only" => {
                if out.batch_only {
                    return Err("duplicate flag '--batch-only'".to_string());
                }
                out.batch_only = true;
                i += 1;
            }
            "--operator" => {
                let v = next_val(&mut i, "--operator")?;
                out.operators.push(v);
            }
            other => return Err(format!("unknown flag '{other}'")),
        }
    }
    Ok(out)
}

fn validate_host_port(addr: &str) -> Result<(), String> {
    if addr.is_empty() || addr.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!("invalid operator addr '{addr}': contains whitespace or control chars"));
    }
    let Some((host, port_str)) = addr.rsplit_once(':') else {
        return Err(format!("invalid operator addr '{addr}': expected host:port"));
    };
    if host.is_empty() {
        return Err(format!("invalid operator addr '{addr}': empty host"));
    }
    if host.contains(':') && !(host.starts_with('[') && host.ends_with(']') && host.len() > 2) {
        return Err(format!(
            "invalid operator addr '{addr}': IPv6 host must be bracketed as [addr]:port"
        ));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("invalid port in operator addr '{addr}'"))?;
    if port == 0 {
        return Err(format!("invalid operator addr '{addr}': port must be > 0"));
    }
    Ok(())
}

fn parse_operator_spec(spec: &str) -> Result<OperatorEndpoint, String> {
    let parts: Vec<&str> = spec.split(',').collect();
    if parts.len() != 4 {
        return Err(
            "invalid --operator format: expected '<id>,<host:port>,<66hex_pubkey>,<64hex_token>'"
                .to_string(),
        );
    }
    let operator_id = parts[0].trim().to_string();
    let addr = parts[1].trim().to_string();
    let pubkey_hex = parts[2].trim();
    let token_hex = parts[3].trim();

    if operator_id.is_empty()
        || !operator_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(format!(
            "invalid operator_id '{operator_id}': must be non-empty ASCII [A-Za-z0-9._-]"
        ));
    }
    validate_host_port(&addr)?;

    let pk_vec = hex::decode(pubkey_hex)
        .map_err(|e| format!("invalid operator pubkey hex for '{operator_id}': {e}"))?;
    let pubkey_bytes: [u8; 33] = pk_vec.try_into().map_err(|_| {
        format!("operator pubkey for '{operator_id}' must be 33 bytes (66 hex chars)")
    })?;
    let pt = AffinePoint::from_bytes(&pubkey_bytes)
        .map_err(|e| format!("operator pubkey for '{operator_id}' is not a valid secp256k1 point: {e}"))?;
    if pt.infinity || !pt.is_on_curve() {
        return Err(format!(
            "operator pubkey for '{operator_id}' must be a non-infinity on-curve secp256k1 point"
        ));
    }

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

    let parsed = match parse_args(&args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };

    let bind = parsed.bind.unwrap_or_else(|| "127.0.0.1:18700".to_string());
    let Some(tok_hex) = parsed.admin_token_hex else {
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

    let pool_id: [u8; 32] = match parsed.pool_id_hex {
        Some(h) => match hex::decode(&h).ok().and_then(|v| v.try_into().ok()) {
            Some(arr) => arr,
            None => {
                eprintln!("error: invalid --pool-id-hex");
                return ExitCode::FAILURE;
            }
        },
        None => sha256(b"mastercoin-shielded-pool:signet:v2"),
    };

    let assets: Vec<u32> = match parsed.assets {
        Some(raw) => {
            let mut out = Vec::new();
            let mut seen = BTreeSet::new();
            for part in raw.split(',') {
                match part.trim().parse::<u32>() {
                    Ok(v) => {
                        if seen.insert(v) {
                            out.push(v);
                        }
                    }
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
        None => vec![0, 1, 31],
    };

    let ring_size: usize = match parsed.ring_size {
        Some(s) => match s.parse::<usize>() {
            Ok(v) if v >= 2 && v.is_power_of_two() => v,
            _ => {
                eprintln!("error: --ring-size must be a power of two >= 2");
                return ExitCode::FAILURE;
            }
        },
        None => 16,
    };

    let min_batch_size: usize = match parsed.min_batch_size {
        Some(s) => match s.parse::<usize>() {
            Ok(v) => v,
            Err(_) => {
                eprintln!("error: invalid --min-batch-size integer '{s}'");
                return ExitCode::FAILURE;
            }
        },
        None => 0,
    };
    let flush_interval_secs: u64 = match parsed.flush_interval_secs {
        Some(s) => match s.parse::<u64>() {
            Ok(v) => v,
            Err(_) => {
                eprintln!("error: invalid --flush-interval-secs integer '{s}'");
                return ExitCode::FAILURE;
            }
        },
        None => 0,
    };
    let transfer_pad_ms: u64 = match parsed.response_pad_ms {
        Some(s) => match s.parse::<u64>() {
            Ok(v) => v,
            Err(_) => {
                eprintln!("error: invalid --response-pad-ms integer '{s}'");
                return ExitCode::FAILURE;
            }
        },
        None => DEFAULT_POOL_TRANSFER_PAD_MS,
    };
    let admin_pad_ms: u64 = match parsed.admin_pad_ms {
        Some(s) => match s.parse::<u64>() {
            Ok(v) => v,
            Err(_) => {
                eprintln!("error: invalid --admin-pad-ms integer '{s}'");
                return ExitCode::FAILURE;
            }
        },
        None => {
            if transfer_pad_ms == 0 {
                0
            } else {
                DEFAULT_POOL_ADMIN_PAD_MS
            }
        }
    };
    let response_tick_ms: u64 = match parsed.response_tick_ms {
        Some(s) => match s.parse::<u64>() {
            Ok(v) => v,
            Err(_) => {
                eprintln!("error: invalid --response-tick-ms integer '{s}'");
                return ExitCode::FAILURE;
            }
        },
        None => 0,
    };
    let socks5_proxy = match parsed.socks5 {
        Some(proxy) => {
            if let Err(e) = validate_host_port(&proxy) {
                eprintln!("error: invalid --socks5: {e}");
                return ExitCode::FAILURE;
            }
            Some(proxy)
        }
        None => None,
    };

    // Parse optional repeatable --operator specs & --quorum threshold
    let coordinator = if parsed.operators.is_empty() {
        if parsed.quorum.is_some() {
            eprintln!("error: --quorum requires at least one --operator");
            return ExitCode::FAILURE;
        }
        if socks5_proxy.is_some() {
            eprintln!("error: --socks5 requires at least one --operator");
            return ExitCode::FAILURE;
        }
        None
    } else {
        let mut endpoints = Vec::with_capacity(parsed.operators.len());
        let mut seen_ids = BTreeSet::new();
        let mut seen_pubkeys = BTreeSet::new();
        for spec in &parsed.operators {
            match parse_operator_spec(spec) {
                Ok(ep) => {
                    if !seen_ids.insert(ep.operator_id.clone()) {
                        eprintln!("error: duplicate --operator id '{}'", ep.operator_id);
                        return ExitCode::FAILURE;
                    }
                    if !seen_pubkeys.insert(ep.pubkey_bytes) {
                        eprintln!(
                            "error: duplicate --operator pubkey for '{}' (every operator must have a distinct key)",
                            ep.operator_id
                        );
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
        let quorum: usize = match parsed.quorum {
            Some(q_str) => match q_str.parse::<usize>() {
                Ok(q) => q,
                Err(_) => {
                    eprintln!("error: invalid --quorum integer '{q_str}'");
                    return ExitCode::FAILURE;
                }
            },
            None => (endpoints.len() / 2) + 1,
        };
        if quorum == 0 || quorum > endpoints.len() {
            eprintln!(
                "error: --quorum ({quorum}) must be in 1..={} (number of --operator entries)",
                endpoints.len()
            );
            return ExitCode::FAILURE;
        }
        if socks5_proxy.is_none() {
            for ep in &endpoints {
                if let Some((host, _)) = ep.addr.rsplit_once(':') {
                    if host.to_ascii_lowercase().ends_with(".onion") {
                        eprintln!(
                            "error: operator '{}' uses a .onion address without --socks5 (refusing clearnet DNS leak)",
                            ep.operator_id
                        );
                        return ExitCode::FAILURE;
                    }
                }
            }
        }
        let mut coord = QuorumCoordinator::new(endpoints, quorum);
        if let Some(proxy) = socks5_proxy {
            coord = coord.with_socks5_proxy(proxy);
        }
        Some(coord)
    };

    let wal_path = parsed.wal.map(PathBuf::from);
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

    let policy = EpochFlushPolicy {
        min_batch_size,
        flush_interval_secs,
        batch_only: parsed.batch_only,
    };
    let timing = PoolTimingPolicy {
        transfer_pad_ms,
        admin_pad_ms,
        tick_ms: response_tick_ms,
    };
    let op_count = coordinator.as_ref().map(|c| c.endpoints.len()).unwrap_or(0);
    let quorum_m = coordinator.as_ref().map(|c| c.quorum).unwrap_or(0);
    let tor_enabled = coordinator
        .as_ref()
        .and_then(|c| c.socks5_proxy.as_ref())
        .is_some();
    let server = match ShieldedPoolServer::start_with_policies(
        &bind,
        state,
        admin_token,
        coordinator,
        policy,
        timing,
    ) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    println!(
        "{{\"status\":\"listening\",\"bind\":\"{}\",\"pool_id\":\"{}\",\"operators\":{},\"quorum\":{},\"tor_socks5\":{},\"min_batch_size\":{},\"flush_interval_secs\":{},\"batch_only\":{},\"response_pad_ms\":{},\"admin_pad_ms\":{},\"response_tick_ms\":{}}}",
        server.bind_addr,
        hex::encode(&pool_id),
        op_count,
        quorum_m,
        tor_enabled,
        min_batch_size,
        flush_interval_secs,
        parsed.batch_only,
        timing.transfer_pad_ms,
        timing.admin_pad_ms,
        timing.tick_ms
    );
    loop {
        thread::sleep(Duration::from_secs(60));
    }
}
