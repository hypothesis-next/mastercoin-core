//! CLI entrypoint for `mastercoin-sponsor` — non-custodial gasless fee-sponsor relay
//! and user-facing Commerce & Community Dollar web server.

use std::env;
use std::fs::File;
use std::io::Read;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::ptr;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use mastercoin_issuer::ProxyRpcClient;
use mastercoin_sponsor::{
    spawn_sponsor_server, GaslessRelay, SponsorPolicy, SponsorUtxo,
};
use mastercoin_tx::{SecretKey, SpendingKind};
use mastercoin_wire::{Network, OutPoint};

const MAX_WIF_FILE_BYTES: usize = 512;

fn usage() {
    eprintln!(
        "mastercoin-sponsor — gasless fee-sponsor relay & commerce/treasury web desk

Usage:
  mastercoin-sponsor serve \\
      --listen 127.0.0.1:8090 \\
      --network <mainnet|testnet|regtest> \\
      (--sponsor-wif <wif> | --sponsor-wif-file <path>) [--sponsor-kind <p2pkh|p2sh-p2wpkh|p2wpkh|p2tr>] \\
      --utxo <txid:vout:sats[:kind]> [--utxo ...] \\
      [--allow-property <id>] [--rate <sat/vB>] [--max-cost-sats <5000>] \\
      [--max-txs-per-sender <20>] [--max-epoch-budget-sats <500000>] [--epoch-secs <86400>] \\
      [--budget-wal <path>] [--proxy <host:port> --api-key <key>]
"
    );
}

fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned, uniquely borrowed mutable reference.
        unsafe { ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

fn parse_strict_u32(s: &str, label: &str) -> Result<u32, String> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid {}", label));
    }
    s.parse::<u32>().map_err(|_| format!("invalid {}", label))
}

fn parse_strict_u64(s: &str, label: &str) -> Result<u64, String> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid {}", label));
    }
    s.parse::<u64>().map_err(|_| format!("invalid {}", label))
}

fn load_wif_from_file(path: &str) -> Result<SecretKey, String> {
    let f = File::open(path).map_err(|_| "failed to open --sponsor-wif-file".to_string())?;
    let mut raw = Vec::with_capacity(MAX_WIF_FILE_BYTES + 1);
    let read_res = f.take((MAX_WIF_FILE_BYTES + 1) as u64).read_to_end(&mut raw);
    if read_res.is_err() {
        zeroize_bytes(&mut raw);
        return Err("failed to read --sponsor-wif-file".to_string());
    }
    if raw.len() > MAX_WIF_FILE_BYTES {
        zeroize_bytes(&mut raw);
        return Err(format!(
            "--sponsor-wif-file exceeds {} byte cap",
            MAX_WIF_FILE_BYTES
        ));
    }
    let key_res = std::str::from_utf8(&raw)
        .map_err(|_| "invalid sponsor WIF file (non-UTF8)".to_string())
        .and_then(|s| {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Err("empty --sponsor-wif-file".to_string())
            } else {
                SecretKey::from_wif(trimmed).map_err(|_| "invalid sponsor WIF key".to_string())
            }
        });
    zeroize_bytes(&mut raw);
    key_res
}

fn parse_sponsor_utxo(spec: &str, default_kind: SpendingKind) -> Result<SponsorUtxo, String> {
    let parts: Vec<&str> = spec.split(':').collect();
    if parts.len() != 3 && parts.len() != 4 {
        return Err(format!(
            "invalid --utxo '{}' (expected txid:vout:sats[:kind])",
            spec
        ));
    }
    if parts[0].len() != 64 || !parts[0].bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid --utxo txid (expected 64 ASCII hex chars)".to_string());
    }
    let vout = parse_strict_u32(parts[1], "vout")?;
    let outpoint = OutPoint::from_display_hex(parts[0], vout).map_err(|e| e.to_string())?;
    let value_sats = parse_strict_u64(parts[2], "sats")?;
    let kind = if parts.len() == 4 {
        SpendingKind::from_str_name(parts[3])?
    } else {
        default_kind
    };
    Ok(SponsorUtxo {
        outpoint,
        value_sats,
        kind,
    })
}

fn cmd_serve(args: &[String]) -> Result<(), String> {
    let mut listen_addr: SocketAddr = SocketAddr::from(([127, 0, 0, 1], 8090));
    let mut network = Network::Regtest;
    let mut sponsor_wif: Option<String> = None;
    let mut sponsor_wif_file: Option<String> = None;
    let mut sponsor_kind = SpendingKind::P2pkh;
    let mut utxo_specs: Vec<String> = Vec::new();
    let mut allowed_properties: Vec<u32> = Vec::new();
    let mut policy = SponsorPolicy::default();
    let mut proxy_addr: Option<SocketAddr> = None;
    let mut api_key: Option<String> = None;
    let mut budget_wal_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--listen" => {
                i += 1;
                listen_addr = args
                    .get(i)
                    .ok_or("missing --listen")?
                    .parse()
                    .map_err(|_| "invalid --listen SocketAddr")?;
            }
            "--network" => {
                i += 1;
                network = Network::from_str_name(args.get(i).ok_or("missing --network")?)
                    .map_err(|e| e.to_string())?;
            }
            "--sponsor-wif" => {
                i += 1;
                sponsor_wif = Some(args.get(i).ok_or("missing --sponsor-wif")?.clone());
            }
            "--sponsor-wif-file" => {
                i += 1;
                sponsor_wif_file = Some(args.get(i).ok_or("missing --sponsor-wif-file")?.clone());
            }
            "--sponsor-kind" => {
                i += 1;
                sponsor_kind = SpendingKind::from_str_name(
                    args.get(i).ok_or("missing --sponsor-kind")?,
                )?;
            }
            "--utxo" => {
                i += 1;
                utxo_specs.push(args.get(i).ok_or("missing --utxo")?.clone());
            }
            "--allow-property" => {
                i += 1;
                let pid = parse_strict_u32(
                    args.get(i).ok_or("missing --allow-property")?,
                    "--allow-property",
                )?;
                allowed_properties.push(pid);
            }
            "--rate" => {
                i += 1;
                policy.fee_rate_sat_vb =
                    parse_strict_u64(args.get(i).ok_or("missing --rate")?, "--rate")?;
            }
            "--max-cost-sats" => {
                i += 1;
                policy.max_sponsor_cost_sats = parse_strict_u64(
                    args.get(i).ok_or("missing --max-cost-sats")?,
                    "--max-cost-sats",
                )?;
            }
            "--max-txs-per-sender" => {
                i += 1;
                policy.max_txs_per_sender = parse_strict_u32(
                    args.get(i).ok_or("missing --max-txs-per-sender")?,
                    "--max-txs-per-sender",
                )?;
            }
            "--max-epoch-budget-sats" => {
                i += 1;
                policy.max_epoch_budget_sats = parse_strict_u64(
                    args.get(i).ok_or("missing --max-epoch-budget-sats")?,
                    "--max-epoch-budget-sats",
                )?;
            }
            "--epoch-secs" => {
                i += 1;
                policy.epoch_secs = parse_strict_u64(
                    args.get(i).ok_or("missing --epoch-secs")?,
                    "--epoch-secs",
                )?;
            }
            "--budget-wal" => {
                i += 1;
                let p = args.get(i).ok_or("missing --budget-wal")?;
                if p.trim().is_empty() {
                    return Err("empty --budget-wal path".to_string());
                }
                budget_wal_path = Some(PathBuf::from(p));
            }
            "--proxy" => {
                i += 1;
                proxy_addr = Some(
                    args.get(i)
                        .ok_or("missing --proxy")?
                        .parse()
                        .map_err(|_| "invalid --proxy SocketAddr")?,
                );
            }
            "--api-key" => {
                i += 1;
                api_key = Some(args.get(i).ok_or("missing --api-key")?.clone());
            }
            other => return Err(format!("unknown flag '{}'", other)),
        }
        i += 1;
    }

    let sponsor_key = match (sponsor_wif, sponsor_wif_file) {
        (Some(wif), Some(_)) => {
            let mut bytes = wif.into_bytes();
            zeroize_bytes(&mut bytes);
            return Err("provide either --sponsor-wif or --sponsor-wif-file, not both".to_string());
        }
        (Some(wif), None) => {
            let parsed =
                SecretKey::from_wif(wif.trim()).map_err(|_| "invalid sponsor WIF key".to_string());
            let mut bytes = wif.into_bytes();
            zeroize_bytes(&mut bytes);
            parsed?
        }
        (None, Some(path)) => load_wif_from_file(&path)?,
        (None, None) => {
            return Err("--sponsor-wif or --sponsor-wif-file is required".to_string());
        }
    };
    if !allowed_properties.is_empty() {
        policy.allowed_properties = allowed_properties;
    }
    let mut initial_utxos = Vec::with_capacity(utxo_specs.len());
    for spec in &utxo_specs {
        initial_utxos.push(parse_sponsor_utxo(spec, sponsor_kind)?);
    }
    let proxy_client = match (proxy_addr, api_key) {
        (Some(addr), Some(key)) => Some(ProxyRpcClient::new(addr, key)),
        (None, None) => None,
        _ => return Err("--proxy and --api-key must be provided together".to_string()),
    };

    let relay = Arc::new(GaslessRelay::with_budget_wal(
        network,
        sponsor_key,
        sponsor_kind,
        initial_utxos,
        policy,
        proxy_client,
        budget_wal_path,
    )?);

    let srv = spawn_sponsor_server(listen_addr, Arc::clone(&relay))?;
    eprintln!(
        "mastercoin-sponsor serving web UI & gasless API on http://{}/ (sponsor change: {})",
        srv.listen_addr,
        relay.sponsor_change_address.to_base58()
    );
    loop {
        thread::sleep(Duration::from_secs(60));
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(|s| s.as_str()) {
        Some("serve") => match cmd_serve(&args[1..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("error: {}", e);
                ExitCode::FAILURE
            }
        },
        _ => {
            usage();
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn cli_wif_file_and_utxo_parsing_hardening() {
        let sk = SecretKey::from_bytes([0x11; 32], Network::Regtest).unwrap();
        let wif = sk.to_wif();
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir();

        // 1. Valid WIF file loads cleanly
        let ok_path = dir.join(format!("mc_sponsor_wif_ok_{}.txt", nonce));
        {
            let mut f = File::create(&ok_path).unwrap();
            writeln!(f, "  {}  ", wif).unwrap();
        }
        let loaded = load_wif_from_file(ok_path.to_str().unwrap()).expect("valid WIF file");
        assert_eq!(loaded.compressed_pubkey(), sk.compressed_pubkey());
        let _ = std::fs::remove_file(&ok_path);

        // 2. Oversized WIF file rejected (> 512 bytes)
        let big_path = dir.join(format!("mc_sponsor_wif_big_{}.txt", nonce));
        std::fs::write(&big_path, vec![b'A'; MAX_WIF_FILE_BYTES + 10]).unwrap();
        assert!(load_wif_from_file(big_path.to_str().unwrap()).is_err());
        let _ = std::fs::remove_file(&big_path);

        // 3. Invalid WIF error redacts secret content
        let bad_path = dir.join(format!("mc_sponsor_wif_bad_{}.txt", nonce));
        let fake_secret = "SUPER_SECRET_WIF_DO_NOT_LEAK_12345";
        std::fs::write(&bad_path, fake_secret).unwrap();
        let err = load_wif_from_file(bad_path.to_str().unwrap()).unwrap_err();
        assert!(!err.contains(fake_secret), "WIF error leaked secret: {}", err);
        let _ = std::fs::remove_file(&bad_path);

        // 4. Strict UTXO parsing rejects +vout, +sats, and 0x-prefixed txid
        let valid_txid = "aa".repeat(32);
        assert!(parse_sponsor_utxo(&format!("{}:0:50000", valid_txid), SpendingKind::P2pkh).is_ok());
        assert!(
            parse_sponsor_utxo(&format!("{}:+0:50000", valid_txid), SpendingKind::P2pkh).is_err()
        );
        assert!(
            parse_sponsor_utxo(&format!("{}:0:+50000", valid_txid), SpendingKind::P2pkh).is_err()
        );
        assert!(parse_sponsor_utxo(
            &format!("0x{}:0:50000", "aa".repeat(31)),
            SpendingKind::P2pkh
        )
        .is_err());

        // 5. Strict epoch budget CLI flag validation (rejects 0, +prefixed, and empty --budget-wal)
        assert!(cmd_serve(&[
            "--sponsor-wif".to_string(),
            wif.clone(),
            "--max-epoch-budget-sats".to_string(),
            "0".to_string(),
        ])
        .is_err());
        assert!(cmd_serve(&[
            "--sponsor-wif".to_string(),
            wif.clone(),
            "--epoch-secs".to_string(),
            "0".to_string(),
        ])
        .is_err());
        assert!(cmd_serve(&[
            "--sponsor-wif".to_string(),
            wif.clone(),
            "--max-epoch-budget-sats".to_string(),
            "+50000".to_string(),
        ])
        .is_err());
        assert!(cmd_serve(&[
            "--sponsor-wif".to_string(),
            wif,
            "--budget-wal".to_string(),
            "   ".to_string(),
        ])
        .is_err());
    }
}
