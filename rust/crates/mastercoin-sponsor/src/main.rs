//! CLI entrypoint for `mastercoin-sponsor` — non-custodial gasless fee-sponsor relay
//! and user-facing Commerce & Community Dollar web server.

use std::env;
use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use mastercoin_issuer::ProxyRpcClient;
use mastercoin_sponsor::{
    spawn_sponsor_server, GaslessRelay, SponsorPolicy, SponsorUtxo,
};
use mastercoin_tx::{SecretKey, SpendingKind};
use mastercoin_wire::{Network, OutPoint};

fn usage() {
    eprintln!(
        "mastercoin-sponsor — gasless fee-sponsor relay & commerce/treasury web desk

Usage:
  mastercoin-sponsor serve \\
      --listen 127.0.0.1:8090 \\
      --network <mainnet|testnet|regtest> \\
      --sponsor-wif <wif> [--sponsor-kind <p2pkh|p2sh-p2wpkh>] \\
      --utxo <txid:vout:sats[:kind]> [--utxo ...] \\
      [--allow-property <id>] [--rate <sat/vB>] [--max-cost-sats <5000>] \\
      [--max-txs-per-sender <20>] [--proxy <host:port> --api-key <key>]
"
    );
}

fn parse_sponsor_utxo(spec: &str, default_kind: SpendingKind) -> Result<SponsorUtxo, String> {
    let parts: Vec<&str> = spec.split(':').collect();
    if parts.len() != 3 && parts.len() != 4 {
        return Err(format!(
            "invalid --utxo '{}' (expected txid:vout:sats[:kind])",
            spec
        ));
    }
    let outpoint = OutPoint::from_display_hex(
        parts[0],
        parts[1].parse::<u32>().map_err(|_| "invalid vout")?,
    )
    .map_err(|e| e.to_string())?;
    let value_sats = parts[2].parse::<u64>().map_err(|_| "invalid sats")?;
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
    let mut listen_addr: SocketAddr = "127.0.0.1:8090".parse().unwrap();
    let mut network = Network::Regtest;
    let mut sponsor_wif: Option<String> = None;
    let mut sponsor_kind = SpendingKind::P2pkh;
    let mut utxo_specs: Vec<String> = Vec::new();
    let mut allowed_properties: Vec<u32> = Vec::new();
    let mut policy = SponsorPolicy::default();
    let mut proxy_addr: Option<SocketAddr> = None;
    let mut api_key: Option<String> = None;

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
                let pid = args
                    .get(i)
                    .ok_or("missing --allow-property")?
                    .parse::<u32>()
                    .map_err(|_| "invalid --allow-property")?;
                allowed_properties.push(pid);
            }
            "--rate" => {
                i += 1;
                policy.fee_rate_sat_vb = args
                    .get(i)
                    .ok_or("missing --rate")?
                    .parse()
                    .map_err(|_| "invalid --rate")?;
            }
            "--max-cost-sats" => {
                i += 1;
                policy.max_sponsor_cost_sats = args
                    .get(i)
                    .ok_or("missing --max-cost-sats")?
                    .parse()
                    .map_err(|_| "invalid --max-cost-sats")?;
            }
            "--max-txs-per-sender" => {
                i += 1;
                policy.max_txs_per_sender = args
                    .get(i)
                    .ok_or("missing --max-txs-per-sender")?
                    .parse()
                    .map_err(|_| "invalid --max-txs-per-sender")?;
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

    let wif = sponsor_wif.ok_or("--sponsor-wif is required")?;
    let sponsor_key = SecretKey::from_wif(&wif)?;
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

    let relay = Arc::new(GaslessRelay::new(
        network,
        sponsor_key,
        sponsor_kind,
        initial_utxos,
        policy,
        proxy_client,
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
