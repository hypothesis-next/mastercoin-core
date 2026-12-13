//! CLI for `mastercoin-indexer` — standalone `std`-only Rust L1 Omni/Mastercoin indexer.

use std::env;
use std::net::SocketAddr;
use std::process::ExitCode;

use mastercoin_indexer::{BitcoinRpcClient, ReorgSafeIndexer};
use mastercoin_wire::Network;

fn usage() {
    eprintln!(
        "mastercoin-indexer — standalone std-only Rust L1 Omni/Mastercoin indexer

Usage:
  mastercoin-indexer sync \\
      --rpc <host:port> --rpc-user <user> --rpc-pass <pass> \\
      --network <mainnet|testnet|regtest> \\
      [--from-height <h>] [--to-height <h>] [--verify-omnicored]
"
    );
}

fn cmd_sync(args: &[String]) -> Result<(), String> {
    let mut rpc_addr: Option<SocketAddr> = None;
    let mut rpc_user: Option<String> = None;
    let mut rpc_pass: Option<String> = None;
    let mut network = Network::Regtest;
    let mut from_height: u32 = 1;
    let mut to_height: Option<u32> = None;
    let mut verify_omnicored = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--rpc" => {
                i += 1;
                rpc_addr = Some(
                    args.get(i)
                        .ok_or("missing --rpc")?
                        .parse()
                        .map_err(|_| "invalid --rpc SocketAddr")?,
                );
            }
            "--rpc-user" => {
                i += 1;
                rpc_user = Some(args.get(i).ok_or("missing --rpc-user")?.clone());
            }
            "--rpc-pass" => {
                i += 1;
                rpc_pass = Some(args.get(i).ok_or("missing --rpc-pass")?.clone());
            }
            "--network" => {
                i += 1;
                network = match args
                    .get(i)
                    .ok_or("missing --network")?
                    .to_ascii_lowercase()
                    .as_str()
                {
                    "mainnet" | "main" => Network::Mainnet,
                    "testnet" | "test" => Network::Testnet,
                    "regtest" | "reg" => Network::Regtest,
                    other => return Err(format!("unknown --network '{}'", other)),
                };
            }
            "--from-height" => {
                i += 1;
                from_height = args
                    .get(i)
                    .ok_or("missing --from-height")?
                    .parse()
                    .map_err(|_| "invalid --from-height")?;
            }
            "--to-height" => {
                i += 1;
                to_height = Some(
                    args.get(i)
                        .ok_or("missing --to-height")?
                        .parse()
                        .map_err(|_| "invalid --to-height")?,
                );
            }
            "--verify-omnicored" => verify_omnicored = true,
            other => return Err(format!("unknown flag '{}'", other)),
        }
        i += 1;
    }

    let client = BitcoinRpcClient::new(
        rpc_addr.ok_or("--rpc is required")?,
        &rpc_user.ok_or("--rpc-user is required")?,
        &rpc_pass.ok_or("--rpc-pass is required")?,
    );
    let tip = match to_height {
        Some(h) => h,
        None => client.get_block_count()?,
    };
    if from_height > tip {
        return Err(format!("from-height {} > tip {}", from_height, tip));
    }

    let mut indexer = ReorgSafeIndexer::new(network, 64);
    for h in from_height..=tip {
        let hash = client.get_block_hash(h)?;
        let txs = client.fetch_block_omni_txs(&hash, network)?;
        indexer.connect_block(h, hash, &txs);
    }

    let mut verified_balances = 0usize;
    if verify_omnicored {
        // Bidirectional parity check: collect all (address, property_id) pairs from both
        // indexer.state AND omnicored's omni_getallbalancesforid for every indexed property.
        let mut keys: std::collections::BTreeSet<(String, u32)> =
            indexer.state.balances.keys().cloned().collect();
        for k in indexer.state.reserved.keys() {
            keys.insert(k.clone());
        }
        for &pid in indexer.state.properties.keys() {
            if pid >= 3 {
                for (addr, _bal, _res) in client.omni_get_all_balances_for_id(pid)? {
                    keys.insert((addr, pid));
                }
            }
        }
        for (addr, pid) in keys {
            let expected_bal = indexer
                .state
                .format_balance(pid, indexer.state.balance_of(&addr, pid));
            let expected_res = indexer
                .state
                .format_balance(pid, indexer.state.reserved_of(&addr, pid));
            let (node_bal, node_res) = client.omni_get_balance(&addr, pid)?;
            if node_bal != expected_bal || node_res != expected_res {
                return Err(format!(
                    "parity mismatch for {} on #{}: indexer=({},{}) vs omnicored=({},{})",
                    addr, pid, expected_bal, expected_res, node_bal, node_res
                ));
            }
            verified_balances += 1;
        }
    }

    println!(
        "{{\"ok\":true,\"tip_height\":{},\"properties\":{},\"active_balances\":{},\"txs_seen\":{},\"txs_valid\":{},\"verified_balances\":{},\"state_hash\":\"{}\"}}",
        indexer.state.tip_height,
        indexer.state.properties.len(),
        indexer.state.balances.len(),
        indexer.state.tx_count,
        indexer.state.valid_tx_count,
        verified_balances,
        indexer.state.state_hash_hex()
    );
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        usage();
        return ExitCode::FAILURE;
    }
    let res = match args[1].as_str() {
        "sync" => cmd_sync(&args[2..]),
        "-h" | "--help" | "help" => {
            usage();
            Ok(())
        }
        other => Err(format!("unknown subcommand '{}'", other)),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {}", e);
            ExitCode::FAILURE
        }
    }
}
