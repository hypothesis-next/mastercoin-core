//! CLI for `mastercoin-indexer` — standalone `std`-only Rust L1 Omni/Mastercoin indexer.

use std::env;
use std::net::{SocketAddr, TcpListener};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use mastercoin_indexer::{
    run_http_server, sync_indexer_once, BitcoinRpcClient, ReorgSafeIndexer, ServerConfig,
};
use mastercoin_wire::Network;

fn usage() {
    eprintln!(
        "mastercoin-indexer — standalone std-only Rust L1 Omni/Mastercoin indexer

Usage:
  mastercoin-indexer sync \\
      --rpc <host:port> --rpc-user <user> --rpc-pass <pass> \\
      --network <mainnet|testnet|regtest> \\
      [--from-height <h>] [--to-height <h>] \\
      [--load-snapshot <path>] [--save-snapshot <path>] \\
      [--verify-omnicored]

  mastercoin-indexer serve \\
      --listen <host:port> \\
      --rpc <host:port> --rpc-user <user> --rpc-pass <pass> \\
      --network <mainnet|testnet|regtest> \\
      [--load-snapshot <path>] [--save-snapshot <path>] \\
      [--poll-ms <ms>] [--serve-user <user> --serve-pass <pass>]
"
    );
}

fn save_snapshot_atomic(state: &mastercoin_indexer::OmniState, path: &str) -> Result<(), String> {
    let bytes = state.to_snapshot_bytes();
    let tmp_path = format!("{}.tmp.{}", path, std::process::id());
    std::fs::write(&tmp_path, &bytes)
        .map_err(|e| format!("failed to write temp snapshot '{}': {}", tmp_path, e))?;
    if let Err(e) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("failed to commit snapshot '{}': {}", path, e));
    }
    Ok(())
}

fn cmd_sync(args: &[String]) -> Result<(), String> {
    let mut rpc_addr: Option<SocketAddr> = None;
    let mut rpc_user: Option<String> = None;
    let mut rpc_pass: Option<String> = None;
    let mut network = Network::Regtest;
    let mut from_height: Option<u32> = None;
    let mut to_height: Option<u32> = None;
    let mut load_snapshot: Option<String> = None;
    let mut save_snapshot: Option<String> = None;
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
                from_height = Some(
                    args.get(i)
                        .ok_or("missing --from-height")?
                        .parse()
                        .map_err(|_| "invalid --from-height")?,
                );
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
            "--load-snapshot" => {
                i += 1;
                load_snapshot = Some(args.get(i).ok_or("missing --load-snapshot")?.clone());
            }
            "--save-snapshot" => {
                i += 1;
                save_snapshot = Some(args.get(i).ok_or("missing --save-snapshot")?.clone());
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

    let mut indexer = if let Some(ref path) = load_snapshot {
        let raw = std::fs::read(path)
            .map_err(|e| format!("failed to read snapshot '{}': {}", path, e))?;
        let state = mastercoin_indexer::OmniState::from_snapshot_bytes(&raw)?;
        if state.network != network {
            return Err(format!(
                "snapshot network {:?} does not match --network {:?}",
                state.network, network
            ));
        }
        if state.tip_height > tip {
            return Err(format!(
                "snapshot tip_height {} > target tip {}",
                state.tip_height, tip
            ));
        }
        if state.tip_height > 0 && !state.tip_hash.is_empty() {
            let live_hash = client.get_block_hash(state.tip_height)?;
            if live_hash != state.tip_hash {
                return Err(format!(
                    "snapshot tip_hash mismatch at height {} (reorg or wrong chain): snapshot={} live={}",
                    state.tip_height, state.tip_hash, live_hash
                ));
            }
        }
        ReorgSafeIndexer::from_state(state, 64)
    } else {
        ReorgSafeIndexer::new(network, 64)
    };

    let start_height = if load_snapshot.is_some() {
        let expected_next = indexer
            .state
            .tip_height
            .checked_add(1)
            .ok_or("snapshot tip_height overflow")?;
        if let Some(h) = from_height {
            if h != expected_next {
                return Err(format!(
                    "--from-height {} conflicts with loaded snapshot tip_height {} (expected {})",
                    h, indexer.state.tip_height, expected_next
                ));
            }
        }
        expected_next
    } else {
        let h = from_height.unwrap_or(1);
        if h > tip {
            return Err(format!("from-height {} > tip {}", h, tip));
        }
        if h > 1 {
            indexer.state.pq_recovery.min_indexed_height = h;
            indexer.state.voting.min_indexed_height = h;
            indexer.state.query_indexed_from_height = h;
        }
        h
    };

    if start_height <= tip {
        for h in start_height..=tip {
            let hash = client.get_block_hash(h)?;
            let (_prev, block_time, txs) = client.fetch_block_omni_txs_with_meta(&hash, network, h)?;
            indexer.connect_block_with_time(h, hash, block_time, &txs);
        }
    }

    if let Some(ref path) = save_snapshot {
        save_snapshot_atomic(&indexer.state, path)?;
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
            let raw_bal = indexer.state.balance_of(&addr, pid);
            let expected_bal = indexer.state.format_balance(pid, raw_bal);
            let expected_res = indexer
                .state
                .format_balance(pid, indexer.state.reserved_of(&addr, pid));
            let expected_frz = indexer.state.format_balance(
                pid,
                if indexer.state.is_frozen(&addr, pid) {
                    raw_bal
                } else {
                    0
                },
            );
            let (node_bal, node_res, node_frz) = client.omni_get_balance_full(&addr, pid)?;
            if node_bal != expected_bal || node_res != expected_res || node_frz != expected_frz {
                return Err(format!(
                    "parity mismatch for {} on #{}: indexer=({},{},{}) vs omnicored=({},{},{})",
                    addr, pid, expected_bal, expected_res, expected_frz, node_bal, node_res, node_frz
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

fn cmd_serve(args: &[String]) -> Result<(), String> {
    let mut listen: SocketAddr = "127.0.0.1:8338".parse().unwrap();
    let mut rpc_addr: Option<SocketAddr> = None;
    let mut rpc_user: Option<String> = None;
    let mut rpc_pass: Option<String> = None;
    let mut network = Network::Regtest;
    let mut load_snapshot: Option<String> = None;
    let mut save_snapshot: Option<String> = None;
    let mut poll_ms: u64 = 1000;
    let mut serve_user: Option<String> = None;
    let mut serve_pass: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--listen" => {
                i += 1;
                listen = args
                    .get(i)
                    .ok_or("missing --listen")?
                    .parse()
                    .map_err(|_| "invalid --listen SocketAddr")?;
            }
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
            "--load-snapshot" => {
                i += 1;
                load_snapshot = Some(args.get(i).ok_or("missing --load-snapshot")?.clone());
            }
            "--save-snapshot" => {
                i += 1;
                save_snapshot = Some(args.get(i).ok_or("missing --save-snapshot")?.clone());
            }
            "--poll-ms" => {
                i += 1;
                poll_ms = args
                    .get(i)
                    .ok_or("missing --poll-ms")?
                    .parse::<u64>()
                    .map_err(|_| "invalid --poll-ms")?
                    .max(100);
            }
            "--serve-user" => {
                i += 1;
                serve_user = Some(args.get(i).ok_or("missing --serve-user")?.clone());
            }
            "--serve-pass" => {
                i += 1;
                serve_pass = Some(args.get(i).ok_or("missing --serve-pass")?.clone());
            }
            other => return Err(format!("unknown flag '{}'", other)),
        }
        i += 1;
    }

    let client = BitcoinRpcClient::new(
        rpc_addr.ok_or("--rpc is required")?,
        &rpc_user.ok_or("--rpc-user is required")?,
        &rpc_pass.ok_or("--rpc-pass is required")?,
    );
    let cfg = ServerConfig::new(
        listen,
        serve_user.as_deref(),
        serve_pass.as_deref(),
        Some(client.clone()),
    )?;
    let live_tip = client.get_block_count()?;

    let indexer = if let Some(ref path) = load_snapshot {
        let raw = std::fs::read(path)
            .map_err(|e| format!("failed to read snapshot '{}': {}", path, e))?;
        let state = mastercoin_indexer::OmniState::from_snapshot_bytes(&raw)?;
        if state.network != network {
            return Err(format!(
                "snapshot network {:?} does not match --network {:?}",
                state.network, network
            ));
        }
        if state.tip_height > live_tip {
            return Err(format!(
                "snapshot tip_height {} > live tip {}",
                state.tip_height, live_tip
            ));
        }
        if state.tip_height > 0 && !state.tip_hash.is_empty() {
            let live_hash = client.get_block_hash(state.tip_height)?;
            if live_hash != state.tip_hash {
                return Err(format!(
                    "snapshot tip_hash mismatch at height {} (reorg or wrong chain)",
                    state.tip_height
                ));
            }
        }
        ReorgSafeIndexer::from_state(state, 64)
    } else {
        ReorgSafeIndexer::new(network, 64)
    };

    let shared = Arc::new(RwLock::new(indexer));
    sync_indexer_once(&shared, &client)?;
    if let Some(ref path) = save_snapshot {
        let guard = shared.read().map_err(|_| "indexer lock poisoned")?;
        save_snapshot_atomic(&guard.state, path)?;
    }

    let listener = TcpListener::bind(listen)
        .map_err(|e| format!("failed to bind {}: {}", listen, e))?;
    let shutdown = Arc::new(AtomicBool::new(false));

    // Spawn background reorg-safe block poller
    let poll_shared = Arc::clone(&shared);
    let poll_client = client.clone();
    let poll_shutdown = Arc::clone(&shutdown);
    let poll_save = save_snapshot.clone();
    std::thread::spawn(move || {
        while !poll_shutdown.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(poll_ms));
            if poll_shutdown.load(Ordering::Relaxed) {
                break;
            }
            match sync_indexer_once(&poll_shared, &poll_client) {
                Ok(n) if n > 0 => {
                    if let Some(ref path) = poll_save {
                        if let Ok(guard) = poll_shared.read() {
                            if let Err(e) = save_snapshot_atomic(&guard.state, path) {
                                eprintln!("warning: snapshot save failed: {}", e);
                            }
                        }
                    }
                }
                Ok(_) => {}
                Err(e) => eprintln!("warning: poll sync error: {}", e),
            }
        }
    });

    {
        let guard = shared.read().map_err(|_| "indexer lock poisoned")?;
        eprintln!(
            "mastercoin-indexer serving JSON-RPC on http://{} (tip={}, properties={}, state_hash={})",
            listen,
            guard.state.tip_height,
            guard.state.properties.len(),
            guard.state.state_hash_hex()
        );
    }

    let res = run_http_server(listener, shared, cfg, Arc::clone(&shutdown));
    shutdown.store(true, Ordering::Relaxed);
    res
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        usage();
        return ExitCode::FAILURE;
    }
    let res = match args[1].as_str() {
        "sync" => cmd_sync(&args[2..]),
        "serve" => cmd_serve(&args[2..]),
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
