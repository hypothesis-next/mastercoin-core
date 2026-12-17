//! `mastercoin-shielded-bridge` — Zero-dependency Rust L1 Bridge Watcher Daemon
//! connecting `mastercoind`/`omnicored` L1 (native BTC/sBTC `asset_id=0` + Omni Type-0 SimpleSend
//! + `MSC1` checkpoints) to `ShieldedPoolServer`.

use std::env;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use mastercoin_shielded::l1_bridge::{L1BridgeWatcher, OmniRpcClient};
use mastercoin_shielded::timing::{
    next_grid_tick, sleep_until_deadline, BridgeTimingPolicy, DEFAULT_BRIDGE_CLI_SCAN_PAD_MS,
};
use mastercoin_shielded::wallet_daemon::HybridShieldedAddress;

fn usage() -> &'static str {
    "mastercoin-shielded-bridge — Rust L1 Bridge Watcher (mastercoind <-> ShieldedPoolServer)\n\n\
USAGE:\n\
  mastercoin-shielded-bridge status --omni-rpc <host:port> [--auth <user:pass>] [--socks5 <host:port>]\n\
  mastercoin-shielded-bridge watch  --omni-rpc <host:port> --pool <host:port> --pool-admin-token <64hex>\n\
                                    --peg-address <l1_addr> [--state-file <path>] [--assets 0,1,31]\n\
                                    [--min-conf 1] [--start-height <H>] [--poll-secs 10] [--once]\n\
                                    [--scan-pad-ms <MS>] [--pegout-pace-ms <MS>] [--tick-ms <MS>]\n\
                                    [--btc-deposit <l1_addr>=<msc1...>]...\n\
                                    [--omni-intent <sender_l1_addr>=<msc1...>]...\n\
                                    [--auth <user:pass>] [--socks5 <host:port>]\n\
  mastercoin-shielded-bridge clear-shortfall --state-file <path> --asset <id>[,<id>...]\n\
  mastercoin-shielded-bridge --help\n\n\
NOTES:\n\
  - Asset ID 0 is native Bitcoin / Signet sBTC (works with QSB Config A spends & pruned nodes).\n\
  - Use --state-file <path> for crash-proof restarts (atomic fsync + SHA-256 integrity check).\n\
  - RPC auth may also be supplied via MASTERCOIN_RPC_AUTH=\"user:pass\" env var.\n\
  - After a reserve shortfall (e.g. a reorg orphaned a deposit that was already paid\n\
    out) peg-outs for that property stay halted, even after new deposits. Once an\n\
    operator has reconciled the reserve on-chain, clear the halt with:\n\
      mastercoin-shielded-bridge clear-shortfall --state-file <path> --asset <id>\n\
    This edits no JSON by hand: it loads the state file, clears the halt, and saves\n\
    it back with a valid integrity checksum (run it while `watch` is stopped).\n"
}

fn flag_val(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn flag_vals(args: &[String], name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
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

fn parse_intent_pair(spec: &str, flag_name: &str) -> Result<(String, HybridShieldedAddress), String> {
    let Some((l1_addr, msc1)) = spec.split_once('=') else {
        return Err(format!(
            "invalid {flag_name} '{spec}': expected '<l1_address>=<msc1...>'"
        ));
    };
    let l1_addr = l1_addr.trim();
    let msc1 = msc1.trim();
    if l1_addr.is_empty() {
        return Err(format!("empty L1 address in {flag_name}"));
    }
    let shielded = HybridShieldedAddress::decode_unified(msc1)
        .map_err(|e| format!("invalid msc1... address in {flag_name}: {e}"))?;
    Ok((l1_addr.to_string(), shielded))
}

fn build_rpc_client(args: &[String], ep: String) -> OmniRpcClient {
    let mut client = OmniRpcClient::new(ep);
    let auth = flag_val(args, "--auth").or_else(|| env::var("MASTERCOIN_RPC_AUTH").ok());
    if let Some(auth) = auth {
        if let Some((u, p)) = auth.split_once(':') {
            client = client.with_basic_auth(u, p);
        }
    }
    if let Some(proxy) = flag_val(args, "--socks5") {
        client = client.with_socks5_proxy(proxy);
    }
    client
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() <= 1 || args.iter().any(|a| a == "-h" || a == "--help") {
        print!("{}", usage());
        return ExitCode::SUCCESS;
    }

    match args[1].as_str() {
        "clear-shortfall" => {
            // Operator command: clear the sticky post-shortfall peg-out halt for
            // one or more properties in an existing bridge state file. Loads the
            // file through the normal integrity-checked path and saves it back,
            // so the SHA-256 checksum stays valid (no hand-edited JSON).
            let Some(state_path) = flag_val(&args, "--state-file") else {
                eprintln!("error: missing --state-file <path>");
                return ExitCode::FAILURE;
            };
            if !std::path::Path::new(&state_path).is_file() {
                eprintln!("error: state file '{state_path}' does not exist");
                return ExitCode::FAILURE;
            }
            let mut assets: Vec<u32> = Vec::new();
            for raw in flag_vals(&args, "--asset") {
                for part in raw.split(',') {
                    match part.trim().parse::<u32>() {
                        Ok(id) => assets.push(id),
                        Err(_) => {
                            eprintln!("error: invalid asset id '{part}' in --asset");
                            return ExitCode::FAILURE;
                        }
                    }
                }
            }
            if assets.is_empty() {
                eprintln!("error: missing --asset <id>[,<id>...]");
                return ExitCode::FAILURE;
            }
            let watcher = L1BridgeWatcher::new(
                OmniRpcClient::new("127.0.0.1:1"),
                "127.0.0.1:1",
                "00",
                "unused",
                &[0, 1, 31],
                1,
            );
            let mut watcher = match watcher.with_state_file(state_path) {
                Ok(w) => w,
                Err(e) => {
                    eprintln!("error loading bridge state file: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let mut cleared: Vec<u32> = Vec::new();
            for asset in assets {
                match watcher.clear_shortfall_halt(asset) {
                    Ok(true) => cleared.push(asset),
                    Ok(false) => {}
                    Err(e) => {
                        eprintln!("error clearing shortfall halt for asset {asset}: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            }
            let cleared_json = cleared
                .iter()
                .map(|a| a.to_string())
                .collect::<Vec<_>>()
                .join(",");
            let halted_json = watcher
                .pegouts_halted
                .iter()
                .map(|a| a.to_string())
                .collect::<Vec<_>>()
                .join(",");
            println!("{{\"ok\":true,\"cleared\":[{cleared_json}],\"still_halted\":[{halted_json}]}}");
            ExitCode::SUCCESS
        }
        "status" => {
            let Some(ep) = flag_val(&args, "--omni-rpc") else {
                eprintln!("error: missing --omni-rpc <host:port>");
                return ExitCode::FAILURE;
            };
            let client = build_rpc_client(&args, ep);
            match client.get_block_count() {
                Ok(h) => {
                    println!("{{\"omni_l1_height\": {h}}}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "watch" => {
            let Some(ep) = flag_val(&args, "--omni-rpc") else {
                eprintln!("error: missing --omni-rpc <host:port>");
                return ExitCode::FAILURE;
            };
            let Some(pool) = flag_val(&args, "--pool") else {
                eprintln!("error: missing --pool <host:port>");
                return ExitCode::FAILURE;
            };
            let Some(pool_tok) = flag_val(&args, "--pool-admin-token")
                .or_else(|| env::var("MASTERCOIN_POOL_ADMIN_TOKEN").ok())
            else {
                eprintln!("error: missing --pool-admin-token <64hex>");
                return ExitCode::FAILURE;
            };
            let Some(peg_addr) = flag_val(&args, "--peg-address") else {
                eprintln!("error: missing --peg-address <l1_addr>");
                return ExitCode::FAILURE;
            };
            let assets: Vec<u32> = match flag_val(&args, "--assets") {
                Some(raw) => {
                    let mut v = Vec::new();
                    for part in raw.split(',') {
                        match part.trim().parse::<u32>() {
                            Ok(id) => v.push(id),
                            Err(_) => {
                                eprintln!("error: invalid asset id '{part}' in --assets");
                                return ExitCode::FAILURE;
                            }
                        }
                    }
                    if v.is_empty() {
                        eprintln!("error: --assets must not be empty");
                        return ExitCode::FAILURE;
                    }
                    v
                }
                None => vec![0, 1, 31],
            };
            let min_conf: u64 = match flag_val(&args, "--min-conf") {
                Some(s) => match s.parse::<u64>() {
                    Ok(v) if v >= 1 => v,
                    _ => {
                        eprintln!("error: --min-conf must be an integer >= 1");
                        return ExitCode::FAILURE;
                    }
                },
                None => 1,
            };
            let poll_secs: u64 = match flag_val(&args, "--poll-secs") {
                Some(s) => match s.parse::<u64>() {
                    Ok(v) if v >= 1 => v,
                    _ => {
                        eprintln!("error: --poll-secs must be an integer >= 1");
                        return ExitCode::FAILURE;
                    }
                },
                None => 10,
            };
            let scan_pad_ms: u64 = match flag_val(&args, "--scan-pad-ms") {
                Some(s) => match s.parse::<u64>() {
                    Ok(v) => v,
                    Err(_) => {
                        eprintln!("error: invalid --scan-pad-ms integer '{s}'");
                        return ExitCode::FAILURE;
                    }
                },
                None => DEFAULT_BRIDGE_CLI_SCAN_PAD_MS,
            };
            let pegout_pace_ms: u64 = match flag_val(&args, "--pegout-pace-ms") {
                Some(s) => match s.parse::<u64>() {
                    Ok(v) => v,
                    Err(_) => {
                        eprintln!("error: invalid --pegout-pace-ms integer '{s}'");
                        return ExitCode::FAILURE;
                    }
                },
                None => 0,
            };
            let tick_ms: u64 = match flag_val(&args, "--tick-ms") {
                Some(s) => match s.parse::<u64>() {
                    Ok(v) => v,
                    Err(_) => {
                        eprintln!("error: invalid --tick-ms integer '{s}'");
                        return ExitCode::FAILURE;
                    }
                },
                None => 0,
            };
            let once = args.iter().any(|a| a == "--once");

            let client = build_rpc_client(&args, ep);
            let start_height = match flag_val(&args, "--start-height") {
                Some(s) => match s.parse::<u64>() {
                    Ok(h) => h,
                    Err(_) => {
                        eprintln!("error: invalid --start-height '{s}'");
                        return ExitCode::FAILURE;
                    }
                },
                None => match client.get_block_count() {
                    Ok(tip) => tip,
                    Err(e) => {
                        eprintln!("error fetching tip height: {e}");
                        return ExitCode::FAILURE;
                    }
                },
            };

            let mut watcher =
                L1BridgeWatcher::new(client, pool, pool_tok, peg_addr, &assets, min_conf)
                    .with_timing_policy(BridgeTimingPolicy {
                        scan_pad_ms,
                        pegout_pace_ms,
                        tick_ms,
                    });

            if let Some(state_path) = flag_val(&args, "--state-file") {
                watcher = match watcher.with_state_file(state_path) {
                    Ok(w) => w,
                    Err(e) => {
                        eprintln!("error loading bridge state file: {e}");
                        return ExitCode::FAILURE;
                    }
                };
            }

            for spec in flag_vals(&args, "--btc-deposit") {
                match parse_intent_pair(&spec, "--btc-deposit") {
                    Ok((addr, dest)) => watcher.register_btc_deposit_address(addr, dest),
                    Err(e) => {
                        eprintln!("error: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            }
            for spec in flag_vals(&args, "--omni-intent") {
                match parse_intent_pair(&spec, "--omni-intent") {
                    Ok((addr, dest)) => watcher.register_pegin_intent(addr, dest),
                    Err(e) => {
                        eprintln!("error: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            }

            // Fixed monotonic poll-tick schedule prevents deposit-mint processing duration
            // from drifting the phase of subsequent L1 RPC polls.
            let poll_origin = Instant::now();
            let poll_interval = Duration::from_secs(poll_secs);
            loop {
                match watcher.scan_and_mint_pegins(start_height) {
                    Ok((minted, reorged)) => {
                        println!(
                            "{{\"ok\":true,\"scanned_height\":{},\"minted\":{},\"reorg_detected\":{},\"minted_total\":{}}}",
                            watcher.last_scanned_height.unwrap_or(start_height),
                            minted,
                            reorged,
                            watcher.minted_txids.len()
                        );
                    }
                    Err(e) => {
                        eprintln!("bridge scan error: {e}");
                        if once {
                            return ExitCode::FAILURE;
                        }
                    }
                }
                if once {
                    return ExitCode::SUCCESS;
                }
                let next_poll_tick = next_grid_tick(poll_origin, poll_interval, Instant::now());
                sleep_until_deadline(next_poll_tick);
            }
        }
        other => {
            eprintln!("error: unknown subcommand '{other}'. Run with --help.");
            ExitCode::FAILURE
        }
    }
}
