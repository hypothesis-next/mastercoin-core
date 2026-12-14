//! Stdio CLI entrypoint for `mastercoin-mcp` (Model Context Protocol server).

use std::io::{self, BufRead, Write};
use std::net::SocketAddr;
use std::path::PathBuf;

use mastercoin_mcp::{handle_mcp_line, McpConfig};

fn usage() {
    eprintln!(
        "mastercoin-mcp — zero-dependency Model Context Protocol (MCP) stdio server for Mastercoin Core\n\
         \n\
         Usage:\n\
           mastercoin-mcp [OPTIONS]\n\
         \n\
         Options:\n\
           --network <signet|regtest|mainnet>  Active network (default: signet)\n\
           --allow-mainnet                     Explicitly allow mutating QSB/shielded spends on mainnet (default: off)\n\
           --rpc-addr <127.0.0.1:port>         Local omnicored or mastercoin-proxy RPC (default: 127.0.0.1:38332)\n\
           --rpc-wallet <name>                 Optional Bitcoin/Omni Core wallet name\n\
           --rpc-user <user>                   Optional RPC username (or env MASTERCOIN_RPC_USER)\n\
           --rpc-pass <pass>                   Optional RPC password (or env MASTERCOIN_RPC_PASS)\n\
           --proxy-key <key>                   Optional X-API-Key for mastercoin-proxy (or env MASTERCOIN_PROXY_KEY)\n\
           --shielded-addr <127.0.0.1:port>    Local mastercoin-shielded-wallet (default: 127.0.0.1:18710)\n\
           --shielded-token <64hex>            Bearer token for shielded wallet (or env MASTERCOIN_SHIELDED_TOKEN)\n\
           --shielded-pad-ms <ms>              Min response duration for shielded_get_wallet (0 disables all shielded pads; default: 50)\n\
           --shielded-sync-pad-ms <ms>         Min response duration for shielded_sync_pool (default: 100)\n\
           --shielded-send-pad-ms <ms>         Min response duration for confirmed shielded_send_private (default: 1200)\n\
           --shielded-tick-ms <ms>             Optional fixed-tick release grid for shielded relay calls (default: 0)\n\
           --sponsor-addr <127.0.0.1:port>     Local mastercoin-sponsor relay (default: 127.0.0.1:8090)\n\
           --wot-store <path>                  Optional local Private WOT store JSON (or env MASTERCOIN_WOT_STORE)\n\
           --wot-mirrors <m1,m2,...>           Optional comma-separated WOT mirrors (or env MASTERCOIN_WOT_MIRRORS)\n\
           --socks5 <127.0.0.1:port>           Optional loopback Tor SOCKS5 proxy for .onion mirrors (or env MASTERCOIN_SOCKS5)\n\
           --approval-audit-log <path>         Optional append-only JSONL approval audit log (or env MASTERCOIN_APPROVAL_AUDIT_LOG)\n\
           --actor-id <id>                     Actor principal ID for approval audit snapshots (default: local-mcp-operator)\n\
           --actor-role <role>                 Actor role for approval audit snapshots (repeatable or CSV, max 16; default: operator)\n\
           -h, --help                          Show this help message"
    );
}

fn parse_csv_list(csv: &str, flag_name: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for part in csv.split(',') {
        let t = part.trim();
        if t.is_empty() {
            return Err(format!("empty entry in {} list", flag_name));
        }
        out.push(t.to_string());
    }
    Ok(out)
}

fn parse_csv_mirrors(csv: &str) -> Result<Vec<String>, String> {
    parse_csv_list(csv, "--wot-mirrors")
}

fn apply_cli_args<I>(cfg: &mut McpConfig, mut args: I) -> Result<bool, String>
where
    I: Iterator<Item = String>,
{
    let mut custom_roles_started = false;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(true),
            "--allow-mainnet" => cfg.allow_mainnet = true,
            "--network" => {
                cfg.network = args
                    .next()
                    .ok_or_else(|| "missing value for --network".to_string())?;
            }
            "--rpc-addr" => {
                let v = args
                    .next()
                    .ok_or_else(|| "missing value for --rpc-addr".to_string())?;
                cfg.rpc_addr = v
                    .parse::<SocketAddr>()
                    .map_err(|e| format!("invalid --rpc-addr '{}': {}", v, e))?;
            }
            "--rpc-wallet" => {
                cfg.rpc_wallet = Some(
                    args.next()
                        .ok_or_else(|| "missing value for --rpc-wallet".to_string())?,
                );
            }
            "--rpc-user" => {
                cfg.rpc_user = Some(
                    args.next()
                        .ok_or_else(|| "missing value for --rpc-user".to_string())?,
                );
            }
            "--rpc-pass" => {
                cfg.rpc_pass = Some(
                    args.next()
                        .ok_or_else(|| "missing value for --rpc-pass".to_string())?,
                );
            }
            "--proxy-key" => {
                cfg.proxy_api_key = Some(
                    args.next()
                        .ok_or_else(|| "missing value for --proxy-key".to_string())?,
                );
            }
            "--shielded-addr" => {
                let v = args
                    .next()
                    .ok_or_else(|| "missing value for --shielded-addr".to_string())?;
                cfg.shielded_addr = v
                    .parse::<SocketAddr>()
                    .map_err(|e| format!("invalid --shielded-addr '{}': {}", v, e))?;
            }
            "--shielded-token" => {
                cfg.shielded_token_hex = Some(
                    args.next()
                        .ok_or_else(|| "missing value for --shielded-token".to_string())?,
                );
            }
            "--shielded-pad-ms" => {
                let v = args
                    .next()
                    .ok_or_else(|| "missing value for --shielded-pad-ms".to_string())?;
                let ms = v
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --shielded-pad-ms '{}'", v))?;
                cfg.shielded_pad_ms = ms;
                if ms == 0 {
                    cfg.shielded_sync_pad_ms = 0;
                    cfg.shielded_send_pad_ms = 0;
                }
            }
            "--shielded-sync-pad-ms" => {
                let v = args
                    .next()
                    .ok_or_else(|| "missing value for --shielded-sync-pad-ms".to_string())?;
                cfg.shielded_sync_pad_ms = v
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --shielded-sync-pad-ms '{}'", v))?;
            }
            "--shielded-send-pad-ms" => {
                let v = args
                    .next()
                    .ok_or_else(|| "missing value for --shielded-send-pad-ms".to_string())?;
                cfg.shielded_send_pad_ms = v
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --shielded-send-pad-ms '{}'", v))?;
            }
            "--shielded-tick-ms" => {
                let v = args
                    .next()
                    .ok_or_else(|| "missing value for --shielded-tick-ms".to_string())?;
                cfg.shielded_tick_ms = v
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --shielded-tick-ms '{}'", v))?;
            }
            "--sponsor-addr" => {
                let v = args
                    .next()
                    .ok_or_else(|| "missing value for --sponsor-addr".to_string())?;
                cfg.sponsor_addr = v
                    .parse::<SocketAddr>()
                    .map_err(|e| format!("invalid --sponsor-addr '{}': {}", v, e))?;
            }
            "--wot-store" => {
                let v = args
                    .next()
                    .ok_or_else(|| "missing value for --wot-store".to_string())?;
                let trimmed = v.trim();
                if trimmed.is_empty() {
                    return Err("--wot-store path cannot be empty".to_string());
                }
                cfg.wot_store = Some(PathBuf::from(trimmed));
            }
            "--wot-mirrors" => {
                let v = args
                    .next()
                    .ok_or_else(|| "missing value for --wot-mirrors".to_string())?;
                cfg.wot_mirrors = parse_csv_mirrors(&v)
                    .map_err(|e| format!("invalid --wot-mirrors: {}", e))?;
            }
            "--socks5" => {
                let v = args
                    .next()
                    .ok_or_else(|| "missing value for --socks5".to_string())?;
                let trimmed = v.trim();
                cfg.socks5_proxy = Some(
                    trimmed
                        .parse::<SocketAddr>()
                        .map_err(|e| format!("invalid --socks5 '{}': {}", trimmed, e))?,
                );
            }
            "--approval-audit-log" => {
                let v = args
                    .next()
                    .ok_or_else(|| "missing value for --approval-audit-log".to_string())?;
                let trimmed = v.trim();
                if trimmed.is_empty() {
                    return Err("--approval-audit-log path cannot be empty".to_string());
                }
                cfg.approval_audit_log = Some(PathBuf::from(trimmed));
            }
            "--actor-id" => {
                let v = args
                    .next()
                    .ok_or_else(|| "missing value for --actor-id".to_string())?;
                let trimmed = v.trim();
                if trimmed.is_empty() {
                    return Err("--actor-id cannot be empty".to_string());
                }
                cfg.actor_id = trimmed.to_string();
            }
            "--actor-role" => {
                let v = args
                    .next()
                    .ok_or_else(|| "missing value for --actor-role".to_string())?;
                let parsed_roles = parse_csv_list(&v, "--actor-role")
                    .map_err(|e| format!("invalid --actor-role: {}", e))?;
                if !custom_roles_started {
                    cfg.actor_roles.clear();
                    custom_roles_started = true;
                }
                cfg.actor_roles.extend(parsed_roles);
            }
            other => {
                return Err(format!("unknown option: {}", other));
            }
        }
    }
    Ok(false)
}

fn main() {
    let mut cfg = McpConfig::default();
    cfg.rpc_user = std::env::var("MASTERCOIN_RPC_USER").ok();
    cfg.rpc_pass = std::env::var("MASTERCOIN_RPC_PASS").ok();
    cfg.proxy_api_key = std::env::var("MASTERCOIN_PROXY_KEY").ok();
    cfg.shielded_token_hex = std::env::var("MASTERCOIN_SHIELDED_TOKEN").ok();
    if let Ok(raw_pad) = std::env::var("MASTERCOIN_SHIELDED_PAD_MS") {
        let t = raw_pad.trim();
        if !t.is_empty() {
            let ms = t.parse::<u64>().unwrap_or_else(|_| {
                eprintln!("invalid MASTERCOIN_SHIELDED_PAD_MS '{}'", t);
                std::process::exit(2);
            });
            cfg.shielded_pad_ms = ms;
            if ms == 0 {
                cfg.shielded_sync_pad_ms = 0;
                cfg.shielded_send_pad_ms = 0;
            }
        }
    }
    if let Ok(raw_sync_pad) = std::env::var("MASTERCOIN_SHIELDED_SYNC_PAD_MS") {
        let t = raw_sync_pad.trim();
        if !t.is_empty() {
            cfg.shielded_sync_pad_ms = t.parse::<u64>().unwrap_or_else(|_| {
                eprintln!("invalid MASTERCOIN_SHIELDED_SYNC_PAD_MS '{}'", t);
                std::process::exit(2);
            });
        }
    }
    if let Ok(raw_send_pad) = std::env::var("MASTERCOIN_SHIELDED_SEND_PAD_MS") {
        let t = raw_send_pad.trim();
        if !t.is_empty() {
            cfg.shielded_send_pad_ms = t.parse::<u64>().unwrap_or_else(|_| {
                eprintln!("invalid MASTERCOIN_SHIELDED_SEND_PAD_MS '{}'", t);
                std::process::exit(2);
            });
        }
    }
    if let Ok(raw_tick) = std::env::var("MASTERCOIN_SHIELDED_TICK_MS") {
        let t = raw_tick.trim();
        if !t.is_empty() {
            cfg.shielded_tick_ms = t.parse::<u64>().unwrap_or_else(|_| {
                eprintln!("invalid MASTERCOIN_SHIELDED_TICK_MS '{}'", t);
                std::process::exit(2);
            });
        }
    }
    cfg.wot_store = std::env::var("MASTERCOIN_WOT_STORE")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);
    if let Ok(raw_socks) = std::env::var("MASTERCOIN_SOCKS5") {
        let t = raw_socks.trim();
        if !t.is_empty() {
            cfg.socks5_proxy = Some(t.parse::<SocketAddr>().unwrap_or_else(|e| {
                eprintln!("invalid MASTERCOIN_SOCKS5 '{}': {}", t, e);
                std::process::exit(2);
            }));
        }
    }
    if let Ok(raw_mirrors) = std::env::var("MASTERCOIN_WOT_MIRRORS") {
        let t = raw_mirrors.trim();
        if !t.is_empty() {
            cfg.wot_mirrors = parse_csv_mirrors(t).unwrap_or_else(|e| {
                eprintln!("invalid MASTERCOIN_WOT_MIRRORS: {}", e);
                std::process::exit(2);
            });
        }
    }
    cfg.approval_audit_log = std::env::var("MASTERCOIN_APPROVAL_AUDIT_LOG")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    if let Ok(raw_actor) = std::env::var("MASTERCOIN_ACTOR_ID") {
        let t = raw_actor.trim();
        if !t.is_empty() {
            cfg.actor_id = t.to_string();
        }
    }
    if let Ok(raw_roles) = std::env::var("MASTERCOIN_ACTOR_ROLES") {
        let t = raw_roles.trim();
        if !t.is_empty() {
            cfg.actor_roles = parse_csv_list(t, "MASTERCOIN_ACTOR_ROLES").unwrap_or_else(|e| {
                eprintln!("invalid MASTERCOIN_ACTOR_ROLES: {}", e);
                std::process::exit(2);
            });
        }
    }

    match apply_cli_args(&mut cfg, std::env::args().skip(1)) {
        Ok(true) => {
            usage();
            return;
        }
        Ok(false) => {}
        Err(e) => {
            eprintln!("{}", e);
            if e.starts_with("unknown option:") {
                usage();
            }
            std::process::exit(2);
        }
    }

    if let Err(e) = cfg.validate() {
        eprintln!("mastercoin-mcp error: {}", e);
        std::process::exit(1);
    }

    let stdin = io::stdin();
    let mut stdout = io::stdout();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(resp) = handle_mcp_line(trimmed, &cfg) {
            if writeln!(stdout, "{}", resp).is_err() || stdout.flush().is_err() {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_wires_approval_audit_log_actor_id_and_roles() {
        let mut cfg = McpConfig::default();
        let raw = [
            "--approval-audit-log",
            "/tmp/mcp-audit.jsonl",
            "--actor-id",
            "steward-cli-1",
            "--actor-role",
            "steward",
            "--actor-role",
            "operator,auditor",
        ]
        .into_iter()
        .map(String::from);

        let help = apply_cli_args(&mut cfg, raw).unwrap();
        assert!(!help);
        assert_eq!(cfg.approval_audit_log, Some(PathBuf::from("/tmp/mcp-audit.jsonl")));
        assert_eq!(cfg.actor_id, "steward-cli-1");
        assert_eq!(cfg.actor_roles, vec!["steward", "operator", "auditor"]);
        assert!(cfg.validate().is_ok());

        // Reject empty --actor-role / --actor-id / --approval-audit-log
        for bad in [
            vec!["--actor-role", ""],
            vec!["--actor-id", "  "],
            vec!["--approval-audit-log", ""],
        ] {
            let mut c = McpConfig::default();
            assert!(apply_cli_args(&mut c, bad.into_iter().map(String::from)).is_err());
        }

        // Reject > 16 --actor-role entries at validate()
        let mut many_cfg = McpConfig::default();
        let mut many_args = Vec::new();
        for i in 0..17 {
            many_args.push("--actor-role".to_string());
            many_args.push(format!("r{}", i));
        }
        apply_cli_args(&mut many_cfg, many_args.into_iter()).unwrap();
        assert!(many_cfg.validate().is_err());
    }

    #[test]
    fn cli_wires_shielded_timing_flags() {
        let mut cfg = McpConfig::default();
        let raw = [
            "--shielded-pad-ms",
            "75",
            "--shielded-sync-pad-ms",
            "150",
            "--shielded-send-pad-ms",
            "1500",
            "--shielded-tick-ms",
            "25",
        ]
        .into_iter()
        .map(String::from);
        assert!(!apply_cli_args(&mut cfg, raw).unwrap());
        assert_eq!(cfg.shielded_pad_ms, 75);
        assert_eq!(cfg.shielded_sync_pad_ms, 150);
        assert_eq!(cfg.shielded_send_pad_ms, 1500);
        assert_eq!(cfg.shielded_tick_ms, 25);

        // --shielded-pad-ms 0 disables all shielded pads cleanly
        let mut off = McpConfig::default();
        let raw_off = ["--shielded-pad-ms", "0"].into_iter().map(String::from);
        assert!(!apply_cli_args(&mut off, raw_off).unwrap());
        assert_eq!(off.shielded_pad_ms, 0);
        assert_eq!(off.shielded_sync_pad_ms, 0);
        assert_eq!(off.shielded_send_pad_ms, 0);

        // Reject invalid numeric values
        for bad in [
            vec!["--shielded-pad-ms", "abc"],
            vec!["--shielded-sync-pad-ms", "-5"],
            vec!["--shielded-send-pad-ms", "nope"],
            vec!["--shielded-tick-ms", "xyz"],
        ] {
            let mut c = McpConfig::default();
            assert!(apply_cli_args(&mut c, bad.into_iter().map(String::from)).is_err());
        }
    }
}
