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
           --allow-mainnet                     Explicitly allow QSB funding on mainnet (default: off)\n\
           --rpc-addr <127.0.0.1:port>         Local omnicored or mastercoin-proxy RPC (default: 127.0.0.1:38332)\n\
           --rpc-wallet <name>                 Optional Bitcoin/Omni Core wallet name\n\
           --rpc-user <user>                   Optional RPC username (or env MASTERCOIN_RPC_USER)\n\
           --rpc-pass <pass>                   Optional RPC password (or env MASTERCOIN_RPC_PASS)\n\
           --proxy-key <key>                   Optional X-API-Key for mastercoin-proxy (or env MASTERCOIN_PROXY_KEY)\n\
           --shielded-addr <127.0.0.1:port>    Local mastercoin-shielded-wallet (default: 127.0.0.1:18710)\n\
           --shielded-token <64hex>            Bearer token for shielded wallet (or env MASTERCOIN_SHIELDED_TOKEN)\n\
           --sponsor-addr <127.0.0.1:port>     Local mastercoin-sponsor relay (default: 127.0.0.1:8090)\n\
           --wot-store <path>                  Optional local Private WOT store JSON (or env MASTERCOIN_WOT_STORE)\n\
           --wot-mirrors <m1,m2,...>           Optional comma-separated WOT mirrors (or env MASTERCOIN_WOT_MIRRORS)\n\
           --socks5 <127.0.0.1:port>           Optional loopback Tor SOCKS5 proxy for .onion mirrors (or env MASTERCOIN_SOCKS5)\n\
           -h, --help                          Show this help message"
    );
}

fn parse_csv_mirrors(csv: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for part in csv.split(',') {
        let t = part.trim();
        if t.is_empty() {
            return Err("empty entry in --wot-mirrors list".to_string());
        }
        out.push(t.to_string());
    }
    Ok(out)
}

fn main() {
    let mut cfg = McpConfig::default();
    cfg.rpc_user = std::env::var("MASTERCOIN_RPC_USER").ok();
    cfg.rpc_pass = std::env::var("MASTERCOIN_RPC_PASS").ok();
    cfg.proxy_api_key = std::env::var("MASTERCOIN_PROXY_KEY").ok();
    cfg.shielded_token_hex = std::env::var("MASTERCOIN_SHIELDED_TOKEN").ok();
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

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                usage();
                return;
            }
            "--allow-mainnet" => cfg.allow_mainnet = true,
            "--network" => {
                cfg.network = args.next().unwrap_or_else(|| {
                    eprintln!("missing value for --network");
                    std::process::exit(2);
                });
            }
            "--rpc-addr" => {
                let v = args.next().unwrap_or_else(|| {
                    eprintln!("missing value for --rpc-addr");
                    std::process::exit(2);
                });
                cfg.rpc_addr = v.parse::<SocketAddr>().unwrap_or_else(|e| {
                    eprintln!("invalid --rpc-addr '{}': {}", v, e);
                    std::process::exit(2);
                });
            }
            "--rpc-wallet" => {
                cfg.rpc_wallet = Some(args.next().unwrap_or_else(|| {
                    eprintln!("missing value for --rpc-wallet");
                    std::process::exit(2);
                }));
            }
            "--rpc-user" => {
                cfg.rpc_user = Some(args.next().unwrap_or_else(|| {
                    eprintln!("missing value for --rpc-user");
                    std::process::exit(2);
                }));
            }
            "--rpc-pass" => {
                cfg.rpc_pass = Some(args.next().unwrap_or_else(|| {
                    eprintln!("missing value for --rpc-pass");
                    std::process::exit(2);
                }));
            }
            "--proxy-key" => {
                cfg.proxy_api_key = Some(args.next().unwrap_or_else(|| {
                    eprintln!("missing value for --proxy-key");
                    std::process::exit(2);
                }));
            }
            "--shielded-addr" => {
                let v = args.next().unwrap_or_else(|| {
                    eprintln!("missing value for --shielded-addr");
                    std::process::exit(2);
                });
                cfg.shielded_addr = v.parse::<SocketAddr>().unwrap_or_else(|e| {
                    eprintln!("invalid --shielded-addr '{}': {}", v, e);
                    std::process::exit(2);
                });
            }
            "--shielded-token" => {
                cfg.shielded_token_hex = Some(args.next().unwrap_or_else(|| {
                    eprintln!("missing value for --shielded-token");
                    std::process::exit(2);
                }));
            }
            "--sponsor-addr" => {
                let v = args.next().unwrap_or_else(|| {
                    eprintln!("missing value for --sponsor-addr");
                    std::process::exit(2);
                });
                cfg.sponsor_addr = v.parse::<SocketAddr>().unwrap_or_else(|e| {
                    eprintln!("invalid --sponsor-addr '{}': {}", v, e);
                    std::process::exit(2);
                });
            }
            "--wot-store" => {
                let v = args.next().unwrap_or_else(|| {
                    eprintln!("missing value for --wot-store");
                    std::process::exit(2);
                });
                let trimmed = v.trim();
                if trimmed.is_empty() {
                    eprintln!("--wot-store path cannot be empty");
                    std::process::exit(2);
                }
                cfg.wot_store = Some(PathBuf::from(trimmed));
            }
            "--wot-mirrors" => {
                let v = args.next().unwrap_or_else(|| {
                    eprintln!("missing value for --wot-mirrors");
                    std::process::exit(2);
                });
                cfg.wot_mirrors = parse_csv_mirrors(&v).unwrap_or_else(|e| {
                    eprintln!("invalid --wot-mirrors: {}", e);
                    std::process::exit(2);
                });
            }
            "--socks5" => {
                let v = args.next().unwrap_or_else(|| {
                    eprintln!("missing value for --socks5");
                    std::process::exit(2);
                });
                let trimmed = v.trim();
                cfg.socks5_proxy = Some(trimmed.parse::<SocketAddr>().unwrap_or_else(|e| {
                    eprintln!("invalid --socks5 '{}': {}", trimmed, e);
                    std::process::exit(2);
                }));
            }
            other => {
                eprintln!("unknown option: {}", other);
                usage();
                std::process::exit(2);
            }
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
