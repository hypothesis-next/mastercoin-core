//! CLI entrypoint for `mastercoin-desktop`.

use std::net::SocketAddr;
use std::process::Command;

use mastercoin_desktop::supervisor::ManagedDaemons;
use mastercoin_desktop::{spawn_desktop_server, DesktopConfig};

fn usage() {
    eprintln!(
        "mastercoin-desktop — standalone Mastercoin Desktop Shell (loopback-only)\n\
         \n\
         Usage:\n\
           mastercoin-desktop [OPTIONS]\n\
         \n\
         Options:\n\
           --listen <127.0.0.1:port>         Desktop UI bind address (default: 127.0.0.1:8080)\n\
           --network <mainnet|signet|testnet|regtest>  Active network for shielded HRP (default: mainnet; msc1/tmsc1/rmsc1)\n\
           --proxy-addr <127.0.0.1:port>     Local mastercoin-proxy / omnicored RPC (default: 127.0.0.1:8338)\n\
           --proxy-key <key>                 Optional X-API-Key for mastercoin-proxy\n\
           --shielded-addr <127.0.0.1:port>  Local mastercoin-shielded-wallet (default: 127.0.0.1:18710)\n\
           --shielded-token <64hex>          Bearer token for mastercoin-shielded-wallet (kept server-side)\n\
           --shielded-wallet-file <path>     Encrypted MCW1 wallet file for --managed (uses env MASTERCOIN_SHIELDED_PASSPHRASE)\n\
           --pool-addr <addr:port>           Shielded pool address (loopback or .onion:port with --socks5; default: 127.0.0.1:18700)\n\
           --socks5 <127.0.0.1:port>         Optional local Tor SOCKS5 proxy for .onion pool & WOT mirror routing\n\
           --sponsor-addr <127.0.0.1:port>   Local mastercoin-sponsor relay (default: 127.0.0.1:8090)\n\
           --wot-store <path>                Optional persistent Private Web-of-Trust JSON store file\n\
           --wot-cursors <path>              Optional persistent WOT mirror cursor book JSON file\n\
           --wot-mirrors <m1,m2,...>         Optional comma-separated WOT mirrors (.onion requires --socks5)\n\
           --qsb-rpc-addr <127.0.0.1:port>   Optional local mastercoind/Qt RPC for 1-click QSB create/fund/export/spend\n\
           --qsb-rpc-wallet <name>           Optional wallet name on QSB RPC node (e.g. qsb_signet)\n\
           --qsb-rpc-user <user>             RPC username (or env MASTERCOIN_RPC_USER; kept server-side)\n\
           --qsb-rpc-pass <pass>             RPC password (or env MASTERCOIN_RPC_PASS; kept server-side)\n\
           --managed                         Auto-start local sibling daemons with an auto-generated loopback token\n\
           --open                            Open the desktop UI in the default browser\n\
           -h, --help                        Show this help message"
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

fn open_browser(url: &str) {
    #[cfg(target_os = "macos")]
    let _ = Command::new("open").arg(url).spawn();
    #[cfg(target_os = "windows")]
    let _ = Command::new("cmd").args(["/C", "start", "", url]).spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let _ = Command::new("xdg-open").arg(url).spawn();
}

fn main() {
    let mut cfg = DesktopConfig::default();
    if let Ok(raw_net) = std::env::var("MASTERCOIN_NETWORK") {
        if !raw_net.trim().is_empty() {
            cfg.network = mastercoin_desktop::normalize_desktop_network(&raw_net)
                .unwrap_or_else(|e| {
                    eprintln!("invalid MASTERCOIN_NETWORK: {}", e);
                    std::process::exit(2);
                })
                .to_string();
        }
    }
    cfg.qsb_rpc_user = std::env::var("MASTERCOIN_RPC_USER").ok();
    cfg.qsb_rpc_pass = std::env::var("MASTERCOIN_RPC_PASS").ok();
    cfg.shielded_wallet_file = std::env::var("MASTERCOIN_SHIELDED_WALLET_FILE")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(|s| std::path::PathBuf::from(s.trim()));
    cfg.shielded_wallet_passphrase = std::env::var("MASTERCOIN_SHIELDED_PASSPHRASE")
        .ok()
        .filter(|s| !s.is_empty());
    cfg.wot_store_path = std::env::var("MASTERCOIN_WOT_STORE")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(|s| std::path::PathBuf::from(s.trim()));
    cfg.wot_cursors_path = std::env::var("MASTERCOIN_WOT_CURSORS")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(|s| std::path::PathBuf::from(s.trim()));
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
    let mut pool_addr = "127.0.0.1:18700".to_string();
    let mut managed = false;
    let mut should_open = false;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                usage();
                return;
            }
            "--managed" => managed = true,
            "--open" => should_open = true,
            "--listen" => {
                let v = args.next().unwrap_or_else(|| {
                    eprintln!("missing value for --listen");
                    std::process::exit(2);
                });
                cfg.listen_addr = v.parse::<SocketAddr>().unwrap_or_else(|e| {
                    eprintln!("invalid --listen '{}': {}", v, e);
                    std::process::exit(2);
                });
            }
            "--network" => {
                let v = args.next().unwrap_or_else(|| {
                    eprintln!("missing value for --network");
                    std::process::exit(2);
                });
                cfg.network = mastercoin_desktop::normalize_desktop_network(&v)
                    .unwrap_or_else(|e| {
                        eprintln!("{}", e);
                        std::process::exit(2);
                    })
                    .to_string();
            }
            "--proxy-addr" => {
                let v = args.next().unwrap_or_else(|| {
                    eprintln!("missing value for --proxy-addr");
                    std::process::exit(2);
                });
                cfg.proxy_addr = v.parse::<SocketAddr>().unwrap_or_else(|e| {
                    eprintln!("invalid --proxy-addr '{}': {}", v, e);
                    std::process::exit(2);
                });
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
            "--shielded-wallet-file" => {
                let v = args.next().unwrap_or_else(|| {
                    eprintln!("missing value for --shielded-wallet-file");
                    std::process::exit(2);
                });
                let trimmed = v.trim();
                if trimmed.is_empty() {
                    eprintln!("--shielded-wallet-file path cannot be empty");
                    std::process::exit(2);
                }
                cfg.shielded_wallet_file = Some(std::path::PathBuf::from(trimmed));
            }
            "--pool-addr" => {
                pool_addr = args.next().unwrap_or_else(|| {
                    eprintln!("missing value for --pool-addr");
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
                cfg.wot_store_path = Some(std::path::PathBuf::from(trimmed));
            }
            "--wot-cursors" => {
                let v = args.next().unwrap_or_else(|| {
                    eprintln!("missing value for --wot-cursors");
                    std::process::exit(2);
                });
                let trimmed = v.trim();
                if trimmed.is_empty() {
                    eprintln!("--wot-cursors path cannot be empty");
                    std::process::exit(2);
                }
                cfg.wot_cursors_path = Some(std::path::PathBuf::from(trimmed));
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
            "--qsb-rpc-addr" => {
                let v = args.next().unwrap_or_else(|| {
                    eprintln!("missing value for --qsb-rpc-addr");
                    std::process::exit(2);
                });
                cfg.qsb_rpc_addr = Some(v.parse::<SocketAddr>().unwrap_or_else(|e| {
                    eprintln!("invalid --qsb-rpc-addr '{}': {}", v, e);
                    std::process::exit(2);
                }));
            }
            "--qsb-rpc-wallet" => {
                cfg.qsb_rpc_wallet = Some(args.next().unwrap_or_else(|| {
                    eprintln!("missing value for --qsb-rpc-wallet");
                    std::process::exit(2);
                }));
            }
            "--qsb-rpc-user" => {
                cfg.qsb_rpc_user = Some(args.next().unwrap_or_else(|| {
                    eprintln!("missing value for --qsb-rpc-user");
                    std::process::exit(2);
                }));
            }
            "--qsb-rpc-pass" => {
                cfg.qsb_rpc_pass = Some(args.next().unwrap_or_else(|| {
                    eprintln!("missing value for --qsb-rpc-pass");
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

    let _managed_guard = if managed {
        match ManagedDaemons::start(&mut cfg, &pool_addr) {
            Ok(m) => Some(m),
            Err(e) => {
                eprintln!("error starting managed daemons: {}", e);
                std::process::exit(1);
            }
        }
    } else {
        None
    };

    let srv = match spawn_desktop_server(cfg.clone()) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {}", e);
            std::process::exit(1);
        }
    };

    let url = format!("http://{}", srv.listen_addr);
    println!("Mastercoin Desktop Shell listening on {}", url);
    println!("  L1 Proxy:        http://{}", cfg.proxy_addr);
    println!(
        "  Shielded Wallet: http://{} (token {})",
        cfg.shielded_addr,
        if cfg.shielded_token_hex.is_some() {
            "configured"
        } else {
            "not set"
        }
    );
    println!("  Sponsor Relay:   http://{}", cfg.sponsor_addr);
    if let Some(qsb) = cfg.qsb_rpc_addr {
        println!(
            "  QSB Wallet RPC:  http://{} (wallet: {})",
            qsb,
            cfg.qsb_rpc_wallet.as_deref().unwrap_or("default")
        );
    }
    if let Some(socks5) = cfg.socks5_proxy {
        println!("  Tor SOCKS5:      socks5h://{}", socks5);
    }
    if !cfg.wot_mirrors.is_empty() {
        let unique: std::collections::BTreeSet<String> = cfg
            .wot_mirrors
            .iter()
            .map(|m| m.trim().to_ascii_lowercase())
            .collect();
        println!("  WOT Mirrors:     {} configured", unique.len());
    }
    println!("Press Ctrl+C to stop.");

    if should_open {
        open_browser(&url);
    }

    loop {
        std::thread::sleep(std::time::Duration::from_secs(60));
    }
}
