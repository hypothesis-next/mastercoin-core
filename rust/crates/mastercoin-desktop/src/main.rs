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
           --proxy-addr <127.0.0.1:port>     Local mastercoin-proxy / omnicored RPC (default: 127.0.0.1:8338)\n\
           --proxy-key <key>                 Optional X-API-Key for mastercoin-proxy\n\
           --shielded-addr <127.0.0.1:port>  Local mastercoin-shielded-wallet (default: 127.0.0.1:18710)\n\
           --shielded-token <64hex>          Bearer token for mastercoin-shielded-wallet (kept server-side)\n\
           --pool-addr <addr:port>           Shielded pool address (loopback or .onion:port with --socks5; default: 127.0.0.1:18700)\n\
           --socks5 <127.0.0.1:port>         Optional local Tor SOCKS5 proxy for .onion pool routing\n\
           --sponsor-addr <127.0.0.1:port>   Local mastercoin-sponsor relay (default: 127.0.0.1:8090)\n\
           --wot-store <path>                Optional persistent Private Web-of-Trust JSON store file\n\
           --qsb-rpc-addr <127.0.0.1:port>   Optional local mastercoind/Qt RPC for 1-click QSB create/fund/export/spend\n\
           --qsb-rpc-wallet <name>           Optional wallet name on QSB RPC node (e.g. qsb_signet)\n\
           --qsb-rpc-user <user>             RPC username (or env MASTERCOIN_RPC_USER; kept server-side)\n\
           --qsb-rpc-pass <pass>             RPC password (or env MASTERCOIN_RPC_PASS; kept server-side)\n\
           --managed                         Auto-start local sibling daemons with an auto-generated loopback token\n\
           --open                            Open the desktop UI in the default browser\n\
           -h, --help                        Show this help message"
    );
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
    cfg.qsb_rpc_user = std::env::var("MASTERCOIN_RPC_USER").ok();
    cfg.qsb_rpc_pass = std::env::var("MASTERCOIN_RPC_PASS").ok();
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
                cfg.socks5_proxy = Some(v.parse::<SocketAddr>().unwrap_or_else(|e| {
                    eprintln!("invalid --socks5 '{}': {}", v, e);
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
                cfg.wot_store_path = Some(std::path::PathBuf::from(v));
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
    println!("Press Ctrl+C to stop.");

    if should_open {
        open_browser(&url);
    }

    loop {
        std::thread::sleep(std::time::Duration::from_secs(60));
    }
}
