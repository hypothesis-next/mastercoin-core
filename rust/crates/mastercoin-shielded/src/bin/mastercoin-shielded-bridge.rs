//! `mastercoin-shielded-bridge` — Zero-dependency Rust L1 Bridge Watcher Daemon
//! connecting `omnicored` L1 (Type-0 SimpleSend + `MSC1` checkpoints) to `ShieldedPoolServer`.

use std::env;
use std::process::ExitCode;

use mastercoin_shielded::l1_bridge::OmniRpcClient;

fn usage() -> &'static str {
    "mastercoin-shielded-bridge — Rust L1 Bridge Watcher (omnicored <-> ShieldedPoolServer)\n\n\
USAGE:\n\
  mastercoin-shielded-bridge status --omni-rpc <host:port> [--auth <user:pass>] [--socks5 <host:port>]\n\
  mastercoin-shielded-bridge --help\n"
}

fn flag_val(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() <= 1 || args.iter().any(|a| a == "-h" || a == "--help") {
        print!("{}", usage());
        return ExitCode::SUCCESS;
    }

    match args[1].as_str() {
        "status" => {
            let Some(ep) = flag_val(&args, "--omni-rpc") else {
                eprintln!("error: missing --omni-rpc <host:port>");
                return ExitCode::FAILURE;
            };
            let mut client = OmniRpcClient::new(ep);
            if let Some(auth) = flag_val(&args, "--auth") {
                if let Some((u, p)) = auth.split_once(':') {
                    client = client.with_basic_auth(u, p);
                }
            }
            if let Some(proxy) = flag_val(&args, "--socks5") {
                client = client.with_socks5_proxy(proxy);
            }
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
        other => {
            eprintln!("error: unknown subcommand '{other}'. Run with --help.");
            ExitCode::FAILURE
        }
    }
}
