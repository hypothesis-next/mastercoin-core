//! `mastercoin-shielded-wallet` — Zero-dependency Rust Localhost Shielded Wallet Daemon
//! with encrypted on-disk seed persistence (`MCW1`) and optional SOCKS5/Tor pool routing.

use std::env;
use std::fs::File;
use std::io::Read;
use std::path::PathBuf;
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

use mastercoin_shielded::wallet_daemon::{ShieldedWallet, ShieldedWalletServer};
use mastercoin_shielded::wallet_store::{
    load_encrypted_wallet, save_encrypted_wallet, DEFAULT_KDF_ROUNDS,
};
use mastercoin_wire::hex;

fn usage() -> &'static str {
    "mastercoin-shielded-wallet — Rust Localhost Shielded Wallet Daemon\n\n\
USAGE:\n\
  mastercoin-shielded-wallet --bind <127.0.0.1:port> --pool <host:port> --token-hex <64hex>\n\
                             [--wallet-file <path> --passphrase <str>] [--socks5 <127.0.0.1:9050>] [--seed-hex <64hex>]\n\
  mastercoin-shielded-wallet --help\n"
}

fn flag_val(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn read_urandom_32() -> [u8; 32] {
    let mut f = File::open("/dev/urandom").expect("open /dev/urandom");
    let mut b = [0u8; 32];
    f.read_exact(&mut b).expect("read /dev/urandom");
    b
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() <= 1 || args.iter().any(|a| a == "-h" || a == "--help") {
        print!("{}", usage());
        return ExitCode::SUCCESS;
    }

    let bind = flag_val(&args, "--bind").unwrap_or_else(|| "127.0.0.1:18710".to_string());
    let pool = flag_val(&args, "--pool").unwrap_or_else(|| "127.0.0.1:18700".to_string());
    let Some(tok_hex) = flag_val(&args, "--token-hex") else {
        eprintln!("error: missing --token-hex <64hex>");
        return ExitCode::FAILURE;
    };
    let Ok(tok_v) = hex::decode(&tok_hex) else {
        eprintln!("error: invalid --token-hex");
        return ExitCode::FAILURE;
    };
    if tok_v.len() != 32 {
        eprintln!("error: --token-hex must be 32 bytes");
        return ExitCode::FAILURE;
    }
    let auth_token: [u8; 32] = tok_v.try_into().unwrap();

    let mut wallet = if let Some(wf) = flag_val(&args, "--wallet-file") {
        let Some(pass) = flag_val(&args, "--passphrase") else {
            eprintln!("error: --wallet-file requires --passphrase");
            return ExitCode::FAILURE;
        };
        let path = PathBuf::from(&wf);
        if path.exists() {
            match load_encrypted_wallet(&path, &pass) {
                Ok(stored) => ShieldedWallet::from_seed(stored.seed.as_bytes(), stored.pool_addr),
                Err(e) => {
                    eprintln!("error loading encrypted wallet: {e}");
                    return ExitCode::FAILURE;
                }
            }
        } else {
            let seed = read_urandom_32();
            if let Err(e) = save_encrypted_wallet(&path, &seed, &pool, &pass, DEFAULT_KDF_ROUNDS) {
                eprintln!("error saving encrypted wallet: {e}");
                return ExitCode::FAILURE;
            }
            ShieldedWallet::from_seed(&seed, pool)
        }
    } else if let Some(sh) = flag_val(&args, "--seed-hex") {
        match hex::decode(&sh).ok().and_then(|v| v.try_into().ok()) {
            Some(seed) => ShieldedWallet::from_seed(&seed, pool),
            None => {
                eprintln!("error: invalid --seed-hex (expected 64 hex chars)");
                return ExitCode::FAILURE;
            }
        }
    } else {
        ShieldedWallet::generate(pool)
    };

    if let Some(socks5) = flag_val(&args, "--socks5") {
        wallet = wallet.with_socks5_proxy(socks5);
    }

    let addr = wallet.address();
    let server = match ShieldedWalletServer::start(&bind, wallet, auth_token) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    println!(
        "{{\"status\":\"listening\",\"bind\":\"{}\",\"spend_pk\":\"{}\",\"x25519_pk\":\"{}\"}}",
        server.bind_addr,
        hex::encode(&addr.spend_pk),
        hex::encode(&addr.x25519_pk)
    );
    loop {
        thread::sleep(Duration::from_secs(60));
    }
}
