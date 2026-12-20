//! `mastercoin-shielded-wallet` — Zero-dependency Rust Localhost Shielded Wallet Daemon
//! with encrypted on-disk seed persistence (`MCW1`) and optional SOCKS5/Tor pool routing.

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

use mastercoin_shielded::secp256k1::fill_os_random;
use mastercoin_shielded::subaddress::{
    ShieldedNetwork, ShieldedSubaddress, SubaddressIndex, SubaddressWallet,
};
use mastercoin_shielded::timing::WalletTimingPolicy;
use mastercoin_shielded::wallet_daemon::{ShieldedWallet, ShieldedWalletServer};
use mastercoin_shielded::wallet_store::{
    load_encrypted_wallet, save_encrypted_wallet, DEFAULT_KDF_ROUNDS,
};
use mastercoin_shielded::zeroize::zeroize_bytes;
use mastercoin_wire::hex;

fn usage() -> &'static str {
    "mastercoin-shielded-wallet — Rust Localhost Shielded Wallet Daemon & Subaddress CLI\n\n\
USAGE:\n\
  mastercoin-shielded-wallet --bind <127.0.0.1:port> --pool <host:port> --token-hex <64hex>\n\
                             [--network <mainnet|signet|testnet|regtest>] (default: mainnet)\n\
                             [--wallet-file <path> [--passphrase <str> | env MASTERCOIN_SHIELDED_PASSPHRASE]]\n\
                             [--socks5 <127.0.0.1:9050>] [--isolation-token <str>] [--max-jitter-ms <MS>] [--min-exit-epochs <N>] [--recovery-code <mscseed1...> | --seed-hex <64hex>]\n\
                             [--response-pad-ms <MS>] [--sync-pad-ms <MS>] [--send-pad-ms <MS>] [--response-tick-ms <MS>]\n\
  mastercoin-shielded-wallet subaddress (--seed-hex <64hex> | --wallet-file <path> --passphrase <str>)\n\
                             [--account <u32>] [--index <u32>] [--network <mainnet|signet|testnet|regtest>]\n\
  mastercoin-shielded-wallet subaddress-verify --address <msc1...|tmsc1...|rmsc1...> [--network <mainnet|signet|testnet|regtest>]\n\
  mastercoin-shielded-wallet --help\n"
}

fn flag_val(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn parse_strict_u32(s: &str, label: &str) -> Result<u32, String> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid {label} (expected unsigned 32-bit integer)"));
    }
    s.parse::<u32>()
        .map_err(|_| format!("invalid {label} (out of range for u32)"))
}

fn parse_strict_hex32(s: &str, label: &str) -> Result<[u8; 32], String> {
    let trimmed = s.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("invalid {label} (expected 64 ASCII hex chars)"));
    }
    let raw = hex::decode(trimmed).map_err(|_| format!("invalid {label}"))?;
    let out: [u8; 32] = raw
        .try_into()
        .map_err(|_| format!("invalid {label} length"))?;
    Ok(out)
}

fn read_os_random_32() -> [u8; 32] {
    let mut b = [0u8; 32];
    fill_os_random(&mut b);
    b
}

struct ZeroizingBuf(Vec<u8>);

impl ZeroizingBuf {
    fn from_str(s: &str) -> Self {
        Self(s.as_bytes().to_vec())
    }

    fn as_str(&self) -> Result<&str, String> {
        std::str::from_utf8(&self.0).map_err(|_| "invalid UTF-8 in CLI secret".to_string())
    }
}

impl Drop for ZeroizingBuf {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

fn cmd_subaddress(args: &[String]) -> Result<(), String> {
    let mut account: Option<u32> = None;
    let mut index: Option<u32> = None;
    let mut network: Option<ShieldedNetwork> = None;
    let mut seed_hex: Option<ZeroizingBuf> = None;
    let mut wallet_file: Option<String> = None;
    let mut passphrase: Option<ZeroizingBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--account" => {
                if account.is_some() {
                    return Err("duplicate --account flag".into());
                }
                i += 1;
                let v = args.get(i).ok_or_else(|| "missing value for --account".to_string())?;
                account = Some(parse_strict_u32(v, "--account")?);
            }
            "--index" => {
                if index.is_some() {
                    return Err("duplicate --index flag".into());
                }
                i += 1;
                let v = args.get(i).ok_or_else(|| "missing value for --index".to_string())?;
                index = Some(parse_strict_u32(v, "--index")?);
            }
            "--seed-hex" => {
                if seed_hex.is_some() {
                    return Err("duplicate --seed-hex flag".into());
                }
                i += 1;
                let v = args.get(i).ok_or_else(|| "missing value for --seed-hex".to_string())?;
                seed_hex = Some(ZeroizingBuf::from_str(v));
            }
            "--wallet-file" => {
                if wallet_file.is_some() {
                    return Err("duplicate --wallet-file flag".into());
                }
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| "missing value for --wallet-file".to_string())?;
                wallet_file = Some(v.clone());
            }
            "--passphrase" => {
                if passphrase.is_some() {
                    return Err("duplicate --passphrase flag".into());
                }
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| "missing value for --passphrase".to_string())?;
                passphrase = Some(ZeroizingBuf::from_str(v));
            }
            "--network" => {
                if network.is_some() {
                    return Err("duplicate --network flag".into());
                }
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| "missing value for --network".to_string())?;
                network = Some(ShieldedNetwork::parse(v)?);
            }
            other => return Err(format!("unknown flag '{other}' for subaddress")),
        }
        i += 1;
    }

    let account = account.unwrap_or(0);
    let index = index.unwrap_or(1);
    let idx = SubaddressIndex::new(account, index);

    let sub = match (seed_hex, wallet_file) {
        (Some(_), Some(_)) => {
            return Err("provide either --seed-hex or --wallet-file, not both".into());
        }
        (Some(sh), None) => {
            if passphrase.is_some() {
                return Err("--passphrase can only be used with --wallet-file".into());
            }
            let mut seed = parse_strict_hex32(sh.as_str()?, "--seed-hex")?;
            let derived = SubaddressWallet::derive_subaddress_from_seed(&seed, idx);
            zeroize_bytes(&mut seed);
            derived?
        }
        (None, Some(wf)) => {
            let pass = passphrase
                .ok_or_else(|| "--wallet-file requires --passphrase".to_string())?;
            let stored = load_encrypted_wallet(&PathBuf::from(&wf), pass.as_str()?)
                .map_err(|e| format!("error loading encrypted wallet: {e}"))?;
            SubaddressWallet::derive_subaddress_from_seed(stored.seed.as_bytes(), idx)?
        }
        (None, None) => {
            return Err(
                "subaddress requires --seed-hex <64hex> or --wallet-file <path> --passphrase <str>"
                    .into(),
            );
        }
    };

    let net = network.unwrap_or(ShieldedNetwork::Mainnet);
    let encoded = sub.encode_unified_for_network(net)?;
    println!(
        "{{\"version\":2,\"network\":\"{}\",\"account\":{},\"index\":{},\"address\":\"{}\",\"spend_pk\":\"{}\",\"view_pk\":\"{}\"}}",
        net.as_str(),
        idx.major,
        idx.minor,
        encoded,
        hex::encode(&sub.spend_pk),
        hex::encode(&sub.view_pk),
    );
    Ok(())
}

fn cmd_denom_plan(args: &[String]) -> Result<(), String> {
    if !args.iter().any(|a| a == "--split-denominations") {
        return Err("denom-plan requires --split-denominations".into());
    }
    let amount_raw = flag_val(args, "--amount")
        .ok_or_else(|| "denom-plan requires --amount <u64>".to_string())?;
    let amount: u64 = amount_raw
        .parse()
        .map_err(|_| format!("invalid --amount integer '{amount_raw}'"))?;
    let max_outputs: usize = match flag_val(args, "--max-outputs") {
        Some(v) => v
            .parse()
            .map_err(|_| format!("invalid --max-outputs integer '{v}'"))?,
        None => 8,
    };
    let plan = mastercoin_shielded::denom::plan_denomination_split(amount, max_outputs);
    let outputs = plan
        .iter()
        .map(|v| v.to_string())
        .collect::<Vec<_>>()
        .join(",");
    println!(
        "{{\"amount\":{amount},\"max_outputs\":{max_outputs},\"count\":{},\"outputs\":[{outputs}]}}",
        plan.len()
    );
    Ok(())
}

fn cmd_subaddress_verify(args: &[String]) -> Result<(), String> {
    let mut address: Option<String> = None;
    let mut expected_net: Option<ShieldedNetwork> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--address" => {
                if address.is_some() {
                    return Err("duplicate --address flag".into());
                }
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| "missing value for --address".to_string())?;
                address = Some(v.clone());
            }
            "--network" => {
                if expected_net.is_some() {
                    return Err("duplicate --network flag".into());
                }
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| "missing value for --network".to_string())?;
                expected_net = Some(ShieldedNetwork::parse(v)?);
            }
            other => return Err(format!("unknown flag '{other}' for subaddress-verify")),
        }
        i += 1;
    }
    let raw = address.ok_or_else(|| "subaddress-verify requires --address <msc1...|tmsc1...|rmsc1...>".to_string())?;
    let (net, decoded) = match expected_net {
        Some(expected) => {
            let d = ShieldedSubaddress::decode_unified_for_network(&raw, expected)?;
            (expected, d)
        }
        None => ShieldedSubaddress::decode_unified_any(&raw)?,
    };
    println!(
        "{{\"valid\":true,\"version\":2,\"network\":\"{}\",\"spend_pk\":\"{}\",\"view_pk\":\"{}\",\"mlkem768_ek_bytes\":{}}}",
        net.as_str(),
        hex::encode(&decoded.spend_pk),
        hex::encode(&decoded.view_pk),
        decoded.mlkem768_ek.len(),
    );
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() <= 1 || args.iter().any(|a| a == "-h" || a == "--help") {
        print!("{}", usage());
        return ExitCode::SUCCESS;
    }

    match args.get(1).map(|s| s.as_str()) {
        Some("subaddress") => {
            return match cmd_subaddress(&args[2..]) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            };
        }
        Some("denom-plan") => {
            return match cmd_denom_plan(&args[2..]) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            };
        }
        Some("subaddress-verify") => {
            return match cmd_subaddress_verify(&args[2..]) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            };
        }
        _ => {}
    }

    let bind = flag_val(&args, "--bind").unwrap_or_else(|| "127.0.0.1:18710".to_string());
    let pool = flag_val(&args, "--pool").unwrap_or_else(|| "127.0.0.1:18700".to_string());
    let Some(tok_hex) = flag_val(&args, "--token-hex") else {
        eprintln!("error: missing --token-hex <64hex>");
        return ExitCode::FAILURE;
    };
    let auth_token = match parse_strict_hex32(&tok_hex, "--token-hex") {
        Ok(tok) => tok,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };

    let mut wallet = if let Some(wf) = flag_val(&args, "--wallet-file") {
        let pass_opt = flag_val(&args, "--passphrase")
            .or_else(|| env::var("MASTERCOIN_SHIELDED_PASSPHRASE").ok())
            .filter(|s| !s.is_empty());
        let Some(pass) = pass_opt else {
            eprintln!(
                "error: --wallet-file requires --passphrase or MASTERCOIN_SHIELDED_PASSPHRASE env"
            );
            return ExitCode::FAILURE;
        };
        let path = PathBuf::from(&wf);
        if path.exists() {
            match load_encrypted_wallet(&path, &pass) {
                Ok(stored) => {
                    let effective_pool = if flag_val(&args, "--pool").is_some() {
                        pool.clone()
                    } else {
                        stored.pool_addr
                    };
                    ShieldedWallet::from_seed(stored.seed.as_bytes(), effective_pool)
                        .with_wallet_file(path)
                }
                Err(e) => {
                    eprintln!("error loading encrypted wallet: {e}");
                    return ExitCode::FAILURE;
                }
            }
        } else {
            let mut seed = if let Some(rc) = flag_val(&args, "--recovery-code") {
                match mastercoin_shielded::wallet_store::decode_recovery_code(&rc) {
                    Ok(s) => *s.as_bytes(),
                    Err(e) => {
                        eprintln!("error: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            } else if let Some(sh) = flag_val(&args, "--seed-hex") {
                match parse_strict_hex32(&sh, "--seed-hex") {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("error: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                read_os_random_32()
            };
            if let Err(e) = save_encrypted_wallet(&path, &seed, &pool, &pass, DEFAULT_KDF_ROUNDS) {
                zeroize_bytes(&mut seed);
                eprintln!("error saving encrypted wallet: {e}");
                return ExitCode::FAILURE;
            }
            let w = ShieldedWallet::from_seed(&seed, pool).with_wallet_file(path);
            zeroize_bytes(&mut seed);
            w
        }
    } else if let Some(rc) = flag_val(&args, "--recovery-code") {
        match mastercoin_shielded::wallet_store::decode_recovery_code(&rc) {
            Ok(seed) => ShieldedWallet::from_seed(seed.as_bytes(), pool),
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
        }
    } else if let Some(sh) = flag_val(&args, "--seed-hex") {
        match parse_strict_hex32(&sh, "--seed-hex") {
            Ok(mut seed) => {
                let w = ShieldedWallet::from_seed(&seed, pool);
                zeroize_bytes(&mut seed);
                w
            }
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        ShieldedWallet::generate(pool)
    };

    if let Some(socks5) = flag_val(&args, "--socks5") {
        wallet = wallet.with_socks5_proxy(socks5);
    }
    if let Some(token) = flag_val(&args, "--isolation-token") {
        wallet = wallet.with_isolation_token(token);
    }
    if let Some(s) = flag_val(&args, "--max-jitter-ms") {
        match s.parse::<u64>() {
            Ok(v) => wallet = wallet.with_max_jitter_ms(v),
            Err(_) => {
                eprintln!("error: invalid --max-jitter-ms integer '{s}'");
                return ExitCode::FAILURE;
            }
        }
    }
    if let Some(s) = flag_val(&args, "--min-exit-epochs") {
        match s.parse::<u64>() {
            Ok(v) => wallet = wallet.with_min_exit_epochs(v),
            Err(_) => {
                eprintln!("error: invalid --min-exit-epochs integer '{s}'");
                return ExitCode::FAILURE;
            }
        }
    }

    let net_raw = flag_val(&args, "--network")
        .or_else(|| env::var("MASTERCOIN_NETWORK").ok())
        .filter(|s| !s.trim().is_empty());
    let network = match net_raw {
        Some(raw) => match ShieldedNetwork::parse(&raw) {
            Ok(n) => n,
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
        },
        None => ShieldedNetwork::Mainnet,
    };
    wallet = wallet.with_network(network);

    let mut timing = WalletTimingPolicy::default();
    if let Some(s) = flag_val(&args, "--response-pad-ms") {
        match s.parse::<u64>() {
            Ok(0) => timing = WalletTimingPolicy::disabled(),
            Ok(v) => timing.fast_pad_ms = v,
            Err(_) => {
                eprintln!("error: invalid --response-pad-ms integer '{s}'");
                return ExitCode::FAILURE;
            }
        }
    }
    if let Some(s) = flag_val(&args, "--sync-pad-ms") {
        match s.parse::<u64>() {
            Ok(v) => {
                timing.sync_pad_ms = v;
                if v == 0 {
                    timing.sync_per_note_ms = 0;
                    timing.sync_max_extra_ms = 0;
                }
            }
            Err(_) => {
                eprintln!("error: invalid --sync-pad-ms integer '{s}'");
                return ExitCode::FAILURE;
            }
        }
    }
    if let Some(s) = flag_val(&args, "--send-pad-ms") {
        match s.parse::<u64>() {
            Ok(v) => timing.send_pad_ms = v,
            Err(_) => {
                eprintln!("error: invalid --send-pad-ms integer '{s}'");
                return ExitCode::FAILURE;
            }
        }
    }
    if let Some(s) = flag_val(&args, "--response-tick-ms") {
        match s.parse::<u64>() {
            Ok(v) => timing.tick_ms = v,
            Err(_) => {
                eprintln!("error: invalid --response-tick-ms integer '{s}'");
                return ExitCode::FAILURE;
            }
        }
    }

    let addr = wallet.address();
    let server = match ShieldedWalletServer::start_with_timing(&bind, wallet, auth_token, timing) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    println!(
        "{{\"status\":\"listening\",\"network\":\"{}\",\"address_prefix\":\"{}\",\"bind\":\"{}\",\"spend_pk\":\"{}\",\"x25519_pk\":\"{}\",\"response_pad_ms\":{},\"sync_pad_ms\":{},\"send_pad_ms\":{},\"response_tick_ms\":{}}}",
        network.as_str(),
        network.prefix(),
        server.bind_addr,
        hex::encode(&addr.spend_pk),
        hex::encode(&addr.x25519_pk),
        timing.fast_pad_ms,
        timing.sync_pad_ms,
        timing.send_pad_ms,
        timing.tick_ms
    );
    loop {
        thread::sleep(Duration::from_secs(60));
    }
}
