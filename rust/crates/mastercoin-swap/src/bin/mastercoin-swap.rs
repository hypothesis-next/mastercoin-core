//! `mastercoin-swap` — Pair-agnostic Maker/Taker CLI for trustless atomic swaps
//! (BTC Taproot / Omni Property <-> Monero Stagenet/Mainnet, with optional SOCKS5/Tor).
//!
//! Zero external dependencies; ready for Issue #30 Stage D live Signet <-> Stagenet execution.

use std::env;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

use std::thread;
use std::time::Duration;

use mastercoin_shielded::wallet_daemon::{ShieldedRecipient, ShieldedWallet};
use mastercoin_swap::btc_rpc::BitcoinRpcClient;
use mastercoin_swap::daemon::{
    MakerConfig, MakerLiveBackend, MakerSwapServer, SwapAssetMode, TakerSwapClient,
};use mastercoin_swap::dleq::{
    ed_mul_g_ct, ed_point_to_bytes, ed_reduce_mod_l, fill_os_random, generate_adaptor_secret,
    prove_cross_curve_dleq, verify_cross_curve_dleq, DEFAULT_DLEQ_ROUNDS, U256,
};
use mastercoin_swap::journal::SwapJournal;
use mastercoin_swap::live::resume_swap_from_journal;
use mastercoin_swap::monero_leg::{
    encode_monero_standard_address, MoneroNetwork, MoneroWalletRpcClient,
};
use mastercoin_swap::secp340::{mul_g_ct, Scalar};
use mastercoin_swap::shielded_leg::{execute_2party_shielded_dex_swap, shielded_asset_symbol};
use mastercoin_swap::taproot_leg::{TaprootLockDescriptor, TaprootNetwork};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;

fn usage() -> &'static str {
    "mastercoin-swap — Pair-agnostic Atomic Swap CLI (L1 BTC, L1 Omni/MSC, Shielded sBTC/sMSC/sUSDT <-> XMR & Shielded DEX)\n\n\
USAGE:\n\
  mastercoin-swap privacy-check --socks5 <host:port>\n\
      Probe a SOCKS5 proxy for NO-AUTH + RFC 1929 (Tor stream isolation) support and verify\n\
      .onion targets are refused fail-closed without a proxy. Prints a JSON summary.\n\n\
  mastercoin-swap keygen [--network signet|mainnet|regtest] [--xmr-network stagenet|mainnet|testnet] [--context <str>]\n\
      Generate a fresh 192-bit cross-curve adaptor secret (T_secp, T_ed), run and verify a\n\
      128-round Mastercoin:CrossCurveDLEQ:v2 proof, and print deterministic P2TR + Monero lock info.\n\n\
  mastercoin-swap derive-taproot --internal-xonly <64hex> --refund-xonly <64hex> --csv-blocks <u32> [--network signet|mainnet|regtest]\n\
      Derive a deterministic BIP-341 P2TR Taproot adaptor-lock address, scriptPubKey, and control block.\n\n\
  mastercoin-swap maker-serve [--bind 127.0.0.1:18800] [--btc-sats 100000] [--xmr-piconero 500000000000]\n\
                              [--omni-property-id <u32> --omni-amount <u64>]\n\
                              [--shielded-pool <host:port> --shielded-asset-id <u32> --shielded-amount <u64>\n\
                               (--shielded-seed-file <path> | --shielded-seed-env <VAR> | --shielded-seed-hex <64hex>)\n\
                               [--shielded-refund-epochs 4]]\n\
                              [--csv-blocks 144] [--network signet|mainnet|regtest] [--xmr-network stagenet|mainnet|testnet]\n\
                              [--journal-dir <dir>] [--btc-rpc <host:port>] [--btc-auth <u:p>]\n\
                              [--xmr-rpc <host:port>] [--xmr-auth <u:p>] [--xmr-claim-dest <addr>]\n\
                              [--btc-min-confs 1] [--xmr-min-confs 10] [--socks5 <host:port>]\n\
      Start an interactive Maker coordination daemon for L1 BTC <-> XMR, L1 Omni/MSC <-> XMR, or\n\
      Shielded Asset (0=sBTC, 1=sMSC, 31=sUSDT, #N=Smart Property) <-> XMR.\n\n\
  mastercoin-swap taker-swap --maker <host:port> [--socks5 <127.0.0.1:9050>] [--journal-dir <dir>]\n\
                             [--shielded-pool <host:port> --expected-pool-id <64hex>\n\
                              (--shielded-seed-file <path> | --shielded-seed-env <VAR> | --shielded-seed-hex <64hex>)\n\
                              [--xmr-rpc <host:port>] [--xmr-auth <u:p>] [--subaddress-account <u32>]]\n\
      Auto-detect quote mode (l1_btc | l1_omni | shielded) and execute a full Taker swap directly or over Tor.\n\n\
  mastercoin-swap shielded-dex-swap --pool <host:port> --maker-asset-id <u32> --maker-amount <u64>\n\
                                    (--maker-seed-file <path> | --maker-seed-env <VAR> | --maker-seed-hex <64hex>)\n\
                                    --taker-asset-id <u32> --taker-amount <u64>\n\
                                    (--taker-seed-file <path> | --taker-seed-env <VAR> | --taker-seed-hex <64hex>)\n\
                                    [--batched] [--socks5 <host:port>]\n\
      Execute a non-custodial 2-party in-pool Shielded <-> Shielded atomic swap (e.g. sBTC=0 <-> sMSC=1 / sUSDT=31).\n\n\
  mastercoin-swap resume --journal-dir <dir> --swap-id <64hex> --btc-rpc <host:port> [--btc-auth <u:p>]\n\
                         [--xmr-rpc <host:port>] [--xmr-auth <u:p>] [--socks5 <host:port>]\n\
      Resume a persisted swap after crash/restart (extract adaptor secret & sweep XMR across L1 BTC, L1 Omni, or Shielded).\n\n\
  mastercoin-swap refund --journal-dir <dir> --swap-id <64hex> --btc-rpc <host:port> [--btc-auth <u:p>] [--socks5 <host:port>]\n\
      Execute timeout refund (BIP-68 CSV Tapscript or Shielded Pool epoch refund) for a persisted swap.\n\n\
  mastercoin-swap list-swaps --journal-dir <dir>\n\
      List all persisted swaps and their phases from a crash-safe swap journal directory.\n\n\
  mastercoin-swap btc-status --rpc <host:port> [--auth <user:pass>] [--socks5 <host:port>]\n\
      Check bitcoind/omnicored block height (optionally via SOCKS5/Tor proxy).\n\n\
  mastercoin-swap xmr-status --rpc <host:port> [--auth <user:pass>] [--socks5 <host:port>]\n\
      Check monero-wallet-rpc height and primary address (optionally via SOCKS5/Tor proxy).\n"
}

fn flag_value(args: &[String], name: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w[0] == name)
        .map(|w| w[1].clone())
}

fn cli_json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn scrub_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

fn load_seed_from_flags(
    args: &[String],
    file_flag: &str,
    env_flag: &str,
    hex_flag: &str,
    role_desc: &str,
) -> Result<[u8; 32], String> {
    let mut raw_hex = if let Some(path) = flag_value(args, file_flag) {
        std::fs::read_to_string(&path)
            .map_err(|e| format!("read {file_flag} '{path}': {e}"))?
    } else if let Some(var_name) = flag_value(args, env_flag) {
        env::var(&var_name)
            .map_err(|e| format!("read env var '{var_name}' ({env_flag}): {e}"))?
    } else if let Some(h) = flag_value(args, hex_flag) {
        h
    } else {
        return Err(format!(
            "missing persistent wallet seed for {role_desc} (provide {file_flag} <path>, {env_flag} <VAR>, or {hex_flag} <64hex>)"
        ));
    };
    let res = parse_hex32(raw_hex.trim(), role_desc);
    unsafe {
        scrub_bytes(raw_hex.as_bytes_mut());
    }
    res
}

fn parse_btc_net(s: Option<&str>) -> TaprootNetwork {
    match s.unwrap_or("signet") {
        "mainnet" | "main" => TaprootNetwork::Mainnet,
        "testnet" | "test" => TaprootNetwork::Testnet,
        "regtest" => TaprootNetwork::Regtest,
        _ => TaprootNetwork::Signet,
    }
}

fn parse_xmr_net(s: Option<&str>) -> MoneroNetwork {
    match s.unwrap_or("stagenet") {
        "mainnet" | "main" => MoneroNetwork::Mainnet,
        "testnet" | "test" => MoneroNetwork::Testnet,
        _ => MoneroNetwork::Stagenet,
    }
}

fn parse_hex32(s: &str, label: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(s).map_err(|e| format!("invalid hex for {label}: {e}"))?;
    if bytes.len() != 32 {
        return Err(format!("{label} must be 32 bytes, got {}", bytes.len()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => {
                out.push('\u{5c}');
                out.push('"');
            }
            '\u{5c}' => {
                out.push('\u{5c}');
                out.push('\u{5c}');
            }
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn run(args: &[String]) -> Result<(), String> {
    let Some(cmd) = args.get(1).map(|s| s.as_str()) else {
        print!("{}", usage());
        return Ok(());
    };
    let rest = &args[2..];

    match cmd {
        "-h" | "--help" | "help" => {
            print!("{}", usage());
            Ok(())
        }
        "keygen" => {
            let btc_net = parse_btc_net(flag_value(rest, "--network").as_deref());
            let xmr_net = parse_xmr_net(flag_value(rest, "--xmr-network").as_deref());
            let ctx = flag_value(rest, "--context")
                .unwrap_or_else(|| "mastercoin-swap:stage-d:signet-stagenet".to_string());

            let (secret, t_secp, t_ed) = generate_adaptor_secret();
            let (p_secp, p_ed, proof) =
                prove_cross_curve_dleq(&secret, ctx.as_bytes(), DEFAULT_DLEQ_ROUNDS)
                    .map_err(|e| e.to_string())?;
            assert_eq!(p_secp, t_secp);
            assert_eq!(p_ed, t_ed);
            if !verify_cross_curve_dleq(&t_secp, &t_ed, &proof, ctx.as_bytes()) {
                return Err("self-verification of cross-curve DLEQ proof failed".to_string());
            }

            let internal_x = mul_g_ct(secret.to_secp_scalar()).x_only_bytes();
            let refund_x = mul_g_ct(
                mastercoin_swap::secp340::Scalar::from_be_bytes_mod_n(&sha256(&t_secp)),
            )
            .x_only_bytes();
            let desc = TaprootLockDescriptor::derive(btc_net, internal_x, refund_x, 144)
                .map_err(|e| e.to_string())?;
            let view_pk = ed_point_to_bytes(mastercoin_swap::dleq::ed_mul_g_ct(
                mastercoin_swap::dleq::U256::from_be_bytes(&sha256(&t_ed)),
            ));
            let xmr_addr = encode_monero_standard_address(xmr_net, &t_ed, &view_pk);

            println!(
                "{{\n  \"dleq_verified\": true,\n  \"dleq_rounds\": {},\n  \"context\": \"{}\",\n  \"t_secp_compressed\": \"{}\",\n  \"t_ed_compressed\": \"{}\",\n  \"btc_p2tr_address\": \"{}\",\n  \"xmr_lock_address\": \"{}\"\n}}",
                proof.rounds,
                cli_json_escape(&ctx),
                hex::encode(&t_secp),
                hex::encode(&t_ed),
                cli_json_escape(&desc.address),
                cli_json_escape(&xmr_addr)
            );
            Ok(())
        }
        "derive-taproot" => {
            let internal_hex = flag_value(rest, "--internal-xonly")
                .ok_or("missing --internal-xonly <64hex>")?;
            let refund_hex =
                flag_value(rest, "--refund-xonly").ok_or("missing --refund-xonly <64hex>")?;
            let csv_blocks: u32 = flag_value(rest, "--csv-blocks")
                .ok_or("missing --csv-blocks <u32>")?
                .parse()
                .map_err(|_| "invalid --csv-blocks integer")?;
            let net = parse_btc_net(flag_value(rest, "--network").as_deref());

            let internal_x = parse_hex32(&internal_hex, "--internal-xonly")?;
            let refund_x = parse_hex32(&refund_hex, "--refund-xonly")?;
            let desc = TaprootLockDescriptor::derive(net, internal_x, refund_x, csv_blocks)
                .map_err(|e| e.to_string())?;

            println!(
                "{{\n  \"address\": \"{}\",\n  \"output_xonly\": \"{}\",\n  \"script_pubkey\": \"{}\",\n  \"control_block\": \"{}\",\n  \"merkle_root\": \"{}\"\n}}",
                cli_json_escape(&desc.address),
                hex::encode(&desc.output_xonly),
                hex::encode(&desc.script_pubkey),
                hex::encode(&desc.control_block),
                hex::encode(&desc.merkle_root),
            );
            Ok(())
        }
        "btc-status" => {
            let rpc_ep = flag_value(rest, "--rpc").ok_or("missing --rpc <host:port>")?;
            let mut client = BitcoinRpcClient::new(rpc_ep);
            if let Some(auth) = flag_value(rest, "--auth") {
                if let Some((u, p)) = auth.split_once(':') {
                    client = client.with_basic_auth(u, p);
                }
            }
            if let Some(proxy) = flag_value(rest, "--socks5") {
                client = client.with_socks5_proxy(proxy);
            }
            let height = client.get_block_count().map_err(|e| e.to_string())?;
            println!("{{\"btc_block_count\": {height}}}");
            Ok(())
        }
        "xmr-status" => {
            let rpc_ep = flag_value(rest, "--rpc").ok_or("missing --rpc <host:port>")?;
            let mut client = MoneroWalletRpcClient::new(rpc_ep);
            if let Some(auth) = flag_value(rest, "--auth") {
                if let Some((u, p)) = auth.split_once(':') {
                    client = client.with_basic_auth(u, p);
                }
            }
            if let Some(proxy) = flag_value(rest, "--socks5") {
                client = client.with_socks5_proxy(proxy);
            }
            let height = client.get_height().map_err(|e| e.to_string())?;
            let addr = client.get_address().map_err(|e| e.to_string())?;
            println!(
                "{{\"xmr_height\": {height}, \"xmr_address\": \"{}\"}}",
                cli_json_escape(&addr)
            );
            Ok(())
        }
        "maker-serve" => {
            let bind = flag_value(rest, "--bind").unwrap_or_else(|| "127.0.0.1:18800".to_string());
            let btc_sats: u64 = match flag_value(rest, "--btc-sats") {
                Some(s) => s.parse().map_err(|_| "invalid --btc-sats integer")?,
                None => 100_000,
            };
            let xmr_piconero: u64 = match flag_value(rest, "--xmr-piconero") {
                Some(s) => s.parse().map_err(|_| "invalid --xmr-piconero integer")?,
                None => 500_000_000_000,
            };
            let csv_blocks: u32 = match flag_value(rest, "--csv-blocks") {
                Some(s) => s.parse().map_err(|_| "invalid --csv-blocks integer")?,
                None => 144,
            };
            let btc_network = parse_btc_net(flag_value(rest, "--network").as_deref());
            let xmr_network = parse_xmr_net(flag_value(rest, "--xmr-network").as_deref());
            let context = flag_value(rest, "--context")
                .unwrap_or_else(|| "mastercoin-swap:stage-d:v1".to_string());

            let mut seed1 = [0u8; 32];
            let mut seed2 = [0u8; 32];
            let mut seed3 = [0u8; 32];
            fill_os_random(&mut seed1);
            fill_os_random(&mut seed2);
            fill_os_random(&mut seed3);
            let internal_sk = Scalar::from_be_bytes_mod_n(&seed1);
            let mut refund_sk = Scalar::from_be_bytes_mod_n(&seed2);
            let refund_xonly = mul_g_ct(refund_sk).x_only_bytes();
            let view_sk_scalar = ed_reduce_mod_l(U256::from_be_bytes(&seed3));
            let view_sk_le = view_sk_scalar.to_le_bytes();
            let xmr_view_pk = ed_point_to_bytes(ed_mul_g_ct(view_sk_scalar));
            for buf in [&mut seed1, &mut seed2, &mut seed3] {
                scrub_bytes(buf);
            }

            let journal_dir = flag_value(rest, "--journal-dir");
            let btc_rpc_ep = flag_value(rest, "--btc-rpc");
            let xmr_rpc_ep = flag_value(rest, "--xmr-rpc");
            let socks5 = flag_value(rest, "--socks5");
            let xmr_claim_dest = flag_value(rest, "--xmr-claim-dest");
            let btc_min_confs: u64 = match flag_value(rest, "--btc-min-confs") {
                Some(s) => s.parse().map_err(|_| "invalid --btc-min-confs integer")?,
                None => 1,
            };
            let xmr_min_confs: u64 = match flag_value(rest, "--xmr-min-confs") {
                Some(s) => s.parse().map_err(|_| "invalid --xmr-min-confs integer")?,
                None => 10,
            };

            let omni_pid_opt: Option<u32> = match flag_value(rest, "--omni-property-id") {
                Some(s) => Some(s.parse().map_err(|_| "invalid --omni-property-id integer")?),
                None => None,
            };
            let omni_amt_opt: Option<u64> = match flag_value(rest, "--omni-amount") {
                Some(s) => Some(s.parse().map_err(|_| "invalid --omni-amount integer")?),
                None => None,
            };
            let shielded_pool_opt = flag_value(rest, "--shielded-pool");

            let (asset_mode, maker_shielded_wallet) = if let Some(pool_addr) = shielded_pool_opt {
                if omni_pid_opt.is_some() || omni_amt_opt.is_some() {
                    return Err("cannot combine --shielded-pool with --omni-property-id".into());
                }
                if xmr_rpc_ep.is_none() {
                    return Err(
                        "shielded maker-serve requires --xmr-rpc <host:port> so Maker verifies confirmed XMR funding before locking shielded funds"
                            .into(),
                    );
                }
                let asset_id: u32 = flag_value(rest, "--shielded-asset-id")
                    .ok_or("missing --shielded-asset-id <u32> (0=sBTC, 1=sMSC, 31=sUSDT, ...)")?
                    .parse()
                    .map_err(|_| "invalid --shielded-asset-id integer")?;
                let shielded_amount: u64 = flag_value(rest, "--shielded-amount")
                    .ok_or("missing --shielded-amount <u64>")?
                    .parse()
                    .map_err(|_| "invalid --shielded-amount integer")?;
                let refund_epoch_delta: u32 = match flag_value(rest, "--shielded-refund-epochs") {
                    Some(s) => s.parse().map_err(|_| "invalid --shielded-refund-epochs integer")?,
                    None => 4,
                };
                let mut w_seed = load_seed_from_flags(
                    rest,
                    "--shielded-seed-file",
                    "--shielded-seed-env",
                    "--shielded-seed-hex",
                    "shielded maker wallet",
                )?;
                let mut wallet = ShieldedWallet::from_seed(&w_seed, pool_addr.clone());
                scrub_bytes(&mut w_seed);
                if let Some(ref px) = socks5 {
                    wallet = wallet.with_socks5_proxy(px.clone());
                }
                (
                    SwapAssetMode::ShieldedPool {
                        pool_addr,
                        asset_id,
                        shielded_amount,
                        refund_epoch_delta,
                    },
                    Some(Arc::new(Mutex::new(wallet))),
                )
            } else if let Some(property_id) = omni_pid_opt {
                let property_amount = omni_amt_opt
                    .ok_or("missing --omni-amount <u64> when --omni-property-id is set")?;
                (
                    SwapAssetMode::L1Omni {
                        property_id,
                        property_amount,
                    },
                    None,
                )
            } else {
                (SwapAssetMode::L1Btc, None)
            };

            let journal_dir = flag_value(rest, "--journal-dir");
            let btc_rpc_ep = flag_value(rest, "--btc-rpc");
            let xmr_rpc_ep = flag_value(rest, "--xmr-rpc");
            let socks5 = flag_value(rest, "--socks5");
            let xmr_claim_dest = flag_value(rest, "--xmr-claim-dest");
            let btc_min_confs: u64 = match flag_value(rest, "--btc-min-confs") {
                Some(s) => s.parse().map_err(|_| "invalid --btc-min-confs integer")?,
                None => 1,
            };
            let xmr_min_confs: u64 = match flag_value(rest, "--xmr-min-confs") {
                Some(s) => s.parse().map_err(|_| "invalid --xmr-min-confs integer")?,
                None => 10,
            };

            let cfg = MakerConfig {
                internal_sk,
                refund_xonly,
                xmr_view_pk,
                btc_network,
                xmr_network,
                btc_amount_sats: btc_sats,
                xmr_amount_piconero: xmr_piconero,
                csv_refund_blocks: csv_blocks,
                context,
            };

            let live_opt = if journal_dir.is_some() || btc_rpc_ep.is_some() || xmr_rpc_ep.is_some() {                let journal = match journal_dir {
                    Some(dir) => Some(SwapJournal::open(&dir).map_err(|e| e.to_string())?),
                    None => None,
                };
                let btc_rpc = btc_rpc_ep.map(|ep| {
                    let mut c = BitcoinRpcClient::new(ep);
                    if let Some(auth) = flag_value(rest, "--btc-auth") {
                        if let Some((u, p)) = auth.split_once(':') {
                            c = c.with_basic_auth(u, p);
                        }
                    }
                    if let Some(ref px) = socks5 {
                        c = c.with_socks5_proxy(px.clone());
                    }
                    c
                });
                let xmr_rpc = xmr_rpc_ep.map(|ep| {
                    let mut c = MoneroWalletRpcClient::new(ep);
                    if let Some(auth) = flag_value(rest, "--xmr-auth") {
                        if let Some((u, p)) = auth.split_once(':') {
                            c = c.with_basic_auth(u, p);
                        }
                    }
                    if let Some(ref px) = socks5 {
                        c = c.with_socks5_proxy(px.clone());
                    }
                    c
                });
                Some(MakerLiveBackend {                    journal,
                    btc_rpc,
                    xmr_rpc,
                    refund_sk: Some(refund_sk),
                    xmr_view_sk_le: Some(view_sk_le),
                    xmr_claim_dest_address: xmr_claim_dest,
                    btc_min_confs,
                    xmr_min_confs,
                    btc_fee_sats: 500,
                })
            } else {
                refund_sk.zeroize();
                None
            };

            let server = MakerSwapServer::start_with_mode(
                &bind,
                cfg,
                asset_mode,
                live_opt,
                maker_shielded_wallet,
            )
            .map_err(|e| e.to_string())?;            println!(
                "{{\"status\":\"listening\",\"bind\":\"{}\",\"protocol_fee_msc\":0}}",
                cli_json_escape(&server.bind_addr)
            );
            loop {
                thread::sleep(Duration::from_secs(60));
            }
        }
        "taker-swap" => {
            let maker = flag_value(rest, "--maker").ok_or("missing --maker <host:port>")?;
            let socks5 = flag_value(rest, "--socks5");
            let mut client = TakerSwapClient::new(maker);
            if let Some(ref proxy) = socks5 {
                client = client.with_socks5_proxy(proxy.clone());
            }
            let preview_quote = client.fetch_quote().map_err(|e| e.to_string())?;
            if let SwapAssetMode::ShieldedPool { .. } = preview_quote.asset_mode {
                // Fail closed unless Taker explicitly pins their trusted `--shielded-pool` + `--expected-pool-id`
                // AND supplies a persistent wallet seed (never generating an unsaved ephemeral seed!).
                let trusted_pool_addr = flag_value(rest, "--shielded-pool").ok_or(
                    "shielded taker-swap requires --shielded-pool <host:port> (never trusting Maker-supplied pool URLs)",
                )?;
                let expected_pool_hex = flag_value(rest, "--expected-pool-id").ok_or(
                    "shielded taker-swap requires --expected-pool-id <64hex> to prevent fake-pool substitution",
                )?;
                let expected_pool_id = parse_hex32(&expected_pool_hex, "--expected-pool-id")?;
                let mut w_seed = load_seed_from_flags(
                    rest,
                    "--shielded-seed-file",
                    "--shielded-seed-env",
                    "--shielded-seed-hex",
                    "shielded taker wallet (persistent seed required so claimed funds are never burned)",
                )?;
                let sub_acct: Option<u32> = match flag_value(rest, "--subaddress-account") {
                    Some(s) => Some(s.parse().map_err(|_| "invalid --subaddress-account integer")?),
                    None => None,
                };
                let mut wallet = ShieldedWallet::from_seed(&w_seed, trusted_pool_addr);
                scrub_bytes(&mut w_seed);
                if let Some(ref px) = socks5 {
                    wallet = wallet.with_socks5_proxy(px.clone());
                }
                let taker_xmr_rpc = flag_value(rest, "--xmr-rpc").map(|ep| {
                    let mut c = MoneroWalletRpcClient::new(ep);
                    if let Some(auth) = flag_value(rest, "--xmr-auth") {
                        if let Some((u, p)) = auth.split_once(':') {
                            c = c.with_basic_auth(u, p);
                        }
                    }
                    if let Some(ref px) = socks5 {
                        c = c.with_socks5_proxy(px.clone());
                    }
                    c
                });
                let (quote, proposal, lock_resp, settlement) = client
                    .execute_shielded_negotiation(
                        Arc::new(Mutex::new(wallet)),
                        expected_pool_id,
                        taker_xmr_rpc.as_ref(),
                        sub_acct,
                    )
                    .map_err(|e| e.to_string())?;
                println!(
                    "{{\n  \"asset_mode\": \"shielded\",\n  \"status\": \"{}\",\n  \"proposal_id\": \"{}\",\n  \"swap_id\": \"{}\",\n  \"shielded_pool_addr\": \"{}\",\n  \"expected_pool_id\": \"{}\",\n  \"shielded_asset_id\": {},\n  \"shielded_asset_symbol\": \"{}\",\n  \"shielded_amount\": {},\n  \"refund_epoch\": {},\n  \"xmr_lock_address\": \"{}\",\n  \"xmr_amount_piconero\": {},\n  \"cross_curve_secret_verified\": {}\n}}",
                    cli_json_escape(&settlement.status),
                    hex::encode(&proposal.proposal_id),
                    hex::encode(&lock_resp.shielded_swap_id),
                    cli_json_escape(&proposal.shielded_pool_addr),
                    hex::encode(&lock_resp.expected_pool_id),
                    proposal.shielded_asset_id,
                    shielded_asset_symbol(proposal.shielded_asset_id),
                    proposal.shielded_amount,
                    lock_resp.refund_epoch,
                    cli_json_escape(&proposal.xmr_lock_address),
                    quote.xmr_amount_piconero,
                    settlement.cross_curve_secret_verified
                );
                return Ok(());
            }

            let mut sh_seed = [0u8; 32];
            fill_os_random(&mut sh_seed);
            let sighash = sha256(&sh_seed);
            scrub_bytes(&mut sh_seed);
            let (quote, proposal, settlement) = client
                .execute_full_negotiation(sighash)
                .map_err(|e| e.to_string())?;
            let mode_extra = match quote.asset_mode {
                SwapAssetMode::L1Omni {
                    property_id,
                    property_amount,
                } => format!(
                    "  \"asset_mode\": \"l1_omni\",\n  \"omni_property_id\": {property_id},\n  \"omni_property_amount\": {property_amount},\n"
                ),
                _ => "  \"asset_mode\": \"l1_btc\",\n".to_string(),
            };
            println!(
                "{{\n{mode_extra}  \"status\": \"{}\",\n  \"swap_id\": \"{}\",\n  \"btc_p2tr_address\": \"{}\",\n  \"xmr_lock_address\": \"{}\",\n  \"btc_amount_sats\": {},\n  \"xmr_amount_piconero\": {},\n  \"cross_curve_secret_verified\": {}\n}}",
                cli_json_escape(&settlement.status),
                hex::encode(&proposal.swap_id),
                cli_json_escape(&proposal.btc_p2tr_address),
                cli_json_escape(&proposal.xmr_lock_address),
                quote.btc_amount_sats,
                quote.xmr_amount_piconero,
                settlement.cross_curve_secret_verified
            );
            Ok(())
        }
        "shielded-dex-swap" => {
            let pool = flag_value(rest, "--pool").ok_or("missing --pool <host:port>")?;
            let maker_asset_id: u32 = flag_value(rest, "--maker-asset-id")
                .ok_or("missing --maker-asset-id <u32>")?
                .parse()
                .map_err(|_| "invalid --maker-asset-id integer")?;
            let maker_amount: u64 = flag_value(rest, "--maker-amount")
                .ok_or("missing --maker-amount <u64>")?
                .parse()
                .map_err(|_| "invalid --maker-amount integer")?;
            let taker_asset_id: u32 = flag_value(rest, "--taker-asset-id")
                .ok_or("missing --taker-asset-id <u32>")?
                .parse()
                .map_err(|_| "invalid --taker-asset-id integer")?;
            let taker_amount: u64 = flag_value(rest, "--taker-amount")
                .ok_or("missing --taker-amount <u64>")?
                .parse()
                .map_err(|_| "invalid --taker-amount integer")?;
            let batched = rest.iter().any(|a| a == "--batched");
            let socks5 = flag_value(rest, "--socks5");

            let mut m_seed = load_seed_from_flags(
                rest,
                "--maker-seed-file",
                "--maker-seed-env",
                "--maker-seed-hex",
                "DEX maker wallet",
            )?;
            let mut t_seed = load_seed_from_flags(
                rest,
                "--taker-seed-file",
                "--taker-seed-env",
                "--taker-seed-hex",
                "DEX taker wallet",
            )?;
            let mut maker_w = ShieldedWallet::from_seed(&m_seed, pool.clone());
            let mut taker_w = ShieldedWallet::from_seed(&t_seed, pool);
            scrub_bytes(&mut m_seed);
            scrub_bytes(&mut t_seed);
            if let Some(ref px) = socks5 {
                maker_w = maker_w.with_socks5_proxy(px.clone());
                taker_w = taker_w.with_socks5_proxy(px.clone());
            }

            let (_, maker_sub) = maker_w.next_receiving_subaddress(0)?;
            let (_, taker_sub) = taker_w.next_receiving_subaddress(0)?;
            let digest = execute_2party_shielded_dex_swap(
                &mut maker_w,
                &ShieldedRecipient::Subaddress(maker_sub),
                maker_asset_id,
                maker_amount,
                &mut taker_w,
                &ShieldedRecipient::Subaddress(taker_sub),
                taker_asset_id,
                taker_amount,
                batched,
            )
            .map_err(|e| e.to_string())?;
            println!(
                "{{\n  \"ok\": true,\n  \"tx_digest\": \"{}\",\n  \"maker_sent_asset\": \"{}\",\n  \"maker_sent_amount\": {},\n  \"taker_sent_asset\": \"{}\",\n  \"taker_sent_amount\": {},\n  \"batched\": {}\n}}",
                hex::encode(&digest),
                shielded_asset_symbol(maker_asset_id),
                maker_amount,
                shielded_asset_symbol(taker_asset_id),
                taker_amount,
                batched
            );
            Ok(())
        }        "resume" | "refund" => {
            let force_refund = cmd == "refund";
            let journal_dir = flag_value(rest, "--journal-dir")
                .ok_or("missing --journal-dir <dir>")?;
            let swap_id_hex = flag_value(rest, "--swap-id")
                .ok_or("missing --swap-id <64hex>")?;
            let swap_id = parse_hex32(&swap_id_hex, "--swap-id")?;
            let btc_ep = flag_value(rest, "--btc-rpc")
                .ok_or("missing --btc-rpc <host:port>")?;            let socks5 = flag_value(rest, "--socks5");

            let mut btc_rpc = BitcoinRpcClient::new(btc_ep);
            if let Some(auth) = flag_value(rest, "--btc-auth") {
                if let Some((u, p)) = auth.split_once(':') {
                    btc_rpc = btc_rpc.with_basic_auth(u, p);
                }
            }
            if let Some(ref px) = socks5 {
                btc_rpc = btc_rpc.with_socks5_proxy(px.clone());
            }

            let xmr_rpc = flag_value(rest, "--xmr-rpc").map(|ep| {
                let mut c = MoneroWalletRpcClient::new(ep);
                if let Some(auth) = flag_value(rest, "--xmr-auth") {
                    if let Some((u, p)) = auth.split_once(':') {
                        c = c.with_basic_auth(u, p);
                    }
                }
                if let Some(ref px) = socks5 {
                    c = c.with_socks5_proxy(px.clone());
                }
                c
            });

            let journal = SwapJournal::open(&journal_dir).map_err(|e| e.to_string())?;
            let updated = resume_swap_from_journal(
                &journal,
                &swap_id,
                &btc_rpc,
                xmr_rpc.as_ref(),
                force_refund,
                Duration::from_secs(2),
                Duration::from_secs(600),
            )
            .map_err(|e| e.to_string())?;
            println!(
                "{{\n  \"swap_id\": \"{}\",\n  \"phase\": \"{}\",\n  \"btc_claim_txid\": {},\n  \"btc_refund_txid\": {},\n  \"xmr_sweep_txid\": {}\n}}",
                hex::encode(&updated.swap_id),
                updated.phase.as_str(),
                updated.btc_claim_txid.as_deref().map(|s| format!("\"{}\"", cli_json_escape(s))).unwrap_or_else(|| "null".to_string()),
                updated.btc_refund_txid.as_deref().map(|s| format!("\"{}\"", cli_json_escape(s))).unwrap_or_else(|| "null".to_string()),
                updated.xmr_sweep_txid.as_deref().map(|s| format!("\"{}\"", cli_json_escape(s))).unwrap_or_else(|| "null".to_string()),            );
            Ok(())
        }
        "list-swaps" => {
            let journal_dir = flag_value(rest, "--journal-dir")
                .ok_or("missing --journal-dir <dir>")?;
            let journal = SwapJournal::open(&journal_dir).map_err(|e| e.to_string())?;
            let recs = journal.list().map_err(|e| e.to_string())?;
            println!("[");
            for (idx, r) in recs.iter().enumerate() {
                let comma = if idx + 1 < recs.len() { "," } else { "" };
                println!(
                    "  {{\"swap_id\":\"{}\",\"role\":\"{}\",\"phase\":\"{}\",\"btc_p2tr_address\":\"{}\",\"xmr_lock_address\":\"{}\"}}{}",
                    hex::encode(&r.swap_id),
                    r.role.as_str(),
                    r.phase.as_str(),
                    cli_json_escape(&r.btc_p2tr_address),
                    cli_json_escape(&r.xmr_lock_address),                    comma
                );
            }
            println!("]");
            Ok(())
        }
        "privacy-check" => {
            let Some(proxy) = flag_value(rest, "--socks5") else {
                return Err("privacy-check requires --socks5 <host:port>".to_string());
            };
            let probe = mastercoin_swap::btc_rpc::probe_socks5(&proxy, 5_000);
            // Fail-closed check: an .onion target with no proxy must be
            // refused locally, before any DNS resolution is attempted.
            let onion_fail_closed = match mastercoin_swap::btc_rpc::connect_tcp_or_socks5(
                "privacycheck.onion:8332",
                None,
                500,
            ) {
                Err(e) => format!("{e}").contains(".onion"),
                Ok(_) => false,
            };
            let isolation_ready = probe.reachable && probe.rfc1929_supported;
            println!(
                "{{\"socks5_proxy\":\"{}\",\"reachable\":{},\"no_auth_supported\":{},\"rfc1929_supported\":{},\"stream_isolation_ready\":{},\"onion_fail_closed\":{},\"error\":{}}}",
                proxy,
                probe.reachable,
                probe.no_auth_supported,
                probe.rfc1929_supported,
                isolation_ready,
                onion_fail_closed,
                match &probe.error {
                    Some(e) => format!("\"{}\"", json_escape(e)),
                    None => "null".to_string(),
                }
            );
            if probe.reachable {
                Ok(())
            } else {
                Err(format!(
                    "SOCKS5 proxy {proxy} unreachable: {}",
                    probe.error.unwrap_or_else(|| "unknown error".to_string())
                ))
            }
        }
        other => Err(format!("unknown subcommand '{other}'. Run with --help.")),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
