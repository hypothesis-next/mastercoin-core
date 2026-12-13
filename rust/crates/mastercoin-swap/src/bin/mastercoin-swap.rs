//! `mastercoin-swap` — Pair-agnostic Maker/Taker CLI for trustless atomic swaps
//! (BTC Taproot / Omni Property <-> Monero Stagenet/Mainnet, with optional SOCKS5/Tor).
//!
//! Zero external dependencies; ready for Issue #30 Stage D live Signet <-> Stagenet execution.

use std::env;
use std::process::ExitCode;

use std::thread;
use std::time::Duration;

use mastercoin_swap::btc_rpc::BitcoinRpcClient;
use mastercoin_swap::daemon::{MakerConfig, MakerSwapServer, TakerSwapClient};
use mastercoin_swap::dleq::{
    ed_mul_g_ct, ed_point_to_bytes, fill_os_random, generate_adaptor_secret,
    prove_cross_curve_dleq, verify_cross_curve_dleq, DEFAULT_DLEQ_ROUNDS, U256,
};
use mastercoin_swap::monero_leg::{
    encode_monero_standard_address, MoneroNetwork, MoneroWalletRpcClient,
};
use mastercoin_swap::secp340::{mul_g_ct, Scalar};
use mastercoin_swap::taproot_leg::{TaprootLockDescriptor, TaprootNetwork};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;

fn usage() -> &'static str {
    "mastercoin-swap — Pair-agnostic Atomic Swap CLI (Issue #30 Stage D)\n\n\
USAGE:\n\
  mastercoin-swap keygen [--network signet|mainnet|regtest] [--xmr-network stagenet|mainnet|testnet] [--context <str>]\n\
      Generate a fresh 192-bit cross-curve adaptor secret (T_secp, T_ed), run and verify a\n\
      128-round Mastercoin:CrossCurveDLEQ:v2 proof, and print deterministic P2TR + Monero lock info.\n\n\
  mastercoin-swap derive-taproot --internal-xonly <64hex> --refund-xonly <64hex> --csv-blocks <u32> [--network signet|mainnet|regtest]\n\
      Derive a deterministic BIP-341 P2TR Taproot adaptor-lock address, scriptPubKey, and control block.\n\n\
  mastercoin-swap maker-serve [--bind 127.0.0.1:18800] [--btc-sats 100000] [--xmr-piconero 500000000000]\n\
                              [--csv-blocks 144] [--network signet|mainnet|regtest] [--xmr-network stagenet|mainnet|testnet]\n\
      Start an interactive Stage D Maker coordination daemon (GET /swap/quote, POST /swap/propose, POST /swap/settle).\n\n\
  mastercoin-swap taker-swap --maker <host:port> [--socks5 <127.0.0.1:9050>]\n\
      Execute a full Stage D Taker negotiation (quote -> 128-round DLEQ -> adaptor preverify -> settle) directly or over Tor.\n\n\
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
                ctx,
                hex::encode(&t_secp),
                hex::encode(&t_ed),
                desc.address,
                xmr_addr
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
                desc.address,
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
            println!("{{\"xmr_height\": {height}, \"xmr_address\": \"{addr}\"}}");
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
            let xmr_view_pk = ed_point_to_bytes(ed_mul_g_ct(U256::from_be_bytes(&seed3)));
            refund_sk.zeroize();
            for buf in [&mut seed1, &mut seed2, &mut seed3] {
                for b in buf.iter_mut() {
                    unsafe { core::ptr::write_volatile(b, 0) };
                }
            }
            core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);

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
            let server = MakerSwapServer::start(&bind, cfg).map_err(|e| e.to_string())?;
            println!(
                "{{\"status\":\"listening\",\"bind\":\"{}\",\"protocol_fee_msc\":0}}",
                server.bind_addr
            );
            loop {
                thread::sleep(Duration::from_secs(60));
            }
        }
        "taker-swap" => {
            let maker = flag_value(rest, "--maker").ok_or("missing --maker <host:port>")?;
            let mut client = TakerSwapClient::new(maker);
            if let Some(proxy) = flag_value(rest, "--socks5") {
                client = client.with_socks5_proxy(proxy);
            }
            let mut sh_seed = [0u8; 32];
            fill_os_random(&mut sh_seed);
            let sighash = sha256(&sh_seed);
            let (quote, proposal, settlement) = client
                .execute_full_negotiation(sighash)
                .map_err(|e| e.to_string())?;
            println!(
                "{{\n  \"status\": \"{}\",\n  \"swap_id\": \"{}\",\n  \"btc_p2tr_address\": \"{}\",\n  \"xmr_lock_address\": \"{}\",\n  \"btc_amount_sats\": {},\n  \"xmr_amount_piconero\": {},\n  \"cross_curve_secret_verified\": {}\n}}",
                settlement.status,
                hex::encode(&proposal.swap_id),
                proposal.btc_p2tr_address,
                proposal.xmr_lock_address,
                quote.btc_amount_sats,
                quote.xmr_amount_piconero,
                settlement.cross_curve_secret_verified
            );
            Ok(())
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
