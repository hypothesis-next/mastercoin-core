//! CLI for `mastercoin-issuer` (Phase 5 #11 — Managed-Property / Private Stablecoin Issuer Tooling).

use std::env;
use std::net::SocketAddr;
use std::process::ExitCode;

use mastercoin_issuer::rpc_client::jsonrpc_has_error;
use mastercoin_issuer::{
    add_delegate, batch_send_to_many, burn_revoke, enable_freezing, fetch_compliance_report,
    freeze_address, issue_managed_property, mint_grant, remove_delegate, unfreeze_address,
    IssuerFunding, ProxyRpcClient,
};
use mastercoin_tx::{BuiltTransaction, SecretKey, SendToManyRecipient, SpendingKind, UtxoInput};
use mastercoin_wire::{hex, Address, OutPoint};

fn usage() {
    eprintln!(
        "mastercoin-issuer — operational CLI for managed-property / private stablecoin issuers

Usage:
  mastercoin-issuer report --proxy <host:port> --api-key <key> --property <id> [--auditor-view-key <id>]
  mastercoin-issuer issue-managed --name <name> [--category <c>] [--subcategory <s>] [--url <u>] [--data <d>] [--ecosystem 1] [--divisible] <funding-flags> [<broadcast-flags>]
  mastercoin-issuer enable-freezing --property <id> <funding-flags> [<broadcast-flags>]
  mastercoin-issuer mint --property <id> --amount <willets> [--to <addr>] [--memo <text>] <funding-flags> [<broadcast-flags>]
  mastercoin-issuer burn --property <id> --amount <willets> [--memo <text>] <funding-flags> [<broadcast-flags>]
  mastercoin-issuer freeze --property <id> --target <addr> <funding-flags> [<broadcast-flags>]
  mastercoin-issuer unfreeze --property <id> --target <addr> <funding-flags> [<broadcast-flags>]
  mastercoin-issuer add-delegate --property <id> --delegate <addr> <funding-flags> [<broadcast-flags>]
  mastercoin-issuer remove-delegate --property <id> --delegate <addr> <funding-flags> [<broadcast-flags>]
  mastercoin-issuer batch-pay --property <id> --pay <addr:willets> [--pay <addr:willets> ...] [--allow-large-op-return] <funding-flags> [<broadcast-flags>]

Funding flags:
  --utxo <txid:vout:sats:kind[:wif]>       Issuer UTXO (repeatable; kind: p2wpkh|p2sh-p2wpkh|p2pkh)
  --fee-utxo <txid:vout:sats:kind[:wif]>   Optional fee-sponsor UTXO (repeatable)
  --change <address>                       Change address
  --rate <sat/vB>                          Target fee rate (default: 10)

Optional broadcast flags (omit for air-gapped dry-run):
  --proxy <host:port> --api-key <key> --broadcast
"
    );
}

fn parse_utxo(spec: &str) -> Result<UtxoInput, String> {
    let parts: Vec<&str> = spec.split(':').collect();
    if parts.len() != 4 && parts.len() != 5 {
        return Err(format!("invalid --utxo '{}'", spec));
    }
    let outpoint = OutPoint::from_display_hex(
        parts[0],
        parts[1].parse::<u32>().map_err(|_| "invalid vout")?,
    )
    .map_err(|e| e.to_string())?;
    let value_sats = parts[2].parse::<u64>().map_err(|_| "invalid sats")?;
    let kind = SpendingKind::from_str_name(parts[3])?;
    let secret_key = if parts.len() == 5 && !parts[4].is_empty() {
        Some(SecretKey::from_wif(parts[4])?)
    } else {
        None
    };
    Ok(UtxoInput {
        outpoint,
        value_sats,
        kind,
        secret_key,
    })
}

struct CommonFlags {
    funding: IssuerFunding,
    proxy: Option<SocketAddr>,
    api_key: Option<String>,
    broadcast: bool,
}

fn finish_tx(built: &BuiltTransaction, flags: &CommonFlags) -> Result<(), String> {
    let raw_hex = hex::encode(&built.tx.serialize());
    let broadcast_resp = if flags.broadcast {
        if !built.signed {
            return Err("cannot --broadcast an unsigned transaction".to_string());
        }
        let addr = flags.proxy.ok_or("--proxy is required with --broadcast")?;
        let key = flags
            .api_key
            .as_deref()
            .ok_or("--api-key is required with --broadcast")?;
        let client = ProxyRpcClient::new(addr, key);
        let resp = client.send_raw_transaction(&raw_hex)?;
        if resp.status_code != 200 || jsonrpc_has_error(&resp.body) {
            return Err(format!(
                "broadcast rejected (HTTP {}): {}",
                resp.status_code,
                resp.body.trim()
            ));
        }
        Some(format!(
            "{{\"http_status\":{},\"body\":{}}}",
            resp.status_code,
            resp.body.trim()
        ))
    } else {
        None
    };

    println!(
        "{{\"txid\":\"{}\",\"signed\":{},\"payload_hex\":\"{}\",\"fee_sats\":{},\"vsize\":{},\"raw_tx_hex\":\"{}\",\"broadcast\":{}}}",
        built.tx.txid_hex(),
        built.signed,
        built.payload_hex,
        built.fee_sats,
        built.actual_vsize,
        raw_hex,
        broadcast_resp.as_deref().unwrap_or("null")
    );
    Ok(())
}

fn parse_common_and_run(cmd: &str, args: &[String]) -> Result<(), String> {
    let mut property_id: Option<u32> = None;
    let mut amount: Option<u64> = None;
    let mut to_addr: Option<Address> = None;
    let mut delegate_addr: Option<Address> = None;
    let mut target_addr: Option<String> = None;
    let mut batch_recipients: Vec<SendToManyRecipient> = Vec::new();
    let mut allow_large_op_return = false;
    let mut memo = String::new();
    let mut name = String::new();
    let mut category = String::new();
    let mut subcategory = String::new();
    let mut url = String::new();
    let mut data = String::new();
    let mut ecosystem: u8 = 1;
    let mut property_type: u16 = 2; // divisible by default for stablecoins
    let mut auditor_vk: Option<String> = None;

    let mut issuer_inputs = Vec::new();
    let mut fee_inputs = Vec::new();
    let mut change_address: Option<Address> = None;
    let mut rate: u64 = 10;
    let mut proxy: Option<SocketAddr> = None;
    let mut api_key: Option<String> = None;
    let mut broadcast = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--property" => {
                i += 1;
                property_id = Some(
                    args.get(i)
                        .ok_or("missing --property")?
                        .parse()
                        .map_err(|_| "invalid --property")?,
                );
            }
            "--amount" => {
                i += 1;
                amount = Some(
                    args.get(i)
                        .ok_or("missing --amount")?
                        .parse()
                        .map_err(|_| "invalid --amount")?,
                );
            }
            "--to" => {
                i += 1;
                to_addr = Some(
                    Address::parse(args.get(i).ok_or("missing --to")?)
                        .map_err(|e| e.to_string())?,
                );
            }
            "--delegate" => {
                i += 1;
                delegate_addr = Some(
                    Address::parse(args.get(i).ok_or("missing --delegate")?)
                        .map_err(|e| e.to_string())?,
                );
            }
            "--pay" => {
                i += 1;
                let spec = args.get(i).ok_or("missing --pay")?;
                let (addr_str, amt_str) = spec
                    .split_once(':')
                    .ok_or_else(|| format!("invalid --pay '{}' (expected addr:willets)", spec))?;
                let address = Address::parse(addr_str).map_err(|e| e.to_string())?;
                let amt = amt_str
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --pay amount '{}'", amt_str))?;
                batch_recipients.push(SendToManyRecipient {
                    address,
                    amount: amt,
                    reference_amount_sats: None,
                });
            }
            "--allow-large-op-return" => allow_large_op_return = true,
            "--target" => {
                i += 1;
                target_addr = Some(args.get(i).ok_or("missing --target")?.clone());
            }
            "--memo" => {
                i += 1;
                memo = args.get(i).ok_or("missing --memo")?.clone();
            }
            "--name" => {
                i += 1;
                name = args.get(i).ok_or("missing --name")?.clone();
            }
            "--category" => {
                i += 1;
                category = args.get(i).ok_or("missing --category")?.clone();
            }
            "--subcategory" => {
                i += 1;
                subcategory = args.get(i).ok_or("missing --subcategory")?.clone();
            }
            "--url" => {
                i += 1;
                url = args.get(i).ok_or("missing --url")?.clone();
            }
            "--data" => {
                i += 1;
                data = args.get(i).ok_or("missing --data")?.clone();
            }
            "--ecosystem" => {
                i += 1;
                ecosystem = args
                    .get(i)
                    .ok_or("missing --ecosystem")?
                    .parse()
                    .map_err(|_| "invalid --ecosystem")?;
            }
            "--indivisible" => property_type = 1,
            "--divisible" => property_type = 2,
            "--auditor-view-key" => {
                i += 1;
                auditor_vk = Some(args.get(i).ok_or("missing --auditor-view-key")?.clone());
            }
            "--utxo" => {
                i += 1;
                issuer_inputs.push(parse_utxo(args.get(i).ok_or("missing --utxo")?)?);
            }
            "--fee-utxo" => {
                i += 1;
                fee_inputs.push(parse_utxo(args.get(i).ok_or("missing --fee-utxo")?)?);
            }
            "--change" => {
                i += 1;
                change_address = Some(
                    Address::parse(args.get(i).ok_or("missing --change")?)
                        .map_err(|e| e.to_string())?,
                );
            }
            "--rate" => {
                i += 1;
                rate = args
                    .get(i)
                    .ok_or("missing --rate")?
                    .parse()
                    .map_err(|_| "invalid --rate")?;
            }
            "--proxy" => {
                i += 1;
                proxy = Some(
                    args.get(i)
                        .ok_or("missing --proxy")?
                        .parse()
                        .map_err(|_| "invalid --proxy SocketAddr")?,
                );
            }
            "--api-key" => {
                i += 1;
                api_key = Some(args.get(i).ok_or("missing --api-key")?.clone());
            }
            "--broadcast" => broadcast = true,
            other => return Err(format!("unknown flag '{}'", other)),
        }
        i += 1;
    }

    if cmd == "report" {
        let addr = proxy.ok_or("--proxy is required")?;
        let key = api_key.ok_or("--api-key is required")?;
        let pid = property_id.ok_or("--property is required")?;
        let client = ProxyRpcClient::new(addr, key);
        let rep = fetch_compliance_report(&client, pid, auditor_vk)?;
        println!("{}", rep.to_json());
        return Ok(());
    }

    let change = change_address.ok_or("--change is required")?;
    let common = CommonFlags {
        funding: IssuerFunding::new(issuer_inputs, fee_inputs, change, rate),
        proxy,
        api_key,
        broadcast,
    };

    let built = match cmd {
        "issue-managed" => issue_managed_property(
            ecosystem,
            property_type,
            &category,
            &subcategory,
            &name,
            &url,
            &data,
            &common.funding,
        )?,
        "enable-freezing" => {
            enable_freezing(property_id.ok_or("--property is required")?, &common.funding)?
        }
        "mint" => mint_grant(
            property_id.ok_or("--property is required")?,
            amount.ok_or("--amount is required")?,
            &memo,
            to_addr,
            &common.funding,
        )?,
        "burn" => burn_revoke(
            property_id.ok_or("--property is required")?,
            amount.ok_or("--amount is required")?,
            &memo,
            &common.funding,
        )?,
        "freeze" => freeze_address(
            property_id.ok_or("--property is required")?,
            &target_addr.ok_or("--target is required")?,
            &common.funding,
        )?,
        "unfreeze" => unfreeze_address(
            property_id.ok_or("--property is required")?,
            &target_addr.ok_or("--target is required")?,
            &common.funding,
        )?,
        "add-delegate" => add_delegate(
            property_id.ok_or("--property is required")?,
            delegate_addr.ok_or("--delegate is required")?,
            &common.funding,
        )?,
        "remove-delegate" => remove_delegate(
            property_id.ok_or("--property is required")?,
            delegate_addr.ok_or("--delegate is required")?,
            &common.funding,
        )?,
        "batch-pay" => batch_send_to_many(
            property_id.ok_or("--property is required")?,
            batch_recipients,
            allow_large_op_return,
            &common.funding,
        )?,
        other => return Err(format!("unknown subcommand '{}'", other)),
    };

    finish_tx(&built, &common)
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        usage();
        return ExitCode::FAILURE;
    }
    let cmd = args[1].as_str();
    if matches!(cmd, "-h" | "--help" | "help") {
        usage();
        return ExitCode::SUCCESS;
    }
    match parse_common_and_run(cmd, &args[2..]) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {}", e);
            ExitCode::FAILURE
        }
    }
}
