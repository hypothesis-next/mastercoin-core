//! CLI for `mastercoin-issuer` (Phase 5 #11 — Managed-Property / Private Stablecoin Issuer Tooling).

use std::env;
use std::net::SocketAddr;
use std::process::ExitCode;

use mastercoin_issuer::rpc_client::jsonrpc_has_error;
use mastercoin_issuer::{
    add_delegate, attest_price, batch_send_to_many, bind_pq_recovery, burn_revoke, change_issuer,
    deposit_bond, disable_freezing, enable_freezing, fetch_compliance_report, freeze_address,
    issue_against_bond,
    issue_managed_property, issue_pegged_property, mint_grant, redeem_request, remove_delegate,
    unfreeze_address, update_oracle_set, withdraw_bond, IssuerFunding, ProxyRpcClient,
};
use mastercoin_tx::{
    BuiltTransaction, QuantumHygienePolicy, SecretKey, SendToManyRecipient, SpendingKind, UtxoInput,
};
use mastercoin_wire::pq_hash::McqrScheme;
use mastercoin_wire::{hex, Address, BondWithdrawAction, OutPoint, PegConfig, PegMode};

fn usage() {
    eprintln!(
        "mastercoin-issuer — operational CLI for managed-property / private stablecoin issuers

Usage:
  mastercoin-issuer report --proxy <host:port> --api-key <key> --property <id> [--auditor-view-key <id>]
  mastercoin-issuer issue-managed --name <name> [--category <c>] [--subcategory <s>] [--url <u>] [--data <d>] [--ecosystem 1] [--divisible] <funding-flags> [<broadcast-flags>]
  mastercoin-issuer enable-freezing --property <id> <funding-flags> [<broadcast-flags>]
  mastercoin-issuer disable-freezing --property <id> <funding-flags> [<broadcast-flags>]
  mastercoin-issuer mint --property <id> --amount <willets> [--to <addr>] [--memo <text>] <funding-flags> [<broadcast-flags>]
  mastercoin-issuer burn --property <id> --amount <willets> [--memo <text>] <funding-flags> [<broadcast-flags>]
  mastercoin-issuer freeze --property <id> --target <addr> <funding-flags> [<broadcast-flags>]
  mastercoin-issuer unfreeze --property <id> --target <addr> <funding-flags> [<broadcast-flags>]
  mastercoin-issuer change-issuer --property <id> --new-issuer <addr> <funding-flags> [<broadcast-flags>]
  mastercoin-issuer add-delegate --property <id> --delegate <addr> <funding-flags> [<broadcast-flags>]
  mastercoin-issuer remove-delegate --property <id> --delegate <addr> <funding-flags> [<broadcast-flags>]
  mastercoin-issuer bind-pq-recovery --pq-root <64hex> [--scheme <wots-merkle|slh-dsa|qsb-sha256>] <funding-flags> [<broadcast-flags>]
  mastercoin-issuer batch-pay --property <id> --pay <addr:willets> [--pay <addr:willets> ...] [--allow-large-op-return] <funding-flags> [<broadcast-flags>]
  mastercoin-issuer issue-pegged --name <name> --peg-mode <phase-a|phase-b> --bond-property <id> [--ratio-num <n> --ratio-den <d>] [--coverage-bps <bps>] --epoch-blocks <n> --min-redeem <willets> --withdraw-delay <n> [--oracle-threshold <t> --oracle <addr> ...] <funding-flags> [<broadcast-flags>]
  mastercoin-issuer deposit-bond --property <id> --amount <willets> <funding-flags> [<broadcast-flags>]
  mastercoin-issuer issue-against-bond --property <id> --amount <willets> <funding-flags> [<broadcast-flags>]
  mastercoin-issuer redeem-request --property <id> --amount <willets> <funding-flags> [<broadcast-flags>]
  mastercoin-issuer withdraw-bond --property <id> --amount <willets> --action <request|execute|cancel> <funding-flags> [<broadcast-flags>]
  mastercoin-issuer attest-price --property <id> --price <1e8> --backed-supply <willets> <funding-flags> [<broadcast-flags>]
  mastercoin-issuer update-oracles --property <id> --oracle-threshold <t> --oracle <addr> [--oracle <addr> ...] <funding-flags> [<broadcast-flags>]

Funding flags:
  --utxo <txid:vout:sats:kind[:wif]>       Issuer UTXO (repeatable; kind: p2tr|p2wpkh|p2sh-p2wpkh|p2pkh)
  --fee-utxo <txid:vout:sats:kind[:wif]>   Optional fee-sponsor UTXO (repeatable)
  --change <address>                       Change address
  --rate <sat/vB>                          Target fee rate (default: 10)
  --quantum-safe-hygiene                   Enforce StrictAtRest hygiene (reject P2TR & key reuse)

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

#[derive(Debug)]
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

fn parse_pq_root_hex(raw: &str) -> Result<[u8; 32], String> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 {
        return Err("--pq-root must be exactly 64 hex characters (32 bytes)".to_string());
    }
    let decoded = hex::decode(trimmed).map_err(|_| "--pq-root is not valid hexadecimal".to_string())?;
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&decoded);
    if arr == [0u8; 32] {
        return Err("--pq-root must not be all-zero".to_string());
    }
    Ok(arr)
}

fn parse_mcqr_scheme(raw: &str) -> Result<McqrScheme, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 32 {
        return Err("--scheme must be 1..=32 characters".to_string());
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "wots-merkle" | "wots-merkle-sha256" | "hash-merkle" | "1" => {
            Ok(McqrScheme::HashMerkleWotsSha256)
        }
        "slh-dsa" | "slh-dsa-sha2-128s" | "2" => Ok(McqrScheme::SlhDsaSha2_128s),
        "qsb-sha256" | "qsb-script-sha256" | "qsb" | "3" => Ok(McqrScheme::QsbScriptSha256),
        other => Err(format!(
            "unknown --scheme '{}' (expected wots-merkle, slh-dsa, or qsb-sha256)",
            other
        )),
    }
}

fn parse_common_and_build(
    cmd: &str,
    args: &[String],
) -> Result<Option<(BuiltTransaction, CommonFlags)>, String> {
    let mut property_id: Option<u32> = None;
    let mut amount: Option<u64> = None;
    let mut to_addr: Option<Address> = None;
    let mut new_issuer_addr: Option<Address> = None;
    let mut delegate_addr: Option<Address> = None;
    let mut target_addr: Option<String> = None;
    let mut pq_root: Option<[u8; 32]> = None;
    let mut pq_scheme = McqrScheme::HashMerkleWotsSha256;
    let mut quantum_safe_hygiene = false;
    let mut batch_recipients: Vec<SendToManyRecipient> = Vec::new();
    let mut allow_large_op_return = false;
    let mut peg_mode: Option<PegMode> = None;
    let mut bond_property: Option<u32> = None;
    let mut ratio_num: u64 = 0;
    let mut ratio_den: u64 = 0;
    let mut coverage_bps: u16 = 0;
    let mut epoch_blocks: Option<u16> = None;
    let mut min_redeem: Option<u64> = None;
    let mut withdraw_delay: Option<u16> = None;
    let mut oracle_threshold: u8 = 0;
    let mut oracles: Vec<String> = Vec::new();
    let mut withdraw_action: Option<BondWithdrawAction> = None;
    let mut price_1e8: Option<u64> = None;
    let mut backed_supply: Option<u64> = None;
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
            "--new-issuer" => {
                i += 1;
                new_issuer_addr = Some(
                    Address::parse(args.get(i).ok_or("missing --new-issuer")?)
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
            "--pq-root" => {
                i += 1;
                pq_root = Some(parse_pq_root_hex(args.get(i).ok_or("missing --pq-root")?)?);
            }
            "--scheme" => {
                i += 1;
                pq_scheme = parse_mcqr_scheme(args.get(i).ok_or("missing --scheme")?)?;
            }
            "--quantum-safe-hygiene" => quantum_safe_hygiene = true,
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
            "--peg-mode" => {
                i += 1;
                peg_mode = Some(match args
                    .get(i)
                    .ok_or("missing --peg-mode")?
                    .to_ascii_lowercase()
                    .as_str()
                {
                    "phase-a" | "phase_a" | "a" | "1" => PegMode::PhaseA,
                    "phase-b" | "phase_b" | "b" | "2" => PegMode::PhaseB,
                    other => {
                        return Err(format!(
                            "invalid --peg-mode '{}' (use phase-a or phase-b)",
                            other
                        ))
                    }
                });
            }
            "--bond-property" => {
                i += 1;
                bond_property = Some(
                    args.get(i)
                        .ok_or("missing --bond-property")?
                        .parse()
                        .map_err(|_| "invalid --bond-property")?,
                );
            }
            "--ratio-num" => {
                i += 1;
                ratio_num = args
                    .get(i)
                    .ok_or("missing --ratio-num")?
                    .parse()
                    .map_err(|_| "invalid --ratio-num")?;
            }
            "--ratio-den" => {
                i += 1;
                ratio_den = args
                    .get(i)
                    .ok_or("missing --ratio-den")?
                    .parse()
                    .map_err(|_| "invalid --ratio-den")?;
            }
            "--coverage-bps" => {
                i += 1;
                coverage_bps = args
                    .get(i)
                    .ok_or("missing --coverage-bps")?
                    .parse()
                    .map_err(|_| "invalid --coverage-bps")?;
            }
            "--epoch-blocks" => {
                i += 1;
                epoch_blocks = Some(
                    args.get(i)
                        .ok_or("missing --epoch-blocks")?
                        .parse()
                        .map_err(|_| "invalid --epoch-blocks")?,
                );
            }
            "--min-redeem" => {
                i += 1;
                min_redeem = Some(
                    args.get(i)
                        .ok_or("missing --min-redeem")?
                        .parse()
                        .map_err(|_| "invalid --min-redeem")?,
                );
            }
            "--withdraw-delay" => {
                i += 1;
                withdraw_delay = Some(
                    args.get(i)
                        .ok_or("missing --withdraw-delay")?
                        .parse()
                        .map_err(|_| "invalid --withdraw-delay")?,
                );
            }
            "--oracle-threshold" => {
                i += 1;
                oracle_threshold = args
                    .get(i)
                    .ok_or("missing --oracle-threshold")?
                    .parse()
                    .map_err(|_| "invalid --oracle-threshold")?;
            }
            "--oracle" => {
                i += 1;
                let addr = args.get(i).ok_or("missing --oracle")?;
                Address::parse(addr).map_err(|e| format!("invalid --oracle '{}': {}", addr, e))?;
                oracles.push(addr.clone());
            }
            "--action" => {
                i += 1;
                withdraw_action = Some(match args
                    .get(i)
                    .ok_or("missing --action")?
                    .to_ascii_lowercase()
                    .as_str()
                {
                    "request" | "0" => BondWithdrawAction::Request,
                    "execute" | "1" => BondWithdrawAction::Execute,
                    "cancel" | "2" => BondWithdrawAction::Cancel,
                    other => {
                        return Err(format!(
                            "invalid --action '{}' (use request, execute, or cancel)",
                            other
                        ))
                    }
                });
            }
            "--price" => {
                i += 1;
                price_1e8 = Some(
                    args.get(i)
                        .ok_or("missing --price")?
                        .parse()
                        .map_err(|_| "invalid --price")?,
                );
            }
            "--backed-supply" => {
                i += 1;
                backed_supply = Some(
                    args.get(i)
                        .ok_or("missing --backed-supply")?
                        .parse()
                        .map_err(|_| "invalid --backed-supply")?,
                );
            }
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
        return Ok(None);
    }

    let change = change_address.ok_or("--change is required")?;
    let policy = if quantum_safe_hygiene {
        QuantumHygienePolicy::StrictAtRest
    } else {
        QuantumHygienePolicy::Permissive
    };
    let common = CommonFlags {
        funding: IssuerFunding::new(issuer_inputs, fee_inputs, change, rate)
            .with_quantum_hygiene(policy),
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
        "disable-freezing" => {
            disable_freezing(property_id.ok_or("--property is required")?, &common.funding)?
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
        "change-issuer" => change_issuer(
            property_id.ok_or("--property is required")?,
            new_issuer_addr.ok_or("--new-issuer is required")?,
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
        "bind-pq-recovery" => bind_pq_recovery(
            pq_scheme,
            pq_root.ok_or("--pq-root is required")?,
            &common.funding,
        )?,
        "batch-pay" => batch_send_to_many(
            property_id.ok_or("--property is required")?,
            batch_recipients,
            allow_large_op_return,
            &common.funding,
        )?,
        "issue-pegged" => {
            let peg = PegConfig {
                mode: peg_mode.ok_or("--peg-mode is required")?,
                bond_property: bond_property.ok_or("--bond-property is required")?,
                ratio_num,
                ratio_den,
                coverage_buffer_bps: coverage_bps,
                epoch_blocks: epoch_blocks.ok_or("--epoch-blocks is required")?,
                min_redeem: min_redeem.ok_or("--min-redeem is required")?,
                withdraw_delay_blocks: withdraw_delay.ok_or("--withdraw-delay is required")?,
                oracle_threshold,
                oracles,
            };
            issue_pegged_property(
                ecosystem,
                property_type,
                &category,
                &subcategory,
                &name,
                &url,
                &data,
                peg,
                &common.funding,
            )?
        }
        "deposit-bond" => deposit_bond(
            property_id.ok_or("--property is required")?,
            amount.ok_or("--amount is required")?,
            &common.funding,
        )?,
        "issue-against-bond" => issue_against_bond(
            property_id.ok_or("--property is required")?,
            amount.ok_or("--amount is required")?,
            &common.funding,
        )?,
        "redeem-request" => redeem_request(
            property_id.ok_or("--property is required")?,
            amount.ok_or("--amount is required")?,
            &common.funding,
        )?,
        "withdraw-bond" => withdraw_bond(
            property_id.ok_or("--property is required")?,
            amount.ok_or("--amount is required")?,
            withdraw_action.ok_or("--action is required")?,
            &common.funding,
        )?,
        "attest-price" => attest_price(
            property_id.ok_or("--property is required")?,
            price_1e8.ok_or("--price is required")?,
            backed_supply.ok_or("--backed-supply is required")?,
            &common.funding,
        )?,
        "update-oracles" => update_oracle_set(
            property_id.ok_or("--property is required")?,
            oracle_threshold,
            oracles,
            &common.funding,
        )?,
        other => return Err(format!("unknown subcommand '{}'", other)),
    };

    Ok(Some((built, common)))
}

fn parse_common_and_run(cmd: &str, args: &[String]) -> Result<(), String> {
    if let Some((built, common)) = parse_common_and_build(cmd, args)? {
        finish_tx(&built, &common)?;
    }
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;
    use mastercoin_wire::{Network, OmniPayload};

    #[test]
    fn test_cli_quantum_hygiene_change_issuer_and_bind_pq_recovery() {
        let issuer_sk = SecretKey::from_bytes([0x21; 32], Network::Regtest).unwrap();
        let change_sk = SecretKey::from_bytes([0x22; 32], Network::Regtest).unwrap();
        let next_sk = SecretKey::from_bytes([0x23; 32], Network::Regtest).unwrap();
        let p2tr_sk = SecretKey::from_bytes([0x24; 32], Network::Regtest).unwrap();

        let issuer_addr =
            Address::p2wpkh_from_pubkey(&issuer_sk.compressed_pubkey(), Network::Regtest).encode();
        let change_addr =
            Address::p2wpkh_from_pubkey(&change_sk.compressed_pubkey(), Network::Regtest).encode();
        let next_addr =
            Address::p2wpkh_from_pubkey(&next_sk.compressed_pubkey(), Network::Regtest).encode();
        let p2tr_addr =
            Address::p2tr_from_xonly(&p2tr_sk.taproot_output_xonly(), Network::Regtest).encode();
        let utxo_spec = format!("{}:0:100000:p2wpkh:{}", "aa".repeat(32), issuer_sk.to_wif());

        // 1. change-issuer with --quantum-safe-hygiene rejects sender-to-change reuse & P2TR new_issuer
        assert!(parse_common_and_build(
            "change-issuer",
            &[
                "--property".into(),
                "3".into(),
                "--new-issuer".into(),
                next_addr.clone(),
                "--utxo".into(),
                utxo_spec.clone(),
                "--change".into(),
                issuer_addr,
                "--quantum-safe-hygiene".into(),
            ]
        )
        .is_err());

        assert!(parse_common_and_build(
            "change-issuer",
            &[
                "--property".into(),
                "3".into(),
                "--new-issuer".into(),
                p2tr_addr,
                "--utxo".into(),
                utxo_spec.clone(),
                "--change".into(),
                change_addr.clone(),
                "--quantum-safe-hygiene".into(),
            ]
        )
        .is_err());

        // 2. change-issuer with fresh change + hashed-at-rest new_issuer succeeds
        let (rot_tx, _) = parse_common_and_build(
            "change-issuer",
            &[
                "--property".into(),
                "3".into(),
                "--new-issuer".into(),
                next_addr,
                "--utxo".into(),
                utxo_spec.clone(),
                "--change".into(),
                change_addr.clone(),
                "--quantum-safe-hygiene".into(),
            ],
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            OmniPayload::decode(&hex::decode(&rot_tx.payload_hex).unwrap()).unwrap(),
            OmniPayload::ChangeIssuer { property_id: 3 }
        );

        // 3. bind-pq-recovery commits 38B MCQR v1 payload and rejects all-zero root
        assert!(parse_common_and_build(
            "bind-pq-recovery",
            &[
                "--pq-root".into(),
                "00".repeat(32),
                "--utxo".into(),
                utxo_spec.clone(),
                "--change".into(),
                change_addr.clone(),
            ]
        )
        .is_err());

        let (bind_tx, _) = parse_common_and_build(
            "bind-pq-recovery",
            &[
                "--pq-root".into(),
                "55".repeat(32),
                "--scheme".into(),
                "wots-merkle".into(),
                "--utxo".into(),
                utxo_spec,
                "--change".into(),
                change_addr,
            ],
        )
        .unwrap()
        .unwrap();
        assert!(bind_tx.signed);
        assert!(matches!(
            OmniPayload::decode(&hex::decode(&bind_tx.payload_hex).unwrap()).unwrap(),
            OmniPayload::AnyData { ref data } if data.len() == 38 && &data[..4] == b"MCQR"
        ));
    }

    #[test]
    fn test_cli_disable_freezing_dry_run_and_rejections() {
        let issuer_sk = SecretKey::from_bytes([0x21; 32], Network::Regtest).unwrap();
        let change_sk = SecretKey::from_bytes([0x22; 32], Network::Regtest).unwrap();
        let change_addr =
            Address::p2wpkh_from_pubkey(&change_sk.compressed_pubkey(), Network::Regtest).encode();
        let utxo_spec = format!("{}:0:100000:p2wpkh:{}", "aa".repeat(32), issuer_sk.to_wif());

        // 1. Dry-run (no --broadcast) builds a Type 72 DisableFreezing payload
        let (built, common) = parse_common_and_build(
            "disable-freezing",
            &[
                "--property".into(),
                "42".into(),
                "--utxo".into(),
                utxo_spec.clone(),
                "--change".into(),
                change_addr.clone(),
            ],
        )
        .unwrap()
        .unwrap();
        assert!(!common.broadcast);
        assert_eq!(
            OmniPayload::decode(&hex::decode(&built.payload_hex).unwrap()).unwrap(),
            OmniPayload::DisableFreezing { property_id: 42 }
        );

        // 2. Missing --property is rejected, mirroring enable-freezing
        let err = parse_common_and_build(
            "disable-freezing",
            &[
                "--utxo".into(),
                utxo_spec.clone(),
                "--change".into(),
                change_addr.clone(),
            ],
        )
        .unwrap_err();
        assert_eq!(err, "--property is required");

        // 3. Property 0 is rejected
        assert!(parse_common_and_build(
            "disable-freezing",
            &[
                "--property".into(),
                "0".into(),
                "--utxo".into(),
                utxo_spec.clone(),
                "--change".into(),
                change_addr.clone(),
            ]
        )
        .is_err());

        // 4. Unknown flags are rejected
        let err = parse_common_and_build(
            "disable-freezing",
            &[
                "--property".into(),
                "42".into(),
                "--frobnicate".into(),
                "--utxo".into(),
                utxo_spec,
                "--change".into(),
                change_addr,
            ],
        )
        .unwrap_err();
        assert_eq!(err, "unknown flag '--frobnicate'");
    }
}
