//! CLI for `mastercoin-tx` — offline Class C payload builder, fee estimator,
//! transaction assembler/signer, and decoder (`OMNILAB-EVAL.md` §2(b)).

use std::env;
use std::process::ExitCode;

use mastercoin_tx::{
    build_class_c_tx, build_send_to_many, build_simple_send, sign_p2pkh_input,
    sign_p2sh_p2wpkh_input, sign_p2tr_keypath_input, sign_p2wpkh_input, BuildClassCRequest,
    BuildSendToManyRequest, BuildSimpleSendRequest, PrevOut, SecretKey, SendToManyRecipient,
    SpendingKind, UtxoInput,
};
use mastercoin_wire::dust::{omni_dust_threshold, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB};
use mastercoin_wire::script::{extract_tx_omni_class_c_payload, omni_class_c_script, p2tr_script_pubkey};
use mastercoin_wire::vsize::{estimate_vsize, fee_sats, op_return_output_size, InputType, OutputType};
use mastercoin_wire::{hex, Address, Network, OmniPayload, OutPoint, Transaction};

fn usage() {
    eprintln!(
        "mastercoin-tx — offline Mastercoin Class C transaction builder & signer

Usage:
  mastercoin-tx derive-address --wif <wif> [--network <mainnet|testnet|regtest>]
  mastercoin-tx payload simple-send --property <id> --amount <willets>
  mastercoin-tx payload decode <payload_hex>
  mastercoin-tx estimate-fee --inputs <p2wpkh|p2sh-p2wpkh|p2pkh[,...]> --rate <sat/vB> [--payload-bytes <n>]
  mastercoin-tx build-send \\
      --property <id> --amount <willets> --to <address> \\
      --utxo <txid:vout:sats:kind[:wif]> [--utxo ...] \\
      [--fee-utxo <txid:vout:sats:kind[:wif]>] \\
      --change <address> --rate <sat/vB> [--min-relay-kvb <3000>] [--ref-sats <n>]
  mastercoin-tx build-send-to-many \\
      --property <id> --to <address:willets> [--to <address:willets> ...] \\
      --utxo <txid:vout:sats:kind[:wif]> [--fee-utxo <...>] \\
      --change <address> --rate <sat/vB> [--min-relay-kvb <3000>] [--allow-large-op-return]
  mastercoin-tx build-add-delegate --property <id> --delegate <address> --utxo <...> [--fee-utxo <...>] --change <address> --rate <sat/vB>
  mastercoin-tx build-remove-delegate --property <id> --delegate <address> --utxo <...> [--fee-utxo <...>] --change <address> --rate <sat/vB>
  mastercoin-tx build-send-nft --property <id> --start <u64> --end <u64> --to <address> --utxo <...> [--fee-utxo <...>] --change <address> --rate <sat/vB>
  mastercoin-tx build-set-nft-data --property <id> --start <u64> --end <u64> --issuer-data <true|false> --data <str> --utxo <...> [--fee-utxo <...>] --change <address> --rate <sat/vB>
  mastercoin-tx build-swap ...
  mastercoin-tx build-activate-feature --feature <id> --activation-block <h> [--min-version <v>] --utxo <...> --change <address> --rate <sat/vB>
  mastercoin-tx sign-input --tx <hex> --index <n> --kind <p2pkh|p2sh-p2wpkh|p2wpkh> [--sats <n>] --wif <wif>
  mastercoin-tx decode-tx <raw_tx_hex>
"
    );
}

fn parse_utxo_spec(spec: &str) -> Result<UtxoInput, String> {
    let parts: Vec<&str> = spec.split(':').collect();
    if parts.len() != 4 && parts.len() != 5 {
        return Err(format!(
            "invalid --utxo '{}' (expected txid:vout:sats:kind[:wif])",
            spec
        ));
    }
    let outpoint = OutPoint::from_display_hex(
        parts[0],
        parts[1]
            .parse::<u32>()
            .map_err(|_| format!("invalid vout '{}'", parts[1]))?,
    )
    .map_err(|e| e.to_string())?;
    let value_sats = parts[2]
        .parse::<u64>()
        .map_err(|_| format!("invalid sats '{}'", parts[2]))?;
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

fn cmd_payload(args: &[String]) -> Result<(), String> {
    match args.first().map(|s| s.as_str()) {
        Some("simple-send") => {
            let mut prop: Option<u32> = None;
            let mut amount: Option<u64> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--property" => {
                        i += 1;
                        prop = Some(
                            args.get(i)
                                .ok_or("missing --property value")?
                                .parse()
                                .map_err(|_| "invalid --property u32")?,
                        );
                    }
                    "--amount" => {
                        i += 1;
                        amount = Some(
                            args.get(i)
                                .ok_or("missing --amount value")?
                                .parse()
                                .map_err(|_| "invalid --amount u64")?,
                        );
                    }
                    other => return Err(format!("unknown flag '{}'", other)),
                }
                i += 1;
            }
            let payload = OmniPayload::SimpleSend {
                property_id: prop.ok_or("--property is required")?,
                amount: amount.ok_or("--amount is required")?,
            };
            let raw = payload.encode();
            let spk = omni_class_c_script(&raw, true).map_err(|e| e.to_string())?;
            println!(
                "{{\"payload_hex\":\"{}\",\"op_return_script_hex\":\"{}\",\"script_bytes\":{}}}",
                hex::encode(&raw),
                hex::encode(&spk),
                spk.len()
            );
            Ok(())
        }
        Some("decode") => {
            let h = args.get(1).ok_or("missing payload hex")?;
            let bytes = hex::decode(h).map_err(|e| e.to_string())?;
            let decoded = OmniPayload::decode(&bytes).map_err(|e| e.to_string())?;
            println!("{:?}", decoded);
            Ok(())
        }
        _ => Err("usage: mastercoin-tx payload <simple-send | decode> ...".to_string()),
    }
}

fn cmd_estimate_fee(args: &[String]) -> Result<(), String> {
    let mut inputs_str = "p2sh-p2wpkh".to_string();
    let mut rate: u64 = 10;
    let mut payload_bytes: usize = 16; // Simple Send default
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--inputs" => {
                i += 1;
                inputs_str = args.get(i).ok_or("missing --inputs")?.clone();
            }
            "--rate" => {
                i += 1;
                rate = args
                    .get(i)
                    .ok_or("missing --rate")?
                    .parse()
                    .map_err(|_| "invalid --rate")?;
            }
            "--payload-bytes" => {
                i += 1;
                payload_bytes = args
                    .get(i)
                    .ok_or("missing --payload-bytes")?
                    .parse()
                    .map_err(|_| "invalid --payload-bytes")?;
            }
            other => return Err(format!("unknown flag '{}'", other)),
        }
        i += 1;
    }
    let mut inputs = Vec::new();
    for tok in inputs_str.split(',') {
        let it = match tok.trim().to_ascii_lowercase().as_str() {
            "p2sh-p2wpkh" => InputType::P2shP2wpkh,
            "p2pkh" => InputType::P2pkh,
            "p2sh-p2pkh" => InputType::P2shP2pkh,
            "p2wpkh" => InputType::P2wpkh,
            "p2tr" => InputType::P2tr,
            other => return Err(format!("unknown input type '{}'", other)),
        };
        inputs.push(it);
    }
    let out_type = if inputs.iter().all(|&x| x == InputType::P2pkh) {
        OutputType::P2pkh
    } else {
        OutputType::P2shP2wpkh
    };
    let op_ret_size = op_return_output_size(4 + payload_bytes);
    let vsize = estimate_vsize(
        &inputs,
        &[op_ret_size, out_type.serialized_size(), out_type.serialized_size()],
    )
    .map_err(|e| e.to_string())?;
    let fee = fee_sats(vsize, rate);
    println!(
        "{{\"vsize\":{},\"rate_sat_vb\":{},\"fee_sats\":{},\"op_return_out_bytes\":{}}}",
        vsize, rate, fee, op_ret_size
    );
    Ok(())
}

fn cmd_build_send(args: &[String]) -> Result<(), String> {
    let mut property_id: Option<u32> = None;
    let mut amount: Option<u64> = None;
    let mut recipient: Option<Address> = None;
    let mut change_address: Option<Address> = None;
    let mut sender_inputs = Vec::new();
    let mut fee_inputs = Vec::new();
    let mut rate: u64 = 10;
    let mut min_relay_kvb: u64 = DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB;
    let mut ref_sats: Option<u64> = None;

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
                let s = args.get(i).ok_or("missing --to")?;
                recipient = Some(Address::parse(s).map_err(|e| e.to_string())?);
            }
            "--change" => {
                i += 1;
                let s = args.get(i).ok_or("missing --change")?;
                change_address = Some(Address::parse(s).map_err(|e| e.to_string())?);
            }
            "--utxo" => {
                i += 1;
                sender_inputs.push(parse_utxo_spec(args.get(i).ok_or("missing --utxo")?)?);
            }
            "--fee-utxo" => {
                i += 1;
                fee_inputs.push(parse_utxo_spec(args.get(i).ok_or("missing --fee-utxo")?)?);
            }
            "--rate" => {
                i += 1;
                rate = args
                    .get(i)
                    .ok_or("missing --rate")?
                    .parse()
                    .map_err(|_| "invalid --rate")?;
            }
            "--min-relay-kvb" => {
                i += 1;
                min_relay_kvb = args
                    .get(i)
                    .ok_or("missing --min-relay-kvb")?
                    .parse()
                    .map_err(|_| "invalid --min-relay-kvb")?;
            }
            "--ref-sats" => {
                i += 1;
                ref_sats = Some(
                    args.get(i)
                        .ok_or("missing --ref-sats")?
                        .parse()
                        .map_err(|_| "invalid --ref-sats")?,
                );
            }
            other => return Err(format!("unknown flag '{}'", other)),
        }
        i += 1;
    }

    let recipient = recipient.ok_or("--to is required")?;
    let change_address = change_address.ok_or("--change is required")?;
    let req = BuildSimpleSendRequest {
        property_id: property_id.ok_or("--property is required")?,
        amount: amount.ok_or("--amount is required")?,
        recipient,
        sender_inputs,
        fee_inputs,
        change_address,
        fee_rate_sat_vb: rate,
        min_relay_fee_sat_kvb: min_relay_kvb,
        reference_amount_sats: ref_sats,
    };

    let built = build_simple_send(&req)?;
    let raw_hex = hex::encode(&built.tx.serialize());
    println!(
        "{{\"txid\":\"{}\",\"signed\":{},\"payload_hex\":\"{}\",\"reference_sats\":{},\"change_sats\":{},\"fee_sats\":{},\"modeled_vsize\":{},\"actual_vsize\":{},\"raw_tx_hex\":\"{}\"}}",
        built.tx.txid_hex(),
        built.signed,
        built.payload_hex,
        built.reference_sats,
        built.change_sats,
        built.fee_sats,
        built.modeled_vsize,
        built.actual_vsize,
        raw_hex
    );
    Ok(())
}

fn cmd_decode_tx(args: &[String]) -> Result<(), String> {
    let raw_hex = args.first().ok_or("missing raw_tx_hex")?;
    let raw = hex::decode(raw_hex).map_err(|e| e.to_string())?;
    let tx = Transaction::deserialize(&raw).map_err(|e| e.to_string())?;
    let omni_payload = match extract_tx_omni_class_c_payload(&tx) {
        Some((idx, p)) => {
            let decoded = OmniPayload::decode(&p).map_err(|e| e.to_string())?;
            Some((idx, hex::encode(&p), format!("{:?}", decoded)))
        }
        None => None,
    };
    let dust_info: Vec<u64> = tx
        .outputs
        .iter()
        .map(|o| omni_dust_threshold(&o.script_pubkey, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB))
        .collect();
    println!(
        "{{\"txid\":\"{}\",\"inputs\":{},\"outputs\":{},\"weight\":{},\"vsize\":{},\"omni_dust_thresholds_3000\":{:?},\"omni_payload\":{}}}",
        tx.txid_hex(),
        tx.inputs.len(),
        tx.outputs.len(),
        tx.weight(),
        tx.vsize(),
        dust_info,
        match omni_payload {
            Some((vout, phex, desc)) => format!(
                "{{\"vout\":{},\"hex\":\"{}\",\"decoded\":{:?}}}",
                vout, phex, desc
            ),
            None => "null".to_string(),
        }
    );
    Ok(())
}

fn cmd_sign_input(args: &[String]) -> Result<(), String> {
    let mut tx_hex: Option<String> = None;
    let mut index: usize = 0;
    let mut kind = SpendingKind::P2pkh;
    let mut sats: u64 = 0;
    let mut wif: Option<String> = None;
    let mut prevouts_arg: Vec<PrevOut> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--tx" => {
                i += 1;
                tx_hex = Some(args.get(i).ok_or("missing --tx")?.clone());
            }
            "--index" => {
                i += 1;
                index = args
                    .get(i)
                    .ok_or("missing --index")?
                    .parse()
                    .map_err(|_| "invalid --index")?;
            }
            "--kind" => {
                i += 1;
                kind = SpendingKind::from_str_name(args.get(i).ok_or("missing --kind")?)?;
            }
            "--sats" => {
                i += 1;
                sats = args
                    .get(i)
                    .ok_or("missing --sats")?
                    .parse()
                    .map_err(|_| "invalid --sats")?;
            }
            "--prevout" => {
                i += 1;
                let spec = args.get(i).ok_or("missing --prevout")?;
                let (sats_str, addr_str) = spec
                    .split_once(':')
                    .ok_or_else(|| format!("invalid --prevout '{}' (expected sats:address)", spec))?;
                let value_sats = sats_str
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --prevout sats '{}'", sats_str))?;
                let addr = Address::parse(addr_str).map_err(|e| e.to_string())?;
                prevouts_arg.push(PrevOut {
                    value_sats,
                    script_pubkey: addr.script_pubkey(),
                });
            }
            "--wif" => {
                i += 1;
                wif = Some(args.get(i).ok_or("missing --wif")?.clone());
            }
            other => return Err(format!("unknown flag '{}'", other)),
        }
        i += 1;
    }

    let raw = hex::decode(&tx_hex.ok_or("--tx is required")?).map_err(|e| e.to_string())?;
    let mut tx = Transaction::deserialize(&raw).map_err(|e| e.to_string())?;
    if index >= tx.inputs.len() {
        return Err(format!("input index {} out of range", index));
    }
    let sk = SecretKey::from_wif(&wif.ok_or("--wif is required")?)?;
    match kind {
        SpendingKind::P2pkh => sign_p2pkh_input(&mut tx, index, &sk)?,
        SpendingKind::P2shP2wpkh => {
            if sats == 0 {
                return Err("--sats is required for p2sh-p2wpkh signing".to_string());
            }
            sign_p2sh_p2wpkh_input(&mut tx, index, sats, &sk)?;
        }
        SpendingKind::P2wpkh => {
            if sats == 0 {
                return Err("--sats is required for p2wpkh signing".to_string());
            }
            sign_p2wpkh_input(&mut tx, index, sats, &sk)?;
        }
        SpendingKind::P2tr => {
            let prevouts = if !prevouts_arg.is_empty() {
                prevouts_arg
            } else if tx.inputs.len() == 1 && sats > 0 {
                vec![PrevOut {
                    value_sats: sats,
                    script_pubkey: p2tr_script_pubkey(&sk.taproot_output_xonly()),
                }]
            } else {
                return Err(
                    "p2tr signing requires --prevout <sats:address> for every input (or --sats for single-input tx)"
                        .to_string(),
                );
            };
            sign_p2tr_keypath_input(&mut tx, index, &prevouts, &sk)?;
        }
    }
    let signed_hex = hex::encode(&tx.serialize());
    println!(
        "{{\"txid\":\"{}\",\"signed_input\":{},\"raw_tx_hex\":\"{}\"}}",
        tx.txid_hex(),
        index,
        signed_hex
    );
    Ok(())
}

fn cmd_build_swap(args: &[String]) -> Result<(), String> {
    let mut sell_prop: Option<u32> = None;
    let mut sell_amount: u64 = 0;
    let mut buy_prop: Option<u32> = None;
    let mut buy_amount: u64 = 0;
    let mut cancel_pair = false;
    let mut sender_inputs = Vec::new();
    let mut fee_inputs = Vec::new();
    let mut change_addr: Option<Address> = None;
    let mut fee_rate: Option<u64> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--sell-property" => {
                i += 1;
                sell_prop = Some(
                    args.get(i)
                        .ok_or("missing --sell-property")?
                        .parse()
                        .map_err(|_| "invalid --sell-property")?,
                );
            }
            "--sell-amount" => {
                i += 1;
                sell_amount = args
                    .get(i)
                    .ok_or("missing --sell-amount")?
                    .parse()
                    .map_err(|_| "invalid --sell-amount")?;
            }
            "--buy-property" => {
                i += 1;
                buy_prop = Some(
                    args.get(i)
                        .ok_or("missing --buy-property")?
                        .parse()
                        .map_err(|_| "invalid --buy-property")?,
                );
            }
            "--buy-amount" => {
                i += 1;
                buy_amount = args
                    .get(i)
                    .ok_or("missing --buy-amount")?
                    .parse()
                    .map_err(|_| "invalid --buy-amount")?;
            }
            "--cancel-pair" => {
                cancel_pair = true;
            }
            "--utxo" => {
                i += 1;
                sender_inputs.push(parse_utxo_spec(args.get(i).ok_or("missing --utxo")?)?);
            }
            "--fee-utxo" => {
                i += 1;
                fee_inputs.push(parse_utxo_spec(args.get(i).ok_or("missing --fee-utxo")?)?);
            }
            "--change" => {
                i += 1;
                change_addr = Some(
                    Address::parse(args.get(i).ok_or("missing --change")?)
                        .map_err(|e| e.to_string())?,
                );
            }
            "--rate" => {
                i += 1;
                fee_rate = Some(
                    args.get(i)
                        .ok_or("missing --rate")?
                        .parse()
                        .map_err(|_| "invalid --rate")?,
                );
            }
            other => return Err(format!("unknown flag '{}'", other)),
        }
        i += 1;
    }

    let sp = sell_prop.ok_or("--sell-property is required")?;
    let bp = buy_prop.ok_or("--buy-property is required")?;
    let payload = if cancel_pair {
        OmniPayload::MetaDexCancelPair {
            property_for_sale: sp,
            property_desired: bp,
        }
    } else {
        if sell_amount == 0 || buy_amount == 0 {
            return Err("--sell-amount and --buy-amount must be > 0".to_string());
        }
        OmniPayload::MetaDexTrade {
            property_for_sale: sp,
            amount_for_sale: sell_amount,
            property_desired: bp,
            amount_desired: buy_amount,
        }
    };

    let built = build_class_c_tx(&BuildClassCRequest {
        payload,
        recipient: None,
        sender_inputs,
        fee_inputs,
        change_address: change_addr.ok_or("--change is required")?,
        fee_rate_sat_vb: fee_rate.ok_or("--rate is required")?,
        min_relay_fee_sat_kvb: DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
        reference_amount_sats: None,
    })?;

    let raw_hex = hex::encode(&built.tx.serialize());
    println!(
        "{{\"txid\":\"{}\",\"signed\":{},\"payload_hex\":\"{}\",\"fee_sats\":{},\"change_sats\":{},\"vsize\":{},\"raw_tx_hex\":\"{}\"}}",
        built.tx.txid_hex(),
        built.signed,
        built.payload_hex,
        built.fee_sats,
        built.change_sats,
        built.actual_vsize,
        raw_hex
    );
    Ok(())
}

fn cmd_build_activate_feature(args: &[String]) -> Result<(), String> {
    let mut feature_id: Option<u16> = None;
    let mut activation_block: Option<u32> = None;
    let mut min_client_version: u32 = 999;
    let mut sender_inputs = Vec::new();
    let mut fee_inputs = Vec::new();
    let mut change_addr: Option<Address> = None;
    let mut fee_rate: Option<u64> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--feature" => {
                i += 1;
                feature_id = Some(
                    args.get(i)
                        .ok_or("missing --feature")?
                        .parse()
                        .map_err(|_| "invalid --feature")?,
                );
            }
            "--activation-block" => {
                i += 1;
                activation_block = Some(
                    args.get(i)
                        .ok_or("missing --activation-block")?
                        .parse()
                        .map_err(|_| "invalid --activation-block")?,
                );
            }
            "--min-version" => {
                i += 1;
                min_client_version = args
                    .get(i)
                    .ok_or("missing --min-version")?
                    .parse()
                    .map_err(|_| "invalid --min-version")?;
            }
            "--utxo" => {
                i += 1;
                sender_inputs.push(parse_utxo_spec(args.get(i).ok_or("missing --utxo")?)?);
            }
            "--fee-utxo" => {
                i += 1;
                fee_inputs.push(parse_utxo_spec(args.get(i).ok_or("missing --fee-utxo")?)?);
            }
            "--change" => {
                i += 1;
                change_addr = Some(
                    Address::parse(args.get(i).ok_or("missing --change")?)
                        .map_err(|e| e.to_string())?,
                );
            }
            "--rate" => {
                i += 1;
                fee_rate = Some(
                    args.get(i)
                        .ok_or("missing --rate")?
                        .parse()
                        .map_err(|_| "invalid --rate")?,
                );
            }
            other => return Err(format!("unknown flag '{}'", other)),
        }
        i += 1;
    }

    let built = build_class_c_tx(&BuildClassCRequest {
        payload: OmniPayload::ActivateFeature {
            feature_id: feature_id.ok_or("--feature is required")?,
            activation_block: activation_block.ok_or("--activation-block is required")?,
            min_client_version,
        },
        recipient: None,
        sender_inputs,
        fee_inputs,
        change_address: change_addr.ok_or("--change is required")?,
        fee_rate_sat_vb: fee_rate.ok_or("--rate is required")?,
        min_relay_fee_sat_kvb: DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
        reference_amount_sats: None,
    })?;

    let raw_hex = hex::encode(&built.tx.serialize());
    println!(
        "{{\"txid\":\"{}\",\"signed\":{},\"payload_hex\":\"{}\",\"fee_sats\":{},\"change_sats\":{},\"vsize\":{},\"raw_tx_hex\":\"{}\"}}",
        built.tx.txid_hex(),
        built.signed,
        built.payload_hex,
        built.fee_sats,
        built.change_sats,
        built.actual_vsize,
        raw_hex
    );
    Ok(())
}

fn cmd_derive_address(args: &[String]) -> Result<(), String> {
    let mut wif: Option<String> = None;
    let mut net_override: Option<Network> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--wif" => {
                i += 1;
                wif = Some(args.get(i).ok_or("missing --wif")?.clone());
            }
            "--network" => {
                i += 1;
                let s = args.get(i).ok_or("missing --network")?;
                net_override = Some(match s.to_ascii_lowercase().as_str() {
                    "mainnet" | "main" => Network::Mainnet,
                    "testnet" | "test" => Network::Testnet,
                    "regtest" | "reg" => Network::Regtest,
                    other => {
                        return Err(format!(
                            "unknown --network '{}' (use mainnet, testnet, or regtest)",
                            other
                        ))
                    }
                });
            }
            other => return Err(format!("unknown flag '{}'", other)),
        }
        i += 1;
    }

    let sk = SecretKey::from_wif(&wif.ok_or("--wif is required")?)?;
    if !sk.compressed {
        return Err(
            "derive-address requires a compressed WIF (SegWit requires compressed public keys)"
                .to_string(),
        );
    }
    let network = net_override.unwrap_or(sk.network);
    let pk = sk.compressed_pubkey();
    let p2pkh = Address::p2pkh_from_pubkey(&pk, network).encode();
    let p2sh_p2wpkh = Address::p2sh_p2wpkh_from_pubkey(&pk, network).encode();
    let p2wpkh = Address::p2wpkh_from_pubkey(&pk, network).encode();
    let p2tr = Address::p2tr_from_xonly(&sk.taproot_output_xonly(), network).encode();
    println!(
        "{{\"p2pkh\":\"{}\",\"p2sh_p2wpkh\":\"{}\",\"p2wpkh\":\"{}\",\"p2tr\":\"{}\",\"pubkey_hex\":\"{}\"}}",
        p2pkh,
        p2sh_p2wpkh,
        p2wpkh,
        p2tr,
        hex::encode(&pk)
    );
    Ok(())
}

fn cmd_build_send_to_many(args: &[String]) -> Result<(), String> {
    let mut property_id: Option<u32> = None;
    let mut recipients: Vec<SendToManyRecipient> = Vec::new();
    let mut sender_inputs = Vec::new();
    let mut fee_inputs = Vec::new();
    let mut change_address: Option<Address> = None;
    let mut rate: u64 = 10;
    let mut min_relay_kvb: u64 = DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB;
    let mut allow_large_op_return = false;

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
            "--to" => {
                i += 1;
                let spec = args.get(i).ok_or("missing --to")?;
                let (addr_str, amt_str) = spec
                    .split_once(':')
                    .ok_or_else(|| format!("invalid --to '{}' (expected address:willets)", spec))?;
                let address = Address::parse(addr_str).map_err(|e| e.to_string())?;
                let amount = amt_str
                    .parse::<u64>()
                    .map_err(|_| format!("invalid willets amount '{}'", amt_str))?;
                recipients.push(SendToManyRecipient {
                    address,
                    amount,
                    reference_amount_sats: None,
                });
            }
            "--utxo" => {
                i += 1;
                sender_inputs.push(parse_utxo_spec(args.get(i).ok_or("missing --utxo")?)?);
            }
            "--fee-utxo" => {
                i += 1;
                fee_inputs.push(parse_utxo_spec(args.get(i).ok_or("missing --fee-utxo")?)?);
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
            "--min-relay-kvb" => {
                i += 1;
                min_relay_kvb = args
                    .get(i)
                    .ok_or("missing --min-relay-kvb")?
                    .parse()
                    .map_err(|_| "invalid --min-relay-kvb")?;
            }
            "--allow-large-op-return" => {
                allow_large_op_return = true;
            }
            other => return Err(format!("unknown flag '{}'", other)),
        }
        i += 1;
    }

    let req = BuildSendToManyRequest {
        property_id: property_id.ok_or("--property is required")?,
        recipients,
        sender_inputs,
        fee_inputs,
        change_address: change_address.ok_or("--change is required")?,
        fee_rate_sat_vb: rate,
        min_relay_fee_sat_kvb: min_relay_kvb,
        allow_large_op_return,
    };
    let built = build_send_to_many(&req)?;
    let raw_hex = hex::encode(&built.tx.serialize());
    println!(
        "{{\"txid\":\"{}\",\"signed\":{},\"payload_hex\":\"{}\",\"recipients\":{},\"reference_sats\":{},\"change_sats\":{},\"fee_sats\":{},\"modeled_vsize\":{},\"actual_vsize\":{},\"raw_tx_hex\":\"{}\"}}",
        built.tx.txid_hex(),
        built.signed,
        built.payload_hex,
        req.recipients.len(),
        built.reference_sats,
        built.change_sats,
        built.fee_sats,
        built.modeled_vsize,
        built.actual_vsize,
        raw_hex
    );
    Ok(())
}

fn cmd_build_delegate(args: &[String], add: bool) -> Result<(), String> {
    let mut property_id: Option<u32> = None;
    let mut delegate: Option<Address> = None;
    let mut sender_inputs = Vec::new();
    let mut fee_inputs = Vec::new();
    let mut change_addr: Option<Address> = None;
    let mut fee_rate: u64 = 10;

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
            "--delegate" => {
                i += 1;
                delegate = Some(
                    Address::parse(args.get(i).ok_or("missing --delegate")?)
                        .map_err(|e| e.to_string())?,
                );
            }
            "--utxo" => {
                i += 1;
                sender_inputs.push(parse_utxo_spec(args.get(i).ok_or("missing --utxo")?)?);
            }
            "--fee-utxo" => {
                i += 1;
                fee_inputs.push(parse_utxo_spec(args.get(i).ok_or("missing --fee-utxo")?)?);
            }
            "--change" => {
                i += 1;
                change_addr = Some(
                    Address::parse(args.get(i).ok_or("missing --change")?)
                        .map_err(|e| e.to_string())?,
                );
            }
            "--rate" => {
                i += 1;
                fee_rate = args
                    .get(i)
                    .ok_or("missing --rate")?
                    .parse()
                    .map_err(|_| "invalid --rate")?;
            }
            other => return Err(format!("unknown flag '{}'", other)),
        }
        i += 1;
    }

    let pid = property_id.ok_or("--property is required")?;
    let payload = if add {
        OmniPayload::AddDelegate { property_id: pid }
    } else {
        OmniPayload::RemoveDelegate { property_id: pid }
    };
    let built = build_class_c_tx(&BuildClassCRequest {
        payload,
        recipient: Some(delegate.ok_or("--delegate is required")?),
        sender_inputs,
        fee_inputs,
        change_address: change_addr.ok_or("--change is required")?,
        fee_rate_sat_vb: fee_rate,
        min_relay_fee_sat_kvb: DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
        reference_amount_sats: None,
    })?;
    let raw_hex = hex::encode(&built.tx.serialize());
    println!(
        "{{\"txid\":\"{}\",\"signed\":{},\"payload_hex\":\"{}\",\"reference_sats\":{},\"fee_sats\":{},\"change_sats\":{},\"vsize\":{},\"raw_tx_hex\":\"{}\"}}",
        built.tx.txid_hex(),
        built.signed,
        built.payload_hex,
        built.reference_sats,
        built.fee_sats,
        built.change_sats,
        built.actual_vsize,
        raw_hex
    );
    Ok(())
}

fn cmd_build_send_nft(args: &[String]) -> Result<(), String> {
    let mut property_id: Option<u32> = None;
    let mut token_start: Option<u64> = None;
    let mut token_end: Option<u64> = None;
    let mut recipient: Option<Address> = None;
    let mut sender_inputs = Vec::new();
    let mut fee_inputs = Vec::new();
    let mut change_addr: Option<Address> = None;
    let mut fee_rate: u64 = 10;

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
            "--start" => {
                i += 1;
                token_start = Some(
                    args.get(i)
                        .ok_or("missing --start")?
                        .parse()
                        .map_err(|_| "invalid --start")?,
                );
            }
            "--end" => {
                i += 1;
                token_end = Some(
                    args.get(i)
                        .ok_or("missing --end")?
                        .parse()
                        .map_err(|_| "invalid --end")?,
                );
            }
            "--to" => {
                i += 1;
                recipient = Some(
                    Address::parse(args.get(i).ok_or("missing --to")?)
                        .map_err(|e| e.to_string())?,
                );
            }
            "--utxo" => {
                i += 1;
                sender_inputs.push(parse_utxo_spec(args.get(i).ok_or("missing --utxo")?)?);
            }
            "--fee-utxo" => {
                i += 1;
                fee_inputs.push(parse_utxo_spec(args.get(i).ok_or("missing --fee-utxo")?)?);
            }
            "--change" => {
                i += 1;
                change_addr = Some(
                    Address::parse(args.get(i).ok_or("missing --change")?)
                        .map_err(|e| e.to_string())?,
                );
            }
            "--rate" => {
                i += 1;
                fee_rate = args
                    .get(i)
                    .ok_or("missing --rate")?
                    .parse()
                    .map_err(|_| "invalid --rate")?;
            }
            other => return Err(format!("unknown flag '{}'", other)),
        }
        i += 1;
    }

    let start = token_start.ok_or("--start is required")?;
    let end = token_end.ok_or("--end is required")?;
    if start == 0 || end < start || end > i64::MAX as u64 {
        return Err(format!(
            "NFT token range requires 1 <= start <= end <= {}",
            i64::MAX
        ));
    }
    let built = build_class_c_tx(&BuildClassCRequest {
        payload: OmniPayload::SendNonFungible {
            property_id: property_id.ok_or("--property is required")?,
            token_start: start,
            token_end: end,
        },
        recipient: Some(recipient.ok_or("--to is required")?),
        sender_inputs,
        fee_inputs,
        change_address: change_addr.ok_or("--change is required")?,
        fee_rate_sat_vb: fee_rate,
        min_relay_fee_sat_kvb: DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
        reference_amount_sats: None,
    })?;
    let raw_hex = hex::encode(&built.tx.serialize());
    println!(
        "{{\"txid\":\"{}\",\"signed\":{},\"payload_hex\":\"{}\",\"reference_sats\":{},\"fee_sats\":{},\"change_sats\":{},\"vsize\":{},\"raw_tx_hex\":\"{}\"}}",
        built.tx.txid_hex(),
        built.signed,
        built.payload_hex,
        built.reference_sats,
        built.fee_sats,
        built.change_sats,
        built.actual_vsize,
        raw_hex
    );
    Ok(())
}

fn cmd_build_set_nft_data(args: &[String]) -> Result<(), String> {
    let mut property_id: Option<u32> = None;
    let mut token_start: Option<u64> = None;
    let mut token_end: Option<u64> = None;
    let mut issuer_data: Option<bool> = None;
    let mut data: Option<String> = None;
    let mut sender_inputs = Vec::new();
    let mut fee_inputs = Vec::new();
    let mut change_addr: Option<Address> = None;
    let mut fee_rate: u64 = 10;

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
            "--start" => {
                i += 1;
                token_start = Some(
                    args.get(i)
                        .ok_or("missing --start")?
                        .parse()
                        .map_err(|_| "invalid --start")?,
                );
            }
            "--end" => {
                i += 1;
                token_end = Some(
                    args.get(i)
                        .ok_or("missing --end")?
                        .parse()
                        .map_err(|_| "invalid --end")?,
                );
            }
            "--issuer-data" => {
                i += 1;
                let s = args.get(i).ok_or("missing --issuer-data")?;
                issuer_data = Some(match s.to_ascii_lowercase().as_str() {
                    "true" | "1" | "yes" => true,
                    "false" | "0" | "no" => false,
                    other => {
                        return Err(format!(
                            "invalid --issuer-data '{}' (use true or false)",
                            other
                        ))
                    }
                });
            }
            "--data" => {
                i += 1;
                data = Some(args.get(i).ok_or("missing --data")?.clone());
            }
            "--utxo" => {
                i += 1;
                sender_inputs.push(parse_utxo_spec(args.get(i).ok_or("missing --utxo")?)?);
            }
            "--fee-utxo" => {
                i += 1;
                fee_inputs.push(parse_utxo_spec(args.get(i).ok_or("missing --fee-utxo")?)?);
            }
            "--change" => {
                i += 1;
                change_addr = Some(
                    Address::parse(args.get(i).ok_or("missing --change")?)
                        .map_err(|e| e.to_string())?,
                );
            }
            "--rate" => {
                i += 1;
                fee_rate = args
                    .get(i)
                    .ok_or("missing --rate")?
                    .parse()
                    .map_err(|_| "invalid --rate")?;
            }
            other => return Err(format!("unknown flag '{}'", other)),
        }
        i += 1;
    }

    let start = token_start.ok_or("--start is required")?;
    let end = token_end.ok_or("--end is required")?;
    if start == 0 || end < start || end > i64::MAX as u64 {
        return Err(format!(
            "NFT token range requires 1 <= start <= end <= {}",
            i64::MAX
        ));
    }
    let data_str = data.ok_or("--data is required")?;
    if data_str.contains('\0') {
        return Err("--data cannot contain NUL bytes".to_string());
    }
    let built = build_class_c_tx(&BuildClassCRequest {
        payload: OmniPayload::SetNonFungibleData {
            property_id: property_id.ok_or("--property is required")?,
            token_start: start,
            token_end: end,
            issuer: if issuer_data.ok_or("--issuer-data is required")? {
                1
            } else {
                0
            },
            data: data_str,
        },
        recipient: None,
        sender_inputs,
        fee_inputs,
        change_address: change_addr.ok_or("--change is required")?,
        fee_rate_sat_vb: fee_rate,
        min_relay_fee_sat_kvb: DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
        reference_amount_sats: None,
    })?;
    let raw_hex = hex::encode(&built.tx.serialize());
    println!(
        "{{\"txid\":\"{}\",\"signed\":{},\"payload_hex\":\"{}\",\"fee_sats\":{},\"change_sats\":{},\"vsize\":{},\"raw_tx_hex\":\"{}\"}}",
        built.tx.txid_hex(),
        built.signed,
        built.payload_hex,
        built.fee_sats,
        built.change_sats,
        built.actual_vsize,
        raw_hex
    );
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        usage();
        return ExitCode::FAILURE;
    }
    let res = match args[1].as_str() {
        "derive-address" => cmd_derive_address(&args[2..]),
        "payload" => cmd_payload(&args[2..]),
        "estimate-fee" => cmd_estimate_fee(&args[2..]),
        "build-send" => cmd_build_send(&args[2..]),
        "build-send-to-many" => cmd_build_send_to_many(&args[2..]),
        "build-add-delegate" => cmd_build_delegate(&args[2..], true),
        "build-remove-delegate" => cmd_build_delegate(&args[2..], false),
        "build-send-nft" => cmd_build_send_nft(&args[2..]),
        "build-set-nft-data" => cmd_build_set_nft_data(&args[2..]),
        "build-swap" => cmd_build_swap(&args[2..]),
        "build-activate-feature" => cmd_build_activate_feature(&args[2..]),
        "sign-input" => cmd_sign_input(&args[2..]),
        "decode-tx" => cmd_decode_tx(&args[2..]),
        "-h" | "--help" | "help" => {
            usage();
            Ok(())
        }
        other => Err(format!("unknown subcommand '{}'", other)),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {}", e);
            ExitCode::FAILURE
        }
    }
}
