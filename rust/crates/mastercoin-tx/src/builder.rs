//! General offline Class C transaction builder implementing `OMNILAB-EVAL.md` §2(b)
//! and Phase 5 issuer workflows:
//! - Supports any `OmniPayload` (SimpleSend, IssuanceManaged/Fixed, Grant, Revoke,
//!   EnableFreezing/DisableFreezing, Freeze/Unfreeze, ChangeIssuer, Add/RemoveDelegate, etc.)
//!   plus 40-byte `MSC1` L2 checkpoint `OP_RETURN` anchors
//! - Sender inputs first, optional fee-address inputs (`--fee-utxo` / `omni_funded_send` rule)
//! - Exact output ordering: OP_RETURN payload (0 sat) -> change -> optional reference output (>= Omni dust)
//!   so the intended recipient is always the highest non-sender vout (matching `src/omnicore/omnicore.cpp`
//!   reference identification, including when `change_address` is a separate `--fee-utxo` sponsor).
//! - Modeled BIP141 vsize fee calculation matching `contrib/mastercoin/size.py`
//! - Offline BIP 143 (P2SH-P2WPKH) and legacy (P2PKH) signing with self-verification

use mastercoin_wire::dust::{
    get_dust_threshold, omni_dust_threshold, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
};
use mastercoin_wire::hash::hash160;
use mastercoin_wire::script::{
    msc1_checkpoint_script, omni_class_c_script, p2pkh_script_pubkey, p2sh_p2wpkh_redeem_script,
    p2sh_script_pubkey, p2tr_script_pubkey, p2wpkh_script_pubkey,
};
use mastercoin_wire::tx::{OutPoint, Transaction, TxIn, TxOut, DEFAULT_SEQUENCE, MAX_MONEY_SATS};
use mastercoin_wire::vsize::{estimate_vsize, fee_sats, output_size_for_script, InputType};
use mastercoin_wire::{Address, AddressKind, OmniPayload};

use crate::crypto::SecretKey;
use crate::sighash::{
    sign_p2pkh_input, sign_p2sh_p2wpkh_input, sign_p2tr_keypath_input, sign_p2wpkh_input, PrevOut,
};

/// Mainnet and testnet/regtest Exodus marker HASH160s (`src/omnicore/omnicore.cpp:980`).
/// `omnicored` skips `ExodusAddress()` during Class C reference identification, so sending
/// a Class C reference output to Exodus would silently misroute tokens to `change_address`.
const EXODUS_MAINNET_PKH: [u8; 20] = [
    0x94, 0x6c, 0xb2, 0xe0, 0x80, 0x75, 0xbc, 0xba, 0xf1, 0x57, 0xe4, 0x7b, 0xcb, 0x67, 0xeb, 0x2b,
    0x23, 0x39, 0xd2, 0x42,
];
const EXODUS_TESTNET_PKH: [u8; 20] = [
    0x64, 0x3c, 0xe1, 0x2b, 0x15, 0x90, 0x63, 0x30, 0x77, 0xb8, 0x62, 0x03, 0x16, 0xf4, 0x3a, 0x93,
    0x62, 0xef, 0x18, 0xe5,
];

fn is_exodus_address(addr: &Address) -> bool {
    match addr.kind {
        AddressKind::P2pkh(h) => h == EXODUS_MAINNET_PKH || h == EXODUS_TESTNET_PKH,
        AddressKind::P2sh(_)
        | AddressKind::P2wpkh(_)
        | AddressKind::P2wsh(_)
        | AddressKind::P2tr(_) => false,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpendingKind {
    P2shP2wpkh,
    P2pkh,
    P2wpkh,
    P2tr,
}

impl SpendingKind {
    pub fn from_str_name(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "p2sh-p2wpkh" | "p2sh_p2wpkh" | "wrapped-segwit" | "p2sh" => Ok(SpendingKind::P2shP2wpkh),
            "p2pkh" | "legacy" => Ok(SpendingKind::P2pkh),
            "p2wpkh" | "bech32" | "segwit" | "native-segwit" => Ok(SpendingKind::P2wpkh),
            "p2tr" | "taproot" | "bech32m" => Ok(SpendingKind::P2tr),
            other => Err(format!(
                "unsupported input kind '{}' (use 'p2sh-p2wpkh', 'p2pkh', 'p2wpkh', or 'p2tr')",
                other
            )),
        }
    }

    pub fn to_vsize_input_type(self) -> InputType {
        match self {
            SpendingKind::P2shP2wpkh => InputType::P2shP2wpkh,
            SpendingKind::P2pkh => InputType::P2pkh,
            SpendingKind::P2wpkh => InputType::P2wpkh,
            SpendingKind::P2tr => InputType::P2tr,
        }
    }
}

fn derive_prevouts_from_inputs(all_inputs: &[&UtxoInput]) -> Result<Vec<PrevOut>, String> {
    let mut prevouts = Vec::with_capacity(all_inputs.len());
    for (idx, u) in all_inputs.iter().enumerate() {
        let sk = u.secret_key.as_ref().ok_or_else(|| {
            format!(
                "BIP-341 Taproot signing requires scriptPubKey/key for all inputs (input {} has no secret_key)",
                idx
            )
        })?;
        let spk = match u.kind {
            SpendingKind::P2pkh => p2pkh_script_pubkey(&hash160(&sk.sec1_pubkey_bytes())),
            SpendingKind::P2shP2wpkh => {
                if !sk.compressed {
                    return Err("P2SH-P2WPKH requires compressed secret key".to_string());
                }
                let redeem = p2sh_p2wpkh_redeem_script(&hash160(&sk.compressed_pubkey()));
                p2sh_script_pubkey(&hash160(&redeem))
            }
            SpendingKind::P2wpkh => {
                if !sk.compressed {
                    return Err("P2WPKH requires compressed secret key".to_string());
                }
                p2wpkh_script_pubkey(&hash160(&sk.compressed_pubkey()))
            }
            SpendingKind::P2tr => {
                if !sk.compressed {
                    return Err("P2TR requires compressed secret key".to_string());
                }
                p2tr_script_pubkey(&sk.taproot_output_xonly())
            }
        };
        prevouts.push(PrevOut {
            value_sats: u.value_sats,
            script_pubkey: spk,
        });
    }
    Ok(prevouts)
}

#[derive(Debug, Clone)]
pub struct UtxoInput {
    pub outpoint: OutPoint,
    pub value_sats: u64,
    pub kind: SpendingKind,
    pub secret_key: Option<SecretKey>,
}

/// General request for building any Omni Class C transaction offline.
#[derive(Debug, Clone)]
pub struct BuildClassCRequest {
    pub payload: OmniPayload,
    /// Optional reference output recipient (required for SimpleSend, ChangeIssuer, AddDelegate;
    /// optional for Grant; omitted for IssuanceManaged, Revoke, Freeze/Unfreeze, EnableFreezing).
    pub recipient: Option<Address>,
    /// Sender's own UTXOs (consumed first; index 0 establishes the Omni sender / issuer).
    pub sender_inputs: Vec<UtxoInput>,
    /// Optional fee-payer UTXOs (`--fee-utxo` / `omni_funded_send` funding rule).
    pub fee_inputs: Vec<UtxoInput>,
    /// Change destination (should be fee address when `fee_inputs` is used, else sender address).
    pub change_address: Address,
    /// Target fee rate in sat/vB.
    pub fee_rate_sat_vb: u64,
    /// Node `minRelayTxFee` / dust relay rate in sat/kvB (default 3,000 sat/kvB).
    pub min_relay_fee_sat_kvb: u64,
    /// Optional explicit reference output amount; defaults to `OmniGetDustThreshold(recipient)`.
    pub reference_amount_sats: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct BuildSimpleSendRequest {
    pub property_id: u32,
    pub amount: u64,
    pub recipient: Address,
    pub sender_inputs: Vec<UtxoInput>,
    pub fee_inputs: Vec<UtxoInput>,
    pub change_address: Address,
    pub fee_rate_sat_vb: u64,
    pub min_relay_fee_sat_kvb: u64,
    pub reference_amount_sats: Option<u64>,
}

impl BuildSimpleSendRequest {
    pub fn default_min_relay_fee() -> u64 {
        DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB
    }
}

#[derive(Debug, Clone)]
pub struct BuiltTransaction {
    pub tx: Transaction,
    pub payload_hex: String,
    pub signed: bool,
    pub reference_sats: u64,
    pub change_sats: u64,
    pub fee_sats: u64,
    pub modeled_vsize: usize,
    pub actual_vsize: usize,
}

/// Assemble (and optionally offline-sign) a transaction carrying an arbitrary `OP_RETURN` script.
fn build_op_return_tx(
    op_return_script: Vec<u8>,
    payload_hex: String,
    recipient: Option<&Address>,
    sender_inputs: &[UtxoInput],
    fee_inputs: &[UtxoInput],
    change_address: &Address,
    fee_rate_sat_vb: u64,
    min_relay_fee_sat_kvb: u64,
    reference_amount_sats: Option<u64>,
) -> Result<BuiltTransaction, String> {
    if sender_inputs.is_empty() {
        return Err("at least one sender UTXO is required".to_string());
    }
    if fee_rate_sat_vb == 0 {
        return Err("fee_rate_sat_vb must be >= 1".to_string());
    }

    // Enforce Omni dust discipline (3x Core dust) on recipient reference output when present
    let (recipient_out, reference_sats) = match recipient {
        Some(addr) => {
            let spk = addr.script_pubkey();
            let min_ref_dust = omni_dust_threshold(&spk, min_relay_fee_sat_kvb);
            let sats = match reference_amount_sats {
                Some(v) if v < min_ref_dust => {
                    return Err(format!(
                        "reference output {} sat is below Omni dust threshold {} sat (at {} sat/kvB)",
                        v, min_ref_dust, min_relay_fee_sat_kvb
                    ));
                }
                Some(v) if v > MAX_MONEY_SATS => {
                    return Err(format!(
                        "reference output {} sat exceeds MAX_MONEY",
                        v
                    ));
                }
                Some(v) => v,
                None => min_ref_dust,
            };
            (Some((spk, sats)), sats)
        }
        None => (None, 0),
    };

    let change_spk = change_address.script_pubkey();
    // Non-reference BTC change outputs only need standard Bitcoin relay dust (`540`/`546` sat).
    let min_change_dust = get_dust_threshold(&change_spk, min_relay_fee_sat_kvb);

    // Sender inputs first, then fee-address inputs (omni_funded_send rule)
    let mut all_inputs: Vec<&UtxoInput> = Vec::with_capacity(sender_inputs.len() + fee_inputs.len());
    for u in sender_inputs {
        all_inputs.push(u);
    }
    for u in fee_inputs {
        all_inputs.push(u);
    }

    let total_in: u64 = all_inputs
        .iter()
        .try_fold(0u64, |acc, u| acc.checked_add(u.value_sats))
        .ok_or_else(|| "input value overflow".to_string())?;
    if total_in > MAX_MONEY_SATS {
        return Err(format!(
            "total input value {} sat exceeds MAX_MONEY",
            total_in
        ));
    }

    let input_types: Vec<InputType> = all_inputs
        .iter()
        .map(|u| u.kind.to_vsize_input_type())
        .collect();

    let op_ret_out_size = output_size_for_script(op_return_script.len());
    let change_out_size = output_size_for_script(change_spk.len());

    let mut base_out_sizes = vec![op_ret_out_size];
    if let Some((ref spk, _)) = recipient_out {
        base_out_sizes.push(output_size_for_script(spk.len()));
    }

    let mut with_change_sizes = base_out_sizes.clone();
    with_change_sizes.push(change_out_size);

    let vsize_with_change =
        estimate_vsize(&input_types, &with_change_sizes).map_err(|e| e.to_string())?;
    let fee_with_change = fee_sats(vsize_with_change, fee_rate_sat_vb);

    let (outputs, change_sats, actual_fee, modeled_vsize) = if total_in
        >= reference_sats
            .saturating_add(fee_with_change)
            .saturating_add(min_change_dust)
    {
        let change = total_in - reference_sats - fee_with_change;
        let mut outs = vec![TxOut {
            value: 0,
            script_pubkey: op_return_script,
        }];
        // Place change BEFORE the recipient reference output so the recipient is always
        // the highest non-sender vout (omnicore.cpp selects the last non-sender output
        // as strReference, which would otherwise misroute tokens to a separate fee sponsor).
        outs.push(TxOut {
            value: change,
            script_pubkey: change_spk,
        });
        if let Some((spk, sats)) = recipient_out {
            outs.push(TxOut {
                value: sats,
                script_pubkey: spk,
            });
        }
        (outs, change, fee_with_change, vsize_with_change)
    } else {
        let vsize_no_change =
            estimate_vsize(&input_types, &base_out_sizes).map_err(|e| e.to_string())?;
        let min_fee_no_change = fee_sats(vsize_no_change, fee_rate_sat_vb);
        let required = reference_sats.saturating_add(min_fee_no_change);
        if total_in < required {
            return Err(format!(
                "insufficient funds: total_in={} sat, required={} sat (ref={} + fee={} at {} sat/vB for {} vB)",
                total_in, required, reference_sats, min_fee_no_change, fee_rate_sat_vb, vsize_no_change
            ));
        }
        let fee = total_in - reference_sats;
        let mut outs = vec![TxOut {
            value: 0,
            script_pubkey: op_return_script,
        }];
        if let Some((spk, sats)) = recipient_out {
            outs.push(TxOut {
                value: sats,
                script_pubkey: spk,
            });
        }
        (outs, 0, fee, vsize_no_change)
    };

    let mut tx = Transaction {
        version: 2,
        inputs: all_inputs
            .iter()
            .map(|u| TxIn {
                previous_output: u.outpoint.clone(),
                script_sig: Vec::new(),
                sequence: DEFAULT_SEQUENCE,
                witness: Vec::new(),
            })
            .collect(),
        outputs,
        lock_time: 0,
    };

    let has_signed_p2tr = all_inputs
        .iter()
        .any(|u| u.kind == SpendingKind::P2tr && u.secret_key.is_some());
    let prevouts = if has_signed_p2tr {
        Some(derive_prevouts_from_inputs(&all_inputs)?)
    } else {
        None
    };

    let mut signed_count = 0usize;
    for (idx, u) in all_inputs.iter().enumerate() {
        if let Some(ref sk) = u.secret_key {
            match u.kind {
                SpendingKind::P2shP2wpkh => {
                    sign_p2sh_p2wpkh_input(&mut tx, idx, u.value_sats, sk)?;
                }
                SpendingKind::P2pkh => {
                    sign_p2pkh_input(&mut tx, idx, sk)?;
                }
                SpendingKind::P2wpkh => {
                    sign_p2wpkh_input(&mut tx, idx, u.value_sats, sk)?;
                }
                SpendingKind::P2tr => {
                    sign_p2tr_keypath_input(&mut tx, idx, prevouts.as_ref().unwrap(), sk)?;
                }
            }
            signed_count += 1;
        }
    }

    let signed = signed_count == all_inputs.len();
    let actual_vsize = tx.vsize();

    Ok(BuiltTransaction {
        tx,
        payload_hex,
        signed,
        reference_sats,
        change_sats,
        fee_sats: actual_fee,
        modeled_vsize,
        actual_vsize,
    })
}

/// Assemble (and optionally offline-sign) any Omni Class C transaction.
pub fn build_class_c_tx(req: &BuildClassCRequest) -> Result<BuiltTransaction, String> {
    if let Some(ref rcpt) = req.recipient {
        if is_exodus_address(rcpt) {
            return Err(
                "ExodusAddress cannot be used as a Class C reference recipient (omnicored skips Exodus outputs during reference identification)".to_string(),
            );
        }
    }

    match &req.payload {
        OmniPayload::SendToMany { .. } => {
            return Err(
                "SendToMany (Type 7) requires positional vout mapping; use build_send_to_many"
                    .to_string(),
            );
        }
        OmniPayload::SimpleSend { .. }
        | OmniPayload::SendAll { .. }
        | OmniPayload::SendNonFungible { .. }
        | OmniPayload::DexAccept { .. }
        | OmniPayload::ChangeIssuer { .. }
        | OmniPayload::AddDelegate { .. }
        | OmniPayload::RemoveDelegate { .. } => {
            if req.recipient.is_none() {
                return Err(
                    "recipient reference address is required for reference-bearing Omni transaction types"
                        .to_string(),
                );
            }
        }
        OmniPayload::Grant { .. } => {
            if req.recipient.is_none() && !req.fee_inputs.is_empty() {
                return Err(
                    "Grant (Type 55) with fee_inputs requires an explicit recipient address so fee-sponsor change is not selected as strReference"
                        .to_string(),
                );
            }
        }
        _ => {}
    }

    let payload_bytes = req.payload.encode();
    let op_return_script =
        omni_class_c_script(&payload_bytes, true).map_err(|e| e.to_string())?;
    build_op_return_tx(
        op_return_script,
        mastercoin_wire::hex::encode(&payload_bytes),
        req.recipient.as_ref(),
        &req.sender_inputs,
        &req.fee_inputs,
        &req.change_address,
        req.fee_rate_sat_vb,
        req.min_relay_fee_sat_kvb,
        req.reference_amount_sats,
    )
}

/// Assemble (and optionally offline-sign) an Omni Class C Simple Send (Type 0) transaction.
pub fn build_simple_send(req: &BuildSimpleSendRequest) -> Result<BuiltTransaction, String> {
    build_class_c_tx(&BuildClassCRequest {
        payload: OmniPayload::SimpleSend {
            property_id: req.property_id,
            amount: req.amount,
        },
        recipient: Some(req.recipient.clone()),
        sender_inputs: req.sender_inputs.clone(),
        fee_inputs: req.fee_inputs.clone(),
        change_address: req.change_address.clone(),
        fee_rate_sat_vb: req.fee_rate_sat_vb,
        min_relay_fee_sat_kvb: req.min_relay_fee_sat_kvb,
        reference_amount_sats: req.reference_amount_sats,
    })
}

/// One recipient leg in a Class C Type 7 `SendToMany` batch transfer.
#[derive(Debug, Clone)]
pub struct SendToManyRecipient {
    pub address: Address,
    pub amount: u64,
    /// Optional explicit BTC reference output amount (defaults to `omni_dust_threshold`).
    pub reference_amount_sats: Option<u64>,
}

/// Request for building an Omni Class C Type 7 `SendToMany` multi-recipient transaction.
///
/// Output layout (invariant with or without change):
/// - `vout[0]`: `OP_RETURN` carrying `"omni" || Type 7 payload` with `(1, amt_1), ..., (N, amt_N)`
/// - `vout[1..=N]`: recipient reference outputs (matching `omnicore.cpp:986` `addValidStmAddress(n, addr)`)
/// - `vout[N+1]` (optional): BTC change output (`>= get_dust_threshold`)
#[derive(Debug, Clone)]
pub struct BuildSendToManyRequest {
    pub property_id: u32,
    pub recipients: Vec<SendToManyRecipient>,
    pub sender_inputs: Vec<UtxoInput>,
    pub fee_inputs: Vec<UtxoInput>,
    pub change_address: Address,
    pub fee_rate_sat_vb: u64,
    pub min_relay_fee_sat_kvb: u64,
    /// When false (default), enforces Bitcoin Core 24.1 `MAX_OP_RETURN_RELAY` (83 bytes, max 7 recipients).
    pub allow_large_op_return: bool,
}

/// Assemble (and optionally offline-sign) an Omni Class C Type 7 `SendToMany` transaction.
pub fn build_send_to_many(req: &BuildSendToManyRequest) -> Result<BuiltTransaction, String> {
    const MAX_INT_8_BYTES: u64 = i64::MAX as u64;

    if req.property_id == 0 {
        return Err("SendToMany property_id must be >= 1".to_string());
    }
    if req.recipients.is_empty() {
        return Err("SendToMany requires at least one recipient".to_string());
    }
    if req.recipients.len() > 254 {
        return Err(format!(
            "SendToMany supports at most 254 recipients (got {}, vout indices 1..=254)",
            req.recipients.len()
        ));
    }
    if req.sender_inputs.is_empty() {
        return Err("at least one sender UTXO is required".to_string());
    }
    if req.fee_rate_sat_vb == 0 {
        return Err("fee_rate_sat_vb must be >= 1".to_string());
    }

    let mut payload_outputs: Vec<(u8, u64)> = Vec::with_capacity(req.recipients.len());
    let mut recipient_txouts: Vec<TxOut> = Vec::with_capacity(req.recipients.len());
    let mut total_token_amount: u64 = 0;
    let mut total_ref_sats: u64 = 0;

    for (idx, r) in req.recipients.iter().enumerate() {
        if is_exodus_address(&r.address) {
            return Err(format!(
                "recipient[{}] cannot be ExodusAddress (omnicored skips Exodus outputs in addValidStmAddress)",
                idx
            ));
        }
        if r.amount == 0 || r.amount > MAX_INT_8_BYTES {
            return Err(format!(
                "recipient[{}] token amount {} out of FEATURE_AMOUNTBOUNDS range (1..={})",
                idx, r.amount, MAX_INT_8_BYTES
            ));
        }
        total_token_amount = total_token_amount
            .checked_add(r.amount)
            .filter(|&sum| sum <= MAX_INT_8_BYTES)
            .ok_or_else(|| {
                format!(
                    "SendToMany total token amount exceeds MAX_INT_8_BYTES ({})",
                    MAX_INT_8_BYTES
                )
            })?;

        let spk = r.address.script_pubkey();
        let min_ref_dust = omni_dust_threshold(&spk, req.min_relay_fee_sat_kvb);
        let ref_sats = match r.reference_amount_sats {
            Some(v) if v < min_ref_dust => {
                return Err(format!(
                    "recipient[{}] reference output {} sat is below Omni dust threshold {} sat",
                    idx, v, min_ref_dust
                ));
            }
            Some(v) if v > MAX_MONEY_SATS => {
                return Err(format!(
                    "recipient[{}] reference output {} sat exceeds MAX_MONEY",
                    idx, v
                ));
            }
            Some(v) => v,
            None => min_ref_dust,
        };
        total_ref_sats = total_ref_sats
            .checked_add(ref_sats)
            .filter(|&sum| sum <= MAX_MONEY_SATS)
            .ok_or_else(|| "SendToMany reference outputs exceed MAX_MONEY".to_string())?;

        // vout[0] is OP_RETURN, so recipient idx lives at vout = idx + 1.
        payload_outputs.push(((idx + 1) as u8, r.amount));
        recipient_txouts.push(TxOut {
            value: ref_sats,
            script_pubkey: spk,
        });
    }

    let payload = OmniPayload::SendToMany {
        property_id: req.property_id,
        outputs: payload_outputs,
    };
    let payload_bytes = payload.encode();
    let op_return_script =
        omni_class_c_script(&payload_bytes, !req.allow_large_op_return).map_err(|e| e.to_string())?;

    let change_spk = req.change_address.script_pubkey();
    let min_change_dust = get_dust_threshold(&change_spk, req.min_relay_fee_sat_kvb);

    let mut all_inputs: Vec<&UtxoInput> =
        Vec::with_capacity(req.sender_inputs.len() + req.fee_inputs.len());
    for u in &req.sender_inputs {
        all_inputs.push(u);
    }
    for u in &req.fee_inputs {
        all_inputs.push(u);
    }

    let total_in: u64 = all_inputs
        .iter()
        .try_fold(0u64, |acc, u| acc.checked_add(u.value_sats))
        .ok_or_else(|| "input value overflow".to_string())?;
    if total_in > MAX_MONEY_SATS {
        return Err(format!(
            "total input value {} sat exceeds MAX_MONEY",
            total_in
        ));
    }

    let input_types: Vec<InputType> = all_inputs
        .iter()
        .map(|u| u.kind.to_vsize_input_type())
        .collect();

    let mut base_out_sizes = Vec::with_capacity(1 + recipient_txouts.len());
    base_out_sizes.push(output_size_for_script(op_return_script.len()));
    for txo in &recipient_txouts {
        base_out_sizes.push(output_size_for_script(txo.script_pubkey.len()));
    }
    let mut with_change_sizes = base_out_sizes.clone();
    with_change_sizes.push(output_size_for_script(change_spk.len()));

    let vsize_with_change =
        estimate_vsize(&input_types, &with_change_sizes).map_err(|e| e.to_string())?;
    let fee_with_change = fee_sats(vsize_with_change, req.fee_rate_sat_vb);

    let (outputs, change_sats, actual_fee, modeled_vsize) = if total_in
        >= total_ref_sats
            .saturating_add(fee_with_change)
            .saturating_add(min_change_dust)
    {
        let change = total_in - total_ref_sats - fee_with_change;
        let mut outs = Vec::with_capacity(2 + recipient_txouts.len());
        outs.push(TxOut {
            value: 0,
            script_pubkey: op_return_script,
        });
        outs.extend(recipient_txouts);
        outs.push(TxOut {
            value: change,
            script_pubkey: change_spk,
        });
        (outs, change, fee_with_change, vsize_with_change)
    } else {
        let vsize_no_change =
            estimate_vsize(&input_types, &base_out_sizes).map_err(|e| e.to_string())?;
        let min_fee_no_change = fee_sats(vsize_no_change, req.fee_rate_sat_vb);
        let required = total_ref_sats.saturating_add(min_fee_no_change);
        if total_in < required {
            return Err(format!(
                "insufficient funds for SendToMany: total_in={} sat, required={} sat (refs={} + fee={} at {} sat/vB for {} vB)",
                total_in, required, total_ref_sats, min_fee_no_change, req.fee_rate_sat_vb, vsize_no_change
            ));
        }
        let fee = total_in - total_ref_sats;
        let mut outs = Vec::with_capacity(1 + recipient_txouts.len());
        outs.push(TxOut {
            value: 0,
            script_pubkey: op_return_script,
        });
        outs.extend(recipient_txouts);
        (outs, 0, fee, vsize_no_change)
    };

    let mut tx = Transaction {
        version: 2,
        inputs: all_inputs
            .iter()
            .map(|u| TxIn {
                previous_output: u.outpoint.clone(),
                script_sig: Vec::new(),
                sequence: DEFAULT_SEQUENCE,
                witness: Vec::new(),
            })
            .collect(),
        outputs,
        lock_time: 0,
    };

    let has_signed_p2tr = all_inputs
        .iter()
        .any(|u| u.kind == SpendingKind::P2tr && u.secret_key.is_some());
    let prevouts = if has_signed_p2tr {
        Some(derive_prevouts_from_inputs(&all_inputs)?)
    } else {
        None
    };

    let mut signed_count = 0usize;
    for (idx, u) in all_inputs.iter().enumerate() {
        if let Some(ref sk) = u.secret_key {
            match u.kind {
                SpendingKind::P2shP2wpkh => {
                    sign_p2sh_p2wpkh_input(&mut tx, idx, u.value_sats, sk)?;
                }
                SpendingKind::P2pkh => {
                    sign_p2pkh_input(&mut tx, idx, sk)?;
                }
                SpendingKind::P2wpkh => {
                    sign_p2wpkh_input(&mut tx, idx, u.value_sats, sk)?;
                }
                SpendingKind::P2tr => {
                    sign_p2tr_keypath_input(&mut tx, idx, prevouts.as_ref().unwrap(), sk)?;
                }
            }
            signed_count += 1;
        }
    }

    let signed = signed_count == all_inputs.len();
    let actual_vsize = tx.vsize();

    Ok(BuiltTransaction {
        tx,
        payload_hex: mastercoin_wire::hex::encode(&payload_bytes),
        signed,
        reference_sats: total_ref_sats,
        change_sats,
        fee_sats: actual_fee,
        modeled_vsize,
        actual_vsize,
    })
}

/// Assemble (and optionally offline-sign) a 40-byte `MSC1` L2 state-root checkpoint anchor tx
/// with optional fee-sponsor inputs.
pub fn build_checkpoint_tx_funded(
    epoch: u32,
    state_root: &[u8; 32],
    sender_inputs: &[UtxoInput],
    fee_inputs: &[UtxoInput],
    change_address: &Address,
    fee_rate_sat_vb: u64,
    min_relay_fee_sat_kvb: u64,
) -> Result<BuiltTransaction, String> {
    let op_return_script =
        msc1_checkpoint_script(epoch, state_root).map_err(|e| e.to_string())?;
    let mut raw = Vec::with_capacity(40);
    raw.extend_from_slice(b"MSC1");
    raw.extend_from_slice(&epoch.to_be_bytes());
    raw.extend_from_slice(state_root);
    build_op_return_tx(
        op_return_script,
        mastercoin_wire::hex::encode(&raw),
        None,
        sender_inputs,
        fee_inputs,
        change_address,
        fee_rate_sat_vb,
        min_relay_fee_sat_kvb,
        None,
    )
}

/// Assemble (and optionally offline-sign) a 40-byte `MSC1` L2 state-root checkpoint anchor tx.
pub fn build_checkpoint_tx(
    epoch: u32,
    state_root: &[u8; 32],
    sender_inputs: &[UtxoInput],
    change_address: &Address,
    fee_rate_sat_vb: u64,
    min_relay_fee_sat_kvb: u64,
) -> Result<BuiltTransaction, String> {
    build_checkpoint_tx_funded(
        epoch,
        state_root,
        sender_inputs,
        &[],
        change_address,
        fee_rate_sat_vb,
        min_relay_fee_sat_kvb,
    )
}

/// Assemble (and optionally offline-sign) any Omni Class C transaction under an explicit
/// [`crate::quantum_hygiene::QuantumHygienePolicy`].
pub fn build_class_c_tx_with_hygiene(
    req: &BuildClassCRequest,
    policy: crate::quantum_hygiene::QuantumHygienePolicy,
) -> Result<BuiltTransaction, String> {
    let rcpts: Vec<&Address> = req.recipient.iter().collect();
    crate::quantum_hygiene::enforce_builder_quantum_hygiene(
        policy,
        &req.sender_inputs,
        &req.fee_inputs,
        &rcpts,
        &req.change_address,
    )?;
    build_class_c_tx(req)
}

/// Assemble (and optionally offline-sign) a Class C Simple Send under an explicit
/// [`crate::quantum_hygiene::QuantumHygienePolicy`].
pub fn build_simple_send_with_hygiene(
    req: &BuildSimpleSendRequest,
    policy: crate::quantum_hygiene::QuantumHygienePolicy,
) -> Result<BuiltTransaction, String> {
    crate::quantum_hygiene::enforce_builder_quantum_hygiene(
        policy,
        &req.sender_inputs,
        &req.fee_inputs,
        &[&req.recipient],
        &req.change_address,
    )?;
    build_simple_send(req)
}

/// Assemble (and optionally offline-sign) a Class C Type 7 `SendToMany` transaction under an
/// explicit [`crate::quantum_hygiene::QuantumHygienePolicy`].
pub fn build_send_to_many_with_hygiene(
    req: &BuildSendToManyRequest,
    policy: crate::quantum_hygiene::QuantumHygienePolicy,
) -> Result<BuiltTransaction, String> {
    let rcpts: Vec<&Address> = req.recipients.iter().map(|r| &r.address).collect();
    crate::quantum_hygiene::enforce_builder_quantum_hygiene(
        policy,
        &req.sender_inputs,
        &req.fee_inputs,
        &rcpts,
        &req.change_address,
    )?;
    build_send_to_many(req)
}

/// Assemble (and optionally offline-sign) an `MCQR` v1 Type 200 `AnyData` transaction binding
/// `sender_inputs[0]` on Bitcoin L1 to a 32-byte pure-hash (`HashMerkle` / `SLH-DSA` / `QSB`)
/// recovery root, automatically enforcing [`crate::quantum_hygiene::QuantumHygienePolicy::StrictAtRest`].
pub fn build_pq_recovery_bind_tx(
    binding: &mastercoin_wire::pq_hash::McqrBinding,
    sender_inputs: Vec<UtxoInput>,
    fee_inputs: Vec<UtxoInput>,
    change_address: Address,
    fee_rate_sat_vb: u64,
    min_relay_fee_sat_kvb: u64,
) -> Result<BuiltTransaction, String> {
    let payload = binding.to_omni_payload().map_err(|e| e.to_string())?;
    build_class_c_tx_with_hygiene(
        &BuildClassCRequest {
            payload,
            recipient: None,
            sender_inputs,
            fee_inputs,
            change_address,
            fee_rate_sat_vb,
            min_relay_fee_sat_kvb,
            reference_amount_sats: None,
        },
        crate::quantum_hygiene::QuantumHygienePolicy::StrictAtRest,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastercoin_wire::script::{parse_msc1_checkpoint_script, parse_omni_class_c_script};
    use mastercoin_wire::{hex, Network};

    fn test_key(seed: u8, net: Network) -> SecretKey {
        let mut bytes = [0u8; 32];
        bytes[31] = seed;
        bytes[0] = 0x11;
        SecretKey::from_bytes(bytes, net).unwrap()
    }

    #[test]
    fn test_build_and_sign_p2sh_p2wpkh_simple_send_matches_197_vb_model() {
        let sender_sk = test_key(1, Network::Mainnet);
        let recipient_sk = test_key(2, Network::Mainnet);

        let sender_addr =
            Address::p2sh_p2wpkh_from_pubkey(&sender_sk.compressed_pubkey(), Network::Mainnet);
        let recipient_addr =
            Address::p2sh_p2wpkh_from_pubkey(&recipient_sk.compressed_pubkey(), Network::Mainnet);

        let req = BuildSimpleSendRequest {
            property_id: 2,
            amount: 10_000_000, // 0.1 TMSC (wiki vector)
            recipient: recipient_addr,
            sender_inputs: vec![UtxoInput {
                outpoint: OutPoint::from_display_hex(
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    0,
                )
                .unwrap(),
                value_sats: 50_000,
                kind: SpendingKind::P2shP2wpkh,
                secret_key: Some(sender_sk),
            }],
            fee_inputs: Vec::new(),
            change_address: sender_addr,
            fee_rate_sat_vb: 10,
            min_relay_fee_sat_kvb: 3_000,
            reference_amount_sats: None,
        };

        let built = build_simple_send(&req).unwrap();
        assert!(built.signed);
        assert_eq!(built.payload_hex, "00000000000000020000000000989680");
        assert_eq!(built.reference_sats, 1_620);
        assert_eq!(built.modeled_vsize, 197);
        assert!(built.actual_vsize <= 197 && built.actual_vsize >= 195);
        assert_eq!(built.fee_sats, 1_970);
        assert_eq!(built.change_sats, 50_000 - 1_620 - 1_970);

        let raw = built.tx.serialize();
        let parsed = Transaction::deserialize(&raw).unwrap();
        assert_eq!(parsed.outputs.len(), 3);
        let extracted = parse_omni_class_c_script(&parsed.outputs[0].script_pubkey).unwrap();
        assert_eq!(
            OmniPayload::decode(extracted).unwrap(),
            OmniPayload::SimpleSend {
                property_id: 2,
                amount: 10_000_000
            }
        );
    }

    #[test]
    fn test_funded_by_mixed_p2sh_and_p2pkh_fee_input() {
        let sender_sk = test_key(10, Network::Testnet);
        let fee_sk = test_key(11, Network::Testnet);
        let recipient_sk = test_key(12, Network::Testnet);

        let fee_addr = Address::p2pkh_from_pubkey(&fee_sk.compressed_pubkey(), Network::Testnet);
        let recipient_addr =
            Address::p2sh_p2wpkh_from_pubkey(&recipient_sk.compressed_pubkey(), Network::Testnet);

        let req = BuildSimpleSendRequest {
            property_id: 31,
            amount: 100_000_000,
            recipient: recipient_addr.clone(),
            sender_inputs: vec![UtxoInput {
                outpoint: OutPoint::from_display_hex(
                    "1111111111111111111111111111111111111111111111111111111111111111",
                    0,
                )
                .unwrap(),
                value_sats: 1_620,
                kind: SpendingKind::P2shP2wpkh,
                secret_key: Some(sender_sk),
            }],
            fee_inputs: vec![UtxoInput {
                outpoint: OutPoint::from_display_hex(
                    "2222222222222222222222222222222222222222222222222222222222222222",
                    1,
                )
                .unwrap(),
                value_sats: 100_000,
                kind: SpendingKind::P2pkh,
                secret_key: Some(fee_sk),
            }],
            change_address: fee_addr.clone(),
            fee_rate_sat_vb: 20,
            min_relay_fee_sat_kvb: 3_000,
            reference_amount_sats: None,
        };

        let built = build_simple_send(&req).unwrap();
        assert!(built.signed);
        assert_eq!(built.tx.inputs.len(), 2);
        assert_eq!(built.tx.inputs[0].witness.len(), 2);
        assert!(built.tx.inputs[1].witness.is_empty());
        // Change must precede recipient so omnicored selects recipient (highest vout) as strReference
        assert_eq!(built.tx.outputs[1].script_pubkey, fee_addr.script_pubkey());
        assert_eq!(
            built.tx.outputs[2].script_pubkey,
            recipient_addr.script_pubkey()
        );
        let raw = built.tx.serialize();
        assert_eq!(Transaction::deserialize(&raw).unwrap(), built.tx);
    }

    #[test]
    fn test_issuer_lifecycle_and_checkpoint_builders() {
        let issuer_sk = test_key(21, Network::Mainnet);
        let issuer_addr =
            Address::p2sh_p2wpkh_from_pubkey(&issuer_sk.compressed_pubkey(), Network::Mainnet);
        let utxo = UtxoInput {
            outpoint: OutPoint::from_display_hex(&hex::encode(&[0x55u8; 32]), 0).unwrap(),
            value_sats: 100_000,
            kind: SpendingKind::P2shP2wpkh,
            secret_key: Some(issuer_sk),
        };

        // 1. Managed issuance (Type 54, no recipient output -> OP_RETURN + change)
        let issued = build_class_c_tx(&BuildClassCRequest {
            payload: OmniPayload::IssuanceManaged {
                ecosystem: 1,
                property_type: 2, // divisible
                previous_property_id: 0,
                category: "Finance".into(),
                subcategory: "Stablecoin".into(),
                name: "USDx".into(),
                url: "https://example.org".into(),
                data: "Private USD".into(),
            },
            recipient: None,
            sender_inputs: vec![utxo.clone()],
            fee_inputs: vec![],
            change_address: issuer_addr.clone(),
            fee_rate_sat_vb: 10,
            min_relay_fee_sat_kvb: 3_000,
            reference_amount_sats: None,
        })
        .unwrap();
        assert!(issued.signed);
        assert_eq!(issued.tx.outputs.len(), 2); // OP_RETURN + change
        assert_eq!(issued.reference_sats, 0);

        // 2. Grant (Type 55) with recipient reference output
        let holder = Address::parse("1Po1oWkD2LmodfkBYiAktwh76vkF93LKnh").unwrap();
        let granted = build_class_c_tx(&BuildClassCRequest {
            payload: OmniPayload::Grant {
                property_id: 42,
                amount: 100_000_000_000,
                info: "mint-batch-1".into(),
            },
            recipient: Some(holder),
            sender_inputs: vec![utxo.clone()],
            fee_inputs: vec![],
            change_address: issuer_addr.clone(),
            fee_rate_sat_vb: 10,
            min_relay_fee_sat_kvb: 3_000,
            reference_amount_sats: None,
        })
        .unwrap();
        assert!(granted.signed);
        assert_eq!(granted.tx.outputs.len(), 3);
        assert_eq!(granted.reference_sats, 1_638);

        // 3. FreezeTokens (Type 185, target address inside payload)
        let frozen = build_class_c_tx(&BuildClassCRequest {
            payload: OmniPayload::freeze_tokens_for_address(
                42,
                0,
                "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P",
            )
            .unwrap(),
            recipient: None,
            sender_inputs: vec![utxo.clone()],
            fee_inputs: vec![],
            change_address: issuer_addr.clone(),
            fee_rate_sat_vb: 10,
            min_relay_fee_sat_kvb: 3_000,
            reference_amount_sats: None,
        })
        .unwrap();
        assert!(frozen.signed);
        assert_eq!(frozen.tx.outputs.len(), 2);

        // 4. 40-byte MSC1 L2 state-root checkpoint anchor
        let root = [0x99u8; 32];
        let ckpt = build_checkpoint_tx(7, &root, &[utxo], &issuer_addr, 10, 3_000).unwrap();
        assert!(ckpt.signed);
        assert_eq!(
            parse_msc1_checkpoint_script(&ckpt.tx.outputs[0].script_pubkey),
            Some((7, root))
        );
    }

    #[test]
    fn test_rejects_sub_dust_reference_amount() {
        let recipient = Address::parse("1Po1oWkD2LmodfkBYiAktwh76vkF93LKnh").unwrap();
        let req = BuildSimpleSendRequest {
            property_id: 1,
            amount: 100,
            recipient: recipient.clone(),
            sender_inputs: vec![UtxoInput {
                outpoint: OutPoint::from_display_hex(&hex::encode(&[0x33u8; 32]), 0).unwrap(),
                value_sats: 50_000,
                kind: SpendingKind::P2shP2wpkh,
                secret_key: None,
            }],
            fee_inputs: Vec::new(),
            change_address: recipient,
            fee_rate_sat_vb: 10,
            min_relay_fee_sat_kvb: 3_000,
            reference_amount_sats: Some(546),
        };
        let err = build_simple_send(&req).unwrap_err();
        assert!(err.contains("below Omni dust threshold"));
    }

    #[test]
    fn test_builder_rejects_exodus_recipient_missing_ref_grant_sponsor_and_uncompressed_segwit() {
        let issuer_sk = test_key(31, Network::Mainnet);
        let sponsor_sk = test_key(32, Network::Mainnet);
        let sponsor_addr =
            Address::p2sh_p2wpkh_from_pubkey(&sponsor_sk.compressed_pubkey(), Network::Mainnet);
        let utxo = UtxoInput {
            outpoint: OutPoint::from_display_hex(&hex::encode(&[0x44u8; 32]), 0).unwrap(),
            value_sats: 1_620,
            kind: SpendingKind::P2shP2wpkh,
            secret_key: Some(issuer_sk),
        };
        let fee_utxo = UtxoInput {
            outpoint: OutPoint::from_display_hex(&hex::encode(&[0x45u8; 32]), 0).unwrap(),
            value_sats: 50_000,
            kind: SpendingKind::P2shP2wpkh,
            secret_key: Some(sponsor_sk),
        };

        // 1. ExodusAddress rejected as recipient
        let exodus = Address::parse("1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P").unwrap();
        assert!(build_class_c_tx(&BuildClassCRequest {
            payload: OmniPayload::SimpleSend {
                property_id: 1,
                amount: 100,
            },
            recipient: Some(exodus),
            sender_inputs: vec![utxo.clone()],
            fee_inputs: vec![fee_utxo.clone()],
            change_address: sponsor_addr.clone(),
            fee_rate_sat_vb: 10,
            min_relay_fee_sat_kvb: 3_000,
            reference_amount_sats: None,
        })
        .is_err());

        // 2. Reference-bearing ChangeIssuer without recipient must fail
        assert!(build_class_c_tx(&BuildClassCRequest {
            payload: OmniPayload::ChangeIssuer { property_id: 42 },
            recipient: None,
            sender_inputs: vec![utxo.clone()],
            fee_inputs: vec![fee_utxo.clone()],
            change_address: sponsor_addr.clone(),
            fee_rate_sat_vb: 10,
            min_relay_fee_sat_kvb: 3_000,
            reference_amount_sats: None,
        })
        .is_err());

        // 3. Grant without recipient when fee_inputs is used must fail (prevents minting to fee sponsor)
        assert!(build_class_c_tx(&BuildClassCRequest {
            payload: OmniPayload::Grant {
                property_id: 42,
                amount: 1_000,
                info: String::new(),
            },
            recipient: None,
            sender_inputs: vec![utxo.clone()],
            fee_inputs: vec![fee_utxo.clone()],
            change_address: sponsor_addr.clone(),
            fee_rate_sat_vb: 10,
            min_relay_fee_sat_kvb: 3_000,
            reference_amount_sats: None,
        })
        .is_err());

        // 4. Uncompressed key works for P2PKH but fails for BIP-141 P2SH-P2WPKH
        let mut uncomp_sk = test_key(33, Network::Mainnet);
        uncomp_sk.compressed = false;
        let bad_segwit_utxo = UtxoInput {
            outpoint: OutPoint::from_display_hex(&hex::encode(&[0x46u8; 32]), 0).unwrap(),
            value_sats: 50_000,
            kind: SpendingKind::P2shP2wpkh,
            secret_key: Some(uncomp_sk.clone()),
        };
        assert!(build_class_c_tx(&BuildClassCRequest {
            payload: OmniPayload::EnableFreezing { property_id: 42 },
            recipient: None,
            sender_inputs: vec![bad_segwit_utxo],
            fee_inputs: vec![],
            change_address: sponsor_addr.clone(),
            fee_rate_sat_vb: 10,
            min_relay_fee_sat_kvb: 3_000,
            reference_amount_sats: None,
        })
        .is_err());

        let legacy_utxo = UtxoInput {
            outpoint: OutPoint::from_display_hex(&hex::encode(&[0x47u8; 32]), 0).unwrap(),
            value_sats: 50_000,
            kind: SpendingKind::P2pkh,
            secret_key: Some(uncomp_sk),
        };
        let ok_legacy = build_class_c_tx(&BuildClassCRequest {
            payload: OmniPayload::EnableFreezing { property_id: 42 },
            recipient: None,
            sender_inputs: vec![legacy_utxo],
            fee_inputs: vec![],
            change_address: sponsor_addr,
            fee_rate_sat_vb: 10,
            min_relay_fee_sat_kvb: 3_000,
            reference_amount_sats: None,
        })
        .unwrap();
        assert!(ok_legacy.signed);
        // Uncompressed P2PKH scriptSig pushes a 65-byte SEC1 pubkey
        assert!(ok_legacy.tx.inputs[0].script_sig.len() >= 1 + 70 + 1 + 65);
    }

    #[test]
    fn test_native_segwit_p2wpkh_simple_send_and_172_vb_model() {
        let sender_sk = test_key(51, Network::Regtest);
        let sender_pk = sender_sk.compressed_pubkey();
        let sender_addr = Address::p2wpkh_from_pubkey(&sender_pk, Network::Regtest);
        assert!(sender_addr.encode().starts_with("bcrt1q"));

        let recip_sk = test_key(52, Network::Regtest);
        let recip_addr = Address::p2wpkh_from_pubkey(&recip_sk.compressed_pubkey(), Network::Regtest);
        assert!(recip_addr.encode().starts_with("bcrt1q"));

        let utxo = UtxoInput {
            outpoint: OutPoint::from_display_hex(&hex::encode(&[0x51u8; 32]), 0).unwrap(),
            value_sats: 100_000,
            kind: SpendingKind::P2wpkh,
            secret_key: Some(sender_sk.clone()),
        };

        let built = build_simple_send(&BuildSimpleSendRequest {
            property_id: 3,
            amount: 50_000_000,
            recipient: recip_addr.clone(),
            sender_inputs: vec![utxo],
            fee_inputs: vec![],
            change_address: sender_addr.clone(),
            fee_rate_sat_vb: 10,
            min_relay_fee_sat_kvb: 3_000,
            reference_amount_sats: None,
        })
        .expect("build native SegWit P2WPKH simple send");

        assert!(built.signed);
        assert!(built.tx.inputs[0].script_sig.is_empty());
        assert_eq!(built.tx.inputs[0].witness.len(), 2);
        assert_eq!(built.tx.inputs[0].witness[1].as_slice(), &sender_pk);
        assert!(
            built.actual_vsize <= 172,
            "expected native P2WPKH simple send <= 172 vB, got {}",
            built.actual_vsize
        );
        // Output ordering: [0] OP_RETURN, [1] change, [2] recipient reference (882 sats = 3 * 294 Omni dust)
        assert_eq!(built.tx.outputs.len(), 3);
        assert_eq!(built.tx.outputs[0].value, 0);
        assert_eq!(built.tx.outputs[1].script_pubkey, sender_addr.script_pubkey());
        assert_eq!(built.tx.outputs[2].script_pubkey, recip_addr.script_pubkey());
        assert_eq!(built.reference_sats, 882);

        // Uncompressed key must be rejected for native P2WPKH
        let mut uncomp = test_key(53, Network::Regtest);
        uncomp.compressed = false;
        let bad_utxo = UtxoInput {
            outpoint: OutPoint::from_display_hex(&hex::encode(&[0x52u8; 32]), 0).unwrap(),
            value_sats: 50_000,
            kind: SpendingKind::P2wpkh,
            secret_key: Some(uncomp),
        };
        assert!(build_simple_send(&BuildSimpleSendRequest {
            property_id: 3,
            amount: 100,
            recipient: recip_addr,
            sender_inputs: vec![bad_utxo],
            fee_inputs: vec![],
            change_address: sender_addr,
            fee_rate_sat_vb: 10,
            min_relay_fee_sat_kvb: 3_000,
            reference_amount_sats: None,
        })
        .is_err());
    }

    #[test]
    fn test_send_to_many_vout_layout_and_amount_bounds() {
        let sender_sk = test_key(61, Network::Regtest);
        let sender_addr =
            Address::p2wpkh_from_pubkey(&sender_sk.compressed_pubkey(), Network::Regtest);
        let r1 = Address::p2wpkh_from_pubkey(&test_key(62, Network::Regtest).compressed_pubkey(), Network::Regtest);
        let r2 = Address::p2sh_p2wpkh_from_pubkey(&test_key(63, Network::Regtest).compressed_pubkey(), Network::Regtest);
        let r3 = Address::p2pkh_from_pubkey(&test_key(64, Network::Regtest).compressed_pubkey(), Network::Regtest);

        let utxo = UtxoInput {
            outpoint: OutPoint::from_display_hex(&hex::encode(&[0x61u8; 32]), 0).unwrap(),
            value_sats: 500_000,
            kind: SpendingKind::P2wpkh,
            secret_key: Some(sender_sk.clone()),
        };

        // 1. 3-recipient batch: vout[0]=OP_RETURN, vout[1..=3]=recipients, vout[4]=change
        let built3 = build_send_to_many(&BuildSendToManyRequest {
            property_id: 3,
            recipients: vec![
                SendToManyRecipient {
                    address: r1.clone(),
                    amount: 100_000_000,
                    reference_amount_sats: None,
                },
                SendToManyRecipient {
                    address: r2.clone(),
                    amount: 200_000_000,
                    reference_amount_sats: None,
                },
                SendToManyRecipient {
                    address: r3.clone(),
                    amount: 300_000_000,
                    reference_amount_sats: None,
                },
            ],
            sender_inputs: vec![utxo.clone()],
            fee_inputs: vec![],
            change_address: sender_addr.clone(),
            fee_rate_sat_vb: 10,
            min_relay_fee_sat_kvb: 3_000,
            allow_large_op_return: false,
        })
        .expect("3-recipient SendToMany");

        assert!(built3.signed);
        assert_eq!(built3.tx.outputs.len(), 5);
        assert_eq!(built3.tx.outputs[0].value, 0);
        assert_eq!(built3.tx.outputs[1].script_pubkey, r1.script_pubkey());
        assert_eq!(built3.tx.outputs[2].script_pubkey, r2.script_pubkey());
        assert_eq!(built3.tx.outputs[3].script_pubkey, r3.script_pubkey());
        assert_eq!(built3.tx.outputs[4].script_pubkey, sender_addr.script_pubkey());
        let decoded = OmniPayload::decode(&hex::decode(&built3.payload_hex).unwrap()).unwrap();
        assert_eq!(
            decoded,
            OmniPayload::SendToMany {
                property_id: 3,
                outputs: vec![(1, 100_000_000), (2, 200_000_000), (3, 300_000_000)],
            }
        );

        // 2. 7-recipient batch (max standard 83-byte OP_RETURN relay)
        let seven: Vec<SendToManyRecipient> = (0..7u8)
            .map(|k| SendToManyRecipient {
                address: Address::p2wpkh_from_pubkey(
                    &test_key(70 + k, Network::Regtest).compressed_pubkey(),
                    Network::Regtest,
                ),
                amount: 1_000 * (k as u64 + 1),
                reference_amount_sats: None,
            })
            .collect();
        let built7 = build_send_to_many(&BuildSendToManyRequest {
            property_id: 3,
            recipients: seven.clone(),
            sender_inputs: vec![utxo.clone()],
            fee_inputs: vec![],
            change_address: sender_addr.clone(),
            fee_rate_sat_vb: 10,
            min_relay_fee_sat_kvb: 3_000,
            allow_large_op_return: false,
        })
        .expect("7-recipient standard relay SendToMany");
        assert!(built7.tx.outputs[0].script_pubkey.len() <= 83);
        assert!(
            built7.actual_vsize <= 415,
            "expected 7-recipient P2WPKH STM <= 415 vB, got {}",
            built7.actual_vsize
        );

        // 3. 8 recipients rejected by default (exceeds 83B MAX_OP_RETURN_RELAY), allowed with opt-in
        let mut eight = seven;
        eight.push(SendToManyRecipient {
            address: r1.clone(),
            amount: 9_000,
            reference_amount_sats: None,
        });
        assert!(build_send_to_many(&BuildSendToManyRequest {
            property_id: 3,
            recipients: eight.clone(),
            sender_inputs: vec![utxo.clone()],
            fee_inputs: vec![],
            change_address: sender_addr.clone(),
            fee_rate_sat_vb: 10,
            min_relay_fee_sat_kvb: 3_000,
            allow_large_op_return: false,
        })
        .is_err());
        assert!(build_send_to_many(&BuildSendToManyRequest {
            property_id: 3,
            recipients: eight,
            sender_inputs: vec![utxo.clone()],
            fee_inputs: vec![],
            change_address: sender_addr.clone(),
            fee_rate_sat_vb: 10,
            min_relay_fee_sat_kvb: 3_000,
            allow_large_op_return: true,
        })
        .is_ok());

        // 4. Negative FEATURE_AMOUNTBOUNDS & Exodus checks
        // Zero amount
        assert!(build_send_to_many(&BuildSendToManyRequest {
            property_id: 3,
            recipients: vec![SendToManyRecipient {
                address: r1.clone(),
                amount: 0,
                reference_amount_sats: None,
            }],
            sender_inputs: vec![utxo.clone()],
            fee_inputs: vec![],
            change_address: sender_addr.clone(),
            fee_rate_sat_vb: 10,
            min_relay_fee_sat_kvb: 3_000,
            allow_large_op_return: false,
        })
        .is_err());
        // Single leg > i64::MAX
        assert!(build_send_to_many(&BuildSendToManyRequest {
            property_id: 3,
            recipients: vec![SendToManyRecipient {
                address: r1.clone(),
                amount: (i64::MAX as u64) + 1,
                reference_amount_sats: None,
            }],
            sender_inputs: vec![utxo.clone()],
            fee_inputs: vec![],
            change_address: sender_addr.clone(),
            fee_rate_sat_vb: 10,
            min_relay_fee_sat_kvb: 3_000,
            allow_large_op_return: false,
        })
        .is_err());
        // Combined sum > i64::MAX
        assert!(build_send_to_many(&BuildSendToManyRequest {
            property_id: 3,
            recipients: vec![
                SendToManyRecipient {
                    address: r1.clone(),
                    amount: i64::MAX as u64,
                    reference_amount_sats: None,
                },
                SendToManyRecipient {
                    address: r2.clone(),
                    amount: 1,
                    reference_amount_sats: None,
                },
            ],
            sender_inputs: vec![utxo.clone()],
            fee_inputs: vec![],
            change_address: sender_addr.clone(),
            fee_rate_sat_vb: 10,
            min_relay_fee_sat_kvb: 3_000,
            allow_large_op_return: false,
        })
        .is_err());
        // Exodus recipient rejected
        let exodus_test = Address::parse("mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv").unwrap();
        assert!(build_send_to_many(&BuildSendToManyRequest {
            property_id: 3,
            recipients: vec![SendToManyRecipient {
                address: exodus_test,
                amount: 100,
                reference_amount_sats: None,
            }],
            sender_inputs: vec![utxo],
            fee_inputs: vec![],
            change_address: sender_addr,
            fee_rate_sat_vb: 10,
            min_relay_fee_sat_kvb: 3_000,
            allow_large_op_return: false,
        })
        .is_err());
    }

    #[test]
    fn test_taproot_p2tr_keypath_simple_send_and_send_to_many() {
        let sender_sk = test_key(81, Network::Regtest);
        let sender_addr =
            Address::p2tr_from_xonly(&sender_sk.taproot_output_xonly(), Network::Regtest);
        assert!(sender_addr.encode().starts_with("bcrt1p"));

        let recip_sk = test_key(82, Network::Regtest);
        let recip_addr =
            Address::p2tr_from_xonly(&recip_sk.taproot_output_xonly(), Network::Regtest);
        assert!(recip_addr.encode().starts_with("bcrt1p"));

        let utxo = UtxoInput {
            outpoint: OutPoint::from_display_hex(&hex::encode(&[0x81u8; 32]), 0).unwrap(),
            value_sats: 100_000,
            kind: SpendingKind::P2tr,
            secret_key: Some(sender_sk.clone()),
        };

        let built = build_simple_send(&BuildSimpleSendRequest {
            property_id: 3,
            amount: 25_000_000,
            recipient: recip_addr.clone(),
            sender_inputs: vec![utxo.clone()],
            fee_inputs: vec![],
            change_address: sender_addr.clone(),
            fee_rate_sat_vb: 10,
            min_relay_fee_sat_kvb: 3_000,
            reference_amount_sats: None,
        })
        .expect("build Taproot P2TR simple send");

        assert!(built.signed);
        assert!(built.tx.inputs[0].script_sig.is_empty());
        assert_eq!(built.tx.inputs[0].witness.len(), 1);
        assert_eq!(built.tx.inputs[0].witness[0].len(), 64);
        assert_eq!(built.reference_sats, 990); // 3 * 330 sat Core P2TR dust
        assert!(
            built.actual_vsize <= 186,
            "expected Taproot P2TR simple send <= 186 vB, got {}",
            built.actual_vsize
        );

        // Taproot SendToMany (Type 7)
        let r2 = Address::p2wpkh_from_pubkey(
            &test_key(83, Network::Regtest).compressed_pubkey(),
            Network::Regtest,
        );
        let stm = build_send_to_many(&BuildSendToManyRequest {
            property_id: 3,
            recipients: vec![
                SendToManyRecipient {
                    address: recip_addr.clone(),
                    amount: 10_000_000,
                    reference_amount_sats: None,
                },
                SendToManyRecipient {
                    address: r2,
                    amount: 5_000_000,
                    reference_amount_sats: None,
                },
            ],
            sender_inputs: vec![utxo],
            fee_inputs: vec![],
            change_address: sender_addr.clone(),
            fee_rate_sat_vb: 5,
            min_relay_fee_sat_kvb: 3_000,
            allow_large_op_return: false,
        })
        .expect("build Taproot P2TR SendToMany");
        assert!(stm.signed);
        assert_eq!(stm.tx.inputs[0].witness.len(), 1);
        assert_eq!(stm.tx.inputs[0].witness[0].len(), 64);
        assert_eq!(stm.tx.outputs.len(), 4);

        // P2TR freeze/unfreeze payload encodes 33-byte [0xFE || xonly] (49-byte total payload)
        let freeze = OmniPayload::freeze_tokens_for_address(3, 0, &recip_addr.encode()).unwrap();
        let enc = freeze.encode();
        assert_eq!(enc.len(), 49);
        assert_eq!(OmniPayload::decode(&enc).unwrap(), freeze);

        // Uncompressed key rejected for P2TR
        let mut uncomp = test_key(84, Network::Regtest);
        uncomp.compressed = false;
        let bad_utxo = UtxoInput {
            outpoint: OutPoint::from_display_hex(&hex::encode(&[0x84u8; 32]), 0).unwrap(),
            value_sats: 50_000,
            kind: SpendingKind::P2tr,
            secret_key: Some(uncomp),
        };
        assert!(build_simple_send(&BuildSimpleSendRequest {
            property_id: 3,
            amount: 100,
            recipient: recip_addr,
            sender_inputs: vec![bad_utxo],
            fee_inputs: vec![],
            change_address: sender_addr,
            fee_rate_sat_vb: 10,
            min_relay_fee_sat_kvb: 3_000,
            reference_amount_sats: None,
        })
        .is_err());
    }

    #[test]
    fn test_strict_quantum_hygiene_and_mcqr_recovery_bind_audit() {
        use crate::quantum_hygiene::{
            audit_tx_quantum_exposure, QuantumHygienePolicy, ScriptQuantumPosture,
        };
        use mastercoin_wire::pq_hash::{HashMerkleKeypair, McqrBinding, McqrScheme};

        let sender_sk = test_key(91, Network::Regtest);
        let recip_sk = test_key(92, Network::Regtest);
        let fresh_change_sk = test_key(93, Network::Regtest);

        let sender_p2wpkh =
            Address::p2wpkh_from_pubkey(&sender_sk.compressed_pubkey(), Network::Regtest);
        let sender_p2pkh =
            Address::p2pkh_from_pubkey(&sender_sk.compressed_pubkey(), Network::Regtest);
        let recip_p2sh =
            Address::p2sh_p2wpkh_from_pubkey(&recip_sk.compressed_pubkey(), Network::Regtest);
        let recip_p2tr =
            Address::p2tr_from_xonly(&recip_sk.taproot_output_xonly(), Network::Regtest);
        let fresh_change =
            Address::p2wpkh_from_pubkey(&fresh_change_sk.compressed_pubkey(), Network::Regtest);

        let mk_utxo = || UtxoInput {
            outpoint: OutPoint::from_display_hex(&hex::encode(&[0x91u8; 32]), 0).unwrap(),
            value_sats: 50_000,
            kind: SpendingKind::P2wpkh,
            secret_key: Some(sender_sk.clone()),
        };

        // 1. StrictAtRest rejects P2TR recipient (raw key exposed on-chain at rest)
        let err_p2tr = build_simple_send_with_hygiene(
            &BuildSimpleSendRequest {
                property_id: 1,
                amount: 10_000,
                recipient: recip_p2tr.clone(),
                sender_inputs: vec![mk_utxo()],
                fee_inputs: vec![],
                change_address: fresh_change.clone(),
                fee_rate_sat_vb: 5,
                min_relay_fee_sat_kvb: 3_000,
                reference_amount_sats: None,
            },
            QuantumHygienePolicy::StrictAtRest,
        )
        .unwrap_err();
        assert!(err_p2tr.contains("P2TR"), "got: {err_p2tr}");

        // 2. StrictAtRest rejects reusing sender's underlying ECC key as change EVEN across
        //    different address encodings (spending P2WPKH, sending change to P2PKH of same key)!
        let err_reuse = build_simple_send_with_hygiene(
            &BuildSimpleSendRequest {
                property_id: 1,
                amount: 10_000,
                recipient: recip_p2sh.clone(),
                sender_inputs: vec![mk_utxo()],
                fee_inputs: vec![],
                change_address: sender_p2pkh.clone(),
                fee_rate_sat_vb: 5,
                min_relay_fee_sat_kvb: 3_000,
                reference_amount_sats: None,
            },
            QuantumHygienePolicy::StrictAtRest,
        )
        .unwrap_err();
        assert!(err_reuse.contains("reuses"), "got: {err_reuse}");

        // 3. Permissive build with reused change + P2TR recipient is flagged by raw-tx auditor!
        let leaky_built = build_simple_send(&BuildSimpleSendRequest {
            property_id: 1,
            amount: 10_000,
            recipient: recip_p2tr,
            sender_inputs: vec![mk_utxo()],
            fee_inputs: vec![],
            change_address: sender_p2wpkh,
            fee_rate_sat_vb: 5,
            min_relay_fee_sat_kvb: 3_000,
            reference_amount_sats: None,
        })
        .unwrap();
        let leaky_report = audit_tx_quantum_exposure(&leaky_built.tx);
        assert!(!leaky_report.tier1_at_rest_clean);
        assert_eq!(leaky_report.reused_input_key_vouts, vec![1]);
        assert_eq!(leaky_report.exposed_key_at_rest_vouts, vec![2]);

        // 4. Pure-hash MCQR recovery binding tx with fresh hashed-at-rest change passes StrictAtRest
        //    and is recognized cleanly by audit_tx_quantum_exposure!
        let kp = HashMerkleKeypair::from_seed([0x5au8; 32], 3).unwrap();
        let binding = McqrBinding::new(McqrScheme::HashMerkleWotsSha256, kp.root()).unwrap();
        let mcqr_built = build_pq_recovery_bind_tx(
            &binding,
            vec![mk_utxo()],
            vec![],
            fresh_change,
            5,
            3_000,
        )
        .unwrap();
        assert!(mcqr_built.signed);
        let clean_report = audit_tx_quantum_exposure(&mcqr_built.tx);
        assert!(clean_report.tier1_at_rest_clean);
        assert_eq!(
            clean_report.output_postures,
            vec![
                ScriptQuantumPosture::NonSpendableData,
                ScriptQuantumPosture::HashedAtRest160
            ]
        );
        assert_eq!(
            clean_report.mcqr_binding,
            Some((McqrScheme::HashMerkleWotsSha256, hex::encode(&kp.root())))
        );
    }
}
