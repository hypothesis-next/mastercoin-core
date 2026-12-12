//! High-level managed-property & private stablecoin issuer transaction builders.
//!
//! All transactions are constructed and signed offline via `mastercoin-tx` using
//! Class C `OP_RETURN` payloads (<= 83 bytes), P2SH-P2WPKH inputs, optional
//! `--fee-utxo` sponsorship, and 3x Omni dust discipline.

use mastercoin_tx::{
    build_checkpoint_tx, build_class_c_tx, BuildClassCRequest, BuiltTransaction, UtxoInput,
};
use mastercoin_wire::dust::DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB;
use mastercoin_wire::{Address, OmniPayload};

/// Common funding & fee parameters for an issuer operation.
#[derive(Debug, Clone)]
pub struct IssuerFunding {
    /// Issuer's own UTXOs (index 0 establishes the Omni issuer address).
    pub issuer_inputs: Vec<UtxoInput>,
    /// Optional separate fee-payer UTXOs (`omni_funded_send` pattern).
    pub fee_inputs: Vec<UtxoInput>,
    pub change_address: Address,
    pub fee_rate_sat_vb: u64,
    pub min_relay_fee_sat_kvb: u64,
}

impl IssuerFunding {
    pub fn new(
        issuer_inputs: Vec<UtxoInput>,
        fee_inputs: Vec<UtxoInput>,
        change_address: Address,
        fee_rate_sat_vb: u64,
    ) -> Self {
        Self {
            issuer_inputs,
            fee_inputs,
            change_address,
            fee_rate_sat_vb,
            min_relay_fee_sat_kvb: DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
        }
    }
}

fn build_with_funding(
    payload: OmniPayload,
    recipient: Option<Address>,
    funding: &IssuerFunding,
) -> Result<BuiltTransaction, String> {
    build_class_c_tx(&BuildClassCRequest {
        payload,
        recipient,
        sender_inputs: funding.issuer_inputs.clone(),
        fee_inputs: funding.fee_inputs.clone(),
        change_address: funding.change_address.clone(),
        fee_rate_sat_vb: funding.fee_rate_sat_vb,
        min_relay_fee_sat_kvb: funding.min_relay_fee_sat_kvb,
        reference_amount_sats: None,
    })
}

/// Type 54: Issue a new managed-supply property (e.g. a private stablecoin backed on Bitcoin).
/// `ecosystem`: 1 = Mainnet, 2 = Test. `property_type`: 1 = indivisible, 2 = divisible (8 decimals).
#[allow(clippy::too_many_arguments)]
pub fn issue_managed_property(
    ecosystem: u8,
    property_type: u16,
    category: &str,
    subcategory: &str,
    name: &str,
    url: &str,
    data: &str,
    funding: &IssuerFunding,
) -> Result<BuiltTransaction, String> {
    if name.trim().is_empty() {
        return Err("managed property name must not be empty".to_string());
    }
    build_with_funding(
        OmniPayload::IssuanceManaged {
            ecosystem,
            property_type,
            previous_property_id: 0,
            category: category.to_string(),
            subcategory: subcategory.to_string(),
            name: name.to_string(),
            url: url.to_string(),
            data: data.to_string(),
        },
        None,
        funding,
    )
}

/// Type 71: Enable address-level freezing for a managed property (compliance prerequisite).
pub fn enable_freezing(
    property_id: u32,
    funding: &IssuerFunding,
) -> Result<BuiltTransaction, String> {
    build_with_funding(OmniPayload::EnableFreezing { property_id }, None, funding)
}

/// Type 72: Disable freezing for a managed property.
pub fn disable_freezing(
    property_id: u32,
    funding: &IssuerFunding,
) -> Result<BuiltTransaction, String> {
    build_with_funding(OmniPayload::DisableFreezing { property_id }, None, funding)
}

/// Type 55: Grant (mint) tokens of a managed property, optionally directing them to `recipient`.
pub fn mint_grant(
    property_id: u32,
    amount: u64,
    memo: &str,
    recipient: Option<Address>,
    funding: &IssuerFunding,
) -> Result<BuiltTransaction, String> {
    if amount == 0 {
        return Err("grant amount must be > 0".to_string());
    }
    build_with_funding(
        OmniPayload::Grant {
            property_id,
            amount,
            info: memo.to_string(),
        },
        recipient,
        funding,
    )
}

/// Type 56: Revoke (burn) tokens of a managed property held by the issuer.
pub fn burn_revoke(
    property_id: u32,
    amount: u64,
    memo: &str,
    funding: &IssuerFunding,
) -> Result<BuiltTransaction, String> {
    if amount == 0 {
        return Err("revoke amount must be > 0".to_string());
    }
    build_with_funding(
        OmniPayload::Revoke {
            property_id,
            amount,
            memo: memo.to_string(),
        },
        None,
        funding,
    )
}

/// Type 185: Freeze tokens of `property_id` held at `target_address`.
pub fn freeze_address(
    property_id: u32,
    target_address: &str,
    funding: &IssuerFunding,
) -> Result<BuiltTransaction, String> {
    let payload = OmniPayload::freeze_tokens_for_address(property_id, 0, target_address)
        .map_err(|e| e.to_string())?;
    build_with_funding(payload, None, funding)
}

/// Type 186: Unfreeze tokens of `property_id` held at `target_address`.
pub fn unfreeze_address(
    property_id: u32,
    target_address: &str,
    funding: &IssuerFunding,
) -> Result<BuiltTransaction, String> {
    let payload = OmniPayload::unfreeze_tokens_for_address(property_id, 0, target_address)
        .map_err(|e| e.to_string())?;
    build_with_funding(payload, None, funding)
}

/// Type 70: Rotate issuer authority of `property_id` to `new_issuer`.
pub fn change_issuer(
    property_id: u32,
    new_issuer: Address,
    funding: &IssuerFunding,
) -> Result<BuiltTransaction, String> {
    build_with_funding(
        OmniPayload::ChangeIssuer { property_id },
        Some(new_issuer),
        funding,
    )
}

/// Type 73: Add a delegated issuance address for `property_id` (Phase 3 #9).
pub fn add_delegate(
    property_id: u32,
    delegate: Address,
    funding: &IssuerFunding,
) -> Result<BuiltTransaction, String> {
    build_with_funding(
        OmniPayload::AddDelegate { property_id },
        Some(delegate),
        funding,
    )
}

/// Type 74: Remove a delegated issuance address for `property_id` (Phase 3 #9).
pub fn remove_delegate(
    property_id: u32,
    delegate: Address,
    funding: &IssuerFunding,
) -> Result<BuiltTransaction, String> {
    build_with_funding(
        OmniPayload::RemoveDelegate { property_id },
        Some(delegate),
        funding,
    )
}

/// Anchor a 40-byte `MSC1` shielded-pool state-root checkpoint on Bitcoin L1.
pub fn anchor_shielded_checkpoint(
    epoch: u32,
    state_root: &[u8; 32],
    funding: &IssuerFunding,
) -> Result<BuiltTransaction, String> {
    build_checkpoint_tx(
        epoch,
        state_root,
        &funding.issuer_inputs,
        &funding.change_address,
        funding.fee_rate_sat_vb,
        funding.min_relay_fee_sat_kvb,
    )
}
