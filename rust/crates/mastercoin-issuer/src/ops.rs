//! High-level managed-property & private stablecoin issuer transaction builders.
//!
//! All transactions are constructed and signed offline via `mastercoin-tx` using
//! Class C `OP_RETURN` payloads (<= 83 bytes), P2SH-P2WPKH inputs, optional
//! `--fee-utxo` sponsorship, and 3x Omni dust discipline.

use mastercoin_tx::{
    build_checkpoint_tx_funded, build_class_c_tx_with_hygiene, build_pq_recovery_bind_tx,
    build_send_to_many_with_hygiene, enforce_builder_quantum_hygiene, BuildClassCRequest,
    BuildSendToManyRequest, BuiltTransaction, QuantumHygienePolicy, SendToManyRecipient, UtxoInput,
};
use mastercoin_wire::dust::DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB;
use mastercoin_wire::pq_hash::{McqrBinding, McqrScheme};
use mastercoin_wire::{Address, OmniPayload, MAX_PEG_ORACLES};

const MAX_INT_8_BYTES: u64 = i64::MAX as u64;

fn validate_no_nul(field: &str, value: &str) -> Result<(), String> {
    if value.contains('\0') {
        return Err(format!("{} must not contain NUL bytes", field));
    }
    Ok(())
}

fn validate_issuance_meta(
    ecosystem: u8,
    property_type: u16,
    category: &str,
    subcategory: &str,
    name: &str,
    url: &str,
    data: &str,
) -> Result<(), String> {
    if ecosystem != 1 && ecosystem != 2 {
        return Err(format!("ecosystem must be 1 (main) or 2 (test), got {}", ecosystem));
    }
    if property_type != 1 && property_type != 2 {
        return Err(format!(
            "property_type must be 1 (indivisible) or 2 (divisible), got {}",
            property_type
        ));
    }
    if name.trim().is_empty() {
        return Err("managed property name must not be empty".to_string());
    }
    validate_no_nul("category", category)?;
    validate_no_nul("subcategory", subcategory)?;
    validate_no_nul("name", name)?;
    validate_no_nul("url", url)?;
    validate_no_nul("data", data)?;
    Ok(())
}

/// Common funding, fee, and at-rest quantum-hygiene parameters for an issuer operation.
#[derive(Debug, Clone)]
pub struct IssuerFunding {
    /// Issuer's own UTXOs (index 0 establishes the Omni issuer address).
    pub issuer_inputs: Vec<UtxoInput>,
    /// Optional separate fee-payer UTXOs (`omni_funded_send` pattern).
    pub fee_inputs: Vec<UtxoInput>,
    pub change_address: Address,
    pub fee_rate_sat_vb: u64,
    pub min_relay_fee_sat_kvb: u64,
    /// Optional Tier-1 strict at-rest quantum hygiene (`StrictAtRest` rejects raw-key-at-rest
    /// `P2TR` inputs/outputs and sender-to-change/recipient address reuse).
    pub quantum_hygiene: QuantumHygienePolicy,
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
            quantum_hygiene: QuantumHygienePolicy::Permissive,
        }
    }

    pub fn with_quantum_hygiene(mut self, policy: QuantumHygienePolicy) -> Self {
        self.quantum_hygiene = policy;
        self
    }
}

fn build_with_funding(
    payload: OmniPayload,
    recipient: Option<Address>,
    funding: &IssuerFunding,
) -> Result<BuiltTransaction, String> {
    build_class_c_tx_with_hygiene(
        &BuildClassCRequest {
            payload,
            recipient,
            sender_inputs: funding.issuer_inputs.clone(),
            fee_inputs: funding.fee_inputs.clone(),
            change_address: funding.change_address.clone(),
            fee_rate_sat_vb: funding.fee_rate_sat_vb,
            min_relay_fee_sat_kvb: funding.min_relay_fee_sat_kvb,
            reference_amount_sats: None,
        },
        funding.quantum_hygiene,
    )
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
    validate_issuance_meta(
        ecosystem,
        property_type,
        category,
        subcategory,
        name,
        url,
        data,
    )?;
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
    if property_id == 0 {
        return Err("property_id must be > 0".to_string());
    }
    build_with_funding(OmniPayload::EnableFreezing { property_id }, None, funding)
}

/// Type 72: Disable freezing for a managed property.
pub fn disable_freezing(
    property_id: u32,
    funding: &IssuerFunding,
) -> Result<BuiltTransaction, String> {
    if property_id == 0 {
        return Err("property_id must be > 0".to_string());
    }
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
    if property_id == 0 {
        return Err("property_id must be > 0".to_string());
    }
    if amount == 0 || amount > MAX_INT_8_BYTES {
        return Err("grant amount must be in 1..=MAX_INT_8_BYTES".to_string());
    }
    validate_no_nul("memo", memo)?;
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
    if property_id == 0 {
        return Err("property_id must be > 0".to_string());
    }
    if amount == 0 || amount > MAX_INT_8_BYTES {
        return Err("revoke amount must be in 1..=MAX_INT_8_BYTES".to_string());
    }
    validate_no_nul("memo", memo)?;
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
    if property_id == 0 {
        return Err("property_id must be > 0".to_string());
    }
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
    if property_id == 0 {
        return Err("property_id must be > 0".to_string());
    }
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
    if property_id == 0 {
        return Err("property_id must be > 0".to_string());
    }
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
    if property_id == 0 {
        return Err("property_id must be > 0".to_string());
    }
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
    if property_id == 0 {
        return Err("property_id must be > 0".to_string());
    }
    build_with_funding(
        OmniPayload::RemoveDelegate { property_id },
        Some(delegate),
        funding,
    )
}

/// Type 7 (`FEATURE_SEND_TO_MANY`): Batch payout to multiple recipients in a single
/// Bitcoin transaction (`vout[0]` = OP_RETURN, `vout[1..=N]` = recipients, `vout[N+1]` = optional change).
pub fn batch_send_to_many(
    property_id: u32,
    recipients: Vec<SendToManyRecipient>,
    allow_large_op_return: bool,
    funding: &IssuerFunding,
) -> Result<BuiltTransaction, String> {
    if property_id == 0 {
        return Err("property_id must be > 0".to_string());
    }
    build_send_to_many_with_hygiene(
        &BuildSendToManyRequest {
            property_id,
            recipients,
            sender_inputs: funding.issuer_inputs.clone(),
            fee_inputs: funding.fee_inputs.clone(),
            change_address: funding.change_address.clone(),
            fee_rate_sat_vb: funding.fee_rate_sat_vb,
            min_relay_fee_sat_kvb: funding.min_relay_fee_sat_kvb,
            allow_large_op_return,
        },
        funding.quantum_hygiene,
    )
}

/// Anchor a 40-byte `MSC1` shielded-pool state-root checkpoint on Bitcoin L1
/// (forwarding optional `funding.fee_inputs` sponsor UTXOs and enforcing `funding.quantum_hygiene`).
pub fn anchor_shielded_checkpoint(
    epoch: u32,
    state_root: &[u8; 32],
    funding: &IssuerFunding,
) -> Result<BuiltTransaction, String> {
    enforce_builder_quantum_hygiene(
        funding.quantum_hygiene,
        &funding.issuer_inputs,
        &funding.fee_inputs,
        &[],
        &funding.change_address,
    )?;
    build_checkpoint_tx_funded(
        epoch,
        state_root,
        &funding.issuer_inputs,
        &funding.fee_inputs,
        &funding.change_address,
        funding.fee_rate_sat_vb,
        funding.min_relay_fee_sat_kvb,
    )
}

/// Type 200 (`MCQR` v1 `AnyData`): Bind the issuer or federated reserve address (`issuer_inputs[0]`)
/// on Bitcoin L1 to a 32-byte pure-hash (`HashMerkle` / `SLH-DSA` / `QSB`) quantum-emergency
/// recovery root (`HASH-ONLY-CRYPTO-RESILIENCE.md` §3.3).
///
/// Always enforces [`QuantumHygienePolicy::StrictAtRest`] regardless of `funding.quantum_hygiene`
/// so an `MCQR` binding transaction never parks change in `P2TR` or reuses the exposed sender key.
pub fn bind_pq_recovery(
    scheme: McqrScheme,
    pq_root: [u8; 32],
    funding: &IssuerFunding,
) -> Result<BuiltTransaction, String> {
    let binding = McqrBinding::new(scheme, pq_root).map_err(|e| e.to_string())?;
    build_pq_recovery_bind_tx(
        &binding,
        funding.issuer_inputs.clone(),
        funding.fee_inputs.clone(),
        funding.change_address.clone(),
        funding.fee_rate_sat_vb,
        funding.min_relay_fee_sat_kvb,
    )
}

/// Type 54 + peg trailing block: Issue a protocol-pegged managed property (`PEG-DESIGN.md` §3).
#[allow(clippy::too_many_arguments)]
pub fn issue_pegged_property(
    ecosystem: u8,
    property_type: u16,
    category: &str,
    subcategory: &str,
    name: &str,
    url: &str,
    data: &str,
    peg: mastercoin_wire::PegConfig,
    funding: &IssuerFunding,
) -> Result<BuiltTransaction, String> {
    validate_issuance_meta(
        ecosystem,
        property_type,
        category,
        subcategory,
        name,
        url,
        data,
    )?;
    peg.validate().map_err(|e| e.to_string())?;
    build_with_funding(
        OmniPayload::IssuanceManagedPegged {
            ecosystem,
            property_type,
            previous_property_id: 0,
            category: category.to_string(),
            subcategory: subcategory.to_string(),
            name: name.to_string(),
            url: url.to_string(),
            data: data.to_string(),
            peg,
        },
        None,
        funding,
    )
}

/// Type 57: Deposit bond collateral into `BOND_RESERVE` (`PEG-DESIGN.md` §5).
pub fn deposit_bond(
    property_id: u32,
    amount: u64,
    funding: &IssuerFunding,
) -> Result<BuiltTransaction, String> {
    if property_id == 0 {
        return Err("property_id must be > 0".to_string());
    }
    if amount == 0 || amount > MAX_INT_8_BYTES {
        return Err("bond deposit amount must be in 1..=MAX_INT_8_BYTES".to_string());
    }
    build_with_funding(OmniPayload::BondDeposit { property_id, amount }, None, funding)
}

/// Type 58: Issue pegged units against locked bond (`PEG-DESIGN.md` §5).
pub fn issue_against_bond(
    property_id: u32,
    amount: u64,
    funding: &IssuerFunding,
) -> Result<BuiltTransaction, String> {
    if property_id == 0 {
        return Err("property_id must be > 0".to_string());
    }
    if amount == 0 || amount > MAX_INT_8_BYTES {
        return Err("issue_against_bond amount must be in 1..=MAX_INT_8_BYTES".to_string());
    }
    build_with_funding(
        OmniPayload::IssueAgainstBond { property_id, amount },
        None,
        funding,
    )
}

/// Type 59: Queue (amount > 0) or cancel (amount == 0) a redemption request (`PEG-DESIGN.md` §5).
pub fn redeem_request(
    property_id: u32,
    amount: u64,
    funding: &IssuerFunding,
) -> Result<BuiltTransaction, String> {
    if property_id == 0 {
        return Err("property_id must be > 0".to_string());
    }
    if amount > MAX_INT_8_BYTES {
        return Err("redeem_request amount exceeds MAX_INT_8_BYTES".to_string());
    }
    build_with_funding(
        OmniPayload::RedeemRequest { property_id, amount },
        None,
        funding,
    )
}

/// Type 60: Request, execute, or cancel a timelocked bond withdrawal (`PEG-DESIGN.md` §5).
pub fn withdraw_bond(
    property_id: u32,
    amount: u64,
    action: mastercoin_wire::BondWithdrawAction,
    funding: &IssuerFunding,
) -> Result<BuiltTransaction, String> {
    if property_id == 0 {
        return Err("property_id must be > 0".to_string());
    }
    if matches!(action, mastercoin_wire::BondWithdrawAction::Request) && amount == 0 {
        return Err("withdraw_bond Request requires amount > 0".to_string());
    }
    if amount > MAX_INT_8_BYTES {
        return Err("withdraw_bond amount exceeds MAX_INT_8_BYTES".to_string());
    }
    build_with_funding(
        OmniPayload::BondWithdraw {
            property_id,
            amount,
            action,
        },
        None,
        funding,
    )
}

/// Type 61: Publish a Phase B oracle price + `backed_supply` heartbeat attestation (`PEG-DESIGN.md` §5 & §8.5).
pub fn attest_price(
    property_id: u32,
    price_1e8: u64,
    backed_supply: u64,
    funding: &IssuerFunding,
) -> Result<BuiltTransaction, String> {
    if property_id == 0 {
        return Err("property_id must be > 0".to_string());
    }
    if price_1e8 == 0 || price_1e8 > MAX_INT_8_BYTES || backed_supply > MAX_INT_8_BYTES {
        return Err(
            "price_1e8 must be in 1..=MAX_INT_8_BYTES and backed_supply <= MAX_INT_8_BYTES"
                .to_string(),
        );
    }
    build_with_funding(
        OmniPayload::PriceAttestation {
            property_id,
            price: price_1e8,
            backed_supply,
        },
        None,
        funding,
    )
}

/// Type 62: Propose a timelocked Phase B oracle-set update (`PEG-DESIGN.md` §5).
pub fn update_oracle_set(
    property_id: u32,
    oracle_threshold: u8,
    oracles: Vec<String>,
    funding: &IssuerFunding,
) -> Result<BuiltTransaction, String> {
    if property_id == 0 {
        return Err("property_id must be > 0".to_string());
    }
    let n = oracles.len();
    if n == 0 || n > MAX_PEG_ORACLES {
        return Err(format!("oracle count {} must be in 1..={}", n, MAX_PEG_ORACLES));
    }
    if oracle_threshold == 0 || (oracle_threshold as usize) > n {
        return Err(format!(
            "oracle_threshold {} must be in 1..={}",
            oracle_threshold, n
        ));
    }
    for (i, addr) in oracles.iter().enumerate() {
        if addr.trim().is_empty() || addr.contains('\0') {
            return Err("oracle address must be non-empty and contain no NUL".to_string());
        }
        if oracles[..i].iter().any(|prev| prev == addr) {
            return Err("duplicate oracle address in update_oracle_set".to_string());
        }
    }
    build_with_funding(
        OmniPayload::OracleSetUpdate {
            property_id,
            oracle_threshold,
            oracles,
        },
        None,
        funding,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastercoin_tx::{SecretKey, SpendingKind};
    use mastercoin_wire::{hex, Network, OutPoint};

    fn sk(seed: u8) -> SecretKey {
        let mut raw = [0u8; 32];
        raw[31] = seed;
        SecretKey::from_bytes(raw, Network::Regtest).unwrap()
    }

    #[test]
    fn test_issuer_batch_send_to_many_and_delegates() {
        let issuer_sk = sk(41);
        let issuer_addr =
            Address::p2wpkh_from_pubkey(&issuer_sk.compressed_pubkey(), Network::Regtest);
        let del_addr =
            Address::p2wpkh_from_pubkey(&sk(42).compressed_pubkey(), Network::Regtest);
        let r1 = Address::p2wpkh_from_pubkey(&sk(43).compressed_pubkey(), Network::Regtest);
        let r2 = Address::p2pkh_from_pubkey(&sk(44).compressed_pubkey(), Network::Regtest);

        let funding = IssuerFunding::new(
            vec![UtxoInput {
                outpoint: OutPoint::from_display_hex(&"ab".repeat(32), 0).unwrap(),
                value_sats: 100_000,
                kind: SpendingKind::P2wpkh,
                secret_key: Some(issuer_sk),
            }],
            vec![],
            issuer_addr,
            5,
        );

        let add_tx = add_delegate(3, del_addr.clone(), &funding).expect("add_delegate");
        assert!(add_tx.signed);
        assert_eq!(
            OmniPayload::decode(&hex::decode(&add_tx.payload_hex).unwrap()).unwrap(),
            OmniPayload::AddDelegate { property_id: 3 }
        );

        let rem_tx = remove_delegate(3, del_addr, &funding).expect("remove_delegate");
        assert!(rem_tx.signed);
        assert_eq!(
            OmniPayload::decode(&hex::decode(&rem_tx.payload_hex).unwrap()).unwrap(),
            OmniPayload::RemoveDelegate { property_id: 3 }
        );

        let batch = batch_send_to_many(
            3,
            vec![
                SendToManyRecipient {
                    address: r1,
                    amount: 50_000_000,
                    reference_amount_sats: None,
                },
                SendToManyRecipient {
                    address: r2,
                    amount: 25_000_000,
                    reference_amount_sats: None,
                },
            ],
            false,
            &funding,
        )
        .expect("batch_send_to_many");
        assert!(batch.signed);
        assert_eq!(batch.tx.outputs.len(), 4);
        assert_eq!(
            OmniPayload::decode(&hex::decode(&batch.payload_hex).unwrap()).unwrap(),
            OmniPayload::SendToMany {
                property_id: 3,
                outputs: vec![(1, 50_000_000), (2, 25_000_000)],
            }
        );
    }

    #[test]
    fn test_issuer_pegged_currency_lifecycle_builders() {
        use mastercoin_wire::{BondWithdrawAction, PegConfig, PegMode};

        let issuer_sk = sk(45);
        let issuer_addr =
            Address::p2tr_from_xonly(&issuer_sk.taproot_output_xonly(), Network::Regtest);
        let funding = IssuerFunding::new(
            vec![UtxoInput {
                outpoint: OutPoint::from_display_hex(&"cd".repeat(32), 0).unwrap(),
                value_sats: 100_000,
                kind: SpendingKind::P2tr,
                secret_key: Some(issuer_sk),
            }],
            vec![],
            issuer_addr,
            5,
        );

        let peg_cfg = PegConfig {
            mode: PegMode::PhaseA,
            bond_property: 1,
            ratio_num: 1,
            ratio_den: 1,
            coverage_buffer_bps: 0,
            epoch_blocks: 144,
            min_redeem: 10_000_000,
            withdraw_delay_blocks: 1008,
            oracle_threshold: 0,
            oracles: vec![],
        };
        let t54 = issue_pegged_property(1, 2, "Fin", "Peg", "PegUSD", "", "", peg_cfg.clone(), &funding)
            .expect("issue_pegged_property");
        assert!(t54.signed);
        assert!(matches!(
            OmniPayload::decode(&hex::decode(&t54.payload_hex).unwrap()).unwrap(),
            OmniPayload::IssuanceManagedPegged { ref name, ref peg, .. } if name == "PegUSD" && *peg == peg_cfg
        ));
        assert!(withdraw_bond(5, 0, BondWithdrawAction::Request, &funding).is_err());

        let t57 = deposit_bond(5, 500_000_000, &funding).expect("deposit_bond");
        assert_eq!(
            OmniPayload::decode(&hex::decode(&t57.payload_hex).unwrap()).unwrap(),
            OmniPayload::BondDeposit {
                property_id: 5,
                amount: 500_000_000
            }
        );

        let t58 = issue_against_bond(5, 250_000_000, &funding).expect("issue_against_bond");
        assert_eq!(
            OmniPayload::decode(&hex::decode(&t58.payload_hex).unwrap()).unwrap(),
            OmniPayload::IssueAgainstBond {
                property_id: 5,
                amount: 250_000_000
            }
        );

        let t59 = redeem_request(5, 100_000_000, &funding).expect("redeem_request");
        assert_eq!(
            OmniPayload::decode(&hex::decode(&t59.payload_hex).unwrap()).unwrap(),
            OmniPayload::RedeemRequest {
                property_id: 5,
                amount: 100_000_000
            }
        );

        let t60 = withdraw_bond(5, 50_000_000, BondWithdrawAction::Request, &funding)
            .expect("withdraw_bond");
        assert_eq!(
            OmniPayload::decode(&hex::decode(&t60.payload_hex).unwrap()).unwrap(),
            OmniPayload::BondWithdraw {
                property_id: 5,
                amount: 50_000_000,
                action: BondWithdrawAction::Request
            }
        );

        let t61 = attest_price(5, 100_000_000, 250_000_000, &funding).expect("attest_price");
        assert_eq!(
            OmniPayload::decode(&hex::decode(&t61.payload_hex).unwrap()).unwrap(),
            OmniPayload::PriceAttestation {
                property_id: 5,
                price: 100_000_000,
                backed_supply: 250_000_000
            }
        );

        let t62 = update_oracle_set(
            5,
            1,
            vec!["mrCDrCybB6J1vRfbwM5hemdJz73FwDBC8r".to_string()],
            &funding,
        )
        .expect("update_oracle_set");
        assert_eq!(
            OmniPayload::decode(&hex::decode(&t62.payload_hex).unwrap()).unwrap(),
            OmniPayload::OracleSetUpdate {
                property_id: 5,
                oracle_threshold: 1,
                oracles: vec!["mrCDrCybB6J1vRfbwM5hemdJz73FwDBC8r".to_string()]
            }
        );
    }

    #[test]
    fn test_issuer_quantum_hygiene_single_use_rotation_and_pq_recovery_bind() {
        use mastercoin_tx::audit_tx_quantum_exposure;
        use mastercoin_wire::pq_hash::HashMerkleKeypair;

        let issuer_sk = sk(61);
        let fresh_change_sk = sk(62);
        let next_issuer_sk = sk(63);
        let p2tr_sk = sk(64);

        let issuer_addr =
            Address::p2wpkh_from_pubkey(&issuer_sk.compressed_pubkey(), Network::Regtest);
        let fresh_change_addr =
            Address::p2wpkh_from_pubkey(&fresh_change_sk.compressed_pubkey(), Network::Regtest);
        let next_issuer_addr =
            Address::p2sh_p2wpkh_from_pubkey(&next_issuer_sk.compressed_pubkey(), Network::Regtest);
        let p2tr_addr =
            Address::p2tr_from_xonly(&p2tr_sk.taproot_output_xonly(), Network::Regtest);

        let make_utxo = |sk_val: SecretKey| UtxoInput {
            outpoint: OutPoint::from_display_hex(&"ef".repeat(32), 0).unwrap(),
            value_sats: 120_000,
            kind: SpendingKind::P2wpkh,
            secret_key: Some(sk_val),
        };

        // 1. StrictAtRest rejects sender-to-change reuse on mint/freeze/change_issuer
        let reused_change_funding = IssuerFunding::new(
            vec![make_utxo(issuer_sk.clone())],
            vec![],
            issuer_addr.clone(),
            5,
        )
        .with_quantum_hygiene(QuantumHygienePolicy::StrictAtRest);
        assert!(mint_grant(3, 100_000_000, "mint", Some(next_issuer_addr.clone()), &reused_change_funding).is_err());

        // 2. StrictAtRest rejects raw-key-at-rest P2TR recipient on mint_grant / change_issuer
        let clean_funding = IssuerFunding::new(
            vec![make_utxo(issuer_sk.clone())],
            vec![],
            fresh_change_addr.clone(),
            5,
        )
        .with_quantum_hygiene(QuantumHygienePolicy::StrictAtRest);
        assert!(mint_grant(3, 100_000_000, "mint", Some(p2tr_addr.clone()), &clean_funding).is_err());
        assert!(change_issuer(3, p2tr_addr, &clean_funding).is_err());

        // 3. Single-use authority rotation (`change_issuer` -> fresh hashed-at-rest P2SH-P2WPKH + fresh BTC change)
        //    succeeds and passes `audit_tx_quantum_exposure` with `tier1_at_rest_clean == true`!
        let rot_tx = change_issuer(3, next_issuer_addr, &clean_funding).expect("change_issuer");
        assert!(rot_tx.signed);
        assert_eq!(
            OmniPayload::decode(&hex::decode(&rot_tx.payload_hex).unwrap()).unwrap(),
            OmniPayload::ChangeIssuer { property_id: 3 }
        );
        let audit_rot = audit_tx_quantum_exposure(&rot_tx.tx);
        assert!(audit_rot.tier1_at_rest_clean);

        // 4. `bind_pq_recovery` ALWAYS enforces StrictAtRest (even on Permissive funding) and commits 38B MCQR v1
        let kp = HashMerkleKeypair::from_seed([0x77; 32], 3).unwrap();
        let permissive_reused = IssuerFunding::new(
            vec![make_utxo(issuer_sk)],
            vec![],
            issuer_addr,
            5,
        );
        assert!(bind_pq_recovery(McqrScheme::HashMerkleWotsSha256, kp.root(), &permissive_reused).is_err());
        assert!(bind_pq_recovery(McqrScheme::HashMerkleWotsSha256, [0u8; 32], &clean_funding).is_err());

        let mcqr_tx = bind_pq_recovery(McqrScheme::HashMerkleWotsSha256, kp.root(), &clean_funding)
            .expect("bind_pq_recovery");
        let audit_mcqr = audit_tx_quantum_exposure(&mcqr_tx.tx);
        assert!(audit_mcqr.tier1_at_rest_clean);
        assert_eq!(
            audit_mcqr.mcqr_binding,
            Some((McqrScheme::HashMerkleWotsSha256, hex::encode(&kp.root())))
        );
    }
}
