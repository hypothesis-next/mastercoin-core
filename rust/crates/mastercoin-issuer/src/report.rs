//! Compliance & reserve reporting via `mastercoin-proxy`.

use crate::rpc_client::{escape_json_str, jsonrpc_has_error, ProxyRpcClient};

#[derive(Debug, Clone)]
pub struct IssuerComplianceReport {
    pub property_id: u32,
    pub property_rpc_json: String,
    pub balances_rpc_json: String,
    pub fee_estimate_rpc_json: String,
    /// Optional Phase 4 read-only auditor view-key fingerprint for private stablecoin compliance.
    pub auditor_view_key_id: Option<String>,
}

impl IssuerComplianceReport {
    pub fn to_json(&self) -> String {
        let vk = match &self.auditor_view_key_id {
            Some(v) => format!("\"{}\"", escape_json_str(v)),
            None => "null".to_string(),
        };
        format!(
            "{{\"property_id\":{},\"auditor_view_key_id\":{},\"property\":{},\"balances\":{},\"fee_estimate\":{}}}",
            self.property_id,
            vk,
            self.property_rpc_json.trim(),
            self.balances_rpc_json.trim(),
            self.fee_estimate_rpc_json.trim()
        )
    }
}

/// Fetch a live compliance snapshot for `property_id` through `mastercoin-proxy`.
pub fn fetch_compliance_report(
    client: &ProxyRpcClient,
    property_id: u32,
    auditor_view_key_id: Option<String>,
) -> Result<IssuerComplianceReport, String> {
    let prop = client.get_property(property_id)?;
    if prop.status_code != 200 || jsonrpc_has_error(&prop.body) {
        return Err(format!(
            "omni_getproperty failed (HTTP {}): {}",
            prop.status_code,
            prop.body.trim()
        ));
    }
    let bals = client.get_all_balances_for_id(property_id)?;
    if bals.status_code != 200 || jsonrpc_has_error(&bals.body) {
        return Err(format!(
            "omni_getallbalancesforid failed (HTTP {}): {}",
            bals.status_code,
            bals.body.trim()
        ));
    }
    let fee = client.estimate_smart_fee(6)?;
    if fee.status_code != 200 || jsonrpc_has_error(&fee.body) {
        return Err(format!(
            "estimatesmartfee failed (HTTP {}): {}",
            fee.status_code,
            fee.body.trim()
        ));
    }
    Ok(IssuerComplianceReport {
        property_id,
        property_rpc_json: prop.body,
        balances_rpc_json: bals.body,
        fee_estimate_rpc_json: fee.body,
        auditor_view_key_id,
    })
}
