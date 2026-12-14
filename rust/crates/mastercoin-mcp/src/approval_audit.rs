//! Pre-key scope fence and append-only role-snapshotted approval audit log for `mastercoin-mcp`.
//!
//! Adopted from Ductor (github.com/ductor-io/ductor, PRs #175, #186, #201) by Alex Gibson (realtydev), Apache-2.0, re-implemented for mastercoin-core.
//!
//! Enforces three invariants across every mutating MCP tool (`qsb_fund_address`,
//! `shielded_send_private`) **before** any credential (`rpc_pass`, `proxy_api_key`,
//! `shielded_token_hex`) is read or any outbound TCP socket is opened:
//! 1. Authenticated local principal & bounded 1D `actor_roles` snapshot (`<= 16`
//!    non-empty role strings without control characters; `#175`, `#201`).
//! 2. Pre-key `(network, allow_mainnet)` scope isolation (`#186`): refuses `mainnet`
//!    mutations across both QSB and shielded rails unless `--allow-mainnet` is set,
//!    with zero outbound daemon/shielded HTTP connections.
//! 3. Secret-scrubbed append-only JSONL approval audit trail (`mastercoin.mcp-approval-audit/v1`)
//!    recording both rejected/dry-run turnovers (`approved: false`) and confirmed
//!    executions (`approved: true`), stripping any `FORBIDDEN_SECRET_SUBSTRINGS`
//!    keys before hashing or persisting.

use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;

use crate::json::{obj, Json};
use crate::{McpConfig, ALLOWED_PUBLIC_PREIMAGE_KEYS, FORBIDDEN_SECRET_SUBSTRINGS};

pub const APPROVAL_AUDIT_SCHEMA: &str = "mastercoin.mcp-approval-audit/v1";
pub const DEFAULT_ACTOR_ID: &str = "local-mcp-operator";
pub const DEFAULT_ACTOR_ROLE: &str = "operator";
pub const MAX_ACTOR_ROLES: usize = 16;
pub const MAX_ACTOR_ID_LEN: usize = 256;
pub const MAX_ROLE_LEN: usize = 128;

const EXTRA_AUDIT_SECRET_SUBSTRINGS: &[&str] = &[
    "rpc_pass",
    "api_key",
    "apikey",
    "shielded_token",
    "bearer_token",
];

/// Structured failure returned by the pre-key mutating-tool fence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreKeyFenceError {
    /// Principal or `actor_roles` failed `#175` / `#201` validation; refused before
    /// reading credentials, opening sockets, or writing malformed role rows.
    InvalidPrincipal(String),
    /// Network scope check (`#186`) refused the action; an `approved: false` audit
    /// decision is recorded for the valid principal without touching credentials/sockets.
    NetworkScopeRefused(String),
}

impl PreKeyFenceError {
    pub fn message(&self) -> &str {
        match self {
            PreKeyFenceError::InvalidPrincipal(m) => m.as_str(),
            PreKeyFenceError::NetworkScopeRefused(m) => m.as_str(),
        }
    }
}

/// Immutable append-only approval decision record (`mastercoin.mcp-approval-audit/v1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalAuditEntry {
    pub schema: String,
    pub timestamp_unix: u64,
    pub tool_name: String,
    pub network: String,
    pub actor_id: String,
    pub actor_roles: Vec<String>,
    pub approved: bool,
    pub reason: String,
    pub request_sha256: String,
}

impl ApprovalAuditEntry {
    pub fn to_json(&self) -> Json {
        obj(vec![
            ("actor_id", Json::Str(self.actor_id.clone())),
            (
                "actor_roles",
                Json::Array(
                    self.actor_roles
                        .iter()
                        .map(|r| Json::Str(r.clone()))
                        .collect(),
                ),
            ),
            ("approved", Json::Bool(self.approved)),
            ("network", Json::Str(self.network.clone())),
            ("reason", Json::Str(self.reason.clone())),
            ("request_sha256", Json::Str(self.request_sha256.clone())),
            ("schema", Json::Str(self.schema.clone())),
            ("timestamp_unix", Json::Number(self.timestamp_unix as f64)),
            ("tool_name", Json::Str(self.tool_name.clone())),
        ])
    }

    pub fn to_jsonl_line(&self) -> String {
        let mut line = self.to_json().to_json_string();
        line.push('\n');
        line
    }
}

fn has_control_chars(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

/// Validates `actor_id` and `actor_roles` (`1..=16` unique non-empty trimmed role strings)
/// and returns a defensive owned snapshot of `actor_roles`.
pub fn validate_actor_principal(
    actor_id: &str,
    actor_roles: &[String],
) -> Result<Vec<String>, String> {
    if actor_id.trim().is_empty() || actor_id != actor_id.trim() {
        return Err("actor_id must be a non-empty trimmed string".to_string());
    }
    if actor_id.len() > MAX_ACTOR_ID_LEN || has_control_chars(actor_id) {
        return Err(format!(
            "actor_id must be <= {} printable characters without control bytes",
            MAX_ACTOR_ID_LEN
        ));
    }
    if actor_roles.is_empty() || actor_roles.len() > MAX_ACTOR_ROLES {
        return Err(format!(
            "actor_roles count {} must be in 1..={} roles",
            actor_roles.len(),
            MAX_ACTOR_ROLES
        ));
    }
    let mut snapshot = Vec::with_capacity(actor_roles.len());
    for (idx, role) in actor_roles.iter().enumerate() {
        if role.trim().is_empty() || role != role.trim() {
            return Err(format!(
                "actor_roles[{}] must be a non-empty trimmed string",
                idx
            ));
        }
        if role.len() > MAX_ROLE_LEN || has_control_chars(role) {
            return Err(format!(
                "actor_roles[{}] must be <= {} printable characters without control bytes",
                idx, MAX_ROLE_LEN
            ));
        }
        if snapshot.contains(role) {
            return Err(format!("actor_roles contains duplicate role '{}'", role));
        }
        snapshot.push(role.clone());
    }
    Ok(snapshot)
}

/// Enforces the `#175`/`#186`/`#201` pre-key scope & role-snapshot fence before
/// any mutating tool reads credentials or opens a daemon socket.
pub fn enforce_pre_key_mutating_scope(
    tool_name: &str,
    cfg: &McpConfig,
) -> Result<Vec<String>, PreKeyFenceError> {
    let roles_snapshot = validate_actor_principal(&cfg.actor_id, &cfg.actor_roles)
        .map_err(|e| PreKeyFenceError::InvalidPrincipal(format!("REFUSED: invalid actor principal/roles: {}", e)))?;

    let net_trimmed = cfg.network.trim();
    if net_trimmed.is_empty() || has_control_chars(net_trimmed) {
        return Err(PreKeyFenceError::NetworkScopeRefused(
            "REFUSED: network configuration must be a non-empty identifier.".to_string(),
        ));
    }

    if net_trimmed.eq_ignore_ascii_case("mainnet") && !cfg.allow_mainnet {
        return Err(PreKeyFenceError::NetworkScopeRefused(format!(
            "REFUSED: {} is disabled on mainnet unless mastercoin-mcp is started with --allow-mainnet.",
            tool_name
        )));
    }

    Ok(roles_snapshot)
}

fn is_forbidden_secret_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    if ALLOWED_PUBLIC_PREIMAGE_KEYS.contains(&lower.as_str()) {
        return false;
    }
    FORBIDDEN_SECRET_SUBSTRINGS
        .iter()
        .chain(EXTRA_AUDIT_SECRET_SUBSTRINGS.iter())
        .any(|bad| lower.contains(bad))
}

/// Recursively strips any object entries whose key matches `FORBIDDEN_SECRET_SUBSTRINGS`
/// (or credential key patterns) so secret keys and secret values never enter the
/// canonical request digest or the JSONL approval audit file.
///
/// Returns `(scrubbed_json, had_forbidden_secret_keys)`.
pub fn scrub_arguments_for_audit(val: &Json) -> (Json, bool) {
    match val {
        Json::Object(map) => {
            let mut clean = BTreeMap::new();
            let mut found_secret = false;
            for (k, v) in map {
                if is_forbidden_secret_key(k) {
                    found_secret = true;
                    continue;
                }
                let (clean_v, child_secret) = scrub_arguments_for_audit(v);
                if child_secret {
                    found_secret = true;
                }
                clean.insert(k.clone(), clean_v);
            }
            (Json::Object(clean), found_secret)
        }
        Json::Array(arr) => {
            let mut clean_arr = Vec::with_capacity(arr.len());
            let mut found_secret = false;
            for item in arr {
                let (clean_item, child_secret) = scrub_arguments_for_audit(item);
                if child_secret {
                    found_secret = true;
                }
                clean_arr.push(clean_item);
            }
            (Json::Array(clean_arr), found_secret)
        }
        other => (other.clone(), false),
    }
}

/// Computes the 64-char lowercase hex SHA-256 over canonical scrubbed tool arguments.
pub fn canonical_scrubbed_request_sha256(args: &Json) -> (String, bool) {
    let (scrubbed, had_secrets) = scrub_arguments_for_audit(args);
    let canonical = scrubbed.to_json_string();
    let digest = sha256(canonical.as_bytes());
    (hex::encode(&digest), had_secrets)
}

fn unix_timestamp_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Appends a single validated `ApprovalAuditEntry` line to `path` (`O_CREAT | O_APPEND`).
pub fn append_audit_entry_jsonl(path: &Path, entry: &ApprovalAuditEntry) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Err("approval_audit_log path must not be empty".to_string());
    }
    // Enforce #201 role-snapshot schema guard at the storage boundary as well.
    validate_actor_principal(&entry.actor_id, &entry.actor_roles)?;

    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| format!("open approval audit log '{}': {}", path.display(), e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod 0600 approval audit log '{}': {}", path.display(), e))?;
    }
    let line = entry.to_jsonl_line();
    file.write_all(line.as_bytes())
        .and_then(|()| file.flush())
        .map_err(|e| format!("write approval audit log '{}': {}", path.display(), e))
}

/// Builds a role-snapshotted, secret-scrubbed `ApprovalAuditEntry` and appends it
/// to `cfg.approval_audit_log` when configured.
pub fn record_approval_decision(
    cfg: &McpConfig,
    tool_name: &str,
    args: &Json,
    approved: bool,
    reason: &str,
) -> Result<ApprovalAuditEntry, String> {
    let roles_snapshot = validate_actor_principal(&cfg.actor_id, &cfg.actor_roles)?;
    if tool_name.trim().is_empty() || has_control_chars(tool_name) {
        return Err("tool_name must be a non-empty printable identifier".to_string());
    }
    let (request_sha256, _had_secrets) = canonical_scrubbed_request_sha256(args);
    let entry = ApprovalAuditEntry {
        schema: APPROVAL_AUDIT_SCHEMA.to_string(),
        timestamp_unix: unix_timestamp_now(),
        tool_name: tool_name.to_string(),
        network: cfg.network.trim().to_string(),
        actor_id: cfg.actor_id.clone(),
        actor_roles: roles_snapshot,
        approved,
        reason: reason.to_string(),
        request_sha256,
    };
    if let Some(ref log_path) = cfg.approval_audit_log {
        append_audit_entry_jsonl(log_path, &entry)?;
    }
    Ok(entry)
}
