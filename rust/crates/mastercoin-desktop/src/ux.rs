//! Unified Contact Book and Pre-Send Security & Cost Estimator for `mastercoin-desktop`.
//!
//! Zero external dependencies (`std`-only). Provides:
//! - Unified Contact Cards storing L1, Shielded Hybrid-PQ, and QSB addresses under one name.
//! - Live Pre-Send Security & Cost Receipt across all 4 rails:
//!   `shielded_pq`, `qsb_l1`, `gasless_l1`, and `public_l1`.

use std::sync::Mutex;

/// A unified contact holding all 3 Mastercoin address rails under one human-readable name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contact {
    pub id: String,
    pub name: String,
    pub l1_address: String,
    pub shielded_json: String,
    pub qsb_address: String,
    pub notes: String,
}

/// Thread-safe in-memory Contact Book for the desktop shell session.
#[derive(Debug, Default)]
pub struct ContactBook {
    contacts: Mutex<Vec<Contact>>,
}

impl ContactBook {
    pub fn new() -> Self {
        Self {
            contacts: Mutex::new(Vec::new()),
        }
    }

    pub fn list(&self) -> Vec<Contact> {
        self.contacts.lock().unwrap().clone()
    }

    pub fn upsert(&self, contact: Contact) -> Result<Contact, String> {
        if contact.name.trim().is_empty() {
            return Err("contact name must not be empty".to_string());
        }
        if contact.name.len() > 80 {
            return Err("contact name exceeds 80 characters".to_string());
        }
        let id = if contact.id.trim().is_empty() {
            slugify(&contact.name)
        } else {
            slugify(&contact.id)
        };
        let normalized = Contact {
            id: id.clone(),
            name: contact.name.trim().to_string(),
            l1_address: contact.l1_address.trim().to_string(),
            shielded_json: contact.shielded_json.trim().to_string(),
            qsb_address: contact.qsb_address.trim().to_string(),
            notes: contact.notes.trim().to_string(),
        };
        let mut guard = self.contacts.lock().unwrap();
        if guard.len() >= 256 && !guard.iter().any(|c| c.id == id) {
            return Err("contact book limit (256) reached".to_string());
        }
        if let Some(existing) = guard.iter_mut().find(|c| c.id == id) {
            *existing = normalized.clone();
        } else {
            guard.push(normalized.clone());
        }
        Ok(normalized)
    }

    pub fn delete(&self, id: &str) -> bool {
        let mut guard = self.contacts.lock().unwrap();
        let before = guard.len();
        guard.retain(|c| c.id != id);
        guard.len() < before
    }

    pub fn to_json(&self) -> String {
        let items: Vec<String> = self
            .list()
            .into_iter()
            .map(|c| {
                format!(
                    "{{\"id\":\"{}\",\"name\":\"{}\",\"l1_address\":\"{}\",\"shielded_json\":\"{}\",\"qsb_address\":\"{}\",\"notes\":\"{}\"}}",
                    escape_json(&c.id),
                    escape_json(&c.name),
                    escape_json(&c.l1_address),
                    escape_json(&c.shielded_json),
                    escape_json(&c.qsb_address),
                    escape_json(&c.notes),
                )
            })
            .collect();
        format!("{{\"ok\":true,\"contacts\":[{}]}}", items.join(","))
    }
}

/// Request payload for `POST /api/v1/estimate`.
#[derive(Debug, Clone)]
pub struct EstimateRequest {
    pub mode: String,
    pub fee_rate_sat_vb: u64,
    pub require_quantum_safe: bool,
    pub source_is_shielded: bool,
    pub escrow_2of3: bool,
    pub batched_epoch: bool,
    pub auditor_label: String,
}

/// Structured Pre-Send Security & Cost Receipt returned by `POST /api/v1/estimate`.
#[derive(Debug, Clone)]
pub struct SecurityCostEstimate {
    pub mode: String,
    pub privacy_badge: String,
    pub privacy_detail: String,
    pub quantum_badge: String,
    pub quantum_safe: bool,
    pub blocked_by_quantum_guard: bool,
    pub crypto_stack: String,
    pub vbytes_est: u64,
    pub user_miner_fee_sats: u64,
    pub user_dust_sats: u64,
    pub user_total_l1_sats: u64,
    pub qsb_grind_est_usd: String,
    pub compliance_summary: String,
    pub warnings: Vec<String>,
}

/// Computes an honest, protocol-accurate Security & Cost Receipt for any send mode.
pub fn compute_estimate(req: &EstimateRequest) -> Result<SecurityCostEstimate, String> {
    let fee_rate = req.fee_rate_sat_vb.clamp(1, 5000);
    let mut warnings = Vec::new();

    let (
        privacy_badge,
        privacy_detail,
        quantum_badge,
        quantum_safe,
        crypto_stack,
        vbytes_est,
        user_miner_fee_sats,
        user_dust_sats,
        qsb_grind_est_usd,
    ) = match req.mode.as_str() {
        "shielded_pq" => {
            if !req.batched_epoch {
                warnings.push(
                    "Immediate unbatched send selected: enable Shuffled Epoch Batching (default) to hide submission timing and work with --batch-only pools."
                        .to_string(),
                );
            }
            (
                if req.batched_epoch {
                    "PRIVATE · SHIELDED · EPOCH BATCHED"
                } else {
                    "PRIVATE · SHIELDED (UNBATCHED)"
                },
                if req.batched_epoch {
                    "Sender, recipient, amount, asset, memo, and submission timing are hidden via Shuffled Epoch Batching + Hybrid PQ stealth encryption."
                } else {
                    "Sender, recipient, amount, asset, and memo are hidden from L1, but immediate submission reveals timing to the pool."
                },
                "POST-QUANTUM ENCRYPTED (ML-KEM-768 + X25519)",
                true,
                if req.batched_epoch {
                    "Shuffled Epoch Batch + 64-bit Bulletproofs IPA (688 B) + Triptych O(log N) + Hybrid ML-KEM-768/X25519 stealth envelope (0 vB on L1)"
                } else {
                    "64-bit Bulletproofs IPA (688 B) + Triptych O(log N) + Hybrid ML-KEM-768/X25519 stealth envelope (0 vB on L1)"
                },
                0u64,
                0u64,
                0u64,
                "0.00",
            )
        }
        "qsb_l1" => {
            warnings.push(
                "Signet/Testnet milestone rail: QSB_BLOCK remains NEVER_ACTIVATED on Bitcoin mainnet until a separate maintainer activation decision."
                    .to_string(),
            );
            let vbytes = 2_650u64;
            (
                "PUBLIC · BITCOIN L1",
                "Visible on-chain; authorized by quantum-resistant HORS bare script instead of ECDSA.",
                "QUANTUM-SAFE L1 SPEND (QSB CONFIG A HORS)",
                true,
                "QSB Config A bare script (~9,650 B, n=150, t=8 HORS) + GPU nLockTime hash-grind",
                vbytes,
                vbytes.saturating_mul(fee_rate),
                1_638u64,
                "0.15",
            )
        }
        "gasless_l1" => {
            warnings.push(
                "Transparent L1 commerce rail: sender, recipient, property ID, and amount are visible on Bitcoin L1 and to the sponsor relay. Prefer Private Shielded Checkout for default commerce."
                    .to_string(),
            );
            (
                "PUBLIC · SPONSORED L1",
                "Visible on Bitcoin L1; BTC miner fee and dust are paid by your local/community mastercoin-sponsor relay.",
                "CLASSICAL ECDSA (NOT QUANTUM-SAFE)",
                false,
                "Two-phase sponsored Class C OP_RETURN SimpleSend (~245 vB paid by sponsor; 0 sat user BTC cost)",
                245u64,
                0u64,
                0u64,
                "0.00",
            )
        }
        "public_l1" => {
            let vbytes = if req.escrow_2of3 { 401u64 } else { 197u64 };
            (
                "PUBLIC · BITCOIN L1",
                "Fully transparent on Bitcoin L1 — verifiable by any Omni/Mastercoin full node.",
                "CLASSICAL ECDSA (NOT QUANTUM-SAFE)",
                false,
                if req.escrow_2of3 {
                    "2-of-3 Ephemeral P2SH Multisig Escrow + Class C OP_RETURN SimpleSend (~401 vB)"
                } else {
                    "Class C OP_RETURN SimpleSend (P2SH-P2WPKH ~197 vB + 3x Omni dust)"
                },
                vbytes,
                vbytes.saturating_mul(fee_rate),
                1_638u64,
                "0.00",
            )
        }
        other => return Err(format!("unsupported send mode '{}'", other)),
    };

    if req.source_is_shielded && req.mode != "shielded_pq" {
        warnings.push(
            "Privacy downgrade: moving funds from a Shielded note to a Public L1 rail reveals the peg-out amount and destination on-chain."
                .to_string(),
        );
    }

    let blocked_by_quantum_guard = req.require_quantum_safe && !quantum_safe;
    if blocked_by_quantum_guard {
        warnings.push(
            "Blocked by Require Quantum-Safe guardrail: switch to Private & Post-Quantum (ML-KEM-768) or Quantum-Safe L1 (QSB), or disable the guardrail."
                .to_string(),
        );
    }

    let compliance_summary = if req.mode == "shielded_pq" {
        if req.auditor_label.trim().is_empty() {
            "Fully Private — no auditor view key shared".to_string()
        } else {
            format!(
                "Selective Disclosure — read-only incoming view key scoped to '{}'",
                req.auditor_label.trim()
            )
        }
    } else if req.escrow_2of3 {
        "Public L1 + 2-of-3 Ephemeral Escrow (use Private Commerce tab for unlinkable per-trade keys)".to_string()
    } else {
        "Public on-chain auditability (no view key needed)".to_string()
    };

    Ok(SecurityCostEstimate {
        mode: req.mode.clone(),
        privacy_badge: privacy_badge.to_string(),
        privacy_detail: privacy_detail.to_string(),
        quantum_badge: quantum_badge.to_string(),
        quantum_safe,
        blocked_by_quantum_guard,
        crypto_stack: crypto_stack.to_string(),
        vbytes_est,
        user_miner_fee_sats,
        user_dust_sats,
        user_total_l1_sats: user_miner_fee_sats.saturating_add(user_dust_sats),
        qsb_grind_est_usd: qsb_grind_est_usd.to_string(),
        compliance_summary,
        warnings,
    })
}

impl SecurityCostEstimate {
    pub fn to_json(&self) -> String {
        let warns: Vec<String> = self
            .warnings
            .iter()
            .map(|w| format!("\"{}\"", escape_json(w)))
            .collect();
        format!(
            concat!(
                "{{\"ok\":true,",
                "\"mode\":\"{}\",",
                "\"privacy_badge\":\"{}\",",
                "\"privacy_detail\":\"{}\",",
                "\"quantum_badge\":\"{}\",",
                "\"quantum_safe\":{},",
                "\"blocked_by_quantum_guard\":{},",
                "\"crypto_stack\":\"{}\",",
                "\"vbytes_est\":{},",
                "\"user_miner_fee_sats\":{},",
                "\"user_dust_sats\":{},",
                "\"user_total_l1_sats\":{},",
                "\"qsb_grind_est_usd\":\"{}\",",
                "\"compliance_summary\":\"{}\",",
                "\"warnings\":[{}]}}"
            ),
            escape_json(&self.mode),
            escape_json(&self.privacy_badge),
            escape_json(&self.privacy_detail),
            escape_json(&self.quantum_badge),
            self.quantum_safe,
            self.blocked_by_quantum_guard,
            escape_json(&self.crypto_stack),
            self.vbytes_est,
            self.user_miner_fee_sats,
            self.user_dust_sats,
            self.user_total_l1_sats,
            escape_json(&self.qsb_grind_est_usd),
            escape_json(&self.compliance_summary),
            warns.join(","),
        )
    }
}

pub fn parse_contact_json(body: &str) -> Contact {
    Contact {
        id: extract_json_str(body, "id").unwrap_or_default(),
        name: extract_json_str(body, "name").unwrap_or_default(),
        l1_address: extract_json_str(body, "l1_address").unwrap_or_default(),
        shielded_json: extract_json_str(body, "shielded_json").unwrap_or_default(),
        qsb_address: extract_json_str(body, "qsb_address").unwrap_or_default(),
        notes: extract_json_str(body, "notes").unwrap_or_default(),
    }
}

pub fn parse_estimate_json(body: &str) -> EstimateRequest {
    EstimateRequest {
        mode: extract_json_str(body, "mode").unwrap_or_else(|| "shielded_pq".to_string()),
        fee_rate_sat_vb: extract_json_u64(body, "fee_rate_sat_vb").unwrap_or(5),
        require_quantum_safe: extract_json_bool(body, "require_quantum_safe").unwrap_or(false),
        source_is_shielded: extract_json_bool(body, "source_is_shielded").unwrap_or(false),
        escrow_2of3: extract_json_bool(body, "escrow_2of3").unwrap_or(false),
        batched_epoch: extract_json_bool(body, "batched_epoch").unwrap_or(true),
        auditor_label: extract_json_str(body, "auditor_label").unwrap_or_default(),
    }
}

fn slugify(s: &str) -> String {
    let mut out = String::new();
    for ch in s.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if (ch == ' ' || ch == '-' || ch == '_') && !out.ends_with('-') {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "contact".to_string()
    } else {
        trimmed
    }
}

pub fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {}
            c => out.push(c),
        }
    }
    out
}

pub fn extract_json_str(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{}\"", key);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    if !after.starts_with('"') {
        return None;
    }
    let mut out = String::new();
    let mut chars = after[1..].chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some(other) => out.push(other),
                None => break,
            }
        } else if ch == '"' {
            return Some(out);
        } else {
            out.push(ch);
        }
    }
    None
}

fn extract_json_u64(json: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{}\"", key);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u64>().ok()
}

fn extract_json_bool(json: &str, key: &str) -> Option<bool> {
    let needle = format!("\"{}\"", key);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    if after.starts_with("true") {
        Some(true)
    } else if after.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

pub const QSB_COLAB_URL: &str =
    "https://colab.research.google.com/github/mastercoin-MSC/mastercoin-core/blob/maintained/contrib/mastercoin/qsb/qsb_colab_grinder.ipynb";

const FORBIDDEN_QSB_SECRET_KEYS: &[&str] = &[
    "preimage",
    "privkey",
    "private_key",
    "secret",
    "mnemonic",
    "seed",
    "wif",
    "xprv",
    "passphrase",
    "password",
    "hors_sk",
    "spend_sk",
];

/// Audits a pasted QSB `grind_bundle.json` for zero-secret safety and returns
/// provider-specific time, cost, and privacy guidance for the 4-Step Quantum Spend Wizard.
pub fn audit_qsb_wizard_bundle(bundle_json: &str, provider: &str) -> Result<String, String> {
    let lower_raw = bundle_json.to_ascii_lowercase();
    if let Some(flag) = extract_json_bool(&lower_raw, "contains_preimages") {
        if flag {
            return Err(
                "SECURITY STOP: bundle marks contains_preimages=true. Never upload HORS preimages to any cloud GPU!"
                    .to_string(),
            );
        }
    }
    // Strip known public exportqsbgrind keys ("txin0_preimage_hex" and "contains_preimages")
    // before checking for forbidden secret substrings so real exportqsbgrind JSON passes cleanly.
    let sanitized_lower = lower_raw
        .replace("\"txin0_preimage_hex\"", "\"txin0_sighash_in0_hex\"")
        .replace("\"contains_preimages\"", "\"public_only_bundle\"");
    for bad in FORBIDDEN_QSB_SECRET_KEYS {
        if sanitized_lower.contains(bad) {
            return Err(format!(
                "SECURITY STOP: forbidden secret-like token '{}' detected in bundle. Never upload private keys or HORS preimages to any cloud GPU!",
                bad
            ));
        }
    }

    let funding_txid = extract_json_str(bundle_json, "funding_txid")
        .ok_or("missing required public field 'funding_txid'")?;
    if funding_txid.len() != 64 || !funding_txid.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("funding_txid must be a 64-character hex string".to_string());
    }
    let dest_address = extract_json_str(bundle_json, "dest_address")
        .ok_or("missing required public field 'dest_address'")?;
    if dest_address.trim().is_empty() {
        return Err("dest_address must not be empty".to_string());
    }
    for req in ["pin_sig", "sig_r1", "sig_r2"] {
        if extract_json_str(bundle_json, req).is_none() {
            return Err(format!("missing required public signature field '{}'", req));
        }
    }

    let (provider_label, time_est, cost_est, privacy_note, next_cmd) = match provider {
        "local_gpu" => (
            "Local NVIDIA GPU (Offline)",
            "~1–3 days (RTX 4060) · ~6–12 hours (RTX 4090)",
            "$0.00 (electricity only)",
            "Maximum privacy — 100% offline on your own hardware.",
            "python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py status",
        ),
        "morpheus" => (
            "Morpheus / Lumerin (Decentralized GPU)",
            "~45 min – 2 hours",
            "~$0.15 – $2.00 (pay-per-job)",
            "High privacy — decentralized GPU compute, no Google or cloud KYC.",
            "python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py export-paste --bundle grind_bundle.json --provider morpheus",
        ),
        "runpod" => (
            "RunPod / Vast.ai / SSH Cloud GPU",
            "~45 min – 2 hours (8x 4090 / 4x H100)",
            "~$2.00 – $5.00 spot burst",
            "Medium-high privacy — ephemeral rented GPU pod, no Google login, zero private keys.",
            "python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py export-paste --bundle grind_bundle.json --provider runpod",
        ),
        _ => (
            "Google Colab (1-Click Browser GPU)",
            "~7–17h (A100) · ~14–34h (L4) · T4 test-only",
            "Free T4 (test) / Colab Pro–Pro+",
            "Standard privacy — public nonce search only; zero private keys ever touch Google.",
            "python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py export-paste --bundle grind_bundle.json --provider colab",
        ),
    };

    Ok(format!(
        concat!(
            "{{\"ok\":true,\"safe_public_only\":true,",
            "\"funding_txid\":\"{}\",",
            "\"dest_address\":\"{}\",",
            "\"provider\":\"{}\",",
            "\"provider_label\":\"{}\",",
            "\"time_est\":\"{}\",",
            "\"cost_est\":\"{}\",",
            "\"privacy_note\":\"{}\",",
            "\"colab_url\":\"{}\",",
            "\"next_cmd\":\"{}\"}}"
        ),
        escape_json(&funding_txid),
        escape_json(&dest_address),
        escape_json(provider),
        escape_json(provider_label),
        escape_json(time_est),
        escape_json(cost_est),
        escape_json(privacy_note),
        escape_json(QSB_COLAB_URL),
        escape_json(next_cmd),
    ))
}

const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const MAX_MSC1_RAW_BYTES: usize = 4096;

/// Standard RFC 4648 Base64 encoder (used for HTTP Basic auth to local RPC).
pub fn encode_b64_standard(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(((bytes.len() + 2) / 3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_STD[((triple >> 18) & 0x3f) as usize] as char);
        out.push(B64_STD[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_STD[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_STD[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn encode_b64url(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(((bytes.len() + 2) / 3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_URL[((triple >> 18) & 0x3f) as usize] as char);
        out.push(B64_URL[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_URL[((triple >> 6) & 0x3f) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(B64_URL[(triple & 0x3f) as usize] as char);
        }
    }
    out
}

fn decode_b64url(s: &str) -> Result<Vec<u8>, String> {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > ((MAX_MSC1_RAW_BYTES + 2) / 3) * 4 {
        return Err("invalid msc1 payload length".to_string());
    }
    let val = |c: u8| -> Result<u32, String> {
        match c {
            b'A'..=b'Z' => Ok((c - b'A') as u32),
            b'a'..=b'z' => Ok((c - b'a' + 26) as u32),
            b'0'..=b'9' => Ok((c - b'0' + 52) as u32),
            b'-' => Ok(62),
            b'_' => Ok(63),
            _ => Err("invalid character in msc1 address".to_string()),
        }
    };
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    let mut i = 0;
    while i < bytes.len() {
        let rem = bytes.len() - i;
        if rem == 1 {
            return Err("truncated msc1 base64url tail".to_string());
        }
        let v0 = val(bytes[i])?;
        let v1 = val(bytes[i + 1])?;
        out.push(((v0 << 2) | (v1 >> 4)) as u8);
        if rem >= 3 {
            let v2 = val(bytes[i + 2])?;
            out.push((((v1 & 0x0f) << 4) | (v2 >> 2)) as u8);
            if rem >= 4 {
                let v3 = val(bytes[i + 3])?;
                out.push((((v2 & 0x03) << 6) | v3) as u8);
            }
        }
        i += 4;
    }
    Ok(out)
}

fn hex_decode_strict(s: &str, label: &str) -> Result<Vec<u8>, String> {
    let t = s.trim();
    if t.is_empty() || (t.len() % 2) != 0 {
        return Err(format!("{} must be non-empty even-length hex", label));
    }
    let b = t.as_bytes();
    let mut out = Vec::with_capacity(b.len() / 2);
    let nib = |c: u8| -> Result<u8, String> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            b'A'..=b'F' => Ok(c - b'A' + 10),
            _ => Err(format!("invalid hex in {}", label)),
        }
    };
    for pair in b.chunks_exact(2) {
        out.push((nib(pair[0])? << 4) | nib(pair[1])?);
    }
    Ok(out)
}

fn hex_encode_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

/// Encodes a Shielded Hybrid-PQ address into a compact single-string `msc1:<base64url>` format.
/// Wire layout: `[0x01, u16_be(spend_len), spend, u16_be(x25519_len), x25519, u16_be(mlkem_len), mlkem]`.
pub fn encode_msc1_shielded_address(
    spend_pk_hex: &str,
    x25519_pk_hex: &str,
    mlkem768_ek_hex: &str,
) -> Result<String, String> {
    let sp = hex_decode_strict(spend_pk_hex, "spend_pk")?;
    let xp = hex_decode_strict(x25519_pk_hex, "x25519_pk")?;
    let mk = hex_decode_strict(mlkem768_ek_hex, "mlkem768_ek")?;
    let total = 1 + 2 + sp.len() + 2 + xp.len() + 2 + mk.len();
    if total > MAX_MSC1_RAW_BYTES {
        return Err("shielded address exceeds maximum size".to_string());
    }
    let mut raw = Vec::with_capacity(total);
    raw.push(0x01);
    for part in [&sp, &xp, &mk] {
        raw.extend_from_slice(&(part.len() as u16).to_be_bytes());
        raw.extend_from_slice(part);
    }
    Ok(format!("msc1:{}", encode_b64url(&raw)))
}

/// Decodes either a single-string `msc1:<base64url>` address OR a legacy Shielded JSON object
/// into `(spend_pk_hex, x25519_pk_hex, mlkem768_ek_hex)`.
pub fn decode_shielded_recipient(input: &str) -> Result<(String, String, String), String> {
    let trimmed = input.trim();
    if let Some(rest) = trimmed
        .strip_prefix("msc1:")
        .or_else(|| trimmed.strip_prefix("MSC1:"))
    {
        let raw = decode_b64url(rest.trim())?;
        if raw.len() < 7 || raw[0] != 0x01 {
            return Err("invalid or unsupported msc1 address version".to_string());
        }
        let mut pos = 1usize;
        let mut take_part = |label: &str| -> Result<String, String> {
            if pos + 2 > raw.len() {
                return Err(format!("truncated {} length in msc1 address", label));
            }
            let len = u16::from_be_bytes([raw[pos], raw[pos + 1]]) as usize;
            pos += 2;
            if len == 0 || pos + len > raw.len() {
                return Err(format!("truncated {} bytes in msc1 address", label));
            }
            let hex = hex_encode_lower(&raw[pos..pos + len]);
            pos += len;
            Ok(hex)
        };
        let sp = take_part("spend_pk")?;
        let xp = take_part("x25519_pk")?;
        let mk = take_part("mlkem768_ek")?;
        if pos != raw.len() {
            return Err("trailing bytes in msc1 address".to_string());
        }
        return Ok((sp, xp, mk));
    }

    // Legacy JSON fallback: {"spend_pk":"...","x25519_pk":"...","mlkem768_ek":"..."}
    let sp = extract_json_str(trimmed, "spend_pk")
        .ok_or_else(|| "expected msc1:... address or Shielded JSON with spend_pk".to_string())?;
    let xp = extract_json_str(trimmed, "x25519_pk")
        .ok_or_else(|| "missing x25519_pk in Shielded JSON".to_string())?;
    let mk = extract_json_str(trimmed, "mlkem768_ek")
        .ok_or_else(|| "missing mlkem768_ek in Shielded JSON".to_string())?;
    let _ = hex_decode_strict(&sp, "spend_pk")?;
    let _ = hex_decode_strict(&xp, "x25519_pk")?;
    let _ = hex_decode_strict(&mk, "mlkem768_ek")?;
    Ok((sp, xp, mk))
}

/// Validates a comma-separated or JSON array string of exactly 9 distinct HORS indices in `[0, 149]`.
pub fn parse_and_validate_hors_indices(raw: &str, label: &str) -> Result<Vec<u32>, String> {
    let trimmed = raw.trim();
    let inner = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    let mut out = Vec::with_capacity(9);
    for tok in inner.split(',') {
        let t = tok.trim();
        if t.is_empty() {
            return Err(format!("empty element in {}", label));
        }
        let v: u32 = t
            .parse()
            .map_err(|_| format!("non-integer '{}' in {}", t, label))?;
        if v >= 150 {
            return Err(format!("{} index {} out of range [0, 149]", label, v));
        }
        if out.contains(&v) {
            return Err(format!("duplicate index {} in {}", v, label));
        }
        out.push(v);
    }
    if out.len() != 9 {
        return Err(format!(
            "{} must contain exactly 9 distinct indices (got {})",
            label,
            out.len()
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contact_book_crud_and_json_roundtrip() {
        let book = ContactBook::new();
        let c = book
            .upsert(Contact {
                id: String::new(),
                name: "David Johnston".to_string(),
                l1_address: "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P".to_string(),
                shielded_json: r#"{"spend_pk":"02aa"}"#.to_string(),
                qsb_address: "qst1example".to_string(),
                notes: "Signet QSB milestone".to_string(),
            })
            .unwrap();
        assert_eq!(c.id, "david-johnston");
        let j = book.to_json();
        assert!(j.contains("David Johnston"));
        assert!(j.contains("qst1example"));
        assert!(book.delete("david-johnston"));
        assert!(book.list().is_empty());
    }

    #[test]
    fn estimate_enforces_quantum_guard_and_privacy_downgrade_warning() {
        let req = EstimateRequest {
            mode: "public_l1".to_string(),
            fee_rate_sat_vb: 10,
            require_quantum_safe: true,
            source_is_shielded: true,
            escrow_2of3: false,
            batched_epoch: true,
            auditor_label: String::new(),
        };
        let est = compute_estimate(&req).unwrap();
        assert!(!est.quantum_safe);
        assert!(est.blocked_by_quantum_guard);
        assert_eq!(est.user_miner_fee_sats, 1_970);
        assert_eq!(est.user_dust_sats, 1_638);
        assert_eq!(est.warnings.len(), 2);

        let pq = compute_estimate(&EstimateRequest {
            mode: "shielded_pq".to_string(),
            fee_rate_sat_vb: 10,
            require_quantum_safe: true,
            source_is_shielded: true,
            escrow_2of3: false,
            batched_epoch: true,
            auditor_label: "Treasury CPA".to_string(),
        })
        .unwrap();
        assert!(pq.quantum_safe);
        assert!(!pq.blocked_by_quantum_guard);
        assert_eq!(pq.user_total_l1_sats, 0);
        assert!(pq.privacy_badge.contains("EPOCH BATCHED"));
        assert!(pq.warnings.is_empty());
        assert!(pq.compliance_summary.contains("Treasury CPA"));

        // Unbatched shielded send warns about timing correlation.
        let pq_unbatched = compute_estimate(&EstimateRequest {
            mode: "shielded_pq".to_string(),
            fee_rate_sat_vb: 10,
            require_quantum_safe: true,
            source_is_shielded: false,
            escrow_2of3: false,
            batched_epoch: false,
            auditor_label: String::new(),
        })
        .unwrap();
        assert!(pq_unbatched
            .warnings
            .iter()
            .any(|w| w.contains("Shuffled Epoch Batching")));

        // Gasless L1 warns about transparent L1 visibility.
        let gasless = compute_estimate(&EstimateRequest {
            mode: "gasless_l1".to_string(),
            fee_rate_sat_vb: 5,
            require_quantum_safe: false,
            source_is_shielded: false,
            escrow_2of3: false,
            batched_epoch: true,
            auditor_label: String::new(),
        })
        .unwrap();
        assert!(gasless
            .warnings
            .iter()
            .any(|w| w.contains("Transparent L1 commerce rail")));

        // parse_estimate_json defaults to shielded_pq + batched_epoch = true.
        let parsed = parse_estimate_json("{}");
        assert_eq!(parsed.mode, "shielded_pq");
        assert!(parsed.batched_epoch);

        let qsb = compute_estimate(&EstimateRequest {
            mode: "qsb_l1".to_string(),
            fee_rate_sat_vb: 2,
            require_quantum_safe: true,
            source_is_shielded: false,
            escrow_2of3: false,
            batched_epoch: true,
            auditor_label: String::new(),
        })
        .unwrap();
        assert!(qsb.quantum_safe);
        assert!(!qsb.blocked_by_quantum_guard);
        assert_eq!(qsb.qsb_grind_est_usd, "0.15");
    }

    #[test]
    fn qsb_wizard_audit_accepts_public_bundle_and_blocks_secrets() {
        let txid = "a".repeat(64);
        let good = format!(
            r#"{{"funding_txid":"{}","dest_address":"qst1dest","pin_sig":"3006","sig_r1":"3006","sig_r2":"3006","txin0_preimage_hex":"0011","contains_preimages":false}}"#,
            txid
        );
        let out = audit_qsb_wizard_bundle(&good, "morpheus").unwrap();
        assert!(out.contains("\"safe_public_only\":true"));
        assert!(out.contains("Morpheus / Lumerin"));

        let bad_flag = format!(
            r#"{{"funding_txid":"{}","dest_address":"qst1dest","pin_sig":"3006","sig_r1":"3006","sig_r2":"3006","contains_preimages":true}}"#,
            txid
        );
        assert!(audit_qsb_wizard_bundle(&bad_flag, "colab").is_err());

        let bad = format!(
            r#"{{"funding_txid":"{}","dest_address":"qst1dest","pin_sig":"3006","sig_r1":"3006","sig_r2":"3006","hors_preimage":"deadbeef"}}"#,
            txid
        );
        let err = audit_qsb_wizard_bundle(&bad, "colab").unwrap_err();
        assert!(err.contains("SECURITY STOP"));
    }

    #[test]
    fn msc1_shielded_address_roundtrip_and_legacy_json_fallback() {
        let sp = "02".to_string() + &"ab".repeat(32);
        let xp = "cd".repeat(32);
        let mk = "ef".repeat(64);
        let msc1 = encode_msc1_shielded_address(&sp, &xp, &mk).unwrap();
        assert!(msc1.starts_with("msc1:"));
        assert!(!msc1.contains('{'));

        let (sp2, xp2, mk2) = decode_shielded_recipient(&msc1).unwrap();
        assert_eq!(sp2, sp);
        assert_eq!(xp2, xp);
        assert_eq!(mk2, mk);

        let legacy = format!(
            "{{\"spend_pk\":\"{}\",\"x25519_pk\":\"{}\",\"mlkem768_ek\":\"{}\"}}",
            sp, xp, mk
        );
        let (sp3, xp3, mk3) = decode_shielded_recipient(&legacy).unwrap();
        assert_eq!((&sp3, &xp3, &mk3), (&sp, &xp, &mk));

        assert!(decode_shielded_recipient("msc1:AAAA").is_err());
        assert!(decode_shielded_recipient("msc1:!!!").is_err());
        assert!(encode_msc1_shielded_address("nothex", &xp, &mk).is_err());

        let idx = parse_and_validate_hors_indices("[0, 1, 2, 3, 4, 5, 6, 7, 149]", "r1").unwrap();
        assert_eq!(idx, vec![0, 1, 2, 3, 4, 5, 6, 7, 149]);
        assert!(parse_and_validate_hors_indices("[0,0,1,2,3,4,5,6,7]", "r1").is_err());
        assert!(parse_and_validate_hors_indices("[0,1,2,3,4,5,6,7,150]", "r1").is_err());
        assert!(parse_and_validate_hors_indices("[0,1,2]", "r1").is_err());
    }
}
