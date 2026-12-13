//! Persistent local Web-of-Trust store, portable signed "Passport Bundles", and strict RFC 8259
//! WOT artifact JSON parser for `mastercoin-escrow`.
//!
//! Zero external dependencies (`std` + workspace crates only).
//! - Every artifact loaded from disk or received in a portable bundle is **cryptographically
//!   re-verified** (BIP-66 low-S ECDSA / secp256k1 Blind Schnorr) before entering `WotGraph`.
//! - Persistence uses crash-safe atomic write-to-temp + `sync_all` + rename (`0600` on Unix).

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

use mastercoin_wire::hex;

use crate::privacy::fill_os_random;
use crate::reputation::ReceiptOutcome;
use crate::wot::{
    AnonymousReview, AttestationKind, BlindReviewToken, BlindedTradeProof, IdentityCard,
    WotAttestation, WotGraph, WotRole,
};

/// Maximum portable passport bundle JSON size accepted from untrusted peers (512 KiB).
pub const MAX_BUNDLE_BYTES: usize = 512 * 1024;
/// Maximum number of artifacts in a single portable passport bundle.
pub const MAX_BUNDLE_ARTIFACTS: usize = 1_024;
/// Maximum local persistent WOT store file size (32 MiB).
pub const MAX_STORE_FILE_BYTES: usize = 32 * 1024 * 1024;
/// Maximum JSON nesting depth accepted by the strict parser.
const MAX_JSON_DEPTH: usize = 16;

/// Unified signed Web-of-Trust artifact for portable bundles, disk persistence, and Tor mirrors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WotArtifact {
    Card(IdentityCard),
    Attestation(WotAttestation),
    BlindedTrade(BlindedTradeProof),
    AnonymousReview(AnonymousReview),
}

impl WotArtifact {
    pub fn kind_str(&self) -> &'static str {
        match self {
            WotArtifact::Card(_) => "card",
            WotArtifact::Attestation(_) => "attestation",
            WotArtifact::BlindedTrade(_) => "blinded_trade",
            WotArtifact::AnonymousReview(_) => "anonymous_review",
        }
    }

    pub fn verify(&self) -> Result<bool, String> {
        match self {
            WotArtifact::Card(c) => c.verify(),
            WotArtifact::Attestation(a) => a.verify(),
            WotArtifact::BlindedTrade(p) => p.verify(),
            WotArtifact::AnonymousReview(r) => r.verify(),
        }
    }

    pub fn to_json(&self) -> String {
        match self {
            WotArtifact::Card(c) => c.to_ingest_json(),
            WotArtifact::Attestation(a) => a.to_json(),
            WotArtifact::BlindedTrade(p) => p.to_json(),
            WotArtifact::AnonymousReview(r) => r.to_json(),
        }
    }

    /// Returns the primary signer / issuer pubkey of this artifact (for mirror rate-limiting).
    pub fn signer_pubkey(&self) -> [u8; 33] {
        match self {
            WotArtifact::Card(c) => c.identity_pubkey,
            WotArtifact::Attestation(a) => a.issuer_pubkey,
            WotArtifact::BlindedTrade(p) => p.counterparty_pubkey,
            WotArtifact::AnonymousReview(r) => r.token.issuer_pubkey,
        }
    }

    /// Inserts an already-verified artifact into `graph`.
    pub fn insert_verified_into(self, graph: &mut WotGraph) -> Result<(), String> {
        match self {
            WotArtifact::Card(c) => graph.insert_verified_card(c),
            WotArtifact::Attestation(a) => graph.insert_verified_attestation(a),
            WotArtifact::BlindedTrade(p) => graph.insert_verified_blinded_trade(p),
            WotArtifact::AnonymousReview(r) => graph.insert_verified_anonymous_review(r),
        }
    }
}

/// Summary returned when ingesting a single artifact or multi-artifact portable WOT bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngestReport {
    pub accepted: usize,
    pub rejected: usize,
    pub errors: Vec<String>,
}

impl IngestReport {
    pub fn to_json(&self) -> String {
        let errs: Vec<String> = self
            .errors
            .iter()
            .take(16)
            .map(|e| format!("\"{}\"", escape_json(e)))
            .collect();
        format!(
            "{{\"ok\":true,\"accepted\":{},\"rejected\":{},\"errors\":[{}]}}",
            self.accepted,
            self.rejected,
            errs.join(",")
        )
    }
}

// ---------------------------------------------------------------------------
// Strict zero-dependency RFC 8259 JSON parser (bounded depth, UTF-8 + \uXXXX)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum JsonVal {
    Str(String),
    Bool(bool),
    Num(String),
    Null,
    Array(Vec<JsonVal>),
    Object(Vec<(String, JsonVal)>),
}

struct JsonCursor<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonCursor<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        if self.pos + 4 > self.bytes.len() {
            return Err("truncated \\uXXXX escape".to_string());
        }
        let s = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| "invalid UTF-8 in \\uXXXX escape".to_string())?;
        if !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("non-hex digit in \\uXXXX escape".to_string());
        }
        let val = u16::from_str_radix(s, 16).map_err(|_| "invalid \\uXXXX escape".to_string())?;
        self.pos += 4;
        Ok(val)
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.pos >= self.bytes.len() || self.bytes[self.pos] != b'"' {
            return Err("expected JSON string".to_string());
        }
        self.pos += 1;
        let mut out = Vec::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return String::from_utf8(out)
                    .map_err(|_| "invalid UTF-8 in JSON string".to_string());
            }
            if b < 0x20 {
                return Err("unescaped control char in JSON string".to_string());
            }
            if b == b'\\' {
                self.pos += 1;
                if self.pos >= self.bytes.len() {
                    return Err("unterminated escape in JSON string".to_string());
                }
                let esc = self.bytes[self.pos];
                self.pos += 1;
                match esc {
                    b'"' => out.push(b'"'),
                    b'\\' => out.push(b'\\'),
                    b'/' => out.push(b'/'),
                    b'b' => out.push(0x08),
                    b'f' => out.push(0x0c),
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        let ch = if (0xD800..=0xDBFF).contains(&code) {
                            if self.pos + 2 > self.bytes.len()
                                || self.bytes[self.pos] != b'\\'
                                || self.bytes[self.pos + 1] != b'u'
                            {
                                return Err("unpaired high surrogate in JSON string".to_string());
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err("invalid low surrogate in JSON string".to_string());
                            }
                            let cp = 0x10000
                                + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                            char::from_u32(cp)
                                .ok_or_else(|| "invalid Unicode scalar".to_string())?
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err("unpaired low surrogate in JSON string".to_string());
                        } else {
                            char::from_u32(code as u32)
                                .ok_or_else(|| "invalid Unicode scalar".to_string())?
                        };
                        let mut buf = [0u8; 4];
                        out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                    }
                    _ => return Err("invalid escape sequence in JSON string".to_string()),
                }
            } else {
                out.push(b);
                self.pos += 1;
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_number(&mut self) -> Result<String, String> {
        let start = self.pos;
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'-' {
            self.pos += 1;
        }
        if self.pos >= self.bytes.len() {
            return Err("truncated JSON number".to_string());
        }
        match self.bytes[self.pos] {
            b'0' => {
                self.pos += 1;
                if self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                    return Err("leading zero in JSON number".to_string());
                }
            }
            b'1'..=b'9' => {
                while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
            }
            _ => return Err("invalid JSON number".to_string()),
        }
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'.' {
            self.pos += 1;
            let frac_start = self.pos;
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
            if self.pos == frac_start {
                return Err("trailing decimal point in JSON number".to_string());
            }
        }
        if self.pos < self.bytes.len()
            && (self.bytes[self.pos] == b'e' || self.bytes[self.pos] == b'E')
        {
            self.pos += 1;
            if self.pos < self.bytes.len()
                && (self.bytes[self.pos] == b'+' || self.bytes[self.pos] == b'-')
            {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
            if self.pos == exp_start {
                return Err("missing exponent digits in JSON number".to_string());
            }
        }
        Ok(self.src[start..self.pos].to_string())
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonVal, String> {
        if depth > MAX_JSON_DEPTH {
            return Err("JSON nesting depth exceeds limit".to_string());
        }
        self.skip_ws();
        if self.pos >= self.bytes.len() {
            return Err("unexpected end of JSON".to_string());
        }
        match self.bytes[self.pos] {
            b'"' => Ok(JsonVal::Str(self.parse_string()?)),
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b't' => {
                if self.src[self.pos..].starts_with("true") {
                    self.pos += 4;
                    Ok(JsonVal::Bool(true))
                } else {
                    Err("invalid JSON literal".to_string())
                }
            }
            b'f' => {
                if self.src[self.pos..].starts_with("false") {
                    self.pos += 5;
                    Ok(JsonVal::Bool(false))
                } else {
                    Err("invalid JSON literal".to_string())
                }
            }
            b'n' => {
                if self.src[self.pos..].starts_with("null") {
                    self.pos += 4;
                    Ok(JsonVal::Null)
                } else {
                    Err("invalid JSON literal".to_string())
                }
            }
            b'-' | b'0'..=b'9' => Ok(JsonVal::Num(self.parse_number()?)),
            _ => Err("unexpected JSON token".to_string()),
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonVal, String> {
        if depth > MAX_JSON_DEPTH {
            return Err("JSON nesting depth exceeds limit".to_string());
        }
        self.pos += 1; // '{'
        self.skip_ws();
        let mut fields = Vec::new();
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'}' {
            self.pos += 1;
            return Ok(JsonVal::Object(fields));
        }
        loop {
            self.skip_ws();
            let k = self.parse_string()?;
            self.skip_ws();
            if self.pos >= self.bytes.len() || self.bytes[self.pos] != b':' {
                return Err("expected ':' in JSON object".to_string());
            }
            self.pos += 1;
            let v = self.parse_value(depth)?;
            fields.push((k, v));
            self.skip_ws();
            if self.pos >= self.bytes.len() {
                return Err("unterminated JSON object".to_string());
            }
            match self.bytes[self.pos] {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    return Ok(JsonVal::Object(fields));
                }
                _ => return Err("expected ',' or '}' in JSON object".to_string()),
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonVal, String> {
        if depth > MAX_JSON_DEPTH {
            return Err("JSON nesting depth exceeds limit".to_string());
        }
        self.pos += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b']' {
            self.pos += 1;
            return Ok(JsonVal::Array(items));
        }
        loop {
            let v = self.parse_value(depth)?;
            items.push(v);
            self.skip_ws();
            if self.pos >= self.bytes.len() {
                return Err("unterminated JSON array".to_string());
            }
            match self.bytes[self.pos] {
                b',' => self.pos += 1,
                b']' => {
                    self.pos += 1;
                    return Ok(JsonVal::Array(items));
                }
                _ => return Err("expected ',' or ']' in JSON array".to_string()),
            }
        }
    }
}

pub(crate) fn parse_json_root_object(json: &str) -> Result<Vec<(String, JsonVal)>, String> {
    let mut cur = JsonCursor::new(json);
    cur.skip_ws();
    if cur.pos >= cur.bytes.len() || cur.bytes[cur.pos] != b'{' {
        return Err("expected JSON object".to_string());
    }
    let val = cur.parse_object(1)?;
    cur.skip_ws();
    if cur.pos != cur.bytes.len() {
        return Err("trailing characters after JSON object".to_string());
    }
    match val {
        JsonVal::Object(fields) => Ok(fields),
        _ => Err("expected JSON object".to_string()),
    }
}

pub(crate) fn field_unique_str<'a>(
    fields: &'a [(String, JsonVal)],
    key: &str,
) -> Result<Option<&'a str>, String> {
    let mut found: Option<&'a str> = None;
    for (k, v) in fields {
        if k == key {
            if found.is_some() {
                return Err(format!("duplicate '{}' field", key));
            }
            match v {
                JsonVal::Str(s) => found = Some(s.as_str()),
                _ => return Err(format!("'{}' must be a JSON string", key)),
            }
        }
    }
    Ok(found)
}

pub(crate) fn field_unique_nullable_str<'a>(
    fields: &'a [(String, JsonVal)],
    key: &str,
) -> Result<Option<&'a str>, String> {
    let mut seen = false;
    let mut found: Option<&'a str> = None;
    for (k, v) in fields {
        if k == key {
            if seen {
                return Err(format!("duplicate '{}' field", key));
            }
            seen = true;
            match v {
                JsonVal::Str(s) => found = Some(s.as_str()),
                JsonVal::Null => found = None,
                _ => return Err(format!("'{}' must be a JSON string or null", key)),
            }
        }
    }
    Ok(found)
}

pub(crate) fn field_unique_u64(
    fields: &[(String, JsonVal)],
    key: &str,
) -> Result<Option<u64>, String> {
    let mut found: Option<u64> = None;
    for (k, v) in fields {
        if k == key {
            if found.is_some() {
                return Err(format!("duplicate '{}' field", key));
            }
            match v {
                JsonVal::Num(raw) => {
                    if !raw.bytes().all(|b| b.is_ascii_digit()) {
                        return Err(format!("'{}' must be a non-negative integer", key));
                    }
                    let n = raw
                        .parse::<u64>()
                        .map_err(|_| format!("'{}' integer overflow", key))?;
                    found = Some(n);
                }
                _ => return Err(format!("'{}' must be an unsigned integer", key)),
            }
        }
    }
    Ok(found)
}

pub(crate) fn field_unique_array<'a>(
    fields: &'a [(String, JsonVal)],
    key: &str,
) -> Result<Option<&'a [JsonVal]>, String> {
    let mut found: Option<&'a [JsonVal]> = None;
    for (k, v) in fields {
        if k == key {
            if found.is_some() {
                return Err(format!("duplicate '{}' field", key));
            }
            match v {
                JsonVal::Array(arr) => found = Some(arr.as_slice()),
                _ => return Err(format!("'{}' must be a JSON array", key)),
            }
        }
    }
    Ok(found)
}

pub(crate) fn field_unique_bool(
    fields: &[(String, JsonVal)],
    key: &str,
) -> Result<Option<bool>, String> {
    let mut found: Option<bool> = None;
    for (k, v) in fields {
        if k == key {
            if found.is_some() {
                return Err(format!("duplicate '{}' field", key));
            }
            match v {
                JsonVal::Bool(b) => found = Some(*b),
                _ => return Err(format!("'{}' must be a JSON boolean", key)),
            }
        }
    }
    Ok(found)
}

pub(crate) fn parse_pubkey_hex(s: &str, label: &str) -> Result<[u8; 33], String> {
    let t = s.trim();
    if t.len() != 66 || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "{} must be 33-byte compressed pubkey (66 hex chars)",
            label
        ));
    }
    let raw = hex::decode(t).map_err(|_| format!("invalid hex for {}", label))?;
    raw.try_into()
        .map_err(|_| format!("{} decoded length mismatch", label))
}

pub(crate) fn parse_hex_32(s: &str, label: &str) -> Result<[u8; 32], String> {
    let t = s.trim();
    if t.len() != 64 || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{} must be 32 bytes (64 hex chars)", label));
    }
    let raw = hex::decode(t).map_err(|_| format!("invalid hex for {}", label))?;
    raw.try_into()
        .map_err(|_| format!("{} decoded length mismatch", label))
}

pub(crate) fn parse_der_sig_hex(s: &str, label: &str) -> Result<Vec<u8>, String> {
    let t = s.trim();
    if t.len() < 16
        || t.len() > 144
        || t.len() % 2 != 0
        || !t.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(format!(
            "{} must be a BIP-66 DER signature (16..=144 hex chars)",
            label
        ));
    }
    hex::decode(t).map_err(|_| format!("invalid hex for {}", label))
}

fn parse_outcome(s: &str) -> Result<ReceiptOutcome, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "happy_path" | "happy" => Ok(ReceiptOutcome::HappyPath),
        "dispute_buyer" => Ok(ReceiptOutcome::DisputeBuyer),
        "dispute_seller" => Ok(ReceiptOutcome::DisputeSeller),
        "dispute_split" => Ok(ReceiptOutcome::DisputeSplit),
        "timeout_refund" => Ok(ReceiptOutcome::TimeoutRefund),
        _ => Err("unsupported receipt outcome".to_string()),
    }
}

/// Parses and cryptographically verifies a [`WotArtifact`] from a parsed JSON object's fields.
pub(crate) fn parse_and_verify_artifact_fields(
    fields: &[(String, JsonVal)],
) -> Result<WotArtifact, String> {
    let kind = field_unique_str(fields, "kind")?
        .ok_or_else(|| "missing artifact 'kind'".to_string())?;
    let artifact = match kind {
        "card" => {
            let version = field_unique_u64(fields, "version")?.unwrap_or(1);
            if version != 1 {
                return Err(format!("unsupported IdentityCard version {}", version));
            }
            let pk = parse_pubkey_hex(
                field_unique_str(fields, "identity_pubkey")?.ok_or("missing identity_pubkey")?,
                "identity_pubkey",
            )?;
            let role = WotRole::parse(field_unique_str(fields, "role")?.ok_or("missing role")?)?;
            let display_name = field_unique_str(fields, "display_name")?
                .ok_or("missing display_name")?
                .to_string();
            let onion_endpoint = field_unique_nullable_str(fields, "onion_endpoint")?
                .filter(|s| !s.trim().is_empty())
                .map(str::to_string);
            let shielded_address_hash =
                match field_unique_nullable_str(fields, "shielded_address_hash")? {
                    Some(h) if !h.trim().is_empty() => {
                        Some(parse_hex_32(h, "shielded_address_hash")?)
                    }
                    _ => None,
                };
            let fee_bps = field_unique_u64(fields, "fee_bps")?.unwrap_or(0);
            if fee_bps > 10_000 {
                return Err("fee_bps exceeds 10000".to_string());
            }
            let bond_address = field_unique_nullable_str(fields, "bond_address")?
                .filter(|s| !s.trim().is_empty())
                .map(str::to_string);
            let created_at = field_unique_u64(fields, "created_at")?.ok_or("missing created_at")?;
            let signature = parse_der_sig_hex(
                field_unique_str(fields, "signature")?.ok_or("missing signature")?,
                "signature",
            )?;
            WotArtifact::Card(IdentityCard {
                version: 1,
                identity_pubkey: pk,
                role,
                display_name,
                onion_endpoint,
                shielded_address_hash,
                fee_bps: fee_bps as u16,
                bond_address,
                created_at,
                signature,
            })
        }
        "attestation" => {
            let version = field_unique_u64(fields, "version")?.unwrap_or(1);
            if version != 1 {
                return Err(format!("unsupported WotAttestation version {}", version));
            }
            let issuer = parse_pubkey_hex(
                field_unique_str(fields, "issuer_pubkey")?.ok_or("missing issuer_pubkey")?,
                "issuer_pubkey",
            )?;
            let subject = parse_pubkey_hex(
                field_unique_str(fields, "subject_pubkey")?.ok_or("missing subject_pubkey")?,
                "subject_pubkey",
            )?;
            let role = WotRole::parse(field_unique_str(fields, "role")?.ok_or("missing role")?)?;
            let action = field_unique_str(fields, "action")?.ok_or("missing action")?;
            let att_kind = match action.trim().to_ascii_lowercase().as_str() {
                "vouch" => {
                    let w = field_unique_u64(fields, "weight")?.ok_or("missing weight")?;
                    if w == 0 || w > 100 {
                        return Err("vouch weight must be in 1..=100".to_string());
                    }
                    AttestationKind::Vouch { weight: w as u8 }
                }
                "revoke" => {
                    let rh = match field_unique_nullable_str(fields, "reason_hash")? {
                        Some(s) if !s.trim().is_empty() => parse_hex_32(s, "reason_hash")?,
                        _ => [0u8; 32],
                    };
                    AttestationKind::Revoke { reason_hash: rh }
                }
                _ => return Err("unsupported attestation action".to_string()),
            };
            let issued_at = field_unique_u64(fields, "issued_at")?.ok_or("missing issued_at")?;
            let note_hash = match field_unique_nullable_str(fields, "note_hash")? {
                Some(s) if !s.trim().is_empty() => parse_hex_32(s, "note_hash")?,
                _ => [0u8; 32],
            };
            let signature = parse_der_sig_hex(
                field_unique_str(fields, "signature")?.ok_or("missing signature")?,
                "signature",
            )?;
            WotArtifact::Attestation(WotAttestation {
                version: 1,
                issuer_pubkey: issuer,
                subject_pubkey: subject,
                role,
                kind: att_kind,
                issued_at,
                note_hash,
                signature,
            })
        }
        "blinded_trade" => {
            let version = field_unique_u64(fields, "version")?.unwrap_or(1);
            if version != 1 {
                return Err(format!("unsupported BlindedTradeProof version {}", version));
            }
            let subject = parse_pubkey_hex(
                field_unique_str(fields, "subject_pubkey")?.ok_or("missing subject_pubkey")?,
                "subject_pubkey",
            )?;
            let subject_role = WotRole::parse(
                field_unique_str(fields, "subject_role")?.ok_or("missing subject_role")?,
            )?;
            let counterparty = parse_pubkey_hex(
                field_unique_str(fields, "counterparty_pubkey")?
                    .ok_or("missing counterparty_pubkey")?,
                "counterparty_pubkey",
            )?;
            let receipt_commitment = parse_hex_32(
                field_unique_str(fields, "receipt_commitment")?
                    .ok_or("missing receipt_commitment")?,
                "receipt_commitment",
            )?;
            let amount_tier = field_unique_u64(fields, "amount_tier")?.unwrap_or(0);
            if amount_tier > 4 {
                return Err("amount_tier must be in 0..=4".to_string());
            }
            let outcome = parse_outcome(field_unique_str(fields, "outcome")?.unwrap_or("happy_path"))?;
            let issued_at = field_unique_u64(fields, "issued_at")?.ok_or("missing issued_at")?;
            let signature = parse_der_sig_hex(
                field_unique_str(fields, "signature")?.ok_or("missing signature")?,
                "signature",
            )?;
            WotArtifact::BlindedTrade(BlindedTradeProof {
                version: 1,
                subject_pubkey: subject,
                subject_role,
                counterparty_pubkey: counterparty,
                receipt_commitment,
                amount_tier: amount_tier as u8,
                outcome,
                issued_at,
                signature,
            })
        }
        "anonymous_review" => {
            let version = field_unique_u64(fields, "version")?.unwrap_or(1);
            if version != 1 {
                return Err(format!("unsupported AnonymousReview version {}", version));
            }
            let issuer = parse_pubkey_hex(
                field_unique_str(fields, "issuer_pubkey")?.ok_or("missing issuer_pubkey")?,
                "issuer_pubkey",
            )?;
            let subject = parse_pubkey_hex(
                field_unique_str(fields, "subject_pubkey")?.ok_or("missing subject_pubkey")?,
                "subject_pubkey",
            )?;
            let subject_role = WotRole::parse(
                field_unique_str(fields, "subject_role")?.ok_or("missing subject_role")?,
            )?;
            let token_id = parse_hex_32(
                field_unique_str(fields, "token_id")?.ok_or("missing token_id")?,
                "token_id",
            )?;
            let reviewer_eph = parse_pubkey_hex(
                field_unique_str(fields, "reviewer_ephemeral_pubkey")?
                    .ok_or("missing reviewer_ephemeral_pubkey")?,
                "reviewer_ephemeral_pubkey",
            )?;
            let blind_r = parse_pubkey_hex(
                field_unique_str(fields, "blind_r")?.ok_or("missing blind_r")?,
                "blind_r",
            )?;
            let blind_s = parse_hex_32(
                field_unique_str(fields, "blind_s")?.ok_or("missing blind_s")?,
                "blind_s",
            )?;
            let rating = field_unique_u64(fields, "rating")?.ok_or("missing rating")?;
            if !(1..=5).contains(&rating) {
                return Err("rating must be in 1..=5".to_string());
            }
            let comment_hash = match field_unique_nullable_str(fields, "comment_hash")? {
                Some(s) if !s.trim().is_empty() => parse_hex_32(s, "comment_hash")?,
                _ => [0u8; 32],
            };
            let issued_at = field_unique_u64(fields, "issued_at")?.ok_or("missing issued_at")?;
            let review_signature = parse_der_sig_hex(
                field_unique_str(fields, "review_signature")?.ok_or("missing review_signature")?,
                "review_signature",
            )?;
            WotArtifact::AnonymousReview(AnonymousReview {
                version: 1,
                token: BlindReviewToken {
                    issuer_pubkey: issuer,
                    subject_pubkey: subject,
                    subject_role,
                    token_id,
                    reviewer_ephemeral_pubkey: reviewer_eph,
                    blind_r,
                    blind_s,
                },
                rating: rating as u8,
                comment_hash,
                issued_at,
                review_signature,
            })
        }
        _ => return Err("unsupported WOT artifact kind".to_string()),
    };

    if !artifact.verify()? {
        return Err(format!("{} cryptographic verification failed", artifact.kind_str()));
    }
    Ok(artifact)
}

/// Parses and cryptographically verifies a single [`WotArtifact`] JSON string.
pub fn parse_verified_artifact_json(json: &str) -> Result<WotArtifact, String> {
    if json.len() > MAX_BUNDLE_BYTES {
        return Err(format!("artifact JSON exceeds {} byte cap", MAX_BUNDLE_BYTES));
    }
    let fields = parse_json_root_object(json)?;
    parse_and_verify_artifact_fields(&fields)
}

/// Exports a portable, self-carried "Passport Bundle" JSON for `(subject_pubkey, role)`.
///
/// Includes the subject's `IdentityCard`, attestations about them, blinded trade proofs, and
/// verified anonymous reviews (bounded by both `MAX_BUNDLE_ARTIFACTS` and `MAX_BUNDLE_BYTES`).
pub fn export_passport_bundle_json(
    graph: &WotGraph,
    subject_pubkey: &[u8; 33],
    role: WotRole,
) -> String {
    let prefix = format!(
        "{{\"schema\":\"mastercoin-wot-bundle-v1\",\"subject_pubkey\":\"{}\",\"role\":\"{}\",\"artifacts\":[",
        hex::encode(subject_pubkey),
        role.as_str(),
    );
    let suffix = "]}";
    let mut used_bytes = prefix.len() + suffix.len();
    let mut items: Vec<String> = Vec::new();
    let mut try_push = |json: String| -> bool {
        if items.len() >= MAX_BUNDLE_ARTIFACTS {
            return false;
        }
        let extra = json.len() + usize::from(!items.is_empty());
        if used_bytes.saturating_add(extra) > MAX_BUNDLE_BYTES {
            return false;
        }
        used_bytes += extra;
        items.push(json);
        true
    };

    for card in graph.cards() {
        if &card.identity_pubkey == subject_pubkey && card.role == role {
            if !try_push(card.to_ingest_json()) {
                break;
            }
        }
    }
    for att in graph.attestations() {
        if &att.subject_pubkey == subject_pubkey && att.role == role {
            if !try_push(att.to_json()) {
                break;
            }
        }
    }
    for proof in graph.receipts() {
        if &proof.subject_pubkey == subject_pubkey && proof.subject_role == role {
            if !try_push(proof.to_json()) {
                break;
            }
        }
    }
    for rev in graph.reviews() {
        if &rev.token.subject_pubkey == subject_pubkey && rev.token.subject_role == role {
            if !try_push(rev.to_json()) {
                break;
            }
        }
    }

    format!("{}{}{}", prefix, items.join(","), suffix)
}

/// Ingests either a single signed [`WotArtifact`] JSON object OR a portable `mastercoin-wot-bundle-v1`
/// JSON bundle into `graph`, cryptographically verifying every item before insertion.
pub fn ingest_bundle_or_artifact_json(
    graph: &mut WotGraph,
    json: &str,
) -> Result<IngestReport, String> {
    if json.len() > MAX_BUNDLE_BYTES {
        return Err(format!("input JSON exceeds {} byte cap", MAX_BUNDLE_BYTES));
    }
    let root = parse_json_root_object(json)?;

    if let Some(schema) = field_unique_str(&root, "schema")? {
        if schema != "mastercoin-wot-bundle-v1" {
            return Err("unsupported WOT bundle schema".to_string());
        }
        let arr = field_unique_array(&root, "artifacts")?
            .ok_or_else(|| "missing 'artifacts' array in bundle".to_string())?;
        if arr.len() > MAX_BUNDLE_ARTIFACTS {
            return Err(format!(
                "bundle artifact count {} exceeds {} cap",
                arr.len(),
                MAX_BUNDLE_ARTIFACTS
            ));
        }
        let mut accepted = 0usize;
        let mut rejected = 0usize;
        let mut errors = Vec::new();
        for (idx, item) in arr.iter().enumerate() {
            let res = match item {
                JsonVal::Object(fields) => parse_and_verify_artifact_fields(fields)
                    .and_then(|art| art.insert_verified_into(graph)),
                _ => Err("bundle entry is not a JSON object".to_string()),
            };
            match res {
                Ok(()) => accepted += 1,
                Err(e) => {
                    rejected += 1;
                    if errors.len() < 16 {
                        errors.push(format!("artifact[{}]: {}", idx, e));
                    }
                }
            }
        }
        return Ok(IngestReport {
            accepted,
            rejected,
            errors,
        });
    }

    // Single signed artifact JSON
    let artifact = parse_and_verify_artifact_fields(&root)?;
    artifact.insert_verified_into(graph)?;
    Ok(IngestReport {
        accepted: 1,
        rejected: 0,
        errors: Vec::new(),
    })
}

/// Serializes a complete [`WotGraph`] (trusted seeds + all verified artifacts) to canonical JSON.
pub fn serialize_wot_graph(graph: &WotGraph) -> String {
    let seeds: Vec<String> = graph
        .trusted_seeds()
        .into_iter()
        .map(|(pk, w)| format!("{{\"pubkey\":\"{}\",\"weight\":{}}}", hex::encode(&pk), w))
        .collect();
    let mut artifacts = Vec::new();
    for c in graph.cards() {
        artifacts.push(c.to_ingest_json());
    }
    for a in graph.attestations() {
        artifacts.push(a.to_json());
    }
    for p in graph.receipts() {
        artifacts.push(p.to_json());
    }
    for r in graph.reviews() {
        artifacts.push(r.to_json());
    }
    format!(
        "{{\"schema\":\"mastercoin-wot-store-v1\",\"trusted_seeds\":[{}],\"artifacts\":[{}]}}",
        seeds.join(","),
        artifacts.join(",")
    )
}

/// Atomically persists a [`WotGraph`] to `path` via temp file + `sync_all` + rename (`0600` on Unix).
pub fn save_wot_graph(path: &Path, graph: &WotGraph) -> Result<(), String> {
    let data = serialize_wot_graph(graph);
    if data.len() > MAX_STORE_FILE_BYTES {
        return Err(format!(
            "serialized WOT store {} bytes exceeds {} byte cap",
            data.len(),
            MAX_STORE_FILE_BYTES
        ));
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("create parent dir: {}", e))?;
        }
    }
    let mut rnd = [0u8; 8];
    fill_os_random(&mut rnd)?;
    let tmp_name = format!(
        "{}.tmp.{}.{}",
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("wot.json"),
        std::process::id(),
        hex::encode(&rnd),
    );
    let tmp_path = path.with_file_name(tmp_name);

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(&tmp_path)
        .map_err(|e| format!("create temp WOT store: {}", e))?;
    if let Err(e) = f.write_all(data.as_bytes()).and_then(|()| f.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("write temp WOT store: {}", e));
    }
    drop(f);
    fs::rename(&tmp_path, path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("atomic rename WOT store: {}", e)
    })
}

/// Loads a [`WotGraph`] from `path`, strictly validating and re-verifying every cryptographic signature.
pub fn load_wot_graph(path: &Path) -> Result<WotGraph, String> {
    let f = File::open(path).map_err(|e| format!("open WOT store: {}", e))?;
    load_wot_graph_from_file(f)
}

/// Loads `path` if it exists, or returns a fresh empty [`WotGraph`] if `path` does not exist yet.
/// Permission and other I/O errors are surfaced rather than masked as an empty graph.
pub fn load_or_new_wot_graph(path: &Path) -> Result<WotGraph, String> {
    match File::open(path) {
        Ok(f) => load_wot_graph_from_file(f),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(WotGraph::new()),
        Err(e) => Err(format!("open WOT store: {}", e)),
    }
}

fn load_wot_graph_from_file(f: File) -> Result<WotGraph, String> {
    let mut raw = Vec::new();
    f.take((MAX_STORE_FILE_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|e| format!("read WOT store: {}", e))?;
    if raw.len() > MAX_STORE_FILE_BYTES {
        return Err(format!(
            "WOT store exceeds {} byte cap",
            MAX_STORE_FILE_BYTES
        ));
    }
    let text = String::from_utf8(raw).map_err(|_| "WOT store is not valid UTF-8".to_string())?;
    let root = parse_json_root_object(&text)?;
    let schema = field_unique_str(&root, "schema")?.ok_or("missing store schema")?;
    if schema != "mastercoin-wot-store-v1" {
        return Err("unsupported WOT store schema".to_string());
    }

    let mut graph = WotGraph::new();
    let mut seed_keys = std::collections::BTreeSet::new();
    if let Some(seeds) = field_unique_array(&root, "trusted_seeds")? {
        for item in seeds {
            let JsonVal::Object(sf) = item else {
                return Err("trusted_seeds entry must be a JSON object".to_string());
            };
            let pk = parse_pubkey_hex(
                field_unique_str(sf, "pubkey")?.ok_or("missing seed pubkey")?,
                "pubkey",
            )?;
            let w = field_unique_u64(sf, "weight")?.ok_or("missing seed weight")?;
            if w == 0 || w > 100 {
                return Err("seed weight must be in 1..=100".to_string());
            }
            graph.add_trusted_seed(pk, w as u8)?;
            seed_keys.insert(pk);
        }
    }

    if let Some(artifacts) = field_unique_array(&root, "artifacts")? {
        // Parse and cryptographically verify all artifacts up front, then insert in dependency
        // order (seed attestations -> other attestations -> cards/receipts/reviews) so hop-1 peers
        // with >32 entries older than a seed's vouch timestamp never hit the untrusted actor cap.
        let mut seed_attestations = Vec::new();
        let mut other_attestations = Vec::new();
        let mut remaining = Vec::new();
        for item in artifacts {
            let JsonVal::Object(af) = item else {
                return Err("artifacts entry must be a JSON object".to_string());
            };
            match parse_and_verify_artifact_fields(af)? {
                WotArtifact::Attestation(att) => {
                    if seed_keys.contains(&att.issuer_pubkey) {
                        seed_attestations.push(att);
                    } else {
                        other_attestations.push(att);
                    }
                }
                other => remaining.push(other),
            }
        }
        for att in seed_attestations {
            graph.insert_verified_attestation(att)?;
        }
        for att in other_attestations {
            graph.insert_verified_attestation(att)?;
        }
        for art in remaining {
            art.insert_verified_into(&mut graph)?;
        }
    }

    Ok(graph)
}

pub(crate) fn escape_json(s: &str) -> String {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::privacy::private_receipt_commitment;
    use crate::wot::TrustVerdict;
    use mastercoin_tx::crypto::SecretKey;
    use mastercoin_wire::address::Network;
    use mastercoin_wire::hash::sha256;

    fn sk(seed: u8) -> SecretKey {
        let mut b = [0u8; 32];
        b[31] = seed;
        SecretKey::from_bytes(b, Network::Regtest).unwrap()
    }

    #[test]
    fn passport_bundle_export_import_and_atomic_persistence_roundtrip() {
        let seed_sk = sk(61);
        let arbiter_sk = sk(62);
        let seller_sk = sk(63);
        let reviewer_eph = sk(64);
        let nonce_sk = sk(65);

        // Seller & Arbiter build a graph with card + vouches + blinded receipt + blind review
        let mut src = WotGraph::new();
        src.add_trusted_seed(seed_sk.compressed_pubkey(), 100).unwrap();
        let card = IdentityCard::create_signed(
            &seller_sk,
            WotRole::Seller,
            "Sovereign Store".to_string(),
            Some("sovereign999.onion:8080".to_string()),
            Some(sha256(b"shielded-addr")),
            0,
            None,
            1_750_000_000,
        )
        .unwrap();
        src.ingest_card(card).unwrap();

        let v_arb = WotAttestation::create_signed(
            &seed_sk,
            arbiter_sk.compressed_pubkey(),
            WotRole::Arbiter,
            AttestationKind::Vouch { weight: 100 },
            1_000,
            [0u8; 32],
        )
        .unwrap();
        src.ingest_attestation(v_arb.clone()).unwrap();

        let v_sel = WotAttestation::create_signed(
            &arbiter_sk,
            seller_sk.compressed_pubkey(),
            WotRole::Seller,
            AttestationKind::Vouch { weight: 100 },
            1_010,
            [0u8; 32],
        )
        .unwrap();
        src.ingest_attestation(v_sel).unwrap();

        let comm = private_receipt_commitment(
            &[0x11; 32],
            1,
            100_000_000,
            ReceiptOutcome::HappyPath,
            &[0x22; 32],
        )
        .unwrap();
        let proof = BlindedTradeProof::create_signed(
            &seed_sk,
            seller_sk.compressed_pubkey(),
            WotRole::Seller,
            comm,
            2,
            ReceiptOutcome::HappyPath,
            1_020,
        )
        .unwrap();
        src.ingest_blinded_trade(proof).unwrap();

        let token_id = sha256(b"bundle-review-tok-1");
        let mut alpha = [0u8; 32];
        alpha[31] = 19;
        let mut beta = [0u8; 32];
        beta[31] = 23;
        let issuer_r = nonce_sk.compressed_pubkey();
        let (r_prime, blinded_c) = BlindReviewToken::prepare_blind_request(
            &arbiter_sk.compressed_pubkey(),
            &seller_sk.compressed_pubkey(),
            WotRole::Seller,
            &token_id,
            &reviewer_eph.compressed_pubkey(),
            &issuer_r,
            &alpha,
            &beta,
        )
        .unwrap();
        let blind_s =
            BlindReviewToken::issue_blind_signature(&arbiter_sk, nonce_sk, &blinded_c).unwrap();
        let tok = BlindReviewToken::finalize_unblinded(
            arbiter_sk.compressed_pubkey(),
            seller_sk.compressed_pubkey(),
            WotRole::Seller,
            token_id,
            reviewer_eph.compressed_pubkey(),
            r_prime,
            &blind_s,
            &alpha,
        )
        .unwrap();
        let rev = AnonymousReview::create_signed(
            &reviewer_eph,
            tok,
            5,
            sha256(b"private delivery"),
            1_030,
        )
        .unwrap();
        src.ingest_anonymous_review(rev).unwrap();

        // 1. Export portable passport bundle and import into a fresh buyer graph
        let bundle = export_passport_bundle_json(&src, &seller_sk.compressed_pubkey(), WotRole::Seller);
        let mut buyer = WotGraph::new();
        buyer.add_trusted_seed(seed_sk.compressed_pubkey(), 100).unwrap();
        buyer.ingest_attestation(v_arb).unwrap();
        let rep = ingest_bundle_or_artifact_json(&mut buyer, &bundle).unwrap();
        assert_eq!(rep.accepted, 4); // card + vouch + receipt + anon review
        assert_eq!(rep.rejected, 0);

        let ev = buyer.evaluate(seller_sk.compressed_pubkey(), WotRole::Seller).unwrap();
        assert_eq!(ev.score, 55); // 50 hop2 + 5 seed receipt
        assert_eq!(ev.verdict, TrustVerdict::Cautious);
        assert_eq!(ev.anon_rating_avg_tenths, 50);

        // 2. Tampered bundle entry is rejected cleanly
        let tampered = bundle.replace("Sovereign Store", "Evil Store");
        let mut buyer2 = WotGraph::new();
        let rep2 = ingest_bundle_or_artifact_json(&mut buyer2, &tampered).unwrap();
        assert_eq!(rep2.accepted, 3);
        assert_eq!(rep2.rejected, 1);

        // 3. Atomic save + reload re-verifies everything identically
        let mut rnd = [0u8; 6];
        fill_os_random(&mut rnd).unwrap();
        let path = std::env::temp_dir().join(format!("mc_wot_store_{}.json", hex::encode(&rnd)));
        save_wot_graph(&path, &buyer).unwrap();
        let reloaded = load_wot_graph(&path).unwrap();
        let _ = fs::remove_file(&path);
        let ev2 = reloaded
            .evaluate(seller_sk.compressed_pubkey(), WotRole::Seller)
            .unwrap();
        assert_eq!(ev2, ev);
    }

    #[test]
    fn rejects_0x_prefixed_hex_without_panicking_and_reloads_hop1_older_attestations() {
        // BLOCKER 1 regression: "0x" + 64 hex = 66 chars must return Err, never panic.
        let bad_pk = format!("0x{}", "aa".repeat(32));
        assert!(parse_pubkey_hex(&bad_pk, "pubkey").is_err());
        let bad_32 = format!("0x{}", "bb".repeat(31));
        assert!(parse_hex_32(&bad_32, "hash").is_err());
        let bad_sig = format!("0x{}", "30".repeat(30));
        assert!(parse_der_sig_hex(&bad_sig, "sig").is_err());

        let malicious_json = format!(
            "{{\"kind\":\"card\",\"version\":1,\"identity_pubkey\":\"{}\",\"role\":\"seller\",\"display_name\":\"x\",\"fee_bps\":0,\"issued_at\":1,\"signature\":\"{}\"}}",
            bad_pk,
            "30".repeat(32)
        );
        assert!(parse_verified_artifact_json(&malicious_json).is_err());

        // BLOCKER 3 regression: hop-1 peer has 35 attestations at t=1000..1034, while seed vouch
        // has newer timestamp t=2000; saving and reloading must succeed without hitting the
        // 32-entry untrusted quota!
        let seed_sk = sk(91);
        let peer_sk = sk(92);
        let mut graph = WotGraph::new();
        graph.add_trusted_seed(seed_sk.compressed_pubkey(), 100).unwrap();
        let seed_vouch = WotAttestation::create_signed(
            &seed_sk,
            peer_sk.compressed_pubkey(),
            WotRole::Arbiter,
            AttestationKind::Vouch { weight: 100 },
            2_000,
            [0u8; 32],
        )
        .unwrap();
        graph.ingest_attestation(seed_vouch).unwrap();

        for i in 0u8..35 {
            let subj = sk(100 + i);
            let att = WotAttestation::create_signed(
                &peer_sk,
                subj.compressed_pubkey(),
                WotRole::Seller,
                AttestationKind::Vouch { weight: 80 },
                1_000 + i as u64,
                [0u8; 32],
            )
            .unwrap();
            graph.ingest_attestation(att).unwrap();
        }
        assert_eq!(graph.attestations().len(), 36);

        let mut rnd = [0u8; 6];
        fill_os_random(&mut rnd).unwrap();
        let path = std::env::temp_dir().join(format!("mc_wot_order_{}.json", hex::encode(&rnd)));
        save_wot_graph(&path, &graph).unwrap();
        let reloaded = load_wot_graph(&path).unwrap();
        let _ = fs::remove_file(&path);
        assert_eq!(reloaded.attestations().len(), 36);
    }
}
