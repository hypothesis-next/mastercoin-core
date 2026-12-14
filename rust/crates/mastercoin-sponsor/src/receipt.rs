//! Signed, offline-verifiable sponsor cancellation receipts and canonical prepare-intent digests.
//!
//! Adopted from Ductor (github.com/ductor-io/ductor, PRs #174, #187, #204) by Alex Gibson (realtydev), Apache-2.0, re-implemented for mastercoin-core.

use std::collections::HashSet;
use std::fmt;

use mastercoin_tx::{validate_compressed_pubkey, verify_ecdsa_der, SecretKey};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::{hex, Address, OutPoint};

/// Closed schema identifier for signed sponsor cancellation receipts.
pub const SPONSOR_CANCEL_RECEIPT_SCHEMA: &str = "mastercoin.sponsor-cancel-receipt/v1";

/// Domain-separation prefix prepended to every canonical cancellation receipt signing payload.
pub const SPONSOR_CANCEL_SIGNING_PREFIX: &str = "MSC-SPONSOR-CANCEL-V1\n";

/// Maximum UTF-8 byte length accepted for `sender` in a cancellation receipt.
pub const MAX_RECEIPT_SENDER_BYTES: usize = 512;

/// Maximum JSON byte length accepted when parsing a serialized cancellation receipt.
pub const MAX_RECEIPT_JSON_BYTES: usize = 16 * 1024;

/// Closed taxonomy of sponsor policy / fee-quote refusal reason codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SponsorCancelReason {
    CapExceeded,
    PropertyUnconfigured,
    SenderQuotaExceeded,
    FeeQuoteUnavailable,
    EpochBudgetExceeded,
}

impl SponsorCancelReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            SponsorCancelReason::CapExceeded => "sponsor_cap_exceeded",
            SponsorCancelReason::PropertyUnconfigured => "sponsor_property_unconfigured",
            SponsorCancelReason::SenderQuotaExceeded => "sponsor_sender_quota_exceeded",
            SponsorCancelReason::FeeQuoteUnavailable => "sponsor_fee_quote_unavailable",
            SponsorCancelReason::EpochBudgetExceeded => "sponsor_epoch_budget_exceeded",
        }
    }

    pub fn from_str_code(code: &str) -> Result<Self, String> {
        match code {
            "sponsor_cap_exceeded" => Ok(SponsorCancelReason::CapExceeded),
            "sponsor_property_unconfigured" => Ok(SponsorCancelReason::PropertyUnconfigured),
            "sponsor_sender_quota_exceeded" => Ok(SponsorCancelReason::SenderQuotaExceeded),
            "sponsor_fee_quote_unavailable" => Ok(SponsorCancelReason::FeeQuoteUnavailable),
            "sponsor_epoch_budget_exceeded" => Ok(SponsorCancelReason::EpochBudgetExceeded),
            other => Err(format!("unknown sponsor cancellation reason_code '{}'", other)),
        }
    }
}

impl fmt::Display for SponsorCancelReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Normalize a caller-supplied sender string to its canonical address encoding when valid,
/// or trimmed raw text when unparseable.
pub fn canonicalize_sender_str(sender: &str) -> String {
    let trimmed = sender.trim();
    match Address::parse(trimmed) {
        Ok(addr) => addr.encode(),
        Err(_) => trimmed.to_string(),
    }
}

/// Compute a 64-char lowercase hex canonical idempotency digest for a `prepare` request.
///
/// Normalizes `sender` (e.g. Bech32 uppercase vs lowercase) and `user_outpoint` so duplicate
/// retries with differing JSON key ordering, whitespace, or hex/Bech32 casing hash identically.
pub fn compute_prepare_intent_id(
    sender: &str,
    user_outpoint: &OutPoint,
    property_id: u32,
    amount_or_payload_bytes: &[u8],
) -> String {
    let canonical_sender = canonicalize_sender_str(sender);
    let sender_bytes = canonical_sender.as_bytes();

    let mut preimage = Vec::with_capacity(64 + sender_bytes.len() + amount_or_payload_bytes.len());
    preimage.extend_from_slice(b"Mastercoin/SponsorPrepareIntent/v1\0");
    preimage.extend_from_slice(&(sender_bytes.len() as u64).to_le_bytes());
    preimage.extend_from_slice(sender_bytes);
    preimage.extend_from_slice(&user_outpoint.txid);
    preimage.extend_from_slice(&user_outpoint.vout.to_le_bytes());
    preimage.extend_from_slice(&property_id.to_be_bytes());
    preimage.extend_from_slice(&(amount_or_payload_bytes.len() as u64).to_le_bytes());
    preimage.extend_from_slice(amount_or_payload_bytes);

    hex::encode(&sha256(&preimage))
}

fn is_lowercase_hex_len(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len
        && s.bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_lowercase_even_hex_range(s: &str, min_len: usize, max_len: usize) -> bool {
    s.len() >= min_len
        && s.len() <= max_len
        && s.len() % 2 == 0
        && s.bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Cryptographically signed, offline-verifiable cancellation receipt proving why a gasless
/// `prepare` request was refused before locking any sponsor UTXO or broadcasting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SponsorCancellationReceipt {
    pub schema: String,
    pub intent_id: String,
    pub sender: String,
    pub property_id: u32,
    pub requested_cost_sats: Option<u64>,
    pub policy_cap_sats: u64,
    pub reason_code: SponsorCancelReason,
    pub timestamp_unix: u64,
    pub signer_pubkey_hex: String,
    pub signature_hex: String,
}

impl SponsorCancellationReceipt {
    fn validate_unsigned_fields(&self) -> Result<[u8; 33], String> {
        if self.schema != SPONSOR_CANCEL_RECEIPT_SCHEMA {
            return Err(format!(
                "invalid cancellation receipt schema '{}' (expected '{}')",
                self.schema, SPONSOR_CANCEL_RECEIPT_SCHEMA
            ));
        }
        if !is_lowercase_hex_len(&self.intent_id, 64) {
            return Err("intent_id must be 64 lowercase ASCII hex characters".to_string());
        }
        if self.sender.len() > MAX_RECEIPT_SENDER_BYTES {
            return Err(format!(
                "sender exceeds {} byte cap",
                MAX_RECEIPT_SENDER_BYTES
            ));
        }
        if !is_lowercase_hex_len(&self.signer_pubkey_hex, 66) {
            return Err(
                "signer_pubkey_hex must be 66 lowercase ASCII hex characters (compressed secp256k1)"
                    .to_string(),
            );
        }
        let pk_vec = hex::decode(&self.signer_pubkey_hex)
            .map_err(|e| format!("invalid signer_pubkey_hex: {}", e))?;
        let pubkey: [u8; 33] = pk_vec
            .try_into()
            .map_err(|_| "signer_pubkey_hex must decode to 33 bytes".to_string())?;
        validate_compressed_pubkey(&pubkey)
            .map_err(|e| format!("invalid signer compressed pubkey: {}", e))?;
        Ok(pubkey)
    }

    /// Build the canonical, injective, domain-separated byte payload signed by the sponsor key.
    ///
    /// Uses an explicit UTF-8 byte length prefix on `sender` (`sender_len=<len>:<bytes>`) so
    /// untrusted characters (newlines, colons, quotes) in `sender` can never forge field boundaries.
    pub fn signing_payload(&self) -> Result<Vec<u8>, String> {
        let _ = self.validate_unsigned_fields()?;
        let req_cost_str = match self.requested_cost_sats {
            Some(v) => v.to_string(),
            None => "none".to_string(),
        };
        let mut out = Vec::with_capacity(256 + self.sender.len());
        out.extend_from_slice(SPONSOR_CANCEL_SIGNING_PREFIX.as_bytes());
        out.extend_from_slice(b"schema=");
        out.extend_from_slice(self.schema.as_bytes());
        out.push(b'\n');
        out.extend_from_slice(b"intent_id=");
        out.extend_from_slice(self.intent_id.as_bytes());
        out.push(b'\n');
        out.extend_from_slice(format!("sender_len={}:", self.sender.len()).as_bytes());
        out.extend_from_slice(self.sender.as_bytes());
        out.push(b'\n');
        out.extend_from_slice(format!("property_id={}\n", self.property_id).as_bytes());
        out.extend_from_slice(format!("requested_cost_sats={}\n", req_cost_str).as_bytes());
        out.extend_from_slice(format!("policy_cap_sats={}\n", self.policy_cap_sats).as_bytes());
        out.extend_from_slice(format!("reason_code={}\n", self.reason_code.as_str()).as_bytes());
        out.extend_from_slice(format!("timestamp_unix={}\n", self.timestamp_unix).as_bytes());
        out.extend_from_slice(b"signer_pubkey_hex=");
        out.extend_from_slice(self.signer_pubkey_hex.as_bytes());
        out.push(b'\n');
        Ok(out)
    }

    /// Compute the 32-byte SHA-256 signing digest over [`Self::signing_payload`].
    pub fn signing_digest(&self) -> Result<[u8; 32], String> {
        let payload = self.signing_payload()?;
        Ok(sha256(&payload))
    }

    /// Deterministically sign a new `SponsorCancellationReceipt` using RFC 6979 + BIP-62 low-S ECDSA.
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        sponsor_key: &SecretKey,
        intent_id: String,
        sender: String,
        property_id: u32,
        requested_cost_sats: Option<u64>,
        policy_cap_sats: u64,
        reason_code: SponsorCancelReason,
        timestamp_unix: u64,
    ) -> Result<Self, String> {
        let signer_pubkey_hex = hex::encode(&sponsor_key.compressed_pubkey());
        let mut receipt = Self {
            schema: SPONSOR_CANCEL_RECEIPT_SCHEMA.to_string(),
            intent_id,
            sender: canonicalize_sender_str(&sender),
            property_id,
            requested_cost_sats,
            policy_cap_sats,
            reason_code,
            timestamp_unix,
            signer_pubkey_hex,
            signature_hex: String::new(),
        };
        let digest = receipt.signing_digest()?;
        let der_sig = sponsor_key.sign_ecdsa_der(&digest);
        receipt.signature_hex = hex::encode(&der_sig);
        receipt.verify()?;
        Ok(receipt)
    }

    /// Standalone offline cryptographic verification of the cancellation receipt.
    pub fn verify(&self) -> Result<(), String> {
        let pubkey = self.validate_unsigned_fields()?;
        // Strict BIP-66 DER signatures are 8..=72 bytes -> 16..=144 hex characters.
        if !is_lowercase_even_hex_range(&self.signature_hex, 16, 144) {
            return Err(
                "signature_hex must be even-length lowercase ASCII hex (16..=144 chars)"
                    .to_string(),
            );
        }
        let sig_bytes = hex::decode(&self.signature_hex)
            .map_err(|e| format!("invalid signature_hex: {}", e))?;
        let digest = self.signing_digest()?;
        let ok = verify_ecdsa_der(&pubkey, &digest, &sig_bytes)?;
        if !ok {
            return Err("cancellation receipt ECDSA signature verification failed".to_string());
        }
        Ok(())
    }

    /// Offline verification checking both cryptographic validity and an expected sponsor pubkey.
    pub fn verify_against_pubkey(&self, expected_pubkey: &[u8; 33]) -> Result<(), String> {
        self.verify()?;
        let expected_hex = hex::encode(expected_pubkey);
        if self.signer_pubkey_hex != expected_hex {
            return Err(format!(
                "receipt signer_pubkey_hex '{}' does not match expected sponsor pubkey '{}'",
                self.signer_pubkey_hex, expected_hex
            ));
        }
        Ok(())
    }

    /// Serialize this cancellation receipt to canonical compact JSON.
    pub fn to_json(&self) -> String {
        let req_cost = match self.requested_cost_sats {
            Some(v) => v.to_string(),
            None => "null".to_string(),
        };
        format!(
            "{{\"schema\":\"{}\",\"intent_id\":\"{}\",\"sender\":\"{}\",\"property_id\":{},\"requested_cost_sats\":{},\"policy_cap_sats\":{},\"reason_code\":\"{}\",\"timestamp_unix\":{},\"signer_pubkey_hex\":\"{}\",\"signature_hex\":\"{}\"}}",
            escape_json_str(&self.schema),
            escape_json_str(&self.intent_id),
            escape_json_str(&self.sender),
            self.property_id,
            req_cost,
            self.policy_cap_sats,
            self.reason_code.as_str(),
            self.timestamp_unix,
            escape_json_str(&self.signer_pubkey_hex),
            escape_json_str(&self.signature_hex)
        )
    }

    /// Parse a `SponsorCancellationReceipt` from JSON with strict schema, type, and closed-enum validation.
    ///
    /// Note: Call [`.verify()`](Self::verify) on the returned receipt to verify cryptographic integrity.
    pub fn from_json(json: &str) -> Result<Self, String> {
        if json.len() > MAX_RECEIPT_JSON_BYTES {
            return Err(format!(
                "cancellation receipt JSON exceeds {} byte cap",
                MAX_RECEIPT_JSON_BYTES
            ));
        }
        let fields = ReceiptJsonParser::new(json).parse_object()?;

        for (k, _) in &fields {
            if !matches!(
                k.as_str(),
                "schema"
                    | "intent_id"
                    | "sender"
                    | "property_id"
                    | "requested_cost_sats"
                    | "policy_cap_sats"
                    | "reason_code"
                    | "timestamp_unix"
                    | "signer_pubkey_hex"
                    | "signature_hex"
            ) {
                return Err(format!(
                    "unknown field '{}' in sponsor cancellation receipt",
                    k
                ));
            }
        }

        let schema = get_req_str(&fields, "schema")?;
        let intent_id = get_req_str(&fields, "intent_id")?;
        let sender = get_req_str(&fields, "sender")?;
        let property_id_u64 = get_req_u64(&fields, "property_id")?;
        let property_id = u32::try_from(property_id_u64)
            .map_err(|_| "field 'property_id' exceeds u32::MAX".to_string())?;
        let requested_cost_sats = get_nullable_u64(&fields, "requested_cost_sats")?;
        let policy_cap_sats = get_req_u64(&fields, "policy_cap_sats")?;
        let reason_str = get_req_str(&fields, "reason_code")?;
        let reason_code = SponsorCancelReason::from_str_code(&reason_str)?;
        let timestamp_unix = get_req_u64(&fields, "timestamp_unix")?;
        let signer_pubkey_hex = get_req_str(&fields, "signer_pubkey_hex")?;
        let signature_hex = get_req_str(&fields, "signature_hex")?;

        let receipt = Self {
            schema,
            intent_id,
            sender,
            property_id,
            requested_cost_sats,
            policy_cap_sats,
            reason_code,
            timestamp_unix,
            signer_pubkey_hex,
            signature_hex,
        };
        let _ = receipt.validate_unsigned_fields()?;
        if !is_lowercase_even_hex_range(&receipt.signature_hex, 16, 144) {
            return Err(
                "signature_hex must be even-length lowercase ASCII hex (16..=144 chars)"
                    .to_string(),
            );
        }
        Ok(receipt)
    }
}

fn escape_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            other => out.push(other),
        }
    }
    out
}

enum FlatJsonVal {
    Null,
    UInt(u64),
    Str(String),
}

struct ReceiptJsonParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> ReceiptJsonParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_object(mut self) -> Result<Vec<(String, FlatJsonVal)>, String> {
        self.skip_ws();
        if self.peek() != Some(b'{') {
            return Err("expected '{' at start of cancellation receipt JSON".to_string());
        }
        self.pos += 1;
        self.skip_ws();

        let mut fields = Vec::new();
        let mut seen = HashSet::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.skip_ws();
            if self.pos != self.bytes.len() {
                return Err("trailing characters after JSON object".to_string());
            }
            return Ok(fields);
        }

        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            if !seen.insert(key.clone()) {
                return Err(format!("duplicate JSON key '{}'", key));
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err("expected ':' after JSON key".to_string());
            }
            self.pos += 1;
            self.skip_ws();
            let val = self.parse_val()?;
            fields.push((key, val));
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err("expected ',' or '}' in JSON object".to_string()),
            }
        }

        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err("trailing characters after JSON object".to_string());
        }
        Ok(fields)
    }

    fn parse_val(&mut self) -> Result<FlatJsonVal, String> {
        let b = self
            .peek()
            .ok_or_else(|| "unexpected end of JSON".to_string())?;
        match b {
            b'"' => Ok(FlatJsonVal::Str(self.parse_string()?)),
            b'n' => {
                if self.bytes.get(self.pos..self.pos + 4) == Some(b"null") {
                    self.pos += 4;
                    Ok(FlatJsonVal::Null)
                } else {
                    Err("invalid literal in cancellation receipt JSON".to_string())
                }
            }
            b'0'..=b'9' => Ok(FlatJsonVal::UInt(self.parse_u64()?)),
            _ => Err("unsupported JSON value type in cancellation receipt".to_string()),
        }
    }

    fn parse_u64(&mut self) -> Result<u64, String> {
        let start = self.pos;
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err("leading zeros are not allowed in JSON integers".to_string());
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err("expected unsigned JSON integer".to_string()),
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err("fractional/exponent numbers are not valid integer fields".to_string());
        }
        self.src[start..self.pos]
            .parse::<u64>()
            .map_err(|_| "unsigned 64-bit integer overflow in JSON".to_string())
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err("expected '\"' to start JSON string".to_string());
        }
        self.pos += 1;
        let mut out = String::new();
        let mut chunk_start = self.pos;
        while let Some(&b) = self.bytes.get(self.pos) {
            match b {
                b'"' => {
                    out.push_str(&self.src[chunk_start..self.pos]);
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    out.push_str(&self.src[chunk_start..self.pos]);
                    self.pos += 1;
                    let esc = self
                        .peek()
                        .ok_or_else(|| "unterminated JSON string escape".to_string())?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\x08'),
                        b'f' => out.push('\x0c'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code1 = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code1) {
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return Err("missing low surrogate in JSON string".to_string());
                                }
                                self.pos += 2;
                                let code2 = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&code2) {
                                    return Err("invalid low surrogate in JSON string".to_string());
                                }
                                let cp = 0x10000
                                    + (((code1 as u32 - 0xD800) << 10)
                                        | (code2 as u32 - 0xDC00));
                                let ch = char::from_u32(cp)
                                    .ok_or_else(|| "invalid Unicode codepoint".to_string())?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code1) {
                                return Err(
                                    "unexpected lone low surrogate in JSON string".to_string()
                                );
                            } else {
                                let ch = char::from_u32(code1 as u32)
                                    .ok_or_else(|| "invalid Unicode codepoint".to_string())?;
                                out.push(ch);
                            }
                        }
                        _ => return Err("invalid escape sequence in JSON string".to_string()),
                    }
                    chunk_start = self.pos;
                }
                0x00..=0x1F => {
                    return Err("unescaped control character in JSON string".to_string());
                }
                _ => self.pos += 1,
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| "truncated \\u escape in JSON string".to_string())?;
        let mut val: u16 = 0;
        for &b in slice {
            let digit = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => return Err("invalid hex digit in \\u escape".to_string()),
            };
            val = (val << 4) | digit;
        }
        self.pos += 4;
        Ok(val)
    }
}

fn find_field<'a>(fields: &'a [(String, FlatJsonVal)], key: &str) -> Option<&'a FlatJsonVal> {
    fields.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn get_req_str(fields: &[(String, FlatJsonVal)], key: &str) -> Result<String, String> {
    match find_field(fields, key) {
        Some(FlatJsonVal::Str(s)) => Ok(s.clone()),
        Some(_) => Err(format!("field '{}' must be a string", key)),
        None => Err(format!("missing required field '{}'", key)),
    }
}

fn get_req_u64(fields: &[(String, FlatJsonVal)], key: &str) -> Result<u64, String> {
    match find_field(fields, key) {
        Some(FlatJsonVal::UInt(n)) => Ok(*n),
        Some(_) => Err(format!("field '{}' must be an unsigned 64-bit integer", key)),
        None => Err(format!("missing required field '{}'", key)),
    }
}

fn get_nullable_u64(
    fields: &[(String, FlatJsonVal)],
    key: &str,
) -> Result<Option<u64>, String> {
    match find_field(fields, key) {
        Some(FlatJsonVal::UInt(n)) => Ok(Some(*n)),
        Some(FlatJsonVal::Null) => Ok(None),
        Some(_) => Err(format!(
            "field '{}' must be null or an unsigned 64-bit integer",
            key
        )),
        None => Err(format!("missing required field '{}'", key)),
    }
}
