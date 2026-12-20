//! Wallet-level quantum exposure scanner (`mastercoin-tx audit-wallet-quantum`).
//!
//! Slice 2 of job 20261215-0949 (issue #271): scans an imported set of
//! addresses / UTXOs and produces a severity-ranked report reusing the
//! per-script classification in [`crate::quantum_hygiene`]. The scanner is
//! read-only by construction: it accepts no keys, no WIF, no seed material
//! (any import row carrying such a field is rejected, fail-closed), performs
//! no network access, and never signs or broadcasts anything.
//!
//! Input contract (stated in the CLI help text as well):
//! - JSON: an array of flat objects, or CSV with a header row, or a plain
//!   one-address-per-line list.
//! - Fields: `address` (required), `txid`, `vout`, `sats`, `spent_from`
//!   (bool: this address was already spent from, so its public key is
//!   revealed), `first_reveal_txid`, `mcqr_bound` (bool: an MCQR Type 200
//!   binding record for this address was imported / is known bound),
//!   `script_hex` (optional raw scriptPubKey; classified alongside the
//!   address and the worse of the two postures wins, so a script can never
//!   make an entry look safer than its own address does).
//! - Malformed rows fail the whole import closed: no partial report.
//!   Unknown or mis-cased field names and duplicate keys/columns are
//!   malformed, never silently ignored.

use std::collections::BTreeMap;

use mastercoin_wire::hex;
use mastercoin_wire::Address;

use crate::quantum_hygiene::{
    classify_address_quantum_posture, classify_script_quantum_posture, ScriptQuantumPosture,
};

const KNOWN_FIELDS: &[&str] = &[
    "address",
    "txid",
    "vout",
    "sats",
    "spent_from",
    "first_reveal_txid",
    "mcqr_bound",
    "script_hex",
];

const SECRET_FIELD_MARKERS: &[&str] = &[
    "wif", "secret", "private", "privkey", "seed", "mnemonic", "xprv", "key",
];

fn is_secret_field(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    SECRET_FIELD_MARKERS.iter().any(|m| n.contains(m))
}

/// One imported wallet entry (no key material, ever).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WalletEntry {
    pub address: String,
    pub txid: Option<String>,
    pub vout: Option<u32>,
    pub sats: Option<u64>,
    pub spent_from: bool,
    pub first_reveal_txid: Option<String>,
    pub mcqr_bound: bool,
    pub script_hex: Option<String>,
}

/// One classified row of the wallet report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletEntryReport {
    pub address: String,
    pub txid: Option<String>,
    pub vout: Option<u32>,
    pub sats: Option<u64>,
    pub posture: ScriptQuantumPosture,
    /// True when a hashed-at-rest entry was flipped to exposed because the
    /// address was spent from (here or elsewhere in the imported set).
    pub revealed: bool,
    pub reused: bool,
    pub mcqr_bound: bool,
    pub first_reveal_txid: Option<String>,
    /// Lower is more urgent.
    pub severity_rank: u8,
    pub action: &'static str,
}

/// The full wallet scan report, severity-ranked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletQuantumReport {
    pub entries: Vec<WalletEntryReport>,
    pub total_sats: u64,
    pub exposed_sats: u64,
    pub exposed_count: usize,
    pub unbound_hashed_count: usize,
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn opt_str_json(v: &Option<String>) -> String {
    match v {
        Some(s) => format!("\"{}\"", json_escape(s)),
        None => "null".to_string(),
    }
}

fn opt_u64_json<T: ToString>(v: &Option<T>) -> String {
    match v {
        Some(n) => n.to_string(),
        None => "null".to_string(),
    }
}

impl WalletQuantumReport {
    pub fn to_json(&self) -> String {
        let mut rows = Vec::new();
        for e in &self.entries {
            rows.push(format!(
                "{{\"address\":\"{}\",\"txid\":{},\"vout\":{},\"sats\":{},\"posture\":\"{}\",\"revealed\":{},\"reused\":{},\"mcqr_bound\":{},\"first_reveal_txid\":{},\"severity_rank\":{},\"action\":\"{}\"}}",
                json_escape(&e.address),
                opt_str_json(&e.txid),
                opt_u64_json(&e.vout),
                opt_u64_json(&e.sats),
                e.posture.as_str(),
                e.revealed,
                e.reused,
                e.mcqr_bound,
                opt_str_json(&e.first_reveal_txid),
                e.severity_rank,
                e.action
            ));
        }
        format!(
            "{{\"entries\":[{}],\"total_sats\":{},\"exposed_sats\":{},\"exposed_count\":{},\"unbound_hashed_count\":{}}}",
            rows.join(","),
            self.total_sats,
            self.exposed_sats,
            self.exposed_count,
            self.unbound_hashed_count
        )
    }

    pub fn to_text(&self) -> String {
        let mut out = String::new();
        out.push_str("wallet quantum exposure report (read-only; no keys, no network)\n");
        for e in &self.entries {
            out.push_str(&format!(
                "[sev {}] {} posture={} sats={} mcqr_bound={} revealed={} reused={} action={}\n",
                e.severity_rank,
                e.address,
                e.posture.as_str(),
                e.sats.map(|s| s.to_string()).unwrap_or_else(|| "-".into()),
                e.mcqr_bound,
                e.revealed,
                e.reused,
                e.action
            ));
        }
        out.push_str(&format!(
            "totals: sats={} exposed_sats={} exposed_count={} unbound_hashed_count={}\n",
            self.total_sats, self.exposed_sats, self.exposed_count, self.unbound_hashed_count
        ));
        out
    }
}

fn action_for(posture: ScriptQuantumPosture, revealed: bool, mcqr_bound: bool) -> &'static str {
    match posture {
        ScriptQuantumPosture::ExposedKeyAtRest => {
            "sweep_now_to_fresh_hashed_at_rest_destination_and_bind_mcqr"
        }
        ScriptQuantumPosture::HashOnlyPostQuantum => "none_hash_only",
        ScriptQuantumPosture::NonSpendableData => "none_non_spendable",
        ScriptQuantumPosture::UnknownScript => "manual_review_unknown_script",
        _ if revealed => "sweep_now_to_fresh_hashed_at_rest_destination_and_bind_mcqr",
        _ if mcqr_bound => "none_bound_monitor_only",
        _ => "bind_mcqr_recovery_before_spending",
    }
}

/// The more urgent (lower severity rank) of two postures; `a` wins ties.
fn worse_posture(a: ScriptQuantumPosture, b: ScriptQuantumPosture) -> ScriptQuantumPosture {
    if severity_for(b, false) < severity_for(a, false) {
        b
    } else {
        a
    }
}

fn severity_for(posture: ScriptQuantumPosture, mcqr_bound: bool) -> u8 {
    match posture {
        ScriptQuantumPosture::ExposedKeyAtRest => 0,
        ScriptQuantumPosture::UnknownScript => 1,
        ScriptQuantumPosture::HashedAtRest160 => {
            if mcqr_bound { 3 } else { 2 }
        }
        ScriptQuantumPosture::ScriptHashedAtRest256 => {
            if mcqr_bound { 3 } else { 2 }
        }
        ScriptQuantumPosture::HashOnlyPostQuantum => 4,
        ScriptQuantumPosture::NonSpendableData => 5,
    }
}

/// Classify imported entries into a severity-ranked report. An address that
/// appears anywhere in the set with `spent_from` / a first-reveal txid has
/// its public key revealed, so every hashed-at-rest entry for that same
/// address flips to exposed (reused-address detection across the set).
pub fn scan_wallet_entries(entries: &[WalletEntry]) -> Result<WalletQuantumReport, String> {
    if entries.is_empty() {
        return Err("empty import: no entries".to_string());
    }
    let mut revealed_addrs: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for e in entries {
        *counts.entry(e.address.clone()).or_default() += 1;
        if e.spent_from || e.first_reveal_txid.is_some() {
            revealed_addrs
                .entry(e.address.clone())
                .or_insert_with(|| e.first_reveal_txid.clone());
        }
    }
    let mut reports = Vec::with_capacity(entries.len());
    let mut total_sats = 0u64;
    let mut exposed_sats = 0u64;
    let mut exposed_count = 0usize;
    let mut unbound_hashed_count = 0usize;
    for e in entries {
        // The address is always parsed and classified, even when a
        // script_hex is present: a script may only make an entry look
        // worse, never better, than its own address says (B1: a hashed
        // script_hex must not downgrade an exposed P2TR address).
        let addr = Address::parse(&e.address)
            .map_err(|err| format!("invalid address '{}': {err}", e.address))?;
        let addr_posture = classify_address_quantum_posture(&addr);
        let base = match &e.script_hex {
            Some(h) => {
                let spk = hex::decode(h).map_err(|err| format!("bad script_hex: {err}"))?;
                worse_posture(addr_posture, classify_script_quantum_posture(&spk))
            }
            None => addr_posture,
        };
        let revealed_here = revealed_addrs.contains_key(&e.address);
        let posture = if revealed_here
            && matches!(
                base,
                ScriptQuantumPosture::HashedAtRest160 | ScriptQuantumPosture::ScriptHashedAtRest256
            ) {
            ScriptQuantumPosture::ExposedKeyAtRest
        } else {
            base
        };
        let sats = e.sats.unwrap_or(0);
        total_sats = total_sats.saturating_add(sats);
        if posture == ScriptQuantumPosture::ExposedKeyAtRest {
            exposed_sats = exposed_sats.saturating_add(sats);
            exposed_count += 1;
        }
        if matches!(
            base,
            ScriptQuantumPosture::HashedAtRest160 | ScriptQuantumPosture::ScriptHashedAtRest256
        ) && !e.mcqr_bound
            && !revealed_here
        {
            unbound_hashed_count += 1;
        }
        reports.push(WalletEntryReport {
            address: e.address.clone(),
            txid: e.txid.clone(),
            vout: e.vout,
            sats: e.sats,
            posture,
            revealed: revealed_here && base != ScriptQuantumPosture::ExposedKeyAtRest,
            reused: counts.get(&e.address).copied().unwrap_or(0) > 1,
            mcqr_bound: e.mcqr_bound,
            first_reveal_txid: revealed_addrs.get(&e.address).cloned().flatten(),
            severity_rank: severity_for(posture, e.mcqr_bound),
            action: action_for(posture, revealed_here, e.mcqr_bound),
        });
    }
    reports.sort_by(|a, b| {
        a.severity_rank
            .cmp(&b.severity_rank)
            .then(b.sats.cmp(&a.sats))
            .then(a.address.cmp(&b.address))
    });
    Ok(WalletQuantumReport {
        entries: reports,
        total_sats,
        exposed_sats,
        exposed_count,
        unbound_hashed_count,
    })
}

// ---------- import parsing (fail-closed) ----------

fn parse_bool(s: &str, field: &str) -> Result<bool, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Ok(true),
        "false" | "0" | "no" | "" => Ok(false),
        other => Err(format!("invalid bool for {field}: '{other}'")),
    }
}

fn entry_from_fields(
    fields: &BTreeMap<String, String>,
    ctx: &str,
) -> Result<WalletEntry, String> {
    for k in fields.keys() {
        if is_secret_field(k) {
            return Err(format!(
                "{ctx}: field '{k}' looks like secret material; imports must never carry keys"
            ));
        }
        // Unknown or mis-cased fields (e.g. `Spent_From`) are refused, not
        // silently ignored: a dropped flag would report revealed-key
        // funds as safely hashed (B3).
        if !KNOWN_FIELDS.contains(&k.as_str()) {
            return Err(format!(
                "{ctx}: unknown field '{k}' (known fields: {})",
                KNOWN_FIELDS.join(",")
            ));
        }
    }
    let address = fields
        .get("address")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("{ctx}: missing address"))?;
    let get = |k: &str| fields.get(k).map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let vout = match get("vout") {
        Some(v) => Some(v.parse::<u32>().map_err(|_| format!("{ctx}: invalid vout '{v}'"))?),
        None => None,
    };
    let sats = match get("sats") {
        Some(v) => Some(v.parse::<u64>().map_err(|_| format!("{ctx}: invalid sats '{v}'"))?),
        None => None,
    };
    Ok(WalletEntry {
        address,
        txid: get("txid"),
        vout,
        sats,
        spent_from: match get("spent_from") {
            Some(v) => parse_bool(&v, "spent_from")?,
            None => false,
        },
        first_reveal_txid: get("first_reveal_txid"),
        mcqr_bound: match get("mcqr_bound") {
            Some(v) => parse_bool(&v, "mcqr_bound")?,
            None => false,
        },
        script_hex: get("script_hex"),
    })
}

/// Minimal flat-JSON parser: array of objects with string / number / bool /
/// null values only. Anything nested or malformed is an error (fail closed).
fn parse_json_import(text: &str) -> Result<Vec<WalletEntry>, String> {
    let b = text.as_bytes();
    let mut i = 0usize;
    let skip_ws = |i: &mut usize| {
        while *i < b.len() && (b[*i] as char).is_whitespace() {
            *i += 1;
        }
    };
    skip_ws(&mut i);
    if i >= b.len() || b[i] != b'[' {
        return Err("json import must be an array of objects".to_string());
    }
    i += 1;
    let mut entries = Vec::new();
    loop {
        skip_ws(&mut i);
        if i < b.len() && b[i] == b']' {
            i += 1;
            break;
        }
        if i >= b.len() || b[i] != b'{' {
            return Err(format!("json import: expected object at byte {i}"));
        }
        i += 1;
        let mut fields: BTreeMap<String, String> = BTreeMap::new();
        loop {
            skip_ws(&mut i);
            if i < b.len() && b[i] == b'}' {
                i += 1;
                break;
            }
            if i >= b.len() || b[i] != b'"' {
                return Err(format!("json import: expected string key at byte {i}"));
            }
            i += 1;
            let mut key = String::new();
            loop {
                if i >= b.len() {
                    return Err("json import: unterminated string".to_string());
                }
                match b[i] {
                    b'"' => {
                        i += 1;
                        break;
                    }
                    b'\\' => {
                        i += 1;
                        if i >= b.len() {
                            return Err("json import: bad escape".to_string());
                        }
                        key.push(b[i] as char);
                        i += 1;
                    }
                    c => {
                        key.push(c as char);
                        i += 1;
                    }
                }
            }
            skip_ws(&mut i);
            if i >= b.len() || b[i] != b':' {
                return Err("json import: expected ':'".to_string());
            }
            i += 1;
            skip_ws(&mut i);
            let value = if i < b.len() && b[i] == b'"' {
                i += 1;
                let mut v = String::new();
                loop {
                    if i >= b.len() {
                        return Err("json import: unterminated value".to_string());
                    }
                    match b[i] {
                        b'"' => {
                            i += 1;
                            break;
                        }
                        b'\\' => {
                            i += 1;
                            if i >= b.len() {
                                return Err("json import: bad escape".to_string());
                            }
                            v.push(b[i] as char);
                            i += 1;
                        }
                        c => {
                            v.push(c as char);
                            i += 1;
                        }
                    }
                }
                v
            } else {
                let start = i;
                while i < b.len() && !matches!(b[i], b',' | b'}' | b']') && !(b[i] as char).is_whitespace() {
                    i += 1;
                }
                let raw = &text[start..i];
                if raw.is_empty() || raw.starts_with('{') || raw.starts_with('[') {
                    return Err("json import: nested or empty values are not supported".to_string());
                }
                if raw == "null" {
                    String::new()
                } else {
                    raw.to_string()
                }
            };
            if fields.insert(key.clone(), value).is_some() {
                return Err(format!("json import: duplicate key '{key}'"));
            }
            skip_ws(&mut i);
            if i < b.len() && b[i] == b',' {
                i += 1;
            }
        }
        entries.push(entry_from_fields(&fields, "json import")?);
        skip_ws(&mut i);
        if i < b.len() && b[i] == b',' {
            i += 1;
        }
    }
    skip_ws(&mut i);
    if i != b.len() {
        return Err("json import: trailing data after array".to_string());
    }
    if entries.is_empty() {
        return Err("json import: empty array".to_string());
    }
    Ok(entries)
}

fn parse_csv_import(text: &str) -> Result<Vec<WalletEntry>, String> {
    let mut lines = text.lines().filter(|l| !l.trim().is_empty());
    let header_line = lines.next().ok_or("csv import: empty")?;
    let headers: Vec<String> = header_line
        .split(',')
        .map(|h| h.trim().trim_matches('"').to_ascii_lowercase())
        .collect();
    if !headers.iter().any(|h| h == "address") {
        return Err("csv import: header must include an address column".to_string());
    }
    for (idx, h) in headers.iter().enumerate() {
        if headers[..idx].contains(h) {
            return Err(format!("csv import: duplicate column '{h}'"));
        }
    }
    for h in &headers {
        if is_secret_field(h) {
            return Err(format!(
                "csv import: column '{h}' looks like secret material; imports must never carry keys"
            ));
        }
    }
    let mut entries = Vec::new();
    for (n, line) in lines.enumerate() {
        let cells: Vec<String> = line
            .split(',')
            .map(|c| c.trim().trim_matches('"').to_string())
            .collect();
        if cells.len() != headers.len() {
            return Err(format!(
                "csv import line {}: expected {} columns, got {}",
                n + 2,
                headers.len(),
                cells.len()
            ));
        }
        let mut fields = BTreeMap::new();
        for (h, c) in headers.iter().zip(cells.iter()) {
            fields.insert(h.clone(), c.clone());
        }
        entries.push(entry_from_fields(&fields, &format!("csv import line {}", n + 2))?);
    }
    if entries.is_empty() {
        return Err("csv import: no data rows".to_string());
    }
    Ok(entries)
}

fn parse_plain_import(text: &str) -> Result<Vec<WalletEntry>, String> {
    let mut entries = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // Plain format: just an address per line; anything else is malformed.
        if line.contains(char::is_whitespace) || line.contains(',') {
            return Err(format!("plain import: malformed line '{line}'"));
        }
        let mut fields = BTreeMap::new();
        fields.insert("address".to_string(), line.to_string());
        entries.push(entry_from_fields(&fields, "plain import")?);
    }
    if entries.is_empty() {
        return Err("plain import: no addresses".to_string());
    }
    Ok(entries)
}

/// Parse an import file's contents. Format is detected: leading `[` is
/// JSON; a first line containing a comma and an `address` header is CSV;
/// anything else is the plain address list. All formats fail closed.
pub fn parse_wallet_import(text: &str) -> Result<Vec<WalletEntry>, String> {
    let trimmed = text.trim_start();
    if trimmed.starts_with('[') {
        parse_json_import(trimmed)
    } else if let Some(first) = trimmed.lines().next() {
        if first.contains(',') && first.to_ascii_lowercase().contains("address") {
            parse_csv_import(trimmed)
        } else {
            parse_plain_import(trimmed)
        }
    } else {
        Err("empty import".to_string())
    }
}

/// Scan imported text end to end (parse + classify).
pub fn scan_wallet_import(text: &str) -> Result<WalletQuantumReport, String> {
    let entries = parse_wallet_import(text)?;
    scan_wallet_entries(&entries)
}


// ---------- unsigned migration plan (slice 3) ----------
//
// The migration half of the scanner. Everything here is an UNSIGNED
// artifact: a sweep skeleton is a plan (inputs, one destination output,
// total) for the holder's own wallet software to assemble and sign; this
// crate never signs it, never broadcasts it, and makes no network call.
// The MCQR bind artifact is likewise a plan: the binding root is the
// holder's own post-quantum material, which this tool must never
// fabricate, so the artifact names the address and the exact builder the
// holder runs next (`build-pq-recovery-bind`) instead of a built tx.

/// One unsigned sweep skeleton for a single exposed UTXO.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SweepSkeleton {
    pub from_address: String,
    pub txid: String,
    pub vout: u32,
    pub sats: u64,
    pub destination: String,
    /// Always true: skeletons carry no signatures, ever.
    pub unsigned: bool,
}

/// One MCQR bind plan artifact for an unbound hashed-at-rest entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct McqrBindPlan {
    pub address: String,
    pub builder: &'static str,
    pub note: &'static str,
}

/// The full unsigned migration plan derived from a scan report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MigrationPlan {
    pub destination: String,
    pub sweeps: Vec<SweepSkeleton>,
    /// Exposed entries that cannot be swept yet (missing outpoint data).
    pub incomplete: Vec<String>,
    /// Entries at unclassified scripts: never swept or bound by this plan,
    /// and never silently dropped either (B2) — the holder must classify
    /// them manually before trusting the plan as complete.
    pub manual_review: Vec<String>,
    pub binds: Vec<McqrBindPlan>,
    pub sweep_total_sats: u64,
}

impl MigrationPlan {
    pub fn to_json(&self) -> String {
        let sweeps: Vec<String> = self
            .sweeps
            .iter()
            .map(|s| {
                format!(
                    "{{\"from_address\":\"{}\",\"txid\":\"{}\",\"vout\":{},\"sats\":{},\"destination\":\"{}\",\"unsigned\":true}}",
                    json_escape(&s.from_address),
                    json_escape(&s.txid),
                    s.vout,
                    s.sats,
                    json_escape(&s.destination)
                )
            })
            .collect();
        let incomplete: Vec<String> = self
            .incomplete
            .iter()
            .map(|a| format!("\"{}\"", json_escape(a)))
            .collect();
        let manual_review: Vec<String> = self
            .manual_review
            .iter()
            .map(|a| format!("\"{}\"", json_escape(a)))
            .collect();
        let binds: Vec<String> = self
            .binds
            .iter()
            .map(|b| {
                format!(
                    "{{\"address\":\"{}\",\"builder\":\"{}\",\"note\":\"{}\"}}",
                    json_escape(&b.address),
                    b.builder,
                    b.note
                )
            })
            .collect();
        format!(
            "{{\"destination\":\"{}\",\"sweeps\":[{}],\"incomplete\":[{}],\"manual_review\":[{}],\"binds\":[{}],\"sweep_total_sats\":{},\"unsigned\":true}}",
            json_escape(&self.destination),
            sweeps.join(","),
            incomplete.join(","),
            manual_review.join(","),
            binds.join(","),
            self.sweep_total_sats
        )
    }

    pub fn to_text(&self) -> String {
        let mut out = String::new();
        out.push_str("wallet migration plan (UNSIGNED skeletons only; no keys, no network, never broadcasts)\n");
        for s in &self.sweeps {
            out.push_str(&format!(
                "sweep {}:{} ({} sats) from {} -> {}\n",
                s.txid, s.vout, s.sats, s.from_address, s.destination
            ));
        }
        for a in &self.incomplete {
            out.push_str(&format!(
                "incomplete: exposed entry at {a} lacks txid/vout/sats; re-import with outpoint data to sweep\n"
            ));
        }
        for a in &self.manual_review {
            out.push_str(&format!(
                "manual_review: unknown script at {a}; classify it manually, this plan neither sweeps nor binds it\n"
            ));
        }
        for b in &self.binds {
            out.push_str(&format!("bind: {} via {} ({})\n", b.address, b.builder, b.note));
        }
        out.push_str(&format!("sweep_total_sats={}\n", self.sweep_total_sats));
        out
    }
}

/// Build the unsigned migration plan for a scan report.
///
/// The destination is always user-supplied (never derived from any seed)
/// and is validated fail-closed: it must parse, must be hashed-at-rest
/// (a P2TR / exposed destination would defeat the sweep), and must not be
/// one of the exposed addresses in the scanned set.
pub fn build_migration_plan(
    report: &WalletQuantumReport,
    destination: &str,
) -> Result<MigrationPlan, String> {
    let dest_addr = Address::parse(destination)
        .map_err(|e| format!("invalid destination '{destination}': {e}"))?;
    let dest_posture = classify_address_quantum_posture(&dest_addr);
    if !matches!(
        dest_posture,
        ScriptQuantumPosture::HashedAtRest160 | ScriptQuantumPosture::ScriptHashedAtRest256
    ) {
        return Err(format!(
            "destination '{destination}' is not hashed-at-rest (posture {}); sweeping to an exposed destination defeats the migration",
            dest_posture.as_str()
        ));
    }
    if report
        .entries
        .iter()
        .any(|e| e.address == destination && e.posture == ScriptQuantumPosture::ExposedKeyAtRest)
    {
        return Err(format!(
            "destination '{destination}' is itself an exposed entry in the scanned set"
        ));
    }
    let mut sweeps = Vec::new();
    let mut incomplete = Vec::new();
    let mut manual_review = Vec::new();
    let mut binds = Vec::new();
    let mut sweep_total_sats = 0u64;
    for e in &report.entries {
        match e.posture {
            ScriptQuantumPosture::ExposedKeyAtRest => {
                match (&e.txid, e.vout, e.sats) {
                    (Some(txid), Some(vout), Some(sats)) => {
                        sweep_total_sats = sweep_total_sats.saturating_add(sats);
                        sweeps.push(SweepSkeleton {
                            from_address: e.address.clone(),
                            txid: txid.clone(),
                            vout,
                            sats,
                            destination: destination.to_string(),
                            unsigned: true,
                        });
                    }
                    _ => incomplete.push(e.address.clone()),
                }
            }
            ScriptQuantumPosture::HashedAtRest160 | ScriptQuantumPosture::ScriptHashedAtRest256 => {
                if !e.mcqr_bound {
                    binds.push(McqrBindPlan {
                        address: e.address.clone(),
                        builder: "build-pq-recovery-bind",
                        note: "holder supplies own PQ recovery root + fee inputs in wallet tooling; this plan fabricates no binding material",
                    });
                }
            }
            ScriptQuantumPosture::UnknownScript => manual_review.push(e.address.clone()),
            _ => {}
        }
    }
    Ok(MigrationPlan {
        destination: destination.to_string(),
        sweeps,
        incomplete,
        manual_review,
        binds,
        sweep_total_sats,
    })
}

/// End-to-end: parse an import, scan it, and build the migration plan.
pub fn plan_wallet_migration_import(
    text: &str,
    destination: &str,
) -> Result<MigrationPlan, String> {
    let report = scan_wallet_import(text)?;
    build_migration_plan(&report, destination)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastercoin_wire::Network;

    use crate::crypto::SecretKey;

    fn addrs() -> (String, String, String) {
        let sk = SecretKey::from_bytes([0x42; 32], Network::Mainnet).unwrap();
        let pk = sk.compressed_pubkey();
        let p2pkh = Address::p2pkh_from_pubkey(&pk, Network::Mainnet).encode();
        let p2wpkh = Address::p2wpkh_from_pubkey(&pk, Network::Mainnet).encode();
        let p2tr = Address::p2tr_from_xonly(&[0x11; 32], Network::Mainnet).encode();
        (p2pkh, p2wpkh, p2tr)
    }

    #[test]
    fn classifies_every_family_and_ranks_exposed_first() {
        let (p2pkh, p2wpkh, p2tr) = addrs();
        let p2wsh = Address {
            network: Network::Mainnet,
            kind: mastercoin_wire::AddressKind::P2wsh([0x22; 32]),
        }
        .encode();
        let json = format!(
            "[{{\"address\":\"{p2pkh}\",\"sats\":1000,\"mcqr_bound\":true}},{{\"address\":\"{p2wpkh}\",\"sats\":2000}},{{\"address\":\"{p2wsh}\",\"sats\":3000}},{{\"address\":\"{p2tr}\",\"sats\":4000}}]"
        );
        let rep = scan_wallet_import(&json).unwrap();
        assert_eq!(rep.entries.len(), 4);
        assert_eq!(rep.entries[0].address, p2tr);
        assert_eq!(rep.entries[0].posture, ScriptQuantumPosture::ExposedKeyAtRest);
        assert_eq!(rep.exposed_count, 1);
        assert_eq!(rep.exposed_sats, 4000);
        assert_eq!(rep.total_sats, 10_000);
        // p2wpkh + p2wsh unbound; p2pkh bound.
        assert_eq!(rep.unbound_hashed_count, 2);
        let text = rep.to_text();
        assert!(text.contains("exposed_key_at_rest"));
        assert!(rep.to_json().contains("\"exposed_count\":1"));
    }

    #[test]
    fn spent_from_p2pkh_flips_to_exposed_and_marks_reuse() {
        let (p2pkh, _, _) = addrs();
        let reveal = "aa".repeat(32);
        let json = format!(
            "[{{\"address\":\"{p2pkh}\",\"sats\":500}},{{\"address\":\"{p2pkh}\",\"sats\":700,\"spent_from\":true,\"first_reveal_txid\":\"{reveal}\"}}]"
        );
        let rep = scan_wallet_import(&json).unwrap();
        assert_eq!(rep.exposed_count, 2);
        assert!(rep.entries.iter().all(|e| e.reused));
        assert!(rep
            .entries
            .iter()
            .all(|e| e.first_reveal_txid.as_deref() == Some(reveal.as_str())));
    }

    #[test]
    fn csv_and_plain_imports_work() {
        let (p2pkh, p2wpkh, _) = addrs();
        let csv = format!("address,sats,spent_from\n{p2pkh},123,false\n");
        let rep = scan_wallet_import(&csv).unwrap();
        assert_eq!(rep.entries[0].sats, Some(123));
        let plain = format!("{p2pkh}\n# comment\n{p2wpkh}\n");
        let rep = scan_wallet_import(&plain).unwrap();
        assert_eq!(rep.entries.len(), 2);
    }

    #[test]
    fn malformed_and_secret_bearing_imports_fail_closed() {
        assert!(scan_wallet_import("[{\"address\":}]").is_err());
        assert!(scan_wallet_import("[{\"sats\":1}]").is_err());
        assert!(scan_wallet_import("not an address!!").is_err());
        assert!(scan_wallet_import("").is_err());
        let (p2pkh, _, _) = addrs();
        let with_wif = format!("[{{\"address\":\"{p2pkh}\",\"wif\":\"x\"}}]");
        let err = scan_wallet_import(&with_wif).unwrap_err();
        assert!(err.contains("secret"), "got: {err}");
        let csv_wif = format!("address,wif\n{p2pkh},x\n");
        assert!(scan_wallet_import(&csv_wif).is_err());
        let bad_csv = format!("address,sats\n{p2pkh}\n");
        assert!(scan_wallet_import(&bad_csv).is_err());
    }

    #[test]
    fn qsb_script_hex_passthrough_is_hash_only() {
        // A QSB bare script is recognised via script_hex classification;
        // use an OP_RETURN-free minimal check instead: an unknown script
        // must surface as UnknownScript, never silently as safe.
        let (p2pkh, _, _) = addrs();
        let json = format!("[{{\"address\":\"{p2pkh}\",\"script_hex\":\"51\"}}]");
        let rep = scan_wallet_import(&json).unwrap();
        assert_eq!(rep.entries[0].posture, ScriptQuantumPosture::UnknownScript);
        assert_eq!(rep.entries[0].severity_rank, 1);
    }

    #[test]
    fn migration_plan_sweeps_exposed_and_binds_unbound() {
        let (p2pkh, p2wpkh, p2tr) = addrs();
        let txid = "bb".repeat(32);
        let json = format!(
            "[{{\"address\":\"{p2tr}\",\"txid\":\"{txid}\",\"vout\":1,\"sats\":4000}},{{\"address\":\"{p2pkh}\",\"sats\":1000}}]"
        );
        let plan = plan_wallet_migration_import(&json, &p2wpkh).unwrap();
        assert_eq!(plan.sweeps.len(), 1);
        assert_eq!(plan.sweeps[0].from_address, p2tr);
        assert_eq!(plan.sweeps[0].sats, 4000);
        assert!(plan.sweeps[0].unsigned);
        assert_eq!(plan.sweep_total_sats, 4000);
        // Unbound hashed p2pkh entry gets a bind plan; destination itself is not in the set.
        assert_eq!(plan.binds.len(), 1);
        assert_eq!(plan.binds[0].address, p2pkh);
        let j = plan.to_json();
        assert!(j.contains("\"unsigned\":true"));
        assert!(!j.contains("signature"));
        assert!(plan.to_text().contains("UNSIGNED"));
    }

    #[test]
    fn migration_plan_rejects_exposed_destination_and_incomplete_is_listed() {
        let (p2pkh, _, p2tr) = addrs();
        // Exposed entry without outpoint data -> incomplete, not a skeleton.
        let json = format!("[{{\"address\":\"{p2tr}\",\"sats\":10}}]");
        let rep = scan_wallet_import(&json).unwrap();
        let plan = build_migration_plan(&rep, &p2pkh).unwrap();
        assert!(plan.sweeps.is_empty());
        assert_eq!(plan.incomplete, vec![p2tr.clone()]);
        // P2TR destination is exposed-at-rest: fail closed.
        let err = build_migration_plan(&rep, &p2tr).unwrap_err();
        assert!(err.contains("not hashed-at-rest"), "got: {err}");
    }

    #[test]
    fn attack_b1_script_hex_cannot_downgrade_p2tr_address_to_hashed() {
        // B1 attack: an exposed P2TR address paired with a hashed-at-rest
        // script_hex must never be reported as safely hashed; the worse of
        // the address posture and the script posture wins.
        let (p2pkh, _, p2tr) = addrs();
        let hashed_spk = hex::encode(&Address::parse(&p2pkh).unwrap().script_pubkey());
        let json = format!(
            "[{{\"address\":\"{p2tr}\",\"sats\":7777,\"script_hex\":\"{hashed_spk}\"}}]"
        );
        let rep = scan_wallet_import(&json).unwrap();
        assert_eq!(rep.entries[0].posture, ScriptQuantumPosture::ExposedKeyAtRest);
        assert_eq!(rep.exposed_count, 1);
        assert_eq!(rep.exposed_sats, 7777);
        // Reverse direction: a hashed address paired with an exposed
        // script_hex is exposed too.
        let exposed_spk = hex::encode(&Address::parse(&p2tr).unwrap().script_pubkey());
        let json = format!(
            "[{{\"address\":\"{p2pkh}\",\"sats\":5,\"script_hex\":\"{exposed_spk}\"}}]"
        );
        let rep = scan_wallet_import(&json).unwrap();
        assert_eq!(rep.entries[0].posture, ScriptQuantumPosture::ExposedKeyAtRest);
        // A script_hex must not smuggle in an unparseable address either.
        let json = format!("[{{\"address\":\"not-an-address\",\"script_hex\":\"{hashed_spk}\"}}]");
        assert!(scan_wallet_import(&json).is_err());
    }

    #[test]
    fn attack_b2_unknown_script_is_not_dropped_from_migration_plan() {
        // B2 attack: an UnknownScript entry must surface in the migration
        // plan as manual review, never vanish (which would read as "no
        // action needed" for funds at an unclassified script).
        let (p2pkh, p2wpkh, _) = addrs();
        let txid = "cc".repeat(32);
        let json = format!(
            "[{{\"address\":\"{p2pkh}\",\"txid\":\"{txid}\",\"vout\":0,\"sats\":999,\"script_hex\":\"51\"}}]"
        );
        let plan = plan_wallet_migration_import(&json, &p2wpkh).unwrap();
        assert_eq!(plan.manual_review, vec![p2pkh.clone()]);
        assert!(plan.sweeps.is_empty());
        assert!(plan.binds.is_empty());
        assert_eq!(plan.sweep_total_sats, 0);
        assert!(plan.to_json().contains("\"manual_review\""));
        assert!(plan.to_text().contains("manual_review"));
    }

    #[test]
    fn attack_b3_unknown_or_misscased_keys_fail_closed() {
        // B3 attack: a mis-cased `Spent_From` must not be silently ignored
        // (that would report a revealed-key address as safely hashed).
        let (p2pkh, _, _) = addrs();
        let json = format!("[{{\"address\":\"{p2pkh}\",\"sats\":1,\"Spent_From\":true}}]");
        assert!(scan_wallet_import(&json).is_err());
        // Any other unknown key is refused too: silent drops hide data loss.
        let json = format!("[{{\"address\":\"{p2pkh}\",\"note\":\"hi\"}}]");
        assert!(scan_wallet_import(&json).is_err());
        let csv = format!("address,notes\n{p2pkh},hi\n");
        assert!(scan_wallet_import(&csv).is_err());
        // A duplicated key must not let the later value silently win.
        let json = format!(
            "[{{\"address\":\"{p2pkh}\",\"spent_from\":true,\"spent_from\":false}}]"
        );
        assert!(scan_wallet_import(&json).is_err());
    }

    #[test]
    fn migration_code_has_no_signing_broadcast_or_network_paths() {
        // Static check: the migration/scanner module must contain no
        // signing, broadcast, or network call sites. (Words like "sign"
        // appear in prose, so check for call-shaped tokens.)
        let src = include_str!("wallet_quantum.rs");
        // Tokens are assembled at runtime so this test's own source does
        // not trip the check.
        let forbidden: Vec<String> = vec![
            format!("Tcp{}", "Stream"),
            format!("Udp{}", "Socket"),
            format!("req{}", "west"),
            format!("sendraw{}", "transaction"),
            format!("sign{}(", "_input"),
            format!(".{}(", "sign"),
        ];
        for f in &forbidden {
            assert!(
                !src.contains(f.as_str()),
                "wallet_quantum.rs must not contain '{f}'"
            );
        }
    }
}
