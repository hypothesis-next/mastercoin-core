//! Zero-dependency Model Context Protocol (MCP) stdio server for Mastercoin Core.
//!
//! Enables any MCP-compatible AI assistant (Claude Desktop, Cursor, Antigravity,
//! Codex, etc.) to safely guide and execute Signet sBTC, Quantum-Safe Bitcoin (QSB),
//! and Phase 4 Shielded Hybrid-PQ Privacy workflows against local loopback daemons.
//!
//! Security invariants:
//! - Loopback-only (`127.0.0.1` / `[::1]`): refuses non-loopback daemon addresses.
//! - Zero secrets in AI context: RPC credentials and shielded Bearer tokens stay inside
//!   `McpConfig` in memory; `qsb_audit_bundle` and `qsb_export_grind_bundle` refuse any
//!   secret-like keys (while allowing `exportqsbgrind`'s public `txin0_preimage_hex` and
//!   `contains_preimages: false`).
//! - Safe-by-default spending: mutating tools (`qsb_fund_address`, `shielded_send_private`)
//!   enforce pre-key `(network, allow_mainnet)` scope and bounded `actor_roles` snapshots,
//!   record secret-scrubbed append-only JSONL approval audit entries, return a DRY-RUN
//!   preview unless `"confirm": true` is explicitly passed, and refuse mainnet unless
//!   `--allow-mainnet` is explicitly set.

pub mod approval_audit;
pub mod http;
pub mod json;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, Instant};

use mastercoin_escrow::{
    ingest_bundle_or_artifact_json, load_or_new_wot_graph, sync_mirrors_into_graph,
    MirrorCursorBook, WotGraph, WotMirrorClient, WotRole, MAX_BUNDLE_BYTES, MAX_TRACKED_MIRRORS,
};
use mastercoin_wire::hex;

use crate::approval_audit::{
    enforce_pre_key_mutating_scope, record_approval_decision, scrub_arguments_for_audit,
    validate_actor_principal, PreKeyFenceError, DEFAULT_ACTOR_ID, DEFAULT_ACTOR_ROLE,
};
use crate::http::{base64_encode, call_omnicore_rpc, http_request, is_loopback, tcp_reachable};
use crate::json::{obj, parse_json, Json};

pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
pub const COLAB_NOTEBOOK_URL: &str =
    "https://colab.research.google.com/github/mastercoin-MSC/mastercoin-core/blob/main/contrib/mastercoin/qsb/qsb_colab_grinder.ipynb";

pub(crate) const FORBIDDEN_SECRET_SUBSTRINGS: &[&str] = &[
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
    "rpc_pass",
    "api_key",
    "token_hex",
    "rpc_auth",
    "basic_auth",
    "expected_auth",
];

pub(crate) const ALLOWED_PUBLIC_PREIMAGE_KEYS: &[&str] =
    &["txin0_preimage_hex", "contains_preimages"];

const REQUIRED_QSB_FIELDS: &[&str] = &[
    "funding_txid",
    "funding_vout",
    "dest_address",
    "pin_sig",
    "sig_r1",
    "sig_r2",
];

/// Default minimum response duration (ms) for `shielded_get_wallet` MCP relay calls.
pub const DEFAULT_MCP_SHIELDED_PAD_MS: u64 = 50;
/// Default minimum response duration (ms) for `shielded_sync_pool` MCP relay calls.
pub const DEFAULT_MCP_SHIELDED_SYNC_PAD_MS: u64 = 100;
/// Default minimum response duration (ms) for confirmed `shielded_send_private` MCP relay calls.
pub const DEFAULT_MCP_SHIELDED_SEND_PAD_MS: u64 = 1_200;

static MCP_TIMING_ORIGIN: OnceLock<Instant> = OnceLock::new();

fn mcp_timing_origin() -> Instant {
    *MCP_TIMING_ORIGIN.get_or_init(Instant::now)
}

/// Compute the deterministic shielded MCP release deadline for a call that started at
/// `started_at` and finished processing at `finished_at`.
///
/// Mirrors `mastercoin_shielded::timing::ResponsePacer::deadline_for_completion`:
/// - Fast calls wait until slot 1 (`started_at + min_ms`, or next `origin + k * tick_ms`).
/// - Overrun calls (`finished_at` past slot 1) round **up** to the next slot boundary
///   rather than returning early off-slot.
pub fn shielded_mcp_deadline_for_completion(
    origin: Instant,
    started_at: Instant,
    finished_at: Instant,
    min_ms: u64,
    tick_ms: u64,
) -> Option<Instant> {
    if min_ms == 0 && tick_ms == 0 {
        return None;
    }
    let slot = Duration::from_millis(min_ms);
    let earliest = started_at.checked_add(slot).unwrap_or(started_at);
    let effective_now = if finished_at > started_at {
        finished_at
    } else {
        started_at
    };
    if tick_ms > 0 {
        let floor = earliest.max(effective_now);
        let tick_nanos = Duration::from_millis(tick_ms).as_nanos();
        let since_origin = floor.saturating_duration_since(origin).as_nanos();
        let slots = since_origin.div_ceil(tick_nanos).max(1);
        let target_nanos = slots.saturating_mul(tick_nanos);
        let secs = (target_nanos / 1_000_000_000).min(u64::MAX as u128) as u64;
        let subsec = (target_nanos % 1_000_000_000) as u32;
        return origin
            .checked_add(Duration::new(secs, subsec))
            .or(Some(floor));
    }
    let slot_nanos = slot.as_nanos();
    let elapsed_nanos = effective_now.saturating_duration_since(started_at).as_nanos();
    let slots = elapsed_nanos.div_ceil(slot_nanos).max(1);
    let target_nanos = slots.saturating_mul(slot_nanos);
    let secs = (target_nanos / 1_000_000_000).min(u64::MAX as u128) as u64;
    let subsec = (target_nanos % 1_000_000_000) as u32;
    started_at
        .checked_add(Duration::new(secs, subsec))
        .or(Some(earliest))
}

/// Hold a shielded MCP relay response until `started_at + min_ms` (rounding overruns up
/// to the next slot boundary, and optionally snapping to `origin + k * tick_ms`) so
/// success and error paths take equal time.
pub fn equalize_shielded_mcp_response(started_at: Instant, min_ms: u64, tick_ms: u64) {
    let origin = mcp_timing_origin();
    let finished_at = Instant::now();
    let Some(deadline) =
        shielded_mcp_deadline_for_completion(origin, started_at, finished_at, min_ms, tick_ms)
    else {
        return;
    };
    loop {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let rem = deadline.saturating_duration_since(now);
        if rem > Duration::from_millis(2) {
            thread::sleep(rem - Duration::from_millis(1));
        } else if rem > Duration::from_micros(500) {
            thread::sleep(Duration::from_micros(250));
        } else {
            thread::yield_now();
        }
    }
}

/// Configuration for the local `mastercoin-mcp` stdio server.
#[derive(Debug, Clone)]
pub struct McpConfig {
    pub network: String,
    pub allow_mainnet: bool,
    pub rpc_addr: SocketAddr,
    pub rpc_wallet: Option<String>,
    pub rpc_user: Option<String>,
    pub rpc_pass: Option<String>,
    pub proxy_api_key: Option<String>,
    pub shielded_addr: SocketAddr,
    pub shielded_token_hex: Option<String>,
    /// Minimum response duration (ms) for `shielded_get_wallet` relay calls (0 = disabled).
    pub shielded_pad_ms: u64,
    /// Minimum response duration (ms) for `shielded_sync_pool` relay calls (0 = disabled).
    pub shielded_sync_pad_ms: u64,
    /// Minimum response duration (ms) for confirmed `shielded_send_private` relay calls (0 = disabled).
    pub shielded_send_pad_ms: u64,
    /// Optional fixed-tick release grid (ms) for shielded MCP relay calls (0 = fixed-minimum only).
    pub shielded_tick_ms: u64,
    pub sponsor_addr: SocketAddr,
    pub wot_store: Option<PathBuf>,
    pub socks5_proxy: Option<SocketAddr>,
    pub wot_mirrors: Vec<String>,
    pub approval_audit_log: Option<PathBuf>,
    pub actor_id: String,
    pub actor_roles: Vec<String>,
}

impl Default for McpConfig {
    fn default() -> Self {
        Self {
            network: "signet".to_string(),
            allow_mainnet: false,
            rpc_addr: "127.0.0.1:38332".parse().unwrap(),
            rpc_wallet: None,
            rpc_user: None,
            rpc_pass: None,
            proxy_api_key: None,
            shielded_addr: "127.0.0.1:18710".parse().unwrap(),
            shielded_token_hex: None,
            shielded_pad_ms: DEFAULT_MCP_SHIELDED_PAD_MS,
            shielded_sync_pad_ms: DEFAULT_MCP_SHIELDED_SYNC_PAD_MS,
            shielded_send_pad_ms: DEFAULT_MCP_SHIELDED_SEND_PAD_MS,
            shielded_tick_ms: 0,
            sponsor_addr: "127.0.0.1:8090".parse().unwrap(),
            wot_store: None,
            socks5_proxy: None,
            wot_mirrors: Vec::new(),
            approval_audit_log: None,
            actor_id: DEFAULT_ACTOR_ID.to_string(),
            actor_roles: vec![DEFAULT_ACTOR_ROLE.to_string()],
        }
    }
}

impl McpConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.network.trim().is_empty() {
            return Err("--network must not be empty".to_string());
        }
        validate_actor_principal(&self.actor_id, &self.actor_roles)?;
        if let Some(ref log_path) = self.approval_audit_log {
            if log_path.as_os_str().is_empty() {
                return Err("--approval-audit-log path cannot be empty".to_string());
            }
        }
        if !is_loopback(&self.rpc_addr) {
            return Err(format!("refusing non-loopback --rpc-addr {}", self.rpc_addr));
        }
        if !is_loopback(&self.shielded_addr) {
            return Err(format!(
                "refusing non-loopback --shielded-addr {}",
                self.shielded_addr
            ));
        }
        if !is_loopback(&self.sponsor_addr) {
            return Err(format!(
                "refusing non-loopback --sponsor-addr {}",
                self.sponsor_addr
            ));
        }
        if let Some(proxy) = self.socks5_proxy {
            if !is_loopback(&proxy) {
                return Err(format!("refusing non-loopback --socks5 {}", proxy));
            }
        }
        if self.wot_mirrors.len() > MAX_TRACKED_MIRRORS {
            return Err(format!(
                "--wot-mirrors count {} exceeds {} cap",
                self.wot_mirrors.len(),
                MAX_TRACKED_MIRRORS
            ));
        }
        for m in &self.wot_mirrors {
            WotMirrorClient::new(m, self.socks5_proxy)
                .map_err(|e| format!("invalid --wot-mirrors entry '{}': {}", m, e))?;
        }
        Ok(())
    }

    fn rpc_basic_auth(&self) -> Option<String> {
        match (&self.rpc_user, &self.rpc_pass) {
            (Some(u), Some(p)) => Some(base64_encode(format!("{}:{}", u, p).as_bytes())),
            _ => None,
        }
    }
}

/// Audits a parsed QSB grind bundle JSON object to guarantee zero secret preimages/keys
/// leave the local machine (matching `contrib/mastercoin/qsb/qsb_cloud_gpu.py`).
pub fn audit_qsb_public_bundle(bundle: &Json) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();
    let Some(map) = bundle.as_object() else {
        return Err(vec!["bundle must be a JSON object".to_string()]);
    };

    if let Some(cp) = map.get("contains_preimages") {
        if cp.as_bool() != Some(false) {
            errors.push("REFUSED: bundle marks contains_preimages != false".to_string());
        }
    }

    fn walk(val: &Json, prefix: &str, errors: &mut Vec<String>) {
        match val {
            Json::Object(m) => {
                for (k, v) in m {
                    let full = if prefix.is_empty() {
                        k.clone()
                    } else {
                        format!("{}.{}", prefix, k)
                    };
                    let leaf_lower = k.to_ascii_lowercase();
                    if !ALLOWED_PUBLIC_PREIMAGE_KEYS.contains(&leaf_lower.as_str()) {
                        let lower = full.to_ascii_lowercase();
                        for bad in FORBIDDEN_SECRET_SUBSTRINGS {
                            if lower.contains(bad) {
                                errors.push(format!(
                                    "REFUSED: forbidden secret-like field '{}' detected",
                                    full
                                ));
                            }
                        }
                    }
                    walk(v, &full, errors);
                }
            }
            Json::Array(arr) => {
                for (i, v) in arr.iter().enumerate() {
                    walk(v, &format!("{}[{}]", prefix, i), errors);
                }
            }
            _ => {}
        }
    }

    walk(bundle, "", &mut errors);

    for req in REQUIRED_QSB_FIELDS {
        match map.get(*req) {
            None | Some(Json::Null) => {
                errors.push(format!("missing required public field '{}'", req));
            }
            Some(Json::Str(s)) if s.is_empty() => {
                errors.push(format!("missing required public field '{}'", req));
            }
            _ => {}
        }
    }

    match map.get("funding_txid").and_then(Json::as_str) {
        Some(txid) if txid.len() == 64 && txid.chars().all(|c| c.is_ascii_hexdigit()) => {}
        _ => errors.push("funding_txid must be a 64-character hex string".to_string()),
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// Processes a single JSON-RPC 2.0 MCP message line.
/// Returns `Ok(None)` for JSON-RPC notifications (no response should be emitted).
pub fn handle_mcp_line(line: &str, cfg: &McpConfig) -> Option<String> {
    let req = match parse_json(line) {
        Ok(v) => v,
        Err(e) => {
            return Some(rpc_error(Json::Null, -32700, &format!("Parse error: {}", e)));
        }
    };

    let id = req.get("id").cloned();
    let method = match req.get("method").and_then(Json::as_str) {
        Some(m) => m,
        None => {
            return id.map(|i| rpc_error(i, -32600, "Invalid Request: missing method"));
        }
    };

    // Notifications have no `id` and expect no reply.
    let Some(req_id) = id else {
        return None;
    };

    let params = req.get("params").cloned().unwrap_or(Json::Null);

    let resp = match method {
        "initialize" => rpc_result(
            req_id,
            obj(vec![
                ("protocolVersion", Json::Str(MCP_PROTOCOL_VERSION.to_string())),
                ("capabilities", obj(vec![("tools", obj(vec![]))])),
                (
                    "serverInfo",
                    obj(vec![
                        ("name", Json::Str("mastercoin-mcp".to_string())),
                        ("version", Json::Str("0.1.0".to_string())),
                    ]),
                ),
            ]),
        ),
        "ping" => rpc_result(req_id, obj(vec![])),
        "tools/list" => rpc_result(req_id, obj(vec![("tools", Json::Array(tool_definitions()))])),
        "tools/call" => {
            let tool_name = params.get("name").and_then(Json::as_str).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or_else(|| obj(vec![]));
            let (is_error, text) = dispatch_tool(tool_name, &args, cfg);
            rpc_result(
                req_id,
                obj(vec![
                    (
                        "content",
                        Json::Array(vec![obj(vec![
                            ("type", Json::Str("text".to_string())),
                            ("text", Json::Str(text)),
                        ])]),
                    ),
                    ("isError", Json::Bool(is_error)),
                ]),
            )
        }
        other => rpc_error(req_id, -32601, &format!("Method not found: {}", other)),
    };

    Some(resp)
}

fn rpc_result(id: Json, result: Json) -> String {
    obj(vec![
        ("jsonrpc", Json::Str("2.0".to_string())),
        ("id", id),
        ("result", result),
    ])
    .to_json_string()
}

fn rpc_error(id: Json, code: i64, message: &str) -> String {
    obj(vec![
        ("jsonrpc", Json::Str("2.0".to_string())),
        ("id", id),
        (
            "error",
            obj(vec![
                ("code", Json::Number(code as f64)),
                ("message", Json::Str(message.to_string())),
            ]),
        ),
    ])
    .to_json_string()
}

fn schema_obj(props: Vec<(&str, Json)>, required: Vec<&str>) -> Json {
    let mut entries = vec![
        ("type", Json::Str("object".to_string())),
        ("properties", obj(props)),
    ];
    if !required.is_empty() {
        entries.push((
            "required",
            Json::Array(required.into_iter().map(|s| Json::Str(s.to_string())).collect()),
        ));
    }
    obj(entries)
}

fn prop_str(desc: &str) -> Json {
    obj(vec![
        ("type", Json::Str("string".to_string())),
        ("description", Json::Str(desc.to_string())),
    ])
}

fn prop_num(desc: &str) -> Json {
    obj(vec![
        ("type", Json::Str("number".to_string())),
        ("description", Json::Str(desc.to_string())),
    ])
}

fn prop_bool(desc: &str) -> Json {
    obj(vec![
        ("type", Json::Str("boolean".to_string())),
        ("description", Json::Str(desc.to_string())),
    ])
}

fn tool_def(name: &str, description: &str, input_schema: Json) -> Json {
    obj(vec![
        ("name", Json::Str(name.to_string())),
        ("description", Json::Str(description.to_string())),
        ("inputSchema", input_schema),
    ])
}

fn tool_definitions() -> Vec<Json> {
    vec![
        tool_def(
            "mastercoin_status",
            "Check reachability of local loopback omnicored/proxy, mastercoin-shielded-wallet, and mastercoin-sponsor daemons, plus active network and Signet faucet URLs.",
            schema_obj(vec![], vec![]),
        ),
        tool_def(
            "signet_get_faucet_address",
            "Generate a standard Signet BTC receiving address (tb1q...) from the local wallet for requesting free Signet sBTC from a public faucet.",
            schema_obj(vec![("label", prop_str("Optional wallet address label"))], vec![]),
        ),
        tool_def(
            "signet_get_balance",
            "Query local wallet BTC balance, UTXO count (checks if >= 2 UTXOs are ready for QSB funding + helper input), and omni_getinfo.",
            schema_obj(vec![], vec![]),
        ),
        tool_def(
            "qsb_pool_status",
            "Inspect the Quantum-Safe Bitcoin (QSB) pre-generation pool (ready outputs, target size, worker status).",
            schema_obj(vec![], vec![]),
        ),
        tool_def(
            "qsb_create_address",
            "Generate a new Quantum-Safe Bitcoin (QSB) address (qst1... on signet, qs1... on mainnet) from the pre-generation pool.",
            schema_obj(vec![("config", prop_str("QSB config name (default: Config_A)"))], vec![]),
        ),
        tool_def(
            "qsb_fund_address",
            "Fund a QSB address (qst1...) from the local wallet. Returns a safe DRY-RUN preview unless confirm=true. Refuses mainnet unless --allow-mainnet is set.",
            schema_obj(
                vec![
                    ("qsb_id", prop_str("Target QSB address (qst1... / qsrt1...)")),
                    ("amount_btc", prop_num("Amount in BTC (e.g. 0.001; must be >= 0.00035 and <= 0.1 safety cap)")),
                    ("confirm", prop_bool("Set true to actually broadcast the funding transaction; false/omitted returns a dry-run preview")),
                ],
                vec!["qsb_id", "amount_btc"],
            ),
        ),
        tool_def(
            "qsb_export_grind_bundle",
            "Export a public-only QSB Config A GPU grind bundle via exportqsbgrind, audit it for zero secret keys/preimages, and return Cloud/Local GPU instructions.",
            schema_obj(
                vec![
                    ("txid", prop_str("64-hex txid of the funded QSB UTXO")),
                    ("vout", prop_num("Output index (vout) of the funded QSB UTXO")),
                    ("destination", prop_str("Destination address (classical or pending qst1... QSB address)")),
                    ("fee_sat", prop_num("Fee in satoshis (default: 31000)")),
                    ("provider", prop_str("Preferred GPU provider: morpheus | runpod | colab | local_gpu")),
                ],
                vec!["txid", "vout", "destination"],
            ),
        ),
        tool_def(
            "qsb_audit_bundle",
            "Audit any pasted QSB grind_bundle.json to confirm zero secret keys or HORS preimages are present before uploading to a cloud GPU.",
            schema_obj(
                vec![("bundle_json", prop_str("Raw JSON text of grind_bundle.json"))],
                vec!["bundle_json"],
            ),
        ),
        tool_def(
            "qsb_resume_checkpoint",
            "Inspect a grind_checkpoint.json after a Colab disconnect or PC shutdown: reports completed stages, whether Round 1 & Round 2 can run in parallel, next non-overlapping range, and final local assemble command once all 3 stages are solved.",
            schema_obj(
                vec![
                    ("checkpoint_json", prop_str("Raw JSON text of grind_checkpoint.json")),
                    ("range_size", prop_num("Optional next non-overlapping search chunk size (default: 1000000000)")),
                ],
                vec!["checkpoint_json"],
            ),
        ),
        tool_def(
            "shielded_get_wallet",
            "Fetch your local Hybrid Post-Quantum (ML-KEM-768 + X25519) shielded receiving address and shielded asset balances (Bearer token stays server-side).",
            schema_obj(vec![], vec![]),
        ),
        tool_def(
            "shielded_sync_pool",
            "Sync incoming encrypted notes from the shielded pool into your local mastercoin-shielded-wallet daemon.",
            schema_obj(vec![], vec![]),
        ),
        tool_def(
            "shielded_send_private",
            "Send a private, post-quantum encrypted Mastercoin transfer (0 vB on L1, ML-KEM-768 + 64-bit Bulletproofs). Returns DRY-RUN preview unless confirm=true. Refuses mainnet unless --allow-mainnet is set.",
            schema_obj(
                vec![
                    ("spend_pk", prop_str("Recipient 33-byte compressed spend_pk hex")),
                    ("x25519_pk", prop_str("Recipient 32-byte x25519_pk hex")),
                    ("mlkem768_ek", prop_str("Recipient ML-KEM-768 encapsulation key hex")),
                    ("asset_id", prop_num("Omni/Mastercoin property ID (e.g. 1 = OMNI)")),
                    ("amount", prop_num("Amount in base units (u64, e.g. 100000000 = 1.0 divisible)")),
                    ("memo", prop_str("Optional encrypted private memo")),
                    ("confirm", prop_bool("Set true to actually prove & submit; false/omitted returns a dry-run preview")),
                ],
                vec!["spend_pk", "x25519_pk", "mlkem768_ek", "asset_id", "amount"],
            ),
        ),
        tool_def(
            "estimate_security_and_cost",
            "Compute a plain-English Security & Cost Receipt comparing privacy, quantum safety, L1 vBytes/fees, and GPU grind cost for any send rail.",
            schema_obj(
                vec![
                    ("mode", prop_str("Send rail: shielded_pq | qsb_l1 | gasless_l1 | public_l1")),
                    ("fee_rate_sat_vb", prop_num("L1 fee rate in sat/vB (default: 5)")),
                    ("require_quantum_safe", prop_bool("Block classical ECDSA rails if true")),
                ],
                vec!["mode"],
            ),
        ),
        tool_def(
            "commerce_sponsor_status",
            "Query the local mastercoin-sponsor relay status, live indexer tip height & state hash, gasless UTXO pool, and the relay operator's opt-in MSC (#1) bond.",
            schema_obj(vec![], vec![]),
        ),
        tool_def(
            "commerce_verify_operator_bond",
            "Verify an arbitrator, sponsor, or operator's live opt-in on-chain MSC (#1) bond and recommended max trade capacity via mastercoin-sponsor (0 MSC operators remain fully operational; Omni consensus does not slash bonds).",
            schema_obj(
                vec![
                    ("address", prop_str("Operator Bitcoin address (P2PKH, P2SH, Bech32, or Bech32m)")),
                    ("capacity_bps", prop_num("Recommended max single-trade ratio in basis points (0..=10000, default: 2500 = 25%)")),
                ],
                vec!["address"],
            ),
        ),
        tool_def(
            "commerce_get_balance",
            "Query confirmed on-chain Omni token balance for any Bitcoin address and property ID via the local mastercoin-sponsor relay & indexer.",
            schema_obj(
                vec![
                    ("address", prop_str("Bitcoin address to inspect")),
                    ("property_id", prop_num("Omni property ID (1..=4294967295, default: 1 = MSC/OMNI)")),
                ],
                vec!["address"],
            ),
        ),
        tool_def(
            "omni_get_peg_status",
            "Query live consensus-pegged currency reserve ratio, bond collateral, oracle median, and epoch settlement status (omni_getpegstatus).",
            schema_obj(
                vec![("property_id", prop_num("Pegged currency Omni property ID (1..=4294967295)"))],
                vec!["property_id"],
            ),
        ),
        tool_def(
            "omni_get_active_markets",
            "List live MetaDEx markets with open trading activity via omni_getactivemarkets (read-only).",
            schema_obj(vec![], vec![]),
        ),
        tool_def(
            "omni_get_orderbook",
            "Query the MetaDEx orderbook for a property ID, optionally against a desired property ID, via omni_getorderbook (read-only).",
            schema_obj(
                vec![
                    ("property_id", prop_num("Omni property ID offered (1..=4294967295)")),
                    ("property_id_desired", prop_num("Optional desired Omni property ID (1..=4294967295)")),
                ],
                vec!["property_id"],
            ),
        ),
        tool_def(
            "omni_get_nfts",
            "Query confirmed non-fungible tokens (NFTs) owned by a Bitcoin address via omni_getnonfungibletokens.",
            schema_obj(
                vec![
                    ("address", prop_str("Bitcoin address to inspect")),
                    ("property_id", prop_num("Optional NFT collection property ID filter (1..=4294967295)")),
                ],
                vec!["address"],
            ),
        ),
        tool_def(
            "omni_list_proposals",
            "List indexed Tier 1 DAC snapshot voting proposals (MCVT v1) and their live/final tallies via omni_listproposals (read-only).",
            schema_obj(
                vec![(
                    "property_id",
                    prop_num("Optional Omni property ID filter (1..=4294967295)"),
                )],
                vec![],
            ),
        ),
        tool_def(
            "omni_get_proposal",
            "Query a single Tier 1 DAC voting proposal's metadata, snapshot eligible supply, quorum/threshold verdict, and per-option tallies via omni_getproposal (read-only).",
            schema_obj(
                vec![(
                    "proposal_id",
                    prop_str("64-character hex txid of the MCVT PROPOSAL_CREATE transaction"),
                )],
                vec!["proposal_id"],
            ),
        ),
        tool_def(
            "commerce_wot_summary",
            "Read-only summary of the local Private Web-of-Trust (WOT) store configured via --wot-store (trusted seeds, verified cards, attestations, blinded trade proofs, and anonymous reviews).",
            schema_obj(vec![], vec![]),
        ),
        tool_def(
            "commerce_wot_verify_passport",
            "Cryptographically verify a pasted signed WOT artifact or portable mastercoin-wot-bundle-v1 Passport Bundle in memory (read-only, zero secret keys, zero disk writes).",
            schema_obj(
                vec![("bundle_json", prop_str("Raw JSON string of a signed WOT artifact or mastercoin-wot-bundle-v1 Passport Bundle"))],
                vec!["bundle_json"],
            ),
        ),
        tool_def(
            "commerce_wot_evaluate",
            "Evaluate a private seller, arbiter, pool operator, or sponsor relay pubkey against the local --wot-store (read-only), optionally incorporating a pasted Passport Bundle and/or live operator-configured --wot-mirrors revocation sync.",
            schema_obj(
                vec![
                    ("pubkey", prop_str("33-byte compressed secp256k1 pubkey (66 hex chars)")),
                    ("role", prop_str("Role: seller | arbiter | pool_operator | sponsor_relay")),
                    ("passport_bundle_json", prop_str("Optional self-carried mastercoin-wot-bundle-v1 Passport Bundle or signed artifact JSON to evaluate ephemerally in memory")),
                    ("sync_mirrors", prop_bool("If true, also pull incremental verified revocations/reviews from operator-configured --wot-mirrors (RFC 7686 .onion via --socks5; never modifies disk)")),
                    ("min_mirrors", prop_num("Optional minimum healthy mirror quorum when sync_mirrors=true (default: 1)")),
                ],
                vec!["pubkey", "role"],
            ),
        ),
    ]
}

fn dispatch_tool(name: &str, args: &Json, cfg: &McpConfig) -> (bool, String) {
    match name {
        "mastercoin_status" => tool_status(cfg),
        "signet_get_faucet_address" => tool_signet_get_faucet_address(args, cfg),
        "signet_get_balance" => tool_signet_get_balance(cfg),
        "qsb_pool_status" => tool_qsb_pool_status(cfg),
        "qsb_create_address" => tool_qsb_create_address(args, cfg),
        "qsb_fund_address" => tool_qsb_fund_address(args, cfg),
        "qsb_export_grind_bundle" => tool_qsb_export_grind_bundle(args, cfg),
        "qsb_audit_bundle" => tool_qsb_audit_bundle(args),
        "qsb_resume_checkpoint" => tool_qsb_resume_checkpoint(args),
        "shielded_get_wallet" => tool_shielded_get_wallet(cfg),
        "shielded_sync_pool" => tool_shielded_sync_pool(cfg),
        "shielded_send_private" => tool_shielded_send_private(args, cfg),
        "estimate_security_and_cost" => tool_estimate(args),
        "commerce_sponsor_status" => tool_commerce_sponsor_status(cfg),
        "commerce_verify_operator_bond" => tool_commerce_verify_operator_bond(args, cfg),
        "commerce_get_balance" => tool_commerce_get_balance(args, cfg),
        "omni_get_peg_status" => tool_omni_get_peg_status(args, cfg),
        "omni_get_active_markets" => tool_omni_get_active_markets(cfg),
        "omni_get_orderbook" => tool_omni_get_orderbook(args, cfg),
        "omni_get_nfts" => tool_omni_get_nfts(args, cfg),
        "omni_list_proposals" => tool_omni_list_proposals(args, cfg),
        "omni_get_proposal" => tool_omni_get_proposal(args, cfg),
        "commerce_wot_summary" => tool_commerce_wot_summary(cfg),
        "commerce_wot_verify_passport" => tool_commerce_wot_verify_passport(args),
        "commerce_wot_evaluate" => tool_commerce_wot_evaluate(args, cfg),
        other => (true, format!("Unknown MCP tool '{}'", other)),
    }
}

fn tool_status(cfg: &McpConfig) -> (bool, String) {
    let out = obj(vec![
        ("ok", Json::Bool(true)),
        ("network", Json::Str(cfg.network.clone())),
        ("allow_mainnet", Json::Bool(cfg.allow_mainnet)),
        (
            "services",
            obj(vec![
                (
                    "omnicored_rpc",
                    obj(vec![
                        ("addr", Json::Str(cfg.rpc_addr.to_string())),
                        ("reachable", Json::Bool(tcp_reachable(cfg.rpc_addr))),
                        ("wallet", Json::Str(cfg.rpc_wallet.clone().unwrap_or_default())),
                    ]),
                ),
                (
                    "shielded_wallet",
                    obj(vec![
                        ("addr", Json::Str(cfg.shielded_addr.to_string())),
                        ("reachable", Json::Bool(tcp_reachable(cfg.shielded_addr))),
                        ("token_configured", Json::Bool(cfg.shielded_token_hex.is_some())),
                    ]),
                ),
                (
                    "sponsor_relay",
                    obj(vec![
                        ("addr", Json::Str(cfg.sponsor_addr.to_string())),
                        ("reachable", Json::Bool(tcp_reachable(cfg.sponsor_addr))),
                    ]),
                ),
            ]),
        ),
        (
            "signet_faucets",
            Json::Array(vec![
                Json::Str("https://signetfaucet.com/".to_string()),
                Json::Str("https://alt.signetfaucet.com/".to_string()),
                Json::Str("https://signet.bc-2.jp/".to_string()),
            ]),
        ),
        ("qsb_colab_url", Json::Str(COLAB_NOTEBOOK_URL.to_string())),
    ]);
    (false, out.to_json_string())
}

fn rpc_call(cfg: &McpConfig, method: &str, params_json: &str) -> Result<String, String> {
    let basic = cfg.rpc_basic_auth();
    call_omnicore_rpc(
        cfg.rpc_addr,
        cfg.rpc_wallet.as_deref(),
        basic.as_deref(),
        cfg.proxy_api_key.as_deref(),
        method,
        params_json,
    )
}

fn tool_signet_get_faucet_address(args: &Json, cfg: &McpConfig) -> (bool, String) {
    let label = args.get("label").and_then(Json::as_str).unwrap_or("signet-faucet");
    let params = Json::Array(vec![Json::Str(label.to_string())]).to_json_string();
    match rpc_call(cfg, "getnewaddress", &params) {
        Ok(raw) => (
            false,
            obj(vec![
                ("rpc_response", Json::Str(raw)),
                (
                    "next_step",
                    Json::Str(
                        "Paste this tb1q... address into https://signetfaucet.com/ or https://alt.signetfaucet.com/ (request >= 0.002 sBTC across 2 UTXOs so you have a QSB funding UTXO + helper UTXO)."
                            .to_string(),
                    ),
                ),
            ])
            .to_json_string(),
        ),
        Err(e) => (true, format!("getnewaddress failed: {}", e)),
    }
}

fn tool_signet_get_balance(cfg: &McpConfig) -> (bool, String) {
    let bal = rpc_call(cfg, "getbalance", "[]");
    let unspent = rpc_call(cfg, "listunspent", "[]");
    let info = rpc_call(cfg, "omni_getinfo", "[]");
    match (bal, unspent, info) {
        (Ok(b), Ok(u), Ok(i)) => (
            false,
            obj(vec![
                ("getbalance", Json::Str(b)),
                ("listunspent", Json::Str(u)),
                ("omni_getinfo", Json::Str(i)),
            ])
            .to_json_string(),
        ),
        (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => {
            (true, format!("balance query failed: {}", e))
        }
    }
}

fn tool_qsb_pool_status(cfg: &McpConfig) -> (bool, String) {
    match rpc_call(cfg, "qsbpoolstatus", "[]") {
        Ok(raw) => (false, raw),
        Err(e) => (true, format!("qsbpoolstatus failed: {}", e)),
    }
}

fn tool_qsb_create_address(args: &Json, cfg: &McpConfig) -> (bool, String) {
    let config = args.get("config").and_then(Json::as_str).unwrap_or("Config_A");
    let params = Json::Array(vec![Json::Str(config.to_string())]).to_json_string();
    match rpc_call(cfg, "createqsbaddress", &params) {
        Ok(raw) => (false, raw),
        Err(e) => (true, format!("createqsbaddress failed: {}", e)),
    }
}

fn tool_qsb_fund_address(args: &Json, cfg: &McpConfig) -> (bool, String) {
    if let Err(err) = enforce_pre_key_mutating_scope("qsb_fund_address", cfg) {
        return match err {
            PreKeyFenceError::InvalidPrincipal(msg) => (true, msg),
            PreKeyFenceError::NetworkScopeRefused(msg) => {
                let _ = record_approval_decision(
                    cfg,
                    "qsb_fund_address",
                    args,
                    false,
                    "scope_refused: mainnet disabled without --allow-mainnet",
                );
                (true, msg)
            }
        };
    }
    let (_scrubbed, had_secret_keys) = scrub_arguments_for_audit(args);
    if had_secret_keys {
        let _ = record_approval_decision(
            cfg,
            "qsb_fund_address",
            args,
            false,
            "refused: forbidden secret-like argument key scrubbed",
        );
        return (
            true,
            "REFUSED: forbidden secret-like field in tool arguments.".to_string(),
        );
    }
    let Some(qsb_id) = args.get("qsb_id").and_then(Json::as_str) else {
        let _ = record_approval_decision(
            cfg,
            "qsb_fund_address",
            args,
            false,
            "invalid_arguments: missing qsb_id",
        );
        return (true, "missing required argument 'qsb_id'".to_string());
    };
    if qsb_id.trim().to_ascii_lowercase().starts_with("qs1")
        && !cfg.network.trim().eq_ignore_ascii_case("mainnet")
    {
        let _ = record_approval_decision(
            cfg,
            "qsb_fund_address",
            args,
            false,
            "scope_refused: mainnet qs1 target on non-mainnet config",
        );
        return (
            true,
            "REFUSED: mainnet QSB address (qs1...) does not match active non-mainnet --network scope."
                .to_string(),
        );
    }
    let Some(amount) = args.get("amount_btc").and_then(Json::as_f64) else {
        let _ = record_approval_decision(
            cfg,
            "qsb_fund_address",
            args,
            false,
            "invalid_arguments: missing amount_btc",
        );
        return (true, "missing required argument 'amount_btc'".to_string());
    };
    if !amount.is_finite() || amount < 0.00035 || amount > 0.1 {
        let _ = record_approval_decision(
            cfg,
            "qsb_fund_address",
            args,
            false,
            "invalid_arguments: amount_btc out of safety bounds",
        );
        return (
            true,
            "REFUSED: amount_btc must be between 0.00035 BTC (above ~29,826 sat QSB dust) and 0.1 BTC safety cap."
                .to_string(),
        );
    }
    let confirm = args.get("confirm").and_then(Json::as_bool).unwrap_or(false);
    if !confirm {
        if let Err(e) =
            record_approval_decision(cfg, "qsb_fund_address", args, false, "dry_run_unconfirmed")
        {
            return (true, format!("REFUSED: approval audit log error: {}", e));
        }
        return (
            false,
            obj(vec![
                ("dry_run", Json::Bool(true)),
                ("network", Json::Str(cfg.network.clone())),
                ("qsb_id", Json::Str(qsb_id.to_string())),
                ("amount_btc", Json::Number(amount)),
                (
                    "message",
                    Json::Str(
                        "DRY-RUN ONLY. Ask the user to confirm this QSB funding transaction, then re-call with confirm=true. Note: omnicored must be started with -acceptnonstdtxn=1 on Signet."
                            .to_string(),
                    ),
                ),
            ])
            .to_json_string(),
        );
    }

    if let Err(e) = record_approval_decision(cfg, "qsb_fund_address", args, true, "confirmed") {
        return (true, format!("REFUSED: approval audit log error: {}", e));
    }

    let params = Json::Array(vec![Json::Str(qsb_id.to_string()), Json::Number(amount)]).to_json_string();
    match rpc_call(cfg, "fundqsbaddress", &params) {
        Ok(raw) => (false, raw),
        Err(e) => (true, format!("fundqsbaddress failed: {}", e)),
    }
}

fn tool_qsb_export_grind_bundle(args: &Json, cfg: &McpConfig) -> (bool, String) {
    let Some(txid) = args.get("txid").and_then(Json::as_str) else {
        return (true, "missing required argument 'txid'".to_string());
    };
    if txid.len() != 64 || !txid.chars().all(|c| c.is_ascii_hexdigit()) {
        return (true, "txid must be a 64-character hex string".to_string());
    }
    let Some(vout) = args.get("vout").and_then(Json::as_u64) else {
        return (true, "missing required argument 'vout'".to_string());
    };
    let Some(dest) = args.get("destination").and_then(Json::as_str) else {
        return (true, "missing required argument 'destination'".to_string());
    };
    let fee_sat = args.get("fee_sat").and_then(Json::as_u64).unwrap_or(31_000);
    let provider = args.get("provider").and_then(Json::as_str).unwrap_or("runpod");

    let params = obj(vec![
        ("txid", Json::Str(txid.to_string())),
        ("vout", Json::Number(vout as f64)),
        ("destination", Json::Str(dest.to_string())),
        ("fee_sat", Json::Number(fee_sat as f64)),
    ])
    .to_json_string();

    let raw = match rpc_call(cfg, "exportqsbgrind", &params) {
        Ok(r) => r,
        Err(e) => return (true, format!("exportqsbgrind failed: {}", e)),
    };
    let parsed = match parse_json(&raw) {
        Ok(v) => v,
        Err(e) => return (true, format!("invalid JSON from exportqsbgrind: {}", e)),
    };
    let bundle = parsed.get("result").unwrap_or(&parsed);
    if let Err(errs) = audit_qsb_public_bundle(bundle) {
        return (
            true,
            format!("SECURITY STOP — bundle failed zero-secret audit: {}", errs.join("; ")),
        );
    }

    (
        false,
        obj(vec![
            ("safe_public_only", Json::Bool(true)),
            ("provider", Json::Str(provider.to_string())),
            ("colab_url", Json::Str(COLAB_NOTEBOOK_URL.to_string())),
            ("bundle", bundle.clone()),
            (
                "next_step",
                Json::Str(
                    "Save bundle to grind_bundle.json and run `python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py export-paste --bundle grind_bundle.json --provider <colab|runpod|morpheus>`. Zero secret HORS preimages are in this bundle."
                        .to_string(),
                ),
            ),
        ])
        .to_json_string(),
    )
}

fn tool_qsb_audit_bundle(args: &Json) -> (bool, String) {
    let Some(raw) = args.get("bundle_json").and_then(Json::as_str) else {
        return (true, "missing required argument 'bundle_json'".to_string());
    };
    let parsed = match parse_json(raw) {
        Ok(v) => v,
        Err(e) => return (true, format!("invalid JSON: {}", e)),
    };
    match audit_qsb_public_bundle(&parsed) {
        Ok(()) => (
            false,
            obj(vec![
                ("ok", Json::Bool(true)),
                ("safe_public_only", Json::Bool(true)),
                (
                    "summary",
                    Json::Str(
                        "AUDIT PASS: zero private keys or HORS preimages detected; safe to send to a local or cloud GPU."
                            .to_string(),
                    ),
                ),
            ])
            .to_json_string(),
        ),
        Err(errs) => (true, format!("AUDIT FAIL: {}", errs.join("; "))),
    }
}

fn tool_qsb_resume_checkpoint(args: &Json) -> (bool, String) {
    let Some(raw) = args.get("checkpoint_json").and_then(Json::as_str) else {
        return (true, "missing required argument 'checkpoint_json'".to_string());
    };
    let range_size = args
        .get("range_size")
        .and_then(Json::as_u64)
        .unwrap_or(1_000_000_000)
        .max(1);

    let ckpt = match parse_json(raw) {
        Ok(v) => v,
        Err(e) => return (true, format!("invalid checkpoint JSON: {}", e)),
    };
    if ckpt.get("schema").and_then(Json::as_str) != Some("qsb-grind-checkpoint-v1") {
        return (
            true,
            "invalid checkpoint schema (expected 'qsb-grind-checkpoint-v1')".to_string(),
        );
    }

    let stage_status = |key: &str| -> String {
        ckpt.get(key)
            .and_then(|s| s.get("status"))
            .and_then(Json::as_str)
            .unwrap_or("pending")
            .to_string()
    };
    let next_start = |key: &str| -> u64 {
        let mut mx = 0u64;
        if let Some(Json::Array(arr)) = ckpt.get(key).and_then(|s| s.get("ranges_claimed")) {
            for item in arr {
                if let Some(end) = item.get("end").and_then(Json::as_u64) {
                    if end > mx {
                        mx = end;
                    }
                }
            }
        }
        mx
    };

    let s1 = stage_status("stage1_pinning");
    let s2 = stage_status("stage2_round1");
    let s3 = stage_status("stage3_round2");
    let s1_done = s1 == "solved";
    let s2_done = s2 == "solved";
    let s3_done = s3 == "solved";

    let mut next_stages = Vec::new();
    let mut suggested_stage = "";
    if !s1_done {
        next_stages.push(Json::Str("pinning".to_string()));
        suggested_stage = "stage1_pinning";
    } else {
        if !s2_done {
            next_stages.push(Json::Str("round1".to_string()));
            if suggested_stage.is_empty() {
                suggested_stage = "stage2_round1";
            }
        }
        if !s3_done {
            next_stages.push(Json::Str("round2".to_string()));
            if suggested_stage.is_empty() {
                suggested_stage = "stage3_round2";
            }
        }
    }

    let ready = s1_done && s2_done && s3_done;
    let parallel_ok = s1_done && !s2_done && !s3_done;
    let next_range_start = if suggested_stage.is_empty() {
        0
    } else {
        next_start(suggested_stage)
    };

    let assemble_cmd = if ready {
        let Some(seq) = ckpt
            .get("stage1_pinning")
            .and_then(|s| s.get("sequence"))
            .and_then(Json::as_u64)
            .filter(|&v| v <= u32::MAX as u64)
        else {
            return (
                true,
                "invalid checkpoint: solved stage1_pinning requires u32 'sequence'".to_string(),
            );
        };
        let Some(lt) = ckpt
            .get("stage1_pinning")
            .and_then(|s| s.get("locktime"))
            .and_then(Json::as_u64)
            .filter(|&v| v <= u32::MAX as u64)
        else {
            return (
                true,
                "invalid checkpoint: solved stage1_pinning requires u32 'locktime'".to_string(),
            );
        };
        let parse_hors_indices = |stage_key: &str| -> Result<Vec<u64>, String> {
            let Some(Json::Array(arr)) = ckpt.get(stage_key).and_then(|s| s.get("indices")) else {
                return Err(format!("invalid checkpoint: solved {} missing 'indices' array", stage_key));
            };
            if arr.len() != 9 {
                return Err(format!("invalid checkpoint: {} must have exactly 9 HORS indices", stage_key));
            }
            let mut out = Vec::with_capacity(9);
            for v in arr {
                let Some(idx) = v.as_u64() else {
                    return Err(format!("invalid checkpoint: {} contains non-integer HORS index", stage_key));
                };
                if idx >= 150 {
                    return Err(format!("invalid checkpoint: {} HORS index {} out of [0, 149]", stage_key, idx));
                }
                if out.contains(&idx) {
                    return Err(format!("invalid checkpoint: {} contains duplicate HORS index {}", stage_key, idx));
                }
                out.push(idx);
            }
            Ok(out)
        };
        let r1_vec = match parse_hors_indices("stage2_round1") {
            Ok(v) => v,
            Err(e) => return (true, e),
        };
        let r2_vec = match parse_hors_indices("stage3_round2") {
            Ok(v) => v,
            Err(e) => return (true, e),
        };
        let fmt_indices = |v: &[u64]| -> String {
            let parts: Vec<String> = v.iter().map(|x| x.to_string()).collect();
            format!("[{}]", parts.join(","))
        };
        format!(
            "python3 contrib/mastercoin/qsb/qsb_signet_grind.py assemble --bundle grind_bundle.json --sequence {} --locktime {} --round1-indices '{}' --round2-indices '{}' --test-accept",
            seq,
            lt,
            fmt_indices(&r1_vec),
            fmt_indices(&r2_vec)
        )
    } else {
        String::new()
    };

    let out = obj(vec![
        ("ok", Json::Bool(true)),
        ("stage1_pinning", Json::Str(s1)),
        ("stage2_round1", Json::Str(s2)),
        ("stage3_round2", Json::Str(s3)),
        ("ready_to_assemble", Json::Bool(ready)),
        ("can_run_round1_round2_in_parallel", Json::Bool(parallel_ok)),
        ("next_stages", Json::Array(next_stages)),
        ("next_non_overlapping_start", Json::Number(next_range_start as f64)),
        (
            "next_non_overlapping_end",
            Json::Number(next_range_start.saturating_add(range_size) as f64),
        ),
        ("assemble_cmd", Json::Str(assemble_cmd)),
        ("colab_url", Json::Str(COLAB_NOTEBOOK_URL.to_string())),
    ]);
    (false, out.to_json_string())
}

fn shielded_call(
    cfg: &McpConfig,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<(u16, String), String> {
    let Some(ref tok) = cfg.shielded_token_hex else {
        return Err(
            "shielded wallet token not configured (start mastercoin-mcp with --shielded-token <64hex>)"
                .to_string(),
        );
    };
    let auth = format!("Bearer {}", tok);
    http_request(cfg.shielded_addr, method, path, &[("Authorization", auth.as_str())], body)
}

fn tool_shielded_get_wallet(cfg: &McpConfig) -> (bool, String) {
    let started_at = Instant::now();
    let addr = shielded_call(cfg, "GET", "/wallet/address", None);
    let bal = shielded_call(cfg, "GET", "/wallet/balance", None);
    let out = match (addr, bal) {
        (Ok((_, a)), Ok((_, b))) => (
            false,
            obj(vec![
                ("address_json", Json::Str(a)),
                ("balance_json", Json::Str(b)),
            ])
            .to_json_string(),
        ),
        (Err(e), _) | (_, Err(e)) => (true, format!("shielded wallet error: {}", e)),
    };
    equalize_shielded_mcp_response(started_at, cfg.shielded_pad_ms, cfg.shielded_tick_ms);
    out
}

fn tool_shielded_sync_pool(cfg: &McpConfig) -> (bool, String) {
    let started_at = Instant::now();
    let out = match shielded_call(cfg, "POST", "/wallet/sync", Some("{}")) {
        Ok((st, body)) if st < 400 => (false, body),
        Ok((st, body)) => (true, format!("HTTP {}: {}", st, body)),
        Err(e) => (true, format!("shielded sync error: {}", e)),
    };
    equalize_shielded_mcp_response(started_at, cfg.shielded_sync_pad_ms, cfg.shielded_tick_ms);
    out
}

fn tool_shielded_send_private(args: &Json, cfg: &McpConfig) -> (bool, String) {
    if let Err(err) = enforce_pre_key_mutating_scope("shielded_send_private", cfg) {
        return match err {
            PreKeyFenceError::InvalidPrincipal(msg) => (true, msg),
            PreKeyFenceError::NetworkScopeRefused(msg) => {
                let _ = record_approval_decision(
                    cfg,
                    "shielded_send_private",
                    args,
                    false,
                    "scope_refused: mainnet disabled without --allow-mainnet",
                );
                (true, msg)
            }
        };
    }
    let (_scrubbed, had_secret_keys) = scrub_arguments_for_audit(args);
    if had_secret_keys {
        let _ = record_approval_decision(
            cfg,
            "shielded_send_private",
            args,
            false,
            "refused: forbidden secret-like argument key scrubbed",
        );
        return (
            true,
            "REFUSED: forbidden secret-like field in tool arguments.".to_string(),
        );
    }
    let Some(spend_pk) = args.get("spend_pk").and_then(Json::as_str) else {
        let _ = record_approval_decision(
            cfg,
            "shielded_send_private",
            args,
            false,
            "invalid_arguments: missing spend_pk",
        );
        return (true, "missing required argument 'spend_pk'".to_string());
    };
    let Some(x25519_pk) = args.get("x25519_pk").and_then(Json::as_str) else {
        let _ = record_approval_decision(
            cfg,
            "shielded_send_private",
            args,
            false,
            "invalid_arguments: missing x25519_pk",
        );
        return (true, "missing required argument 'x25519_pk'".to_string());
    };
    let Some(mlkem768_ek) = args.get("mlkem768_ek").and_then(Json::as_str) else {
        let _ = record_approval_decision(
            cfg,
            "shielded_send_private",
            args,
            false,
            "invalid_arguments: missing mlkem768_ek",
        );
        return (true, "missing required argument 'mlkem768_ek'".to_string());
    };
    let Some(asset_id) = args.get("asset_id").and_then(Json::as_u64) else {
        let _ = record_approval_decision(
            cfg,
            "shielded_send_private",
            args,
            false,
            "invalid_arguments: missing asset_id",
        );
        return (true, "missing required argument 'asset_id'".to_string());
    };
    let Some(amount) = args.get("amount").and_then(Json::as_u64) else {
        let _ = record_approval_decision(
            cfg,
            "shielded_send_private",
            args,
            false,
            "invalid_arguments: missing amount",
        );
        return (true, "missing required argument 'amount'".to_string());
    };
    if amount == 0 {
        let _ = record_approval_decision(
            cfg,
            "shielded_send_private",
            args,
            false,
            "invalid_arguments: amount must be > 0",
        );
        return (true, "amount must be > 0".to_string());
    }
    let memo = args.get("memo").and_then(Json::as_str).unwrap_or("");
    let confirm = args.get("confirm").and_then(Json::as_bool).unwrap_or(false);

    if !confirm {
        if let Err(e) = record_approval_decision(
            cfg,
            "shielded_send_private",
            args,
            false,
            "dry_run_unconfirmed",
        ) {
            return (true, format!("REFUSED: approval audit log error: {}", e));
        }
        return (
            false,
            obj(vec![
                ("dry_run", Json::Bool(true)),
                ("rail", Json::Str("shielded_pq (ML-KEM-768 + 64-bit Bulletproofs, 0 vB L1)".to_string())),
                ("asset_id", Json::Number(asset_id as f64)),
                ("amount_base_units", Json::Number(amount as f64)),
                ("recipient_spend_pk", Json::Str(spend_pk.to_string())),
                ("memo", Json::Str(memo.to_string())),
                (
                    "message",
                    Json::Str(
                        "DRY-RUN ONLY. Ask the user to confirm recipient, asset, and amount, then re-call with confirm=true."
                            .to_string(),
                    ),
                ),
            ])
            .to_json_string(),
        );
    }

    if let Err(e) = record_approval_decision(cfg, "shielded_send_private", args, true, "confirmed")
    {
        return (true, format!("REFUSED: approval audit log error: {}", e));
    }

    let started_at = Instant::now();
    let payload = obj(vec![
        ("spend_pk", Json::Str(spend_pk.to_string())),
        ("x25519_pk", Json::Str(x25519_pk.to_string())),
        ("mlkem768_ek", Json::Str(mlkem768_ek.to_string())),
        ("asset_id", Json::Number(asset_id as f64)),
        ("amount", Json::Number(amount as f64)),
        ("memo", Json::Str(memo.to_string())),
    ])
    .to_json_string();

    let out = match shielded_call(cfg, "POST", "/wallet/send", Some(&payload)) {
        Ok((st, body)) if st < 400 => (false, body),
        Ok((st, body)) => (true, format!("HTTP {}: {}", st, body)),
        Err(e) => (true, format!("shielded send error: {}", e)),
    };
    equalize_shielded_mcp_response(started_at, cfg.shielded_send_pad_ms, cfg.shielded_tick_ms);
    out
}

fn tool_estimate(args: &Json) -> (bool, String) {
    let mode = args.get("mode").and_then(Json::as_str).unwrap_or("shielded_pq");
    let fee_rate = args
        .get("fee_rate_sat_vb")
        .and_then(Json::as_u64)
        .unwrap_or(5)
        .clamp(1, 5000);
    let require_pq = args
        .get("require_quantum_safe")
        .and_then(Json::as_bool)
        .unwrap_or(false);

    let (privacy, quantum_safe, quantum_label, vbytes, user_fee, dust, gpu_est) = match mode {
        "shielded_pq" => (
            "PRIVATE (sender, receiver, amount, asset, memo hidden)",
            true,
            "POST-QUANTUM ENCRYPTED (ML-KEM-768 + X25519, 0 GPU needed)",
            0u64,
            0u64,
            0u64,
            "$0.00 (CPU < 1s)",
        ),
        "qsb_l1" => (
            "PUBLIC ON BITCOIN L1 (Signet/Testnet; NEVER_ACTIVATED on mainnet)",
            true,
            "QUANTUM-SAFE L1 SPEND (QSB Config A HORS)",
            2650u64,
            2650u64.saturating_mul(fee_rate),
            29_826u64,
            "~3x2^44.2 hashes: ~$50-$100 8x4090 burst (~2-4h) or $0 local RTX 4060 (~1-3d)",
        ),
        "gasless_l1" => (
            "PUBLIC ON BITCOIN L1 (sponsored by mastercoin-sponsor)",
            false,
            "CLASSICAL ECDSA (not quantum-safe)",
            245u64,
            0u64,
            0u64,
            "$0.00",
        ),
        "public_l1" => (
            "PUBLIC ON BITCOIN L1 (transparent)",
            false,
            "CLASSICAL ECDSA (not quantum-safe)",
            197u64,
            197u64.saturating_mul(fee_rate),
            1_638u64,
            "$0.00",
        ),
        other => return (true, format!("unsupported mode '{}'", other)),
    };

    let blocked = require_pq && !quantum_safe;
    (
        false,
        obj(vec![
            ("mode", Json::Str(mode.to_string())),
            ("privacy", Json::Str(privacy.to_string())),
            ("quantum_safe", Json::Bool(quantum_safe)),
            ("quantum_label", Json::Str(quantum_label.to_string())),
            ("blocked_by_quantum_guard", Json::Bool(blocked)),
            ("vbytes_est", Json::Number(vbytes as f64)),
            ("user_miner_fee_sats", Json::Number(user_fee as f64)),
            ("dust_sats", Json::Number(dust as f64)),
            ("gpu_grind_estimate", Json::Str(gpu_est.to_string())),
        ])
        .to_json_string(),
    )
}

fn validate_bitcoin_address_param(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 100 {
        return Err("address must be 1..=100 ASCII alphanumeric characters".to_string());
    }
    if !trimmed.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err("address contains invalid characters (expected Base58Check/Bech32/Bech32m)".to_string());
    }
    Ok(trimmed.to_string())
}

fn parse_strict_u32(val: &Json, min: u32, max: u32, field: &str) -> Result<u32, String> {
    match val {
        Json::Number(n)
            if n.is_finite()
                && n.fract() == 0.0
                && *n >= (min as f64)
                && *n <= (max as f64) =>
        {
            Ok(*n as u32)
        }
        _ => Err(format!("{} must be an integer in {}..={}", field, min, max)),
    }
}

fn sponsor_get(cfg: &McpConfig, path: &str) -> (bool, String) {
    match http_request(cfg.sponsor_addr, "GET", path, &[], None) {
        Ok((status, body)) if (200..=299).contains(&status) => (false, body),
        Ok((status, body)) => (true, format!("sponsor HTTP {}: {}", status, body)),
        Err(e) => (true, format!("sponsor request failed: {}", e)),
    }
}

fn tool_commerce_sponsor_status(cfg: &McpConfig) -> (bool, String) {
    sponsor_get(cfg, "/api/v1/status")
}

fn tool_commerce_verify_operator_bond(args: &Json, cfg: &McpConfig) -> (bool, String) {
    let Some(raw_addr) = args.get("address").and_then(Json::as_str) else {
        return (true, "missing required parameter 'address'".to_string());
    };
    let addr = match validate_bitcoin_address_param(raw_addr) {
        Ok(a) => a,
        Err(e) => return (true, e),
    };
    let capacity_bps = match args.get("capacity_bps") {
        None | Some(Json::Null) => 2500u32,
        Some(v) => match parse_strict_u32(v, 0, 10_000, "capacity_bps") {
            Ok(n) => n,
            Err(e) => return (true, e),
        },
    };
    let path = format!(
        "/api/v1/operator/bond?address={}&capacity_bps={}",
        addr, capacity_bps
    );
    sponsor_get(cfg, &path)
}

fn tool_commerce_get_balance(args: &Json, cfg: &McpConfig) -> (bool, String) {
    let Some(raw_addr) = args.get("address").and_then(Json::as_str) else {
        return (true, "missing required parameter 'address'".to_string());
    };
    let addr = match validate_bitcoin_address_param(raw_addr) {
        Ok(a) => a,
        Err(e) => return (true, e),
    };
    let property_id = match args.get("property_id") {
        None | Some(Json::Null) => 1u32,
        Some(v) => match parse_strict_u32(v, 1, u32::MAX, "property_id") {
            Ok(n) => n,
            Err(e) => return (true, e),
        },
    };
    let path = format!("/api/v1/balance?address={}&property={}", addr, property_id);
    sponsor_get(cfg, &path)
}

fn tool_omni_get_peg_status(args: &Json, cfg: &McpConfig) -> (bool, String) {
    let Some(v) = args.get("property_id") else {
        return (true, "missing required parameter 'property_id'".to_string());
    };
    let property_id = match parse_strict_u32(v, 1, u32::MAX, "property_id") {
        Ok(n) => n,
        Err(e) => return (true, e),
    };
    let params = Json::Array(vec![Json::Number(property_id as f64)]).to_json_string();
    match rpc_call(cfg, "omni_getpegstatus", &params) {
        Ok(raw) => (false, raw),
        Err(e) => (true, format!("omni_getpegstatus failed: {}", e)),
    }
}

fn tool_omni_get_active_markets(cfg: &McpConfig) -> (bool, String) {
    match rpc_call(cfg, "omni_getactivemarkets", "[]") {
        Ok(raw) => (false, raw),
        Err(e) => (true, format!("omni_getactivemarkets failed: {}", e)),
    }
}

fn tool_omni_get_orderbook(args: &Json, cfg: &McpConfig) -> (bool, String) {
    let Some(v) = args.get("property_id") else {
        return (true, "missing required parameter 'property_id'".to_string());
    };
    let property_id = match parse_strict_u32(v, 1, u32::MAX, "property_id") {
        Ok(n) => n,
        Err(e) => return (true, e),
    };
    let mut param_items = vec![Json::Number(property_id as f64)];
    if let Some(v) = args.get("property_id_desired") {
        if !matches!(v, Json::Null) {
            let desired = match parse_strict_u32(v, 1, u32::MAX, "property_id_desired") {
                Ok(n) => n,
                Err(e) => return (true, e),
            };
            param_items.push(Json::Number(desired as f64));
        }
    }
    let params = Json::Array(param_items).to_json_string();
    match rpc_call(cfg, "omni_getorderbook", &params) {
        Ok(raw) => (false, raw),
        Err(e) => (true, format!("omni_getorderbook failed: {}", e)),
    }
}

fn tool_omni_get_nfts(args: &Json, cfg: &McpConfig) -> (bool, String) {
    let Some(raw_addr) = args.get("address").and_then(Json::as_str) else {
        return (true, "missing required parameter 'address'".to_string());
    };
    let addr = match validate_bitcoin_address_param(raw_addr) {
        Ok(a) => a,
        Err(e) => return (true, e),
    };
    let mut param_items = vec![Json::Str(addr)];
    if let Some(v) = args.get("property_id") {
        if !matches!(v, Json::Null) {
            let property_id = match parse_strict_u32(v, 1, u32::MAX, "property_id") {
                Ok(n) => n,
                Err(e) => return (true, e),
            };
            param_items.push(Json::Number(property_id as f64));
        }
    }
    let params = Json::Array(param_items).to_json_string();
    match rpc_call(cfg, "omni_getnonfungibletokens", &params) {
        Ok(raw) => (false, raw),
        Err(e) => (true, format!("omni_getnonfungibletokens failed: {}", e)),
    }
}

fn tool_omni_list_proposals(args: &Json, cfg: &McpConfig) -> (bool, String) {
    let mut param_items = Vec::new();
    if let Some(v) = args.get("property_id") {
        if !matches!(v, Json::Null) {
            let property_id = match parse_strict_u32(v, 1, u32::MAX, "property_id") {
                Ok(n) => n,
                Err(e) => return (true, e),
            };
            param_items.push(Json::Number(property_id as f64));
        }
    }
    let params = Json::Array(param_items).to_json_string();
    match rpc_call(cfg, "omni_listproposals", &params) {
        Ok(raw) => (false, raw),
        Err(e) => (true, format!("omni_listproposals failed: {}", e)),
    }
}

fn tool_omni_get_proposal(args: &Json, cfg: &McpConfig) -> (bool, String) {
    let Some(raw_id) = args.get("proposal_id").and_then(Json::as_str) else {
        return (true, "missing required parameter 'proposal_id'".to_string());
    };
    let trimmed = raw_id.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return (
            true,
            "proposal_id must be a 64-character hex txid (no 0x prefix)".to_string(),
        );
    }
    let normalized = trimmed.to_ascii_lowercase();
    let params = Json::Array(vec![Json::Str(normalized)]).to_json_string();
    match rpc_call(cfg, "omni_getproposal", &params) {
        Ok(raw) => (false, raw),
        Err(e) => (true, format!("omni_getproposal failed: {}", e)),
    }
}

fn parse_pubkey_33_strict(raw: &str) -> Result<[u8; 33], String> {
    let t = raw.trim();
    if t.len() != 66 || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("pubkey must be a 33-byte compressed secp256k1 key (66 hex chars)".to_string());
    }
    let decoded = hex::decode(t).map_err(|_| "invalid hex for pubkey".to_string())?;
    decoded
        .try_into()
        .map_err(|_| "pubkey decoded length mismatch".to_string())
}

fn load_cfg_wot_graph(cfg: &McpConfig) -> Result<WotGraph, String> {
    match cfg.wot_store.as_ref() {
        Some(path) => load_or_new_wot_graph(path),
        None => Ok(WotGraph::new()),
    }
}

fn tool_commerce_wot_summary(cfg: &McpConfig) -> (bool, String) {
    let graph = match load_cfg_wot_graph(cfg) {
        Ok(g) => g,
        Err(e) => return (true, format!("load WOT store failed: {}", e)),
    };
    let mut unique_mirrors = std::collections::BTreeSet::new();
    for m in &cfg.wot_mirrors {
        if let Ok(c) = WotMirrorClient::new(m, cfg.socks5_proxy) {
            unique_mirrors.insert(c.canonical_key());
        } else {
            unique_mirrors.insert(m.trim().to_ascii_lowercase());
        }
    }
    let out = obj(vec![
        ("ok", Json::Bool(true)),
        ("read_only", Json::Bool(true)),
        ("store_configured", Json::Bool(cfg.wot_store.is_some())),
        (
            "wot_mirrors_configured",
            Json::Number(unique_mirrors.len() as f64),
        ),
        ("socks5_configured", Json::Bool(cfg.socks5_proxy.is_some())),
        (
            "trusted_seeds",
            Json::Number(graph.trusted_seeds().len() as f64),
        ),
        ("cards", Json::Number(graph.cards().len() as f64)),
        (
            "attestations",
            Json::Number(graph.attestations().len() as f64),
        ),
        ("receipts", Json::Number(graph.receipts().len() as f64)),
        ("reviews", Json::Number(graph.reviews().len() as f64)),
    ]);
    (false, out.to_json_string())
}

fn tool_commerce_wot_verify_passport(args: &Json) -> (bool, String) {
    let Some(bundle_json) = args.get("bundle_json").and_then(Json::as_str) else {
        return (
            true,
            "missing required string parameter 'bundle_json'".to_string(),
        );
    };
    if bundle_json.len() > MAX_BUNDLE_BYTES {
        return (
            true,
            format!("bundle_json exceeds {} byte cap", MAX_BUNDLE_BYTES),
        );
    }
    let mut graph = WotGraph::new();
    let report = match ingest_bundle_or_artifact_json(&mut graph, bundle_json) {
        Ok(r) => r,
        Err(e) => return (true, format!("passport verification failed: {}", e)),
    };
    let errs: Vec<Json> = report
        .errors
        .iter()
        .take(16)
        .map(|e| Json::Str(e.clone()))
        .collect();
    let out = obj(vec![
        ("ok", Json::Bool(true)),
        ("read_only", Json::Bool(true)),
        ("accepted", Json::Number(report.accepted as f64)),
        ("rejected", Json::Number(report.rejected as f64)),
        ("errors", Json::Array(errs)),
        ("cards", Json::Number(graph.cards().len() as f64)),
        (
            "attestations",
            Json::Number(graph.attestations().len() as f64),
        ),
        ("receipts", Json::Number(graph.receipts().len() as f64)),
        ("reviews", Json::Number(graph.reviews().len() as f64)),
    ]);
    (false, out.to_json_string())
}

fn tool_commerce_wot_evaluate(args: &Json, cfg: &McpConfig) -> (bool, String) {
    let Some(raw_pk) = args.get("pubkey").and_then(Json::as_str) else {
        return (true, "missing required string parameter 'pubkey'".to_string());
    };
    let pubkey = match parse_pubkey_33_strict(raw_pk) {
        Ok(pk) => pk,
        Err(e) => return (true, e),
    };
    let Some(raw_role) = args.get("role").and_then(Json::as_str) else {
        return (true, "missing required string parameter 'role'".to_string());
    };
    let role = match WotRole::parse(raw_role) {
        Ok(r) => r,
        Err(e) => return (true, e),
    };

    let passport_opt: Option<&str> = match args.get("passport_bundle_json") {
        None | Some(Json::Null) => None,
        Some(Json::Str(s)) => {
            if s.len() > MAX_BUNDLE_BYTES {
                return (
                    true,
                    format!("passport_bundle_json exceeds {} byte cap", MAX_BUNDLE_BYTES),
                );
            }
            if s.trim().is_empty() {
                None
            } else {
                Some(s.as_str())
            }
        }
        Some(_) => {
            return (
                true,
                "optional parameter 'passport_bundle_json' must be a string".to_string(),
            );
        }
    };

    let sync_mirrors = match args.get("sync_mirrors") {
        None | Some(Json::Null) => false,
        Some(Json::Bool(b)) => *b,
        Some(_) => {
            return (
                true,
                "optional parameter 'sync_mirrors' must be a boolean".to_string(),
            );
        }
    };

    let min_mirrors = match args.get("min_mirrors") {
        None | Some(Json::Null) => 1usize,
        Some(v) => {
            if !sync_mirrors {
                return (
                    true,
                    "parameter 'min_mirrors' requires 'sync_mirrors': true".to_string(),
                );
            }
            match parse_strict_u32(v, 1, MAX_TRACKED_MIRRORS as u32, "min_mirrors") {
                Ok(n) => n as usize,
                Err(e) => return (true, e),
            }
        }
    };

    let mut graph = match load_cfg_wot_graph(cfg) {
        Ok(g) => g,
        Err(e) => return (true, format!("load WOT store failed: {}", e)),
    };

    let mut fields = vec![("ok", Json::Bool(true)), ("read_only", Json::Bool(true))];

    if let Some(bundle) = passport_opt {
        let rep = match ingest_bundle_or_artifact_json(&mut graph, bundle) {
            Ok(r) => r,
            Err(e) => return (true, format!("passport_bundle_json failed: {}", e)),
        };
        fields.push((
            "passport_ingest",
            obj(vec![
                ("accepted", Json::Number(rep.accepted as f64)),
                ("rejected", Json::Number(rep.rejected as f64)),
            ]),
        ));
    }

    if sync_mirrors {
        if cfg.wot_mirrors.is_empty() {
            return (
                true,
                "sync_mirrors=true requested but no --wot-mirrors configured on mastercoin-mcp"
                    .to_string(),
            );
        }
        let mut ephemeral_cursors = MirrorCursorBook::new();
        let mrep = match sync_mirrors_into_graph(
            &cfg.wot_mirrors,
            cfg.socks5_proxy,
            &mut graph,
            &mut ephemeral_cursors,
            min_mirrors,
        ) {
            Ok(r) => r,
            Err(e) => return (true, format!("mirror sync failed: {}", e)),
        };
        fields.push((
            "mirror_sync",
            obj(vec![
                (
                    "mirrors_queried",
                    Json::Number(mrep.mirrors_queried as f64),
                ),
                (
                    "healthy_mirrors",
                    Json::Number(mrep.healthy_mirrors as f64),
                ),
                (
                    "rollback_alerts",
                    Json::Number(mrep.rollback_alerts as f64),
                ),
                ("total_fetched", Json::Number(mrep.total_fetched as f64)),
                ("total_accepted", Json::Number(mrep.total_accepted as f64)),
                ("total_rejected", Json::Number(mrep.total_rejected as f64)),
            ]),
        ));
    }

    let eval = match graph.evaluate(pubkey, role) {
        Ok(ev) => ev,
        Err(e) => return (true, format!("WOT evaluation failed: {}", e)),
    };
    let eval_json = match parse_json(&eval.to_json()) {
        Ok(j) => j,
        Err(_) => Json::Str(eval.to_json()),
    };
    fields.push(("evaluation", eval_json));
    (false, obj(fields).to_json_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn mcp_initialize_and_tools_list() {
        let cfg = McpConfig::default();
        let init_resp = handle_mcp_line(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
            &cfg,
        )
        .unwrap();
        assert!(init_resp.contains("mastercoin-mcp"));
        assert!(init_resp.contains(MCP_PROTOCOL_VERSION));

        // Notification produces no output
        assert!(handle_mcp_line(
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            &cfg
        )
        .is_none());

        let list_resp = handle_mcp_line(
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            &cfg,
        )
        .unwrap();
        assert!(list_resp.contains("qsb_export_grind_bundle"));
        assert!(list_resp.contains("shielded_send_private"));
        assert!(list_resp.contains("signet_get_faucet_address"));
    }

    #[test]
    fn rejects_non_loopback_config() {
        let mut cfg = McpConfig::default();
        assert!(cfg.validate().is_ok());
        cfg.rpc_addr = "0.0.0.0:38332".parse().unwrap();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn qsb_audit_allows_exportqsbgrind_public_fields_and_blocks_secrets() {
        let txid = "a".repeat(64);
        let ok_bundle = parse_json(&format!(
            r#"{{"funding_txid":"{}","funding_vout":0,"dest_address":"qst1dest","pin_sig":"3006","sig_r1":"3006","sig_r2":"3006","txin0_preimage_hex":"0102","contains_preimages":false}}"#,
            txid
        ))
        .unwrap();
        assert!(audit_qsb_public_bundle(&ok_bundle).is_ok());

        let bad_flag = parse_json(&format!(
            r#"{{"funding_txid":"{}","funding_vout":0,"dest_address":"qst1dest","pin_sig":"3006","sig_r1":"3006","sig_r2":"3006","contains_preimages":true}}"#,
            txid
        ))
        .unwrap();
        assert!(audit_qsb_public_bundle(&bad_flag).is_err());

        let bad_secret = parse_json(&format!(
            r#"{{"funding_txid":"{}","funding_vout":0,"dest_address":"qst1dest","pin_sig":"3006","sig_r1":"3006","sig_r2":"3006","hors_preimage":"deadbeef"}}"#,
            txid
        ))
        .unwrap();
        assert!(audit_qsb_public_bundle(&bad_secret).is_err());
    }

    #[test]
    fn spending_tools_enforce_dry_run_and_mainnet_guard() {
        let mut cfg = McpConfig::default();
        // Dry-run by default when confirm is omitted
        let dry = handle_mcp_line(
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"qsb_fund_address","arguments":{"qsb_id":"qst1abc","amount_btc":0.001}}}"#,
            &cfg,
        )
        .unwrap();
        assert!(dry.contains("dry_run"));
        assert!(dry.contains("\"isError\":false"));

        // Shielded send dry-run by default on signet
        let sh_dry = handle_mcp_line(
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"shielded_send_private","arguments":{"spend_pk":"02aa","x25519_pk":"bb","mlkem768_ek":"cc","asset_id":1,"amount":100000000}}}"#,
            &cfg,
        )
        .unwrap();
        assert!(sh_dry.contains("dry_run"));
        assert!(sh_dry.contains("\"isError\":false"));

        // Mainnet refused without --allow-mainnet across BOTH mutating tools
        cfg.network = "mainnet".to_string();
        let main_err = handle_mcp_line(
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"qsb_fund_address","arguments":{"qsb_id":"qs1abc","amount_btc":0.001,"confirm":true}}}"#,
            &cfg,
        )
        .unwrap();
        assert!(main_err.contains("REFUSED"));
        assert!(main_err.contains("\"isError\":true"));

        let sh_main_err = handle_mcp_line(
            r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"shielded_send_private","arguments":{"spend_pk":"02aa","x25519_pk":"bb","mlkem768_ek":"cc","asset_id":1,"amount":100000000,"confirm":true}}}"#,
            &cfg,
        )
        .unwrap();
        assert!(sh_main_err.contains("REFUSED"));
        assert!(sh_main_err.contains("\"isError\":true"));
    }

    #[test]
    fn mcp_calls_mock_loopback_daemons_with_server_side_auth() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            for _ in 0..2 {
                if let Ok((mut s, _)) = listener.accept() {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let ok = req.contains("Authorization: Bearer tok123");
                    let body = if ok {
                        r#"{"ok":true,"new_notes":1}"#
                    } else {
                        r#"{"error":"unauthorized"}"#
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes());
                }
            }
        });

        let mut cfg = McpConfig::default();
        cfg.shielded_addr = addr;
        cfg.shielded_token_hex = Some("tok123".to_string());

        let resp = handle_mcp_line(
            r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"shielded_sync_pool","arguments":{}}}"#,
            &cfg,
        )
        .unwrap();
        assert!(resp.contains("new_notes"));
        assert!(!resp.contains("tok123"));
    }

    #[test]
    fn qsb_resume_checkpoint_reports_parallel_stages_and_final_assemble_cmd() {
        let cfg = McpConfig::default();

        // After Stage 1 (Pinning) solved, Round 1 & Round 2 can run in parallel
        let partial_ckpt = r#"{"schema":"qsb-grind-checkpoint-v1","stage1_pinning":{"status":"solved","sequence":123,"locktime":456,"ranges_claimed":[{"start":0,"end":1000}]},"stage2_round1":{"status":"pending","indices":null,"ranges_claimed":[{"start":0,"end":500}]},"stage3_round2":{"status":"pending","indices":null,"ranges_claimed":[]}}"#;
        let req1 = obj(vec![
            ("jsonrpc", Json::Str("2.0".to_string())),
            ("id", Json::Number(10.0)),
            ("method", Json::Str("tools/call".to_string())),
            (
                "params",
                obj(vec![
                    ("name", Json::Str("qsb_resume_checkpoint".to_string())),
                    (
                        "arguments",
                        obj(vec![
                            ("checkpoint_json", Json::Str(partial_ckpt.to_string())),
                            ("range_size", Json::Number(250.0)),
                        ]),
                    ),
                ]),
            ),
        ])
        .to_json_string();
        let resp1 = handle_mcp_line(&req1, &cfg).unwrap();
        assert!(resp1.contains("can_run_round1_round2_in_parallel\\\":true"));
        assert!(resp1.contains("next_non_overlapping_start\\\":500"));
        assert!(resp1.contains("next_non_overlapping_end\\\":750"));

        // When all 3 stages solved, emits exact assemble command
        let done_ckpt = r#"{"schema":"qsb-grind-checkpoint-v1","stage1_pinning":{"status":"solved","sequence":123,"locktime":456},"stage2_round1":{"status":"solved","indices":[0,1,2,3,4,5,6,7,8]},"stage3_round2":{"status":"solved","indices":[10,11,12,13,14,15,16,17,18]}}"#;
        let req2 = obj(vec![
            ("jsonrpc", Json::Str("2.0".to_string())),
            ("id", Json::Number(11.0)),
            ("method", Json::Str("tools/call".to_string())),
            (
                "params",
                obj(vec![
                    ("name", Json::Str("qsb_resume_checkpoint".to_string())),
                    (
                        "arguments",
                        obj(vec![("checkpoint_json", Json::Str(done_ckpt.to_string()))]),
                    ),
                ]),
            ),
        ])
        .to_json_string();
        let resp2 = handle_mcp_line(&req2, &cfg).unwrap();
        assert!(resp2.contains("ready_to_assemble\\\":true"));
        assert!(resp2.contains("qsb_signet_grind.py assemble"));
        assert!(resp2.contains("--sequence 123 --locktime 456"));

        // Reject malformed/untrusted indices (command-injection defense)
        let bad_ckpt = r#"{"schema":"qsb-grind-checkpoint-v1","stage1_pinning":{"status":"solved","sequence":123,"locktime":456},"stage2_round1":{"status":"solved","indices":["'; rm -rf /; '"]},"stage3_round2":{"status":"solved","indices":[10,11,12,13,14,15,16,17,18]}}"#;
        let req3 = obj(vec![
            ("jsonrpc", Json::Str("2.0".to_string())),
            ("id", Json::Number(12.0)),
            ("method", Json::Str("tools/call".to_string())),
            (
                "params",
                obj(vec![
                    ("name", Json::Str("qsb_resume_checkpoint".to_string())),
                    (
                        "arguments",
                        obj(vec![("checkpoint_json", Json::Str(bad_ckpt.to_string()))]),
                    ),
                ]),
            ),
        ])
        .to_json_string();
        let resp3 = handle_mcp_line(&req3, &cfg).unwrap();
        assert!(resp3.contains("\"isError\":true"));
    }

    #[test]
    fn commerce_and_phase3_tools_verify_requests_and_reject_bad_inputs() {
        let sponsor_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let sponsor_addr = sponsor_listener.local_addr().unwrap();
        let sponsor_thread = thread::spawn(move || {
            for _ in 0..4 {
                if let Ok((mut s, _)) = sponsor_listener.accept() {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    let (status_line, body) = if first_line == "GET /api/v1/status HTTP/1.1" {
                        ("HTTP/1.1 200 OK", r#"{"ok":true,"sponsor_msc_bonded":true,"live_block_height":115}"#)
                    } else if first_line
                        == "GET /api/v1/operator/bond?address=1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P&capacity_bps=3000 HTTP/1.1"
                    {
                        ("HTTP/1.1 200 OK", r#"{"ok":true,"bonded":true,"tier":"bonded","available_msc":"10.00000000"}"#)
                    } else if first_line
                        == "GET /api/v1/balance?address=1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P&property=3 HTTP/1.1"
                    {
                        ("HTTP/1.1 200 OK", r#"{"ok":true,"property_id":3,"balance":"5.00000000"}"#)
                    } else {
                        ("HTTP/1.1 503 Service Unavailable", r#"{"error":"upstream offline"}"#)
                    };
                    let resp = format!(
                        "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes());
                }
            }
        });

        let rpc_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let rpc_addr = rpc_listener.local_addr().unwrap();
        let rpc_thread = thread::spawn(move || {
            for _ in 0..6 {
                if let Ok((mut s, _)) = rpc_listener.accept() {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let body = if req.contains(r#""method":"omni_getpegstatus""#)
                        && req.contains(r#""params":[7]"#)
                    {
                        r#"{"result":{"propertyid":7,"bonded":true,"coverage_bps":15000},"error":null,"id":1}"#
                    } else if req.contains(r#""method":"omni_getactivemarkets""#)
                        && req.contains(r#""params":[]"#)
                    {
                        r#"{"result":[{"propertyid":1,"propertyiddesired":2}],"error":null,"id":1}"#
                    } else if req.contains(r#""method":"omni_getorderbook""#)
                        && req.contains(r#""params":[1,2]"#)
                    {
                        r#"{"result":{"bids":[{"amount":"3.00000000"}],"asks":[]},"error":null,"id":1}"#
                    } else if req.contains(r#""method":"omni_getorderbook""#)
                        && req.contains(r#""params":[1]"#)
                    {
                        r#"{"result":{"bids":[{"amount":"3.00000000"}],"asks":[]},"error":null,"id":1}"#
                    } else if req.contains(r#""method":"omni_getnonfungibletokens""#)
                        && req.contains(r#""params":["1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P",42]"#)
                    {
                        r#"{"result":[{"propertyid":42,"index":1}],"error":null,"id":1}"#
                    } else if req.contains(r#""method":"omni_getnonfungibletokens""#)
                        && req.contains(r#""params":["1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P"]"#)
                    {
                        r#"{"result":[{"propertyid":42,"index":1}],"error":null,"id":1}"#
                    } else {
                        r#"{"result":null,"error":{"code":-32602,"message":"unexpected params"},"id":1}"#
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes());
                }
            }
        });

        let mut cfg = McpConfig::default();
        cfg.sponsor_addr = sponsor_addr;
        cfg.rpc_addr = rpc_addr;

        // tools/list advertises all 5 new tools
        let list_resp = handle_mcp_line(
            r#"{"jsonrpc":"2.0","id":20,"method":"tools/list"}"#,
            &cfg,
        )
        .unwrap();
        for name in [
            "commerce_sponsor_status",
            "commerce_verify_operator_bond",
            "commerce_get_balance",
            "omni_get_peg_status",
            "omni_get_nfts",
            "omni_get_active_markets",
            "omni_get_orderbook",
        ] {
            assert!(list_resp.contains(name), "missing tool {name} in tools/list");
        }

        // 1. commerce_sponsor_status
        let r_st = handle_mcp_line(
            r#"{"jsonrpc":"2.0","id":21,"method":"tools/call","params":{"name":"commerce_sponsor_status","arguments":{}}}"#,
            &cfg,
        )
        .unwrap();
        assert!(r_st.contains("\"isError\":false"), "got: {r_st}");
        assert!(r_st.contains("sponsor_msc_bonded"), "got: {r_st}");

        // 2. commerce_verify_operator_bond
        let r_bond = handle_mcp_line(
            r#"{"jsonrpc":"2.0","id":22,"method":"tools/call","params":{"name":"commerce_verify_operator_bond","arguments":{"address":"1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P","capacity_bps":3000}}}"#,
            &cfg,
        )
        .unwrap();
        assert!(r_bond.contains("\"isError\":false"), "got: {r_bond}");
        assert!(r_bond.contains("10.00000000"), "got: {r_bond}");

        // 3. commerce_get_balance (must send &property=3)
        let r_bal = handle_mcp_line(
            r#"{"jsonrpc":"2.0","id":23,"method":"tools/call","params":{"name":"commerce_get_balance","arguments":{"address":"1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P","property_id":3}}}"#,
            &cfg,
        )
        .unwrap();
        assert!(r_bal.contains("\"isError\":false"), "got: {r_bal}");
        assert!(r_bal.contains("5.00000000"), "got: {r_bal}");

        // 4. Non-2xx from sponsor surfaces isError:true
        let r_503 = handle_mcp_line(
            r#"{"jsonrpc":"2.0","id":24,"method":"tools/call","params":{"name":"commerce_get_balance","arguments":{"address":"1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P","property_id":99}}}"#,
            &cfg,
        )
        .unwrap();
        assert!(r_503.contains("\"isError\":true"), "got: {r_503}");
        assert!(r_503.contains("503"), "got: {r_503}");

        // 5. omni_get_peg_status
        let r_peg = handle_mcp_line(
            r#"{"jsonrpc":"2.0","id":25,"method":"tools/call","params":{"name":"omni_get_peg_status","arguments":{"property_id":7}}}"#,
            &cfg,
        )
        .unwrap();
        assert!(r_peg.contains("\"isError\":false"), "got: {r_peg}");
        assert!(r_peg.contains("15000"), "got: {r_peg}");

        // 6. omni_get_nfts (with and without property_id)
        let r_nft1 = handle_mcp_line(
            r#"{"jsonrpc":"2.0","id":26,"method":"tools/call","params":{"name":"omni_get_nfts","arguments":{"address":"1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P"}}}"#,
            &cfg,
        )
        .unwrap();
        assert!(r_nft1.contains("\"isError\":false"), "got: {r_nft1}");
        assert!(r_nft1.contains("42"), "got: {r_nft1}");

        let r_nft2 = handle_mcp_line(
            r#"{"jsonrpc":"2.0","id":27,"method":"tools/call","params":{"name":"omni_get_nfts","arguments":{"address":"1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P","property_id":42}}}"#,
            &cfg,
        )
        .unwrap();
        assert!(r_nft2.contains("\"isError\":false"), "got: {r_nft2}");
        assert!(r_nft2.contains("42"), "got: {r_nft2}");

        // 6b. omni_get_active_markets and omni_get_orderbook
        let r_mkt = handle_mcp_line(
            r#"{"jsonrpc":"2.0","id":28,"method":"tools/call","params":{"name":"omni_get_active_markets","arguments":{}}}"#,
            &cfg,
        )
        .unwrap();
        assert!(r_mkt.contains("\"isError\":false"), "got: {r_mkt}");
        assert!(r_mkt.contains("propertyiddesired"), "got: {r_mkt}");

        let r_book1 = handle_mcp_line(
            r#"{"jsonrpc":"2.0","id":29,"method":"tools/call","params":{"name":"omni_get_orderbook","arguments":{"property_id":1}}}"#,
            &cfg,
        )
        .unwrap();
        assert!(r_book1.contains("\"isError\":false"), "got: {r_book1}");
        assert!(r_book1.contains("3.00000000"), "got: {r_book1}");

        let r_book2 = handle_mcp_line(
            r#"{"jsonrpc":"2.0","id":37,"method":"tools/call","params":{"name":"omni_get_orderbook","arguments":{"property_id":1,"property_id_desired":2}}}"#,
            &cfg,
        )
        .unwrap();
        assert!(r_book2.contains("\"isError\":false"), "got: {r_book2}");
        assert!(r_book2.contains("3.00000000"), "got: {r_book2}");

        // 7. Adversarial input rejections (CRLF/query injection, fractional, out-of-range)
        for bad_call in [
            r#"{"jsonrpc":"2.0","id":30,"method":"tools/call","params":{"name":"commerce_verify_operator_bond","arguments":{"address":"1EXo\r\nInjected: 1"}}}"#,
            r#"{"jsonrpc":"2.0","id":31,"method":"tools/call","params":{"name":"commerce_verify_operator_bond","arguments":{"address":"1EXo&capacity_bps=0"}}}"#,
            r#"{"jsonrpc":"2.0","id":32,"method":"tools/call","params":{"name":"commerce_verify_operator_bond","arguments":{"address":"1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P","capacity_bps":10001}}}"#,
            r#"{"jsonrpc":"2.0","id":33,"method":"tools/call","params":{"name":"commerce_verify_operator_bond","arguments":{"address":"1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P","capacity_bps":12.5}}}"#,
            r#"{"jsonrpc":"2.0","id":34,"method":"tools/call","params":{"name":"commerce_get_balance","arguments":{"address":"1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P","property_id":0}}}"#,
            r#"{"jsonrpc":"2.0","id":35,"method":"tools/call","params":{"name":"omni_get_peg_status","arguments":{"property_id":-1}}}"#,
            r#"{"jsonrpc":"2.0","id":36,"method":"tools/call","params":{"name":"omni_get_nfts","arguments":{"address":"1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P","property_id":1.5}}}"#,
            r#"{"jsonrpc":"2.0","id":38,"method":"tools/call","params":{"name":"omni_get_orderbook","arguments":{"property_id":0}}}"#,
            r#"{"jsonrpc":"2.0","id":39,"method":"tools/call","params":{"name":"omni_get_orderbook","arguments":{"property_id":-1}}}"#,
            r#"{"jsonrpc":"2.0","id":40,"method":"tools/call","params":{"name":"omni_get_orderbook","arguments":{"property_id":1.5}}}"#,
            r#"{"jsonrpc":"2.0","id":41,"method":"tools/call","params":{"name":"omni_get_orderbook","arguments":{"property_id":1,"property_id_desired":0}}}"#,
        ] {
            let resp = handle_mcp_line(bad_call, &cfg).unwrap();
            assert!(resp.contains("\"isError\":true"), "expected error for {bad_call}, got: {resp}");
        }

        let _ = sponsor_thread.join();
        let _ = rpc_thread.join();
    }

    #[test]
    fn mcp_private_wot_tools_verify_evaluate_and_anti_censorship_mirror_sync() {
        use mastercoin_escrow::privacy::fill_os_random;
        use mastercoin_escrow::{
            export_passport_bundle_json, save_wot_graph, AttestationKind, IdentityCard,
            WotArtifact, WotAttestation, WotMirrorServer,
        };
        use mastercoin_tx::crypto::SecretKey;
        use mastercoin_wire::address::Network;
        use mastercoin_wire::hash::sha256;

        fn sk(seed: u8) -> SecretKey {
            let mut b = [0u8; 32];
            b[31] = seed;
            SecretKey::from_bytes(b, Network::Regtest).unwrap()
        }

        // 1. Config validation enforces loopback SOCKS5 and RFC 7686 .onion fail-closed
        let mut bad_cfg = McpConfig::default();
        bad_cfg.socks5_proxy = Some("8.8.8.8:9050".parse().unwrap());
        assert!(bad_cfg.validate().is_err());

        let mut onion_no_socks = McpConfig::default();
        onion_no_socks.wot_mirrors = vec!["revocation.onion:80".to_string()];
        assert!(onion_no_socks.validate().is_err());

        let mut onion_with_socks = McpConfig::default();
        onion_with_socks.socks5_proxy = Some("127.0.0.1:9050".parse().unwrap());
        onion_with_socks.wot_mirrors = vec!["revocation.onion:80".to_string()];
        assert!(onion_with_socks.validate().is_ok());

        // 2. Build local store with trusted seed + seller Passport Bundle
        let seed_sk = sk(41);
        let seller_sk = sk(42);
        let seller_pk_hex = hex::encode(&seller_sk.compressed_pubkey());

        let mut store_graph = WotGraph::new();
        store_graph
            .add_trusted_seed(seed_sk.compressed_pubkey(), 100)
            .unwrap();

        let mut rnd = [0u8; 6];
        fill_os_random(&mut rnd).unwrap();
        let store_path =
            std::env::temp_dir().join(format!("mc_mcp_wot_{}.json", hex::encode(&rnd)));
        save_wot_graph(&store_path, &store_graph).unwrap();
        let store_before = std::fs::read(&store_path).unwrap();

        let mut bundle_graph = WotGraph::new();
        let card = IdentityCard::create_signed(
            &seller_sk,
            WotRole::Seller,
            "MCP Private Merchant".to_string(),
            Some("mcpmerchant.onion:80".to_string()),
            None,
            0,
            None,
            1_750_000_000,
        )
        .unwrap();
        let vouch = WotAttestation::create_signed(
            &seed_sk,
            seller_sk.compressed_pubkey(),
            WotRole::Seller,
            AttestationKind::Vouch { weight: 100 },
            1_750_000_010,
            [0u8; 32],
        )
        .unwrap();
        bundle_graph.ingest_card(card).unwrap();
        bundle_graph.ingest_attestation(vouch).unwrap();
        let passport_json =
            export_passport_bundle_json(&bundle_graph, &seller_sk.compressed_pubkey(), WotRole::Seller);

        // 3. Spin up 2 loopback mirrors: m1 censors revocation, m2 holds seed's emergency revocation
        let m1 = WotMirrorServer::bind_in_memory("127.0.0.1:0".parse().unwrap()).unwrap();
        let m2 = WotMirrorServer::bind_in_memory("127.0.0.1:0".parse().unwrap()).unwrap();
        let revoke = WotArtifact::Attestation(
            WotAttestation::create_signed(
                &seed_sk,
                seller_sk.compressed_pubkey(),
                WotRole::Seller,
                AttestationKind::Revoke {
                    reason_hash: sha256(b"mcp-revoked"),
                },
                1_750_000_100,
                [0u8; 32],
            )
            .unwrap(),
        );
        WotMirrorClient::new(&m2.local_addr().to_string(), None)
            .unwrap()
            .submit_artifact(&revoke)
            .unwrap();

        let mut cfg = McpConfig::default();
        cfg.wot_store = Some(store_path.clone());
        cfg.wot_mirrors = vec![m1.local_addr().to_string(), m2.local_addr().to_string()];
        cfg.validate().unwrap();

        // 4. tools/list advertises all 3 WOT tools
        let list_resp = handle_mcp_line(
            r#"{"jsonrpc":"2.0","id":40,"method":"tools/list"}"#,
            &cfg,
        )
        .unwrap();
        for tool in [
            "commerce_wot_summary",
            "commerce_wot_verify_passport",
            "commerce_wot_evaluate",
        ] {
            assert!(list_resp.contains(tool), "missing tool {tool}");
        }

        // 5. commerce_wot_summary
        let r_sum = handle_mcp_line(
            r#"{"jsonrpc":"2.0","id":41,"method":"tools/call","params":{"name":"commerce_wot_summary","arguments":{}}}"#,
            &cfg,
        )
        .unwrap();
        assert!(r_sum.contains("\"isError\":false"), "r_sum: {r_sum}");
        assert!(r_sum.contains("trusted_seeds"), "r_sum: {r_sum}");

        // 6. commerce_wot_verify_passport (valid + tampered)
        let verify_req = obj(vec![
            ("jsonrpc", Json::Str("2.0".to_string())),
            ("id", Json::Number(42.0)),
            ("method", Json::Str("tools/call".to_string())),
            (
                "params",
                obj(vec![
                    ("name", Json::Str("commerce_wot_verify_passport".to_string())),
                    (
                        "arguments",
                        obj(vec![("bundle_json", Json::Str(passport_json.clone()))]),
                    ),
                ]),
            ),
        ])
        .to_json_string();
        let r_ver = handle_mcp_line(&verify_req, &cfg).unwrap();
        assert!(r_ver.contains("\"isError\":false"), "r_ver: {r_ver}");
        assert!(r_ver.contains("\\\"accepted\\\":2"), "r_ver: {r_ver}");
        assert!(r_ver.contains("\\\"rejected\\\":0"), "r_ver: {r_ver}");

        let tampered_req = obj(vec![
            ("jsonrpc", Json::Str("2.0".to_string())),
            ("id", Json::Number(43.0)),
            ("method", Json::Str("tools/call".to_string())),
            (
                "params",
                obj(vec![
                    ("name", Json::Str("commerce_wot_verify_passport".to_string())),
                    (
                        "arguments",
                        obj(vec![(
                            "bundle_json",
                            Json::Str(passport_json.replace("MCP Private Merchant", "Evil Fake")),
                        )]),
                    ),
                ]),
            ),
        ])
        .to_json_string();
        let r_tamp = handle_mcp_line(&tampered_req, &cfg).unwrap();
        assert!(r_tamp.contains("\\\"rejected\\\":1"), "r_tamp: {r_tamp}");

        // 7. commerce_wot_evaluate with pasted Passport Bundle (no mirror sync) -> TRUSTED
        let eval_req1 = obj(vec![
            ("jsonrpc", Json::Str("2.0".to_string())),
            ("id", Json::Number(44.0)),
            ("method", Json::Str("tools/call".to_string())),
            (
                "params",
                obj(vec![
                    ("name", Json::Str("commerce_wot_evaluate".to_string())),
                    (
                        "arguments",
                        obj(vec![
                            ("pubkey", Json::Str(seller_pk_hex.clone())),
                            ("role", Json::Str("seller".to_string())),
                            ("passport_bundle_json", Json::Str(passport_json.clone())),
                        ]),
                    ),
                ]),
            ),
        ])
        .to_json_string();
        let r_ev1 = handle_mcp_line(&eval_req1, &cfg).unwrap();
        assert!(r_ev1.contains("\"isError\":false"), "r_ev1: {r_ev1}");
        assert!(r_ev1.contains("TRUSTED"), "r_ev1: {r_ev1}");

        // 8. commerce_wot_evaluate with sync_mirrors=true & min_mirrors=2 -> m2's revocation overrides m1 -> REVOKED!
        let eval_req2 = obj(vec![
            ("jsonrpc", Json::Str("2.0".to_string())),
            ("id", Json::Number(45.0)),
            ("method", Json::Str("tools/call".to_string())),
            (
                "params",
                obj(vec![
                    ("name", Json::Str("commerce_wot_evaluate".to_string())),
                    (
                        "arguments",
                        obj(vec![
                            ("pubkey", Json::Str(seller_pk_hex)),
                            ("role", Json::Str("seller".to_string())),
                            ("passport_bundle_json", Json::Str(passport_json)),
                            ("sync_mirrors", Json::Bool(true)),
                            ("min_mirrors", Json::Number(2.0)),
                        ]),
                    ),
                ]),
            ),
        ])
        .to_json_string();
        let r_ev2 = handle_mcp_line(&eval_req2, &cfg).unwrap();
        assert!(r_ev2.contains("\"isError\":false"), "r_ev2: {r_ev2}");
        assert!(r_ev2.contains("REVOKED"), "r_ev2: {r_ev2}");

        // Store on disk MUST remain untouched (strictly read-only!)
        assert_eq!(std::fs::read(&store_path).unwrap(), store_before);

        // 9. Adversarial "0x"-prefixed pubkey and min_mirrors without sync_mirrors rejected cleanly
        let bad_pk_call = format!(
            r#"{{"jsonrpc":"2.0","id":46,"method":"tools/call","params":{{"name":"commerce_wot_evaluate","arguments":{{"pubkey":"0x{}","role":"seller"}}}}}}"#,
            "aa".repeat(32)
        );
        let r_bad_pk = handle_mcp_line(&bad_pk_call, &cfg).unwrap();
        assert!(r_bad_pk.contains("\"isError\":true"), "r_bad_pk: {r_bad_pk}");

        let bad_min_call = format!(
            r#"{{"jsonrpc":"2.0","id":47,"method":"tools/call","params":{{"name":"commerce_wot_evaluate","arguments":{{"pubkey":"{}","role":"seller","min_mirrors":2}}}}}}"#,
            hex::encode(&seller_sk.compressed_pubkey())
        );
        let r_bad_min = handle_mcp_line(&bad_min_call, &cfg).unwrap();
        assert!(
            r_bad_min.contains("\"isError\":true") && r_bad_min.contains("sync_mirrors"),
            "r_bad_min: {r_bad_min}"
        );

        m1.shutdown();
        m2.shutdown();
        let _ = std::fs::remove_file(&store_path);
    }

    #[test]
    fn test_mcp_tier1_dac_voting_tools_and_validation() {
        let prop_id = "ab".repeat(32);
        let prop_id_upper = prop_id.to_uppercase();
        let rpc_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let rpc_addr = rpc_listener.local_addr().unwrap();
        let prop_id_srv = prop_id.clone();
        let rpc_thread = thread::spawn(move || {
            for _ in 0..3 {
                if let Ok((mut s, _)) = rpc_listener.accept() {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let body = if req.contains(r#""method":"omni_listproposals""#)
                        && req.contains(r#""params":[]"#)
                    {
                        format!(
                            r#"{{"result":[{{"proposalid":"{prop_id_srv}","status":"ACTIVE"}}],"error":null,"id":1}}"#
                        )
                    } else if req.contains(r#""method":"omni_listproposals""#)
                        && req.contains(r#""params":[3]"#)
                    {
                        format!(
                            r#"{{"result":[{{"proposalid":"{prop_id_srv}","propertyid":3,"status":"ACTIVE"}}],"error":null,"id":1}}"#
                        )
                    } else if req.contains(r#""method":"omni_getproposal""#)
                        && req.contains(&format!(r#""params":["{prop_id_srv}"]"#))
                    {
                        format!(
                            r#"{{"result":{{"proposalid":"{prop_id_srv}","status":"PASSED","winningchoice":1}},"error":null,"id":1}}"#
                        )
                    } else {
                        r#"{"result":null,"error":{"code":-32602,"message":"unexpected params"},"id":1}"#
                            .to_string()
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes());
                }
            }
        });

        let mut cfg = McpConfig::default();
        cfg.rpc_addr = rpc_addr;

        // tools/list advertises omni_list_proposals & omni_get_proposal
        let list_resp = handle_mcp_line(
            r#"{"jsonrpc":"2.0","id":60,"method":"tools/list"}"#,
            &cfg,
        )
        .unwrap();
        assert!(list_resp.contains("omni_list_proposals"));
        assert!(list_resp.contains("omni_get_proposal"));

        // 1. omni_list_proposals unfiltered
        let r1 = handle_mcp_line(
            r#"{"jsonrpc":"2.0","id":61,"method":"tools/call","params":{"name":"omni_list_proposals","arguments":{}}}"#,
            &cfg,
        )
        .unwrap();
        assert!(r1.contains("\"isError\":false") && r1.contains(&prop_id), "r1: {r1}");

        // 2. omni_list_proposals filtered by property_id=3
        let r2 = handle_mcp_line(
            r#"{"jsonrpc":"2.0","id":62,"method":"tools/call","params":{"name":"omni_list_proposals","arguments":{"property_id":3}}}"#,
            &cfg,
        )
        .unwrap();
        assert!(r2.contains("\"isError\":false") && r2.contains("ACTIVE"), "r2: {r2}");

        // 3. omni_get_proposal normalizes uppercase hex to lowercase before RPC dispatch
        let r3 = handle_mcp_line(
            &format!(
                r#"{{"jsonrpc":"2.0","id":63,"method":"tools/call","params":{{"name":"omni_get_proposal","arguments":{{"proposal_id":"{prop_id_upper}"}}}}}}"#
            ),
            &cfg,
        )
        .unwrap();
        assert!(r3.contains("\"isError\":false") && r3.contains("PASSED"), "r3: {r3}");

        // 4. Rejects malformed / 0x-prefixed proposal_id without touching RPC
        let r_bad = handle_mcp_line(
            &format!(
                r#"{{"jsonrpc":"2.0","id":64,"method":"tools/call","params":{{"name":"omni_get_proposal","arguments":{{"proposal_id":"0x{}"}}}}}}"#,
                "ab".repeat(31)
            ),
            &cfg,
        )
        .unwrap();
        assert!(r_bad.contains("\"isError\":true"), "r_bad: {r_bad}");

        let r_bad_pid = handle_mcp_line(
            r#"{"jsonrpc":"2.0","id":65,"method":"tools/call","params":{"name":"omni_list_proposals","arguments":{"property_id":0}}}"#,
            &cfg,
        )
        .unwrap();
        assert!(r_bad_pid.contains("\"isError\":true"), "r_bad_pid: {r_bad_pid}");

        rpc_thread.join().unwrap();
    }

    fn unique_temp_audit_log_path(tag: &str) -> PathBuf {
        use mastercoin_escrow::privacy::fill_os_random;
        let mut rnd = [0u8; 8];
        fill_os_random(&mut rnd).unwrap();
        std::env::temp_dir().join(format!(
            "mc_mcp_audit_{}_{}.jsonl",
            tag,
            hex::encode(&rnd)
        ))
    }

    #[test]
    fn shielded_send_and_qsb_fund_mainnet_refused_before_any_network_io() {
        let shielded_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        shielded_listener.set_nonblocking(true).unwrap();
        let shielded_addr = shielded_listener.local_addr().unwrap();

        let rpc_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        rpc_listener.set_nonblocking(true).unwrap();
        let rpc_addr = rpc_listener.local_addr().unwrap();

        let log_path = unique_temp_audit_log_path("mainnet_scope");

        let mut cfg = McpConfig::default();
        cfg.network = "mainnet".to_string();
        cfg.allow_mainnet = false;
        cfg.shielded_addr = shielded_addr;
        cfg.rpc_addr = rpc_addr;
        cfg.shielded_token_hex = Some("SECRET_SHIELDED_BEARER_TOKEN_111".to_string());
        cfg.rpc_user = Some("rpcadmin".to_string());
        cfg.rpc_pass = Some("SECRET_RPC_PASSWORD_222".to_string());
        cfg.proxy_api_key = Some("SECRET_PROXY_KEY_333".to_string());
        cfg.approval_audit_log = Some(log_path.clone());
        cfg.actor_id = "mainnet-guard-tester".to_string();
        cfg.actor_roles = vec!["operator".to_string(), "auditor".to_string()];

        // 1. shielded_send_private refused on mainnet (confirm=true AND confirm=false) with ZERO socket connections
        for (req_id, confirm_val) in [(70, "false"), (71, "true")] {
            let req = format!(
                r#"{{"jsonrpc":"2.0","id":{req_id},"method":"tools/call","params":{{"name":"shielded_send_private","arguments":{{"spend_pk":"02aa","x25519_pk":"bb","mlkem768_ek":"cc","asset_id":1,"amount":100000000,"confirm":{confirm_val}}}}}}}"#
            );
            let resp = handle_mcp_line(&req, &cfg).unwrap();
            assert!(resp.contains("\"isError\":true"), "got: {resp}");
            assert!(resp.contains("REFUSED"), "got: {resp}");
            assert!(resp.contains("shielded_send_private"), "got: {resp}");
        }
        assert_eq!(
            shielded_listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "shielded socket must receive ZERO outbound connections on mainnet scope refusal"
        );

        // 2. qsb_fund_address also refused on mainnet with ZERO socket connections
        let qsb_req = r#"{"jsonrpc":"2.0","id":72,"method":"tools/call","params":{"name":"qsb_fund_address","arguments":{"qsb_id":"qs1abc","amount_btc":0.001,"confirm":true}}}"#;
        let qsb_resp = handle_mcp_line(qsb_req, &cfg).unwrap();
        assert!(qsb_resp.contains("\"isError\":true") && qsb_resp.contains("REFUSED"));
        assert_eq!(
            rpc_listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "rpc socket must receive ZERO outbound connections on mainnet scope refusal"
        );

        // 3. Cross-network qs1... mainnet address on signet is also refused with ZERO socket connections
        let mut signet_cfg = cfg.clone();
        signet_cfg.network = "signet".to_string();
        let cross_resp = handle_mcp_line(qsb_req, &signet_cfg).unwrap();
        assert!(cross_resp.contains("\"isError\":true") && cross_resp.contains("REFUSED"));
        assert_eq!(
            rpc_listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );

        // 4. Audit log recorded all 4 scope refusals with approved:false and zero leaked credentials
        let raw_log = std::fs::read_to_string(&log_path).unwrap();
        assert!(!raw_log.contains("SECRET_SHIELDED_BEARER_TOKEN_111"));
        assert!(!raw_log.contains("SECRET_RPC_PASSWORD_222"));
        assert!(!raw_log.contains("SECRET_PROXY_KEY_333"));
        let lines: Vec<&str> = raw_log.lines().collect();
        assert_eq!(lines.len(), 4);
        for line in lines {
            let entry = parse_json(line).unwrap();
            assert_eq!(
                entry.get("schema").and_then(Json::as_str),
                Some(approval_audit::APPROVAL_AUDIT_SCHEMA)
            );
            assert_eq!(entry.get("approved").and_then(Json::as_bool), Some(false));
            assert_eq!(
                entry.get("actor_id").and_then(Json::as_str),
                Some("mainnet-guard-tester")
            );
            assert!(entry
                .get("reason")
                .and_then(Json::as_str)
                .unwrap_or("")
                .contains("scope_refused"));
        }

        let _ = std::fs::remove_file(&log_path);
    }

    #[test]
    fn approval_audit_jsonl_records_dry_run_and_confirmed_with_defensive_role_snapshots() {
        let rpc_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let rpc_addr = rpc_listener.local_addr().unwrap();
        let rpc_thread = thread::spawn(move || {
            if let Ok((mut s, _)) = rpc_listener.accept() {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let body = r#"{"result":{"txid":"deadbeef"},"error":null,"id":"mcp"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes());
            }
        });

        let sh_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let sh_addr = sh_listener.local_addr().unwrap();
        let sh_thread = thread::spawn(move || {
            if let Ok((mut s, _)) = sh_listener.accept() {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let body = r#"{"ok":true,"commitment":"02abcd"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes());
            }
        });

        let log_path = unique_temp_audit_log_path("dry_vs_confirmed");
        let mut cfg = McpConfig::default();
        cfg.network = "signet".to_string();
        cfg.rpc_addr = rpc_addr;
        cfg.shielded_addr = sh_addr;
        cfg.shielded_token_hex = Some("tok_audit_test".to_string());
        cfg.approval_audit_log = Some(log_path.clone());
        cfg.actor_id = "steward-operator-7".to_string();
        cfg.actor_roles = vec!["operator".to_string(), "qsb-approver".to_string()];

        // 1. qsb_fund_address dry-run (confirm=false)
        let r1 = handle_mcp_line(
            r#"{"jsonrpc":"2.0","id":80,"method":"tools/call","params":{"name":"qsb_fund_address","arguments":{"qsb_id":"qst1abc","amount_btc":0.002,"confirm":false}}}"#,
            &cfg,
        )
        .unwrap();
        assert!(r1.contains("dry_run") && r1.contains("\"isError\":false"));

        // Mutate cfg.actor_roles before confirmed call to verify line 1 preserved its defensive snapshot
        cfg.actor_roles.push("treasury-cosigner".to_string());

        // 2. qsb_fund_address confirmed (confirm=true)
        let r2 = handle_mcp_line(
            r#"{"jsonrpc":"2.0","id":81,"method":"tools/call","params":{"name":"qsb_fund_address","arguments":{"qsb_id":"qst1abc","amount_btc":0.002,"confirm":true}}}"#,
            &cfg,
        )
        .unwrap();
        assert!(r2.contains("deadbeef") && r2.contains("\"isError\":false"), "r2: {r2}");

        // 3. shielded_send_private dry-run (confirm omitted)
        let r3 = handle_mcp_line(
            r#"{"jsonrpc":"2.0","id":82,"method":"tools/call","params":{"name":"shielded_send_private","arguments":{"spend_pk":"02aa","x25519_pk":"bb","mlkem768_ek":"cc","asset_id":1,"amount":5000}}}"#,
            &cfg,
        )
        .unwrap();
        assert!(r3.contains("dry_run") && r3.contains("\"isError\":false"));

        // 4. shielded_send_private confirmed (confirm=true)
        let r4 = handle_mcp_line(
            r#"{"jsonrpc":"2.0","id":83,"method":"tools/call","params":{"name":"shielded_send_private","arguments":{"spend_pk":"02aa","x25519_pk":"bb","mlkem768_ek":"cc","asset_id":1,"amount":5000,"confirm":true}}}"#,
            &cfg,
        )
        .unwrap();
        assert!(r4.contains("02abcd") && r4.contains("\"isError\":false"), "r4: {r4}");

        let raw_log = std::fs::read_to_string(&log_path).unwrap();
        let parsed_lines: Vec<Json> = raw_log
            .lines()
            .map(|l| parse_json(l).expect("valid JSONL line"))
            .collect();
        assert_eq!(parsed_lines.len(), 4);

        let roles_of = |entry: &Json| -> Vec<String> {
            match entry.get("actor_roles") {
                Some(Json::Array(arr)) => arr
                    .iter()
                    .map(|v| v.as_str().unwrap().to_string())
                    .collect(),
                other => panic!("expected actor_roles array, got {:?}", other),
            }
        };

        assert_eq!(parsed_lines[0].get("tool_name").and_then(Json::as_str), Some("qsb_fund_address"));
        assert_eq!(parsed_lines[0].get("approved").and_then(Json::as_bool), Some(false));
        assert_eq!(parsed_lines[0].get("reason").and_then(Json::as_str), Some("dry_run_unconfirmed"));
        assert_eq!(parsed_lines[0].get("actor_id").and_then(Json::as_str), Some("steward-operator-7"));
        assert_eq!(roles_of(&parsed_lines[0]), vec!["operator", "qsb-approver"]);

        assert_eq!(parsed_lines[1].get("tool_name").and_then(Json::as_str), Some("qsb_fund_address"));
        assert_eq!(parsed_lines[1].get("approved").and_then(Json::as_bool), Some(true));
        assert_eq!(parsed_lines[1].get("reason").and_then(Json::as_str), Some("confirmed"));
        assert_eq!(
            roles_of(&parsed_lines[1]),
            vec!["operator", "qsb-approver", "treasury-cosigner"]
        );

        assert_eq!(
            parsed_lines[2].get("tool_name").and_then(Json::as_str),
            Some("shielded_send_private")
        );
        assert_eq!(parsed_lines[2].get("approved").and_then(Json::as_bool), Some(false));

        assert_eq!(
            parsed_lines[3].get("tool_name").and_then(Json::as_str),
            Some("shielded_send_private")
        );
        assert_eq!(parsed_lines[3].get("approved").and_then(Json::as_bool), Some(true));

        for entry in &parsed_lines {
            assert_eq!(
                entry.get("schema").and_then(Json::as_str),
                Some("mastercoin.mcp-approval-audit/v1")
            );
            assert_eq!(entry.get("network").and_then(Json::as_str), Some("signet"));
            assert!(entry.get("timestamp_unix").and_then(Json::as_u64).unwrap_or(0) > 0);
            let sha = entry.get("request_sha256").and_then(Json::as_str).unwrap();
            assert_eq!(sha.len(), 64);
            assert!(sha.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        }

        rpc_thread.join().unwrap();
        sh_thread.join().unwrap();
        let _ = std::fs::remove_file(&log_path);
    }

    #[test]
    fn malformed_actor_roles_and_actor_id_refused_before_credential_or_socket_access() {
        let rpc_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        rpc_listener.set_nonblocking(true).unwrap();
        let rpc_addr = rpc_listener.local_addr().unwrap();

        let sh_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        sh_listener.set_nonblocking(true).unwrap();
        let sh_addr = sh_listener.local_addr().unwrap();

        let log_path = unique_temp_audit_log_path("malformed_roles");

        let too_many_roles: Vec<String> = (0..17).map(|i| format!("role-{}", i)).collect();
        let bad_configs: Vec<(String, Vec<String>)> = vec![
            ("op".to_string(), too_many_roles),
            ("op".to_string(), vec![]),
            ("op".to_string(), vec!["".to_string()]),
            ("op".to_string(), vec!["operator".to_string(), "   ".to_string()]),
            ("op".to_string(), vec![" operator ".to_string()]),
            ("op".to_string(), vec!["operator".to_string(), "operator".to_string()]),
            ("op".to_string(), vec!["op\ninjected".to_string()]),
            ("".to_string(), vec!["operator".to_string()]),
            ("   ".to_string(), vec!["operator".to_string()]),
            (" op ".to_string(), vec!["operator".to_string()]),
        ];

        for (bad_id, bad_roles) in bad_configs {
            let mut cfg = McpConfig::default();
            cfg.rpc_addr = rpc_addr;
            cfg.shielded_addr = sh_addr;
            cfg.rpc_user = Some("u".to_string());
            cfg.rpc_pass = Some("p".to_string());
            cfg.shielded_token_hex = Some("tok".to_string());
            cfg.approval_audit_log = Some(log_path.clone());
            cfg.actor_id = bad_id;
            cfg.actor_roles = bad_roles;

            assert!(cfg.validate().is_err());

            let r_qsb = handle_mcp_line(
                r#"{"jsonrpc":"2.0","id":90,"method":"tools/call","params":{"name":"qsb_fund_address","arguments":{"qsb_id":"qst1abc","amount_btc":0.001,"confirm":true}}}"#,
                &cfg,
            )
            .unwrap();
            assert!(r_qsb.contains("\"isError\":true") && r_qsb.contains("REFUSED"));

            let r_sh = handle_mcp_line(
                r#"{"jsonrpc":"2.0","id":91,"method":"tools/call","params":{"name":"shielded_send_private","arguments":{"spend_pk":"02aa","x25519_pk":"bb","mlkem768_ek":"cc","asset_id":1,"amount":1000,"confirm":true}}}"#,
                &cfg,
            )
            .unwrap();
            assert!(r_sh.contains("\"isError\":true") && r_sh.contains("REFUSED"));
        }

        assert_eq!(
            rpc_listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert_eq!(
            sh_listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        // Malformed actor_roles must also never create a malformed row in the JSONL audit file (#201).
        assert!(!log_path.exists());
    }

    #[test]
    fn forbidden_secret_substrings_scrubbed_and_never_written_to_jsonl_audit_log() {
        let rpc_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        rpc_listener.set_nonblocking(true).unwrap();
        let rpc_addr = rpc_listener.local_addr().unwrap();

        let sh_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        sh_listener.set_nonblocking(true).unwrap();
        let sh_addr = sh_listener.local_addr().unwrap();

        let log_path = unique_temp_audit_log_path("secret_scrub");

        let mut cfg = McpConfig::default();
        cfg.rpc_addr = rpc_addr;
        cfg.shielded_addr = sh_addr;
        cfg.rpc_pass = Some("DAEMON_RPC_SECRET_PASS_777".to_string());
        cfg.shielded_token_hex = Some("SHIELDED_SECRET_TOK_888".to_string());
        cfg.approval_audit_log = Some(log_path.clone());

        // Attempt mutating calls polluted with FORBIDDEN_SECRET_SUBSTRINGS keys (top-level, nested, and key-embedded)
        let qsb_secret_call = r#"{"jsonrpc":"2.0","id":95,"method":"tools/call","params":{"name":"qsb_fund_address","arguments":{"qsb_id":"qst1abc","amount_btc":0.001,"confirm":true,"privkey":"L5SuperSecretWif999","hors_sk":"HorsSecretKey111","mnemonic":"abandon secret seed phrase","privkey_KeyNameLeak222":"val"}}}"#;
        let resp_qsb = handle_mcp_line(qsb_secret_call, &cfg).unwrap();
        assert!(resp_qsb.contains("\"isError\":true") && resp_qsb.contains("REFUSED"));

        let sh_secret_call = r#"{"jsonrpc":"2.0","id":96,"method":"tools/call","params":{"name":"shielded_send_private","arguments":{"spend_pk":"02aa","x25519_pk":"bb","mlkem768_ek":"cc","asset_id":1,"amount":1000,"confirm":true,"spend_sk":"SpendSecret333","nested":{"password":"Hunter2Password444","preimage":"RawPreimage555"}}}}"#;
        let resp_sh = handle_mcp_line(sh_secret_call, &cfg).unwrap();
        assert!(resp_sh.contains("\"isError\":true") && resp_sh.contains("REFUSED"));

        // Zero network I/O occurred
        assert_eq!(
            rpc_listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert_eq!(
            sh_listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );

        let raw_log = std::fs::read_to_string(&log_path).unwrap();
        for forbidden_leak in [
            "L5SuperSecretWif999",
            "HorsSecretKey111",
            "abandon secret seed phrase",
            "KeyNameLeak222",
            "SpendSecret333",
            "Hunter2Password444",
            "RawPreimage555",
            "DAEMON_RPC_SECRET_PASS_777",
            "SHIELDED_SECRET_TOK_888",
            "privkey",
            "hors_sk",
            "mnemonic",
            "spend_sk",
            "password",
            "preimage",
        ] {
            assert!(
                !raw_log.contains(forbidden_leak),
                "audit log leaked forbidden secret token '{forbidden_leak}': {raw_log}"
            );
        }

        // Verify request_sha256 equals the digest of the scrubbed clean arguments (secret values never entered SHA-256)
        let lines: Vec<Json> = raw_log
            .lines()
            .map(|l| parse_json(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 2);
        let expected_clean_qsb = parse_json(
            r#"{"amount_btc":0.001,"confirm":true,"qsb_id":"qst1abc"}"#,
        )
        .unwrap();
        let (expected_qsb_sha, had_sec) =
            approval_audit::canonical_scrubbed_request_sha256(&expected_clean_qsb);
        assert!(!had_sec);
        assert_eq!(
            lines[0].get("request_sha256").and_then(Json::as_str),
            Some(expected_qsb_sha.as_str())
        );
        assert_eq!(lines[0].get("approved").and_then(Json::as_bool), Some(false));
        assert_eq!(lines[1].get("approved").and_then(Json::as_bool), Some(false));

        let _ = std::fs::remove_file(&log_path);
    }

    #[test]
    fn shielded_mcp_timing_equalization_preserves_loopback_and_dry_run_safety() {
        // Loopback-only validation remains strictly enforced even with custom timing settings
        let mut bad_cfg = McpConfig::default();
        bad_cfg.shielded_addr = "192.168.1.50:18710".parse().unwrap();
        bad_cfg.shielded_pad_ms = 25;
        assert!(bad_cfg.validate().is_err());

        // Dry-run shielded_send_private never touches the network and stays fast (unpadded)
        let mut cfg = McpConfig::default();
        cfg.shielded_pad_ms = 30;
        cfg.shielded_sync_pad_ms = 35;
        cfg.shielded_send_pad_ms = 45;
        let t_dry = Instant::now();
        let dry_resp = handle_mcp_line(
            r#"{"jsonrpc":"2.0","id":201,"method":"tools/call","params":{"name":"shielded_send_private","arguments":{"spend_pk":"02aa","x25519_pk":"bb","mlkem768_ek":"cc","asset_id":1,"amount":1000}}}"#,
            &cfg,
        )
        .unwrap();
        assert!(dry_resp.contains("dry_run"), "got: {dry_resp}");
        assert!(t_dry.elapsed() < Duration::from_millis(40));

        // Missing-token error paths on shielded_get_wallet, shielded_sync_pool, and confirmed
        // shielded_send_private are all held to their configured minimum duration
        let t_gw = Instant::now();
        let gw_resp = handle_mcp_line(
            r#"{"jsonrpc":"2.0","id":202,"method":"tools/call","params":{"name":"shielded_get_wallet","arguments":{}}}"#,
            &cfg,
        )
        .unwrap();
        assert!(gw_resp.contains(r#""isError":true"#));
        assert!(t_gw.elapsed() >= Duration::from_millis(28));

        let t_sy = Instant::now();
        let sy_resp = handle_mcp_line(
            r#"{"jsonrpc":"2.0","id":203,"method":"tools/call","params":{"name":"shielded_sync_pool","arguments":{}}}"#,
            &cfg,
        )
        .unwrap();
        assert!(sy_resp.contains(r#""isError":true"#));
        assert!(t_sy.elapsed() >= Duration::from_millis(33));

        let t_sd = Instant::now();
        let sd_resp = handle_mcp_line(
            r#"{"jsonrpc":"2.0","id":204,"method":"tools/call","params":{"name":"shielded_send_private","arguments":{"spend_pk":"02aa","x25519_pk":"bb","mlkem768_ek":"cc","asset_id":1,"amount":1000,"confirm":true}}}"#,
            &cfg,
        )
        .unwrap();
        assert!(sd_resp.contains(r#""isError":true"#));
        assert!(t_sd.elapsed() >= Duration::from_millis(42));
    }

    #[test]
    #[ignore]
    fn mcp_shielded_relay_timing_before_after_welch_t() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        fn stats(samples: &[f64]) -> (f64, f64, f64, f64) {
            let mut s = samples.to_vec();
            s.sort_by(|a, b| a.partial_cmp(b).unwrap());
            let n = s.len() as f64;
            let mean = s.iter().sum::<f64>() / n;
            let var = s.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / (n - 1.0).max(1.0);
            let p50 = s[(s.len() * 50) / 100];
            let p99 = s[((s.len() * 99) / 100).min(s.len() - 1)];
            (mean, p50, p99, var)
        }
        fn welch_t_p95(a: &[f64], b: &[f64]) -> f64 {
            let mut combined = Vec::with_capacity(a.len() + b.len());
            combined.extend_from_slice(a);
            combined.extend_from_slice(b);
            combined.sort_by(|x, y| x.partial_cmp(y).unwrap());
            let cut = combined[((combined.len() * 95) / 100).min(combined.len() - 1)];
            let ca: Vec<f64> = a.iter().copied().filter(|&x| x <= cut).collect();
            let cb: Vec<f64> = b.iter().copied().filter(|&x| x <= cut).collect();
            let (ma, _, _, va) = stats(&ca);
            let (mb, _, _, vb) = stats(&cb);
            let denom = (va / ca.len() as f64 + vb / cb.len() as f64).sqrt();
            if denom == 0.0 { 0.0 } else { (ma - mb).abs() / denom }
        }

        // Mock loopback shielded wallet simulating asymmetric backend latencies:
        // - valid token on /wallet/balance -> 8ms; /wallet/sync -> 18ms; /wallet/send -> 45ms
        // - invalid token -> 401 immediately (~0ms)
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let srv = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let mut buf = [0u8; 4096];
                        let Ok(n) = stream.read(&mut buf) else { continue };
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let authed = req.contains("Authorization: Bearer good_tok");
                        let (status, body) = if !authed {
                            ("401 Unauthorized", r#"{"error":"unauthorized"}"#)
                        } else if req.starts_with("GET /wallet/balance ") {
                            thread::sleep(Duration::from_millis(8));
                            ("200 OK", r#"{"balances":{"1":5000},"owned_note_count":10}"#)
                        } else if req.starts_with("POST /wallet/sync ") {
                            thread::sleep(Duration::from_millis(18));
                            ("200 OK", r#"{"ok":true,"new_notes":2,"balances":{"1":5000}}"#)
                        } else if req.starts_with("POST /wallet/send ") {
                            thread::sleep(Duration::from_millis(45));
                            ("200 OK", r#"{"ok":true,"tx_digest":"abcd"}"#)
                        } else {
                            ("200 OK", r#"{"address":"msc1test"}"#)
                        };
                        let resp = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(1));
                    }
                    Err(_) => break,
                }
            }
        });

        let make_cfg = |tok: Option<&str>, pad: u64, sync_pad: u64, send_pad: u64| {
            let mut c = McpConfig::default();
            c.shielded_addr = addr;
            c.shielded_token_hex = tok.map(String::from);
            c.shielded_pad_ms = pad;
            c.shielded_sync_pad_ms = sync_pad;
            c.shielded_send_pad_ms = send_pad;
            c
        };

        let cases = [
            (
                "MCP shielded_get_wallet (200 ok vs 401/missing)",
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"shielded_get_wallet","arguments":{}}}"#,
                50u64,
                0u64,
                0u64,
                20usize,
            ),
            (
                "MCP shielded_sync_pool (200 hit vs 401/missing)",
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"shielded_sync_pool","arguments":{}}}"#,
                0u64,
                100u64,
                0u64,
                20usize,
            ),
            (
                "MCP shielded_send_private confirm=true (200 vs 401/missing)",
                r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"shielded_send_private","arguments":{"spend_pk":"02aa","x25519_pk":"bb","mlkem768_ek":"cc","asset_id":1,"amount":1000,"confirm":true}}}"#,
                0u64,
                0u64,
                100u64,
                15usize,
            ),
        ];

        println!("\n=== MASTERCOIN-MCP SHIELDED RELAY TIMING (BEFORE vs AFTER) ===");
        for (label, line, pad, sync_pad, send_pad, n) in cases {
            let cfg_b_ok = make_cfg(Some("good_tok"), 0, 0, 0);
            let cfg_b_err = make_cfg(None, 0, 0, 0);
            let cfg_a_ok = make_cfg(Some("good_tok"), pad, sync_pad, send_pad);
            let cfg_a_err = make_cfg(None, pad, sync_pad, send_pad);

            let mut b_ok = Vec::with_capacity(n);
            let mut b_err = Vec::with_capacity(n);
            let mut a_ok = Vec::with_capacity(n);
            let mut a_err = Vec::with_capacity(n);

            for _ in 0..n {
                let t0 = Instant::now();
                let r = handle_mcp_line(line, &cfg_b_ok).unwrap();
                assert!(r.contains(r#""isError":false"#), "got: {r}");
                b_ok.push(t0.elapsed().as_secs_f64() * 1e6);

                let t1 = Instant::now();
                let r = handle_mcp_line(line, &cfg_b_err).unwrap();
                assert!(r.contains(r#""isError":true"#), "got: {r}");
                b_err.push(t1.elapsed().as_secs_f64() * 1e6);
            }
            for _ in 0..n {
                let t0 = Instant::now();
                let r = handle_mcp_line(line, &cfg_a_ok).unwrap();
                assert!(r.contains(r#""isError":false"#), "got: {r}");
                a_ok.push(t0.elapsed().as_secs_f64() * 1e6);

                let t1 = Instant::now();
                let r = handle_mcp_line(line, &cfg_a_err).unwrap();
                assert!(r.contains(r#""isError":true"#), "got: {r}");
                a_err.push(t1.elapsed().as_secs_f64() * 1e6);
            }
            let (mb_ok, p50b_ok, p99b_ok, _) = stats(&b_ok);
            let (mb_err, p50b_err, p99b_err, _) = stats(&b_err);
            let (ma_ok, p50a_ok, p99a_ok, _) = stats(&a_ok);
            let (ma_err, p50a_err, p99a_err, _) = stats(&a_err);
            let tb = welch_t_p95(&b_ok, &b_err);
            let ta = welch_t_p95(&a_ok, &a_err);
            println!("\n[{label}]");
            println!(
                "  BEFORE | ok: mean={mb_ok:8.1}us p50={p50b_ok:8.1}us p99={p99b_ok:8.1}us | err: mean={mb_err:8.1}us p50={p50b_err:8.1}us p99={p99b_err:8.1}us | |t|_p95={tb:6.2}"
            );
            println!(
                "  AFTER  | ok: mean={ma_ok:8.1}us p50={p50a_ok:8.1}us p99={p99a_ok:8.1}us | err: mean={ma_err:8.1}us p50={p50a_err:8.1}us p99={p99a_err:8.1}us | |t|_p95={ta:6.2}"
            );
            println!(
                "  ADDED  | ok: {:+7.2} ms | err: {:+7.2} ms",
                (ma_ok - mb_ok) / 1_000.0,
                (ma_err - mb_err) / 1_000.0
            );
            assert!(tb > 4.5, "expected baseline leak on {label}, got |t|={tb:.2}");
            assert!(ta < 4.5, "residual MCP timing leak on {label}: |t|={ta:.2}");
        }

        stop.store(true, Ordering::Relaxed);
        let _ = srv.join();
    }

    #[test]
    fn shielded_mcp_deadline_rounds_overruns_up_to_next_slot() {
        let origin = Instant::now();
        let start = origin + Duration::from_millis(10);

        // Disabled
        assert!(shielded_mcp_deadline_for_completion(origin, start, start, 0, 0).is_none());

        // Fixed per-request slot (50ms): fast -> +50ms; overrun 51ms -> +100ms; 101ms -> +150ms
        assert_eq!(
            shielded_mcp_deadline_for_completion(
                origin,
                start,
                start + Duration::from_millis(5),
                50,
                0
            )
            .unwrap()
            .duration_since(start),
            Duration::from_millis(50)
        );
        assert_eq!(
            shielded_mcp_deadline_for_completion(
                origin,
                start,
                start + Duration::from_millis(51),
                50,
                0
            )
            .unwrap()
            .duration_since(start),
            Duration::from_millis(100)
        );
        assert_eq!(
            shielded_mcp_deadline_for_completion(
                origin,
                start,
                start + Duration::from_millis(101),
                50,
                0
            )
            .unwrap()
            .duration_since(start),
            Duration::from_millis(150)
        );

        // Fixed tick grid (min=40ms, tick=25ms): start=10ms -> initial 50ms -> overrun 51ms -> 75ms
        assert_eq!(
            shielded_mcp_deadline_for_completion(
                origin,
                start,
                origin + Duration::from_millis(20),
                40,
                25
            )
            .unwrap()
            .duration_since(origin),
            Duration::from_millis(50)
        );
        assert_eq!(
            shielded_mcp_deadline_for_completion(
                origin,
                start,
                origin + Duration::from_millis(51),
                40,
                25
            )
            .unwrap()
            .duration_since(origin),
            Duration::from_millis(75)
        );
    }
}
