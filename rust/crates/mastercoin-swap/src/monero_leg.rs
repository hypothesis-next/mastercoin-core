//! Stage C Monero `monero-wallet-rpc` adapter (`MoneroAdapterLeg`), zero-dependency
//! HTTP/1.1 JSON-RPC 2.0 client, original Keccak-256 (`0x01` pad), and Monero Base58
//! standard address encoder.
//!
//! Plugs into the pair-agnostic [`crate::swap_leg::SwapLeg`] trait alongside
//! [`crate::taproot_leg::BitcoinTaprootLeg`].

use std::io::{Read, Write};

use mastercoin_wire::hex;

use crate::swap_leg::{ClaimArtifact, LockReceipt, RefundArtifact, SwapError, SwapLeg};

// ---------------------------------------------------------------------------
// Original Keccak-256 (domain separator 0x01 — used by Monero, NOT SHA3-256 0x06)
// ---------------------------------------------------------------------------
const RC: [u64; 24] = [
    0x0000_0000_0000_0001, 0x0000_0000_0000_8082, 0x8000_0000_0000_808a, 0x8000_0000_8000_8000,
    0x0000_0000_0000_808b, 0x0000_0000_8000_0001, 0x8000_0000_8000_8081, 0x8000_0000_0000_8009,
    0x0000_0000_0000_008a, 0x0000_0000_0000_0088, 0x0000_0000_8000_8009, 0x0000_0000_8000_000a,
    0x0000_0000_8000_808b, 0x8000_0000_0000_008b, 0x8000_0000_0000_8089, 0x8000_0000_0000_8003,
    0x8000_0000_0000_8002, 0x8000_0000_0000_0080, 0x0000_0000_0000_800a, 0x8000_0000_8000_000a,
    0x8000_0000_8000_8081, 0x8000_0000_0000_8080, 0x0000_0000_8000_0001, 0x8000_0000_8000_8008,
];

const RHO: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const PI: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

fn keccak_f1600(state: &mut [u64; 25]) {
    for &rc in &RC {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                state[x + 5 * y] ^= d;
            }
        }
        let mut cur = state[1];
        for i in 0..24 {
            let j = PI[i];
            let tmp = state[j];
            state[j] = cur.rotate_left(RHO[i]);
            cur = tmp;
        }
        for y in 0..5 {
            let base = 5 * y;
            let t = [
                state[base],
                state[base + 1],
                state[base + 2],
                state[base + 3],
                state[base + 4],
            ];
            for x in 0..5 {
                state[base + x] = t[x] ^ ((!t[(x + 1) % 5]) & t[(x + 2) % 5]);
            }
        }
        state[0] ^= rc;
    }
}

/// Original Keccak-256 (rate = 136 bytes, domain pad = `0x01`) as used by Monero.
pub fn keccak256(input: &[u8]) -> [u8; 32] {
    const RATE: usize = 136;
    let mut state = [0u64; 25];
    let mut block = [0u8; RATE];

    let mut pos = 0;
    while pos + RATE <= input.len() {
        for i in 0..(RATE / 8) {
            let off = pos + i * 8;
            let lane = u64::from_le_bytes(input[off..off + 8].try_into().unwrap());
            state[i] ^= lane;
        }
        keccak_f1600(&mut state);
        pos += RATE;
    }

    let rem = &input[pos..];
    block[..rem.len()].copy_from_slice(rem);
    block[rem.len()] ^= 0x01; // Monero uses original Keccak-256 (0x01), not NIST SHA3-256 (0x06)
    block[RATE - 1] ^= 0x80;

    for i in 0..(RATE / 8) {
        let off = i * 8;
        let lane = u64::from_le_bytes(block[off..off + 8].try_into().unwrap());
        state[i] ^= lane;
    }
    keccak_f1600(&mut state);

    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..(i + 1) * 8].copy_from_slice(&state[i].to_le_bytes());
    }
    out
}

// ---------------------------------------------------------------------------
// Monero Block-Based Base58 Standard Address Encoding
// ---------------------------------------------------------------------------
const MONERO_B58_ALPHABET: &[u8; 58] =
    b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const ENCODED_BLOCK_SIZES: [usize; 9] = [0, 2, 3, 5, 6, 7, 9, 10, 11];

/// Monero network prefix byte for standard addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MoneroNetwork {
    Mainnet,  // 0x12 (18) -> starts with '4'
    Stagenet, // 0x18 (24) -> starts with '5'
    Testnet,  // 0x35 (53) -> starts with '9'
}

impl MoneroNetwork {
    pub fn standard_prefix(&self) -> u8 {
        match self {
            MoneroNetwork::Mainnet => 0x12,
            MoneroNetwork::Stagenet => 0x18,
            MoneroNetwork::Testnet => 0x35,
        }
    }
}

fn encode_monero_b58_block(block: &[u8]) -> String {
    let out_len = ENCODED_BLOCK_SIZES[block.len()];
    let mut num = 0u64;
    for &b in block {
        num = (num << 8) | (b as u64);
    }
    let mut chars = vec![b'1'; out_len];
    let mut i = out_len;
    while num > 0 {
        i -= 1;
        chars[i] = MONERO_B58_ALPHABET[(num % 58) as usize];
        num /= 58;
    }
    String::from_utf8(chars).unwrap()
}

/// Encode raw bytes using Monero's block-based Base58 encoding (8-byte blocks -> 11 chars).
pub fn monero_base58_encode(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(8) {
        out.push_str(&encode_monero_b58_block(chunk));
    }
    out
}

/// Derive a 95-character Monero standard address from `(network, public_spend_key, public_view_key)`.
pub fn encode_monero_standard_address(
    network: MoneroNetwork,
    spend_pk: &[u8; 32],
    view_pk: &[u8; 32],
) -> String {
    let mut payload = [0u8; 69];
    payload[0] = network.standard_prefix();
    payload[1..33].copy_from_slice(spend_pk);
    payload[33..65].copy_from_slice(view_pk);
    let checksum = keccak256(&payload[0..65]);
    payload[65..69].copy_from_slice(&checksum[0..4]);
    monero_base58_encode(&payload)
}

// ---------------------------------------------------------------------------
// Zero-Dependency HTTP/1.1 JSON-RPC 2.0 Client for `monero-wallet-rpc`
// ---------------------------------------------------------------------------

/// Minimal Basic-Auth base64 encoder (RFC 4648).
fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Incoming transfer summary returned by `monero-wallet-rpc` `get_transfers`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MoneroIncomingTransfer {
    pub txid: String,
    pub amount_piconero: u64,
    pub confirmations: u64,
    pub address: String,
}

/// Zero-dependency HTTP/1.1 JSON-RPC 2.0 client targeting `monero-wallet-rpc` (`/json_rpc`).
#[derive(Clone, Debug)]
pub struct MoneroWalletRpcClient {
    /// Host and port, e.g. `"127.0.0.1:38083"` or an `.onion:38083` address via SOCKS5.
    pub endpoint: String,
    /// Optional HTTP Basic credentials `(username, password)`.
    pub basic_auth: Option<(String, String)>,
    /// Optional RFC 1928 SOCKS5 proxy (e.g. `"127.0.0.1:9050"` for Tor).
    pub socks5_proxy: Option<String>,
    pub timeout_ms: u64,
}

impl MoneroWalletRpcClient {
    pub fn new(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            basic_auth: None,
            socks5_proxy: None,
            timeout_ms: 10_000,
        }
    }

    pub fn with_basic_auth(mut self, user: impl Into<String>, pass: impl Into<String>) -> Self {
        self.basic_auth = Some((user.into(), pass.into()));
        self
    }

    pub fn with_socks5_proxy(mut self, proxy: impl Into<String>) -> Self {
        self.socks5_proxy = Some(proxy.into());
        self
    }

    /// Execute a raw JSON-RPC 2.0 call against `/json_rpc` and return the raw response body.
    pub fn call_raw(&self, method: &str, params_json: &str) -> Result<String, SwapError> {
        let body = format!(
            r#"{{"jsonrpc":"2.0","id":"0","method":"{}","params":{}}}"#,
            method, params_json
        );
        let mut req = format!(
            "POST /json_rpc HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
            self.endpoint,
            body.len()
        );
        if let Some((u, p)) = &self.basic_auth {
            let creds = base64_encode(format!("{u}:{p}").as_bytes());
            req.push_str(&format!("Authorization: Basic {creds}\r\n"));
        }
        req.push_str("\r\n");
        req.push_str(&body);

        let mut stream = crate::btc_rpc::connect_tcp_or_socks5(
            &self.endpoint,
            self.socks5_proxy.as_deref(),
            self.timeout_ms,
        )?;
        stream
            .write_all(req.as_bytes())
            .map_err(|e| SwapError::Rpc(format!("write {}: {e}", self.endpoint)))?;

        let mut resp = Vec::new();
        stream
            .read_to_end(&mut resp)
            .map_err(|e| SwapError::Rpc(format!("read {}: {e}", self.endpoint)))?;
        let resp_str = String::from_utf8(resp)
            .map_err(|e| SwapError::Rpc(format!("non-utf8 rpc response: {e}")))?;

        let (headers, resp_body) = resp_str
            .split_once("\r\n\r\n")
            .ok_or_else(|| SwapError::Rpc("malformed HTTP response".to_string()))?;
        let status_line = headers.lines().next().unwrap_or("");
        if !status_line.contains(" 200 ") {
            return Err(SwapError::Rpc(format!("HTTP error: {status_line}")));
        }
        if resp_body.contains(r#""error""#) && !resp_body.contains(r#""error":null"#) {
            return Err(SwapError::Rpc(format!("JSON-RPC error: {resp_body}")));
        }
        Ok(resp_body.to_string())
    }

    /// `get_height` -> current wallet height.
    pub fn get_height(&self) -> Result<u64, SwapError> {
        let resp = self.call_raw("get_height", "{}")?;
        extract_json_u64(&resp, "height")
            .ok_or_else(|| SwapError::Rpc(format!("missing height in response: {resp}")))
    }

    /// `get_address` -> primary wallet address.
    pub fn get_address(&self) -> Result<String, SwapError> {
        let resp = self.call_raw("get_address", r#"{"account_index":0}"#)?;
        extract_json_string(&resp, "address")
            .ok_or_else(|| SwapError::Rpc(format!("missing address in response: {resp}")))
    }

    /// `get_transfers` (incoming) -> list of incoming transfers.
    pub fn get_incoming_transfers(&self) -> Result<Vec<MoneroIncomingTransfer>, SwapError> {
        let resp = self.call_raw("get_transfers", r#"{"in":true,"pool":true}"#)?;
        Ok(parse_incoming_transfers(&resp))
    }

    /// `transfer` -> send `amount_piconero` to `dest_address`, returning `tx_hash`.
    pub fn transfer(&self, dest_address: &str, amount_piconero: u64) -> Result<String, SwapError> {
        let params = format!(
            r#"{{"destinations":[{{"amount":{},"address":"{}"}}],"priority":1,"get_tx_key":true}}"#,
            amount_piconero, dest_address
        );
        let resp = self.call_raw("transfer", &params)?;
        extract_json_string(&resp, "tx_hash")
            .ok_or_else(|| SwapError::Rpc(format!("missing tx_hash in response: {resp}")))
    }

    /// `sweep_all` -> sweep unlocked balance to `dest_address`, returning first `tx_hash`.
    pub fn sweep_all(&self, dest_address: &str) -> Result<String, SwapError> {
        let params = format!(r#"{{"address":"{}","account_index":0}}"#, dest_address);
        let resp = self.call_raw("sweep_all", &params)?;
        extract_json_string(&resp, "tx_hash")
            .or_else(|| extract_first_array_string(&resp, "tx_hash_list"))
            .ok_or_else(|| SwapError::Rpc(format!("missing tx_hash in sweep_all: {resp}")))
    }
}

// ---------------------------------------------------------------------------
// Minimal zero-dependency JSON field extractors for `monero-wallet-rpc`
// ---------------------------------------------------------------------------
fn extract_json_u64(json: &str, key: &str) -> Option<u64> {
    let needle = format!(r#""{}""#, key);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u64>().ok()
}

fn extract_json_string(json: &str, key: &str) -> Option<String> {
    let needle = format!(r#""{}""#, key);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    if !after.starts_with('"') {
        return None;
    }
    let inner = &after[1..];
    let end = inner.find('"')?;
    Some(inner[..end].to_string())
}

fn extract_first_array_string(json: &str, key: &str) -> Option<String> {
    let needle = format!(r#""{}""#, key);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let lb = rest.find('[')?;
    let after = rest[lb + 1..].trim_start();
    if !after.starts_with('"') {
        return None;
    }
    let inner = &after[1..];
    let end = inner.find('"')?;
    Some(inner[..end].to_string())
}

fn parse_incoming_transfers(json: &str) -> Vec<MoneroIncomingTransfer> {
    let mut out = Vec::new();
    let mut search = json;
    while let Some(pos) = search.find(r#""txid""#) {
        // Slice the surrounding JSON object `{ ... }`
        let prefix = &search[..pos];
        let obj_start = prefix.rfind('{').unwrap_or(0);
        let obj_slice = &search[obj_start..];
        let obj_end = match obj_slice.find('}') {
            Some(e) => e + 1,
            None => break,
        };
        let obj = &obj_slice[..obj_end];
        if let (Some(txid), Some(amount), Some(confs)) = (
            extract_json_string(obj, "txid"),
            extract_json_u64(obj, "amount"),
            extract_json_u64(obj, "confirmations"),
        ) {
            let address = extract_json_string(obj, "address").unwrap_or_default();
            out.push(MoneroIncomingTransfer {
                txid,
                amount_piconero: amount,
                confirmations: confs,
                address,
            });
        }
        search = &obj_slice[obj_end..];
    }
    out
}

// ---------------------------------------------------------------------------
// Pair-Agnostic `SwapLeg` Implementation for Monero (`MoneroAdapterLeg`)
// ---------------------------------------------------------------------------

/// Stage C Monero `monero-wallet-rpc` adapter implementing [`SwapLeg`].
#[derive(Clone, Debug)]
pub struct MoneroAdapterLeg {
    pub network: MoneroNetwork,
    /// Shared Ed25519 spend public key `S_lock = S_a + S_b` (32 bytes).
    pub lock_spend_pk: [u8; 32],
    /// Shared Ed25519 view public key `V_lock = V_a + V_b` (32 bytes).
    pub lock_view_pk: [u8; 32],
    /// Destination address for claiming / sweeping the locked XMR once secret `t` is known.
    pub claim_dest_address: String,
    /// Destination address for refund sweep if the swap aborts.
    pub refund_dest_address: String,
    pub min_confs: u64,
    pub rpc: MoneroWalletRpcClient,
}

impl MoneroAdapterLeg {
    pub fn lock_standard_address(&self) -> String {
        encode_monero_standard_address(self.network, &self.lock_spend_pk, &self.lock_view_pk)
    }
}

impl SwapLeg for MoneroAdapterLeg {
    fn leg_id(&self) -> &'static str {
        match self.network {
            MoneroNetwork::Mainnet => "xmr-mainnet-rpc",
            MoneroNetwork::Stagenet => "xmr-stagenet-rpc",
            MoneroNetwork::Testnet => "xmr-testnet-rpc",
        }
    }

    fn asset_symbol(&self) -> &'static str {
        "XMR"
    }

    fn min_confirmations(&self) -> u64 {
        self.min_confs
    }

    fn lock_address(&self) -> Result<String, SwapError> {
        Ok(self.lock_standard_address())
    }

    fn verify_lock(&self, expected_amount: u64) -> Result<LockReceipt, SwapError> {
        let lock_addr = self.lock_standard_address();
        let transfers = self.rpc.get_incoming_transfers()?;
        // Find an incoming transfer matching lock_addr (or any transfer if wallet is dedicated)
        // with at least `expected_amount` piconero.
        let matching = transfers
            .into_iter()
            .filter(|t| {
                t.amount_piconero >= expected_amount
                    && (t.address.is_empty() || t.address == lock_addr)
            })
            .max_by_key(|t| t.confirmations)
            .ok_or_else(|| {
                SwapError::InvalidProof(format!(
                    "no Monero incoming transfer >= {expected_amount} piconero found for {lock_addr}"
                ))
            })?;

        Ok(LockReceipt {
            txid: matching.txid,
            amount_atomic: matching.amount_piconero,
            confirmations: matching.confirmations,
            lock_address: lock_addr,
        })
    }

    fn claim_with_secret(&self, secret: &[u8; 32]) -> Result<ClaimArtifact, SwapError> {
        // Once the combined spend key `(s_a + secret)` is loaded into the lock wallet,
        // sweep_all sends the locked XMR to `claim_dest_address`.
        let tx_hash = self.rpc.sweep_all(&self.claim_dest_address)?;
        Ok(ClaimArtifact {
            txid_or_hex: format!("{}:{}", tx_hash, hex::encode(secret)),
            revealed_secret: Some(*secret),
        })
    }

    fn extract_secret_from_claim(&self, claim: &ClaimArtifact) -> Result<[u8; 32], SwapError> {
        if let Some(s) = claim.revealed_secret {
            return Ok(s);
        }
        let (_, secret_hex) = claim
            .txid_or_hex
            .split_once(':')
            .ok_or_else(|| SwapError::InvalidProof("missing secret in XMR claim artifact".to_string()))?;
        let bytes = hex::decode(secret_hex)
            .map_err(|e| SwapError::InvalidProof(format!("invalid secret hex: {e}")))?;
        if bytes.len() != 32 {
            return Err(SwapError::InvalidProof(format!(
                "expected 32-byte secret, got {}",
                bytes.len()
            )));
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        Ok(out)
    }

    fn build_refund(&self) -> Result<RefundArtifact, SwapError> {
        let tx_hash = self.rpc.sweep_all(&self.refund_dest_address)?;
        Ok(RefundArtifact {
            txid_or_hex: tx_hash,
        })
    }
}
