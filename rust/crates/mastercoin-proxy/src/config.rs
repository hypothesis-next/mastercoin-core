//! Configuration and startup security invariants for `mastercoin-proxy`
//! (`doc/mastercoin/OMNILAB-EVAL.md` §2(a)).

use std::net::SocketAddr;

use mastercoin_wire::hex;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyClass {
    Read,
    Broadcast,
}

#[derive(Debug, Clone)]
pub struct KeyEntry {
    pub id: String,
    /// SHA-256 digest of the raw API key (stored hashed at rest).
    pub key_hash: [u8; 32],
    pub allow_read: bool,
    pub allow_broadcast: bool,
    pub read_per_min: u32,
    pub broadcast_per_min: u32,
}

impl KeyEntry {
    pub fn from_hash_hex(
        id: impl Into<String>,
        hash_hex: &str,
        allow_read: bool,
        allow_broadcast: bool,
        read_per_min: u32,
        broadcast_per_min: u32,
    ) -> Result<Self, String> {
        let raw = hex::decode(hash_hex).map_err(|e| format!("invalid key hash hex: {}", e))?;
        if raw.len() != 32 {
            return Err(format!("key hash must be 32 bytes, got {}", raw.len()));
        }
        let mut key_hash = [0u8; 32];
        key_hash.copy_from_slice(&raw);
        Ok(Self {
            id: id.into(),
            key_hash,
            allow_read,
            allow_broadcast,
            read_per_min,
            broadcast_per_min,
        })
    }

    pub fn allows(&self, class: KeyClass) -> bool {
        match class {
            KeyClass::Read => self.allow_read,
            KeyClass::Broadcast => self.allow_broadcast,
        }
    }
}

#[derive(Debug, Clone)]
pub struct LimitsConfig {
    /// Max HTTP request body size in bytes (default 1 MB per OMNILAB-EVAL.md §2(a)).
    pub request_bytes: usize,
    /// Max upstream HTTP response body size in bytes (default 8 MB).
    pub response_bytes: usize,
    /// Per-request read/write deadline in milliseconds (default 10,000 ms).
    pub deadline_ms: u64,
    /// Global concurrent in-flight request cap (default 64).
    pub max_inflight: usize,
    /// Per-source-IP read quota per minute (default 600).
    pub ip_read_per_min: u32,
    /// Per-source-IP broadcast quota per minute (default 60).
    pub ip_broadcast_per_min: u32,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            request_bytes: 1_048_576,
            response_bytes: 8_388_608,
            deadline_ms: 10_000,
            max_inflight: 64,
            ip_read_per_min: 600,
            ip_broadcast_per_min: 60,
        }
    }
}

#[derive(Debug, Clone)]
pub struct BroadcastConfig {
    /// Minimum fee rate sanity floor in sat/vB (default 1).
    pub min_fee_rate_sat_vb: u64,
    /// Maximum raw transaction size in bytes (default 100,000).
    pub max_tx_bytes: usize,
}

impl Default for BroadcastConfig {
    fn default() -> Self {
        Self {
            min_fee_rate_sat_vb: 1,
            max_tx_bytes: 100_000,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ZmqConfig {
    pub upstream_addr: SocketAddr,
    pub bind_addr: SocketAddr,
    pub max_msg_per_sec: u32,
    /// Allow non-loopback bind (e.g. WireGuard interface); never expose on public internet.
    pub allow_private_non_loopback: bool,
}

#[derive(Debug, Clone)]
pub struct ProxyConfig {
    pub listen_addr: SocketAddr,
    /// Must be true to bind a non-loopback address (confirms TLS 1.2+ reverse proxy in front).
    pub behind_tls_proxy: bool,
    pub backend_addr: SocketAddr,
    /// Backend RPC credentials (`user:pass`), loaded from file or env — never defaulted.
    pub backend_rpc_auth: String,
    pub keys: Vec<KeyEntry>,
    pub limits: LimitsConfig,
    pub broadcast: BroadcastConfig,
    pub zmq: Option<ZmqConfig>,
}

impl ProxyConfig {
    /// Enforce security invariants from `OMNILAB-EVAL.md` §2(a) before binding any socket.
    pub fn validate(&self) -> Result<(), String> {
        if self.keys.is_empty() {
            return Err("refusing to start without configured client API keys".to_string());
        }
        for (i, k) in self.keys.iter().enumerate() {
            if k.id.trim().is_empty()
                || k.id.chars().any(|c| c.is_control() || c.is_whitespace())
            {
                return Err(format!("invalid empty or control-character key id at index {}", i));
            }
            if self.keys[..i].iter().any(|prev| prev.id == k.id) {
                return Err(format!("duplicate API key id '{}' in ProxyConfig", k.id));
            }
        }
        if self.backend_rpc_auth.trim().is_empty()
            || !self.backend_rpc_auth.contains(':')
            || self.backend_rpc_auth.contains('\r')
            || self.backend_rpc_auth.contains('\n')
        {
            return Err(
                "refusing to start without valid backend RPC credentials (user:pass via file or env)"
                    .to_string(),
            );
        }
        if self.backend_rpc_auth == "test:test" {
            return Err("refusing to start with default 'test:test' backend credentials".to_string());
        }
        if !self.listen_addr.ip().is_loopback() && !self.behind_tls_proxy {
            return Err(format!(
                "refusing to bind non-loopback {} without --behind-tls-proxy (TLS 1.2+ termination required)",
                self.listen_addr
            ));
        }
        if self.limits.request_bytes == 0 || self.limits.response_bytes == 0 {
            return Err("request_bytes and response_bytes must be > 0".to_string());
        }
        if self.limits.max_inflight == 0 {
            return Err("max_inflight must be > 0".to_string());
        }
        if let Some(ref zmq) = self.zmq {
            if !zmq.bind_addr.ip().is_loopback() && !zmq.allow_private_non_loopback {
                return Err(format!(
                    "refusing to bind ZMQ re-publisher on non-loopback {} without private-interface opt-in",
                    zmq.bind_addr
                ));
            }
        }
        Ok(())
    }
}
