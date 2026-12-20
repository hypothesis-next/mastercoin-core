//! Zero-dependency HTTP/1.1 JSON-RPC 2.0 client for `bitcoind` / `omnicored`
//! with optional RFC 1928 SOCKS5 proxy support (e.g. Tor `127.0.0.1:9050`).

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpStream};
use std::time::Duration;

use crate::swap_leg::SwapError;

/// Minimal RFC 4648 Base64 encoder for HTTP Basic Auth.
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

/// Connect to `target` (`host:port`) directly or through an RFC 1928 SOCKS5 proxy
/// (such as a local Tor daemon at `127.0.0.1:9050` for `.onion` or privacy-preserving RPC).
/// Host part of a `host:port` target (handles bracketed IPv6 loosely by
/// falling back to the whole string before the last colon).
pub fn target_host(target: &str) -> &str {
    match target.rsplit_once(':') {
        Some((host, _)) => host,
        None => target,
    }
}

/// True when the target host is a Tor `.onion` name.
pub fn is_onion_target(target: &str) -> bool {
    target_host(target).to_ascii_lowercase().ends_with(".onion")
}

/// Connect directly or through a SOCKS5 proxy, with optional RFC 1929
/// username/password authentication carrying a per-session isolation token.
///
/// When `isolation_token` is `Some`, the greeting offers both NO-AUTH (0x00)
/// and USERNAME/PASSWORD (0x02); if the proxy selects 0x02, the token is sent
/// as the RFC 1929 password (username `mastercoin`), so Tor's
/// `IsolateSOCKSAuth` places this connection on a circuit distinct from any
/// other token. A `.onion` target with no proxy configured is refused
/// fail-closed: resolving it directly would leak the name to clearnet DNS.
pub fn connect_tcp_or_socks5_isolated(
    target: &str,
    socks5_proxy: Option<&str>,
    timeout_ms: u64,
    isolation_token: Option<&str>,
) -> Result<TcpStream, SwapError> {
    let timeout = Duration::from_millis(timeout_ms);
    let Some(proxy_addr) = socks5_proxy else {
        if is_onion_target(target) {
            return Err(SwapError::Rpc(format!(
                "refusing .onion target '{target}' without a SOCKS5 proxy (clearnet DNS leak)"
            )));
        }
        let stream = TcpStream::connect(target)
            .map_err(|e| SwapError::Rpc(format!("connect {target}: {e}")))?;
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));
        return Ok(stream);
    };

    let (host, port_str) = target
        .rsplit_once(':')
        .ok_or_else(|| SwapError::Rpc(format!("invalid host:port target '{target}'")))?;
    let port: u16 = port_str
        .parse()
        .map_err(|_| SwapError::Rpc(format!("invalid port in '{target}'")))?;

    let mut stream = TcpStream::connect(proxy_addr)
        .map_err(|e| SwapError::Rpc(format!("connect SOCKS5 {proxy_addr}: {e}")))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    // Greeting: VER=5, methods offered depend on whether an isolation token
    // is present: [0x00] alone, or [0x00, 0x02] (RFC 1929) with a token.
    let greeting: &[u8] = if isolation_token.is_some() {
        &[0x05, 0x02, 0x00, 0x02]
    } else {
        &[0x05, 0x01, 0x00]
    };
    stream
        .write_all(greeting)
        .map_err(|e| SwapError::Rpc(format!("SOCKS5 greeting write: {e}")))?;
    let mut greet_resp = [0u8; 2];
    stream
        .read_exact(&mut greet_resp)
        .map_err(|e| SwapError::Rpc(format!("SOCKS5 greeting read: {e}")))?;
    if greet_resp[0] != 0x05 {
        return Err(SwapError::Rpc(format!(
            "SOCKS5 auth negotiation failed: {:?}",
            greet_resp
        )));
    }
    match greet_resp[1] {
        0x00 => {}
        0x02 => {
            let token = isolation_token.ok_or_else(|| {
                SwapError::Rpc("SOCKS5 proxy requires RFC 1929 auth but no isolation token was supplied".to_string())
            })?;
            let uname: &[u8] = b"mastercoin";
            let passwd = token.as_bytes();
            if uname.len() > 255 || passwd.len() > 255 || passwd.is_empty() {
                return Err(SwapError::Rpc("SOCKS5 RFC 1929 credential length invalid".to_string()));
            }
            let mut auth = vec![0x01, uname.len() as u8];
            auth.extend_from_slice(uname);
            auth.push(passwd.len() as u8);
            auth.extend_from_slice(passwd);
            stream
                .write_all(&auth)
                .map_err(|e| SwapError::Rpc(format!("SOCKS5 RFC1929 auth write: {e}")))?;
            let mut auth_resp = [0u8; 2];
            stream
                .read_exact(&mut auth_resp)
                .map_err(|e| SwapError::Rpc(format!("SOCKS5 RFC1929 auth read: {e}")))?;
            if auth_resp != [0x01, 0x00] {
                return Err(SwapError::Rpc(format!(
                    "SOCKS5 RFC 1929 authentication rejected: {:?}",
                    auth_resp
                )));
            }
        }
        other => {
            return Err(SwapError::Rpc(format!(
                "SOCKS5 proxy selected unsupported auth method 0x{other:02x}"
            )));
        }
    }

    // CONNECT request: VER=5, CMD=1 (CONNECT), RSV=0, ATYP, DST.ADDR, DST.PORT
    let mut req = vec![0x05, 0x01, 0x00];
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        req.push(0x01); // IPv4
        req.extend_from_slice(&ip.octets());
    } else {
        let host_bytes = host.as_bytes();
        if host_bytes.len() > 255 {
            return Err(SwapError::Rpc("SOCKS5 hostname too long".to_string()));
        }
        req.push(0x03); // DOMAINNAME (required for Tor .onion)
        req.push(host_bytes.len() as u8);
        req.extend_from_slice(host_bytes);
    }
    req.extend_from_slice(&port.to_be_bytes());
    stream
        .write_all(&req)
        .map_err(|e| SwapError::Rpc(format!("SOCKS5 connect write: {e}")))?;

    let mut hdr = [0u8; 4];
    stream
        .read_exact(&mut hdr)
        .map_err(|e| SwapError::Rpc(format!("SOCKS5 connect read: {e}")))?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        return Err(SwapError::Rpc(format!(
            "SOCKS5 CONNECT rejected (rep=0x{:02x})",
            hdr[1]
        )));
    }
    // Consume BND.ADDR + BND.PORT
    match hdr[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            stream
                .read_exact(&mut skip)
                .map_err(|e| SwapError::Rpc(format!("SOCKS5 ipv4 tail read: {e}")))?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream
                .read_exact(&mut len)
                .map_err(|e| SwapError::Rpc(format!("SOCKS5 domain len read: {e}")))?;
            let mut skip = vec![0u8; (len[0] as usize) + 2];
            stream
                .read_exact(&mut skip)
                .map_err(|e| SwapError::Rpc(format!("SOCKS5 domain tail read: {e}")))?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            stream
                .read_exact(&mut skip)
                .map_err(|e| SwapError::Rpc(format!("SOCKS5 ipv6 tail read: {e}")))?;
        }
        other => {
            return Err(SwapError::Rpc(format!("SOCKS5 unknown atyp 0x{other:02x}")));
        }
    }
    Ok(stream)
}

/// Backwards-compatible wrapper: no isolation token (see
/// [`connect_tcp_or_socks5_isolated`]). `.onion` targets without a proxy are
/// refused fail-closed, exactly as in the isolated variant.
pub fn connect_tcp_or_socks5(
    target: &str,
    socks5_proxy: Option<&str>,
    timeout_ms: u64,
) -> Result<TcpStream, SwapError> {
    connect_tcp_or_socks5_isolated(target, socks5_proxy, timeout_ms, None)
}

/// Result of a SOCKS5 capability probe (used by the `privacy-check` CLI).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Socks5Probe {
    /// TCP connection to the proxy succeeded.
    pub reachable: bool,
    /// Proxy accepted the NO-AUTH method (0x00).
    pub no_auth_supported: bool,
    /// Proxy accepted the RFC 1929 USERNAME/PASSWORD method (0x02).
    pub rfc1929_supported: bool,
    /// Human-readable failure detail, if any stage failed.
    pub error: Option<String>,
}

/// Probe a SOCKS5 proxy for NO-AUTH and RFC 1929 support without connecting
/// onwards: sends two greetings on separate connections and records which
/// method each selects. Never sends credentials.
pub fn probe_socks5(proxy_addr: &str, timeout_ms: u64) -> Socks5Probe {
    fn probe_one(proxy_addr: &str, timeout: Duration, methods: &[u8]) -> Result<u8, String> {
        let mut stream =
            TcpStream::connect(proxy_addr).map_err(|e| format!("connect SOCKS5 {proxy_addr}: {e}"))?;
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));
        let mut greet = vec![0x05, methods.len() as u8];
        greet.extend_from_slice(methods);
        stream
            .write_all(&greet)
            .map_err(|e| format!("SOCKS5 probe greeting write: {e}"))?;
        let mut resp = [0u8; 2];
        stream
            .read_exact(&mut resp)
            .map_err(|e| format!("SOCKS5 probe greeting read: {e}"))?;
        if resp[0] != 0x05 {
            return Err(format!("SOCKS5 probe: bad version in reply {resp:?}"));
        }
        Ok(resp[1])
    }
    let timeout = Duration::from_millis(timeout_ms);
    let mut probe = Socks5Probe {
        reachable: false,
        no_auth_supported: false,
        rfc1929_supported: false,
        error: None,
    };
    match probe_one(proxy_addr, timeout, &[0x00]) {
        Ok(method) => {
            probe.reachable = true;
            probe.no_auth_supported = method == 0x00;
        }
        Err(e) => {
            probe.error = Some(e);
            return probe;
        }
    }
    match probe_one(proxy_addr, timeout, &[0x02]) {
        Ok(method) => {
            probe.rfc1929_supported = method == 0x02;
        }
        Err(e) => {
            probe.error = Some(e);
        }
    }
    probe
}

/// Summary of an unspent output returned by `bitcoind` `gettxout`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BitcoinTxOutInfo {
    pub confirmations: u64,
    pub value_sats: u64,
    pub script_pubkey_hex: String,
}

/// Zero-dependency HTTP/1.1 JSON-RPC 2.0 client for `bitcoind` / `omnicored`.
#[derive(Clone, Debug)]
pub struct BitcoinRpcClient {
    /// Host and port, e.g. `"127.0.0.1:38332"` (Signet) or `"127.0.0.1:18443"` (Regtest).
    pub endpoint: String,
    pub basic_auth: Option<(String, String)>,
    pub socks5_proxy: Option<String>,
    /// Per-session Tor stream-isolation token (RFC 1929 password), if any.
    pub isolation_token: Option<String>,
    pub timeout_ms: u64,
}

impl BitcoinRpcClient {
    pub fn new(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            basic_auth: None,
            socks5_proxy: None,
            isolation_token: None,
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

    /// Set the per-session Tor stream-isolation token (e.g. `swap:<id>:btc`).
    pub fn with_isolation_token(mut self, token: impl Into<String>) -> Self {
        self.isolation_token = Some(token.into());
        self
    }

    pub fn call_raw(&self, method: &str, params_json: &str) -> Result<String, SwapError> {
        let body = format!(
            r#"{{"jsonrpc":"1.0","id":"mastercoin-swap","method":"{}","params":{}}}"#,
            method, params_json
        );
        let mut req = format!(
            "POST / HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
            self.endpoint,
            body.len()
        );
        if let Some((u, p)) = &self.basic_auth {
            let creds = base64_encode(format!("{u}:{p}").as_bytes());
            req.push_str(&format!("Authorization: Basic {creds}\r\n"));
        }
        req.push_str("\r\n");
        req.push_str(&body);

        let mut stream = connect_tcp_or_socks5_isolated(
            &self.endpoint,
            self.socks5_proxy.as_deref(),
            self.timeout_ms,
            self.isolation_token.as_deref(),
        )?;
        stream
            .write_all(req.as_bytes())
            .map_err(|e| SwapError::Rpc(format!("bitcoind write: {e}")))?;

        let mut resp = Vec::new();
        stream
            .read_to_end(&mut resp)
            .map_err(|e| SwapError::Rpc(format!("bitcoind read: {e}")))?;
        let resp_str = String::from_utf8(resp)
            .map_err(|e| SwapError::Rpc(format!("bitcoind non-utf8: {e}")))?;
        let (headers, resp_body) = resp_str
            .split_once("\r\n\r\n")
            .ok_or_else(|| SwapError::Rpc("malformed bitcoind HTTP response".to_string()))?;
        let status = headers.lines().next().unwrap_or("");
        if !status.contains(" 200 ") {
            return Err(SwapError::Rpc(format!("bitcoind HTTP error: {status}")));
        }
        if resp_body.contains(r#""error""#) && !resp_body.contains(r#""error":null"#) {
            return Err(SwapError::Rpc(format!("bitcoind RPC error: {resp_body}")));
        }
        Ok(resp_body.to_string())
    }

    pub fn get_block_count(&self) -> Result<u64, SwapError> {
        let resp = self.call_raw("getblockcount", "[]")?;
        extract_json_u64(&resp, "result")
            .ok_or_else(|| SwapError::Rpc(format!("missing result in getblockcount: {resp}")))
    }

    /// Query UTXO set (`gettxout <txid> <vout> true`). Returns `None` if spent or unknown.
    pub fn get_tx_out(&self, txid: &str, vout: u32) -> Result<Option<BitcoinTxOutInfo>, SwapError> {
        let params = format!(r#"["{}",{},true]"#, json_escape(txid), vout);
        let resp = self.call_raw("gettxout", &params)?;
        if resp.contains(r#""result":null"#) {
            return Ok(None);
        }
        let confirmations = extract_json_u64(&resp, "confirmations").unwrap_or(0);
        let value_sats = extract_btc_as_sats(&resp, "value")
            .ok_or_else(|| SwapError::Rpc(format!("missing value in gettxout: {resp}")))?;
        let script_pubkey_hex = extract_json_string(&resp, "hex").unwrap_or_default();
        Ok(Some(BitcoinTxOutInfo {
            confirmations,
            value_sats,
            script_pubkey_hex,
        }))
    }

    /// Broadcast a signed raw transaction hex via `sendrawtransaction`, returning its txid.
    pub fn send_raw_transaction(&self, tx_hex: &str) -> Result<String, SwapError> {
        let params = format!(r#"["{}"]"#, json_escape(tx_hex));
        let resp = self.call_raw("sendrawtransaction", &params)?;
        extract_json_string(&resp, "result")
            .ok_or_else(|| SwapError::Rpc(format!("missing txid in sendrawtransaction: {resp}")))
    }

    /// Generate a fresh receiving address (`getnewaddress <label> <address_type>`).
    pub fn get_new_address(&self, label: &str, address_type: &str) -> Result<String, SwapError> {
        let params = format!(r#"["{}","{}"]"#, json_escape(label), json_escape(address_type));
        let resp = self.call_raw("getnewaddress", &params)?;
        extract_json_string(&resp, "result")
            .ok_or_else(|| SwapError::Rpc(format!("missing address in getnewaddress: {resp}")))
    }

    /// Resolve an address's exact `scriptPubKey` bytes via `getaddressinfo` (falling back to `validateaddress`).
    pub fn get_address_script_pubkey(&self, address: &str) -> Result<Vec<u8>, SwapError> {
        let params = format!(r#"["{}"]"#, json_escape(address));
        let resp = self
            .call_raw("getaddressinfo", &params)
            .or_else(|_| self.call_raw("validateaddress", &params))?;
        let spk_hex = extract_json_string(&resp, "scriptPubKey")
            .ok_or_else(|| SwapError::Rpc(format!("missing scriptPubKey in address info: {resp}")))?;
        mastercoin_wire::hex::decode(&spk_hex)
            .map_err(|e| SwapError::Rpc(format!("invalid scriptPubKey hex: {e}")))
    }

    /// Send exact satoshis to `address` via `sendtoaddress`, returning the broadcast txid.
    pub fn send_to_address(&self, address: &str, amount_sats: u64) -> Result<String, SwapError> {
        let btc_str = format_sats_as_btc(amount_sats);
        let params = format!(r#"["{}",{}]"#, json_escape(address), btc_str);
        let resp = self.call_raw("sendtoaddress", &params)?;
        extract_json_string(&resp, "result")
            .ok_or_else(|| SwapError::Rpc(format!("missing txid in sendtoaddress: {resp}")))
    }

    /// Fetch raw serialized transaction hex (`getrawtransaction <txid> false [blockhash]`).
    /// Passing `Some(block_hash)` allows standard `bitcoind` nodes (`-txindex=0`) to serve
    /// confirmed transactions without requiring a global transaction index.
    pub fn get_raw_transaction_hex_in_block(
        &self,
        txid: &str,
        block_hash: Option<&str>,
    ) -> Result<String, SwapError> {
        let params = match block_hash.filter(|s| !s.is_empty()) {
            Some(bh) => format!(r#"["{}",false,"{}"]"#, json_escape(txid), json_escape(bh)),
            None => format!(r#"["{}",false]"#, json_escape(txid)),
        };        let resp = self.call_raw("getrawtransaction", &params)?;
        extract_json_string(&resp, "result")
            .ok_or_else(|| SwapError::Rpc(format!("missing hex in getrawtransaction: {resp}")))
    }

    /// Fetch raw serialized transaction hex (`getrawtransaction <txid> false`).
    pub fn get_raw_transaction_hex(&self, txid: &str) -> Result<String, SwapError> {
        self.get_raw_transaction_hex_in_block(txid, None)
    }

    /// Query confirmation count for a transaction (`getrawtransaction <txid> true [blockhash]`).
    /// Returns `0` if the transaction is currently in the mempool (unconfirmed).
    pub fn get_raw_transaction_confirmations_in_block(
        &self,
        txid: &str,
        block_hash: Option<&str>,
    ) -> Result<u64, SwapError> {
        let params = match block_hash.filter(|s| !s.is_empty()) {
            Some(bh) => format!(r#"["{}",true,"{}"]"#, json_escape(txid), json_escape(bh)),
            None => format!(r#"["{}",true]"#, json_escape(txid)),
        };        let resp = self.call_raw("getrawtransaction", &params)?;
        Ok(extract_json_u64(&resp, "confirmations").unwrap_or(0))
    }

    /// Query confirmation count for a transaction (`getrawtransaction <txid> true`).
    pub fn get_raw_transaction_confirmations(&self, txid: &str) -> Result<u64, SwapError> {
        self.get_raw_transaction_confirmations_in_block(txid, None)
    }
    /// Locate the `(vout, value_sats)` in `txid` matching `expected_spk` by deserializing the raw tx.
    pub fn find_vout_for_script_pubkey(
        &self,
        txid: &str,
        expected_spk: &[u8],
    ) -> Result<(u32, u64), SwapError> {
        let raw_hex = self.get_raw_transaction_hex(txid)?;
        let raw_bytes = mastercoin_wire::hex::decode(&raw_hex)
            .map_err(|e| SwapError::Rpc(format!("invalid raw tx hex: {e}")))?;
        let tx = mastercoin_wire::tx::Transaction::deserialize(&raw_bytes)
            .map_err(|e| SwapError::Rpc(format!("deserialize raw tx {txid}: {e}")))?;
        for (idx, out) in tx.outputs.iter().enumerate() {
            if out.script_pubkey == expected_spk {
                return Ok((idx as u32, out.value));
            }
        }
        Err(SwapError::InvalidProof(format!(
            "tx {txid} has no output matching expected scriptPubKey"
        )))
    }

    /// Query `getblockhash <height>`.
    pub fn get_block_hash(&self, height: u64) -> Result<String, SwapError> {
        let params = format!("[{height}]");
        let resp = self.call_raw("getblockhash", &params)?;
        extract_json_string(&resp, "result")
            .ok_or_else(|| SwapError::Rpc(format!("missing hash in getblockhash: {resp}")))
    }

    /// Return txids in a block (`getblock <hash> 1`).
    pub fn get_block_txids(&self, block_hash: &str) -> Result<Vec<String>, SwapError> {
        let params = format!(r#"["{}",1]"#, json_escape(block_hash));
        let resp = self.call_raw("getblock", &params)?;
        Ok(extract_json_string_array(&resp, "tx"))
    }

    /// Return current mempool txids (`getrawmempool false`).
    pub fn get_raw_mempool(&self) -> Result<Vec<String>, SwapError> {
        let resp = self.call_raw("getrawmempool", "[false]")?;
        Ok(extract_json_string_array(&resp, "result"))
    }

    /// Scan mempool and blocks from `start_height..=tip` for a transaction spending
    /// `(funding_txid, funding_vout)`, returning `(spending_txid, confirming_block_hash)`.
    /// Passes each candidate block's `block_hash` to `getrawtransaction` so standard `bitcoind`
    /// nodes running with `-txindex=0` succeed without error.
    pub fn find_spending_txid_with_block(        &self,
        funding_txid: &str,
        funding_vout: u32,
        start_height: u64,
    ) -> Result<Option<(String, Option<String>)>, SwapError> {
        let target_outpoint = mastercoin_wire::tx::OutPoint::from_display_hex(funding_txid, funding_vout)
            .map_err(|e| SwapError::InvalidProof(format!("invalid funding_txid: {e}")))?;

        let check_txid = |txid: &str, bhash: Option<&str>| -> bool {
            let Ok(raw_hex) = self.get_raw_transaction_hex_in_block(txid, bhash) else {                return false;
            };
            let Ok(raw) = mastercoin_wire::hex::decode(&raw_hex) else {
                return false;
            };
            let Ok(tx) = mastercoin_wire::tx::Transaction::deserialize(&raw) else {
                return false;
            };
            tx.inputs
                .iter()
                .any(|inp| inp.previous_output == target_outpoint)
        };

        if let Ok(mempool) = self.get_raw_mempool() {
            for txid in mempool {
                if check_txid(&txid, None) {
                    return Ok(Some((txid, None)));                }
            }
        }
        let tip = self.get_block_count()?;
        let from = start_height.min(tip);
        for h in (from..=tip).rev() {
            let bhash = self.get_block_hash(h)?;
            for txid in self.get_block_txids(&bhash)? {
                if check_txid(&txid, Some(&bhash)) {
                    return Ok(Some((txid, Some(bhash))));                }
            }
        }
        Ok(None)
    }

    /// Scan mempool and blocks from `start_height..=tip` for a transaction spending `(funding_txid, funding_vout)`.
    pub fn find_spending_txid(
        &self,
        funding_txid: &str,
        funding_vout: u32,
        start_height: u64,
    ) -> Result<Option<String>, SwapError> {
        Ok(self
            .find_spending_txid_with_block(funding_txid, funding_vout, start_height)?
            .map(|(txid, _)| txid))
    }
    /// Mine `blocks` on regtest (`generatetoaddress <blocks> <address>`).
    pub fn generate_to_address(&self, blocks: u32, address: &str) -> Result<Vec<String>, SwapError> {
        let params = format!(r#"[{},"{}"]"#, blocks, json_escape(address));
        let resp = self.call_raw("generatetoaddress", &params)?;
        Ok(extract_json_string_array(&resp, "result"))
    }

    /// Query Omni / Mastercoin property balance at `address` via `omni_getbalance`, returning base atomic units
    /// (8-decimal willets when the returned `"balance"` string contains `'.'`, or integer units for indivisible tokens).
    pub fn omni_get_balance_atomic(&self, address: &str, property_id: u32) -> Result<u64, SwapError> {
        let params = format!(r#"["{}",{}]"#, json_escape(address), property_id);
        let resp = self.call_raw("omni_getbalance", &params)?;
        let bal_str = extract_json_string(&resp, "balance")
            .ok_or_else(|| SwapError::Rpc(format!("missing balance in omni_getbalance: {resp}")))?;
        parse_omni_balance_atomic(&bal_str)
    }

    /// Send an Omni / Mastercoin property via `omni_send <from> <to> <property_id> <amount_str>`.
    pub fn omni_send(
        &self,
        from_address: &str,
        to_address: &str,
        property_id: u32,
        amount_str: &str,
    ) -> Result<String, SwapError> {
        let params = format!(
            r#"["{}","{}",{},"{}"]"#,
            json_escape(from_address),
            json_escape(to_address),
            property_id,
            json_escape(amount_str)
        );
        let resp = self.call_raw("omni_send", &params)?;
        extract_json_string(&resp, "result")
            .ok_or_else(|| SwapError::Rpc(format!("missing txid in omni_send: {resp}")))
    }

    /// Inspect an Omni / Mastercoin transaction via `omni_gettransaction <txid>`.
    /// Returns `Ok(Some((valid, property_id, amount_atomic, confirmations)))` when `omnicored`
    /// returns a structured Omni transaction object, or `Ok(None)` when the endpoint does not
    /// return an Omni transaction object.
    pub fn omni_get_transaction_info(
        &self,
        txid: &str,
    ) -> Result<Option<(bool, u32, u64, u64)>, SwapError> {
        let params = format!(r#"["{}"]"#, json_escape(txid));
        let Ok(resp) = self.call_raw("omni_gettransaction", &params) else {
            return Ok(None);
        };
        let valid = if resp.contains(r#""valid":true"#) || resp.contains(r#""valid": true"#) {
            true
        } else if resp.contains(r#""valid":false"#) || resp.contains(r#""valid": false"#) {
            false
        } else {
            return Ok(None);
        };
        let pid = extract_json_u64(&resp, "propertyid")
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0);
        let amount = extract_json_string(&resp, "amount")
            .and_then(|s| parse_omni_balance_atomic(&s).ok())
            .unwrap_or(0);
        let confs = extract_json_u64(&resp, "confirmations").unwrap_or(0);
        Ok(Some((valid, pid, amount, confs)))
    }
}

fn parse_omni_balance_atomic(s: &str) -> Result<u64, SwapError> {
    let trimmed = s.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') {
        return Err(SwapError::Rpc(format!("invalid omni balance '{s}'")));
    }
    if let Some((whole_s, frac_s)) = trimmed.split_once('.') {
        if frac_s.len() > 8 || !frac_s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(SwapError::Rpc(format!("invalid omni fractional balance '{s}'")));
        }
        let whole: u64 = whole_s
            .parse()
            .map_err(|_| SwapError::Rpc(format!("invalid omni whole balance '{s}'")))?;
        let mut frac_padded = String::with_capacity(8);
        frac_padded.push_str(frac_s);
        while frac_padded.len() < 8 {
            frac_padded.push('0');
        }
        let frac: u64 = frac_padded
            .parse()
            .map_err(|_| SwapError::Rpc(format!("invalid omni frac '{s}'")))?;
        whole
            .checked_mul(100_000_000)
            .and_then(|v| v.checked_add(frac))
            .ok_or_else(|| SwapError::Rpc(format!("omni balance overflow '{s}'")))
    } else {
        trimmed
            .parse::<u64>()
            .map_err(|_| SwapError::Rpc(format!("invalid indivisible omni balance '{s}'")))
    }}

/// Escape a string for safe inclusion inside a JSON string literal.
fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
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

/// Format satoshis as an exact 8-decimal BTC JSON number string (no float precision loss).
pub fn format_sats_as_btc(sats: u64) -> String {
    let whole = sats / 100_000_000;
    let frac = sats % 100_000_000;
    format!("{whole}.{frac:08}")
}

fn extract_json_string_array(json: &str, key: &str) -> Vec<String> {
    let needle = format!(r#""{}""#, key);
    let Some(idx) = json.find(&needle) else {
        return Vec::new();
    };
    let rest = &json[idx + needle.len()..];
    let Some(lb) = rest.find('[') else {
        return Vec::new();
    };
    let after = &rest[lb + 1..];
    let Some(rb) = after.find(']') else {
        return Vec::new();
    };
    let inside = &after[..rb];
    let mut out = Vec::new();
    let mut chars = inside.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '"' {
            let mut s = String::new();
            while let Some(ch) = chars.next() {
                if ch == '"' {
                    break;
                }
                s.push(ch);
            }
            if !s.is_empty() {
                out.push(s);
            }
        }
    }
    out
}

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

/// Parse a decimal BTC JSON value (e.g. `0.00100000` or `1.5`) into exact satoshis without float rounding.
fn extract_btc_as_sats(json: &str, key: &str) -> Option<u64> {
    let needle = format!(r#""{}""#, key);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    let token: String = after
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    if token.is_empty() {
        return None;
    }
    let (whole_str, frac_str) = match token.split_once('.') {
        Some((w, f)) => (w, f),
        None => (token.as_str(), ""),
    };
    let whole: u64 = if whole_str.is_empty() {
        0
    } else {
        whole_str.parse().ok()?
    };
    let mut frac_padded = String::with_capacity(8);
    for ch in frac_str.chars().take(8) {
        frac_padded.push(ch);
    }
    while frac_padded.len() < 8 {
        frac_padded.push('0');
    }
    let frac: u64 = frac_padded.parse().ok()?;
    whole.checked_mul(100_000_000)?.checked_add(frac)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_json_escape_prevents_rpc_injection() {
        let malicious = "aa\",true],\"method\":\"sendtoaddress\"\n\t\\";
        let escaped = json_escape(malicious);
        assert!(!escaped.contains("\n"));
        assert!(!escaped.contains("\t"));
        assert_eq!(
            escaped,
            r#"aa\",true],\"method\":\"sendtoaddress\"\n\t\\"#
        );
    }
}

#[cfg(test)]
mod socks5_isolation_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    /// Spawn a one-shot mock SOCKS5 server that selects `method`; when the
    /// method is 0x02 it also performs the RFC 1929 sub-negotiation and
    /// returns the received (username, password). Then it answers CONNECT
    /// with a success reply bound to 127.0.0.1:0.
    fn mock_socks5(method: u8) -> (String, thread::JoinHandle<Option<(String, String)>>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock socks5");
        let addr = listener.local_addr().expect("local addr").to_string();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut greet = [0u8; 2];
            stream.read_exact(&mut greet).expect("greet hdr");
            assert_eq!(greet[0], 0x05);
            let nmethods = greet[1] as usize;
            let mut methods = vec![0u8; nmethods];
            stream.read_exact(&mut methods).expect("greet methods");
            assert!(methods.contains(&method), "client must offer selected method");
            stream.write_all(&[0x05, method]).expect("greet resp");
            let mut creds = None;
            if method == 0x02 {
                let mut hdr = [0u8; 2];
                stream.read_exact(&mut hdr).expect("rfc1929 hdr");
                assert_eq!(hdr[0], 0x01);
                let mut uname = vec![0u8; hdr[1] as usize];
                stream.read_exact(&mut uname).expect("rfc1929 uname");
                let mut plen = [0u8; 1];
                stream.read_exact(&mut plen).expect("rfc1929 plen");
                let mut passwd = vec![0u8; plen[0] as usize];
                stream.read_exact(&mut passwd).expect("rfc1929 passwd");
                stream.write_all(&[0x01, 0x00]).expect("rfc1929 resp");
                creds = Some((
                    String::from_utf8(uname).expect("uname utf8"),
                    String::from_utf8(passwd).expect("passwd utf8"),
                ));
            }
            // CONNECT request
            let mut hdr = [0u8; 4];
            stream.read_exact(&mut hdr).expect("connect hdr");
            assert_eq!(hdr[1], 0x01);
            match hdr[3] {
                0x01 => {
                    let mut skip = [0u8; 6];
                    stream.read_exact(&mut skip).expect("ipv4 tail");
                }
                0x03 => {
                    let mut len = [0u8; 1];
                    stream.read_exact(&mut len).expect("domain len");
                    let mut skip = vec![0u8; (len[0] as usize) + 2];
                    stream.read_exact(&mut skip).expect("domain tail");
                }
                other => panic!("unexpected atyp {other}"),
            }
            stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .expect("connect resp");
            creds
        });
        (addr, handle)
    }

    #[test]
    fn socks5_no_auth_still_works() {
        let (proxy, handle) = mock_socks5(0x00);
        let stream = connect_tcp_or_socks5("127.0.0.1:8332", Some(&proxy), 5_000);
        assert!(stream.is_ok(), "no-auth connect failed: {:?}", stream.err());
        assert_eq!(handle.join().expect("join"), None);
    }

    #[test]
    fn socks5_rfc1929_isolation_token_sent_as_password() {
        let (proxy, handle) = mock_socks5(0x02);
        let stream = connect_tcp_or_socks5_isolated(
            "example.onion:8332",
            Some(&proxy),
            5_000,
            Some("swap:abc123:btc"),
        );
        assert!(stream.is_ok(), "rfc1929 connect failed: {:?}", stream.err());
        let creds = handle.join().expect("join").expect("creds recorded");
        assert_eq!(creds.0, "mastercoin");
        assert_eq!(creds.1, "swap:abc123:btc");
    }

    #[test]
    fn onion_target_refused_without_proxy() {
        let err = connect_tcp_or_socks5("abcdefghijklmnop.onion:8332", None, 500)
            .expect_err("onion without proxy must be refused");
        assert!(format!("{err}").contains(".onion"), "unexpected error: {err}");
        let err2 = connect_tcp_or_socks5_isolated("abcdefghijklmnop.onion:8332", None, 500, Some("tok"))
            .expect_err("isolated onion without proxy must be refused");
        assert!(format!("{err2}").contains(".onion"));
    }

    #[test]
    fn probe_reports_methods() {
        let (proxy, handle) = mock_socks5(0x00);
        // probe opens two connections; the one-shot mock serves the first.
        // Use a dedicated listener pair instead: accept the no-auth probe only.
        drop(handle);
        drop(proxy);
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind probe mock");
        let addr = listener.local_addr().expect("addr").to_string();
        let server = thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut greet = [0u8; 2];
                stream.read_exact(&mut greet).expect("hdr");
                let mut methods = vec![0u8; greet[1] as usize];
                stream.read_exact(&mut methods).expect("methods");
                let selected = methods[0];
                stream.write_all(&[0x05, selected]).expect("resp");
            }
        });
        let probe = probe_socks5(&addr, 5_000);
        server.join().expect("server join");
        assert!(probe.reachable);
        assert!(probe.no_auth_supported);
        assert!(probe.rfc1929_supported);
    }
}
