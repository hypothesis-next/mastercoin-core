//! Authenticated HTTP/1.1 JSON-RPC client for `mastercoin-proxy` (Track 2a).

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct ProxyRpcClient {
    pub proxy_addr: SocketAddr,
    pub api_key: String,
    pub timeout: Duration,
}

#[derive(Debug, Clone)]
pub struct RpcRawResponse {
    pub status_code: u16,
    pub body: String,
}

impl ProxyRpcClient {
    pub fn new(proxy_addr: SocketAddr, api_key: impl Into<String>) -> Self {
        Self {
            proxy_addr,
            api_key: api_key.into(),
            timeout: Duration::from_secs(10),
        }
    }

    /// Execute a single JSON-RPC call against `mastercoin-proxy` with `Authorization: Bearer`.
    pub fn call(&self, method: &str, params_json: &str) -> Result<RpcRawResponse, String> {
        let payload = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"{}\",\"params\":{}}}",
            method, params_json
        );
        let req = format!(
            "POST / HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            self.proxy_addr,
            self.api_key,
            payload.len(),
            payload
        );

        let mut stream = TcpStream::connect_timeout(&self.proxy_addr, self.timeout)
            .map_err(|e| format!("connect to proxy {} failed: {}", self.proxy_addr, e))?;
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));

        stream
            .write_all(req.as_bytes())
            .and_then(|_| stream.flush())
            .map_err(|e| format!("proxy write failed: {}", e))?;

        let mut raw = Vec::new();
        stream
            .read_to_end(&mut raw)
            .map_err(|e| format!("proxy read failed: {}", e))?;

        let text = String::from_utf8(raw).map_err(|_| "non-UTF8 proxy response".to_string())?;
        let (head, body) = text
            .split_once("\r\n\r\n")
            .ok_or_else(|| "malformed HTTP response from proxy".to_string())?;
        let status_code = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| "invalid HTTP status line from proxy".to_string())?;

        Ok(RpcRawResponse {
            status_code,
            body: body.to_string(),
        })
    }

    pub fn get_info(&self) -> Result<RpcRawResponse, String> {
        self.call("omni_getinfo", "[]")
    }

    pub fn get_property(&self, property_id: u32) -> Result<RpcRawResponse, String> {
        self.call("omni_getproperty", &format!("[{}]", property_id))
    }

    pub fn get_all_balances_for_id(&self, property_id: u32) -> Result<RpcRawResponse, String> {
        self.call("omni_getallbalancesforid", &format!("[{}]", property_id))
    }

    pub fn get_balance(&self, address: &str, property_id: u32) -> Result<RpcRawResponse, String> {
        self.call(
            "omni_getbalance",
            &format!("[\"{}\",{}]", address, property_id),
        )
    }

    pub fn estimate_smart_fee(&self, conf_target: u32) -> Result<RpcRawResponse, String> {
        self.call("estimatesmartfee", &format!("[{}]", conf_target))
    }

    /// Broadcast a signed raw transaction via `sendrawtransaction` (never retried by proxy).
    pub fn send_raw_transaction(&self, raw_tx_hex: &str) -> Result<RpcRawResponse, String> {
        self.call("sendrawtransaction", &format!("[\"{}\"]", raw_tx_hex))
    }
}
