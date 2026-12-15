//! Loopback-only local daemon discovery, auto-token generation, and process supervision
//! for `mastercoin-desktop --managed`.

use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use mastercoin_escrow::privacy::fill_os_random;

use crate::{is_loopback_addr, DesktopConfig};

/// Generates a fresh 256-bit (64 lowercase hex chars) loopback Bearer token.
pub fn generate_random_hex_32() -> Result<String, String> {
    let mut bytes = [0u8; 32];
    fill_os_random(&mut bytes)?;
    let mut out = String::with_capacity(64);
    for b in bytes {
        out.push_str(&format!("{:02x}", b));
    }
    Ok(out)
}

/// Validates a `--pool-addr` target for managed `mastercoin-shielded-wallet`.
///
/// Accepts either:
/// - a loopback `SocketAddr` (`127.0.0.1:port` or `[::1]:port`), returning `use_socks5 = false`
///   (since Tor exits reject `127.0.0.1` by default), or
/// - a Tor v3 `.onion:port` hidden service when `socks5_proxy.is_some()`, returning `use_socks5 = true`
///   (fail-closed if `--socks5` is not configured, per RFC 7686).
pub fn validate_pool_target(
    pool_addr: &str,
    socks5_proxy: Option<SocketAddr>,
) -> Result<bool, String> {
    let trimmed = pool_addr.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return Err("invalid --pool-addr (empty or contains whitespace/control chars)".to_string());
    }
    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        if !is_loopback_addr(&sock) {
            return Err(format!(
                "refusing non-loopback clearnet --pool-addr {} (use loopback or .onion with --socks5)",
                sock
            ));
        }
        return Ok(false);
    }
    // Check host:port form for RFC 7686 .onion hidden service.
    let Some((host, port_str)) = trimmed.rsplit_once(':') else {
        return Err(format!("invalid --pool-addr '{}' (expected host:port)", trimmed));
    };
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("invalid port in --pool-addr '{}'", trimmed))?;
    if port == 0 {
        return Err(format!("invalid port 0 in --pool-addr '{}'", trimmed));
    }
    let lower_host = host.to_ascii_lowercase();
    if lower_host.ends_with(".onion") && lower_host.len() > ".onion".len() {
        let valid_chars = lower_host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
        if !valid_chars || lower_host.starts_with('.') || lower_host.contains("..") {
            return Err(format!("invalid .onion hostname in --pool-addr '{}'", trimmed));
        }
        if socks5_proxy.is_none() {
            return Err(format!(
                "refusing .onion --pool-addr '{}' without --socks5 <127.0.0.1:port> (fail-closed RFC 7686)",
                trimmed
            ));
        }
        return Ok(true);
    }
    Err(format!(
        "refusing non-loopback --pool-addr '{}' (use loopback SocketAddr or .onion:port with --socks5)",
        trimmed
    ))
}

/// Locates a sibling Mastercoin binary next to `mastercoin-desktop` first,
/// falling back to `PATH`. Automatically appends `.exe` on Windows.
pub fn find_sibling_binary(base_name: &str) -> Option<PathBuf> {
    #[cfg(windows)]
    let bin_name = if base_name.ends_with(".exe") {
        base_name.to_string()
    } else {
        format!("{}.exe", base_name)
    };
    #[cfg(not(windows))]
    let bin_name = base_name.to_string();

    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let candidate = dir.join(&bin_name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let candidate = dir.join(&bin_name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn tcp_reachable(addr: SocketAddr) -> bool {
    TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok()
}

/// Supervises child daemons started by `mastercoin-desktop --managed`.
/// All spawned children are cleanly terminated on `Drop`.
pub struct ManagedDaemons {
    children: Vec<(String, Child)>,
}

impl ManagedDaemons {
    pub fn start(cfg: &mut DesktopConfig, pool_addr: &str) -> Result<Self, String> {
        cfg.validate()?;
        let use_socks5 = validate_pool_target(pool_addr, cfg.socks5_proxy)?;

        let mut children = Vec::new();

        // Ensure a fresh 256-bit loopback Bearer token exists for managed shielded wallet.
        if cfg.shielded_token_hex.is_none() {
            cfg.shielded_token_hex = Some(generate_random_hex_32()?);
        }

        // Auto-start mastercoin-shielded-wallet if not already listening.
        if !tcp_reachable(cfg.shielded_addr) {
            if let Some(bin) = find_sibling_binary("mastercoin-shielded-wallet") {
                let tok = cfg.shielded_token_hex.as_deref().unwrap_or("");
                let mut cmd = Command::new(&bin);
                cmd.args([
                    "--bind",
                    &cfg.shielded_addr.to_string(),
                    "--pool",
                    pool_addr.trim(),
                    "--token-hex",
                    tok,
                    "--network",
                    &cfg.network,
                ]);
                if let Some(ref wf) = cfg.shielded_wallet_file {
                    let pass = cfg
                        .shielded_wallet_passphrase
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            "--shielded-wallet-file requires MASTERCOIN_SHIELDED_PASSPHRASE env"
                                .to_string()
                        })?;
                    cmd.arg("--wallet-file").arg(wf);
                    // Pass passphrase via environment (never CLI argv / ps table).
                    cmd.env("MASTERCOIN_SHIELDED_PASSPHRASE", pass);
                }
                if use_socks5 {
                    if let Some(socks5) = cfg.socks5_proxy {
                        cmd.args(["--socks5", &socks5.to_string()]);
                    }
                }
                match cmd
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                {
                    Ok(child) => {
                        let persistence_note = match cfg.shielded_wallet_file {
                            Some(ref wf) => format!(" [encrypted wallet: {}]", wf.display()),
                            None => " [EPHEMERAL in-memory — use Shielded Layer -> Backup Wallet before closing!]".to_string(),
                        };
                        println!(
                            "  [managed] started mastercoin-shielded-wallet (pid {}) on {}{}{}",
                            child.id(),
                            cfg.shielded_addr,
                            if use_socks5 {
                                cfg.socks5_proxy
                                    .map(|s| format!(" via Tor SOCKS5 {}", s))
                                    .unwrap_or_default()
                            } else {
                                String::new()
                            },
                            persistence_note,
                        );
                        children.push(("mastercoin-shielded-wallet".to_string(), child));
                    }
                    Err(e) => {
                        eprintln!(
                            "  [managed] warning: failed to launch {}: {}",
                            bin.display(),
                            e
                        );
                    }
                }
            } else {
                eprintln!("  [managed] note: mastercoin-shielded-wallet binary not found next to executable or in PATH");
            }
        }

        Ok(Self { children })
    }

    pub fn stop_all(&mut self) {
        for (_name, mut child) in self.children.drain(..) {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for ManagedDaemons {
    fn drop(&mut self) {
        self.stop_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_hex_token_is_64_lowercase_hex_and_unique() {
        let t1 = generate_random_hex_32().unwrap();
        let t2 = generate_random_hex_32().unwrap();
        assert_eq!(t1.len(), 64);
        assert_eq!(t2.len(), 64);
        assert!(t1.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        assert_ne!(t1, t2);
    }

    #[test]
    fn sibling_binary_lookup_returns_none_for_missing_binary() {
        assert!(find_sibling_binary("definitely-not-a-real-mastercoin-binary-xyz").is_none());
    }

    #[test]
    fn pool_target_allows_loopback_and_tor_onion_fail_closed() {
        let socks = Some("127.0.0.1:9050".parse().unwrap());
        assert_eq!(validate_pool_target("127.0.0.1:18700", None).unwrap(), false);
        assert_eq!(validate_pool_target("127.0.0.1:18700", socks).unwrap(), false);

        // .onion requires --socks5 (fail-closed RFC 7686)
        assert!(validate_pool_target("mastercoinpooltest123456.onion:18700", None).is_err());
        assert_eq!(
            validate_pool_target("mastercoinpooltest123456.onion:18700", socks).unwrap(),
            true
        );

        // Non-loopback clearnet IPs and hostnames rejected
        assert!(validate_pool_target("192.168.1.5:18700", socks).is_err());
        assert!(validate_pool_target("pool.example.com:18700", socks).is_err());
        assert!(validate_pool_target("bad.onion:0", socks).is_err());
        assert!(validate_pool_target(".onion:18700", socks).is_err());
    }
}
