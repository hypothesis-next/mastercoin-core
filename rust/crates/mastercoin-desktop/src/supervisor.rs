//! Loopback-only local daemon discovery, auto-token generation, and process supervision
//! for `mastercoin-desktop --managed`.

use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use crate::{is_loopback_addr, DesktopConfig};

/// Fills `buf` with cryptographically secure OS random bytes
/// (`BCryptGenRandom` on Windows, `/dev/urandom` on Unix).
pub fn fill_os_random(buf: &mut [u8]) -> Result<(), String> {
    #[cfg(windows)]
    {
        #[link(name = "bcrypt")]
        extern "system" {
            fn BCryptGenRandom(
                h_algorithm: *mut core::ffi::c_void,
                pb_buffer: *mut u8,
                cb_buffer: u32,
                dw_flags: u32,
            ) -> i32;
        }
        const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
        let status = unsafe {
            BCryptGenRandom(
                core::ptr::null_mut(),
                buf.as_mut_ptr(),
                buf.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status != 0 {
            return Err(format!("BCryptGenRandom failed: status=0x{:x}", status));
        }
        Ok(())
    }

    #[cfg(not(windows))]
    {
        use std::fs::File;
        use std::io::Read;
        let mut f = File::open("/dev/urandom").map_err(|e| format!("open /dev/urandom: {}", e))?;
        f.read_exact(buf)
            .map_err(|e| format!("read /dev/urandom: {}", e))
    }
}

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
    pub fn start(cfg: &mut DesktopConfig, pool_addr: SocketAddr) -> Result<Self, String> {
        cfg.validate()?;
        if !is_loopback_addr(&pool_addr) {
            return Err(format!("refusing non-loopback --pool-addr {}", pool_addr));
        }

        let mut children = Vec::new();

        // Ensure a fresh 256-bit loopback Bearer token exists for managed shielded wallet.
        if cfg.shielded_token_hex.is_none() {
            cfg.shielded_token_hex = Some(generate_random_hex_32()?);
        }

        // Auto-start mastercoin-shielded-wallet if not already listening.
        if !tcp_reachable(cfg.shielded_addr) {
            if let Some(bin) = find_sibling_binary("mastercoin-shielded-wallet") {
                let tok = cfg.shielded_token_hex.as_deref().unwrap_or("");
                match Command::new(&bin)
                    .args([
                        "--bind",
                        &cfg.shielded_addr.to_string(),
                        "--pool",
                        &pool_addr.to_string(),
                        "--token-hex",
                        tok,
                    ])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                {
                    Ok(child) => {
                        println!(
                            "  [managed] started mastercoin-shielded-wallet (pid {}) on {}",
                            child.id(),
                            cfg.shielded_addr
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
}
