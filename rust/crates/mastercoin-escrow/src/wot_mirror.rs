//! Lightweight Tor-aware Private Web-of-Trust Revocation & Review Mirror.
//!
//! Privacy model:
//! - Clients NEVER query the mirror by seller/arbiter pubkey (zero lookup-target leakage!).
//! - Instead, mirrors expose an incremental append-only feed `GET /wot/feed?since=<N>&limit=<K>`
//!   of cryptographically signed WOT artifacts (identity cards, vouches, emergency revocations,
//!   blinded trade proofs, and Blind Schnorr anonymous reviews).
//! - Clients verify every cryptographic signature locally before inserting into [`WotGraph`]:
//!   a compromised mirror CANNOT forge a vouch, receipt, review, or revocation.
//! - RFC 7686 fail-closed: `.onion` (and bare `onion`) mirror addresses strictly require a
//!   loopback SOCKS5 proxy (`ATYP = 0x03` remote domain resolution) and never leak `.onion`
//!   lookups to clearnet DNS.
//!
//! Zero external dependencies (`std` + workspace crates only).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::{Ipv6Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;

use crate::privacy::fill_os_random;
use crate::wot::{AttestationKind, WotGraph};
use crate::wot_store::{
    escape_json, field_unique_array, field_unique_bool, field_unique_str, field_unique_u64,
    parse_and_verify_artifact_fields, parse_json_root_object, parse_verified_artifact_json,
    JsonVal, WotArtifact,
};

/// Maximum total verified artifacts held in a single mirror feed.
pub const MAX_MIRROR_FEED_ITEMS: usize = 16_384;
/// Number of slots reserved exclusively for emergency revocations once non-revocation capacity fills.
pub const MIRROR_REVOCATION_RESERVE: usize = 2_048;
/// Maximum persisted mirror feed file size (32 MiB), comfortably holding 16,384 artifacts.
pub const MAX_MIRROR_FEED_FILE_BYTES: usize = 32 * 1024 * 1024;
/// Byte budget reserved exclusively for emergency revocations inside the 32 MiB mirror feed cap.
const MIRROR_REVOCATION_BYTE_RESERVE: usize = 4 * 1024 * 1024;
/// Maximum JSON payload bytes across all entries (leaves room for JSON wrapper + commas).
const MAX_MIRROR_FEED_PAYLOAD_BYTES: usize = MAX_MIRROR_FEED_FILE_BYTES - (256 * 1024);
/// Per-signer non-revocation artifact cap so one Sybil cannot exhaust the shared feed.
pub const MAX_MIRROR_ITEMS_PER_SIGNER: usize = 64;
/// Dedicated per-signer revocation cap so normal activity / blind reviews never block revocations.
pub const MAX_MIRROR_REVOCATIONS_PER_SIGNER: usize = 64;
/// Maximum HTTP request header bytes accepted by the mirror server.
const MAX_HTTP_HEADER_BYTES: usize = 8 * 1024;
/// Maximum HTTP request body bytes accepted by `POST /wot/submit`.
pub const MAX_MIRROR_REQUEST_BODY_BYTES: usize = 64 * 1024;
/// Maximum HTTP response bytes read by `WotMirrorClient` (1 MiB).
pub const MAX_MIRROR_RESPONSE_BYTES: usize = 1024 * 1024;
/// Default page size for `GET /wot/feed`.
pub const DEFAULT_FEED_LIMIT: usize = 256;
/// Maximum page size for `GET /wot/feed`.
pub const MAX_FEED_LIMIT: usize = 512;
/// Maximum concurrent client handler threads on the mirror server.
const MAX_CONCURRENT_CONNS: usize = 64;
/// Maximum sequential pages fetched in a single `sync_into_graph` call.
const MAX_SYNC_PAGES: usize = 64;
/// Maximum distinct mirrors tracked in a persisted [`MirrorCursorBook`] or multi-mirror call.
pub const MAX_TRACKED_MIRRORS: usize = 64;
/// Maximum persisted mirror cursor file size (64 KiB).
pub const MAX_CURSOR_FILE_BYTES: usize = 64 * 1024;
/// Total end-to-end request deadline on the mirror server (blocks Slowloris thread pinning).
const SERVER_IO_TIMEOUT: Duration = Duration::from_secs(5);
/// Total end-to-end request/response deadline on the mirror client.
const CLIENT_IO_TIMEOUT: Duration = Duration::from_secs(15);

/// Undo record allowing exact rollback of an appended feed entry if atomic persistence fails.
#[derive(Debug, Clone)]
struct PushUndo {
    digest: [u8; 32],
    signer: [u8; 33],
    is_rev: bool,
    added_bytes: usize,
}

/// In-memory append-only state for a WOT mirror feed.
#[derive(Debug, Default)]
struct MirrorFeedState {
    /// Canonical verified artifact JSON strings in append order (`seq = index`).
    entries: Vec<String>,
    /// Cumulative byte size of `entries` plus separating commas.
    total_payload_bytes: usize,
    /// SHA-256 digest of each canonical artifact JSON for O(log N) deduplication.
    digests: BTreeSet<[u8; 32]>,
    /// Per-signer non-revocation submission count (Sybil flood cap).
    non_rev_signer_counts: BTreeMap<[u8; 33], usize>,
    /// Dedicated per-signer emergency revocation count (isolated from normal quota).
    rev_signer_counts: BTreeMap<[u8; 33], usize>,
}

impl MirrorFeedState {
    fn is_revocation(artifact: &WotArtifact) -> bool {
        matches!(
            artifact,
            WotArtifact::Attestation(att) if matches!(att.kind, AttestationKind::Revoke { .. })
        )
    }

    fn push_verified(&mut self, artifact: WotArtifact) -> Result<(u64, usize, PushUndo), (u16, String)> {
        let canonical = artifact.to_json();
        let digest = sha256(canonical.as_bytes());
        if self.digests.contains(&digest) {
            return Err((409, "duplicate artifact".to_string()));
        }

        let is_rev = Self::is_revocation(&artifact);
        let non_rev_cap = MAX_MIRROR_FEED_ITEMS.saturating_sub(MIRROR_REVOCATION_RESERVE);
        if self.entries.len() >= MAX_MIRROR_FEED_ITEMS
            || (!is_rev && self.entries.len() >= non_rev_cap)
        {
            return Err((429, "mirror feed capacity reached".to_string()));
        }

        let added_bytes = canonical.len() + usize::from(!self.entries.is_empty());
        let next_bytes = self.total_payload_bytes.saturating_add(added_bytes);
        let non_rev_byte_cap =
            MAX_MIRROR_FEED_PAYLOAD_BYTES.saturating_sub(MIRROR_REVOCATION_BYTE_RESERVE);
        if next_bytes > MAX_MIRROR_FEED_PAYLOAD_BYTES
            || (!is_rev && next_bytes > non_rev_byte_cap)
        {
            return Err((429, "mirror feed byte capacity reached".to_string()));
        }

        let signer = artifact.signer_pubkey();
        let (counts, cap) = if is_rev {
            (&mut self.rev_signer_counts, MAX_MIRROR_REVOCATIONS_PER_SIGNER)
        } else {
            (&mut self.non_rev_signer_counts, MAX_MIRROR_ITEMS_PER_SIGNER)
        };
        let count = counts.get(&signer).copied().unwrap_or(0);
        if count >= cap {
            return Err((
                429,
                format!("per-signer mirror quota ({}) reached", cap),
            ));
        }

        let seq = self.entries.len() as u64;
        self.entries.push(canonical);
        self.total_payload_bytes = next_bytes;
        self.digests.insert(digest);
        counts.insert(signer, count + 1);
        Ok((
            seq,
            self.entries.len(),
            PushUndo {
                digest,
                signer,
                is_rev,
                added_bytes,
            },
        ))
    }

    fn rollback_last(&mut self, undo: PushUndo) {
        self.entries.pop();
        self.total_payload_bytes = self.total_payload_bytes.saturating_sub(undo.added_bytes);
        self.digests.remove(&undo.digest);
        let counts = if undo.is_rev {
            &mut self.rev_signer_counts
        } else {
            &mut self.non_rev_signer_counts
        };
        if let Some(c) = counts.get_mut(&undo.signer) {
            if *c <= 1 {
                counts.remove(&undo.signer);
            } else {
                *c -= 1;
            }
        }
    }

    fn load_from_file(f: File) -> Result<Self, String> {
        let mut raw = Vec::new();
        f.take((MAX_MIRROR_FEED_FILE_BYTES + 1) as u64)
            .read_to_end(&mut raw)
            .map_err(|e| format!("read mirror feed: {}", e))?;
        if raw.len() > MAX_MIRROR_FEED_FILE_BYTES {
            return Err(format!(
                "mirror feed file exceeds {} byte cap",
                MAX_MIRROR_FEED_FILE_BYTES
            ));
        }
        let text =
            String::from_utf8(raw).map_err(|_| "mirror feed file is not valid UTF-8".to_string())?;
        let root = parse_json_root_object(&text)?;
        let schema = field_unique_str(&root, "schema")?.ok_or("missing mirror feed schema")?;
        if schema != "mastercoin-wot-mirror-v1" {
            return Err("unsupported mirror feed schema".to_string());
        }
        let arr = field_unique_array(&root, "artifacts")?
            .ok_or_else(|| "missing 'artifacts' array in mirror feed".to_string())?;
        let mut state = MirrorFeedState::default();
        for item in arr {
            let JsonVal::Object(fields) = item else {
                return Err("mirror feed entry is not a JSON object".to_string());
            };
            let artifact = parse_and_verify_artifact_fields(fields)?;
            let _ = state.push_verified(artifact);
        }
        Ok(state)
    }

    fn snapshot_json(&self) -> String {
        format!(
            "{{\"schema\":\"mastercoin-wot-mirror-v1\",\"artifacts\":[{}]}}",
            self.entries.join(",")
        )
    }
}

fn save_feed_json_atomic(path: &Path, json: &str) -> Result<(), String> {
    if json.len() > MAX_MIRROR_FEED_FILE_BYTES {
        return Err(format!(
            "mirror feed snapshot {} bytes exceeds {} byte cap",
            json.len(),
            MAX_MIRROR_FEED_FILE_BYTES
        ));
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("create mirror dir: {}", e))?;
        }
    }
    let mut rnd = [0u8; 8];
    fill_os_random(&mut rnd)?;
    let tmp_name = format!(
        "{}.tmp.{}.{}",
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("mirror.json"),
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
        .map_err(|e| format!("create temp mirror file: {}", e))?;
    if let Err(e) = f.write_all(json.as_bytes()).and_then(|()| f.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("write temp mirror file: {}", e));
    }
    drop(f);
    fs::rename(&tmp_path, path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("rename mirror file: {}", e)
    })
}

/// Running handle for a loopback-bound WOT Revocation & Review Mirror HTTP server.
pub struct WotMirrorServer {
    local_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl WotMirrorServer {
    /// Starts an in-memory WOT mirror bound strictly to a loopback `SocketAddr`.
    pub fn bind_in_memory(bind_addr: SocketAddr) -> Result<Self, String> {
        Self::bind(bind_addr, None)
    }

    /// Starts a WOT mirror bound strictly to loopback (`127.0.0.1` / `::1`), optionally
    /// loading/persisting its append-only verified feed at `persist_path`.
    pub fn bind(bind_addr: SocketAddr, persist_path: Option<PathBuf>) -> Result<Self, String> {
        if !bind_addr.ip().is_loopback() {
            return Err(format!(
                "refusing non-loopback mirror bind '{}'; bind to 127.0.0.1 or ::1 (expose via Tor HiddenServicePort)",
                bind_addr
            ));
        }

        let initial_state = match persist_path.as_ref() {
            Some(p) => match File::open(p) {
                Ok(f) => MirrorFeedState::load_from_file(f)?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => MirrorFeedState::default(),
                Err(e) => return Err(format!("open mirror feed '{}': {}", p.display(), e)),
            },
            None => MirrorFeedState::default(),
        };

        let listener = TcpListener::bind(bind_addr)
            .map_err(|e| format!("bind mirror {}: {}", bind_addr, e))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| format!("mirror local_addr: {}", e))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("mirror set_nonblocking: {}", e))?;

        let state = Arc::new(Mutex::new(initial_state));
        let persist_lock = Arc::new(Mutex::new(()));
        let persist_path = persist_path.map(Arc::new);
        let active_conns = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _peer)) => {
                        // macOS/BSD inherit O_NONBLOCK from the listener; restore blocking mode
                        // so a request that arrives in pieces is waited for, not rejected.
                        let _ = stream.set_nonblocking(false);
                        let prev = active_conns.fetch_add(1, Ordering::AcqRel);
                        if prev >= MAX_CONCURRENT_CONNS {
                            active_conns.fetch_sub(1, Ordering::AcqRel);
                            let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
                            let mut s = stream;
                            let _ = write_http_json(
                                &mut s,
                                503,
                                "Service Unavailable",
                                "{\"ok\":false,\"error\":\"mirror busy\"}",
                            );
                            continue;
                        }
                        let st = Arc::clone(&state);
                        let pl = Arc::clone(&persist_lock);
                        let pp = persist_path.clone();
                        let ac = Arc::clone(&active_conns);
                        let _ = thread::spawn(move || {
                            let _guard = ConnGuard(ac);
                            handle_mirror_conn(
                                stream,
                                &st,
                                &pl,
                                pp.as_deref().map(PathBuf::as_path),
                            );
                        });
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(20));
                    }
                    Err(_) => {
                        if stop_bg.load(Ordering::Relaxed) {
                            break;
                        }
                        thread::sleep(Duration::from_millis(20));
                    }
                }
            }
        });

        Ok(Self {
            local_addr,
            stop,
            handle: Some(handle),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Blocks until the server is stopped (used by `mastercoin-wot mirror-serve`).
    pub fn wait(mut self) {
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }

    /// Gracefully stops the accept loop and joins the listener thread.
    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for WotMirrorServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

struct ConnGuard(Arc<AtomicUsize>);
impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

struct HttpRequest {
    method: String,
    target: String,
    body: Vec<u8>,
}

fn parse_strict_usize(s: &str) -> Result<usize, String> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid unsigned integer".to_string());
    }
    s.parse::<usize>()
        .map_err(|_| "unsigned integer overflow".to_string())
}

fn parse_strict_u64(s: &str) -> Result<u64, String> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid unsigned integer".to_string());
    }
    s.parse::<u64>()
        .map_err(|_| "unsigned integer overflow".to_string())
}

fn remaining_until(deadline: Instant) -> Result<Duration, (u16, String)> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| (408, "request deadline exceeded".to_string()))
}

fn read_http_request(stream: &mut TcpStream, deadline: Instant) -> Result<HttpRequest, (u16, String)> {
    let max_header_buf = MAX_HTTP_HEADER_BYTES + 4;
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        if let Some(pos) = find_crlfcrlf(&buf) {
            if pos > MAX_HTTP_HEADER_BYTES {
                return Err((431, "HTTP headers exceed cap".to_string()));
            }
            break pos;
        }
        if buf.len() >= max_header_buf {
            return Err((431, "HTTP headers exceed cap".to_string()));
        }
        let rem = remaining_until(deadline)?;
        let _ = stream.set_read_timeout(Some(rem));
        // Bound the socket read slice directly so zero drained bytes are ever dropped.
        let max_read = (max_header_buf - buf.len()).min(tmp.len());
        let n = stream
            .read(&mut tmp[..max_read])
            .map_err(|e| (400, format!("read request: {}", e)))?;
        if n == 0 {
            return Err((400, "unexpected EOF reading HTTP headers".to_string()));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let header_bytes = &buf[..header_end];
    let header_str = std::str::from_utf8(header_bytes)
        .map_err(|_| (400, "non-UTF-8 HTTP headers".to_string()))?;
    let mut lines = header_str.split("\r\n");
    let req_line = lines
        .next()
        .ok_or_else(|| (400, "empty HTTP request".to_string()))?;
    let mut parts = req_line.split(' ');
    let method = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| (400, "missing HTTP method".to_string()))?
        .to_string();
    let target = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| (400, "missing HTTP target".to_string()))?
        .to_string();
    let version = parts
        .next()
        .ok_or_else(|| (400, "missing HTTP version".to_string()))?;
    if parts.next().is_some() || (version != "HTTP/1.1" && version != "HTTP/1.0") {
        return Err((400, "invalid HTTP request line".to_string()));
    }

    let mut content_length: Option<usize> = None;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, val) = line
            .split_once(':')
            .ok_or_else(|| (400, "malformed HTTP header".to_string()))?;
        let lname = name.trim().to_ascii_lowercase();
        let vtrim = val.trim();
        if lname == "transfer-encoding" {
            return Err((400, "Transfer-Encoding is not supported".to_string()));
        }
        if lname == "content-length" {
            if content_length.is_some() {
                return Err((400, "duplicate Content-Length header".to_string()));
            }
            let len = parse_strict_usize(vtrim)
                .map_err(|_| (400, "invalid Content-Length".to_string()))?;
            if len > MAX_MIRROR_REQUEST_BODY_BYTES {
                return Err((
                    413,
                    format!(
                        "request body exceeds {} byte cap",
                        MAX_MIRROR_REQUEST_BODY_BYTES
                    ),
                ));
            }
            content_length = Some(len);
        }
    }

    let want_len = content_length.unwrap_or(0);
    let body_start = header_end + 4;
    let mut body = Vec::with_capacity(want_len);
    if buf.len() > body_start {
        let extra = &buf[body_start..];
        let copy_n = extra.len().min(want_len);
        body.extend_from_slice(&extra[..copy_n]);
    }
    let mut chunk = [0u8; 4096];
    while body.len() < want_len {
        let rem = remaining_until(deadline)?;
        let _ = stream.set_read_timeout(Some(rem));
        let need = (want_len - body.len()).min(chunk.len());
        let n = stream
            .read(&mut chunk[..need])
            .map_err(|e| (400, format!("read request body: {}", e)))?;
        if n == 0 {
            return Err((400, "truncated HTTP request body".to_string()));
        }
        body.extend_from_slice(&chunk[..n]);
    }

    Ok(HttpRequest {
        method,
        target,
        body,
    })
}

fn find_crlfcrlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn write_http_json(stream: &mut TcpStream, status: u16, reason: &str, body: &str) -> Result<(), String> {
    let resp = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\n\r\n{}",
        status,
        reason,
        body.len(),
        body
    );
    stream
        .write_all(resp.as_bytes())
        .and_then(|()| stream.flush())
        .map_err(|e| format!("write response: {}", e))
}

fn status_reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

fn parse_feed_query(query: Option<&str>) -> Result<(u64, usize), String> {
    let mut since: Option<u64> = None;
    let mut limit: Option<usize> = None;
    if let Some(q) = query {
        if !q.is_empty() {
            for pair in q.split('&') {
                let (k, v) = pair
                    .split_once('=')
                    .ok_or_else(|| "malformed query parameter".to_string())?;
                match k {
                    "since" => {
                        if since.is_some() {
                            return Err("duplicate 'since' parameter".to_string());
                        }
                        since = Some(
                            parse_strict_u64(v)
                                .map_err(|_| "invalid 'since' parameter".to_string())?,
                        );
                    }
                    "limit" => {
                        if limit.is_some() {
                            return Err("duplicate 'limit' parameter".to_string());
                        }
                        let parsed = parse_strict_usize(v)
                            .map_err(|_| "invalid 'limit' parameter".to_string())?;
                        if parsed == 0 || parsed > MAX_FEED_LIMIT {
                            return Err(format!("'limit' must be in 1..={}", MAX_FEED_LIMIT));
                        }
                        limit = Some(parsed);
                    }
                    _ => return Err("unsupported query parameter".to_string()),
                }
            }
        }
    }
    Ok((since.unwrap_or(0), limit.unwrap_or(DEFAULT_FEED_LIMIT)))
}

fn handle_mirror_conn(
    mut stream: TcpStream,
    state: &Mutex<MirrorFeedState>,
    persist_lock: &Mutex<()>,
    persist_path: Option<&Path>,
) {
    let deadline = Instant::now() + SERVER_IO_TIMEOUT;
    let _ = stream.set_read_timeout(Some(SERVER_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(SERVER_IO_TIMEOUT));

    let req = match read_http_request(&mut stream, deadline) {
        Ok(r) => r,
        Err((code, msg)) => {
            let body = format!("{{\"ok\":false,\"error\":\"{}\"}}", escape_json(&msg));
            let _ = write_http_json(&mut stream, code, status_reason(code), &body);
            return;
        }
    };

    let (path, query) = match req.target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (req.target.as_str(), None),
    };

    let (status, resp_body) = match (req.method.as_str(), path) {
        ("GET", "/wot/health") => {
            if query.is_some() {
                (
                    400,
                    "{\"ok\":false,\"error\":\"unexpected query parameters\"}".to_string(),
                )
            } else {
                match state.lock() {
                    Ok(guard) => {
                        let feed_len = guard.entries.len();
                        drop(guard);
                        (
                            200,
                            format!(
                                "{{\"ok\":true,\"feed_len\":{},\"max_feed_items\":{}}}",
                                feed_len, MAX_MIRROR_FEED_ITEMS
                            ),
                        )
                    }
                    Err(_) => (
                        500,
                        "{\"ok\":false,\"error\":\"mirror state lock poisoned\"}".to_string(),
                    ),
                }
            }
        }
        ("GET", "/wot/feed") => match parse_feed_query(query) {
            Err(e) => (
                400,
                format!("{{\"ok\":false,\"error\":\"{}\"}}", escape_json(&e)),
            ),
            Ok((since, limit)) => match state.lock() {
                Ok(guard) => {
                    let total = guard.entries.len() as u64;
                    let start = usize::try_from(since)
                        .unwrap_or(guard.entries.len())
                        .min(guard.entries.len());
                    let end = start.saturating_add(limit).min(guard.entries.len());
                    let slice = guard.entries[start..end].join(",");
                    drop(guard);
                    (
                        200,
                        format!(
                            "{{\"ok\":true,\"since\":{},\"next_since\":{},\"total\":{},\"artifacts\":[{}]}}",
                            since, end as u64, total, slice
                        ),
                    )
                }
                Err(_) => (
                    500,
                    "{\"ok\":false,\"error\":\"mirror state lock poisoned\"}".to_string(),
                ),
            },
        },
        ("POST", "/wot/submit") => {
            if query.is_some() {
                (
                    400,
                    "{\"ok\":false,\"error\":\"unexpected query parameters\"}".to_string(),
                )
            } else {
                // Verify JSON + cryptography BEFORE acquiring any lock!
                let body_str = match std::str::from_utf8(&req.body) {
                    Ok(s) => s,
                    Err(_) => {
                        let _ = write_http_json(
                            &mut stream,
                            400,
                            "Bad Request",
                            "{\"ok\":false,\"error\":\"request body must be UTF-8\"}",
                        );
                        return;
                    }
                };
                let verified = match parse_verified_artifact_json(body_str) {
                    Ok(a) => a,
                    Err(e) => {
                        let body = format!("{{\"ok\":false,\"error\":\"{}\"}}", escape_json(&e));
                        let _ = write_http_json(&mut stream, 400, "Bad Request", &body);
                        return;
                    }
                };

                // Serialize concurrent submissions via `persist_lock` when persistence is enabled
                // so snapshots written to disk are strictly monotonic (zero stale-overwrite race)
                // and `GET /wot/feed` / `GET /wot/health` never block on disk I/O.
                let submit_res: Result<(u64, usize), (u16, String)> = if let Some(path) = persist_path
                {
                    match persist_lock.lock() {
                        Err(_) => Err((500, "mirror persist lock poisoned".to_string())),
                        Ok(_io_guard) => {
                            let pushed = match state.lock() {
                                Ok(mut guard) => guard
                                    .push_verified(verified)
                                    .map(|(seq, total, undo)| (seq, total, undo, guard.snapshot_json())),
                                Err(_) => Err((500, "mirror state lock poisoned".to_string())),
                            };
                            match pushed {
                                Ok((seq, total, undo, snap)) => {
                                    if let Err(e) = save_feed_json_atomic(path, &snap) {
                                        if let Ok(mut guard) = state.lock() {
                                            guard.rollback_last(undo);
                                        }
                                        Err((500, format!("persist mirror feed failed: {}", e)))
                                    } else {
                                        Ok((seq, total))
                                    }
                                }
                                Err(err) => Err(err),
                            }
                        }
                    }
                } else {
                    match state.lock() {
                        Ok(mut guard) => guard
                            .push_verified(verified)
                            .map(|(seq, total, _undo)| (seq, total)),
                        Err(_) => Err((500, "mirror state lock poisoned".to_string())),
                    }
                };

                match submit_res {
                    Ok((seq, total)) => (
                        200,
                        format!("{{\"ok\":true,\"seq\":{},\"total\":{}}}", seq, total),
                    ),
                    Err((code, msg)) => (
                        code,
                        format!("{{\"ok\":false,\"error\":\"{}\"}}", escape_json(&msg)),
                    ),
                }
            }
        }
        (_, "/wot/health" | "/wot/feed" | "/wot/submit") => (
            405,
            "{\"ok\":false,\"error\":\"method not allowed\"}".to_string(),
        ),
        _ => (404, "{\"ok\":false,\"error\":\"not found\"}".to_string()),
    };

    let _ = write_http_json(&mut stream, status, status_reason(status), &resp_body);
}

// ---------------------------------------------------------------------------
// Tor-aware WOT Mirror Client (RFC 7686 fail-closed + local crypto verification)
// ---------------------------------------------------------------------------

/// Result of fetching a single incremental feed page from a mirror.
#[derive(Debug, Clone)]
pub struct MirrorFeedPage {
    pub since: u64,
    pub next_since: u64,
    pub total: u64,
    pub verified_artifacts: Vec<WotArtifact>,
    pub rejected_count: usize,
    pub errors: Vec<String>,
}

/// Summary of syncing one or more incremental pages from a mirror into a local [`WotGraph`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MirrorSyncReport {
    pub fetched: usize,
    pub accepted: usize,
    pub rejected: usize,
    pub next_since: u64,
    pub total: u64,
    pub errors: Vec<String>,
}

impl MirrorSyncReport {
    pub fn to_json(&self) -> String {
        let errs: Vec<String> = self
            .errors
            .iter()
            .take(16)
            .map(|e| format!("\"{}\"", escape_json(e)))
            .collect();
        format!(
            "{{\"ok\":true,\"fetched\":{},\"accepted\":{},\"rejected\":{},\"next_since\":{},\"total\":{},\"errors\":[{}]}}",
            self.fetched,
            self.accepted,
            self.rejected,
            self.next_since,
            self.total,
            errs.join(",")
        )
    }
}

/// Tor-aware WOT mirror client enforcing RFC 7686 `.onion` fail-closed routing and local
/// cryptographic verification of every downloaded artifact.
#[derive(Debug, Clone)]
pub struct WotMirrorClient {
    host: String,
    port: u16,
    socks5_proxy: Option<SocketAddr>,
}

impl WotMirrorClient {
    /// Creates a mirror client for `mirror_addr` (`host:port` or `[::1]:port`), optionally routed
    /// through a loopback SOCKS5 proxy (required whenever `host` is `.onion` / `onion`).
    pub fn new(mirror_addr: &str, socks5_proxy: Option<SocketAddr>) -> Result<Self, String> {
        let (host, port) = parse_host_port(mirror_addr)?;
        if let Some(proxy) = socks5_proxy {
            if !proxy.ip().is_loopback() {
                return Err(format!(
                    "refusing non-loopback SOCKS5 proxy '{}'; bind Tor SOCKS5 on 127.0.0.1 or ::1",
                    proxy
                ));
            }
        }
        if is_onion_host(&host) && socks5_proxy.is_none() {
            return Err(format!(
                "refusing clearnet connection to .onion mirror '{}:{}' without --socks5 proxy (RFC 7686 fail-closed)",
                host, port
            ));
        }
        Ok(Self {
            host,
            port,
            socks5_proxy,
        })
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// Connects to the mirror (via SOCKS5 `ATYP=0x03` when configured, or direct TCP for clearnet).
    fn connect(&self) -> Result<TcpStream, String> {
        let stream = if let Some(proxy) = self.socks5_proxy {
            connect_via_socks5(proxy, &self.host, self.port)?
        } else {
            if is_onion_host(&self.host) {
                return Err("refusing clearnet DNS lookup for .onion host".to_string());
            }
            if let Ok(ip) = self.host.parse::<std::net::IpAddr>() {
                let addr = SocketAddr::new(ip, self.port);
                TcpStream::connect_timeout(&addr, CLIENT_IO_TIMEOUT)
                    .map_err(|e| format!("connect mirror {}: {}", addr, e))?
            } else {
                let mut addrs = (self.host.as_str(), self.port)
                    .to_socket_addrs()
                    .map_err(|e| format!("resolve mirror '{}:{}': {}", self.host, self.port, e))?;
                let first = addrs
                    .next()
                    .ok_or_else(|| format!("no address resolved for '{}'", self.host))?;
                TcpStream::connect_timeout(&first, CLIENT_IO_TIMEOUT)
                    .map_err(|e| format!("connect mirror {}: {}", first, e))?
            }
        };
        stream
            .set_read_timeout(Some(CLIENT_IO_TIMEOUT))
            .map_err(|e| format!("set_read_timeout: {}", e))?;
        stream
            .set_write_timeout(Some(CLIENT_IO_TIMEOUT))
            .map_err(|e| format!("set_write_timeout: {}", e))?;
        Ok(stream)
    }

    fn http_request(
        &self,
        method: &str,
        path_and_query: &str,
        body: Option<&str>,
    ) -> Result<(u16, String), String> {
        let deadline = Instant::now() + CLIENT_IO_TIMEOUT;
        let mut stream = self.connect()?;
        let host_header = if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        };
        let req = match body {
            Some(b) => format!(
                "{} {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                method,
                path_and_query,
                host_header,
                b.len(),
                b
            ),
            None => format!(
                "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                method, path_and_query, host_header
            ),
        };
        stream
            .write_all(req.as_bytes())
            .and_then(|()| stream.flush())
            .map_err(|e| format!("send HTTP request: {}", e))?;

        let mut raw = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let rem = deadline
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or_else(|| "mirror HTTP response deadline exceeded".to_string())?;
            let _ = stream.set_read_timeout(Some(rem));
            let cap_left = (MAX_MIRROR_RESPONSE_BYTES + 1).saturating_sub(raw.len());
            if cap_left == 0 {
                break;
            }
            let to_read = cap_left.min(chunk.len());
            let n = stream
                .read(&mut chunk[..to_read])
                .map_err(|e| format!("read HTTP response: {}", e))?;
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&chunk[..n]);
        }
        if raw.len() > MAX_MIRROR_RESPONSE_BYTES {
            return Err(format!(
                "mirror HTTP response exceeds {} byte cap",
                MAX_MIRROR_RESPONSE_BYTES
            ));
        }

        let header_end = find_crlfcrlf(&raw)
            .ok_or_else(|| "malformed HTTP response (missing header end)".to_string())?;
        let head_str = std::str::from_utf8(&raw[..header_end])
            .map_err(|_| "non-UTF-8 HTTP response headers".to_string())?;
        let mut lines = head_str.split("\r\n");
        let status_line = lines
            .next()
            .ok_or_else(|| "empty HTTP response".to_string())?;
        let mut sp = status_line.split(' ');
        let proto = sp.next().ok_or("missing HTTP response version")?;
        if proto != "HTTP/1.1" && proto != "HTTP/1.0" {
            return Err("unsupported HTTP response version".to_string());
        }
        let code_str = sp.next().ok_or("missing HTTP status code")?;
        if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err("invalid HTTP status code".to_string());
        }
        let status = code_str
            .parse::<u16>()
            .map_err(|_| "invalid HTTP status code".to_string())?;

        let mut expected_len: Option<usize> = None;
        for line in lines {
            if let Some((name, val)) = line.split_once(':') {
                let lname = name.trim().to_ascii_lowercase();
                if lname == "transfer-encoding" {
                    return Err("chunked Transfer-Encoding responses are not supported".to_string());
                }
                if lname == "content-length" {
                    if expected_len.is_some() {
                        return Err("duplicate Content-Length in response".to_string());
                    }
                    expected_len = Some(
                        parse_strict_usize(val.trim())
                            .map_err(|_| "invalid response Content-Length".to_string())?,
                    );
                }
            }
        }

        let body_bytes = &raw[header_end + 4..];
        if let Some(len) = expected_len {
            if body_bytes.len() != len {
                return Err(format!(
                    "HTTP response length mismatch (got {}, expected {})",
                    body_bytes.len(),
                    len
                ));
            }
        }
        let body_text = String::from_utf8(body_bytes.to_vec())
            .map_err(|_| "non-UTF-8 HTTP response body".to_string())?;
        Ok((status, body_text))
    }

    /// Queries `GET /wot/health` and returns `(feed_len, max_feed_items)`.
    pub fn health(&self) -> Result<(u64, u64), String> {
        let (status, body) = self.http_request("GET", "/wot/health", None)?;
        let root = parse_json_root_object(&body)?;
        if status != 200 || field_unique_bool(&root, "ok")? != Some(true) {
            let err = field_unique_str(&root, "error")?.unwrap_or("mirror health check failed");
            return Err(format!("mirror error (HTTP {}): {}", status, err));
        }
        let feed_len = field_unique_u64(&root, "feed_len")?.ok_or("missing feed_len")?;
        let max_items =
            field_unique_u64(&root, "max_feed_items")?.ok_or("missing max_feed_items")?;
        Ok((feed_len, max_items))
    }

    /// Submits a locally verified [`WotArtifact`] to `POST /wot/submit` and returns its assigned
    /// sequence index (`seq`).
    pub fn submit_artifact(&self, artifact: &WotArtifact) -> Result<u64, String> {
        match self.submit_artifact_status(artifact)? {
            SubmitOutcome::Accepted { seq } => Ok(seq),
            SubmitOutcome::Duplicate => {
                Err("mirror submit failed (HTTP 409): duplicate artifact".to_string())
            }
        }
    }

    /// Submits a locally verified [`WotArtifact`] to `POST /wot/submit`, distinguishing fresh
    /// acceptance (`HTTP 200`) from already-present duplicates (`HTTP 409` JSON error).
    pub fn submit_artifact_status(&self, artifact: &WotArtifact) -> Result<SubmitOutcome, String> {
        if !artifact.verify()? {
            return Err("refusing to submit unverified artifact".to_string());
        }
        let payload = artifact.to_json();
        let (status, body) = self.http_request("POST", "/wot/submit", Some(&payload))?;
        let root = parse_json_root_object(&body)?;
        if status == 409 {
            if field_unique_bool(&root, "ok")? == Some(false) {
                if let Some(err) = field_unique_str(&root, "error")? {
                    if err.to_ascii_lowercase().contains("duplicate") {
                        return Ok(SubmitOutcome::Duplicate);
                    }
                }
            }
            let err = field_unique_str(&root, "error")?.unwrap_or("HTTP 409 conflict");
            return Err(format!("mirror submit failed (HTTP 409): {}", err));
        }
        if status != 200 || field_unique_bool(&root, "ok")? != Some(true) {
            let err = field_unique_str(&root, "error")?.unwrap_or("mirror submit rejected");
            return Err(format!("mirror submit failed (HTTP {}): {}", status, err));
        }
        let seq = field_unique_u64(&root, "seq")?
            .ok_or_else(|| "missing 'seq' in mirror response".to_string())?;
        Ok(SubmitOutcome::Accepted { seq })
    }

    /// Returns the canonical normalized cursor key (`host:port` or `[ipv6]:port`) for this mirror.
    pub fn canonical_key(&self) -> String {
        canonical_mirror_key(&self.host, self.port)
    }

    /// Fetches a single incremental page from `GET /wot/feed?since=<since>&limit=<limit>`,
    /// cryptographically verifying every returned artifact locally before returning it.
    pub fn fetch_feed(&self, since: u64, limit: usize) -> Result<MirrorFeedPage, String> {
        let clamped_limit = limit.clamp(1, MAX_FEED_LIMIT);
        let path = format!("/wot/feed?since={}&limit={}", since, clamped_limit);
        let (status, body) = self.http_request("GET", &path, None)?;
        let root = parse_json_root_object(&body)?;
        if status != 200 || field_unique_bool(&root, "ok")? != Some(true) {
            let err = field_unique_str(&root, "error")?.unwrap_or("mirror feed fetch failed");
            return Err(format!("mirror feed failed (HTTP {}): {}", status, err));
        }
        let next_since = field_unique_u64(&root, "next_since")?.ok_or("missing next_since")?;
        let total = field_unique_u64(&root, "total")?.ok_or("missing total")?;
        if next_since > total {
            return Err("malicious mirror returned next_since > total".to_string());
        }
        let arr = field_unique_array(&root, "artifacts")?
            .ok_or_else(|| "missing 'artifacts' array in feed response".to_string())?;
        if arr.len() > MAX_FEED_LIMIT {
            return Err(format!(
                "mirror returned {} artifacts exceeding {} page cap",
                arr.len(),
                MAX_FEED_LIMIT
            ));
        }

        let mut verified_artifacts = Vec::with_capacity(arr.len());
        let mut rejected_count = 0usize;
        let mut errors = Vec::new();
        for (idx, item) in arr.iter().enumerate() {
            match item {
                JsonVal::Object(fields) => match parse_and_verify_artifact_fields(fields) {
                    Ok(art) => verified_artifacts.push(art),
                    Err(e) => {
                        rejected_count += 1;
                        if errors.len() < 16 {
                            errors.push(format!("seq {}: {}", since.saturating_add(idx as u64), e));
                        }
                    }
                },
                _ => {
                    rejected_count += 1;
                    if errors.len() < 16 {
                        errors.push(format!(
                            "seq {}: feed entry is not a JSON object",
                            since.saturating_add(idx as u64)
                        ));
                    }
                }
            }
        }

        Ok(MirrorFeedPage {
            since,
            next_since,
            total,
            verified_artifacts,
            rejected_count,
            errors,
        })
    }

    /// Incrementally syncs all available verified artifacts starting from `since` into `graph`
    /// without revealing any target pubkey to the mirror.
    pub fn sync_into_graph(
        &self,
        graph: &mut WotGraph,
        since: u64,
    ) -> Result<MirrorSyncReport, String> {
        let mut cur_since = since;
        let mut fetched = 0usize;
        let mut accepted = 0usize;
        let mut rejected = 0usize;
        let mut total = since;
        let mut max_seen_total: Option<u64> = None;
        let mut reached_tip = false;
        let mut errors = Vec::new();

        for page_idx in 0..MAX_SYNC_PAGES {
            let page = self.fetch_feed(cur_since, DEFAULT_FEED_LIMIT)?;
            if let Some(prev_max) = max_seen_total {
                if page.total < prev_max {
                    return Err(format!(
                        "malicious mirror rolled back feed total mid-sync ({} < {})",
                        page.total, prev_max
                    ));
                }
                if page.next_since < cur_since {
                    return Err(format!(
                        "malicious mirror rewound next_since cursor mid-sync ({} < {})",
                        page.next_since, cur_since
                    ));
                }
            } else if page_idx == 0 && page.total >= cur_since && page.next_since < cur_since {
                return Err(format!(
                    "malicious mirror rewound next_since cursor ({} < {})",
                    page.next_since, cur_since
                ));
            }
            max_seen_total = Some(max_seen_total.map_or(page.total, |m| m.max(page.total)));
            total = page.total;
            fetched = fetched
                .saturating_add(page.verified_artifacts.len())
                .saturating_add(page.rejected_count);
            rejected = rejected.saturating_add(page.rejected_count);
            for e in page.errors {
                if errors.len() < 16 {
                    errors.push(e);
                }
            }

            for art in page.verified_artifacts {
                match art.insert_verified_into(graph) {
                    Ok(()) => accepted += 1,
                    Err(e) => {
                        rejected += 1;
                        if errors.len() < 16 {
                            errors.push(e);
                        }
                    }
                }
            }

            if page.next_since >= page.total {
                cur_since = page.next_since;
                reached_tip = true;
                break;
            }
            if page.next_since <= cur_since {
                return Err(
                    "malicious mirror returned non-advancing next_since pagination cursor"
                        .to_string(),
                );
            }
            cur_since = page.next_since;
        }

        if !reached_tip {
            return Err(format!(
                "mirror sync exceeded {} page cap before reaching feed total ({} < {})",
                MAX_SYNC_PAGES, cur_since, total
            ));
        }

        Ok(MirrorSyncReport {
            fetched,
            accepted,
            rejected,
            next_since: cur_since,
            total,
            errors,
        })
    }
}

/// Outcome of submitting a single verified artifact to a WOT mirror.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubmitOutcome {
    Accepted { seq: u64 },
    Duplicate,
}

/// Persisted per-mirror incremental sync cursor map (`mastercoin-wot-cursors-v1`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MirrorCursorBook {
    cursors: BTreeMap<String, u64>,
}

impl MirrorCursorBook {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, mirror_key: &str) -> u64 {
        if let Ok((h, p)) = parse_host_port(mirror_key) {
            let key = canonical_mirror_key(&h, p);
            return self.cursors.get(&key).copied().unwrap_or(0);
        }
        self.cursors.get(mirror_key).copied().unwrap_or(0)
    }

    pub fn set(&mut self, mirror_key: &str, next_since: u64) -> Result<(), String> {
        let (h, p) = parse_host_port(mirror_key)?;
        let key = canonical_mirror_key(&h, p);
        if !self.cursors.contains_key(&key) && self.cursors.len() >= MAX_TRACKED_MIRRORS {
            return Err(format!(
                "mirror cursor book exceeds {} mirror cap",
                MAX_TRACKED_MIRRORS
            ));
        }
        self.cursors.insert(key, next_since);
        Ok(())
    }

    /// Removes a retired mirror entry (canonicalizing `mirror_key`), returning `true` if removed.
    pub fn remove(&mut self, mirror_key: &str) -> bool {
        if let Ok((h, p)) = parse_host_port(mirror_key) {
            let key = canonical_mirror_key(&h, p);
            return self.cursors.remove(&key).is_some();
        }
        self.cursors.remove(mirror_key).is_some()
    }

    pub fn contains(&self, mirror_key: &str) -> bool {
        if let Ok((h, p)) = parse_host_port(mirror_key) {
            let key = canonical_mirror_key(&h, p);
            return self.cursors.contains_key(&key);
        }
        self.cursors.contains_key(mirror_key)
    }

    pub fn len(&self) -> usize {
        self.cursors.len()
    }

    pub fn is_empty(&self) -> bool {
        self.cursors.is_empty()
    }

    pub fn entries(&self) -> &BTreeMap<String, u64> {
        &self.cursors
    }

    pub fn to_json(&self) -> String {
        let items: Vec<String> = self
            .cursors
            .iter()
            .map(|(k, v)| format!("{{\"mirror\":\"{}\",\"since\":{}}}", escape_json(k), v))
            .collect();
        format!(
            "{{\"schema\":\"mastercoin-wot-cursors-v1\",\"mirrors\":[{}]}}",
            items.join(",")
        )
    }
}

/// Loads a [`MirrorCursorBook`] from `path`, or returns an empty book if `path` does not exist.
/// Permission and other I/O errors are surfaced rather than masked.
pub fn load_or_new_mirror_cursors(path: &Path) -> Result<MirrorCursorBook, String> {
    let f = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(MirrorCursorBook::new()),
        Err(e) => return Err(format!("open mirror cursor book: {}", e)),
    };
    let mut raw = Vec::new();
    f.take((MAX_CURSOR_FILE_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|e| format!("read mirror cursor book: {}", e))?;
    if raw.len() > MAX_CURSOR_FILE_BYTES {
        return Err(format!(
            "mirror cursor book exceeds {} byte cap",
            MAX_CURSOR_FILE_BYTES
        ));
    }
    let text = String::from_utf8(raw)
        .map_err(|_| "mirror cursor book is not valid UTF-8".to_string())?;
    let root = parse_json_root_object(&text)?;
    let schema = field_unique_str(&root, "schema")?.ok_or("missing cursor book schema")?;
    if schema != "mastercoin-wot-cursors-v1" {
        return Err("unsupported mirror cursor book schema".to_string());
    }
    let arr = field_unique_array(&root, "mirrors")?
        .ok_or_else(|| "missing 'mirrors' array in cursor book".to_string())?;
    if arr.len() > MAX_TRACKED_MIRRORS {
        return Err(format!(
            "mirror cursor book entry count {} exceeds {} cap",
            arr.len(),
            MAX_TRACKED_MIRRORS
        ));
    }
    let mut book = MirrorCursorBook::new();
    for item in arr {
        let JsonVal::Object(fields) = item else {
            return Err("mirror cursor entry must be a JSON object".to_string());
        };
        let m = field_unique_str(fields, "mirror")?.ok_or("missing cursor 'mirror'")?;
        let since = field_unique_u64(fields, "since")?.ok_or("missing cursor 'since'")?;
        let (h, p) = parse_host_port(m)?;
        let key = canonical_mirror_key(&h, p);
        if book.cursors.contains_key(&key) {
            return Err(format!("duplicate mirror cursor entry '{}'", key));
        }
        book.cursors.insert(key, since);
    }
    Ok(book)
}

/// Atomically persists a [`MirrorCursorBook`] to `path` (`0600` temp file + `sync_all` + rename).
pub fn save_mirror_cursors(path: &Path, book: &MirrorCursorBook) -> Result<(), String> {
    let json = book.to_json();
    if json.len() > MAX_CURSOR_FILE_BYTES {
        return Err(format!(
            "serialized mirror cursor book {} bytes exceeds {} byte cap",
            json.len(),
            MAX_CURSOR_FILE_BYTES
        ));
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("create cursor dir: {}", e))?;
        }
    }
    let mut rnd = [0u8; 8];
    fill_os_random(&mut rnd)?;
    let tmp_name = format!(
        "{}.tmp.{}.{}",
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("cursors.json"),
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
        .map_err(|e| format!("create temp cursor file: {}", e))?;
    if let Err(e) = f.write_all(json.as_bytes()).and_then(|()| f.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("write temp cursor file: {}", e));
    }
    drop(f);
    fs::rename(&tmp_path, path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("rename cursor file: {}", e)
    })
}

/// Per-mirror status returned by [`sync_mirrors_into_graph`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PerMirrorSyncResult {
    pub mirror: String,
    pub ok: bool,
    pub rollback_detected: bool,
    pub fetched: usize,
    pub accepted: usize,
    pub rejected: usize,
    pub next_since: u64,
    pub total: u64,
    pub error: Option<String>,
}

/// Aggregated anti-censorship report across multiple WOT mirrors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultiMirrorSyncReport {
    pub mirrors_queried: usize,
    pub healthy_mirrors: usize,
    pub min_healthy_mirrors: usize,
    pub rollback_alerts: usize,
    pub total_fetched: usize,
    pub total_accepted: usize,
    pub total_rejected: usize,
    pub results: Vec<PerMirrorSyncResult>,
}

impl MultiMirrorSyncReport {
    pub fn to_json(&self) -> String {
        let per: Vec<String> = self
            .results
            .iter()
            .map(|r| {
                let err_json = match &r.error {
                    Some(e) => format!("\"{}\"", escape_json(e)),
                    None => "null".to_string(),
                };
                format!(
                    "{{\"mirror\":\"{}\",\"ok\":{},\"rollback_detected\":{},\"fetched\":{},\"accepted\":{},\"rejected\":{},\"next_since\":{},\"total\":{},\"error\":{}}}",
                    escape_json(&r.mirror),
                    r.ok,
                    r.rollback_detected,
                    r.fetched,
                    r.accepted,
                    r.rejected,
                    r.next_since,
                    r.total,
                    err_json
                )
            })
            .collect();
        format!(
            "{{\"ok\":true,\"mirrors_queried\":{},\"healthy_mirrors\":{},\"min_healthy_mirrors\":{},\"rollback_alerts\":{},\"total_fetched\":{},\"total_accepted\":{},\"total_rejected\":{},\"results\":[{}]}}",
            self.mirrors_queried,
            self.healthy_mirrors,
            self.min_healthy_mirrors,
            self.rollback_alerts,
            self.total_fetched,
            self.total_accepted,
            self.total_rejected,
            per.join(",")
        )
    }
}

/// Syncs verified WOT artifacts incrementally across multiple independent mirrors (e.g., multiple
/// Tor `.onion` mirrors) so no single censoring mirror can withhold an emergency revocation.
///
/// Security invariants:
/// - Validates EVERY mirror address and RFC 7686 `.onion` fail-closed rule BEFORE contacting any
///   mirror.
/// - Detects mirror feed rollback/truncation (`total < saved_since`): flags `rollback_detected`,
///   does NOT count the rolled-back mirror toward `min_healthy_mirrors`, and does not silently
///   rewind the saved cursor (while still performing a best-effort recovery verification scan from
///   `since = 0` to ingest any surviving valid artifacts).
/// - Fails closed (`Err`) if fewer than `min_healthy_mirrors` mirrors respond cleanly.
pub fn sync_mirrors_into_graph(
    mirrors: &[String],
    socks5_proxy: Option<SocketAddr>,
    graph: &mut WotGraph,
    cursors: &mut MirrorCursorBook,
    min_healthy_mirrors: usize,
) -> Result<MultiMirrorSyncReport, String> {
    let clients = build_unique_mirror_clients(mirrors, socks5_proxy)?;
    if min_healthy_mirrors == 0 || min_healthy_mirrors > clients.len() {
        return Err(format!(
            "min_healthy_mirrors ({}) must be in 1..={}",
            min_healthy_mirrors,
            clients.len()
        ));
    }

    // Validate cursor book capacity up front BEFORE any network I/O so we never abort mid-sync.
    let unseen_mirrors = clients
        .iter()
        .filter(|c| !cursors.contains(&c.canonical_key()))
        .count();
    if cursors.len().saturating_add(unseen_mirrors) > MAX_TRACKED_MIRRORS {
        return Err(format!(
            "mirror cursor book ({} existing + {} new) exceeds {} mirror cap; prune retired mirrors first",
            cursors.len(),
            unseen_mirrors,
            MAX_TRACKED_MIRRORS
        ));
    }

    // Stage all mutations into clones and commit atomically ONLY after quorum is satisfied.
    let mut staged_graph = graph.clone();
    let mut staged_cursors = cursors.clone();

    let mut healthy_mirrors = 0usize;
    let mut rollback_alerts = 0usize;
    let mut total_fetched = 0usize;
    let mut total_accepted = 0usize;
    let mut total_rejected = 0usize;
    let mut results = Vec::with_capacity(clients.len());

    for client in &clients {
        let key = client.canonical_key();
        let saved_since = staged_cursors.get(&key);
        match client.sync_into_graph(&mut staged_graph, saved_since) {
            Ok(rep) => {
                if saved_since > 0 && rep.total < saved_since {
                    // Mirror feed shrank/rolled back compared to our persisted cursor!
                    let observed_rollback_total = rep.total;
                    rollback_alerts += 1;
                    let mut fetched = rep.fetched;
                    let mut accepted = rep.accepted;
                    let mut rejected = rep.rejected;
                    let mut final_total = rep.total;
                    // Best-effort recovery rescan from 0 to capture any surviving signed artifacts
                    if let Ok(rec) = client.sync_into_graph(&mut staged_graph, 0) {
                        fetched = fetched.saturating_add(rec.fetched);
                        accepted = accepted.saturating_add(rec.accepted);
                        rejected = rejected.saturating_add(rec.rejected);
                        final_total = rec.total;
                    }
                    total_fetched = total_fetched.saturating_add(fetched);
                    total_accepted = total_accepted.saturating_add(accepted);
                    total_rejected = total_rejected.saturating_add(rejected);
                    results.push(PerMirrorSyncResult {
                        mirror: key,
                        ok: false,
                        rollback_detected: true,
                        fetched,
                        accepted,
                        rejected,
                        next_since: saved_since,
                        total: final_total,
                        error: Some(format!(
                            "mirror feed rollback detected (total {} < saved cursor {})",
                            observed_rollback_total, saved_since
                        )),
                    });
                } else {
                    staged_cursors.set(&key, rep.next_since)?;
                    healthy_mirrors += 1;
                    total_fetched = total_fetched.saturating_add(rep.fetched);
                    total_accepted = total_accepted.saturating_add(rep.accepted);
                    total_rejected = total_rejected.saturating_add(rep.rejected);
                    results.push(PerMirrorSyncResult {
                        mirror: key,
                        ok: true,
                        rollback_detected: false,
                        fetched: rep.fetched,
                        accepted: rep.accepted,
                        rejected: rep.rejected,
                        next_since: rep.next_since,
                        total: rep.total,
                        error: None,
                    });
                }
            }
            Err(e) => {
                results.push(PerMirrorSyncResult {
                    mirror: key,
                    ok: false,
                    rollback_detected: false,
                    fetched: 0,
                    accepted: 0,
                    rejected: 0,
                    next_since: saved_since,
                    total: 0,
                    error: Some(e),
                });
            }
        }
    }

    if healthy_mirrors < min_healthy_mirrors {
        let errs: Vec<String> = results
            .iter()
            .filter_map(|r| r.error.as_ref().map(|e| format!("{}: {}", r.mirror, e)))
            .collect();
        return Err(format!(
            "mirror sync quorum not met ({}/{} healthy, required {}): {}",
            healthy_mirrors,
            clients.len(),
            min_healthy_mirrors,
            errs.join("; ")
        ));
    }

    *graph = staged_graph;
    *cursors = staged_cursors;

    Ok(MultiMirrorSyncReport {
        mirrors_queried: clients.len(),
        healthy_mirrors,
        min_healthy_mirrors,
        rollback_alerts,
        total_fetched,
        total_accepted,
        total_rejected,
        results,
    })
}

/// Per-mirror status returned by [`broadcast_artifact_to_mirrors`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PerMirrorSubmitResult {
    pub mirror: String,
    pub ok: bool,
    pub duplicate: bool,
    pub seq: Option<u64>,
    pub error: Option<String>,
}

/// Aggregated report for broadcasting a signed WOT artifact across multiple mirrors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultiMirrorSubmitReport {
    pub mirrors_targeted: usize,
    pub accepted: usize,
    pub duplicates: usize,
    pub failed: usize,
    pub results: Vec<PerMirrorSubmitResult>,
}

impl MultiMirrorSubmitReport {
    pub fn to_json(&self) -> String {
        let per: Vec<String> = self
            .results
            .iter()
            .map(|r| {
                let seq_json = match r.seq {
                    Some(s) => s.to_string(),
                    None => "null".to_string(),
                };
                let err_json = match &r.error {
                    Some(e) => format!("\"{}\"", escape_json(e)),
                    None => "null".to_string(),
                };
                format!(
                    "{{\"mirror\":\"{}\",\"ok\":{},\"duplicate\":{},\"seq\":{},\"error\":{}}}",
                    escape_json(&r.mirror),
                    r.ok,
                    r.duplicate,
                    seq_json,
                    err_json
                )
            })
            .collect();
        format!(
            "{{\"ok\":true,\"mirrors_targeted\":{},\"accepted\":{},\"duplicates\":{},\"failed\":{},\"results\":[{}]}}",
            self.mirrors_targeted,
            self.accepted,
            self.duplicates,
            self.failed,
            per.join(",")
        )
    }
}

/// Broadcasts a single cryptographically verified [`WotArtifact`] to all unique configured mirrors
/// (e.g., fanning out an emergency revocation across multiple independent `.onion` mirrors).
///
/// Fails closed up front if the artifact signature is invalid or if ANY mirror violates RFC 7686
/// `.onion` / loopback SOCKS5 policy. Returns `Err` if zero mirrors accepted or already held it.
pub fn broadcast_artifact_to_mirrors(
    mirrors: &[String],
    socks5_proxy: Option<SocketAddr>,
    artifact: &WotArtifact,
) -> Result<MultiMirrorSubmitReport, String> {
    if !artifact.verify()? {
        return Err("refusing to broadcast unverified artifact".to_string());
    }
    let clients = build_unique_mirror_clients(mirrors, socks5_proxy)?;

    let mut accepted = 0usize;
    let mut duplicates = 0usize;
    let mut failed = 0usize;
    let mut results = Vec::with_capacity(clients.len());

    for client in &clients {
        let key = client.canonical_key();
        match client.submit_artifact_status(artifact) {
            Ok(SubmitOutcome::Accepted { seq }) => {
                accepted += 1;
                results.push(PerMirrorSubmitResult {
                    mirror: key,
                    ok: true,
                    duplicate: false,
                    seq: Some(seq),
                    error: None,
                });
            }
            Ok(SubmitOutcome::Duplicate) => {
                duplicates += 1;
                results.push(PerMirrorSubmitResult {
                    mirror: key,
                    ok: true,
                    duplicate: true,
                    seq: None,
                    error: None,
                });
            }
            Err(e) => {
                failed += 1;
                results.push(PerMirrorSubmitResult {
                    mirror: key,
                    ok: false,
                    duplicate: false,
                    seq: None,
                    error: Some(e),
                });
            }
        }
    }

    if accepted == 0 && duplicates == 0 {
        let errs: Vec<String> = results
            .iter()
            .filter_map(|r| r.error.as_ref().map(|e| format!("{}: {}", r.mirror, e)))
            .collect();
        return Err(format!("all {} mirror submissions failed: {}", clients.len(), errs.join("; ")));
    }

    Ok(MultiMirrorSubmitReport {
        mirrors_targeted: clients.len(),
        accepted,
        duplicates,
        failed,
        results,
    })
}

fn build_unique_mirror_clients(
    mirrors: &[String],
    socks5_proxy: Option<SocketAddr>,
) -> Result<Vec<WotMirrorClient>, String> {
    if mirrors.is_empty() {
        return Err("at least one mirror address is required".to_string());
    }
    if mirrors.len() > MAX_TRACKED_MIRRORS {
        return Err(format!(
            "mirror list exceeds {} mirror cap",
            MAX_TRACKED_MIRRORS
        ));
    }
    let mut seen = BTreeSet::new();
    let mut clients = Vec::with_capacity(mirrors.len());
    for raw in mirrors {
        let client = WotMirrorClient::new(raw, socks5_proxy)?;
        let key = client.canonical_key();
        if seen.insert(key) {
            clients.push(client);
        }
    }
    Ok(clients)
}

fn canonical_mirror_key(host: &str, port: u16) -> String {
    if let Ok(ip6) = host.parse::<Ipv6Addr>() {
        format!("[{}]:{}", ip6, port)
    } else {
        format!("{}:{}", host.trim_end_matches('.').to_ascii_lowercase(), port)
    }
}

fn is_onion_host(host: &str) -> bool {
    let norm = host.trim_end_matches('.').to_ascii_lowercase();
    norm == "onion" || norm.ends_with(".onion")
}

fn parse_host_port(addr: &str) -> Result<(String, u16), String> {
    let s = addr.trim();
    if s.is_empty() {
        return Err("mirror address cannot be empty".to_string());
    }
    let (host, port_str) = if let Some(rest) = s.strip_prefix('[') {
        let (h, p) = rest
            .split_once("]:")
            .ok_or_else(|| "IPv6 mirror address must use [host]:port format".to_string())?;
        h.parse::<Ipv6Addr>()
            .map_err(|_| "invalid IPv6 address inside [...]".to_string())?;
        (h, p)
    } else {
        let (h, p) = s
            .rsplit_once(':')
            .ok_or_else(|| "mirror address must be in host:port format".to_string())?;
        if h.is_empty()
            || h.len() > 253
            || h.trim_end_matches('.').is_empty()
            || h.starts_with('.')
            || h.contains("..")
            || !h
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        {
            return Err("invalid mirror hostname (ASCII alphanumeric, '-', '.' only)".to_string());
        }
        (h, p)
    };
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid mirror port".to_string());
    }
    let port = port_str
        .parse::<u16>()
        .map_err(|_| "invalid mirror port".to_string())?;
    if port == 0 {
        return Err("mirror port must be > 0".to_string());
    }
    Ok((host.to_string(), port))
}

/// Minimal pure-Rust RFC 1928 SOCKS5 `CONNECT` using `ATYP = 0x03` (remote domain resolution so
/// `.onion` hostnames never leak to local DNS).
fn connect_via_socks5(proxy: SocketAddr, host: &str, port: u16) -> Result<TcpStream, String> {
    if host.is_empty() || host.len() > 255 {
        return Err("SOCKS5 target host must be 1..=255 bytes".to_string());
    }
    let mut stream = TcpStream::connect_timeout(&proxy, CLIENT_IO_TIMEOUT)
        .map_err(|e| format!("connect SOCKS5 proxy {}: {}", proxy, e))?;
    stream
        .set_read_timeout(Some(CLIENT_IO_TIMEOUT))
        .map_err(|e| format!("socks5 set_read_timeout: {}", e))?;
    stream
        .set_write_timeout(Some(CLIENT_IO_TIMEOUT))
        .map_err(|e| format!("socks5 set_write_timeout: {}", e))?;

    // Greeting: VER=5, NMETHODS=1, METHOD=0 (no auth)
    stream
        .write_all(&[0x05, 0x01, 0x00])
        .map_err(|e| format!("socks5 write greeting: {}", e))?;
    let mut greet_resp = [0u8; 2];
    stream
        .read_exact(&mut greet_resp)
        .map_err(|e| format!("socks5 read greeting: {}", e))?;
    if greet_resp != [0x05, 0x00] {
        return Err(format!("socks5 auth negotiation failed: {:?}", greet_resp));
    }

    // CONNECT with ATYP=0x03 (domain name)
    let hb = host.as_bytes();
    let mut req = Vec::with_capacity(7 + hb.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, hb.len() as u8]);
    req.extend_from_slice(hb);
    req.extend_from_slice(&port.to_be_bytes());
    stream
        .write_all(&req)
        .map_err(|e| format!("socks5 write connect: {}", e))?;

    let mut head = [0u8; 4];
    stream
        .read_exact(&mut head)
        .map_err(|e| format!("socks5 read reply header: {}", e))?;
    if head[0] != 0x05 || head[1] != 0x00 {
        return Err(format!("socks5 connect rejected (rep=0x{:02x})", head[1]));
    }
    let drain_len = match head[3] {
        0x01 => 4 + 2,  // IPv4 + port
        0x04 => 16 + 2, // IPv6 + port
        0x03 => {
            let mut dlen = [0u8; 1];
            stream
                .read_exact(&mut dlen)
                .map_err(|e| format!("socks5 read domain len: {}", e))?;
            dlen[0] as usize + 2
        }
        other => return Err(format!("socks5 unknown ATYP 0x{:02x}", other)),
    };
    let mut discard = vec![0u8; drain_len];
    stream
        .read_exact(&mut discard)
        .map_err(|e| format!("socks5 read bound addr: {}", e))?;

    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wot::{IdentityCard, TrustVerdict, WotAttestation, WotRole};
    use mastercoin_tx::crypto::SecretKey;
    use mastercoin_wire::address::Network;

    fn sk(seed: u8) -> SecretKey {
        let mut b = [0u8; 32];
        b[31] = seed;
        SecretKey::from_bytes(b, Network::Regtest).unwrap()
    }

    #[test]
    fn mirror_waits_for_a_request_that_arrives_in_pieces() {
        let server = WotMirrorServer::bind_in_memory("127.0.0.1:0".parse().unwrap()).unwrap();
        let mut s = TcpStream::connect(server.local_addr()).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        // Let the server accept and start reading before each piece arrives.
        for piece in ["GET /wot/health HTTP/1.1\r\n", "Host: 127.0.0.1\r\n\r\n"] {
            thread::sleep(Duration::from_millis(200));
            s.write_all(piece.as_bytes()).unwrap();
        }
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 "), "got: {resp}");
    }

    #[test]
    fn mirror_incremental_sync_and_revocation_override() {
        let server = WotMirrorServer::bind_in_memory("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = server.local_addr().to_string();
        let client = WotMirrorClient::new(&addr, None).unwrap();

        let (len0, max_items) = client.health().unwrap();
        assert_eq!(len0, 0);
        assert_eq!(max_items, MAX_MIRROR_FEED_ITEMS as u64);

        let seed_sk = sk(71);
        let seller_sk = sk(72);

        let card = IdentityCard::create_signed(
            &seller_sk,
            WotRole::Seller,
            "Mirror Shop".to_string(),
            Some("mirrorshop.onion:80".to_string()),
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
            1_000,
            [0u8; 32],
        )
        .unwrap();

        let seq0 = client.submit_artifact(&WotArtifact::Card(card)).unwrap();
        let seq1 = client
            .submit_artifact(&WotArtifact::Attestation(vouch.clone()))
            .unwrap();
        assert_eq!(seq0, 0);
        assert_eq!(seq1, 1);

        // Duplicate artifact submission is cleanly rejected (409)
        assert!(client
            .submit_artifact(&WotArtifact::Attestation(vouch))
            .is_err());

        // Buyer syncs from since=0 -> seller becomes TRUSTED
        let mut buyer = WotGraph::new();
        buyer.add_trusted_seed(seed_sk.compressed_pubkey(), 100).unwrap();
        let rep1 = client.sync_into_graph(&mut buyer, 0).unwrap();
        assert_eq!(rep1.fetched, 2);
        assert_eq!(rep1.accepted, 2);
        assert_eq!(rep1.rejected, 0);
        assert_eq!(rep1.next_since, 2);

        let ev1 = buyer
            .evaluate(seller_sk.compressed_pubkey(), WotRole::Seller)
            .unwrap();
        assert_eq!(ev1.verdict, TrustVerdict::Trusted);

        // Emergency revocation posted later -> buyer incrementally syncs since=2 -> REVOKED!
        let revoke = WotAttestation::create_signed(
            &seed_sk,
            seller_sk.compressed_pubkey(),
            WotRole::Seller,
            AttestationKind::Revoke {
                reason_hash: sha256(b"key-compromise"),
            },
            1_050,
            [0u8; 32],
        )
        .unwrap();
        let seq2 = client
            .submit_artifact(&WotArtifact::Attestation(revoke))
            .unwrap();
        assert_eq!(seq2, 2);

        let rep2 = client.sync_into_graph(&mut buyer, rep1.next_since).unwrap();
        assert_eq!(rep2.fetched, 1);
        assert_eq!(rep2.accepted, 1);
        assert_eq!(rep2.next_since, 3);

        let ev2 = buyer
            .evaluate(seller_sk.compressed_pubkey(), WotRole::Seller)
            .unwrap();
        assert_eq!(ev2.verdict, TrustVerdict::Revoked);

        server.shutdown();
    }

    #[test]
    fn onion_mirror_fails_closed_without_socks5_and_succeeds_over_socks5() {
        // 1. Fail closed without SOCKS5 (lowercase, uppercase, trailing dot, bare "onion", control chars)
        assert!(WotMirrorClient::new("wotmirrorxyz.onion:80", None).is_err());
        assert!(WotMirrorClient::new("WOTMIRRORXYZ.ONION.:80", None).is_err());
        assert!(WotMirrorClient::new("onion:80", None).is_err());
        assert!(WotMirrorClient::new("hidden.onion\x7f:80", None).is_err());
        assert!(WotMirrorClient::new("127.0.0.1:+80", None).is_err());
        assert!(WotMirrorClient::new("[not-an-ipv6]:80", None).is_err());
        // Non-loopback SOCKS5 rejected
        assert!(WotMirrorClient::new(
            "wotmirrorxyz.onion:80",
            Some("8.8.8.8:9050".parse().unwrap())
        )
        .is_err());
        // Non-loopback mirror server bind rejected
        assert!(WotMirrorServer::bind_in_memory("0.0.0.0:0".parse().unwrap()).is_err());

        // 2. Live mock local SOCKS5 proxy forwarding `.onion:80` -> local WotMirrorServer
        let mirror = WotMirrorServer::bind_in_memory("127.0.0.1:0".parse().unwrap()).unwrap();
        let mirror_addr = mirror.local_addr();

        let socks_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let socks_addr = socks_listener.local_addr().unwrap();
        let expected_host = "privatewotmirror777.onion".to_string();
        let expected_host_bg = expected_host.clone();
        let proxy_thread = thread::spawn(move || {
            let (mut client_stream, _) = socks_listener.accept().unwrap();
            let mut g = [0u8; 3];
            client_stream.read_exact(&mut g).unwrap();
            assert_eq!(g, [0x05, 0x01, 0x00]);
            client_stream.write_all(&[0x05, 0x00]).unwrap();

            let mut hdr = [0u8; 5];
            client_stream.read_exact(&mut hdr).unwrap();
            assert_eq!(hdr[0], 0x05);
            assert_eq!(hdr[1], 0x01); // CONNECT
            assert_eq!(hdr[3], 0x03); // ATYP=DOMAIN (remote DNS!)
            let dlen = hdr[4] as usize;
            let mut domain = vec![0u8; dlen];
            client_stream.read_exact(&mut domain).unwrap();
            assert_eq!(std::str::from_utf8(&domain).unwrap(), expected_host_bg);
            let mut port_b = [0u8; 2];
            client_stream.read_exact(&mut port_b).unwrap();
            assert_eq!(u16::from_be_bytes(port_b), 80);

            // Reply success
            client_stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80])
                .unwrap();

            let mut upstream = TcpStream::connect(mirror_addr).unwrap();
            let mut c_clone = client_stream.try_clone().unwrap();
            let mut u_clone = upstream.try_clone().unwrap();
            let t1 = thread::spawn(move || {
                let _ = std::io::copy(&mut c_clone, &mut u_clone);
                let _ = u_clone.shutdown(std::net::Shutdown::Write);
            });
            let _ = std::io::copy(&mut upstream, &mut client_stream);
            let _ = client_stream.shutdown(std::net::Shutdown::Write);
            let _ = t1.join();
        });

        let onion_client =
            WotMirrorClient::new(&format!("{}:80", expected_host), Some(socks_addr)).unwrap();
        let (feed_len, _) = onion_client.health().unwrap();
        assert_eq!(feed_len, 0);

        let _ = proxy_thread.join();
        mirror.shutdown();
    }

    #[test]
    fn mirror_rejects_forged_and_oversized_and_handles_large_headers_and_revocation_quota() {
        let mut rnd = [0u8; 6];
        fill_os_random(&mut rnd).unwrap();
        let feed_path =
            std::env::temp_dir().join(format!("mc_wot_mirror_{}.json", hex::encode(&rnd)));

        let server =
            WotMirrorServer::bind("127.0.0.1:0".parse().unwrap(), Some(feed_path.clone())).unwrap();
        let addr = server.local_addr();

        // 1. Forged signature rejected with 400
        let seller_sk = sk(81);
        let card = IdentityCard::create_signed(
            &seller_sk,
            WotRole::Seller,
            "Honest".to_string(),
            None,
            None,
            0,
            None,
            1_000,
        )
        .unwrap();
        let forged_json = card.to_ingest_json().replace("Honest", "Forged");
        let mut s = TcpStream::connect(addr).unwrap();
        let req = format!(
            "POST /wot/submit HTTP/1.1\r\nHost: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            addr,
            forged_json.len(),
            forged_json
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 400 "), "got: {}", resp);

        // 2. Oversized Content-Length rejected with 413
        let mut s2 = TcpStream::connect(addr).unwrap();
        let req2 = format!(
            "POST /wot/submit HTTP/1.1\r\nHost: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            addr,
            MAX_MIRROR_REQUEST_BODY_BYTES + 1
        );
        s2.write_all(req2.as_bytes()).unwrap();
        let mut resp2 = String::new();
        s2.read_to_string(&mut resp2).unwrap();
        assert!(resp2.starts_with("HTTP/1.1 413 "), "got: {}", resp2);

        // 3. BLOCKER 4 regression: headers near MAX_HTTP_HEADER_BYTES (~7700 bytes) + valid body
        // must NOT drop body bytes and must return 200 OK!
        let valid_json = card.to_ingest_json();
        let pad_header = format!("X-Pad: {}\r\n", "a".repeat(7500));
        let mut s3 = TcpStream::connect(addr).unwrap();
        let req3 = format!(
            "POST /wot/submit HTTP/1.1\r\nHost: {}\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
            addr,
            pad_header,
            valid_json.len(),
            valid_json
        );
        s3.write_all(req3.as_bytes()).unwrap();
        let mut resp3 = String::new();
        s3.read_to_string(&mut resp3).unwrap();
        assert!(resp3.starts_with("HTTP/1.1 200 "), "got: {}", resp3);

        // 4. Restart mirror from persisted feed_path -> verifies atomic persistence survived!
        server.shutdown();
        let server2 =
            WotMirrorServer::bind("127.0.0.1:0".parse().unwrap(), Some(feed_path.clone())).unwrap();
        let client2 = WotMirrorClient::new(&server2.local_addr().to_string(), None).unwrap();
        assert_eq!(client2.health().unwrap().0, 1);

        // 5. MEDIUM 2 regression: separate revocation quota lets a signer publish an emergency
        // revocation even after exhausting MAX_MIRROR_ITEMS_PER_SIGNER (64) normal items!
        let mut state = MirrorFeedState::default();
        let issuer_sk = sk(82);
        for i in 0..MAX_MIRROR_ITEMS_PER_SIGNER {
            let subj = sk(100 + (i as u8));
            let v = WotAttestation::create_signed(
                &issuer_sk,
                subj.compressed_pubkey(),
                WotRole::Seller,
                AttestationKind::Vouch { weight: 50 },
                1_000 + i as u64,
                [0u8; 32],
            )
            .unwrap();
            assert!(state.push_verified(WotArtifact::Attestation(v)).is_ok());
        }
        // 65th normal vouch hits 429
        let extra_v = WotAttestation::create_signed(
            &issuer_sk,
            sk(200).compressed_pubkey(),
            WotRole::Seller,
            AttestationKind::Vouch { weight: 50 },
            2_000,
            [0u8; 32],
        )
        .unwrap();
        assert_eq!(
            state.push_verified(WotArtifact::Attestation(extra_v)).unwrap_err().0,
            429
        );
        // Emergency revocation from the same signer STILL succeeds via dedicated revocation quota!
        let emer_rev = WotAttestation::create_signed(
            &issuer_sk,
            sk(200).compressed_pubkey(),
            WotRole::Seller,
            AttestationKind::Revoke {
                reason_hash: sha256(b"urgent"),
            },
            2_001,
            [0u8; 32],
        )
        .unwrap();
        assert!(state.push_verified(WotArtifact::Attestation(emer_rev)).is_ok());

        server2.shutdown();
        let _ = fs::remove_file(&feed_path);
    }

    #[test]
    fn multi_mirror_anti_censorship_cursors_rollback_and_broadcast() {
        let m1 = WotMirrorServer::bind_in_memory("127.0.0.1:0".parse().unwrap()).unwrap();
        let m2 = WotMirrorServer::bind_in_memory("127.0.0.1:0".parse().unwrap()).unwrap();
        let m1_addr = m1.local_addr().to_string();
        let m2_addr = m2.local_addr().to_string();

        let seed_sk = sk(93);
        let seller_sk = sk(94);
        let vouch = WotArtifact::Attestation(
            WotAttestation::create_signed(
                &seed_sk,
                seller_sk.compressed_pubkey(),
                WotRole::Seller,
                AttestationKind::Vouch { weight: 100 },
                1_000,
                [0u8; 32],
            )
            .unwrap(),
        );

        // 1. Broadcast vouch to both mirrors; second broadcast counts both as duplicates (ok!)
        let mirrors = vec![m1_addr.clone(), m2_addr.clone(), m1_addr.clone()];
        let b1 = broadcast_artifact_to_mirrors(&mirrors, None, &vouch).unwrap();
        assert_eq!(b1.mirrors_targeted, 2); // deduplicated
        assert_eq!(b1.accepted, 2);
        assert_eq!(b1.duplicates, 0);
        assert_eq!(b1.failed, 0);

        let b2 = broadcast_artifact_to_mirrors(&mirrors, None, &vouch).unwrap();
        assert_eq!(b2.accepted, 0);
        assert_eq!(b2.duplicates, 2);
        assert_eq!(b2.failed, 0);

        // Mixed clearnet + .onion without --socks5 MUST fail closed up front
        let bad_list = vec![m1_addr.clone(), "evilmirror.onion:80".to_string()];
        assert!(broadcast_artifact_to_mirrors(&bad_list, None, &vouch).is_err());

        // 2. Sync across both mirrors with persisted cursor book
        let mut rnd = [0u8; 6];
        fill_os_random(&mut rnd).unwrap();
        let cursor_path =
            std::env::temp_dir().join(format!("mc_wot_cursors_{}.json", hex::encode(&rnd)));
        let mut cursors = load_or_new_mirror_cursors(&cursor_path).unwrap();
        let mut buyer = WotGraph::new();
        buyer
            .add_trusted_seed(seed_sk.compressed_pubkey(), 100)
            .unwrap();

        let r1 = sync_mirrors_into_graph(
            &[m1_addr.clone(), m2_addr.clone()],
            None,
            &mut buyer,
            &mut cursors,
            2,
        )
        .unwrap();
        assert_eq!(r1.healthy_mirrors, 2);
        assert_eq!(r1.rollback_alerts, 0);
        assert_eq!(
            buyer
                .evaluate(seller_sk.compressed_pubkey(), WotRole::Seller)
                .unwrap()
                .verdict,
            TrustVerdict::Trusted
        );
        save_mirror_cursors(&cursor_path, &cursors).unwrap();
        let mut cursors = load_or_new_mirror_cursors(&cursor_path).unwrap();
        assert_eq!(cursors.get(&m1_addr), 1);
        assert_eq!(cursors.get(&m2_addr), 1);

        // 3. Anti-censorship: m1 withholds emergency revocation, ONLY m2 receives it!
        let revoke = WotArtifact::Attestation(
            WotAttestation::create_signed(
                &seed_sk,
                seller_sk.compressed_pubkey(),
                WotRole::Seller,
                AttestationKind::Revoke {
                    reason_hash: sha256(b"scam"),
                },
                1_100,
                [0u8; 32],
            )
            .unwrap(),
        );
        WotMirrorClient::new(&m2_addr, None)
            .unwrap()
            .submit_artifact(&revoke)
            .unwrap();

        let r2 = sync_mirrors_into_graph(
            &[m1_addr.clone(), m2_addr.clone()],
            None,
            &mut buyer,
            &mut cursors,
            2,
        )
        .unwrap();
        assert_eq!(r2.total_fetched, 1); // m1 returned 0 new, m2 returned 1 revocation
        assert_eq!(cursors.get(&m1_addr), 1);
        assert_eq!(cursors.get(&m2_addr), 2);
        assert_eq!(
            buyer
                .evaluate(seller_sk.compressed_pubkey(), WotRole::Seller)
                .unwrap()
                .verdict,
            TrustVerdict::Revoked
        );

        // 4. Mirror rollback detection: pretend saved cursor for m1 is 5 while m1 only has total=1
        cursors.set(&m1_addr, 5).unwrap();
        // Requiring 2 healthy mirrors fails closed because m1 is flagged as rolled-back!
        assert!(sync_mirrors_into_graph(
            &[m1_addr.clone(), m2_addr.clone()],
            None,
            &mut buyer,
            &mut cursors,
            2,
        )
        .is_err());
        // With min_healthy_mirrors = 1, m2 satisfies quorum while m1's rollback alert is reported!
        let r3 = sync_mirrors_into_graph(
            &[m1_addr.clone(), m2_addr.clone()],
            None,
            &mut buyer,
            &mut cursors,
            1,
        )
        .unwrap();
        assert_eq!(r3.healthy_mirrors, 1);
        assert_eq!(r3.rollback_alerts, 1);
        assert_eq!(cursors.get(&m1_addr), 5); // cursor NOT silently rewound!

        m1.shutdown();
        m2.shutdown();
        let _ = fs::remove_file(&cursor_path);
    }

    #[test]
    fn qa_regression_atomic_quorum_cursor_cap_midsync_rollback_and_canonical_keys() {
        // MEDIUM 2: dot-only, leading-dot, and consecutive-dot hostnames rejected
        for bad in [".:80", "...:80", ".foo.com:80", "foo..bar:80"] {
            assert!(WotMirrorClient::new(bad, None).is_err(), "should reject {}", bad);
        }

        // MEDIUM 3 & BLOCKER 2: canonical MirrorCursorBook get/set/remove + 64-entry upfront cap
        let mut book = MirrorCursorBook::new();
        book.set("MyMirror.ONION.:80", 7).unwrap();
        assert_eq!(book.get("mymirror.onion:80"), 7);
        assert_eq!(book.get("MYMIRROR.ONION.:80"), 7);
        assert!(book.remove("MYMIRROR.ONION:80"));
        assert_eq!(book.get("mymirror.onion:80"), 0);

        book.set("[0:0:0:0:0:0:0:1]:8080", 12).unwrap();
        assert_eq!(book.get("[::1]:8080"), 12);
        assert!(book.remove("[::1]:8080"));
        assert!(book.is_empty());

        for i in 0..MAX_TRACKED_MIRRORS {
            book.set(&format!("127.0.0.1:{}", 10000 + i), i as u64)
                .unwrap();
        }
        let mut g = WotGraph::new();
        // Fails upfront before any network I/O because 64 + 1 unseen > 64
        let cap_err = sync_mirrors_into_graph(
            &["127.0.0.1:19999".to_string()],
            None,
            &mut g,
            &mut book,
            1,
        )
        .unwrap_err();
        assert!(cap_err.contains("mirror cap"), "got: {}", cap_err);

        // BLOCKER 1: Quorum failure leaves graph and cursors completely unchanged in memory!
        let m1 = WotMirrorServer::bind_in_memory("127.0.0.1:0".parse().unwrap()).unwrap();
        let m1_addr = m1.local_addr().to_string();
        let seed_sk = sk(95);
        let seller_sk = sk(96);
        let vouch = WotArtifact::Attestation(
            WotAttestation::create_signed(
                &seed_sk,
                seller_sk.compressed_pubkey(),
                WotRole::Seller,
                AttestationKind::Vouch { weight: 100 },
                1_000,
                [0u8; 32],
            )
            .unwrap(),
        );
        WotMirrorClient::new(&m1_addr, None)
            .unwrap()
            .submit_artifact(&vouch)
            .unwrap();

        // Bind and immediately drop a closed port to guarantee m2 connection failure
        let closed_port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let mut buyer = WotGraph::new();
        buyer
            .add_trusted_seed(seed_sk.compressed_pubkey(), 100)
            .unwrap();
        let mut cursors = MirrorCursorBook::new();
        assert!(sync_mirrors_into_graph(
            &[m1_addr.clone(), closed_port.to_string()],
            None,
            &mut buyer,
            &mut cursors,
            2,
        )
        .is_err());
        // Neither graph nor cursors was mutated!
        assert!(buyer.attestations().is_empty());
        assert!(cursors.is_empty());
        m1.shutdown();

        // BLOCKER 3a: Malicious mirror rolling back `total` mid-sync (page 1 -> page 2) rejected!
        let bad_rb_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let bad_rb_addr = bad_rb_listener.local_addr().unwrap();
        let rb_thread = thread::spawn(move || {
            for page_no in 0..2 {
                if let Ok((mut s, _)) = bad_rb_listener.accept() {
                    let mut tmp = [0u8; 1024];
                    let _ = s.read(&mut tmp);
                    let body = if page_no == 0 {
                        r#"{"ok":true,"since":5,"next_since":50,"total":100,"artifacts":[]}"#
                    } else {
                        r#"{"ok":true,"since":50,"next_since":10,"total":10,"artifacts":[]}"#
                    };
                    let _ = write_http_json(&mut s, 200, "OK", body);
                }
            }
        });
        let rb_client = WotMirrorClient::new(&bad_rb_addr.to_string(), None).unwrap();
        let mut g_rb = WotGraph::new();
        let rb_err = rb_client.sync_into_graph(&mut g_rb, 5).unwrap_err();
        assert!(rb_err.contains("mid-sync"), "got: {}", rb_err);
        let _ = rb_thread.join();

        // BLOCKER 3b: Slow-drip mirror exceeding MAX_SYNC_PAGES before reaching total rejected!
        let drip_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let drip_addr = drip_listener.local_addr().unwrap();
        let drip_thread = thread::spawn(move || {
            for seq in 0..MAX_SYNC_PAGES {
                if let Ok((mut s, _)) = drip_listener.accept() {
                    let mut tmp = [0u8; 1024];
                    let _ = s.read(&mut tmp);
                    let body = format!(
                        "{{\"ok\":true,\"since\":{},\"next_since\":{},\"total\":1000,\"artifacts\":[]}}",
                        seq,
                        seq + 1
                    );
                    let _ = write_http_json(&mut s, 200, "OK", &body);
                }
            }
        });
        let drip_client = WotMirrorClient::new(&drip_addr.to_string(), None).unwrap();
        let mut g_drip = WotGraph::new();
        let drip_err = drip_client.sync_into_graph(&mut g_drip, 0).unwrap_err();
        assert!(drip_err.contains("page cap"), "got: {}", drip_err);
        let _ = drip_thread.join();
    }
}
