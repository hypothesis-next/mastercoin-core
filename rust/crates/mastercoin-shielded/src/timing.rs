//! Std-only network response-timing equalization helpers (`timing.rs`).
//!
//! Applies the worst-case latency-equalization principle (buffering every response to a
//! deterministic minimum duration or fixed monotonic release tick) so secret-dependent
//! processing differences — note decryption hits vs misses, spent/pending nullifier
//! lookups, proof verification success vs failure, wallet balance scans, and Bearer
//! authentication failures — do not leak through request latency.
//!
//! Zero external dependencies (`std::time::Instant` + `std::thread`).

use std::collections::BTreeMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Shutdown, TcpStream};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::thread;
use std::time::{Duration, Instant};

/// Default upper bound on concurrent in-flight padded HTTP processing slots per shielded daemon
/// (`ShieldedPoolServer`, `OperatorSignerServer`, `ShieldedWalletServer`).
///
/// Decoupling per-connection response pacing from the `accept()` loop eliminates
/// head-of-line blocking (so one client's slot sleep cannot stall another client's
/// accept latency), while capping active slots prevents thread-exhaustion DoS.
pub const DEFAULT_MAX_CONCURRENT_HTTP_CONNS: usize = 32;
/// Default per-peer IP ceiling on concurrent in-flight padded HTTP processing slots so no
/// single client IP can monopolize all [`DEFAULT_MAX_CONCURRENT_HTTP_CONNS`] worker slots.
pub const DEFAULT_MAX_CONNS_PER_PEER: usize = 16;
/// Upper bound on simultaneous pre-read HTTP intake threads (each bounded by a short
/// [`DEFAULT_HTTP_HEADER_READ_TIMEOUT`] wall-clock header deadline before acquiring any
/// processing slot, defeating silent/trickle Slowloris sockets).
pub const DEFAULT_MAX_HTTP_INTAKE_CONNS: usize = 256;
/// Strict total wall-clock deadline to receive complete HTTP request headers (`\r\n\r\n`)
/// before a processing slot is acquired.
pub const DEFAULT_HTTP_HEADER_READ_TIMEOUT: Duration = Duration::from_millis(250);
/// Strict total wall-clock deadline to receive the declared `Content-Length` HTTP body.
pub const DEFAULT_HTTP_BODY_READ_TIMEOUT: Duration = Duration::from_millis(2_000);

/// Default minimum response duration (ms) for M2 transfer verification endpoints
/// (`POST /v2/transfer`, `POST /v2/epoch/submit`) on `ShieldedPoolServer`.
pub const DEFAULT_POOL_TRANSFER_PAD_MS: u64 = 150;
/// Default minimum response duration (ms) for authenticated pool admin endpoints
/// (`POST /v2/pegin`, `POST /v2/epoch/flush`) on `ShieldedPoolServer`.
pub const DEFAULT_POOL_ADMIN_PAD_MS: u64 = 20;
/// Default minimum response duration (ms) for authenticated operator checkpoint signing
/// (`POST /sign/checkpoint` and auth failures) on `OperatorSignerServer`.
pub const DEFAULT_OPERATOR_SIGN_PAD_MS: u64 = 20;
/// Default minimum response duration (ms) for fast authenticated wallet endpoints
/// (`GET /wallet/balance`, `/wallet/address`, `/wallet/status`, `/wallet/subaddresses`,
/// `POST /wallet/subaddress`, `POST /wallet/pegin-payload`, `POST /wallet/export-seed`, `401`).
pub const DEFAULT_WALLET_FAST_PAD_MS: u64 = 20;
/// Default base minimum response duration (ms) for `POST /wallet/sync` (including `401`/`502`/empty).
pub const DEFAULT_WALLET_SYNC_PAD_MS: u64 = 50;
/// Default per-fetched-note duration budget (ms) added on top of `sync_pad_ms` in `POST /wallet/sync`.
/// Because the fetched pool note count `N` is public (`/v2/notes`), adding `N * sync_per_note_ms`
/// (capped at [`DEFAULT_WALLET_SYNC_MAX_EXTRA_MS`]) keeps `0`-hit and `N`-hit incremental scans on
/// the exact same deadline without stalling cold initial syncs of thousands of historical notes.
pub const DEFAULT_WALLET_SYNC_PER_NOTE_MS: u64 = 5;
/// Default ceiling (ms) on the extra per-note duration added to `sync_pad_ms` in `POST /wallet/sync`
/// so a cold initial sync of e.g. 10,000 historical notes caps its base slot at `2.05 s` (and
/// quantizes larger scans via overrun slot rounding) rather than sleeping for 50–100+ seconds.
pub const DEFAULT_WALLET_SYNC_MAX_EXTRA_MS: u64 = 2_000;
/// Default minimum response duration (ms) for KDF-bearing wallet endpoints
/// (`POST /wallet/backup`, `POST /wallet/restore`).
pub const DEFAULT_WALLET_KDF_PAD_MS: u64 = 200;
/// Default minimum response duration (ms) for M2 proving wallet endpoints
/// (`POST /wallet/send`, `POST /wallet/cover`), sized with headroom above typical 0.50–0.87s
/// release M2 proving p99 so normal sends stay inside slot 1 (`k = 1`).
pub const DEFAULT_WALLET_SEND_PAD_MS: u64 = 1_500;
/// Default block-scan equalization floor (ms) for the `mastercoin-shielded-bridge watch` CLI daemon.
pub const DEFAULT_BRIDGE_CLI_SCAN_PAD_MS: u64 = 50;

/// Convert nanoseconds (`u128`) into a `Duration`, saturating on overflow.
fn nanos_to_duration(nanos: u128) -> Duration {
    let secs = (nanos / 1_000_000_000).min(u64::MAX as u128) as u64;
    let subsec = (nanos % 1_000_000_000) as u32;
    Duration::new(secs, subsec)
}

/// Compute the next strictly-future slot boundary on a fixed monotonic tick grid
/// anchored at `origin` with step `interval` (`origin + k * interval > after`).
///
/// Reused by both `--flush-interval-secs` pool epoch batching and bridge poll loops so
/// work duration never drifts subsequent slot phases and overruns advance cleanly to the
/// next grid boundary without an O(overrun/interval) loop.
pub fn next_grid_tick(origin: Instant, interval: Duration, after: Instant) -> Instant {
    let step_nanos = interval.as_nanos();
    if step_nanos == 0 {
        return after;
    }
    let elapsed_nanos = after.saturating_duration_since(origin).as_nanos();
    let slots = (elapsed_nanos / step_nanos).saturating_add(1);
    origin
        .checked_add(nanos_to_duration(slots.saturating_mul(step_nanos)))
        .unwrap_or(after)
}

/// Monotonic response-timing pacer supporting fixed slot lengths and/or fixed-tick release.
///
/// Implements the worst-case beam-buffering / slot-equalization rule:
/// - Fast responses are held until the deterministic slot deadline
///   `started_at + min_duration + extra_min` (or snapped up to `origin + k * tick` when
///   `tick > 0`).
/// - **Overrun rounding:** If processing overruns its initial slot (`finished_at > d1`),
///   the pacer rounds **up** to the next slot boundary rather than returning early:
///   - When `tick > 0`: `origin + ceil((finished_at - origin) / tick) * tick`.
///   - When `tick == 0` and `slot = min_duration + extra_min > 0`:
///     `started_at + ceil((finished_at - started_at) / slot) * slot`.
///   Note: overrun rounding hides fine-grained sub-slot secret timing variation, but the
///   quantized integer slot count `k = ceil(elapsed / slot)` remains observable whenever
///   processing exceeds `1 * slot`. Production slot lengths should therefore be sized above
///   the worst-case p99 latency of the secret-bearing path.
///
/// Because `started_at`, `min_duration`, `extra_min` (public-only, e.g. public pool note count),
/// and `tick` are independent of secret state, both fast error/miss paths and slow success/hit
/// paths release on the same slot schedule.
#[derive(Clone, Copy, Debug)]
pub struct ResponsePacer {
    origin: Instant,
    min_duration: Duration,
    tick: Duration,
}

impl ResponsePacer {
    /// Create a pacer with `min_duration_ms` floor and optional `tick_ms` release grid (`0` = off).
    pub fn new(origin: Instant, min_duration_ms: u64, tick_ms: u64) -> Self {
        Self {
            origin,
            min_duration: Duration::from_millis(min_duration_ms),
            tick: Duration::from_millis(tick_ms),
        }
    }

    /// Disabled pacer (no artificial delay; returns immediately).
    pub fn disabled(origin: Instant) -> Self {
        Self::new(origin, 0, 0)
    }

    pub fn is_enabled(&self) -> bool {
        !self.min_duration.is_zero() || !self.tick.is_zero()
    }

    /// Compute the deterministic release deadline for a request that arrived at `started_at`
    /// and completed processing at `finished_at`, optionally adding a public-only `extra_min`
    /// budget (e.g., proportional to public note count).
    ///
    /// If `finished_at` overran the initial slot, the returned deadline is rounded **up** to
    /// the next slot boundary so overruns never return early off-grid.
    pub fn deadline_for_completion(
        &self,
        started_at: Instant,
        finished_at: Instant,
        extra_min: Duration,
    ) -> Option<Instant> {
        let slot = self.min_duration.saturating_add(extra_min);
        if slot.is_zero() && self.tick.is_zero() {
            return None;
        }
        let earliest = started_at.checked_add(slot).unwrap_or(started_at);
        let effective_now = if finished_at > started_at {
            finished_at
        } else {
            started_at
        };

        if !self.tick.is_zero() {
            let tick_nanos = self.tick.as_nanos();
            if tick_nanos == 0 {
                return Some(earliest);
            }
            let floor = earliest.max(effective_now);
            let since_origin = floor.saturating_duration_since(self.origin).as_nanos();
            let slots = since_origin.div_ceil(tick_nanos).max(1);
            let target_nanos = slots.saturating_mul(tick_nanos);
            return self
                .origin
                .checked_add(nanos_to_duration(target_nanos))
                .or(Some(floor));
        }

        // Fixed per-request slot length `slot = min_duration + extra_min` (> 0):
        // fast responses wait for slot 1 (`started_at + slot`); overruns round up to
        // `started_at + ceil(elapsed / slot) * slot`.
        let slot_nanos = slot.as_nanos();
        let elapsed_nanos = effective_now.saturating_duration_since(started_at).as_nanos();
        let slots = elapsed_nanos.div_ceil(slot_nanos).max(1);
        let target_nanos = slots.saturating_mul(slot_nanos);
        started_at
            .checked_add(nanos_to_duration(target_nanos))
            .or(Some(earliest))
    }

    /// Compute the initial (non-overrun) deterministic release deadline for a request that
    /// arrived at `started_at`, optionally adding a public-only `extra_min` budget.
    pub fn deadline_for(&self, started_at: Instant, extra_min: Duration) -> Option<Instant> {
        self.deadline_for_completion(started_at, started_at, extra_min)
    }

    /// Hold the current thread until the deterministic release deadline for `started_at`
    /// (rounding up to the next slot if work overran the initial slot).
    pub fn wait_from(&self, started_at: Instant) {
        self.wait_from_with_extra(started_at, Duration::ZERO);
    }

    /// Hold the current thread until the deterministic release deadline for `started_at`
    /// plus a public-only `extra_min` duration (rounding up to the next slot on overrun).
    pub fn wait_from_with_extra(&self, started_at: Instant, extra_min: Duration) {
        let finished_at = Instant::now();
        if let Some(deadline) = self.deadline_for_completion(started_at, finished_at, extra_min) {
            sleep_until_deadline(deadline);
        }
    }

    /// Same as [`Self::wait_from_with_extra`], but aborts artificial padding sleep promptly
    /// if `stop` is signaled during graceful daemon shutdown.
    pub fn wait_from_until_stopped(
        &self,
        started_at: Instant,
        extra_min: Duration,
        stop: &AtomicBool,
    ) {
        let finished_at = Instant::now();
        if let Some(deadline) = self.deadline_for_completion(started_at, finished_at, extra_min) {
            sleep_until_deadline_or_stop(deadline, stop);
        }
    }
}

#[derive(Default, Debug)]
struct CapState {
    active_total: usize,
    per_peer: BTreeMap<IpAddr, usize>,
}

/// RAII concurrency cap enforcing both a global active-slot limit and a per-peer IP limit.
#[derive(Clone, Debug)]
pub struct ConcurrencyCap {
    state: Arc<Mutex<CapState>>,
    max_total: usize,
    max_per_peer: usize,
}

/// RAII permit acquired from [`ConcurrencyCap`]; decrements global and per-peer counts
/// automatically when dropped (including on unwind).
#[derive(Debug)]
pub struct ConnectionPermit {
    state: Arc<Mutex<CapState>>,
    peer: Option<IpAddr>,
}

impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        if let Ok(mut st) = self.state.lock() {
            st.active_total = st.active_total.saturating_sub(1);
            if let Some(ip) = self.peer {
                if let Some(cnt) = st.per_peer.get_mut(&ip) {
                    *cnt = cnt.saturating_sub(1);
                    if *cnt == 0 {
                        st.per_peer.remove(&ip);
                    }
                }
            }
        }
    }
}

impl ConcurrencyCap {
    pub fn new(max: usize) -> Self {
        Self::with_per_peer(max, max)
    }

    pub fn with_per_peer(max_total: usize, max_per_peer: usize) -> Self {
        let total = max_total.max(1);
        let per_peer = max_per_peer.max(1).min(total);
        Self {
            state: Arc::new(Mutex::new(CapState::default())),
            max_total: total,
            max_per_peer: per_peer,
        }
    }

    pub fn try_acquire(&self) -> Option<ConnectionPermit> {
        self.try_acquire_for_peer(None)
    }

    pub fn try_acquire_for_peer(&self, peer: Option<IpAddr>) -> Option<ConnectionPermit> {
        let mut st = self.state.lock().ok()?;
        if st.active_total >= self.max_total {
            return None;
        }
        if let Some(ip) = peer {
            let cur_peer = st.per_peer.get(&ip).copied().unwrap_or(0);
            if cur_peer >= self.max_per_peer {
                return None;
            }
            st.per_peer.insert(ip, cur_peer + 1);
        }
        st.active_total += 1;
        drop(st);
        Some(ConnectionPermit {
            state: self.state.clone(),
            peer,
        })
    }

    pub fn active_count(&self) -> usize {
        self.state.lock().map(|s| s.active_total).unwrap_or(0)
    }
}

/// Tracks spawned HTTP worker `JoinHandle`s, pruning finished handles on each spawn and
/// joining **every** worker deterministically on daemon shutdown (no arbitrary timeout).
pub struct WorkerTracker {
    handles: Mutex<Vec<thread::JoinHandle<()>>>,
}

impl Default for WorkerTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl WorkerTracker {
    pub fn new() -> Self {
        Self {
            handles: Mutex::new(Vec::new()),
        }
    }

    pub fn spawn<F>(&self, f: F) -> bool
    where
        F: FnOnce() + Send + 'static,
    {
        let Ok(mut list) = self.handles.lock() else {
            return false;
        };
        let mut still_running = Vec::with_capacity(list.len() + 1);
        for h in list.drain(..) {
            if h.is_finished() {
                let _ = h.join();
            } else {
                still_running.push(h);
            }
        }
        match thread::Builder::new().spawn(f) {
            Ok(h) => {
                still_running.push(h);
                *list = still_running;
                true
            }
            Err(_) => {
                *list = still_running;
                false
            }
        }
    }

    /// Join every tracked worker thread unconditionally.
    pub fn join_all(&self) {
        let handles = match self.handles.lock() {
            Ok(mut list) => std::mem::take(&mut *list),
            Err(poisoned) => std::mem::take(&mut *poisoned.into_inner()),
        };
        for h in handles {
            let _ = h.join();
        }
    }
}

/// Result of reading an incoming HTTP/1.1 request under strict pre-slot wall-clock deadlines.
#[derive(Debug)]
pub enum HttpReadOutcome {
    Ok { headers: String, body: String },
    Timeout,
    PayloadTooLarge,
    MalformedOrEof,
}

/// Read an HTTP/1.1 request enforcing strict wall-clock header and body deadlines BEFORE
/// taking a daemon processing slot (defeating silent/trickle Slowloris attacks and ensuring
/// request bytes are drained from the TCP socket before any `4xx`/`503` response is sent).
pub fn read_http_request_with_deadline(
    stream: &mut TcpStream,
    header_timeout: Duration,
    body_timeout: Duration,
    max_body_bytes: usize,
) -> HttpReadOutcome {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_deadline = Instant::now() + header_timeout;
    let header_end;
    loop {
        let now = Instant::now();
        if now >= header_deadline {
            return HttpReadOutcome::Timeout;
        }
        let rem = header_deadline
            .saturating_duration_since(now)
            .max(Duration::from_millis(1));
        let _ = stream.set_read_timeout(Some(rem));
        match stream.read(&mut chunk) {
            Ok(0) => return HttpReadOutcome::MalformedOrEof,
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    header_end = pos;
                    break;
                }
                if raw.len() > 65_536 {
                    return HttpReadOutcome::MalformedOrEof;
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
                return HttpReadOutcome::Timeout;
            }
            Err(_) => return HttpReadOutcome::MalformedOrEof,
        }
    }

    let headers = String::from_utf8_lossy(&raw[..header_end]).to_string();
    let Some(content_len) = parse_strict_http11_headers(&headers) else {
        return HttpReadOutcome::MalformedOrEof;
    };

    let body_start = header_end + 4;
    if content_len > max_body_bytes {
        // Best-effort bounded drain (up to 64 KiB within 50ms) so typical oversized requests
        // receive a clean HTTP 413 FIN rather than a kernel TCP RST on unread socket data.
        let drain_deadline = Instant::now() + Duration::from_millis(50);
        let mut drained = raw.len().saturating_sub(body_start);
        while drained < content_len.min(65_536) && Instant::now() < drain_deadline {
            let _ = stream.set_read_timeout(Some(Duration::from_millis(10)));
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => drained += n,
            }
        }
        return HttpReadOutcome::PayloadTooLarge;
    }

    let body_deadline = Instant::now() + body_timeout;
    while raw.len() - body_start < content_len {
        let now = Instant::now();
        if now >= body_deadline {
            return HttpReadOutcome::Timeout;
        }
        let rem = body_deadline
            .saturating_duration_since(now)
            .max(Duration::from_millis(1));
        let _ = stream.set_read_timeout(Some(rem));
        match stream.read(&mut chunk) {
            Ok(0) => return HttpReadOutcome::MalformedOrEof,
            Ok(n) => raw.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
                return HttpReadOutcome::Timeout;
            }
            Err(_) => return HttpReadOutcome::MalformedOrEof,
        }
    }

    let body =
        String::from_utf8_lossy(&raw[body_start..body_start + content_len]).to_string();
    HttpReadOutcome::Ok { headers, body }
}

/// Enforce RFC 9112 §6.1–§6.3 HTTP/1.1 request-framing invariants against request smuggling:
/// - Request line must contain `METHOD SP TARGET SP HTTP/1.x` with no control characters.
/// - Reject any `Transfer-Encoding` header (chunked/stacked encodings are unsupported).
/// - Reject duplicate `Content-Length` headers or non-ASCII-digit `Content-Length` values.
fn parse_strict_http11_headers(headers: &str) -> Option<usize> {
    let mut lines = headers.split("\r\n");
    let req_line = lines.next()?;
    if req_line.is_empty() || req_line.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?;
    let target = parts.next()?;
    let version = parts.next()?;
    if parts.next().is_some()
        || !method.bytes().all(|b| b.is_ascii_uppercase())
        || (!target.starts_with('/') && target != "*")
        || (version != "HTTP/1.1" && version != "HTTP/1.0")
    {
        return None;
    }

    let mut content_len: Option<usize> = None;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, val) = line.split_once(':')?;
        let name_trimmed = name.trim();
        // RFC 9112 §5.1: no whitespace permitted between header field-name and colon
        if name_trimmed.len() != name.len() || name_trimmed.is_empty() {
            return None;
        }
        if name_trimmed.eq_ignore_ascii_case("transfer-encoding") {
            return None;
        }
        if name_trimmed.eq_ignore_ascii_case("content-length") {
            if content_len.is_some() {
                // Reject duplicate Content-Length headers (double-CL smuggling)
                return None;
            }
            let v = val.trim();
            if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            content_len = Some(v.parse::<usize>().ok()?);
        }
    }
    Some(content_len.unwrap_or(0))
}

/// Best-effort bounded socket drain + flush + `Shutdown::Write` when shedding extreme
/// intake floods (> [`DEFAULT_MAX_HTTP_INTAKE_CONNS`] simultaneous sockets) so clients
/// still receive a valid `503` + `Retry-After: 1` instead of a kernel TCP `RST`.
pub fn drain_and_shed_overload(
    stream: &mut TcpStream,
    extra_headers: &str,
    pad_ms: u64,
    stop: &AtomicBool,
) {
    let started_at = Instant::now();
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(40)));
    let mut scratch = [0u8; 4096];
    let _ = stream.read(&mut scratch);
    if pad_ms > 0 {
        sleep_until_deadline_or_stop(started_at + Duration::from_millis(pad_ms), stop);
    }
    let headers = format!("Retry-After: 1\r\n{extra_headers}");
    write_http_json_graceful(
        stream,
        "503 Service Unavailable",
        &headers,
        r#"{"error":"server busy"}"#,
    );
}

/// Write an HTTP/1.1 JSON response, flush, and half-close the write side (`Shutdown::Write`)
/// so the kernel delivers a clean TCP `FIN` rather than resetting the connection.
pub fn write_http_json_graceful(
    stream: &mut TcpStream,
    status: &str,
    extra_headers: &str,
    body: &str,
) {
    let resp = format!(
        "HTTP/1.1 {status}\r\n{extra_headers}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
    let _ = stream.shutdown(Shutdown::Write);
}

/// Sleep cleanly until `deadline` using coarse OS sleeps followed by short cooperative yields
/// in the final sub-millisecond window so release jitter stays tight without burning CPU.
pub fn sleep_until_deadline(deadline: Instant) {
    loop {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let remaining = deadline.saturating_duration_since(now);
        if remaining > Duration::from_millis(2) {
            thread::sleep(remaining - Duration::from_millis(1));
        } else if remaining > Duration::from_micros(500) {
            thread::sleep(Duration::from_micros(250));
        } else {
            thread::yield_now();
        }
    }
}

/// Same as [`sleep_until_deadline`], but checks `stop` at <= 10ms intervals so graceful
/// daemon shutdown wakes padded worker threads promptly without abandoning them.
pub fn sleep_until_deadline_or_stop(deadline: Instant, stop: &AtomicBool) {
    loop {
        if stop.load(Ordering::Acquire) {
            break;
        }
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let remaining = deadline.saturating_duration_since(now);
        if remaining > Duration::from_millis(12) {
            thread::sleep(Duration::from_millis(10));
        } else if remaining > Duration::from_millis(2) {
            thread::sleep(remaining - Duration::from_millis(1));
        } else if remaining > Duration::from_micros(500) {
            thread::sleep(Duration::from_micros(250));
        } else {
            thread::yield_now();
        }
    }
}

/// Response-timing equalization policy for [`crate::pool_server::ShieldedPoolServer`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolTimingPolicy {
    /// Minimum response duration (ms) for `POST /v2/transfer` and `POST /v2/epoch/submit`
    /// across all outcomes (valid proof, nullifier hit, bad proof, parse error, `batch_only` 403).
    pub transfer_pad_ms: u64,
    /// Minimum response duration (ms) for `POST /v2/pegin` and `POST /v2/epoch/flush`
    /// across all outcomes (`401`, `400`, `409`, `503`, `200`).
    pub admin_pad_ms: u64,
    /// Optional fixed-tick release grid (ms). When `> 0`, padded responses are released only
    /// on aligned monotonic tick boundaries `>= started_at + pad_ms`. `0` = fixed-minimum only.
    pub tick_ms: u64,
}

impl Default for PoolTimingPolicy {
    fn default() -> Self {
        Self {
            transfer_pad_ms: DEFAULT_POOL_TRANSFER_PAD_MS,
            admin_pad_ms: DEFAULT_POOL_ADMIN_PAD_MS,
            tick_ms: 0,
        }
    }
}

impl PoolTimingPolicy {
    /// Disable all pool response-timing equalization (useful for before/after benchmarks).
    pub fn disabled() -> Self {
        Self {
            transfer_pad_ms: 0,
            admin_pad_ms: 0,
            tick_ms: 0,
        }
    }
}

/// Response-timing equalization policy for [`crate::operator::OperatorSignerServer`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OperatorTimingPolicy {
    /// Minimum response duration (ms) for `POST /sign/checkpoint` and all non-`/health`
    /// authenticated routes (`401`, `404`, `400`, `200`).
    pub sign_pad_ms: u64,
    /// Optional fixed-tick release grid (ms). `0` = fixed-minimum only.
    pub tick_ms: u64,
}

impl Default for OperatorTimingPolicy {
    fn default() -> Self {
        Self {
            sign_pad_ms: DEFAULT_OPERATOR_SIGN_PAD_MS,
            tick_ms: 0,
        }
    }
}

impl OperatorTimingPolicy {
    /// Disable operator response-timing equalization (useful for before/after benchmarks).
    pub fn disabled() -> Self {
        Self {
            sign_pad_ms: 0,
            tick_ms: 0,
        }
    }
}

/// Response-timing equalization policy for [`crate::wallet_daemon::ShieldedWalletServer`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WalletTimingPolicy {
    /// Minimum response duration (ms) for fast authenticated wallet endpoints
    /// (`GET /wallet/balance`, `/wallet/address`, `/wallet/status`, `/wallet/subaddresses`,
    /// `/wallet/audit-key`, `POST /wallet/subaddress`, `POST /wallet/pegin-payload`,
    /// `POST /wallet/export-seed`, and `401`/`404`).
    pub fast_pad_ms: u64,
    /// Base minimum response duration (ms) for `POST /wallet/sync` (including `401`/`502`/0-note).
    pub sync_pad_ms: u64,
    /// Additional public-only budget (ms) per newly fetched pool note in `POST /wallet/sync`
    /// so `0`-hit and `N`-hit scans finish on the same deterministic deadline.
    pub sync_per_note_ms: u64,
    /// Upper bound (ms) on `N * sync_per_note_ms` so cold initial syncs of thousands of notes
    /// never pad for tens/hundreds of seconds (`0` = uncapped when `sync_per_note_ms > 0`).
    pub sync_max_extra_ms: u64,
    /// Minimum response duration (ms) for KDF endpoints (`POST /wallet/backup`, `POST /wallet/restore`).
    pub kdf_pad_ms: u64,
    /// Minimum response duration (ms) for M2 proving endpoints (`POST /wallet/send`, `POST /wallet/cover`).
    pub send_pad_ms: u64,
    /// Optional fixed-tick release grid (ms). `0` = fixed-minimum only.
    pub tick_ms: u64,
}

impl Default for WalletTimingPolicy {
    fn default() -> Self {
        Self {
            fast_pad_ms: DEFAULT_WALLET_FAST_PAD_MS,
            sync_pad_ms: DEFAULT_WALLET_SYNC_PAD_MS,
            sync_per_note_ms: DEFAULT_WALLET_SYNC_PER_NOTE_MS,
            sync_max_extra_ms: DEFAULT_WALLET_SYNC_MAX_EXTRA_MS,
            kdf_pad_ms: DEFAULT_WALLET_KDF_PAD_MS,
            send_pad_ms: DEFAULT_WALLET_SEND_PAD_MS,
            tick_ms: 0,
        }
    }
}

impl WalletTimingPolicy {
    /// Disable all wallet response-timing equalization (useful for before/after benchmarks).
    pub fn disabled() -> Self {
        Self {
            fast_pad_ms: 0,
            sync_pad_ms: 0,
            sync_per_note_ms: 0,
            sync_max_extra_ms: 0,
            kdf_pad_ms: 0,
            send_pad_ms: 0,
            tick_ms: 0,
        }
    }

    /// Compute the bounded public-note extra pad duration for `POST /wallet/sync`.
    pub fn sync_extra_duration(&self, public_fetched_notes: usize) -> Duration {
        let raw_ms = (public_fetched_notes as u64).saturating_mul(self.sync_per_note_ms);
        let capped_ms = if self.sync_max_extra_ms > 0 {
            raw_ms.min(self.sync_max_extra_ms)
        } else {
            raw_ms
        };
        Duration::from_millis(capped_ms)
    }
}

/// Outbound pacing / equalization policy for [`crate::l1_bridge::L1BridgeWatcher`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BridgeTimingPolicy {
    /// Minimum duration (ms) for each `scan_and_mint_pegins` cycle so blocks with registered
    /// deposit-intent hits and blocks with zero hits take the same wall-clock time. `0` = off.
    pub scan_pad_ms: u64,
    /// Optional minimum spacing (ms) per L1 peg-out broadcast in `flush_pegouts_for_epoch`. `0` = off.
    pub pegout_pace_ms: u64,
    /// Optional fixed-tick release grid (ms) for scan completion and peg-out pacing. `0` = off.
    pub tick_ms: u64,
}

impl BridgeTimingPolicy {
    pub fn disabled() -> Self {
        Self::default()
    }

    /// Sensible default for the long-running `mastercoin-shielded-bridge watch` CLI daemon.
    pub fn cli_default() -> Self {
        Self {
            scan_pad_ms: DEFAULT_BRIDGE_CLI_SCAN_PAD_MS,
            pegout_pace_ms: 0,
            tick_ms: 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pacer_disabled_has_no_deadline() {
        let origin = Instant::now();
        let p = ResponsePacer::disabled(origin);
        assert!(!p.is_enabled());
        assert!(p.deadline_for(origin, Duration::ZERO).is_none());
    }

    #[test]
    fn pacer_fixed_min_and_fixed_tick_deadlines_are_secret_independent() {
        let origin = Instant::now();
        let start = origin + Duration::from_millis(13);

        // Fixed minimum: exact start + 40ms
        let p_min = ResponsePacer::new(origin, 40, 0);
        let d_min = p_min.deadline_for(start, Duration::ZERO).unwrap();
        assert_eq!(d_min.duration_since(start), Duration::from_millis(40));

        // Fixed tick: start(13ms) + min(40ms) = 53ms -> snaps to tick 75ms (3 * 25ms)
        let p_tick = ResponsePacer::new(origin, 40, 25);
        let d_tick = p_tick.deadline_for(start, Duration::ZERO).unwrap();
        assert_eq!(d_tick.duration_since(origin), Duration::from_millis(75));

        // Public extra budget (e.g. 4 fetched notes * 10ms = 40ms):
        // start(13ms) + min(40ms) + extra(40ms) = 93ms -> snaps to tick 100ms (4 * 25ms)
        let d_extra = p_tick
            .deadline_for(start, Duration::from_millis(40))
            .unwrap();
        assert_eq!(d_extra.duration_since(origin), Duration::from_millis(100));
    }

    #[test]
    fn pacer_overrun_rounds_up_to_next_slot_fixed_min_and_fixed_tick() {
        let origin = Instant::now();
        let start = origin + Duration::from_millis(13);

        // 1. Fixed per-request slot (40ms, tick=0):
        let p_min = ResponsePacer::new(origin, 40, 0);
        // Fast response (5ms elapsed) -> slot 1 (+40ms)
        let d_fast = p_min
            .deadline_for_completion(start, start + Duration::from_millis(5), Duration::ZERO)
            .unwrap();
        assert_eq!(d_fast.duration_since(start), Duration::from_millis(40));

        // Exact boundary (40ms elapsed) -> slot 1 (+40ms)
        let d_exact = p_min
            .deadline_for_completion(start, start + Duration::from_millis(40), Duration::ZERO)
            .unwrap();
        assert_eq!(d_exact.duration_since(start), Duration::from_millis(40));

        // Overrun by 1ns (40ms + 1ns elapsed) -> rounded up to slot 2 (+80ms)
        let d_over_1ns = p_min
            .deadline_for_completion(
                start,
                start + Duration::from_millis(40) + Duration::from_nanos(1),
                Duration::ZERO,
            )
            .unwrap();
        assert_eq!(d_over_1ns.duration_since(start), Duration::from_millis(80));

        // Overrun by 15ms (55ms elapsed) -> rounded up to slot 2 (+80ms)
        let d_over_15 = p_min
            .deadline_for_completion(start, start + Duration::from_millis(55), Duration::ZERO)
            .unwrap();
        assert_eq!(d_over_15.duration_since(start), Duration::from_millis(80));

        // Multi-slot overrun (81ms elapsed) -> rounded up to slot 3 (+120ms)
        let d_over_multi = p_min
            .deadline_for_completion(start, start + Duration::from_millis(81), Duration::ZERO)
            .unwrap();
        assert_eq!(d_over_multi.duration_since(start), Duration::from_millis(120));

        // Public extra budget (40ms + 20ms = 60ms slot): overrun at 65ms -> slot 2 (+120ms)
        let d_extra_over = p_min
            .deadline_for_completion(
                start,
                start + Duration::from_millis(65),
                Duration::from_millis(20),
            )
            .unwrap();
        assert_eq!(d_extra_over.duration_since(start), Duration::from_millis(120));

        // 2. Fixed monotonic tick grid (min=40ms, tick=25ms, origin+13ms start):
        // Initial deadline: 13 + 40 = 53ms -> tick 75ms (3 * 25ms)
        let p_tick = ResponsePacer::new(origin, 40, 25);
        // Finished within initial tick (at origin+70ms) -> stays on tick 75ms
        let dt_within = p_tick
            .deadline_for_completion(start, origin + Duration::from_millis(70), Duration::ZERO)
            .unwrap();
        assert_eq!(dt_within.duration_since(origin), Duration::from_millis(75));

        // Finished exactly on tick 75ms -> stays on tick 75ms
        let dt_exact = p_tick
            .deadline_for_completion(start, origin + Duration::from_millis(75), Duration::ZERO)
            .unwrap();
        assert_eq!(dt_exact.duration_since(origin), Duration::from_millis(75));

        // Overran tick 75ms by 1ms (finished at origin+76ms) -> rounded up to next tick 100ms
        let dt_over = p_tick
            .deadline_for_completion(start, origin + Duration::from_millis(76), Duration::ZERO)
            .unwrap();
        assert_eq!(dt_over.duration_since(origin), Duration::from_millis(100));

        // Multi-tick overrun (finished at origin+101ms) -> rounded up to tick 125ms
        let dt_multi = p_tick
            .deadline_for_completion(start, origin + Duration::from_millis(101), Duration::ZERO)
            .unwrap();
        assert_eq!(dt_multi.duration_since(origin), Duration::from_millis(125));
    }

    #[test]
    fn pacer_waits_at_least_min_duration() {
        let origin = Instant::now();
        let p = ResponsePacer::new(origin, 15, 0);
        let t0 = Instant::now();
        p.wait_from(t0);
        assert!(t0.elapsed() >= Duration::from_millis(15));
    }

    #[test]
    fn pacer_live_overrun_waits_until_next_slot() {
        let origin = Instant::now();
        let p = ResponsePacer::new(origin, 20, 0);
        let t0 = Instant::now();
        // Simulate work overrunning the 20ms slot (~25ms)
        thread::sleep(Duration::from_millis(25));
        p.wait_from(t0);
        assert!(
            t0.elapsed() >= Duration::from_millis(40),
            "overrun must round up to slot 2 (>= 40ms), got {:?}",
            t0.elapsed()
        );
    }

    #[test]
    fn next_grid_tick_advances_monotonically_without_drift() {
        let origin = Instant::now();
        let step = Duration::from_millis(100);
        assert_eq!(
            next_grid_tick(origin, step, origin).duration_since(origin),
            Duration::from_millis(100)
        );
        assert_eq!(
            next_grid_tick(origin, step, origin + Duration::from_millis(99))
                .duration_since(origin),
            Duration::from_millis(100)
        );
        assert_eq!(
            next_grid_tick(origin, step, origin + Duration::from_millis(100))
                .duration_since(origin),
            Duration::from_millis(200)
        );
        assert_eq!(
            next_grid_tick(origin, step, origin + Duration::from_millis(345))
                .duration_since(origin),
            Duration::from_millis(400)
        );
    }

    #[test]
    fn concurrency_cap_enforces_global_and_per_peer_limits_and_releases_on_drop() {
        let cap = ConcurrencyCap::with_per_peer(3, 2);
        let ip_a: IpAddr = "10.0.0.1".parse().unwrap();
        let ip_b: IpAddr = "10.0.0.2".parse().unwrap();
        assert_eq!(cap.active_count(), 0);
        let p1 = cap.try_acquire_for_peer(Some(ip_a)).expect("ip_a slot 1");
        let p2 = cap.try_acquire_for_peer(Some(ip_a)).expect("ip_a slot 2");
        assert!(
            cap.try_acquire_for_peer(Some(ip_a)).is_none(),
            "ip_a 3rd slot must hit per-peer cap (2)"
        );
        let p3 = cap
            .try_acquire_for_peer(Some(ip_b))
            .expect("ip_b slot 1 still allowed under global cap 3");
        assert!(
            cap.try_acquire_for_peer(Some(ip_b)).is_none(),
            "4th slot must hit global cap (3)"
        );
        drop(p1);
        assert_eq!(cap.active_count(), 2);
        let p4 = cap
            .try_acquire_for_peer(Some(ip_a))
            .expect("ip_a slot freed after drop");
        drop(p2);
        drop(p3);
        drop(p4);
        assert_eq!(cap.active_count(), 0);
    }

    #[test]
    fn wallet_sync_extra_duration_caps_large_cold_syncs() {
        let policy = WalletTimingPolicy::default();
        // Incremental 4-note batch: 4 * 5ms = 20ms (< 2000ms cap)
        assert_eq!(policy.sync_extra_duration(4), Duration::from_millis(20));
        // Cold 10,000-note sync: capped at 2,000ms (total slot 2.05s, never 50s/100s)
        assert_eq!(
            policy.sync_extra_duration(10_000),
            Duration::from_millis(DEFAULT_WALLET_SYNC_MAX_EXTRA_MS)
        );
        assert_eq!(
            WalletTimingPolicy::disabled().sync_extra_duration(10_000),
            Duration::ZERO
        );
    }

    #[test]
    fn strict_http11_headers_reject_smuggling_and_malformed_content_length() {
        assert_eq!(
            parse_strict_http11_headers("GET /v2/status HTTP/1.1\r\nHost: localhost"),
            Some(0)
        );
        assert_eq!(
            parse_strict_http11_headers(
                "POST /v2/pegin HTTP/1.1\r\nHost: localhost\r\nContent-Length: 42"
            ),
            Some(42)
        );
        // Transfer-Encoding rejected (CL.TE / TE.CL smuggling guard)
        assert_eq!(
            parse_strict_http11_headers(
                "POST /v2/transfer HTTP/1.1\r\nTransfer-Encoding: chunked"
            ),
            None
        );
        assert_eq!(
            parse_strict_http11_headers(
                "POST /v2/transfer HTTP/1.1\r\nContent-Length: 4\r\nTransfer-Encoding: chunked"
            ),
            None
        );
        // Duplicate Content-Length rejected (double-CL smuggling guard)
        assert_eq!(
            parse_strict_http11_headers(
                "POST /v2/transfer HTTP/1.1\r\nContent-Length: 10\r\nContent-Length: 20"
            ),
            None
        );
        // Non-digit / signed Content-Length and obs-fold / space-before-colon rejected
        assert_eq!(
            parse_strict_http11_headers("POST /v2/transfer HTTP/1.1\r\nContent-Length: +10"),
            None
        );
        assert_eq!(
            parse_strict_http11_headers("POST /v2/transfer HTTP/1.1\r\nContent-Length : 10"),
            None
        );
    }
}

/// Client-side submission timing jitter: returns a delay in `[0, max_jitter_ms]`
/// derived from `seed`. `max_jitter_ms == 0` always yields 0 (the default, so
/// existing tests stay fast and deterministic).
pub fn jitter_delay_ms(max_jitter_ms: u64, seed: u64) -> u64 {
    if max_jitter_ms == 0 {
        return 0;
    }
    let mut state = seed ^ 0x9E37_79B9_7F4A_7C15;
    crate::denom::xorshift64star(&mut state) % (max_jitter_ms + 1)
}

/// Sleep for a time-seeded jitter delay bounded by `max_jitter_ms`.
/// A bound of 0 is a no-op.
pub fn apply_submission_jitter(max_jitter_ms: u64) {
    if max_jitter_ms == 0 {
        return;
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x2545_F491_4F6C_DD1D);
    let delay = jitter_delay_ms(max_jitter_ms, nanos);
    if delay > 0 {
        std::thread::sleep(Duration::from_millis(delay));
    }
}
