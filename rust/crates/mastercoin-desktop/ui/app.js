(function () {
  "use strict";

  const $ = (id) => document.getElementById(id);

  let currentMode = "shielded_pq";
  let cachedContacts = [];
  let lastEstimate = null;

  function pretty(data) {
    if (typeof data === "string") return data;
    try {
      return JSON.stringify(data, null, 2);
    } catch (_) {
      return String(data);
    }
  }

  async function api(method, path, body) {
    const opts = { method, headers: {} };
    if (body !== undefined) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = typeof body === "string" ? body : JSON.stringify(body);
    }
    try {
      const resp = await fetch(path, opts);
      const text = await resp.text();
      try {
        return { ok: resp.ok, status: resp.status, data: JSON.parse(text) };
      } catch (_) {
        return { ok: resp.ok, status: resp.status, data: text };
      }
    } catch (err) {
      return { ok: false, status: 0, data: { ok: false, error: "Network error: " + String(err) } };
    }
  }

  function switchView(target) {
    document.querySelectorAll(".nav-btn").forEach((b) => {
      b.classList.toggle("active", b.getAttribute("data-view") === target);
    });
    document.querySelectorAll(".view").forEach((v) => {
      v.classList.toggle("active", v.id === "view-" + target);
    });
  }

  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.getAttribute("data-view")));
  });
  $("btn-jump-send").addEventListener("click", () => switchView("send"));
  $("btn-jump-contacts").addEventListener("click", () => switchView("contacts"));

  // Consumer mode: Simple (default) hides advanced protocol tools; persisted.
  const ADVANCED_VIEWS = ["quantum-wizard", "l1", "shielded", "commerce"];
  function uiMode() {
    try {
      return window.localStorage.getItem("mastercoin-desktop-mode") === "advanced" ? "advanced" : "simple";
    } catch (_) {
      return "simple";
    }
  }
  function applyMode(mode) {
    try {
      window.localStorage.setItem("mastercoin-desktop-mode", mode);
    } catch (_) {}
    document.querySelectorAll(".nav-advanced").forEach((el) => {
      el.style.display = mode === "advanced" ? "" : "none";
    });
    const toggle = $("btn-mode-toggle");
    if (toggle) toggle.textContent = mode === "advanced" ? "Mode: Advanced" : "Mode: Simple";
    if (mode === "simple") {
      const active = document.querySelector(".nav-btn.active");
      if (active && ADVANCED_VIEWS.indexOf(active.getAttribute("data-view")) !== -1) {
        switchView("overview");
      }
    }
  }
  if ($("btn-mode-toggle")) {
    $("btn-mode-toggle").addEventListener("click", () => {
      applyMode(uiMode() === "advanced" ? "simple" : "advanced");
    });
  }
  applyMode(uiMode());

  // Portfolio hero (Home): human-decimal balances via formatAtomicHuman.
  function heroSet(id, value) {
    const el = $(id);
    if (el) el.textContent = value;
  }
  function atomicField(obj, keys) {
    if (!obj || typeof obj !== "object") return null;
    for (const k of keys) {
      const v = obj[k];
      if (typeof v === "number" && Number.isFinite(v)) return v;
      if (typeof v === "string" && /^[0-9]+$/.test(v.trim())) return v.trim();
    }
    return null;
  }
  function assetBalance(data, symbols) {
    if (!data || typeof data !== "object") return null;
    const lists = [data.balances, data.assets, data.accounts];
    for (const list of lists) {
      if (Array.isArray(list)) {
        for (const entry of list) {
          if (!entry || typeof entry !== "object") continue;
          const sym = String(entry.symbol || entry.asset || entry.name || "").toUpperCase();
          if (symbols.indexOf(sym) !== -1) {
            const v = atomicField(entry, ["balance_atomic", "balance", "amount_atomic", "amount", "total"]);
            if (v !== null) return v;
          }
        }
      } else if (list && typeof list === "object") {
        for (const sym of symbols) {
          if (list[sym] !== undefined) {
            const v = atomicField(list[sym], ["balance_atomic", "balance", "amount_atomic", "amount", "total"]);
            if (v !== null) return v;
            if (typeof list[sym] === "number" || typeof list[sym] === "string") return list[sym];
          }
        }
      }
    }
    return null;
  }
  async function refreshPortfolio() {
    const res = await api("GET", "/api/v1/shielded/balance");
    if (!res.ok || !res.data || typeof res.data !== "object") {
      heroSet("hero-bal-msc", "\u2014");
      heroSet("hero-bal-btc", "\u2014");
      heroSet("hero-bal-usdt", "\u2014");
      return;
    }
    const d = res.data;
    let msc = assetBalance(d, ["MSC", "MASTERCOIN"]);
    if (msc === null) msc = atomicField(d, ["balance_atomic", "balance", "total_atomic", "total", "available_atomic", "available"]);
    const btc = assetBalance(d, ["BTC", "SBTC", "WBTC"]);
    const usdt = assetBalance(d, ["USDT", "USD\u20ae", "TETHER"]);
    heroSet("hero-bal-msc", msc === null ? "\u2014" : formatAtomicHuman(msc));
    heroSet("hero-bal-btc", btc === null ? "\u2014" : formatAtomicHuman(btc));
    heroSet("hero-bal-usdt", usdt === null ? "\u2014" : formatAtomicHuman(usdt));
  }

  // ---- Toasts (job 1845 item 4): human-friendly feedback, textContent only.
  function showToast(message) {
    const root = $("toast-root");
    if (!root) return;
    const el = document.createElement("div");
    el.className = "toast";
    el.textContent = message;
    root.appendChild(el);
    window.setTimeout(() => { if (el.parentNode) el.parentNode.removeChild(el); }, 3400);
  }


  // ---- Technical-details cards (job 1845 item 4 remainder): the output
  // element shows a short human summary; the raw JSON moves into a
  // collapsible <details> card inserted right after it. DOM APIs only
  // (createElement / textContent) - no markup-string injection anywhere.
  function showTechnical(outId, summary, data) {
    const el = $(outId);
    if (!el) return;
    el.textContent = summary;
    const prev = document.querySelector('details.tech-details[data-for="' + outId + '"]');
    if (prev && prev.parentNode) prev.parentNode.removeChild(prev);
    const details = document.createElement("details");
    details.className = "tech-details";
    details.setAttribute("data-for", outId);
    const sum = document.createElement("summary");
    sum.textContent = "Technical details";
    const pre = document.createElement("pre");
    pre.className = "out tech-out";
    pre.textContent = pretty(data);
    details.appendChild(sum);
    details.appendChild(pre);
    if (el.parentNode) el.parentNode.insertBefore(details, el.nextSibling);
  }

  // ---- Zero-dependency QR encoder (job 1845 item 2): byte mode, ECC M,
  // versions 1-10, mask 0. Verified byte-for-byte against a reference encoder
  // and by decoding rendered matrices with an independent QR decoder.
// Zero-dependency QR encoder: byte mode, ECC level M, versions 1-10, mask 0.
// Returns a 2D array of 0/1 (no quiet zone), or null if text is too long.
const QR_M_TABLE = [
  null,
  { blocks: [[1, 26, 16]], align: [] },
  { blocks: [[1, 44, 28]], align: [6, 18] },
  { blocks: [[1, 70, 44]], align: [6, 22] },
  { blocks: [[2, 50, 32]], align: [6, 26] },
  { blocks: [[2, 67, 43]], align: [6, 30] },
  { blocks: [[4, 43, 27]], align: [6, 34] },
  { blocks: [[4, 49, 31]], align: [6, 22, 38] },
  { blocks: [[2, 60, 38], [2, 61, 39]], align: [6, 24, 42] },
  { blocks: [[3, 58, 36], [2, 59, 37]], align: [6, 26, 46] },
  { blocks: [[4, 69, 43], [1, 70, 44]], align: [6, 28, 50] },
];
const QR_REMAINDER = [0, 0, 7, 7, 7, 7, 7, 0, 0, 0, 0];

// GF(256) with primitive polynomial 0x11d, generator 2.
const GF_EXP = new Array(512), GF_LOG = new Array(256);
(function () {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x; GF_LOG[x] = i;
    x <<= 1; if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
})();
function gfMul(a, b) { return a === 0 || b === 0 ? 0 : GF_EXP[GF_LOG[a] + GF_LOG[b]]; }

function rsGenerator(deg) {
  // coefficients, highest degree first, leading 1 omitted handling per nayuki style:
  // returns array of coefficients of x^(deg-1)..x^0 terms
  let poly = [1];
  for (let i = 0; i < deg; i++) {
    const nxt = new Array(poly.length + 1).fill(0);
    for (let j = 0; j < poly.length; j++) {
      nxt[j] ^= poly[j];                         // multiply by x
      nxt[j + 1] ^= gfMul(poly[j], GF_EXP[i]);   // multiply by alpha^i
    }
    poly = nxt;
  }
  return poly.slice(1); // drop leading coefficient (1), keep deg coefficients
}
function rsRemainder(data, gen) {
  const res = new Array(gen.length).fill(0);
  for (const b of data) {
    const factor = b ^ res.shift();
    res.push(0);
    for (let i = 0; i < gen.length; i++) res[i] ^= gfMul(gen[i], factor);
  }
  return res;
}

function qrDataCodewords(text, version) {
  const spec = QR_M_TABLE[version];
  const totalData = spec.blocks.reduce((s, [n, , d]) => s + n * d, 0);
  const bytes = [];
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c > 0x7f) return null; // byte mode here is single-byte; addresses are ASCII
    bytes.push(c);
  }
  const countBits = version <= 9 ? 8 : 16;
  const bits = [];
  const push = (val, len) => { for (let i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1); };
  push(0x4, 4); // byte mode indicator 0100
  push(bytes.length, countBits);
  for (const b of bytes) push(b, 8);
  const capacityBits = totalData * 8;
  if (bits.length > capacityBits) return null;
  push(0, Math.min(4, capacityBits - bits.length)); // terminator
  while (bits.length % 8 !== 0) bits.push(0);
  const pads = [0xec, 0x11];
  for (let p = 0; bits.length < capacityBits; p++) push(pads[p % 2], 8);
  const out = [];
  for (let i = 0; i < bits.length; i += 8) {
    let v = 0; for (let j = 0; j < 8; j++) v = (v << 1) | bits[i + j];
    out.push(v);
  }
  return out;
}

function qrInterleaved(text, version) {
  const spec = QR_M_TABLE[version];
  const data = qrDataCodewords(text, version);
  if (data === null) return null;
  const blocks = [];
  let off = 0;
  for (const [count, total, dlen] of spec.blocks) {
    const eccLen = total - dlen;
    const gen = rsGenerator(eccLen);
    for (let k = 0; k < count; k++) {
      const d = data.slice(off, off + dlen); off += dlen;
      blocks.push({ data: d, ecc: rsRemainder(d, gen), total });
    }
  }
  const result = [];
  const maxData = Math.max(...blocks.map((b) => b.data.length));
  for (let i = 0; i < maxData; i++)
    for (const b of blocks) if (i < b.data.length) result.push(b.data[i]);
  const maxEcc = Math.max(...blocks.map((b) => b.ecc.length));
  for (let i = 0; i < maxEcc; i++)
    for (const b of blocks) if (i < b.ecc.length) result.push(b.ecc[i]);
  // to bits + remainder bits
  const bits = [];
  for (const b of result) for (let i = 7; i >= 0; i--) bits.push((b >>> i) & 1);
  for (let i = 0; i < QR_REMAINDER[version]; i++) bits.push(0);
  return bits;
}

function qrMatrix(text) {
  let version = 0, bits = null;
  for (let v = 1; v <= 10; v++) {
    bits = qrInterleaved(text, v);
    if (bits !== null) { version = v; break; }
  }
  if (version === 0) return null;
  const size = version * 4 + 17;
  const m = Array.from({ length: size }, () => new Array(size).fill(0));
  const fn = Array.from({ length: size }, () => new Array(size).fill(false));
  const setFn = (x, y, val) => { if (0 <= x && x < size && 0 <= y && y < size) { m[y][x] = val; fn[y][x] = true; } };
  // timing
  for (let i = 0; i < size; i++) {
    setFn(i, 6, i % 2 === 0 ? 1 : 0);
    setFn(6, i, i % 2 === 0 ? 1 : 0);
  }
  // finder patterns
  const finder = (cx, cy) => {
    for (let dy = -4; dy <= 4; dy++) for (let dx = -4; dx <= 4; dx++) {
      const d = Math.max(Math.abs(dx), Math.abs(dy));
      setFn(cx + dx, cy + dy, d !== 2 && d !== 4 ? 1 : 0);
    }
  };
  finder(3, 3); finder(size - 4, 3); finder(3, size - 4);
  // alignment patterns
  const align = QR_M_TABLE[version].align;
  for (const a of align) for (const b of align) {
    // skip overlaps with finder patterns
    if ((a === 6 && b === 6) || (a === 6 && b === size - 7) || (a === size - 7 && b === 6)) continue;
    for (let dy = -2; dy <= 2; dy++) for (let dx = -2; dx <= 2; dx++) {
      const d = Math.max(Math.abs(dx), Math.abs(dy));
      setFn(a + dx, b + dy, d !== 1 ? 1 : 0);
    }
  }
  // reserve format info areas (values filled later)
  const reserveFormat = () => {
    for (let i = 0; i < 6; i++) setFn(8, i, 0);
    setFn(8, 7, 0); setFn(8, 8, 0); setFn(7, 8, 0);
    for (let i = 9; i < 15; i++) setFn(14 - i, 8, 0);
    for (let i = 0; i < 8; i++) setFn(size - 1 - i, 8, 0);
    for (let i = 8; i < 15; i++) setFn(8, size - 15 + i, 0);
    setFn(8, size - 8, 1); // dark module
  };
  reserveFormat();
  // version info for v >= 7
  if (version >= 7) {
    let rem = version;
    for (let i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >> 11) * 0x1f25);
    const vb = (version << 12) | rem;
    for (let i = 0; i < 18; i++) {
      const bit = (vb >>> i) & 1;
      setFn(Math.floor(i / 3), size - 11 + (i % 3), bit);
      setFn(size - 11 + (i % 3), Math.floor(i / 3), bit);
    }
  }
  // data placement, mask 0: flip data modules where (x+y) % 2 == 0
  let idx = 0, dir = -1;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let vert = 0; vert < size; vert++) {
      for (let j = 0; j < 2; j++) {
        const x = right - j;
        const y = dir < 0 ? size - 1 - vert : vert;
        if (fn[y][x]) continue;
        let bit = idx < bits.length ? bits[idx++] : 0;
        if ((x + y) % 2 === 0) bit ^= 1; // mask 0
        m[y][x] = bit;
      }
    }
    dir = -dir;
  }
  // format info for ECC M (format bits 00) + mask 0 -> data = 0
  (function format() {
    const data = 0; // M = 00, mask = 000
    let rem = data;
    for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >> 9) * 0x537);
    const fb = ((data << 10) | rem) ^ 0x5412;
    const get = (i) => (fb >>> i) & 1;
    for (let i = 0; i <= 5; i++) m[i][8] = get(i);
    m[7][8] = get(6); m[8][8] = get(7); m[8][7] = get(8);
    for (let i = 9; i < 15; i++) m[8][14 - i] = get(i);
    for (let i = 0; i < 8; i++) m[8][size - 1 - i] = get(i);
    for (let i = 8; i < 15; i++) m[size - 15 + i][8] = get(i);
    m[size - 8][8] = 1;
  })();
  return m;
}


  function renderQrSvg(container, text) {
    while (container.firstChild) container.removeChild(container.firstChild);
    const matrix = qrMatrix(text);
    const NS = "http://www.w3.org/2000/svg";
    if (!matrix) {
      const p = document.createElement("p");
      p.className = "muted";
      p.textContent = "Address is too long for a local QR code; copy it instead.";
      container.appendChild(p);
      return;
    }
    const size = matrix.length, quiet = 4, dim = size + quiet * 2;
    const svg = document.createElementNS(NS, "svg");
    svg.setAttribute("viewBox", "0 0 " + dim + " " + dim);
    svg.setAttribute("width", "220");
    svg.setAttribute("height", "220");
    svg.setAttribute("role", "img");
    const bg = document.createElementNS(NS, "rect");
    bg.setAttribute("x", "0"); bg.setAttribute("y", "0");
    bg.setAttribute("width", String(dim)); bg.setAttribute("height", String(dim));
    bg.setAttribute("fill", "#ffffff");
    svg.appendChild(bg);
    for (let y = 0; y < size; y++) {
      for (let x = 0; x < size; x++) {
        if (!matrix[y][x]) continue;
        const r = document.createElementNS(NS, "rect");
        r.setAttribute("x", String(x + quiet)); r.setAttribute("y", String(y + quiet));
        r.setAttribute("width", "1"); r.setAttribute("height", "1");
        r.setAttribute("fill", "#000000");
        svg.appendChild(r);
      }
    }
    container.appendChild(svg);
  }

  // ---- Receive modal (job 1845 item 2).
  let receiveAddress = "";
  async function openReceiveModal() {
    const modal = $("receive-modal");
    if (!modal) return;
    modal.style.display = "flex";
    $("receive-status").textContent = "Loading your address\u2026";
    const res = await api("GET", "/api/v1/shielded/address");
    const picked = pickUnifiedShieldedAddr(res.data);
    if (!picked) {
      $("receive-address").textContent = "";
      $("receive-status").textContent = "Connect mastercoin-shielded to show your receive address.";
      return;
    }
    receiveAddress = picked;
    lastMsc1Address = picked;
    $("receive-address").textContent = picked;
    $("receive-status").textContent = "";
    renderQrSvg($("receive-qr"), picked);
  }
  function closeReceiveModal() {
    const modal = $("receive-modal");
    if (modal) modal.style.display = "none";
  }

  if ($("btn-hero-send")) $("btn-hero-send").addEventListener("click", () => switchView("send"));
  if ($("btn-hero-receive")) $("btn-hero-receive").addEventListener("click", openReceiveModal);
  if ($("btn-hero-backup")) $("btn-hero-backup").addEventListener("click", () => switchView("shielded"));
  if ($("btn-hero-refresh")) $("btn-hero-refresh").addEventListener("click", refreshPortfolio);
  if ($("btn-receive-close")) $("btn-receive-close").addEventListener("click", closeReceiveModal);
  if ($("receive-modal")) $("receive-modal").addEventListener("click", (ev) => { if (ev.target === $("receive-modal")) closeReceiveModal(); });
  if ($("btn-receive-copy")) {
    $("btn-receive-copy").addEventListener("click", async () => {
      if (!receiveAddress) return;
      try {
        await navigator.clipboard.writeText(receiveAddress);
        showToast("Copied");
      } catch (_) {
        $("receive-status").textContent = "Copy manually: " + receiveAddress;
      }
    });
  }
  if ($("btn-receive-new-subaddr")) {
    $("btn-receive-new-subaddr").addEventListener("click", async () => {
      $("receive-status").textContent = "Deriving a fresh private subaddress\u2026";
      const res = await api("POST", "/api/v1/shielded/subaddress", { account: 0 });
      const d = res.data || {};
      const picked = pickUnifiedShieldedAddr(d) ||
        (typeof d.subaddress === "string" ? d.subaddress : "") ||
        (d.latest && typeof d.latest.address === "string" ? d.latest.address : "");
      if (res.ok && picked) {
        receiveAddress = picked;
        $("receive-address").textContent = picked;
        $("receive-status").textContent = "";
        renderQrSvg($("receive-qr"), picked);
        showToast("New private subaddress ready");
      } else {
        $("receive-status").textContent = "Could not derive a subaddress. Technical details: " + pretty(res.data);
      }
    });
  }

  // First-run backup banner on Home: shown only for an ephemeral (non-persistent) wallet.
  async function refreshHomeBackupBanner() {
    const banner = $("home-backup-banner");
    if (!banner) return;
    let dismissed = false;
    try {
      dismissed = window.localStorage.getItem("mastercoin-desktop-backup-banner-dismissed") === "1";
    } catch (_) {}
    if (dismissed) { banner.style.display = "none"; return; }
    const res = await api("GET", "/api/v1/shielded/status");
    if (!res.ok || !res.data || res.data.persistent !== false) {
      banner.style.display = "none";
      return;
    }
    const fp = res.data.seed_fingerprint || "unknown";
    $("home-backup-text").textContent =
      "Back up your wallet: this wallet is in-memory only (seed fingerprint " + fp +
      "). Save your Recovery Code (mscseed1...) or an encrypted .mcw backup before restarting, or your keys are lost.";
    banner.style.display = "";
  }
  if ($("btn-home-backup-dismiss")) {
    $("btn-home-backup-dismiss").addEventListener("click", () => {
      try { window.localStorage.setItem("mastercoin-desktop-backup-banner-dismissed", "1"); } catch (_) {}
      $("home-backup-banner").style.display = "none";
    });
  }
  if ($("btn-home-backup-go")) {
    $("btn-home-backup-go").addEventListener("click", () => switchView("shielded"));
  }

  // Health
  async function refreshHealth() {
    const res = await api("GET", "/api/v1/health");
    if (!res.ok || !res.data || !res.data.services) {
      $("global-status").textContent = "Shell offline";
      return;
    }
    const s = res.data.services;
    const setCard = (idPrefix, info) => {
      $(idPrefix + "-status").textContent = info.reachable ? "Online" : "Offline";
      $(idPrefix + "-addr").textContent = info.addr;
    };
    setCard("svc-proxy", s.proxy);
    setCard("svc-shielded", s.shielded_wallet);
    setCard("svc-sponsor", s.sponsor);

    const up = [s.proxy.reachable, s.shielded_wallet.reachable, s.sponsor.reachable].filter(Boolean).length;
    const pill = $("global-status");
    pill.textContent = up + "/3 local daemons online";
    pill.className = "pill " + (up === 3 ? "ok" : "warn");

    const torBadge = $("svc-tor-badge");
    if (torBadge && s.tor_socks5) {
      if (s.tor_socks5.configured && s.tor_socks5.reachable) {
        torBadge.textContent = "Tor SOCKS5: Active (" + s.tor_socks5.addr + ")";
        torBadge.className = "badge emerald";
      } else if (s.tor_socks5.configured) {
        torBadge.textContent = "Tor SOCKS5: Configured (" + s.tor_socks5.addr + " offline)";
        torBadge.className = "badge amber";
      } else {
        torBadge.textContent = "Tor SOCKS5: Not Configured (--socks5)";
        torBadge.className = "badge cyan";
      }
    }
  }

  // Unified Send Studio — Live Security & Cost Receipt
  function applySelectedContactAddress() {
    const selId = $("send-contact-select").value;
    if (!selId) return;
    const c = cachedContacts.find((x) => x.id === selId);
    if (!c) return;
    if (currentMode === "shielded_pq") {
      $("send-dest").value = c.shielded_json || "";
    } else if (currentMode === "qsb_l1") {
      $("send-dest").value = c.qsb_address || "";
    } else {
      $("send-dest").value = c.l1_address || "";
    }
  }

  async function refreshEstimate() {
    const payload = {
      mode: currentMode,
      fee_rate_sat_vb: parseInt($("send-fee-rate").value, 10) || 5,
      require_quantum_safe: $("opt-require-pq").checked,
      source_is_shielded: $("opt-source-shielded").checked,
      escrow_2of3: $("opt-escrow").checked,
      batched_epoch: $("opt-batched").checked,
      auditor_label: $("opt-auditor").value.trim(),
    };
    const res = await api("POST", "/api/v1/estimate", payload);
    if (!res.ok || !res.data || !res.data.ok) return;
    const e = res.data;
    lastEstimate = e;

    const pBadge = $("rcpt-privacy-badge");
    pBadge.textContent = e.privacy_badge;
    pBadge.className = "badge " + (e.mode === "shielded_pq" ? "emerald" : "amber");

    const qBadge = $("rcpt-quantum-badge");
    qBadge.textContent = e.quantum_badge;
    qBadge.className = "badge " + (e.quantum_safe ? "cyan" : "danger");

    $("rcpt-privacy-detail").textContent = e.privacy_detail;
    $("rcpt-vbytes").textContent = e.vbytes_est + " vB";
    $("rcpt-miner-fee").textContent = e.user_miner_fee_sats + " sat";
    $("rcpt-dust").textContent = e.user_dust_sats + " sat";
    $("rcpt-grind").textContent = "$" + e.qsb_grind_est_usd;
    $("rcpt-total").textContent = e.user_total_l1_sats + " sat";
    $("rcpt-compliance").textContent = e.compliance_summary;
    $("rcpt-crypto-stack").textContent = e.crypto_stack;

    const warnBox = $("rcpt-warnings");
    while (warnBox.firstChild) warnBox.removeChild(warnBox.firstChild);
    (e.warnings || []).forEach((msg) => {
      const div = document.createElement("div");
      div.className = "warn-item";
      div.textContent = msg;
      warnBox.appendChild(div);
    });

    const sendBtn = $("btn-studio-send");
    sendBtn.disabled = Boolean(e.blocked_by_quantum_guard);
    if (e.blocked_by_quantum_guard) {
      sendBtn.textContent = "Blocked by Quantum-Safe Guard";
    } else if (e.mode === "shielded_pq") {
      sendBtn.textContent = $("opt-batched").checked
        ? "Prove & Queue in Shuffled Epoch (0 vB)"
        : "Prove & Send Privately (0 vB)";
    } else if (e.mode === "qsb_l1") {
      sendBtn.textContent = "Prepare Quantum-Safe L1 Spend";
    } else if (e.mode === "gasless_l1") {
      sendBtn.textContent = "Prepare Gasless Sponsored Send";
    } else {
      sendBtn.textContent = "Prepare Public L1 Send";
    }
  }

  document.querySelectorAll("#rail-selector .rail-card").forEach((card) => {
    card.addEventListener("click", () => {
      currentMode = card.getAttribute("data-mode");
      document.querySelectorAll("#rail-selector .rail-card").forEach((c) => {
        c.classList.toggle("active", c === card);
      });
      applySelectedContactAddress();
      refreshEstimate();
    });
  });

  ["send-fee-rate", "opt-require-pq", "opt-batched", "opt-source-shielded", "opt-escrow", "opt-auditor"].forEach((id) => {
    $(id).addEventListener("input", refreshEstimate);
    $(id).addEventListener("change", refreshEstimate);
  });
  $("send-contact-select").addEventListener("change", applySelectedContactAddress);

  function isShieldedAddr(s) {
    const t = (s || "").trim();
    if (t.startsWith("msc1:") || t.startsWith("MSC1:")) return false;
    const low = t.toLowerCase();
    return low.startsWith("msc1") || low.startsWith("tmsc1") || low.startsWith("rmsc1");
  }

  function buildShieldedSendPayload(destText, assetId, amount, memo, batched) {
    const trimmed = (destText || "").trim();
    if (!trimmed) return { error: "Enter a recipient shielded address (msc1... / tmsc1... / rmsc1..., zero JSON)." };
    if (isShieldedAddr(trimmed)) {
      return {
        payload: {
          address: trimmed,
          asset_id: assetId,
          amount,
          memo: memo || "",
          batched: !!batched,
        },
      };
    }
    try {
      const recip = JSON.parse(trimmed);
      if (!recip || typeof recip !== "object" || Array.isArray(recip)) {
        return { error: "Recipient must be a single-string msc1... Shielded address (or legacy JSON)." };
      }
      return {
        payload: {
          spend_pk: recip.spend_pk || "",
          x25519_pk: recip.x25519_pk || "",
          mlkem768_ek: recip.mlkem768_ek || "",
          asset_id: assetId,
          amount,
          memo: memo || "",
          batched: !!batched,
        },
      };
    } catch (_) {
      return { error: "Shielded rail requires a universal msc1... address (or legacy Shielded JSON)." };
    }
  }

  let autoShieldTargetMsc1 = "";
  function updateQsbAutoShieldBanner() {
    const dest = $("qsb-live-dest") ? $("qsb-live-dest").value.trim() : "";
    const box = $("qsb-auto-shield-box");
    if (!box) return;
    if (isShieldedAddr(dest)) {
      autoShieldTargetMsc1 = dest;
      box.style.display = "block";
    } else {
      box.style.display = "none";
    }
  }
  if ($("qsb-live-dest")) {
    $("qsb-live-dest").addEventListener("input", updateQsbAutoShieldBanner);
    $("qsb-live-dest").addEventListener("change", updateQsbAutoShieldBanner);
  }

  function parseAssetId(inputEl, fallback) {
    const n = parseInt(inputEl && inputEl.value, 10);
    return Number.isInteger(n) && n >= 0 ? n : fallback;
  }

  // Exact human-decimal -> atomic (8dp) conversion via BigInt string math.
  // Returns a Number (atomic units fit the existing API payloads), or null
  // for negative / >8dp / NaN / unsafe-overflow input. Mirrors
  // parse_decimal_to_atomic in rust/crates/mastercoin-desktop/src/ux.rs.
  function decimalToAtomic(raw) {
    const t = (raw || "").trim();
    if (!t || t.startsWith("-") || t.startsWith("+")) return null;
    const parts = t.split(".");
    if (parts.length > 2) return null;
    const whole = parts[0] || "0";
    const frac = parts[1] || "";
    if (!/^\d*$/.test(whole) || !/^\d*$/.test(frac)) return null;
    if (frac.length > 8) return null;
    if (!whole && !frac) return null;
    const atomic = BigInt(whole || "0") * 100000000n + BigInt((frac + "00000000").slice(0, 8) || "0");
    if (atomic > BigInt(Number.MAX_SAFE_INTEGER)) return null;
    return Number(atomic);
  }

  function formatAtomicHuman(atomic) {
    const a = BigInt(atomic);
    const whole = a / 100000000n;
    const frac = (a % 100000000n).toString().padStart(8, "0").replace(/0+$/, "");
    return frac ? whole.toString() + "." + frac : whole.toString();
  }

  // Rail auto-detection from a pasted address (job 1845 item 3).
  function detectRail(addr) {
    const t = (addr || "").trim();
    const low = t.toLowerCase();
    if (low.startsWith("msc1") || low.startsWith("tmsc1") || low.startsWith("rmsc1")) {
      return { rail: "shielded_pq", label: "Private PQ (Shielded)" };
    }
    if (low.startsWith("qs1") || low.startsWith("qst1") || low.startsWith("qsbt1")) {
      return { rail: "qsb_l1", label: "QSB (Quantum-Safe L1)" };
    }
    if (low.startsWith("bc1") || low.startsWith("tb1") || t.startsWith("1") || t.startsWith("3")) {
      return { rail: "public_l1", label: "L1 (Bitcoin / Mastercoin)" };
    }
    return null;
  }

  function updateSendRailBadge() {
    const badge = $("send-rail-badge");
    if (!badge) return;
    const detected = detectRail($("send-dest") ? $("send-dest").value : "");
    badge.textContent = detected ? "Rail: " + detected.label : "Rail: —";
  }
  if ($("send-dest")) {
    $("send-dest").addEventListener("input", updateSendRailBadge);
    $("send-dest").addEventListener("change", updateSendRailBadge);
  }

  $("btn-studio-send").addEventListener("click", async () => {
    if (lastEstimate && lastEstimate.blocked_by_quantum_guard) {
      $("out-studio-send").textContent = "Blocked by Require Quantum-Safe guardrail.";
      return;
    }
    const dest = $("send-dest").value.trim();
    const assetId = parseAssetId($("send-asset"), 1);
    const amount = decimalToAtomic($("send-amount").value);
    if (!dest || amount === null || amount <= 0) {
      $("out-studio-send").textContent = "Enter a destination and a positive amount (human decimal, max 8 decimal places).";
      return;
    }
    if (currentMode === "shielded_pq") {
      const batched = $("opt-batched").checked;
      const built = buildShieldedSendPayload(dest, assetId, amount, $("send-memo").value || "", batched);
      if (built.error) {
        $("out-studio-send").textContent = built.error;
        return;
      }
      $("out-studio-send").textContent = batched
        ? "Generating 64-bit Bulletproof + Triptych proof and queueing in shuffled epoch batch…"
        : "Generating 64-bit Bulletproof + Triptych proof and submitting to shielded pool…";
      const res = await api("POST", "/api/v1/shielded/send", built.payload);
      showTechnical("out-studio-send", res.ok ? "Done - your private send was submitted." : "That send did not go through - see Technical details.", res.data);
      if (res.ok) showToast("Sent");
    } else if (currentMode === "qsb_l1") {
      if ($("qsb-live-dest") && dest) {
        $("qsb-live-dest").value = dest;
        updateQsbAutoShieldBanner();
      }
      switchView("quantum-wizard");
      $("out-studio-send").textContent = isShieldedAddr(dest)
        ? "Detected msc1... Shielded recipient — opened 2-Hop Private QSB Auto-Shield Bridge in Quantum Spend Wizard."
        : "Opened the 1-Click Quantum-Safe Spend Wizard.";
    } else {
      $("out-studio-send").textContent = pretty({
        rail: currentMode,
        destination: dest,
        asset_id: assetId,
        amount,
        receipt: lastEstimate,
        next_step: "Sign offline with `mastercoin-tx` (or Mastercoin-Qt Send tab) and broadcast via `mastercoin-proxy` or `mastercoin-sponsor`.",
      });
    }
  });

  // Live 1-Click QSB Wallet RPC Controls
  if ($("btn-qsb-pool")) {
    $("btn-qsb-pool").addEventListener("click", async () => {
      $("out-qsb-live").textContent = "Checking local QSB pre-generation pool…";
      const res = await api("GET", "/api/v1/qsb/status");
      $("out-qsb-live").textContent = pretty(res.data);
    });
  }
  if ($("btn-qsb-create")) {
    $("btn-qsb-create").addEventListener("click", async () => {
      $("out-qsb-live").textContent = "Creating fresh Quantum-Safe QSB address…";
      const res = await api("POST", "/api/v1/qsb/create", {});
      $("out-qsb-live").textContent = pretty(res.data);
      const addr = res.data && res.data.result && res.data.result.address;
      if (addr && $("qsb-live-addr")) $("qsb-live-addr").value = addr;
    });
  }
  if ($("btn-qsb-fund")) {
    $("btn-qsb-fund").addEventListener("click", async () => {
      const qsbId = $("qsb-live-addr").value.trim();
      const amountBtc = parseFloat($("qsb-live-amt").value);
      if (!qsbId || !(amountBtc >= 0.0003)) {
        $("out-qsb-live").textContent = "Enter a valid QSB address and amount >= 0.0003 BTC.";
        return;
      }
      if (!window.confirm("Fund QSB address " + qsbId + " with " + amountBtc + " BTC?")) return;
      $("out-qsb-live").textContent = "Funding QSB address via local wallet…";
      const res = await api("POST", "/api/v1/qsb/fund", {
        qsb_id: qsbId,
        amount_btc: amountBtc,
        confirm: true,
      });
      $("out-qsb-live").textContent = pretty(res.data);
      if (res.data && res.data.result && res.data.result.txid) {
        $("qsb-live-txid").value = res.data.result.txid;
        $("qsb-live-vout").value = String(res.data.result.vout || 0);
      }
    });
  }
  async function exportQsbBundleForDest(destination) {
    const txid = $("qsb-live-txid").value.trim();
    const vout = parseInt($("qsb-live-vout").value, 10) || 0;
    if (txid.length !== 64 || !destination) {
      $("out-qsb-live").textContent = "Enter a 64-hex funded QSB txid and destination address first.";
      return;
    }
    if (isShieldedAddr(destination)) {
      updateQsbAutoShieldBanner();
      $("out-qsb-live").textContent =
        "Shielded msc1... recipient detected! Enter your Signet Shielded Bridge deposit address in the Auto-Shield panel above and click 'Hop 1: Export QSB -> Bridge Bundle'.";
      return;
    }
    $("out-qsb-live").textContent = "Exporting & zero-secret auditing public GPU grind bundle…";
    const res = await api("POST", "/api/v1/qsb/export-grind", {
      txid,
      vout,
      destination,
      provider: wizProvider,
    });
    $("out-qsb-live").textContent = pretty(res.data);
    if (res.ok && res.data && res.data.bundle) {
      $("wiz-bundle").value = JSON.stringify(res.data.bundle, null, 2);
      $("btn-wiz-audit").click();
    }
  }
  if ($("btn-qsb-export")) {
    $("btn-qsb-export").addEventListener("click", () => {
      exportQsbBundleForDest($("qsb-live-dest").value.trim());
    });
  }
  if ($("btn-qsb-hop1-export")) {
    $("btn-qsb-hop1-export").addEventListener("click", () => {
      const bridgeDest = $("qsb-bridge-deposit").value.trim();
      if (!bridgeDest || isShieldedAddr(bridgeDest)) {
        $("out-qsb-live").textContent = "Enter a Bitcoin L1 Signet Shielded Bridge deposit address (tb1q... or qsbt1...) for Hop 1.";
        return;
      }
      exportQsbBundleForDest(bridgeDest);
    });
  }
  if ($("btn-qsb-hop2-shielded")) {
    $("btn-qsb-hop2-shielded").addEventListener("click", () => {
      const target = autoShieldTargetMsc1 || $("qsb-live-dest").value.trim();
      if (!isShieldedAddr(target)) {
        $("out-qsb-live").textContent = "Paste the recipient's msc1... Shielded address first.";
        return;
      }
      currentMode = "shielded_pq";
      document.querySelectorAll("#rail-grid .rail-card").forEach((c) => {
        c.classList.toggle("active", c.getAttribute("data-mode") === "shielded_pq");
      });
      $("send-dest").value = target;
      switchView("send-studio");
      refreshEstimate();
      $("out-studio-send").textContent =
        "Hop 2 ready: sync your Shielded pool once the Bridge credits your deposit, then click 'Prove & Send Privately' to pay " + target.slice(0, 24) + "…";
    });
  }
  if ($("btn-qsb-sign-spend")) {
    $("btn-qsb-sign-spend").addEventListener("click", async () => {
      const txid = $("qsb-live-txid").value.trim();
      const vout = parseInt($("qsb-live-vout").value, 10) || 0;
      const rawDest = $("qsb-live-dest").value.trim();
      const destination = isShieldedAddr(rawDest) && $("qsb-bridge-deposit")
        ? $("qsb-bridge-deposit").value.trim()
        : rawDest;
      const locktime = parseInt($("wiz-locktime").value, 10);
      const r1 = $("wiz-r1").value.trim();
      const r2 = $("wiz-r2").value.trim();
      if (txid.length !== 64 || !destination || !Number.isInteger(locktime)) {
        $("out-wiz-assemble").textContent = "Fill Funded QSB txid, L1/Bridge destination (top panel), solved nLockTime, and Round 1/2 HORS indices first.";
        return;
      }
      $("out-wiz-assemble").textContent = "Signing Quantum-Safe spend inside local wallet (private HORS preimages stay local)…";
      const res = await api("POST", "/api/v1/qsb/spend", {
        txid,
        vout,
        destination,
        locktime,
        round1_indices: r1,
        round2_indices: r2,
      });
      $("out-wiz-assemble").textContent = pretty(res.data);
    });
  }

  // 4-Step Guided Quantum Spend Wizard
  let wizProvider = "morpheus";
  document.querySelectorAll("#qsb-provider-grid .rail-card").forEach((card) => {
    card.addEventListener("click", () => {
      wizProvider = card.getAttribute("data-provider") || "morpheus";
      document.querySelectorAll("#qsb-provider-grid .rail-card").forEach((c) => {
        c.classList.toggle("active", c === card);
      });
    });
  });

  $("btn-wiz-audit").addEventListener("click", async () => {
    const bundleText = $("wiz-bundle").value.trim();
    if (!bundleText) {
      $("wiz-audit-banner").textContent = "Paste your public-only grind_bundle.json first.";
      return;
    }
    $("wiz-audit-banner").textContent = "Auditing bundle for secret keys…";
    const res = await api("POST", "/api/v1/qsb/wizard-audit", {
      provider: wizProvider,
      bundle_json: bundleText,
    });
    if (!res.ok || !res.data || !res.data.ok) {
      const msg = (res.data && res.data.error) ? res.data.error : "Audit failed.";
      $("wiz-audit-banner").textContent = msg;
      $("wiz-audit-banner").className = "warn-item";
      $("out-wiz-export").textContent = "Refused to export — fix the error above before sending anything to a GPU.";
      return;
    }
    const d = res.data;
    $("wiz-audit-banner").className = "compliance-box";
    $("wiz-audit-banner").textContent =
      "SAFE: ZERO PRIVATE KEYS DETECTED — " + d.provider_label +
      " | Est. Time: " + d.time_est +
      " | Est. Cost: " + d.cost_est +
      " | " + d.privacy_note;
    $("out-wiz-export").textContent =
      "# Funding UTXO: " + d.funding_txid + "\n" +
      "# Destination:  " + d.dest_address + "\n" +
      "# Run locally to generate your compact QSB1: copy-paste token:\n" +
      d.next_cmd;
  });

  function buildWizardAssembleCmd() {
    const seq = $("wiz-seq").value.trim();
    const lt = $("wiz-locktime").value.trim();
    const r1 = $("wiz-r1").value.trim();
    const r2 = $("wiz-r2").value.trim();
    if (!/^\d+$/.test(seq) || !/^\d+$/.test(lt) || !r1 || !r2) {
      return null;
    }
    let cleanR1, cleanR2;
    try {
      const p1 = JSON.parse(r1);
      const p2 = JSON.parse(r2);
      const validIdx = (arr) =>
        Array.isArray(arr) &&
        arr.length > 0 &&
        arr.every((x) => Number.isInteger(x) && x >= 0 && x <= 1024);
      if (!validIdx(p1) || !validIdx(p2)) {
        return null;
      }
      cleanR1 = JSON.stringify(p1);
      cleanR2 = JSON.stringify(p2);
    } catch (_) {
      return null;
    }
    return (
      "python3 contrib/mastercoin/qsb/qsb_signet_grind.py assemble \\\n" +
      "  --bundle grind_bundle.json \\\n" +
      "  --sequence " + seq + " \\\n" +
      "  --locktime " + lt + " \\\n" +
      "  --round1-indices '" + cleanR1 + "' \\\n" +
      "  --round2-indices '" + cleanR2 + "' \\\n" +
      "  --test-accept"
    );
  }

  $("btn-wiz-build-cmd").addEventListener("click", () => {
    const cmd = buildWizardAssembleCmd();
    if (!cmd) {
      $("out-wiz-assemble").textContent = "Enter valid nSequence, nLockTime, and JSON arrays for Round 1 & Round 2 indices first.";
      return;
    }
    $("out-wiz-assemble").textContent = cmd;
  });

  $("btn-wiz-copy-cmd").addEventListener("click", async () => {
    const cmd = buildWizardAssembleCmd();
    if (!cmd) {
      $("out-wiz-assemble").textContent = "Generate a valid command first.";
      return;
    }
    $("out-wiz-assemble").textContent = cmd;
    if (navigator.clipboard) {
      try { await navigator.clipboard.writeText(cmd); } catch (_) {}
    }
  });

  // Unified Contact Book
  function renderContacts() {
    const sel = $("send-contact-select");
    const prev = sel.value;
    while (sel.options.length > 1) sel.remove(1);
    cachedContacts.forEach((c) => {
      const opt = document.createElement("option");
      opt.value = c.id;
      const rails = [c.l1_address ? "L1" : "", c.shielded_json ? "PQ" : "", c.qsb_address ? "QSB" : ""].filter(Boolean).join("/");
      opt.textContent = c.name + (rails ? " [" + rails + "]" : "");
      sel.appendChild(opt);
    });
    sel.value = prev;

    const list = $("contacts-list");
    while (list.firstChild) list.removeChild(list.firstChild);
    if (cachedContacts.length === 0) {
      const p = document.createElement("p");
      p.className = "muted";
      p.textContent = "No contacts yet — add one on the left to unlock 1-click multi-rail sending.";
      list.appendChild(p);
      return;
    }

    cachedContacts.forEach((c) => {
      const item = document.createElement("div");
      item.className = "contact-item";

      const head = document.createElement("div");
      head.className = "contact-head";
      const title = document.createElement("strong");
      title.textContent = c.name;
      head.appendChild(title);

      const badges = document.createElement("div");
      badges.className = "row";
      if (c.shielded_json) {
        const b = document.createElement("span");
        b.className = "badge emerald";
        b.textContent = "PQ Shielded";
        badges.appendChild(b);
      }
      if (c.qsb_address) {
        const b = document.createElement("span");
        b.className = "badge cyan";
        b.textContent = "QSB L1";
        badges.appendChild(b);
      }
      if (c.l1_address) {
        const b = document.createElement("span");
        b.className = "badge amber";
        b.textContent = "Public L1";
        badges.appendChild(b);
      }
      head.appendChild(badges);
      item.appendChild(head);

      if (c.notes) {
        const note = document.createElement("div");
        note.className = "muted";
        note.textContent = c.notes;
        item.appendChild(note);
      }

      const actions = document.createElement("div");
      actions.className = "row";
      const sendBtn = document.createElement("button");
      sendBtn.className = "btn";
      sendBtn.type = "button";
      sendBtn.textContent = "Send to " + c.name;
      sendBtn.addEventListener("click", () => {
        $("send-contact-select").value = c.id;
        applySelectedContactAddress();
        switchView("send");
      });
      const delBtn = document.createElement("button");
      delBtn.className = "btn secondary";
      delBtn.type = "button";
      delBtn.textContent = "Delete";
      delBtn.addEventListener("click", async () => {
        const res = await api("POST", "/api/v1/contacts/delete", { id: c.id });
        if (res.ok && res.data && res.data.contacts) {
          cachedContacts = res.data.contacts;
          renderContacts();
        }
      });
      actions.appendChild(sendBtn);
      actions.appendChild(delBtn);
      item.appendChild(actions);
      list.appendChild(item);
    });
  }

  async function refreshContacts() {
    const res = await api("GET", "/api/v1/contacts");
    if (res.ok && res.data && Array.isArray(res.data.contacts)) {
      cachedContacts = res.data.contacts;
      renderContacts();
    }
  }

  $("btn-ct-save").addEventListener("click", async () => {
    const payload = {
      name: $("ct-name").value.trim(),
      l1_address: $("ct-l1").value.trim(),
      shielded_json: $("ct-shielded").value.trim(),
      qsb_address: $("ct-qsb").value.trim(),
      notes: $("ct-notes").value.trim(),
    };
    const res = await api("POST", "/api/v1/contacts", payload);
    if (!res.ok) {
      $("out-ct-msg").textContent = pretty(res.data);
      return;
    }
    cachedContacts = res.data.contacts || [];
    renderContacts();
    $("out-ct-msg").textContent = "Saved contact '" + payload.name + "' cleanly.";
  });

  $("btn-ct-export").addEventListener("click", async () => {
    const card = pretty({
      schema: "mastercoin-contact-v1",
      name: $("ct-name").value.trim(),
      l1_address: $("ct-l1").value.trim(),
      shielded_json: $("ct-shielded").value.trim(),
      qsb_address: $("ct-qsb").value.trim(),
      notes: $("ct-notes").value.trim(),
    });
    $("out-ct-msg").textContent = card;
    if (navigator.clipboard) {
      try { await navigator.clipboard.writeText(card); } catch (_) {}
    }
  });

  // L1 Mastercoin
  $("btn-l1-info").addEventListener("click", async () => {
    $("out-l1-info").textContent = "Querying omni_getinfo…";
    const res = await api("POST", "/api/v1/l1/rpc", { jsonrpc: "1.0", id: 1, method: "omni_getinfo", params: [] });
    showTechnical("out-l1-info", res.ok ? "Node info loaded." : "Could not load node info - see Technical details.", res.data);
  });

  $("btn-l1-prop").addEventListener("click", async () => {
    const id = parseInt($("l1-prop-id").value, 10) || 1;
    $("out-l1-lookup").textContent = "Querying property #" + id + "…";
    const res = await api("POST", "/api/v1/l1/rpc", { jsonrpc: "1.0", id: 2, method: "omni_getproperty", params: [id] });
    showTechnical("out-l1-lookup", res.ok ? "Property loaded." : "Property lookup failed - see Technical details.", res.data);
  });

  $("btn-l1-addr").addEventListener("click", async () => {
    const addr = $("l1-addr").value.trim();
    if (!addr) {
      $("out-l1-lookup").textContent = "Enter an address first.";
      return;
    }
    $("out-l1-lookup").textContent = "Querying balances…";
    const res = await api("POST", "/api/v1/l1/rpc", {
      jsonrpc: "1.0",
      id: 3,
      method: "omni_getallbalancesforaddress",
      params: [addr],
    });
    showTechnical("out-l1-lookup", res.ok ? "Balances loaded." : "Balance lookup failed - see Technical details.", res.data);
  });

  // Shielded Layer
  let lastMsc1Address = "";
  function pickUnifiedShieldedAddr(data) {
    if (!data || typeof data !== "object") return "";
    if (typeof data.unified_address === "string" && data.unified_address) return data.unified_address;
    if (typeof data.address === "string" && data.address) return data.address;
    return "";
  }
  async function refreshShielded() {
    $("out-sh-state").textContent = "Loading shielded address and balances…";
    const [addr, bal] = await Promise.all([
      api("GET", "/api/v1/shielded/address"),
      api("GET", "/api/v1/shielded/balance"),
    ]);
    const picked = pickUnifiedShieldedAddr(addr.data);
    if (picked) {
      lastMsc1Address = picked;
    }
    showTechnical("out-sh-state", picked ? "Your private address and balances are up to date." : "Shielded wallet not connected - see Technical details.", { address: addr.data, balance: bal.data });
  }

  $("btn-sh-refresh").addEventListener("click", refreshShielded);
  if ($("btn-sh-copy-msc1")) {
    $("btn-sh-copy-msc1").addEventListener("click", async () => {
      if (!lastMsc1Address) {
        const addr = await api("GET", "/api/v1/shielded/address");
        const picked = pickUnifiedShieldedAddr(addr.data);
        if (picked) {
          lastMsc1Address = picked;
        }
      }
      if (!lastMsc1Address) {
        $("out-sh-state").textContent = "Connect mastercoin-shielded to copy your msc1... address.";
        return;
      }
      try {
        await navigator.clipboard.writeText(lastMsc1Address);
        $("out-sh-state").textContent = "Copied single-string Shielded address (interoperable with Mastercoin-Qt):\n" + lastMsc1Address;
        showToast("Copied");
      } catch (_) {
        $("out-sh-state").textContent = "Your single-string Shielded address (copy manually):\n" + lastMsc1Address;
      }
    });
  }
  $("btn-sh-sync").addEventListener("click", async () => {
    $("out-sh-state").textContent = "Syncing shielded pool…";
    const res = await api("POST", "/api/v1/shielded/sync", {});
    showTechnical("out-sh-state", res.ok ? "Synced." : "Sync did not complete - see Technical details.", res.data);
    if (res.ok) showToast("Synced");
  });
  $("btn-sh-cover").addEventListener("click", async () => {
    const assetId = parseAssetId($("sh-asset"), 1);
    $("out-sh-state").textContent = "Proving & queueing uniform 2-output cover traffic for asset #" + assetId + "…";
    const res = await api("POST", "/api/v1/shielded/cover", { asset_id: assetId });
    showTechnical("out-sh-state", res.ok ? "Cover traffic queued." : "Cover traffic was not queued - see Technical details.", res.data);
  });
  $("btn-sh-audit").addEventListener("click", async () => {
    if (!window.confirm("Export read-only incoming auditor view key? It grants visibility of incoming notes/memos without spend authority.")) {
      return;
    }
    const res = await api("GET", "/api/v1/shielded/audit-key");
    showTechnical("out-sh-state", res.ok ? "Auditor view key exported - keep it private." : "Audit-key export failed - see Technical details.", res.data);
  });
  $("btn-sh-send").addEventListener("click", async () => {
    const amount = parseInt($("sh-amount").value, 10) || 0;
    if (amount <= 0) {
      $("out-sh-send").textContent = "Enter a positive transfer amount.";
      return;
    }
    const batched = $("sh-batched").checked;
    const built = buildShieldedSendPayload(
      $("sh-recipient").value,
      parseAssetId($("sh-asset"), 1),
      amount,
      $("sh-memo").value || "",
      batched
    );
    if (built.error) {
      $("out-sh-send").textContent = built.error;
      return;
    }
    $("out-sh-send").textContent = batched
      ? "Proving 64-bit Bulletproof + Triptych transfer for shuffled epoch batch…"
      : "Proving 64-bit Bulletproof + Triptych transfer…";
    const res = await api("POST", "/api/v1/shielded/send", built.payload);
    showTechnical("out-sh-send", res.ok ? "Done - your private transfer was submitted." : "That transfer did not go through - see Technical details.", res.data);
    if (res.ok) showToast("Sent");
  });

  function renderSubaddressList(items) {
    const container = $("sh-subaddr-list");
    if (!container) return;
    while (container.firstChild) {
      container.removeChild(container.firstChild);
    }
    if (!Array.isArray(items) || items.length === 0) return;
    for (const item of items) {
      if (!item || typeof item.address !== "string") continue;
      const row = document.createElement("div");
      row.className = "row";
      row.style.marginTop = "8px";
      row.style.alignItems = "center";

      const badge = document.createElement("span");
      badge.className = "badge cyan";
      badge.textContent = "Acct #" + String(item.account ?? 0) + " · #" + String(item.index ?? 0);

      const code = document.createElement("code");
      code.style.flex = "1";
      code.style.overflow = "hidden";
      code.style.textOverflow = "ellipsis";
      code.style.whiteSpace = "nowrap";
      code.title = item.address;
      code.textContent = item.address.length > 44
        ? item.address.slice(0, 24) + "…" + item.address.slice(-16)
        : item.address;

      const copyBtn = document.createElement("button");
      copyBtn.type = "button";
      copyBtn.className = "btn secondary";
      copyBtn.textContent = "Copy";
      copyBtn.addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(item.address);
          $("out-sh-subaddrs").textContent =
            "Copied subaddress (" + String(item.account ?? 0) + ":" + String(item.index ?? 0) + "):\n" + item.address;
        } catch (_) {
          $("out-sh-subaddrs").textContent =
            "Subaddress (" + String(item.account ?? 0) + ":" + String(item.index ?? 0) + ") — copy manually:\n" + item.address;
        }
      });

      row.appendChild(badge);
      row.appendChild(code);
      row.appendChild(copyBtn);
      container.appendChild(row);
    }
  }

  async function refreshSubaddresses(latest) {
    const listRes = await api("GET", "/api/v1/shielded/subaddresses");
    if (listRes.data && Array.isArray(listRes.data.issued_subaddresses)) {
      renderSubaddressList(listRes.data.issued_subaddresses);
    }
    if (latest) {
      $("out-sh-subaddrs").textContent = pretty({ latest, subaddresses: listRes.data });
    } else {
      $("out-sh-subaddrs").textContent = pretty(listRes.data);
    }
  }

  if ($("btn-sh-new-subaddr")) {
    $("btn-sh-new-subaddr").addEventListener("click", async () => {
      const acctEl = $("sh-subaddr-account");
      if (acctEl && acctEl.validity && acctEl.validity.badInput) {
        $("out-sh-subaddrs").textContent = "Account must be a non-negative integer (0..4294967295).";
        return;
      }
      const acctRaw = (acctEl && acctEl.value.trim()) || "0";
      if (!/^\d+$/.test(acctRaw)) {
        $("out-sh-subaddrs").textContent = "Account must be a non-negative integer (0..4294967295).";
        return;
      }
      const account = Number(acctRaw);
      if (!Number.isSafeInteger(account) || account < 0 || account > 4294967295) {
        $("out-sh-subaddrs").textContent = "Account must be in 0..4294967295.";
        return;
      }
      $("out-sh-subaddrs").textContent = "Deriving fresh unlinkable PQ subaddress for account #" + account + "…";
      const res = await api("POST", "/api/v1/shielded/subaddress", { account });
      if (res.data && res.data.ok) {
        await refreshSubaddresses(res.data);
      } else {
        $("out-sh-subaddrs").textContent = pretty(res.data);
      }
    });
  }

  if ($("btn-sh-list-subaddrs")) {
    $("btn-sh-list-subaddrs").addEventListener("click", async () => {
      $("out-sh-subaddrs").textContent = "Loading issued subaddresses and per-account balances…";
      await refreshSubaddresses(null);
    });
  }

  // Private Commerce & Settlement (Default)
  $("btn-cm-priv-pay").addEventListener("click", async () => {
    const amount = parseInt($("cm-priv-amount").value, 10) || 0;
    if (amount <= 0) {
      $("out-cm-priv-pay").textContent = "Enter a positive payment amount.";
      return;
    }
    const batched = $("cm-priv-batched").checked;
    const built = buildShieldedSendPayload(
      $("cm-priv-recipient").value,
      parseAssetId($("cm-priv-asset"), 1),
      amount,
      $("cm-priv-memo").value || "",
      batched
    );
    if (built.error) {
      $("out-cm-priv-pay").textContent = built.error;
      return;
    }
    $("out-cm-priv-pay").textContent = batched
      ? "Proving private checkout payment & queueing in shuffled epoch batch…"
      : "Proving private checkout payment…";
    const res = await api("POST", "/api/v1/shielded/send", built.payload);
    $("out-cm-priv-pay").textContent = pretty(res.data);
  });

  $("btn-cm-cover").addEventListener("click", async () => {
    const assetId = parseAssetId($("cm-priv-asset"), 1);
    $("out-cm-priv-pay").textContent = "Proving & queueing uniform 2-output cover traffic for asset #" + assetId + "…";
    const res = await api("POST", "/api/v1/shielded/cover", { asset_id: assetId });
    $("out-cm-priv-pay").textContent = pretty(res.data);
  });

  $("btn-cm-priv-escrow").addEventListener("click", async () => {
    const propId = parseInt($("cm-esc-prop").value, 10);
    const amount = parseInt($("cm-esc-amt").value, 10);
    if (!Number.isInteger(propId) || propId <= 0) {
      $("out-cm-priv-escrow").textContent = "Enter a positive Property ID.";
      return;
    }
    if (!Number.isInteger(amount) || amount <= 0) {
      $("out-cm-priv-escrow").textContent = "Enter a positive escrow amount.";
      return;
    }
    const payload = {
      buyer_pubkey: $("cm-esc-buyer").value.trim(),
      seller_pubkey: $("cm-esc-seller").value.trim(),
      agent_pubkey: $("cm-esc-agent").value.trim(),
      property_id: propId,
      amount,
      network: $("cm-esc-net").value || "regtest",
    };
    const nonce = $("cm-esc-nonce").value.trim();
    if (nonce) {
      payload.trade_nonce = nonce;
    }
    $("out-cm-priv-escrow").textContent = "Deriving fresh unlinkable per-trade ephemeral 2-of-3 escrow…";
    const res = await api("POST", "/api/v1/commerce/private-escrow", payload);
    $("out-cm-priv-escrow").textContent = pretty(res.data);
  });

  // Private Web of Trust (Sellers, Arbiters & Operators)
  $("btn-wot-eval").addEventListener("click", async () => {
    const pubkey = $("wot-eval-pubkey").value.trim();
    const role = $("wot-eval-role").value || "seller";
    if (!pubkey) {
      $("out-wot-eval").textContent = "Enter a 66-hex compressed Identity Pubkey first.";
      return;
    }
    $("out-wot-eval").textContent = "Evaluating local 2-hop Web of Trust score…";
    const res = await api("POST", "/api/v1/commerce/wot/evaluate", { pubkey, role });
    $("out-wot-eval").textContent = pretty(res.data);
  });

  $("btn-wot-export").addEventListener("click", async () => {
    const pubkey = $("wot-eval-pubkey").value.trim();
    const role = $("wot-eval-role").value || "seller";
    if (!pubkey) {
      $("out-wot-eval").textContent = "Enter a 66-hex compressed Identity Pubkey first.";
      return;
    }
    $("out-wot-eval").textContent = "Exporting portable Passport Bundle…";
    const res = await api("POST", "/api/v1/commerce/wot/export-passport", { pubkey, role });
    $("out-wot-eval").textContent = pretty(res.data);
  });

  $("btn-wot-summary").addEventListener("click", async () => {
    $("out-wot-eval").textContent = "Loading local WOT summary…";
    const res = await api("GET", "/api/v1/commerce/wot/summary");
    $("out-wot-eval").textContent = pretty(res.data);
  });

  $("btn-wot-seed-add").addEventListener("click", async () => {
    const pubkey = $("wot-seed-pubkey").value.trim();
    const wRaw = $("wot-seed-weight").value.trim();
    const weight = wRaw === "" ? NaN : Number(wRaw);
    if (!pubkey) {
      $("out-wot-eval").textContent = "Enter a 66-hex trusted seed pubkey first.";
      return;
    }
    if (!Number.isInteger(weight) || weight < 1 || weight > 100) {
      $("out-wot-eval").textContent = "Seed weight must be an integer in 1..=100.";
      return;
    }
    const res = await api("POST", "/api/v1/commerce/wot/seed", { pubkey, weight });
    $("out-wot-eval").textContent = pretty(res.data);
  });

  $("btn-wot-seed-rm").addEventListener("click", async () => {
    const pubkey = $("wot-seed-pubkey").value.trim();
    if (!pubkey) {
      $("out-wot-eval").textContent = "Enter a 66-hex seed pubkey to remove.";
      return;
    }
    const res = await api("POST", "/api/v1/commerce/wot/seed", { pubkey, remove: true });
    $("out-wot-eval").textContent = pretty(res.data);
  });

  $("btn-wot-ingest").addEventListener("click", async () => {
    const raw = $("wot-ingest-json").value.trim();
    if (!raw) {
      $("out-wot-ingest").textContent = "Paste a signed WOT JSON artifact first.";
      return;
    }
    let obj;
    try {
      obj = JSON.parse(raw);
    } catch (_) {
      $("out-wot-ingest").textContent = "Invalid JSON syntax.";
      return;
    }
    if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
      $("out-wot-ingest").textContent = "WOT artifact must be a JSON object.";
      return;
    }
    $("out-wot-ingest").textContent = "Verifying cryptographic signature & importing…";
    const res = await api("POST", "/api/v1/commerce/wot/ingest", obj);
    $("out-wot-ingest").textContent = pretty(res.data);
  });

  $("btn-wot-mirrors").addEventListener("click", async () => {
    $("out-wot-mirrors").textContent = "Loading configured WOT mirrors & persisted cursors…";
    const res = await api("GET", "/api/v1/commerce/wot/mirrors");
    $("out-wot-mirrors").textContent = pretty(res.data);
  });

  $("btn-wot-mirror-sync").addEventListener("click", async () => {
    const btn = $("btn-wot-mirror-sync");
    const rawMin = $("wot-mirror-min").value.trim();
    const minMirrors = rawMin === "" ? 1 : Number(rawMin);
    if (!Number.isInteger(minMirrors) || minMirrors < 1 || minMirrors > 64) {
      $("out-wot-mirrors").textContent = "Min Healthy Mirrors must be an integer in 1..=64.";
      return;
    }
    btn.disabled = true;
    $("out-wot-mirrors").textContent = "Syncing incremental WOT feeds across configured mirrors…";
    try {
      const res = await api("POST", "/api/v1/commerce/wot/mirror-sync", {
        min_mirrors: minMirrors,
      });
      $("out-wot-mirrors").textContent = pretty(res.data);
    } finally {
      btn.disabled = false;
    }
  });

  // Transparent Public L1 Fallback (Opt-In)
  $("btn-cm-status").addEventListener("click", async () => {
    $("out-cm-status").textContent = "Querying local sponsor relay…";
    const res = await api("GET", "/api/v1/commerce/status");
    $("out-cm-status").textContent = pretty(res.data);
  });
  $("btn-cm-quote").addEventListener("click", async () => {
    const sp = parseInt($("cm-sell-prop").value, 10) || 3;
    const bp = parseInt($("cm-buy-prop").value, 10) || 1;
    const amt = parseInt($("cm-sell-amt").value, 10) || 100000000;
    $("out-cm-quote").textContent = "Simulating 128-bit MetaDEx quote…";
    const res = await api(
      "GET",
      "/api/v1/commerce/quote?sell_property=" + sp + "&buy_property=" + bp + "&sell_amount=" + amt
    );
    $("out-cm-quote").textContent = pretty(res.data);
  });
  $("btn-cm-bond").addEventListener("click", async () => {
    const addr = $("cm-bond-addr").value.trim();
    const capRaw = $("cm-bond-cap").value.trim();
    const capPct = capRaw === "" ? 25 : Number(capRaw);
    if (!addr) {
      $("out-cm-bond").textContent = "Enter an operator Bitcoin address first.";
      return;
    }
    if (!Number.isInteger(capPct) || capPct < 1 || capPct > 100) {
      $("out-cm-bond").textContent = "Max Trade Ratio (%) must be an integer between 1 and 100.";
      return;
    }
    $("out-cm-bond").textContent = "Checking live on-chain MSC (#1) operator bond…";
    const res = await api(
      "GET",
      "/api/v1/commerce/operator-bond?address=" +
        encodeURIComponent(addr) +
        "&capacity_bps=" +
        encodeURIComponent(String(capPct * 100))
    );
    $("out-cm-bond").textContent = pretty(res.data);
  });
  $("btn-cm-bal").addEventListener("click", async () => {
    const addr = $("cm-bal-addr").value.trim();
    const propRaw = $("cm-bal-prop").value.trim();
    const propId = propRaw === "" ? 1 : Number(propRaw);
    if (!addr) {
      $("out-cm-bal").textContent = "Enter a Bitcoin address first.";
      return;
    }
    if (!Number.isInteger(propId) || propId < 1 || propId > 4294967295) {
      $("out-cm-bal").textContent = "Property ID must be an integer between 1 and 4294967295.";
      return;
    }
    $("out-cm-bal").textContent = "Querying live on-chain balance…";
    const res = await api(
      "GET",
      "/api/v1/commerce/balance?address=" +
        encodeURIComponent(addr) +
        "&property=" +
        encodeURIComponent(String(propId))
    );
    $("out-cm-bal").textContent = pretty(res.data);
  });

  // Shielded Wallet Backup, Recovery & Persistence Banner
  let revealedRecoveryCode = "";
  async function refreshShieldedStatus() {
    const banner = $("sh-backup-banner");
    if (!banner) return;
    const res = await api("GET", "/api/v1/shielded/status");
    if (!res.ok || !res.data || typeof res.data.persistent !== "boolean") {
      banner.className = "compliance-box";
      banner.textContent = "Shielded wallet daemon offline or not connected — start mastercoin-desktop --managed or configure --shielded-token.";
      return;
    }
    const fp = res.data.seed_fingerprint || "unknown";
    if (res.data.persistent) {
      banner.className = "compliance-box ok";
      banner.textContent =
        "Encrypted Shielded Wallet active on disk (" +
        (res.data.wallet_file || ".mcw") +
        ") · Seed fingerprint: " +
        fp +
        " · Keep an offline .mcw backup copy too.";
    } else {
      banner.className = "compliance-box warn";
      banner.textContent =
        "WARNING — EPHEMERAL Shielded Wallet (in-memory only, fingerprint " +
        fp +
        "): restarting mastercoin-desktop will wipe these keys unless you download an Encrypted Backup (.mcw) or save your Recovery Code below, or start with --shielded-wallet-file.";
    }
  }

  function base64ToUint8Array(b64) {
    const bin = window.atob(b64);
    const arr = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
    return arr;
  }

  function arrayBufferToBase64(buf) {
    const bytes = new Uint8Array(buf);
    let binary = "";
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
      binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
    }
    return window.btoa(binary);
  }

  if ($("btn-sh-backup-mcw")) {
    $("btn-sh-backup-mcw").addEventListener("click", async () => {
      const p1 = $("sh-bak-pass").value;
      const p2 = $("sh-bak-pass2").value;
      if (p1.length < 8) {
        $("out-sh-backup").textContent = "Backup passphrase must be at least 8 characters.";
        return;
      }
      if (p1 !== p2) {
        $("out-sh-backup").textContent = "Passphrases do not match.";
        return;
      }
      $("out-sh-backup").textContent = "Encrypting MCW1 backup (100,000-round SHA3-256 KDF)…";
      const res = await api("POST", "/api/v1/shielded/backup", {
        passphrase: p1,
        confirm: true,
      });
      $("sh-bak-pass").value = "";
      $("sh-bak-pass2").value = "";
      if (!res.ok || !res.data || !res.data.mcw_base64) {
        $("out-sh-backup").textContent = pretty(res.data);
        return;
      }
      const bytes = base64ToUint8Array(res.data.mcw_base64);
      const blob = new Blob([bytes], { type: "application/octet-stream" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = res.data.filename || "mastercoin-shielded-backup.mcw";
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      setTimeout(() => URL.revokeObjectURL(url), 5000);
      $("out-sh-backup").textContent =
        "Downloaded encrypted backup: " +
        a.download +
        "\nSize: " +
        res.data.bytes +
        " bytes\nSeed Fingerprint: " +
        res.data.seed_fingerprint +
        "\nSHA-256: " +
        res.data.sha256 +
        "\nStore this .mcw file and remember your passphrase offline.";
    });
  }

  if ($("btn-sh-export-seed")) {
    $("btn-sh-export-seed").addEventListener("click", async () => {
      if (!$("sh-reveal-ack").checked) {
        $("out-sh-backup").textContent = "Check the 'I am alone' confirmation box before revealing your recovery secret.";
        return;
      }
      if (!window.confirm("Reveal your private Shielded Recovery Code (mscseed1...)? Anyone who sees it can spend all shielded funds.")) {
        return;
      }
      const res = await api("POST", "/api/v1/shielded/export-seed", {
        confirm_reveal_secret: true,
      });
      if (!res.ok || !res.data || !res.data.recovery_code) {
        $("out-sh-backup").textContent = pretty(res.data);
        return;
      }
      revealedRecoveryCode = res.data.recovery_code;
      $("btn-sh-copy-seed").style.display = "";
      $("btn-sh-hide-seed").style.display = "";
      $("out-sh-backup").textContent =
        "KEEP OFFLINE — PRIVATE SHIELDED RECOVERY SECRET\n\n" +
        "Checksummed Recovery Code (preferred):\n" +
        res.data.recovery_code +
        "\n\nRaw 256-bit Hex Seed:\n" +
        res.data.seed_hex +
        "\n\nSeed Fingerprint: " +
        res.data.seed_fingerprint;
    });
  }

  if ($("btn-sh-copy-seed")) {
    $("btn-sh-copy-seed").addEventListener("click", async () => {
      if (!revealedRecoveryCode) return;
      try {
        await navigator.clipboard.writeText(revealedRecoveryCode);
        $("out-sh-backup").textContent += "\n\n[Copied mscseed1... recovery code to clipboard — clear clipboard after saving offline!]";
      } catch (_) {}
    });
  }

  if ($("btn-sh-hide-seed")) {
    $("btn-sh-hide-seed").addEventListener("click", () => {
      revealedRecoveryCode = "";
      $("sh-reveal-ack").checked = false;
      $("btn-sh-copy-seed").style.display = "none";
      $("btn-sh-hide-seed").style.display = "none";
      $("out-sh-backup").textContent = "Recovery secret cleared from display.";
    });
  }

  if ($("btn-sh-restore")) {
    $("btn-sh-restore").addEventListener("click", async () => {
      if (!$("sh-restore-ack").checked) {
        $("out-sh-restore").textContent = "Check 'Confirm overwrite' before restoring shielded wallet keys.";
        return;
      }
      const fileInput = $("sh-restore-file");
      const file = fileInput && fileInput.files && fileInput.files[0];
      const pass = $("sh-restore-pass").value;
      const code = $("sh-restore-code").value.trim();

      let payload = { confirm_overwrite: true };
      if (file && code) {
        $("out-sh-restore").textContent = "Choose EITHER a .mcw file OR a mscseed1... recovery code, not both.";
        return;
      }
      if (file) {
        if (!pass) {
          $("out-sh-restore").textContent = "Enter the passphrase that encrypted this .mcw file.";
          return;
        }
        if (file.size > 65536) {
          $("out-sh-restore").textContent = "Backup file is too large (max 64 KB).";
          return;
        }
        const buf = await file.arrayBuffer();
        payload.mcw_base64 = arrayBufferToBase64(buf);
        payload.passphrase = pass;
      } else if (code) {
        if (code.toLowerCase().startsWith("mscseed1")) {
          payload.recovery_code = code;
        } else {
          payload.seed_hex = code;
        }
      } else {
        $("out-sh-restore").textContent = "Select a .mcw backup file or paste a mscseed1... recovery code first.";
        return;
      }

      $("out-sh-restore").textContent = "Decrypting and restoring shielded wallet keys…";
      const res = await api("POST", "/api/v1/shielded/restore", payload);
      $("sh-restore-pass").value = "";
      $("sh-restore-code").value = "";
      $("sh-restore-ack").checked = false;
      if (fileInput) fileInput.value = "";
      if (!res.ok) {
        $("out-sh-restore").textContent = pretty(res.data);
        return;
      }
      $("out-sh-restore").textContent =
        "Restored shielded wallet!\nSeed Fingerprint: " +
        (res.data.seed_fingerprint || "") +
        "\nAddress: " +
        (res.data.address || "") +
        "\nSyncing pool now…";
      await refreshShieldedStatus();
      await refreshShielded();
      await api("POST", "/api/v1/shielded/sync", {});
    });
  }

  if ($("btn-qsb-backup")) {
    $("btn-qsb-backup").addEventListener("click", async () => {
      const dest = $("qsb-backup-dest").value.trim();
      if (!dest) {
        $("out-qsb-live").textContent = "Enter an absolute destination file path (e.g. /Users/you/qsb-wallet-backup.dat).";
        return;
      }
      if (!window.confirm("Write a backup copy of your L1 / QSB wallet.dat to:\n" + dest + "?")) {
        return;
      }
      $("out-qsb-live").textContent = "Backing up L1 / QSB wallet.dat via local RPC…";
      const res = await api("POST", "/api/v1/qsb/backup", {
        destination: dest,
        confirm: true,
      });
      $("out-qsb-live").textContent = pretty(res.data);
    });
  }

  $("btn-refresh-all").addEventListener("click", () => {
    refreshHealth();
    refreshShieldedStatus();
  });
  refreshHealth();
  refreshShieldedStatus();
  refreshPortfolio();
  refreshHomeBackupBanner();
  refreshContacts();
  refreshEstimate();
})();
