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

  $("btn-studio-send").addEventListener("click", async () => {
    if (lastEstimate && lastEstimate.blocked_by_quantum_guard) {
      $("out-studio-send").textContent = "Blocked by Require Quantum-Safe guardrail.";
      return;
    }
    const dest = $("send-dest").value.trim();
    const assetId = parseAssetId($("send-asset"), 1);
    const amount = parseInt($("send-amount").value, 10) || 0;
    if (!dest || amount <= 0) {
      $("out-studio-send").textContent = "Enter a destination and positive amount first.";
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
      $("out-studio-send").textContent = pretty(res.data);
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
    $("out-l1-info").textContent = pretty(res.data);
  });

  $("btn-l1-prop").addEventListener("click", async () => {
    const id = parseInt($("l1-prop-id").value, 10) || 1;
    $("out-l1-lookup").textContent = "Querying property #" + id + "…";
    const res = await api("POST", "/api/v1/l1/rpc", { jsonrpc: "1.0", id: 2, method: "omni_getproperty", params: [id] });
    $("out-l1-lookup").textContent = pretty(res.data);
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
    $("out-l1-lookup").textContent = pretty(res.data);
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
    $("out-sh-state").textContent = pretty({ address: addr.data, balance: bal.data });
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
      } catch (_) {
        $("out-sh-state").textContent = "Your single-string Shielded address (copy manually):\n" + lastMsc1Address;
      }
    });
  }
  $("btn-sh-sync").addEventListener("click", async () => {
    $("out-sh-state").textContent = "Syncing shielded pool…";
    const res = await api("POST", "/api/v1/shielded/sync", {});
    $("out-sh-state").textContent = pretty(res.data);
  });
  $("btn-sh-cover").addEventListener("click", async () => {
    const assetId = parseAssetId($("sh-asset"), 1);
    $("out-sh-state").textContent = "Proving & queueing uniform 2-output cover traffic for asset #" + assetId + "…";
    const res = await api("POST", "/api/v1/shielded/cover", { asset_id: assetId });
    $("out-sh-state").textContent = pretty(res.data);
  });
  $("btn-sh-audit").addEventListener("click", async () => {
    if (!window.confirm("Export read-only incoming auditor view key? It grants visibility of incoming notes/memos without spend authority.")) {
      return;
    }
    const res = await api("GET", "/api/v1/shielded/audit-key");
    $("out-sh-state").textContent = pretty(res.data);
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
    $("out-sh-send").textContent = pretty(res.data);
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
  refreshContacts();
  refreshEstimate();
})();
