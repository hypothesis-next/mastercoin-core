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
    const resp = await fetch(path, opts);
    const text = await resp.text();
    try {
      return { ok: resp.ok, status: resp.status, data: JSON.parse(text) };
    } catch (_) {
      return { ok: resp.ok, status: resp.status, data: text };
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
      sendBtn.textContent = "Prove & Send Privately (0 vB)";
    } else if (e.mode === "qsb_l1") {
      sendBtn.textContent = "Prepare Quantum-Safe L1 Spend";
    } else if (e.mode === "gasless_l1") {
      sendBtn.textContent = "Prepare Gasless Sponsored Send";
    } else {
      sendBtn.textContent = "Prepare Public L1 Send";
    }
  }

  document.querySelectorAll(".rail-card").forEach((card) => {
    card.addEventListener("click", () => {
      currentMode = card.getAttribute("data-mode");
      document.querySelectorAll(".rail-card").forEach((c) => {
        c.classList.toggle("active", c === card);
      });
      applySelectedContactAddress();
      refreshEstimate();
    });
  });

  ["send-fee-rate", "opt-require-pq", "opt-source-shielded", "opt-escrow", "opt-auditor"].forEach((id) => {
    $(id).addEventListener("input", refreshEstimate);
    $(id).addEventListener("change", refreshEstimate);
  });
  $("send-contact-select").addEventListener("change", applySelectedContactAddress);

  $("btn-studio-send").addEventListener("click", async () => {
    if (lastEstimate && lastEstimate.blocked_by_quantum_guard) {
      $("out-studio-send").textContent = "Blocked by Require Quantum-Safe guardrail.";
      return;
    }
    const dest = $("send-dest").value.trim();
    const assetId = parseInt($("send-asset").value, 10) || 1;
    const amount = parseInt($("send-amount").value, 10) || 0;
    if (!dest || amount <= 0) {
      $("out-studio-send").textContent = "Enter a destination and positive amount first.";
      return;
    }
    if (currentMode === "shielded_pq") {
      let recip;
      try {
        recip = JSON.parse(dest);
      } catch (_) {
        $("out-studio-send").textContent = "Shielded rail requires a valid recipient address JSON (spend_pk, x25519_pk, mlkem768_ek).";
        return;
      }
      $("out-studio-send").textContent = "Generating 64-bit Bulletproof + Triptych proof and submitting to shielded pool…";
      const res = await api("POST", "/api/v1/shielded/send", {
        spend_pk: recip.spend_pk || "",
        x25519_pk: recip.x25519_pk || "",
        mlkem768_ek: recip.mlkem768_ek || "",
        asset_id: assetId,
        amount,
        memo: $("send-memo").value || "",
      });
      $("out-studio-send").textContent = pretty(res.data);
    } else if (currentMode === "qsb_l1") {
      switchView("quantum-wizard");
      $("out-studio-send").textContent = "Opened the 4-Step Quantum-Safe Spend Wizard.";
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
  async function refreshShielded() {
    $("out-sh-state").textContent = "Loading shielded address and balances…";
    const [addr, bal] = await Promise.all([
      api("GET", "/api/v1/shielded/address"),
      api("GET", "/api/v1/shielded/balance"),
    ]);
    $("out-sh-state").textContent = pretty({ address: addr.data, balance: bal.data });
  }

  $("btn-sh-refresh").addEventListener("click", refreshShielded);
  $("btn-sh-sync").addEventListener("click", async () => {
    $("out-sh-state").textContent = "Syncing shielded pool…";
    const res = await api("POST", "/api/v1/shielded/sync", {});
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
    let recip;
    try {
      recip = JSON.parse($("sh-recipient").value.trim());
    } catch (_) {
      $("out-sh-send").textContent = "Invalid recipient address JSON.";
      return;
    }
    const payload = {
      spend_pk: recip.spend_pk || "",
      x25519_pk: recip.x25519_pk || "",
      mlkem768_ek: recip.mlkem768_ek || "",
      asset_id: parseInt($("sh-asset").value, 10) || 1,
      amount: parseInt($("sh-amount").value, 10) || 0,
      memo: $("sh-memo").value || "",
    };
    $("out-sh-send").textContent = "Proving 64-bit Bulletproof + Triptych transfer…";
    const res = await api("POST", "/api/v1/shielded/send", payload);
    $("out-sh-send").textContent = pretty(res.data);
  });

  // Commerce & Swap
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

  $("btn-refresh-all").addEventListener("click", refreshHealth);
  refreshHealth();
  refreshContacts();
  refreshEstimate();
})();
