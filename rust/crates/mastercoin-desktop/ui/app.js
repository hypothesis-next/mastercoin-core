(function () {
  "use strict";

  const $ = (id) => document.getElementById(id);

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

  // Sidebar navigation
  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.getAttribute("data-view");
      document.querySelectorAll(".nav-btn").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".view").forEach((v) => v.classList.remove("active"));
      btn.classList.add("active");
      const view = $("view-" + target);
      if (view) view.classList.add("active");
    });
  });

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
})();
