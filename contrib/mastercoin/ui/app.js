(function () {
  "use strict";

  const tabs = [
    { btn: "tab-btn-gasless", panel: "panel-gasless" },
    { btn: "tab-btn-escrow", panel: "panel-escrow" },
    { btn: "tab-btn-treasury", panel: "panel-treasury" },
    { btn: "tab-btn-swap", panel: "panel-swap" },
    { btn: "tab-btn-shielded", panel: "panel-shielded" },
  ];

  tabs.forEach(({ btn, panel }) => {
    const el = document.getElementById(btn);
    if (!el) return;
    el.addEventListener("click", () => {
      tabs.forEach((t) => {
        const b = document.getElementById(t.btn);
        const p = document.getElementById(t.panel);
        const active = t.btn === btn;
        b.setAttribute("aria-selected", active ? "true" : "false");
        p.hidden = !active;
      });
    });
  });

  function setText(id, val) {
    const el = document.getElementById(id);
    if (el) el.textContent = val;
  }

  async function refreshStatus() {
    const dot = document.getElementById("relay-status-dot");
    try {
      const resp = await fetch("/api/v1/status");
      if (!resp.ok) throw new Error("HTTP " + resp.status);
      const data = await resp.json();
      dot.classList.remove("offline");
      setText(
        "relay-status-text",
        "Sponsor Relay Live · " +
          data.available_sats.toLocaleString() +
          " sats ready (" +
          data.available_utxos +
          " UTXOs)"
      );
      setText("tr-pool-sats", data.available_sats.toLocaleString() + " sats");
      setText(
        "tr-sponsored-count",
        data.total_sponsored_txs +
          " (" +
          data.total_sponsored_sats.toLocaleString() +
          " sats)"
      );
      setText(
        "tr-max-cost",
        data.max_sponsor_cost_sats.toLocaleString() + " sats"
      );
      setText(
        "tr-allowed-props",
        data.allowed_properties.map((p) => "#" + p).join(", ")
      );
      setText("tr-sponsor-addr", data.sponsor_address);
      setText(
        "tr-utxo-counts",
        data.available_utxos + " available / " + data.active_leases + " leased"
      );
      setText(
        "tr-quota",
        data.max_txs_per_sender + " txs / " + data.window_secs + "s"
      );
      if (data.live_property_total_tokens) {
        setText(
          "tr-live-supply",
          data.live_property_name +
            " (#" +
            data.live_property_id +
            "): " +
            data.live_property_total_tokens +
            " (" +
            data.live_property_holders +
            " holders)"
        );
      }
      if (typeof data.live_block_height === "number") {
        const backendLabel = data.live_backend_indexer
          ? "mastercoin-indexer (block #" +
            data.live_block_height +
            (data.live_state_hash ? " · state " + data.live_state_hash.slice(0, 12) + "…" : "") +
            ")"
          : "omnicored (block #" + data.live_block_height + ")";
        setText("tr-backend-info", backendLabel);
      } else {
        setText("tr-backend-info", "No upstream proxy configured");
      }
      if (typeof data.sponsor_msc_bond === "string") {
        setText(
          "tr-sponsor-bond",
          data.sponsor_msc_bonded
            ? "Bonded · " + data.sponsor_msc_bond + " MSC (#1)"
            : "Unbonded (0 MSC · opt-in)"
        );
      } else {
        setText("tr-sponsor-bond", "Unbonded (no upstream proxy)");
      }
    } catch (_e) {
      dot.classList.add("offline");
      setText("relay-status-text", "Offline preview mode");
    }
  }

  // Panel 2: Opt-In On-Chain Operator MSC (#1) Bond Verification
  const obForm = document.getElementById("operator-bond-form");
  if (obForm) {
    obForm.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const errBox = document.getElementById("ob-error");
      const outBox = document.getElementById("ob-result");
      errBox.hidden = true;
      outBox.hidden = true;
      const addr = (document.getElementById("ob-address").value || "").trim();
      const capPct = parseInt(document.getElementById("ob-cap-bps").value, 10);
      if (!addr || !Number.isFinite(capPct) || capPct < 1 || capPct > 100) {
        errBox.textContent = "Enter a valid address and trade cap percentage (1–100).";
        errBox.hidden = false;
        return;
      }
      try {
        const resp = await fetch(
          "/api/v1/operator/bond?address=" +
            encodeURIComponent(addr) +
            "&capacity_bps=" +
            encodeURIComponent(String(capPct * 100))
        );
        const data = await resp.json();
        if (!resp.ok) throw new Error(data.error || "HTTP " + resp.status);
        const tierLabel = data.bonded ? "BONDED OPERATOR" : "UNBONDED (0 MSC · opt-in)";
        outBox.textContent =
          tierLabel +
          " · " +
          data.address +
          "\nAvailable Bond: " +
          data.bond_msc +
          " MSC (#1) | Reserved: " +
          data.reserved_msc +
          " | Frozen: " +
          data.frozen_msc +
          "\nRecommended Max Escrow (" +
          Math.round(data.capacity_bps / 100) +
          "%): " +
          data.recommended_max_trade_msc +
          " MSC\nNote: " +
          data.disclosure;
        outBox.hidden = false;
      } catch (e) {
        errBox.textContent = "Bond verification failed: " + e.message;
        errBox.hidden = false;
      }
    });
  }

  // Panel 3: Live Address Balance Lookup
  const blForm = document.getElementById("balance-lookup-form");
  if (blForm) {
    blForm.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const errBox = document.getElementById("bl-error");
      const outBox = document.getElementById("bl-result");
      errBox.hidden = true;
      outBox.hidden = true;
      const addr = (document.getElementById("bl-address").value || "").trim();
      const prop = parseInt(document.getElementById("bl-property").value, 10);
      if (!addr || !Number.isFinite(prop) || prop < 1) {
        errBox.textContent = "Enter a valid address and property ID (>= 1).";
        errBox.hidden = false;
        return;
      }
      try {
        const resp = await fetch(
          "/api/v1/balance?address=" +
            encodeURIComponent(addr) +
            "&property=" +
            encodeURIComponent(String(prop))
        );
        const data = await resp.json();
        if (!resp.ok) throw new Error(data.error || "HTTP " + resp.status);
        outBox.textContent =
          "Property #" +
          data.property_id +
          " · " +
          data.address +
          "\nAvailable: " +
          data.balance +
          " | Reserved (MetaDEx): " +
          data.reserved +
          " | Frozen: " +
          data.frozen;
        outBox.hidden = false;
      } catch (e) {
        errBox.textContent = "Balance lookup failed: " + e.message;
        errBox.hidden = false;
      }
    });
  }

  // Panel 1: Gasless Prepare (Single Type 0 or Batch Type 7 Send-to-Many)
  const glMode = document.getElementById("gl-mode");
  const glSingleFields = document.getElementById("gl-single-fields");
  const glBatchFields = document.getElementById("gl-batch-fields");
  const glRecipientInput = document.getElementById("gl-recipient");
  const glAmountInput = document.getElementById("gl-amount");
  const glSubmitBtn = document.getElementById("btn-prepare-gasless");
  if (glMode && glSingleFields && glBatchFields) {
    glMode.addEventListener("change", () => {
      const isBatch = glMode.value === "batch";
      glSingleFields.hidden = isBatch;
      glBatchFields.hidden = !isBatch;
      if (glRecipientInput) glRecipientInput.required = !isBatch;
      if (glAmountInput) glAmountInput.required = !isBatch;
      if (glSubmitBtn) {
        glSubmitBtn.textContent = isBatch
          ? "Prepare Sponsored Batch Payout (Type 7)"
          : "Prepare Sponsored Transfer";
      }
    });
  }

  const glForm = document.getElementById("gasless-form");
  if (glForm) {
    glForm.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const errBox = document.getElementById("gl-error");
      errBox.hidden = true;

      const isBatch = glMode && glMode.value === "batch";
      const propId = parseInt(document.getElementById("gl-property").value, 10);
      const sender = document.getElementById("gl-sender").value.trim();
      const kind = document.getElementById("gl-sender-kind").value;
      const txid = document.getElementById("gl-utxo-txid").value.trim();
      const voutParts = document
        .getElementById("gl-utxo-vout")
        .value.trim()
        .split(":");
      const vout = parseInt(voutParts[0] || "1", 10);
      const sats = parseInt(voutParts[1] || "1620", 10);

      try {
        let endpoint = "/api/v1/sponsor/prepare";
        let payloadBody;
        if (isBatch) {
          endpoint = "/api/v1/sponsor/prepare-batch";
          const rawLines = (
            document.getElementById("gl-batch-recipients").value || ""
          )
            .split(/\r?\n/)
            .map((l) => l.trim())
            .filter(Boolean);
          if (rawLines.length === 0 || rawLines.length > 7) {
            throw new Error("Batch payout requires 1 to 7 recipient lines (address:whole_units)");
          }
          const recipients = rawLines.map((line, idx) => {
            const sep = line.indexOf(":");
            if (sep <= 0) {
              throw new Error("Invalid recipient line #" + (idx + 1) + " (expected address:amount)");
            }
            const addr = line.slice(0, sep).trim();
            const amtFloat = parseFloat(line.slice(sep + 1).trim());
            const willets = Math.round(amtFloat * 1e8);
            if (!Number.isFinite(willets) || willets <= 0) {
              throw new Error("Invalid amount on line #" + (idx + 1));
            }
            return { address: addr, amount: willets };
          });
          payloadBody = {
            sender_address: sender,
            sender_txid: txid,
            sender_vout: vout,
            sender_value_sats: sats,
            sender_kind: kind,
            property_id: propId,
            recipients,
          };
        } else {
          const amountFloat = parseFloat(document.getElementById("gl-amount").value);
          const willets = Math.round(amountFloat * 1e8);
          const recipient = document.getElementById("gl-recipient").value.trim();
          payloadBody = {
            sender_address: sender,
            sender_txid: txid,
            sender_vout: vout,
            sender_value_sats: sats,
            sender_kind: kind,
            property_id: propId,
            amount: willets,
            recipient_address: recipient,
          };
        }

        const resp = await fetch(endpoint, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payloadBody),
        });
        const data = await resp.json();
        if (!resp.ok || data.error) {
          throw new Error(data.error || "Failed to lease sponsor UTXO");
        }
        setText("gl-st-state", "Sponsor UTXO Leased — Ready for vin[0] signature");
        setText("gl-st-lease", data.lease_id);
        setText(
          "gl-st-payload",
          isBatch
            ? data.payload_hex + " (Type 7 Send-to-Many · " + data.recipients + " recipients)"
            : data.payload_hex + " (Type 0 SimpleSend)"
        );
        setText("gl-st-fee", data.fee_sats + " sats ($0.00 to sender)");
        setText("gl-st-cost", data.sponsor_cost_sats + " sats");
        setText(
          "gl-st-exp",
          new Date(data.expires_at_unix * 1000).toLocaleTimeString()
        );
        setText("gl-raw-hex", data.unsigned_tx_hex);
        refreshStatus();
      } catch (err) {
        errBox.textContent = err.message;
        errBox.hidden = false;
      }
    });
  }

  // Panel 2: Protected Escrow
  const slider = document.getElementById("es-split-slider");
  if (slider) {
    slider.addEventListener("input", () => {
      const sellerPct = parseInt(slider.value, 10);
      const buyerPct = 100 - sellerPct;
      setText("es-buyer-pct", "Buyer Refund: " + buyerPct + "%");
      setText("es-seller-pct", "Seller Payout: " + sellerPct + "%");
    });
  }

  async function requestEscrowDraft(modeOverride) {
    const errBox = document.getElementById("es-error");
    errBox.hidden = true;

    const topology = document.getElementById("es-topology").value;
    const amountFloat = parseFloat(document.getElementById("es-amount").value);
    const willets = Math.round(amountFloat * 1e8);
    const buyerPk = document.getElementById("es-buyer-pk").value.trim();
    const sellerPk = document.getElementById("es-seller-pk").value.trim();
    const agentPk = document.getElementById("es-agent-pk").value.trim();
    const feeBps = parseInt(document.getElementById("es-fee-bps").value, 10);
    const locktime = parseInt(document.getElementById("es-locktime").value, 10);
    const sellerPct = parseInt(slider.value, 10);

    const mode =
      modeOverride ||
      (sellerPct === 100 ? "release" : sellerPct === 0 ? "dispute_refund" : "split");

    try {
      const resp = await fetch("/api/v1/escrow/draft", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          topology,
          property_id: 3,
          amount: willets,
          buyer_pubkey: buyerPk,
          seller_pubkey: sellerPk,
          agent_pubkey: agentPk,
          fee_bps: feeBps,
          refund_locktime: locktime,
          mode,
          seller_pct: sellerPct,
        }),
      });
      const data = await resp.json();
      if (!resp.ok || data.error) {
        throw new Error(data.error || "Escrow derivation failed");
      }
      setText("es-out-addr", data.escrow_address);
      setText(
        "es-out-quorum",
        data.quorum + " (" + data.redeem_script_bytes + "B BIP-67 redeemScript)"
      );
      setText("es-out-mode", data.settlement_summary);
      setText("es-out-payload", data.payload_type + " · " + data.payload_hex);
      setText("es-out-lock", data.locktime_summary);
      setText(
        "es-out-hex",
        "redeemScript: " +
          data.redeem_script_hex +
          "\n\nunsignedTx: " +
          data.unsigned_tx_hex
      );
    } catch (err) {
      errBox.textContent = err.message;
      errBox.hidden = false;
    }
  }

  const esForm = document.getElementById("escrow-form");
  if (esForm) {
    esForm.addEventListener("submit", (ev) => {
      ev.preventDefault();
      requestEscrowDraft(null);
    });
  }

  const btnTimeout = document.getElementById("btn-timeout-refund");
  if (btnTimeout) {
    btnTimeout.addEventListener("click", () => {
      requestEscrowDraft("timeout_refund");
    });
  }

  const btnRefresh = document.getElementById("btn-refresh-treasury");
  if (btnRefresh) {
    btnRefresh.addEventListener("click", refreshStatus);
  }

  // Panel 4: MetaDEx Quote & Gasless Swap / Cancel
  async function fetchSwapQuote() {
    const errBox = document.getElementById("sw-error");
    errBox.hidden = true;
    const sellProp = parseInt(document.getElementById("sw-sell-prop").value, 10);
    const buyProp = parseInt(document.getElementById("sw-buy-prop").value, 10);
    const sellWillets = Math.round(
      parseFloat(document.getElementById("sw-sell-amt").value || "0") * 1e8
    );
    const buyWillets = Math.round(
      parseFloat(document.getElementById("sw-buy-amt").value || "0") * 1e8
    );

    try {
      const url =
        "/api/v1/dex/quote?sell_property=" +
        sellProp +
        "&buy_property=" +
        buyProp +
        "&sell_amount=" +
        sellWillets +
        "&min_buy_amount=" +
        buyWillets;
      const resp = await fetch(url);
      const q = await resp.json();
      if (!resp.ok || q.error) {
        throw new Error(q.error || "Quote failed");
      }
      setText(
        "sw-out-avail",
        (q.book_available_desired / 1e8).toFixed(4) +
          " (#" +
          q.property_desired +
          (q.live_orderbook ? " · live" : " · empty/offline") +
          ")"
      );
      setText(
        "sw-out-fill",
        (q.estimated_fill_desired / 1e8).toFixed(4) +
          " (" +
          q.matched_orders +
          " orders crossed)"
      );
      setText(
        "sw-out-rest",
        (q.resting_remainder_for_sale / 1e8).toFixed(4) +
          " (#" +
          q.property_for_sale +
          ")"
      );
      setText(
        "sw-out-impact",
        (q.price_impact_bps / 100).toFixed(2) + "% (" + q.price_impact_bps + " bps)"
      );
    } catch (err) {
      errBox.textContent = err.message;
      errBox.hidden = false;
    }
  }

  async function prepareGaslessSwap(cancelPair) {
    const errBox = document.getElementById("sw-error");
    errBox.hidden = true;
    if (!cancelPair) {
      await fetchSwapQuote();
    }

    const sellProp = parseInt(document.getElementById("sw-sell-prop").value, 10);
    const buyProp = parseInt(document.getElementById("sw-buy-prop").value, 10);
    const sellWillets = Math.round(
      parseFloat(document.getElementById("sw-sell-amt").value || "0") * 1e8
    );
    const buyWillets = Math.round(
      parseFloat(document.getElementById("sw-buy-amt").value || "0") * 1e8
    );
    const sender = document.getElementById("sw-sender").value.trim();
    const kindEl = document.getElementById("sw-sender-kind");
    const senderKind = kindEl ? kindEl.value : "p2pkh";
    const utxoParts = document.getElementById("sw-utxo").value.trim().split(":");
    const txid = utxoParts[0] || "";
    const vout = parseInt(utxoParts[1] || "2", 10);
    const sats = parseInt(utxoParts[2] || "1638", 10);

    try {
      const resp = await fetch("/api/v1/sponsor/prepare-swap", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          sender_address: sender,
          sender_txid: txid,
          sender_vout: vout,
          sender_value_sats: sats,
          sender_kind: senderKind,
          property_for_sale: sellProp,
          amount_for_sale: cancelPair ? 0 : sellWillets,
          property_desired: buyProp,
          amount_desired: cancelPair ? 0 : buyWillets,
          cancel_pair: cancelPair,
        }),
      });
      const data = await resp.json();
      if (!resp.ok || data.error) {
        throw new Error(data.error || "Swap sponsorship failed");
      }
      setText(
        "sw-out-lease",
        data.lease_id + " (" + data.sponsor_cost_sats + " sats covered)"
      );
      setText(
        "sw-out-hex",
        (cancelPair ? "Type 27 MetaDexCancelPair" : "Type 25 MetaDexTrade") +
          " payload: " +
          data.payload_hex +
          "\n\nunsignedTx: " +
          data.unsigned_tx_hex
      );
      refreshStatus();
    } catch (err) {
      errBox.textContent = err.message;
      errBox.hidden = false;
    }
  }

  const btnQuote = document.getElementById("btn-quote-swap");
  if (btnQuote) btnQuote.addEventListener("click", fetchSwapQuote);

  const swForm = document.getElementById("swap-form");
  if (swForm) {
    swForm.addEventListener("submit", (ev) => {
      ev.preventDefault();
      prepareGaslessSwap(false);
    });
  }

  const btnCancelPair = document.getElementById("btn-cancel-pair");
  if (btnCancelPair) {
    btnCancelPair.addEventListener("click", () => prepareGaslessSwap(true));
  }

  // Panel 5: Shielded Privacy (Local Hybrid PQ Wallet Daemon)
  function getShieldedConfig() {
    const baseUrl = (document.getElementById("sh-wallet-url").value || "")
      .trim()
      .replace(/\/+$/, "");
    const token = (document.getElementById("sh-wallet-token").value || "").trim();
    if (!baseUrl) throw new Error("Enter your local mastercoin-shielded-wallet URL.");
    if (!token) throw new Error("Enter your 64-char hex Bearer auth token.");
    return { baseUrl, token };
  }

  function parseWilletsExact(rawStr) {
    const s = String(rawStr || "").trim();
    if (!/^\d+(?:\.\d{1,8})?$/.test(s)) {
      throw new Error("Enter a positive decimal amount with up to 8 decimal places.");
    }
    const [whole, frac = ""] = s.split(".");
    const padded = frac.padEnd(8, "0");
    const bi = BigInt(whole) * 100000000n + BigInt(padded);
    if (bi <= 0n) {
      throw new Error("Amount must be greater than 0.");
    }
    if (bi > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new Error("Amount exceeds safe integer limit.");
    }
    return Number(bi);
  }

  async function walletDaemonFetch(path, method, payload) {
    const { baseUrl, token } = getShieldedConfig();
    const opts = {
      method: method || "GET",
      headers: {
        Authorization: "Bearer " + token,
        "Content-Type": "application/json",
      },
    };
    if (payload !== undefined) {
      opts.body = JSON.stringify(payload);
    }
    const resp = await fetch(baseUrl + path, opts);
    const text = await resp.text();
    let data = {};
    try {
      data = text ? JSON.parse(text) : {};
    } catch (_e) {
      if (!resp.ok) {
        throw new Error("Wallet daemon HTTP " + resp.status + ": " + text.slice(0, 120));
      }
      throw new Error("Invalid JSON from wallet daemon");
    }
    if (!resp.ok || data.error) {
      throw new Error(data.error || "Wallet daemon HTTP " + resp.status);
    }
    return data;
  }

  function formatShieldedBalances(balancesObj) {
    const entries = Object.entries(balancesObj || {});
    if (entries.length === 0) return "0.00000000 (empty)";
    return entries
      .map(([aid, willets]) => "#" + aid + ": " + (Number(willets) / 1e8).toFixed(8))
      .join(" · ");
  }

  async function syncShieldedWallet() {
    const errBox = document.getElementById("sh-error");
    errBox.hidden = true;
    try {
      setText("sh-st-status", "Syncing with shielded pool…");
      const addr = await walletDaemonFetch("/wallet/address", "GET");
      const sync = await walletDaemonFetch("/wallet/sync", "POST", {});
      const bal = await walletDaemonFetch("/wallet/balance", "GET");
      setText("sh-st-status", "Connected · +" + (sync.new_notes || 0) + " new notes");
      setText("sh-st-notes", String(bal.owned_note_count || 0));
      setText("sh-st-balances", formatShieldedBalances(bal.balances));
      setText("sh-st-spend", addr.spend_pk.slice(0, 22) + "…");
      setText("sh-st-x25519", addr.x25519_pk.slice(0, 22) + "…");
      setText(
        "sh-out-json",
        "Hybrid PQ Shielded Address (share with senders):\n" +
          JSON.stringify(addr, null, 2)
      );
    } catch (err) {
      setText("sh-st-status", "Connection error");
      errBox.textContent = err.message;
      errBox.hidden = false;
    }
  }

  const btnShSync = document.getElementById("btn-sh-sync");
  if (btnShSync) btnShSync.addEventListener("click", syncShieldedWallet);

  const btnShAudit = document.getElementById("btn-sh-audit");
  if (btnShAudit) {
    btnShAudit.addEventListener("click", async () => {
      const errBox = document.getElementById("sh-error");
      errBox.hidden = true;
      try {
        const ak = await walletDaemonFetch("/wallet/audit-key", "GET");
        setText(
          "sh-out-json",
          "Read-Only Hybrid PQ Auditor View Key (cannot spend funds):\n" +
            JSON.stringify(ak, null, 2)
        );
      } catch (err) {
        errBox.textContent = err.message;
        errBox.hidden = false;
      }
    });
  }

  const shSendForm = document.getElementById("shielded-send-form");
  if (shSendForm) {
    shSendForm.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const errBox = document.getElementById("sh-error");
      errBox.hidden = true;
      try {
        const assetId = parseInt(document.getElementById("sh-asset-id").value, 10);
        const willets = parseWilletsExact(document.getElementById("sh-amount").value);
        const spendPk = document.getElementById("sh-recip-spend").value.trim();
        const x25519Pk = document.getElementById("sh-recip-x25519").value.trim();
        const mlkemEk = document.getElementById("sh-recip-mlkem").value.trim();
        const memo = document.getElementById("sh-memo").value.trim();
        const batched = document.getElementById("sh-batched").checked;

        setText("sh-st-status", "Generating Triptych + Bulletproofs proof locally…");
        const res = await walletDaemonFetch("/wallet/send", "POST", {
          spend_pk: spendPk,
          x25519_pk: x25519Pk,
          mlkem768_ek: mlkemEk,
          asset_id: assetId,
          amount: willets,
          memo,
          batched,
        });
        setText(
          "sh-st-status",
          res.batched ? "Queued in Shuffled Epoch Batch" : "Confirmed in Shielded Pool"
        );
        setText("sh-st-digest", res.tx_digest);
        setText(
          "sh-out-json",
          "Shielded Transfer Receipt:\n" + JSON.stringify(res, null, 2)
        );
      } catch (err) {
        setText("sh-st-status", "Send failed");
        errBox.textContent = err.message;
        errBox.hidden = false;
      }
    });
  }

  refreshStatus();
})();
