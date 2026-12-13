(function () {
  "use strict";

  const tabs = [
    { btn: "tab-btn-gasless", panel: "panel-gasless" },
    { btn: "tab-btn-escrow", panel: "panel-escrow" },
    { btn: "tab-btn-treasury", panel: "panel-treasury" },
    { btn: "tab-btn-swap", panel: "panel-swap" },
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
    } catch (_e) {
      dot.classList.add("offline");
      setText("relay-status-text", "Offline preview mode");
    }
  }

  // Panel 1: Gasless Prepare
  const glForm = document.getElementById("gasless-form");
  if (glForm) {
    glForm.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const errBox = document.getElementById("gl-error");
      errBox.hidden = true;

      const propId = parseInt(document.getElementById("gl-property").value, 10);
      const amountFloat = parseFloat(document.getElementById("gl-amount").value);
      const willets = Math.round(amountFloat * 1e8);
      const recipient = document.getElementById("gl-recipient").value.trim();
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
        const resp = await fetch("/api/v1/sponsor/prepare", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            sender_address: sender,
            sender_txid: txid,
            sender_vout: vout,
            sender_value_sats: sats,
            sender_kind: kind,
            property_id: propId,
            amount: willets,
            recipient_address: recipient,
          }),
        });
        const data = await resp.json();
        if (!resp.ok || data.error) {
          throw new Error(data.error || "Failed to lease sponsor UTXO");
        }
        setText("gl-st-state", "Sponsor UTXO Leased — Ready for vin[0] signature");
        setText("gl-st-lease", data.lease_id);
        setText("gl-st-payload", data.payload_hex + " (Type 0 SimpleSend)");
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

  refreshStatus();
})();
