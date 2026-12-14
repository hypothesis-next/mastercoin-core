//! Issue #30 Stage E — Live on-chain atomic swap execution engine.
//!
//! Wires together:
//! - Live Bitcoin/Omni Taproot funding + confirmation polling (`BitcoinRpcClient`)
//! - Live Monero stagenet/mainnet lock funding + confirmation polling (`MoneroWalletRpcClient`)
//! - Taproot key-path adaptor claim broadcast + confirmed witness secret extraction
//! - Automatic Monero lock sweeping (`generate_from_keys` -> `refresh` -> `sweep_all`)
//! - BIP-68 CSV Tapscript timeout refund execution
//! - Crash-safe journal persistence and post-crash resume/refund recovery

use std::fmt;
use std::thread;
use std::time::{Duration, Instant};

use mastercoin_wire::hex;
use mastercoin_wire::tx::{OutPoint, Transaction};

use crate::btc_rpc::BitcoinRpcClient;
use crate::dleq::extract_cross_curve_scalar;
use crate::journal::{zeroize_slice, SwapJournal, SwapJournalRecord, SwapPhase};
use crate::monero_leg::{
    combine_monero_spend_keys, encode_monero_standard_address, monero_public_from_secret_le,
    MoneroNetwork, MoneroWalletRpcClient,
};
use crate::secp340::{
    bip340_adaptor_extract, bip340_verify, AffinePoint, Bip340AdaptorPreSig, Scalar,
};
use crate::swap_leg::{SwapError, SwapLeg};
use crate::taproot_leg::{BitcoinTaprootLeg, TaprootLockDescriptor};

/// 32-byte secret buffer that zeroizes itself on [`Drop`].
#[derive(Clone, PartialEq, Eq)]
pub struct ZeroizingSecret(pub [u8; 32]);

impl Drop for ZeroizingSecret {
    fn drop(&mut self) {
        zeroize_slice(&mut self.0);
    }
}

impl fmt::Debug for ZeroizingSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ZeroizingSecret([redacted])")
    }
}

/// On-chain Bitcoin P2TR funding receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BtcFundingInfo {
    pub txid: String,
    pub vout: u32,
    pub amount_sats: u64,
    pub start_height: u64,
}

/// On-chain Monero lock funding receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XmrFundingInfo {
    pub txid: String,
    pub restore_height: u64,
}

/// Result of broadcasting a Taproot key-path claim or CSV refund transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BroadcastTxResult {
    pub txid: String,
    pub raw_tx_hex: String,
}

/// Fund a P2TR Taproot lock address on-chain via `sendtoaddress` and locate its exact `(vout, value_sats)`.
pub fn fund_taproot_lock(
    btc_rpc: &BitcoinRpcClient,
    descriptor: &TaprootLockDescriptor,
    amount_sats: u64,
) -> Result<BtcFundingInfo, SwapError> {
    if amount_sats == 0 {
        return Err(SwapError::InvalidProof("amount_sats must be > 0".to_string()));
    }
    let start_height = btc_rpc.get_block_count()?;
    let txid = btc_rpc.send_to_address(&descriptor.address, amount_sats)?;
    let (vout, actual_sats) =
        btc_rpc.find_vout_for_script_pubkey(&txid, &descriptor.script_pubkey)?;
    if actual_sats < amount_sats {
        return Err(SwapError::InvalidProof(format!(
            "funded output {txid}:{vout} has {actual_sats} sats < expected {amount_sats} sats"
        )));
    }
    Ok(BtcFundingInfo {
        txid,
        vout,
        amount_sats: actual_sats,
        start_height,
    })
}

/// Poll `gettxout` until `(funding_txid, funding_vout)` is unspent, matches `expected_spk`,
/// carries `>= expected_sats`, and has `>= min_confs` confirmations.
pub fn poll_btc_lock_confirmations(
    btc_rpc: &BitcoinRpcClient,
    funding_txid: &str,
    funding_vout: u32,
    expected_spk: &[u8],
    expected_sats: u64,
    min_confs: u64,
    poll_interval: Duration,
    timeout: Duration,
) -> Result<u64, SwapError> {
    let expected_spk_hex = hex::encode(expected_spk);
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(info) = btc_rpc.get_tx_out(funding_txid, funding_vout)? {
            if info.script_pubkey_hex != expected_spk_hex {
                return Err(SwapError::InvalidProof(format!(
                    "UTXO {funding_txid}:{funding_vout} scriptPubKey mismatch: got {}, expected {expected_spk_hex}",
                    info.script_pubkey_hex
                )));
            }
            if info.value_sats < expected_sats {
                return Err(SwapError::InvalidProof(format!(
                    "UTXO {funding_txid}:{funding_vout} underfunded: {} < {expected_sats} sats",
                    info.value_sats
                )));
            }
            if info.confirmations >= min_confs {
                return Ok(info.confirmations);
            }
        }
        if Instant::now() >= deadline {
            return Err(SwapError::InsufficientConfirmations {
                have: 0,
                need: min_confs,
            });
        }
        thread::sleep(poll_interval);
    }
}

/// Fund a Monero lock address on-chain via `monero-wallet-rpc` `transfer`.
pub fn fund_monero_lock(
    xmr_rpc: &MoneroWalletRpcClient,
    lock_address: &str,
    amount_piconero: u64,
) -> Result<XmrFundingInfo, SwapError> {
    if amount_piconero == 0 {
        return Err(SwapError::InvalidProof(
            "amount_piconero must be > 0".to_string(),
        ));
    }
    let height = xmr_rpc.get_height()?;
    // Subtract a small safety margin so `generate_from_keys` never misses the lock block.
    let restore_height = height.saturating_sub(2);
    let txid = xmr_rpc.transfer(lock_address, amount_piconero)?;
    Ok(XmrFundingInfo {
        txid,
        restore_height,
    })
}

/// Poll `monero-wallet-rpc` until an incoming transfer to `lock_address` with `>= expected_piconero`
/// has `>= min_confs` confirmations.
pub fn poll_xmr_lock_confirmations(
    xmr_rpc: &MoneroWalletRpcClient,
    lock_address: &str,
    expected_piconero: u64,
    min_confs: u64,
    poll_interval: Duration,
    timeout: Duration,
) -> Result<(String, u64), SwapError> {
    let deadline = Instant::now() + timeout;
    let mut best_confs = 0u64;
    loop {
        let _ = xmr_rpc.refresh();
        let transfers = xmr_rpc.get_incoming_transfers()?;
        if let Some(m) = transfers
            .into_iter()
            .filter(|t| {
                t.amount_piconero >= expected_piconero
                    && (t.address.is_empty() || t.address == lock_address)
            })
            .max_by_key(|t| t.confirmations)
        {
            best_confs = m.confirmations;
            if m.confirmations >= min_confs {
                return Ok((m.txid, m.confirmations));
            }
        }
        if Instant::now() >= deadline {
            return Err(SwapError::InsufficientConfirmations {
                have: best_confs,
                need: min_confs,
            });
        }
        thread::sleep(poll_interval);
    }
}

/// Complete the Taproot key-path adaptor claim using `adaptor_secret_be` and broadcast it via `sendrawtransaction`.
pub fn broadcast_taproot_claim(
    btc_rpc: &BitcoinRpcClient,
    leg: &BitcoinTaprootLeg,
    adaptor_secret_be: &[u8; 32],
) -> Result<BroadcastTxResult, SwapError> {
    let claim = leg.claim_with_secret(adaptor_secret_be)?;
    let txid = btc_rpc.send_raw_transaction(&claim.txid_or_hex)?;
    Ok(BroadcastTxResult {
        txid,
        raw_tx_hex: claim.txid_or_hex,
    })
}

/// Poll until `claim_txid` has `>= min_confs` confirmations on-chain (passing optional
/// `block_hash` so standard `bitcoind` nodes with `-txindex=0` succeed), fetch its raw bytes,
/// verify its 64-byte BIP-340 Taproot key-path witness signature, extract the adaptor scalar `t`,
/// and verify cross-curve equality against BOTH `expected_t_secp` and `expected_t_ed`.
#[allow(clippy::too_many_arguments)]
pub fn extract_secret_from_confirmed_taproot_tx_in_block(
    btc_rpc: &BitcoinRpcClient,
    claim_txid: &str,
    block_hash: Option<&str>,
    output_xonly: &[u8; 32],
    claim_sighash: &[u8; 32],
    presig: &Bip340AdaptorPreSig,
    expected_t_secp: &[u8; 33],
    expected_t_ed: &[u8; 32],
    min_confs: u64,
    poll_interval: Duration,
    timeout: Duration,
) -> Result<ZeroizingSecret, SwapError> {
    let deadline = Instant::now() + timeout;
    loop {
        match btc_rpc.get_raw_transaction_confirmations_in_block(claim_txid, block_hash) {
            Ok(confs) if confs >= min_confs => break,
            Ok(_) | Err(_) => {
                if Instant::now() >= deadline {
                    return Err(SwapError::InsufficientConfirmations {
                        have: 0,
                        need: min_confs,
                    });
                }
                thread::sleep(poll_interval);
            }
        }
    }

    let raw_hex = btc_rpc.get_raw_transaction_hex_in_block(claim_txid, block_hash)?;
    let raw_bytes = hex::decode(&raw_hex)
        .map_err(|e| SwapError::InvalidProof(format!("invalid claim tx hex: {e}")))?;
    let tx = Transaction::deserialize(&raw_bytes)
        .map_err(|e| SwapError::InvalidProof(format!("invalid claim tx serialization: {e}")))?;

    let sig_vec = tx
        .inputs
        .first()
        .and_then(|inp| inp.witness.first())
        .ok_or_else(|| {
            SwapError::InvalidProof(format!("claim tx {claim_txid} missing Taproot witness"))
        })?;
    if sig_vec.len() != 64 {
        return Err(SwapError::InvalidProof(format!(
            "claim tx {claim_txid} witness item must be 64-byte BIP-340 sig, got {} bytes",
            sig_vec.len()
        )));
    }
    let mut sig64 = [0u8; 64];
    sig64.copy_from_slice(sig_vec);

    if !bip340_verify(output_xonly, claim_sighash, &sig64) {
        return Err(SwapError::InvalidProof(format!(
            "claim tx {claim_txid} witness signature failed BIP-340 verification"
        )));
    }

    let mut t_secp = bip340_adaptor_extract(presig, &sig64).map_err(SwapError::Crypto)?;
    let cross_ok = extract_cross_curve_scalar(t_secp, expected_t_secp, expected_t_ed).is_some();
    let t_be = t_secp.to_be_bytes();
    t_secp.zeroize();
    if !cross_ok {
        let mut bad = t_be;
        zeroize_slice(&mut bad);
        return Err(SwapError::InvalidProof(
            "extracted adaptor secret failed cross-curve secp256k1 <-> Ed25519 verification"
                .to_string(),
        ));
    }

    Ok(ZeroizingSecret(t_be))
}

/// Poll until `claim_txid` has `>= min_confs` confirmations on-chain, fetch its raw bytes,
/// verify its 64-byte BIP-340 Taproot key-path witness signature, extract the adaptor scalar `t`,
/// and verify cross-curve equality against BOTH `expected_t_secp` and `expected_t_ed`.
#[allow(clippy::too_many_arguments)]
pub fn extract_secret_from_confirmed_taproot_tx(
    btc_rpc: &BitcoinRpcClient,
    claim_txid: &str,
    output_xonly: &[u8; 32],
    claim_sighash: &[u8; 32],
    presig: &Bip340AdaptorPreSig,
    expected_t_secp: &[u8; 33],
    expected_t_ed: &[u8; 32],
    min_confs: u64,
    poll_interval: Duration,
    timeout: Duration,
) -> Result<ZeroizingSecret, SwapError> {
    extract_secret_from_confirmed_taproot_tx_in_block(
        btc_rpc,
        claim_txid,
        None,
        output_xonly,
        claim_sighash,
        presig,
        expected_t_secp,
        expected_t_ed,
        min_confs,
        poll_interval,
        timeout,
    )
}

/// Derive the combined Monero spend key `(local_spend_share + t) mod L`, import the lock wallet
/// via `monero-wallet-rpc` `generate_from_keys` (falling back to `open_wallet` if the deterministic
/// wallet file already exists from an earlier interrupted attempt), refresh, optionally wait for
/// unlock (10 confs), and sweep the locked XMR to `claim_dest_address`.
#[allow(clippy::too_many_arguments)]
pub fn sweep_monero_lock_with_secret(
    xmr_rpc: &MoneroWalletRpcClient,
    network: MoneroNetwork,
    lock_spend_pk: &[u8; 32],
    lock_view_pk: &[u8; 32],
    local_spend_share_le: Option<&[u8; 32]>,
    view_sk_le: &[u8; 32],
    restore_height: u64,
    wallet_filename: &str,
    wallet_password: &str,
    claim_dest_address: &str,
    adaptor_secret_be: &[u8; 32],
    wait_for_unlock: bool,
    poll_interval: Duration,
    timeout: Duration,
) -> Result<String, SwapError> {
    let mut combined_sk_le = combine_monero_spend_keys(local_spend_share_le, adaptor_secret_be)?;
    let derived_spend_pk = monero_public_from_secret_le(&combined_sk_le);
    if derived_spend_pk != *lock_spend_pk {
        zeroize_slice(&mut combined_sk_le);
        return Err(SwapError::InvalidProof(
            "derived Monero spend key does not match lock_spend_pk".to_string(),
        ));
    }
    if monero_public_from_secret_le(view_sk_le) != *lock_view_pk {
        zeroize_slice(&mut combined_sk_le);
        return Err(SwapError::InvalidProof(
            "Monero view_sk_le does not match lock_view_pk".to_string(),
        ));
    }

    let lock_addr = encode_monero_standard_address(network, lock_spend_pk, lock_view_pk);
    let mut spend_hex = hex::encode(&combined_sk_le);
    let mut view_hex = hex::encode(view_sk_le);
    zeroize_slice(&mut combined_sk_le);

    let gen_res = xmr_rpc.generate_from_keys(
        wallet_filename,
        &lock_addr,
        &spend_hex,
        &view_hex,
        wallet_password,
        restore_height,
    );
    // Zeroize hex copies of private keys immediately.
    unsafe {
        zeroize_slice(spend_hex.as_bytes_mut());
        zeroize_slice(view_hex.as_bytes_mut());
    }
    match gen_res {
        Ok(()) => {}
        Err(gen_err) => {
            xmr_rpc
                .open_wallet(wallet_filename, wallet_password)
                .map_err(|open_err| {
                    SwapError::Rpc(format!(
                        "generate_from_keys failed ({gen_err}) and open_wallet fallback failed ({open_err})"
                    ))
                })?;
        }
    }
    xmr_rpc.refresh()?;

    if wait_for_unlock {
        let deadline = Instant::now() + timeout;
        loop {
            let _ = xmr_rpc.refresh();
            let (_bal, unlocked) = xmr_rpc.get_balance()?;
            if unlocked > 0 {
                break;
            }
            if Instant::now() >= deadline {
                return Err(SwapError::InsufficientConfirmations { have: 0, need: 10 });
            }
            thread::sleep(poll_interval);
        }
    }

    xmr_rpc.sweep_all(claim_dest_address)
}

/// Execute the BIP-68 CSV Tapscript refund after `descriptor.refund_blocks` confirmations.
///
/// If the funding UTXO is already spent (for example by a counterparty Taproot claim), returns
/// an error so the caller can locate the claim transaction and extract `t` instead.
pub fn execute_csv_refund(
    btc_rpc: &BitcoinRpcClient,
    leg: &BitcoinTaprootLeg,
    wait_for_csv: bool,
    poll_interval: Duration,
    timeout: Duration,
) -> Result<BroadcastTxResult, SwapError> {
    let funding_txid = leg.funding_outpoint.display_txid();
    let funding_vout = leg.funding_outpoint.vout;
    let need_confs = leg.descriptor.refund_blocks as u64;
    let deadline = Instant::now() + timeout;

    loop {
        let Some(utxo) = btc_rpc.get_tx_out(&funding_txid, funding_vout)? else {
            return Err(SwapError::InvalidState(format!(
                "funding UTXO {funding_txid}:{funding_vout} is already spent or unknown; inspect spending tx for adaptor secret"
            )));
        };
        if utxo.confirmations >= need_confs {
            break;
        }
        if !wait_for_csv || Instant::now() >= deadline {
            return Err(SwapError::InsufficientConfirmations {
                have: utxo.confirmations,
                need: need_confs,
            });
        }
        thread::sleep(poll_interval);
    }

    let refund = leg.build_refund()?;
    let txid = btc_rpc.send_raw_transaction(&refund.txid_or_hex)?;
    Ok(BroadcastTxResult {
        txid,
        raw_tx_hex: refund.txid_or_hex,
    })
}

/// Reconstruct a [`BitcoinTaprootLeg`] from a persisted [`SwapJournalRecord`], verifying
/// deterministic Taproot descriptor parity before allowing any claim or refund.
pub fn rebuild_taproot_leg_from_journal(
    rec: &SwapJournalRecord,
) -> Result<BitcoinTaprootLeg, SwapError> {
    let desc = TaprootLockDescriptor::derive(
        rec.btc_network,
        rec.btc_internal_xonly,
        rec.btc_refund_xonly,
        rec.csv_refund_blocks,
    )?;
    if desc.output_xonly != rec.btc_output_xonly || desc.address != rec.btc_p2tr_address {
        return Err(SwapError::InvalidProof(
            "journal Taproot descriptor does not match persisted output_xonly/address".to_string(),
        ));
    }

    let funding_txid = rec
        .btc_funding_txid
        .as_deref()
        .ok_or_else(|| SwapError::InvalidState("journal missing btc_funding_txid".to_string()))?;
    let funding_vout = rec
        .btc_funding_vout
        .ok_or_else(|| SwapError::InvalidState("journal missing btc_funding_vout".to_string()))?;
    let funding_sats = rec.btc_funding_sats.unwrap_or(rec.btc_amount_sats);
    let funding_outpoint = OutPoint::from_display_hex(funding_txid, funding_vout)
        .map_err(|e| SwapError::InvalidState(format!("invalid journal funding_txid: {e}")))?;

    let adaptor_point = parse_secp_compressed(&rec.t_secp)
        .ok_or_else(|| SwapError::InvalidProof("invalid t_secp in journal".to_string()))?;
    let presig = rec.presig.clone().unwrap_or(Bip340AdaptorPreSig {
        r_compressed: [0x02; 33],
        s_hat: [0u8; 32],
        negated_t: false,
    });

    let maker_refund_sk = match rec.secrets.btc_refund_sk_be {
        Some(sk_bytes) => Some(
            Scalar::from_be_bytes_exact(&sk_bytes)
                .ok_or_else(|| SwapError::Crypto("invalid btc_refund_sk in journal".to_string()))?,
        ),
        None => None,
    };

    Ok(BitcoinTaprootLeg {
        descriptor: desc,
        funding_outpoint,
        funding_amount_sats: funding_sats,
        funding_confirmations: 0,
        min_confs: rec.btc_min_confs,
        claim_dest_script_pubkey: rec.btc_claim_dest_spk.clone().unwrap_or_default(),
        refund_dest_script_pubkey: rec.btc_refund_dest_spk.clone().unwrap_or_default(),
        fee_sats: rec.btc_fee_sats,
        adaptor_point,
        adaptor_presig: presig,
        maker_refund_sk,
    })
}

/// Resume a persisted swap after a crash/restart:
/// - If `force_refund` is true (and the BTC funding UTXO is unspent), executes the BIP-68 CSV refund.
/// - If `rec.secrets.adaptor_secret_be` was already durably persisted (for example by `POST /swap/settle`
///   or an earlier interrupted sweep), validates cross-curve parity and proceeds directly to the
///   Monero lock sweep without requiring `bitcoind` `-txindex`.
/// - Otherwise checks `gettxout` first (failing fast in 1 RPC call if the funding UTXO is still
///   unspent), or locates the spending claim tx with its confirming `block_hash`, extracts `t`,
///   persists `SwapPhase::BtcClaimed`, sweeps Monero, and scrubs secrets once terminal.
pub fn resume_swap_from_journal(
    journal: &SwapJournal,
    swap_id: &[u8; 32],
    btc_rpc: &BitcoinRpcClient,
    xmr_rpc: Option<&MoneroWalletRpcClient>,
    force_refund: bool,
    poll_interval: Duration,
    timeout: Duration,
) -> Result<SwapJournalRecord, SwapError> {
    let mut rec = journal.load(swap_id)?;
    if rec.phase.is_terminal() {
        return Ok(rec);
    }

    if force_refund {
        let leg = rebuild_taproot_leg_from_journal(&rec)?;
        let refund_res = execute_csv_refund(btc_rpc, &leg, true, poll_interval, timeout)?;
        rec.btc_refund_txid = Some(refund_res.txid);
        rec.phase = SwapPhase::BtcRefunded;
        rec.secrets.zeroize_all();
        journal.save(&rec)?;
        return Ok(rec);
    }

    // Fast path: if the verified adaptor secret `t` was already persisted prior to an XMR RPC
    // outage or process crash, validate cross-curve parity and resume directly to the XMR sweep.
    let secret = if let Some(persisted_t) = rec.secrets.adaptor_secret_be {
        let mut t_secp = Scalar::from_be_bytes_exact(&persisted_t)
            .ok_or_else(|| SwapError::Crypto("invalid persisted adaptor_secret_be".to_string()))?;
        let cross_ok = extract_cross_curve_scalar(t_secp, &rec.t_secp, &rec.t_ed).is_some();
        t_secp.zeroize();
        if !cross_ok {
            return Err(SwapError::InvalidProof(
                "persisted adaptor_secret_be failed cross-curve secp256k1 <-> Ed25519 verification"
                    .to_string(),
            ));
        }
        ZeroizingSecret(persisted_t)
    } else {
        let _ = rebuild_taproot_leg_from_journal(&rec)?;
        let (claim_txid, claim_bhash) = match &rec.btc_claim_txid {
            Some(txid) => (Some(txid.clone()), None),
            None => {
                let funding_txid = rec.btc_funding_txid.as_deref().unwrap_or_default();
                let funding_vout = rec.btc_funding_vout.unwrap_or(0);
                // Check UTXO set (`include_mempool = true`) first in 1 RPC call so unspent swaps
                // never trigger an unbounded backward block scan down to Genesis block 0!
                if let Some(utxo) = btc_rpc.get_tx_out(funding_txid, funding_vout)? {
                    if rec.btc_funding_height.is_none() && utxo.confirmations > 0 {
                        if let Ok(tip) = btc_rpc.get_block_count() {
                            rec.btc_funding_height =
                                Some(tip.saturating_sub(utxo.confirmations.saturating_sub(1)));
                            let _ = journal.save(&rec);
                        }
                    }
                    return Err(SwapError::InvalidState(
                        "swap funding UTXO is still unspent and force_refund=false".to_string(),
                    ));
                }
                let start_h = rec.btc_funding_height.unwrap_or(0);
                match btc_rpc.find_spending_txid_with_block(funding_txid, funding_vout, start_h)? {
                    Some((txid, bhash)) => (Some(txid), bhash),
                    None => (None, None),
                }
            }
        };

        let Some(claim_txid) = claim_txid else {
            return Err(SwapError::InvalidState(
                "swap funding UTXO is still unspent and force_refund=false".to_string(),
            ));
        };

        let presig = rec
            .presig
            .as_ref()
            .ok_or_else(|| SwapError::InvalidState("journal missing adaptor presig".to_string()))?;
        let extracted = extract_secret_from_confirmed_taproot_tx_in_block(
            btc_rpc,
            &claim_txid,
            claim_bhash.as_deref(),
            &rec.btc_output_xonly,
            &rec.claim_sighash,
            presig,
            &rec.t_secp,
            &rec.t_ed,
            rec.btc_min_confs,
            poll_interval,
            timeout,
        )?;
        rec.btc_claim_txid = Some(claim_txid);
        rec.phase = SwapPhase::BtcClaimed;
        rec.secrets.adaptor_secret_be = Some(extracted.0);
        journal.save(&rec)?;
        extracted
    };

    if let (Some(xmr_rpc), Some(view_sk_le), Some(dest_addr)) = (
        xmr_rpc,
        rec.secrets.xmr_view_sk_le,
        rec.xmr_claim_dest_address.clone(),
    ) {
        let wallet_name = format!("swap-sweep-{}", &hex::encode(&rec.swap_id)[..16]);
        let sweep_txid = sweep_monero_lock_with_secret(
            xmr_rpc,
            rec.xmr_network,
            &rec.xmr_lock_spend_pk,
            &rec.xmr_lock_view_pk,
            rec.secrets.xmr_spend_share_le.as_ref(),
            &view_sk_le,
            rec.xmr_restore_height.unwrap_or(0),
            &wallet_name,
            "",
            &dest_addr,
            &secret.0,
            true,
            poll_interval,
            timeout,
        )?;
        rec.xmr_sweep_txid = Some(sweep_txid);
        rec.phase = SwapPhase::XmrSwept;
        rec.secrets.zeroize_all();
        journal.save(&rec)?;
    }
    Ok(rec)
}

fn parse_secp_compressed(bytes: &[u8; 33]) -> Option<AffinePoint> {
    let rx: [u8; 32] = bytes[1..33].try_into().ok()?;
    let pt = AffinePoint::lift_x(&rx)?;
    match bytes[0] {
        0x02 => Some(pt),
        0x03 => Some(pt.neg()),
        _ => None,
    }
}
