//! Pair-agnostic [`SwapLeg`] adapter for **Mastercoin Shielded Pool Assets** (`ShieldedPoolLeg`)
//! — including **Shielded Bitcoin** ([`BTC_ASSET_ID`] `= 0`), **Shielded MSC** (`1`),
//! **Shielded USDT** (`31`), and any **Shielded Smart Property** (`#N`) — plus non-custodial
//! 2-party in-pool **Shielded ↔ Shielded** atomic DEX swap execution.
//!
//! ### Privacy & Trust Properties
//! - **Zero plaintext asset or amount leakage:** Lock, claim, and refund transactions on
//!   `ShieldedPoolServer` use M2 Triptych $O(\log N)$ decoy rings, 64-bit Bulletproofs, 1-of-K
//!   Blinded Asset Surjection Proofs, and Hybrid-PQ (`ML-KEM-768 + X25519`) `msc1...` primary
//!   addresses or Monero-style PQ `msc1...` subaddresses. Even pool operators cannot see whether
//!   a swap moves Shielded BTC (`0`), Shielded MSC (`1`), or Shielded USDT (`31`), nor the amount.
//! - **Zero-trust Taker verification:** Before locking Monero (`XMR`) or any counterparty leg,
//!   Taker fetches `GET /v2/swap/<swap_id>` from `ShieldedPoolServer`, independently verifies
//!   every Triptych, Bulletproof, Surjection, and [`AdaptorBalancePreSig`] proof, and decrypts
//!   their own Hybrid-PQ `msc1...` output envelope to verify that the Pedersen commitment commits
//!   to the exact agreed `(asset_id, amount)`.
//! - **Anti-front-running & disjoint timelocks:** `POST /v2/swap/lock` atomically reserves Maker's
//!   input nullifiers in the pool's durable WAL. Claim (`epoch < refund_epoch`) and timeout refund
//!   (`epoch >= refund_epoch`) occupy strictly disjoint epoch windows.
//! - **Pair-agnostic composability:** Works as Leg A against [`crate::monero_leg::MoneroAdapterLeg`]
//!   (`sBTC / sMSC / sUSDT <-> XMR`), [`crate::taproot_leg::BitcoinTaprootLeg`],
//!   [`crate::omni_leg::OmniPropertyLeg`], or [`crate::utxo_leg::UtxoTaprootLeg`] (`LTC`), AND as
//!   Leg B in submarine-style `L1 BTC / L1 Omni / LTC <-> Shielded` swaps!

use std::sync::{Arc, Mutex};

use mastercoin_shielded::l1_bridge::BTC_ASSET_ID;
use mastercoin_shielded::secp256k1::{
    zeroize_u64s, AffinePoint as ShieldedPoint, Scalar as ShieldedScalar,
};
use mastercoin_shielded::shielded::SchnorrProof;
use mastercoin_shielded::swap_lock::{
    assemble_2party_atomic_dex_m2, complete_adaptor_balance_sig, dex_party_round1_prepare,
    dex_party_round2_sign, extract_adaptor_balance_secret, verify_shielded_adaptor_lock,
    AdaptorBalancePreSig, ShieldedAdaptorLockM2,
};
use mastercoin_shielded::wallet_daemon::{http_request_via, ShieldedRecipient, ShieldedWallet};
use mastercoin_wire::hex;

use crate::dleq::extract_cross_curve_scalar;
use crate::secp340::Scalar as Secp340Scalar;
use crate::swap_leg::{ClaimArtifact, LockReceipt, RefundArtifact, SwapError, SwapLeg};

/// Canonical ticker symbol for a shielded pool `asset_id`.
pub fn shielded_asset_symbol(asset_id: u32) -> &'static str {
    match asset_id {
        BTC_ASSET_ID => "sBTC",
        1 => "sMSC",
        2 => "sTOMNI",
        31 => "sUSDT",
        _ => "sASSET",
    }
}

/// Pair-agnostic [`SwapLeg`] implementation for any confidential asset inside `mastercoin-shielded`
/// (`0` = Shielded BTC, `1` = Shielded MSC, `31` = Shielded USDT, `#N` = Shielded Smart Property).
#[derive(Clone)]
pub struct ShieldedPoolLeg {
    pub pool_addr: String,
    pub expected_pool_id: [u8; 32],
    pub socks5_proxy: Option<String>,
    pub swap_id: [u8; 32],
    pub asset_id: u32,
    pub expected_amount: u64,
    pub t_secp: [u8; 33],
    /// Optional Ed25519 adaptor point `T_ed = t * G_ed`; when set (e.g. `Shielded <-> XMR`),
    /// secret extraction additionally enforces cross-curve equality `t * G_ed == T_ed`.
    pub expected_t_ed: Option<[u8; 32]>,
    pub taker_msc1_address: String,
    /// Taker wallet handle REQUIRED during `verify_lock` to zero-trust decrypt and verify the
    /// locked Hybrid-PQ output commitment `(asset_id, expected_amount)` and auto-sync after claim.
    pub taker_wallet: Option<Arc<Mutex<ShieldedWallet>>>,
    /// Optional Maker wallet handle auto-synced after `build_refund`.
    pub maker_wallet: Option<Arc<Mutex<ShieldedWallet>>>,
}

impl std::fmt::Debug for ShieldedPoolLeg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShieldedPoolLeg")
            .field("pool_addr", &self.pool_addr)
            .field("expected_pool_id", &hex::encode(&self.expected_pool_id))
            .field("swap_id", &hex::encode(&self.swap_id))
            .field("asset_id", &self.asset_id)
            .field("expected_amount", &self.expected_amount)
            .field("taker_msc1_address", &self.taker_msc1_address)
            .finish()
    }
}

/// Parsed snapshot returned by `GET /v2/swap/<swap_id_hex>` on `ShieldedPoolServer`.
#[derive(Clone, Debug)]
pub struct PoolSwapSnapshot {
    pub status: String,
    pub current_epoch: u32,
    pub refund_epoch: u32,
    pub t_secp: [u8; 33],
    pub presig: AdaptorBalancePreSig,
    pub claim_digest: [u8; 32],
    pub claim_balance_pt: ShieldedPoint,
    pub lock: ShieldedAdaptorLockM2,
    pub completed_sig: Option<SchnorrProof>,
}

impl ShieldedPoolLeg {
    /// Query `pool_id` from a caller-trusted `ShieldedPoolServer` endpoint (`/v2/status`).
    pub fn fetch_trusted_pool_id(
        trusted_pool_addr: &str,
        socks5_proxy: Option<&str>,
    ) -> Result<[u8; 32], SwapError> {
        let status_body = http_request_via(
            trusted_pool_addr,
            socks5_proxy,
            "GET",
            "/v2/status",
            None,
            None,
        )
        .map_err(SwapError::Rpc)?;
        parse_hex_32(&status_body, "pool_id")
    }

    /// Fetch and cryptographically parse `GET /v2/swap/<swap_id>` from `ShieldedPoolServer`.
    pub fn fetch_pool_swap_snapshot(&self) -> Result<PoolSwapSnapshot, SwapError> {
        let path = format!("/v2/swap/{}", hex::encode(&self.swap_id));
        let body = http_request_via(
            &self.pool_addr,
            self.socks5_proxy.as_deref(),
            "GET",
            &path,
            None,
            None,
        )
        .map_err(SwapError::Rpc)?;
        if body.contains(r#""error""#) {
            return Err(SwapError::Rpc(format!("pool /v2/swap error: {body}")));
        }

        let status = extract_json_str(&body, "status")
            .ok_or_else(|| SwapError::Rpc("missing status in /v2/swap".into()))?;
        let current_epoch = extract_json_u64(&body, "current_epoch")
            .ok_or_else(|| SwapError::Rpc("missing current_epoch".into()))?
            as u32;
        let refund_epoch = extract_json_u64(&body, "refund_epoch")
            .ok_or_else(|| SwapError::Rpc("missing refund_epoch".into()))?
            as u32;
        let t_secp = parse_hex_33(&body, "t_secp")?;
        let r_nonce = parse_hex_33(&body, "r_nonce")?;
        let r_total = parse_hex_33(&body, "r_total")?;
        let s_hat_bytes = parse_hex_32(&body, "s_hat")?;
        let s_hat = ShieldedScalar::from_be_bytes_exact(&s_hat_bytes)
            .ok_or_else(|| SwapError::Crypto("s_hat >= N".into()))?;
        let claim_digest = parse_hex_32(&body, "claim_digest")?;
        let bal_bytes = parse_hex_33(&body, "claim_balance_pt")?;
        let claim_balance_pt = ShieldedPoint::from_bytes(&bal_bytes)
            .map_err(|e| SwapError::Crypto(format!("claim_balance_pt: {e}")))?;

        let lock_hex = extract_json_str(&body, "lock_hex")
            .ok_or_else(|| SwapError::Rpc("missing lock_hex".into()))?;
        let lock_bytes =
            hex::decode(&lock_hex).map_err(|e| SwapError::InvalidProof(e.to_string()))?;
        let lock =
            ShieldedAdaptorLockM2::deserialize(&lock_bytes).map_err(SwapError::InvalidProof)?;

        let completed_sig = if status == "claimed" {
            let comp_r = parse_hex_33(&body, "completed_r_point")?;
            let comp_s_bytes = parse_hex_32(&body, "completed_s")?;
            let comp_s = ShieldedScalar::from_be_bytes_exact(&comp_s_bytes)
                .ok_or_else(|| SwapError::Crypto("completed_s >= N".into()))?;
            Some(SchnorrProof {
                r_point: comp_r,
                s: comp_s,
            })
        } else {
            None
        };

        Ok(PoolSwapSnapshot {
            status,
            current_epoch,
            refund_epoch,
            t_secp,
            presig: AdaptorBalancePreSig {
                r_nonce,
                r_total,
                s_hat,
            },
            claim_digest,
            claim_balance_pt,
            lock,
            completed_sig,
        })
    }

    fn fetch_pool_ring_context(
        &self,
    ) -> Result<([u8; 32], Vec<u32>, usize, Vec<(ShieldedPoint, ShieldedPoint)>), SwapError> {
        let status_body = http_request_via(
            &self.pool_addr,
            self.socks5_proxy.as_deref(),
            "GET",
            "/v2/status",
            None,
            None,
        )
        .map_err(SwapError::Rpc)?;
        let pool_id = parse_hex_32(&status_body, "pool_id")?;
        if pool_id != self.expected_pool_id {
            return Err(SwapError::InvalidProof(format!(
                "shielded pool_id mismatch: server reported {}, expected {}",
                hex::encode(&pool_id),
                hex::encode(&self.expected_pool_id)
            )));
        }
        let decoy_ring_size = extract_json_u64(&status_body, "decoy_ring_size")
            .ok_or_else(|| SwapError::Rpc("missing decoy_ring_size".into()))?
            as usize;
        let allowed_assets = extract_json_u32_array(&status_body, "allowed_assets");

        let notes_body = http_request_via(
            &self.pool_addr,
            self.socks5_proxy.as_deref(),
            "GET",
            "/v2/notes",
            None,
            None,
        )
        .map_err(SwapError::Rpc)?;
        let ring_pts = parse_pool_ring_points(&notes_body)?;
        Ok((pool_id, allowed_assets, decoy_ring_size, ring_pts))
    }
}

impl SwapLeg for ShieldedPoolLeg {
    fn leg_id(&self) -> &'static str {
        "shielded-pool-adaptor-m2"
    }

    fn asset_symbol(&self) -> &'static str {
        shielded_asset_symbol(self.asset_id)
    }

    fn min_confirmations(&self) -> u64 {
        1
    }

    fn lock_address(&self) -> Result<String, SwapError> {
        // Validate unified `msc1...` primary or subaddress format
        ShieldedRecipient::decode_unified(&self.taker_msc1_address)
            .map_err(SwapError::InvalidProof)?;
        Ok(self.taker_msc1_address.clone())
    }

    fn verify_lock(&self, expected_amount: u64) -> Result<LockReceipt, SwapError> {
        // Fail closed if `taker_wallet` is absent: M2 outputs blind both `asset_id` and `amount`,
        // so only Taker's Hybrid-PQ view key can verify the locked output value!
        let Some(ref w_arc) = self.taker_wallet else {
            return Err(SwapError::InvalidState(
                "ShieldedPoolLeg::verify_lock requires taker_wallet to decrypt and verify blinded asset_id and amount"
                    .into(),
            ));
        };

        let snap = self.fetch_pool_swap_snapshot()?;
        if snap.status != "locked" {
            return Err(SwapError::InvalidState(format!(
                "expected shielded swap status 'locked', got '{}'",
                snap.status
            )));
        }
        if snap.current_epoch >= snap.refund_epoch {
            return Err(SwapError::InvalidState(format!(
                "shielded swap lock expired at epoch {} (current={})",
                snap.refund_epoch, snap.current_epoch
            )));
        }
        if snap.t_secp != self.t_secp || snap.lock.t_secp != self.t_secp {
            return Err(SwapError::InvalidProof(
                "shielded swap lock t_secp does not match expected adaptor point".into(),
            ));
        }
        if snap.lock.swap_id != self.swap_id {
            return Err(SwapError::InvalidProof(
                "shielded swap lock swap_id mismatch".into(),
            ));
        }

        // Independently re-verify every ZK proof (Triptych + 64-bit Bulletproofs + 1-of-K
        // Blinded Asset Surjection + AdaptorBalancePreSig) against pinned `expected_pool_id`!
        let (pool_id, allowed_assets, decoy_ring_size, ring_pts) = self.fetch_pool_ring_context()?;
        verify_shielded_adaptor_lock(
            &ring_pts,
            &pool_id,
            &allowed_assets,
            decoy_ring_size,
            &snap.lock,
        )
        .map_err(SwapError::InvalidProof)?;

        // Zero-trust Hybrid-PQ output decryption & Pedersen commitment check by Taker wallet!
        {
            let mut w = w_arc.lock().unwrap_or_else(|e| e.into_inner());
            if w.pool_addr != self.pool_addr {
                return Err(SwapError::InvalidState(format!(
                    "taker wallet pool_addr '{}' does not match leg pool_addr '{}'",
                    w.pool_addr, self.pool_addr
                )));
            }
            if !w.verify_locked_swap_output(&snap.lock, self.asset_id, expected_amount) {
                return Err(SwapError::InvalidProof(format!(
                    "locked shielded swap output does not decrypt to asset_id={} amount={}",
                    self.asset_id, expected_amount
                )));
            }
        }

        Ok(LockReceipt {
            txid: hex::encode(&self.swap_id),
            amount_atomic: expected_amount,
            confirmations: 1,
            lock_address: self.taker_msc1_address.clone(),
        })
    }

    fn claim_with_secret(&self, secret: &[u8; 32]) -> Result<ClaimArtifact, SwapError> {
        let snap = self.fetch_pool_swap_snapshot()?;
        if snap.status != "locked" {
            return Err(SwapError::InvalidState(format!(
                "cannot claim shielded swap in status '{}'",
                snap.status
            )));
        }
        let completed =
            complete_adaptor_balance_sig(&snap.presig, secret, &self.t_secp)
                .map_err(SwapError::Crypto)?;
        let req_body = format!(
            r#"{{"swap_id":"{}","r_point":"{}","s":"{}"}}"#,
            hex::encode(&self.swap_id),
            hex::encode(&completed.r_point),
            hex::encode(&completed.s.to_be_bytes())
        );
        let resp = http_request_via(
            &self.pool_addr,
            self.socks5_proxy.as_deref(),
            "POST",
            "/v2/swap/claim",
            None,
            Some(&req_body),
        )
        .map_err(SwapError::Rpc)?;
        if !resp.contains(r#""ok":true"#) {
            return Err(SwapError::Rpc(format!("pool rejected swap claim: {resp}")));
        }

        if let Some(ref w_arc) = self.taker_wallet {
            let mut w = w_arc.lock().unwrap_or_else(|e| e.into_inner());
            let _ = w.sync_from_pool();
        }

        let artifact_str = format!(
            "{}:{}:{}",
            hex::encode(&self.swap_id),
            hex::encode(&completed.r_point),
            hex::encode(&completed.s.to_be_bytes())
        );
        Ok(ClaimArtifact {
            txid_or_hex: artifact_str,
            revealed_secret: None,
        })
    }

    fn extract_secret_from_claim(&self, _claim: &ClaimArtifact) -> Result<[u8; 32], SwapError> {
        // Always fetch the authoritative settled signature from `ShieldedPoolServer`
        let snap = self.fetch_pool_swap_snapshot()?;
        let completed = snap.completed_sig.ok_or_else(|| {
            SwapError::InvalidState("shielded swap is not yet claimed on pool".into())
        })?;
        let secret_box = extract_adaptor_balance_secret(
            &snap.presig,
            &completed,
            snap.claim_balance_pt,
            &snap.claim_digest,
            &self.t_secp,
        )
        .map_err(SwapError::Crypto)?;
        let out = *secret_box.as_bytes();

        // If paired against Monero (`expected_t_ed`), enforce cross-curve secp256k1 <-> Ed25519 equality!
        if let Some(ref t_ed) = self.expected_t_ed {
            let mut s340 = Secp340Scalar::from_be_bytes_exact(&out)
                .ok_or_else(|| SwapError::Crypto("extracted scalar >= N".into()))?;
            let ok = extract_cross_curve_scalar(s340, &self.t_secp, t_ed).is_some();
            s340.zeroize();
            if !ok {
                return Err(SwapError::InvalidProof(
                    "extracted shielded adaptor secret failed cross-curve Ed25519 verification"
                        .into(),
                ));
            }
        }
        Ok(out)
    }

    fn build_refund(&self) -> Result<RefundArtifact, SwapError> {
        let req_body = format!(r#"{{"swap_id":"{}"}}"#, hex::encode(&self.swap_id));
        let resp = http_request_via(
            &self.pool_addr,
            self.socks5_proxy.as_deref(),
            "POST",
            "/v2/swap/refund",
            None,
            Some(&req_body),
        )
        .map_err(SwapError::Rpc)?;
        let digest = extract_json_str(&resp, "refund_tx_digest")
            .ok_or_else(|| SwapError::Rpc(format!("pool rejected swap refund: {resp}")))?;
        if let Some(ref w_arc) = self.maker_wallet {
            let mut w = w_arc.lock().unwrap_or_else(|e| e.into_inner());
            let _ = w.sync_from_pool();
        }
        Ok(RefundArtifact {
            txid_or_hex: digest,
        })
    }
}

/// Execute a non-custodial 2-party in-pool **Shielded ↔ Shielded** atomic multi-asset DEX swap
/// (e.g. **Shielded Bitcoin `0` ↔ Shielded MSC `1`** or **Shielded BTC `0` ↔ Shielded USDT `31`**)
/// between `maker_wallet` and `taker_wallet`, settling in a single blinded M2 transfer where
/// neither wallet ever reveals `note_sk`, input blindings, or `dr_i` to the counterparty.
pub fn execute_2party_shielded_dex_swap(
    maker_wallet: &mut ShieldedWallet,
    maker_receive_recipient: &ShieldedRecipient,
    maker_send_asset_id: u32,
    maker_send_amount: u64,
    taker_wallet: &mut ShieldedWallet,
    taker_receive_recipient: &ShieldedRecipient,
    taker_send_asset_id: u32,
    taker_send_amount: u64,
    batched: bool,
) -> Result<[u8; 32], SwapError> {
    let scrub_witness_and_specs =
        |wit: &mut mastercoin_shielded::shielded_m2::DecoyInputWitnessM2,
         specs: &mut [mastercoin_shielded::shielded_m2::BlindedOutputSpecM2]| {
            zeroize_u64s(&mut wit.blinding.0);
            zeroize_u64s(&mut wit.note_sk.0);
            for sp in specs.iter_mut() {
                if let Some(ra) = sp.r_a.as_mut() {
                    zeroize_u64s(&mut ra.0);
                }
                if let Some(rv) = sp.r_v.as_mut() {
                    zeroize_u64s(&mut rv.0);
                }
            }
        };

    // 1. Maker syncs the authoritative pool snapshot & selects input + encrypted Taker outputs;
    //    Taker prepares on that exact snapshot so concurrent pool arrivals never skew ring indices!
    let (
        pool_id,
        allowed_assets,
        decoy_ring_size,
        ring_pts,
        maker_note_pos,
        maker_first_nf,
        mut maker_wit,
        mut maker_outs,
    ) = maker_wallet
        .prepare_dex_swap_inputs_and_outputs(
            taker_receive_recipient,
            maker_send_asset_id,
            maker_send_amount,
            b"dex:maker->taker",
        )
        .map_err(SwapError::Crypto)?;

    let (taker_note_pos, taker_nf, mut taker_wit, mut taker_outs) = match taker_wallet
        .prepare_dex_swap_on_snapshot(
            pool_id,
            &allowed_assets,
            decoy_ring_size,
            &ring_pts,
            maker_receive_recipient,
            taker_send_asset_id,
            taker_send_amount,
            b"dex:taker->maker",
        ) {
        Ok(t) => t,
        Err(e) => {
            scrub_witness_and_specs(&mut maker_wit, &mut maker_outs);
            return Err(SwapError::Crypto(e));
        }
    };

    if maker_first_nf == taker_nf {
        scrub_witness_and_specs(&mut maker_wit, &mut maker_outs);
        scrub_witness_and_specs(&mut taker_wit, &mut taker_outs);
        return Err(SwapError::InvalidProof(
            "maker and taker selected identical input nullifier".into(),
        ));
    }

    // 2. Round 1 (independent local blinding + Bulletproofs + 1-of-K Asset Surjection + Schnorr PoK + 2-nonce MuSig2):
    let r1_maker = dex_party_round1_prepare(
        &ring_pts,
        pool_id,
        &allowed_assets,
        &maker_wit,
        &maker_outs,
        &maker_first_nf,
        0,
    );
    scrub_witness_and_specs(&mut maker_wit, &mut maker_outs);
    let (maker_half, maker_sec) = match r1_maker {
        Ok(pair) => pair,
        Err(e) => {
            scrub_witness_and_specs(&mut taker_wit, &mut taker_outs);
            return Err(SwapError::Crypto(e));
        }
    };

    let r1_taker = dex_party_round1_prepare(
        &ring_pts,
        pool_id,
        &allowed_assets,
        &taker_wit,
        &taker_outs,
        &maker_first_nf,
        maker_half.outputs.len(),
    );
    scrub_witness_and_specs(&mut taker_wit, &mut taker_outs);
    let (taker_half, taker_sec) = r1_taker.map_err(SwapError::Crypto)?;

    // 3. Each wallet independently decrypts and verifies its incoming note inside the counterparty's
    //    public half BEFORE producing a Round-2 signature share!
    let maker_payout_verified = maker_wallet
        .verify_dex_counterparty_payout(&taker_half, taker_send_asset_id, taker_send_amount)
        .map_err(SwapError::InvalidProof)?;
    let taker_payout_verified = taker_wallet
        .verify_dex_counterparty_payout(&maker_half, maker_send_asset_id, maker_send_amount)
        .map_err(SwapError::InvalidProof)?;

    // 4. Round 2 (full public-half ZK + excess verification, Triptych spend proofs, and MuSig2 shares):
    let maker_sig = dex_party_round2_sign(
        &ring_pts,
        pool_id,
        &allowed_assets,
        &maker_half,
        &taker_half,
        0,
        &maker_payout_verified,
        maker_sec,
    )
    .map_err(SwapError::Crypto)?;
    let taker_sig = dex_party_round2_sign(
        &ring_pts,
        pool_id,
        &allowed_assets,
        &maker_half,
        &taker_half,
        1,
        &taker_payout_verified,
        taker_sec,
    )
    .map_err(SwapError::Crypto)?;

    // 5. Public assembly & full M2 self-verification before broadcast:
    let tx = assemble_2party_atomic_dex_m2(
        &ring_pts,
        pool_id,
        &allowed_assets,
        &maker_half,
        &taker_half,
        maker_sig,
        taker_sig,
    )
    .map_err(SwapError::Crypto)?;

    let tx_hex = hex::encode(&tx.serialize());
    let submit_path = if batched {
        "/v2/epoch/submit"
    } else {
        "/v2/transfer"
    };
    let req_body = format!(r#"{{"tx_hex":"{tx_hex}"}}"#);
    let resp = http_request_via(
        &maker_wallet.pool_addr,
        maker_wallet.socks5_proxy.as_deref(),
        "POST",
        submit_path,
        None,
        Some(&req_body),
    )
    .map_err(SwapError::Rpc)?;
    let digest_hex = extract_json_str(&resp, "tx_digest")
        .ok_or_else(|| SwapError::Rpc(format!("pool rejected 2-party DEX swap: {resp}")))?;
    let digest_v =
        hex::decode(&digest_hex).map_err(|e| SwapError::Rpc(format!("tx_digest hex: {e}")))?;
    if digest_v.len() != 32 {
        return Err(SwapError::Rpc("tx_digest not 32 bytes".into()));
    }

    maker_wallet.mark_note_spent(maker_note_pos);
    taker_wallet.mark_note_spent(taker_note_pos);
    if !batched {
        let _ = maker_wallet.sync_from_pool();
        let _ = taker_wallet.sync_from_pool();
    }
    Ok(digest_v.try_into().unwrap())
}

// ---------------------------------------------------------------------------
// Minimal JSON / Pool Notes Parsers (zero external dependencies)
// ---------------------------------------------------------------------------

fn extract_json_str(json: &str, key: &str) -> Option<String> {
    let needle = format!(r#""{key}""#);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let after_colon = rest.trim_start().strip_prefix(':')?;
    let after = after_colon.trim_start();
    if !after.starts_with('"') {
        return None;
    }
    let inner = &after[1..];
    let end = inner.find('"')?;
    Some(inner[..end].to_string())
}

fn extract_json_u64(json: &str, key: &str) -> Option<u64> {
    let needle = format!(r#""{key}""#);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let after_colon = rest.trim_start().strip_prefix(':')?;
    let after = after_colon.trim_start();
    let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse::<u64>().ok()
}

fn extract_json_u32_array(json: &str, key: &str) -> Vec<u32> {
    let needle = format!(r#""{key}""#);
    let Some(idx) = json.find(&needle) else {
        return Vec::new();
    };
    let rest = &json[idx + needle.len()..];
    let Some(open) = rest.find('[') else {
        return Vec::new();
    };
    let after = &rest[open + 1..];
    let Some(close) = after.find(']') else {
        return Vec::new();
    };
    after[..close]
        .split(',')
        .filter_map(|t| t.trim().parse::<u32>().ok())
        .collect()
}

fn parse_hex_32(json: &str, key: &str) -> Result<[u8; 32], SwapError> {
    let s = extract_json_str(json, key)
        .ok_or_else(|| SwapError::Rpc(format!("missing JSON field '{key}'")))?;
    let v = hex::decode(&s).map_err(|e| SwapError::Rpc(format!("invalid hex '{key}': {e}")))?;
    if v.len() != 32 {
        return Err(SwapError::Rpc(format!("'{key}' must be 32 bytes")));
    }
    Ok(v.try_into().unwrap())
}

fn parse_hex_33(json: &str, key: &str) -> Result<[u8; 33], SwapError> {
    let s = extract_json_str(json, key)
        .ok_or_else(|| SwapError::Rpc(format!("missing JSON field '{key}'")))?;
    let v = hex::decode(&s).map_err(|e| SwapError::Rpc(format!("invalid hex '{key}': {e}")))?;
    if v.len() != 33 {
        return Err(SwapError::Rpc(format!("'{key}' must be 33 bytes")));
    }
    Ok(v.try_into().unwrap())
}

fn parse_pool_ring_points(json: &str) -> Result<Vec<(ShieldedPoint, ShieldedPoint)>, SwapError> {
    let mut out = Vec::new();
    let mut cursor = json;
    while let Some(c_pos) = cursor.find(r#""commitment":""#) {
        let after_c = &cursor[c_pos + 14..];
        let Some(c_end) = after_c.find('"') else {
            break;
        };
        let c_hex = &after_c[..c_end];
        let rest = &after_c[c_end + 1..];
        let Some(p_pos) = rest.find(r#""note_pk":""#) else {
            break;
        };
        let after_p = &rest[p_pos + 11..];
        let Some(p_end) = after_p.find('"') else {
            break;
        };
        let p_hex = &after_p[..p_end];

        let c_bytes = hex::decode(c_hex).map_err(|e| SwapError::Rpc(e.to_string()))?;
        let p_bytes = hex::decode(p_hex).map_err(|e| SwapError::Rpc(e.to_string()))?;
        if c_bytes.len() != 33 || p_bytes.len() != 33 {
            return Err(SwapError::Rpc("pool note point not 33 bytes".into()));
        }
        let c_arr: [u8; 33] = c_bytes.try_into().unwrap();
        let p_arr: [u8; 33] = p_bytes.try_into().unwrap();
        let c_pt = ShieldedPoint::from_bytes(&c_arr)
            .map_err(|e| SwapError::InvalidProof(e.to_string()))?;
        let p_pt = ShieldedPoint::from_bytes(&p_arr)
            .map_err(|e| SwapError::InvalidProof(e.to_string()))?;
        out.push((c_pt, p_pt));
        cursor = &after_p[p_end + 1..];
    }
    Ok(out)
}
