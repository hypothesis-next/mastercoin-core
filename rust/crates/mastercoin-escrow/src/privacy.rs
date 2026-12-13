//! Privacy-by-default escrow and off-chain commerce primitives for Mastercoin.
//!
//! Zero external dependencies (`std` + workspace crates only). Provides:
//! - **Non-interactive per-trade ephemeral key derivation** (`P' = P + t*G`, `d' = d + t mod n`)
//!   so buyer, seller, and escrow agent NEVER reuse static L1 public keys across trades,
//!   eliminating on-chain merchant/customer graph clustering even when using L1 2-of-3 P2SH escrow.
//! - **Authenticated ECDH off-chain commerce memo encryption** (`PrivateCommerceEnvelope`,
//!   Encrypt-then-MAC using domain-separated secp256k1 ECDH + HMAC-SHA256 CTR + constant-time MAC)
//!   so invoice line items, shipping notes, and dispute evidence stay encrypted off-chain.
//! - **Salted private receipt commitments** so trade amounts and outcomes remain blinded unless
//!   selectively revealed to an auditor or marketplace.

use mastercoin_tx::crypto::{
    tagged_hash, tweak_compressed_pubkey_add, validate_compressed_pubkey, SecretKey,
};
use mastercoin_wire::address::Network;
use mastercoin_wire::hash::hmac_sha256;
use mastercoin_wire::hex;

use crate::multisig::{EscrowScript, EscrowTopology};
use crate::reputation::ReceiptOutcome;

/// Maximum plaintext byte length accepted for encrypted off-chain commerce memos/invoices.
pub const MAX_COMMERCE_MEMO_BYTES: usize = 4096;

const COMMERCE_ENVELOPE_MAGIC: &[u8; 4] = b"MCE1";
const COMMERCE_ENVELOPE_VERSION: u8 = 1;

/// Participant role tag bound into per-trade ephemeral escrow key tweaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum EscrowRole {
    Buyer = 1,
    Seller = 2,
    Agent = 3,
}

fn zeroize_slice(buf: &mut [u8]) {
    for b in buf {
        // SAFETY: `b` is a valid, aligned mutable reference to a `u8`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn is_all_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| b == 0)
}

/// Fills `buf` using the platform CSPRNG (`BCryptGenRandom` on Windows, `/dev/urandom` on Unix).
pub fn fill_os_random(buf: &mut [u8]) -> Result<(), String> {
    #[cfg(windows)]
    {
        #[link(name = "bcrypt")]
        extern "system" {
            fn BCryptGenRandom(
                h_algorithm: *mut core::ffi::c_void,
                pb_buffer: *mut u8,
                cb_buffer: u32,
                dw_flags: u32,
            ) -> i32;
        }
        const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
        for chunk in buf.chunks_mut(u32::MAX as usize) {
            let status = unsafe {
                BCryptGenRandom(
                    core::ptr::null_mut(),
                    chunk.as_mut_ptr(),
                    chunk.len() as u32,
                    BCRYPT_USE_SYSTEM_PREFERRED_RNG,
                )
            };
            if status != 0 {
                return Err(format!("BCryptGenRandom failed: status=0x{:x}", status));
            }
        }
        Ok(())
    }

    #[cfg(not(windows))]
    {
        use std::fs::File;
        use std::io::Read;
        let mut f = File::open("/dev/urandom").map_err(|e| format!("open /dev/urandom: {}", e))?;
        f.read_exact(buf)
            .map_err(|e| format!("read /dev/urandom: {}", e))
    }
}

/// Generates a fresh non-zero 32-byte per-trade privacy nonce from the OS CSPRNG.
pub fn random_trade_nonce() -> Result<[u8; 32], String> {
    for _ in 0..8 {
        let mut nonce = [0u8; 32];
        fill_os_random(&mut nonce)?;
        if !is_all_zero(&nonce) {
            return Ok(nonce);
        }
    }
    Err("OS CSPRNG returned all-zero nonce".to_string())
}

/// Generates a fresh non-zero 16-byte envelope nonce from the OS CSPRNG.
pub fn random_envelope_nonce() -> Result<[u8; 16], String> {
    for _ in 0..8 {
        let mut nonce = [0u8; 16];
        fill_os_random(&mut nonce)?;
        if !is_all_zero(&nonce) {
            return Ok(nonce);
        }
    }
    Err("OS CSPRNG returned all-zero envelope nonce".to_string())
}

fn derive_trade_tweak_and_pubkey(
    base_pubkey: &[u8; 33],
    trade_nonce: &[u8; 32],
    role: EscrowRole,
) -> Result<([u8; 32], [u8; 33]), String> {
    if is_all_zero(trade_nonce) {
        return Err("trade_nonce must be non-zero to prevent static key reuse".to_string());
    }
    validate_compressed_pubkey(base_pubkey)?;

    let mut pre = [0u8; 1 + 32 + 33 + 1];
    pre[0] = role as u8;
    pre[1..33].copy_from_slice(trade_nonce);
    pre[33..66].copy_from_slice(base_pubkey);

    // Try counter 0..=255 in the negligible (2^-128) event a hash falls outside [1, n-1].
    for ctr in 0u8..=255 {
        pre[66] = ctr;
        let cand = tagged_hash("Mastercoin/PrivateEscrowKey/v1", &pre);
        if let Ok(pk) = tweak_compressed_pubkey_add(base_pubkey, &cand) {
            return Ok((cand, pk));
        }
    }
    Err("failed to derive valid secp256k1 tweak scalar".to_string())
}

/// Computes the deterministic domain-separated tweak scalar for `(base_pubkey, trade_nonce, role)`.
///
/// Binding `base_pubkey` inside the hash prevents related-key collisions across participants.
pub fn derive_trade_tweak(
    base_pubkey: &[u8; 33],
    trade_nonce: &[u8; 32],
    role: EscrowRole,
) -> Result<[u8; 32], String> {
    derive_trade_tweak_and_pubkey(base_pubkey, trade_nonce, role).map(|(tweak, _)| tweak)
}

/// Non-interactively derives a fresh per-trade ephemeral compressed public key `P' = P + t*G`.
pub fn derive_ephemeral_escrow_pubkey(
    base_pubkey: &[u8; 33],
    trade_nonce: &[u8; 32],
    role: EscrowRole,
) -> Result<[u8; 33], String> {
    derive_trade_tweak_and_pubkey(base_pubkey, trade_nonce, role).map(|(_, pk)| pk)
}

/// Derives the matching per-trade ephemeral secret key `d' = (d + t) mod n` for signing.
pub fn derive_ephemeral_escrow_seckey(
    base_sk: &SecretKey,
    trade_nonce: &[u8; 32],
    role: EscrowRole,
) -> Result<SecretKey, String> {
    let base_pk = base_sk.compressed_pubkey();
    let mut tweak = derive_trade_tweak(&base_pk, trade_nonce, role)?;
    let res = base_sk.tweak_add(&tweak);
    zeroize_slice(&mut tweak);
    res
}

fn network_domain_byte(network: Network) -> u8 {
    match network {
        Network::Mainnet => 0,
        Network::Testnet => 1,
        Network::Regtest => 2,
    }
}

/// Unlinkable per-trade 2-of-3 P2SH escrow session derived from fresh ephemeral keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateEscrowSession {
    pub trade_id: [u8; 32],
    pub trade_nonce: [u8; 32],
    pub network: Network,
    pub topology: EscrowTopology,
    pub escrow_script: EscrowScript,
    pub buyer_ephemeral_pubkey: [u8; 33],
    pub seller_ephemeral_pubkey: [u8; 33],
    pub agent_ephemeral_pubkey: [u8; 33],
}

impl PrivateEscrowSession {
    /// Builds a fresh unlinkable 2-of-3 P2SH escrow session from static participant base pubkeys
    /// and a fresh 32-byte `trade_nonce`.
    ///
    /// None of the static `buyer_base_pk`, `seller_base_pk`, or `agent_base_pk` ever appear
    /// inside the resulting redeemScript or on Bitcoin L1.
    pub fn derive_2of3(
        buyer_base_pk: [u8; 33],
        seller_base_pk: [u8; 33],
        agent_base_pk: [u8; 33],
        trade_nonce: [u8; 32],
        network: Network,
    ) -> Result<Self, String> {
        if is_all_zero(&trade_nonce) {
            return Err("trade_nonce must be non-zero".to_string());
        }
        validate_compressed_pubkey(&buyer_base_pk)?;
        validate_compressed_pubkey(&seller_base_pk)?;
        validate_compressed_pubkey(&agent_base_pk)?;
        if buyer_base_pk == seller_base_pk
            || buyer_base_pk == agent_base_pk
            || seller_base_pk == agent_base_pk
        {
            return Err("buyer, seller, and agent base public keys must be distinct".to_string());
        }

        let buyer_eph =
            derive_ephemeral_escrow_pubkey(&buyer_base_pk, &trade_nonce, EscrowRole::Buyer)?;
        let seller_eph =
            derive_ephemeral_escrow_pubkey(&seller_base_pk, &trade_nonce, EscrowRole::Seller)?;
        let agent_eph =
            derive_ephemeral_escrow_pubkey(&agent_base_pk, &trade_nonce, EscrowRole::Agent)?;

        let topology = EscrowTopology::Standard2Of3 {
            buyer: buyer_eph,
            seller: seller_eph,
            agent: agent_eph,
        };
        let escrow_script = topology.to_escrow_script(network)?;

        let mut id_pre = [0u8; 1 + 32 + 20];
        id_pre[0] = network_domain_byte(network);
        id_pre[1..33].copy_from_slice(&trade_nonce);
        id_pre[33..53].copy_from_slice(&escrow_script.script_hash);
        let trade_id = tagged_hash("Mastercoin/PrivateTradeId/v1", &id_pre);

        Ok(Self {
            trade_id,
            trade_nonce,
            network,
            topology,
            escrow_script,
            buyer_ephemeral_pubkey: buyer_eph,
            seller_ephemeral_pubkey: seller_eph,
            agent_ephemeral_pubkey: agent_eph,
        })
    }

    /// Computes a blinded, salted commitment to a trade settlement outcome for selective disclosure.
    pub fn blinded_receipt_commitment(
        &self,
        property_id: u32,
        amount: u64,
        outcome: ReceiptOutcome,
        salt: &[u8; 32],
    ) -> Result<[u8; 32], String> {
        private_receipt_commitment(&self.trade_id, property_id, amount, outcome, salt)
    }

    /// Serializes the public session summary (no secret keys) as JSON for wallet / desktop UIs.
    pub fn to_summary_json(&self) -> String {
        format!(
            concat!(
                "{{\"trade_id\":\"{}\",",
                "\"trade_nonce\":\"{}\",",
                "\"p2sh_address\":\"{}\",",
                "\"script_hash\":\"{}\",",
                "\"redeem_script_hex\":\"{}\",",
                "\"buyer_ephemeral_pubkey\":\"{}\",",
                "\"seller_ephemeral_pubkey\":\"{}\",",
                "\"agent_ephemeral_pubkey\":\"{}\",",
                "\"static_keys_exposed_on_l1\":false,",
                "\"happy_path_agent_visible\":false}}"
            ),
            hex::encode(&self.trade_id),
            hex::encode(&self.trade_nonce),
            self.escrow_script.address.encode(),
            hex::encode(&self.escrow_script.script_hash),
            hex::encode(&self.escrow_script.redeem_script),
            hex::encode(&self.buyer_ephemeral_pubkey),
            hex::encode(&self.seller_ephemeral_pubkey),
            hex::encode(&self.agent_ephemeral_pubkey),
        )
    }
}

/// Computes a blinded, salted commitment to an off-chain trade receipt.
///
/// Marketplaces and observers see only the 32-byte commitment until the parties selectively
/// disclose `(property_id, amount, outcome, salt)` off-chain.
pub fn private_receipt_commitment(
    trade_id: &[u8; 32],
    property_id: u32,
    amount: u64,
    outcome: ReceiptOutcome,
    salt: &[u8; 32],
) -> Result<[u8; 32], String> {
    if property_id == 0 {
        return Err("property_id must be non-zero".to_string());
    }
    if amount == 0 || amount > i64::MAX as u64 {
        return Err("amount must be in 1..=i64::MAX".to_string());
    }
    if is_all_zero(salt) {
        return Err("blinding salt must be non-zero".to_string());
    }
    let mut buf = [0u8; 32 + 4 + 8 + 1 + 32];
    buf[0..32].copy_from_slice(trade_id);
    buf[32..36].copy_from_slice(&property_id.to_be_bytes());
    buf[36..44].copy_from_slice(&amount.to_be_bytes());
    buf[44] = outcome as u8;
    buf[45..77].copy_from_slice(salt);
    let out = tagged_hash("Mastercoin/PrivateReceipt/v1", &buf);
    zeroize_slice(&mut buf);
    Ok(out)
}

/// Authenticated encrypted off-chain commerce envelope (invoice, delivery proof, or dispute memo).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateCommerceEnvelope {
    pub version: u8,
    pub sender_pubkey: [u8; 33],
    pub recipient_pubkey: [u8; 33],
    pub nonce: [u8; 16],
    pub ciphertext: Vec<u8>,
    pub mac: [u8; 32],
}

fn derive_commerce_keys(
    shared_secret: &[u8; 32],
    sender_pubkey: &[u8; 33],
    recipient_pubkey: &[u8; 33],
    nonce: &[u8; 16],
) -> ([u8; 32], [u8; 32]) {
    // Bind directional (sender_pubkey, recipient_pubkey) so Alice->Bob and Bob->Alice
    // never share a keystream even if both sides choose the same nonce.
    let mut pre = [0u8; 32 + 33 + 33 + 16];
    pre[0..32].copy_from_slice(shared_secret);
    pre[32..65].copy_from_slice(sender_pubkey);
    pre[65..98].copy_from_slice(recipient_pubkey);
    pre[98..114].copy_from_slice(nonce);
    let k_enc = tagged_hash("Mastercoin/CommerceEnc/v1", &pre);
    let k_mac = tagged_hash("Mastercoin/CommerceMac/v1", &pre);
    zeroize_slice(&mut pre);
    (k_enc, k_mac)
}

fn xor_keystream(k_enc: &[u8; 32], nonce: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut block_in = [0u8; 20];
    block_in[4..20].copy_from_slice(nonce);

    for (chunk_idx, chunk) in data.chunks(32).enumerate() {
        block_in[0..4].copy_from_slice(&(chunk_idx as u32).to_be_bytes());
        let mut ks = hmac_sha256(k_enc, &block_in);
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ ks[i]);
        }
        zeroize_slice(&mut ks);
    }
    zeroize_slice(&mut block_in);
    out
}

fn compute_envelope_mac(
    k_mac: &[u8; 32],
    version: u8,
    sender_pubkey: &[u8; 33],
    recipient_pubkey: &[u8; 33],
    nonce: &[u8; 16],
    ciphertext: &[u8],
) -> [u8; 32] {
    let mut msg = Vec::with_capacity(4 + 1 + 33 + 33 + 16 + 4 + ciphertext.len());
    msg.extend_from_slice(COMMERCE_ENVELOPE_MAGIC);
    msg.push(version);
    msg.extend_from_slice(sender_pubkey);
    msg.extend_from_slice(recipient_pubkey);
    msg.extend_from_slice(nonce);
    msg.extend_from_slice(&(ciphertext.len() as u32).to_be_bytes());
    msg.extend_from_slice(ciphertext);
    hmac_sha256(k_mac, &msg)
}

/// Encrypts an off-chain commerce invoice or memo for `recipient_pubkey` using secp256k1 ECDH
/// and Encrypt-then-MAC (`HMAC-SHA256`).
pub fn encrypt_commerce_memo(
    sender_sk: &SecretKey,
    recipient_pubkey: &[u8; 33],
    nonce: [u8; 16],
    plaintext: &[u8],
) -> Result<PrivateCommerceEnvelope, String> {
    if is_all_zero(&nonce) {
        return Err("envelope nonce must be non-zero".to_string());
    }
    if plaintext.len() > MAX_COMMERCE_MEMO_BYTES {
        return Err(format!(
            "commerce memo length {} exceeds {} byte cap",
            plaintext.len(),
            MAX_COMMERCE_MEMO_BYTES
        ));
    }
    let sender_pubkey = sender_sk.compressed_pubkey();
    let mut ss = sender_sk.ecdh_shared_secret(recipient_pubkey)?;
    let (mut k_enc, mut k_mac) = derive_commerce_keys(&ss, &sender_pubkey, recipient_pubkey, &nonce);
    let ciphertext = xor_keystream(&k_enc, &nonce, plaintext);
    let mac = compute_envelope_mac(
        &k_mac,
        COMMERCE_ENVELOPE_VERSION,
        &sender_pubkey,
        recipient_pubkey,
        &nonce,
        &ciphertext,
    );
    zeroize_slice(&mut ss);
    zeroize_slice(&mut k_enc);
    zeroize_slice(&mut k_mac);

    Ok(PrivateCommerceEnvelope {
        version: COMMERCE_ENVELOPE_VERSION,
        sender_pubkey,
        recipient_pubkey: *recipient_pubkey,
        nonce,
        ciphertext,
        mac,
    })
}

/// Verifies the MAC in constant time and decrypts a [`PrivateCommerceEnvelope`].
pub fn decrypt_commerce_memo(
    recipient_sk: &SecretKey,
    envelope: &PrivateCommerceEnvelope,
) -> Result<Vec<u8>, String> {
    if envelope.version != COMMERCE_ENVELOPE_VERSION {
        return Err(format!(
            "unsupported PrivateCommerceEnvelope version {}",
            envelope.version
        ));
    }
    if is_all_zero(&envelope.nonce) {
        return Err("envelope nonce must be non-zero".to_string());
    }
    if envelope.ciphertext.len() > MAX_COMMERCE_MEMO_BYTES {
        return Err(format!(
            "commerce envelope ciphertext length {} exceeds {} byte cap",
            envelope.ciphertext.len(),
            MAX_COMMERCE_MEMO_BYTES
        ));
    }
    validate_compressed_pubkey(&envelope.sender_pubkey)?;
    validate_compressed_pubkey(&envelope.recipient_pubkey)?;

    let my_pk = recipient_sk.compressed_pubkey();
    if my_pk != envelope.recipient_pubkey {
        return Err("envelope recipient_pubkey does not match recipient secret key".to_string());
    }

    let mut ss = recipient_sk.ecdh_shared_secret(&envelope.sender_pubkey)?;
    let (mut k_enc, mut k_mac) = derive_commerce_keys(
        &ss,
        &envelope.sender_pubkey,
        &envelope.recipient_pubkey,
        &envelope.nonce,
    );
    let expected_mac = compute_envelope_mac(
        &k_mac,
        envelope.version,
        &envelope.sender_pubkey,
        &envelope.recipient_pubkey,
        &envelope.nonce,
        &envelope.ciphertext,
    );
    if !ct_eq_32(&expected_mac, &envelope.mac) {
        zeroize_slice(&mut ss);
        zeroize_slice(&mut k_enc);
        zeroize_slice(&mut k_mac);
        return Err("commerce envelope MAC verification failed".to_string());
    }

    let plaintext = xor_keystream(&k_enc, &envelope.nonce, &envelope.ciphertext);
    zeroize_slice(&mut ss);
    zeroize_slice(&mut k_enc);
    zeroize_slice(&mut k_mac);
    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flow::{
        build_funding_tx, build_release_tx, finalize_escrow_spend, sign_escrow_input, EscrowTerms,
    };
    use crate::multisig::verify_p2sh_multisig_script_sig;
    use mastercoin_tx::builder::{SpendingKind, UtxoInput};
    use mastercoin_wire::address::Address;
    use mastercoin_wire::tx::OutPoint;

    fn test_sk(seed: u8) -> SecretKey {
        let mut b = [0u8; 32];
        b[31] = seed;
        SecretKey::from_bytes(b, Network::Regtest).unwrap()
    }

    #[test]
    fn ephemeral_keys_are_unlinkable_across_trades_and_sign_valid_p2sh_release() {
        let buyer_base = test_sk(11);
        let seller_base = test_sk(22);
        let agent_base = test_sk(33);

        let nonce1 = [0x11u8; 32];
        let nonce2 = [0x22u8; 32];

        let s1 = PrivateEscrowSession::derive_2of3(
            buyer_base.compressed_pubkey(),
            seller_base.compressed_pubkey(),
            agent_base.compressed_pubkey(),
            nonce1,
            Network::Regtest,
        )
        .unwrap();
        let s2 = PrivateEscrowSession::derive_2of3(
            buyer_base.compressed_pubkey(),
            seller_base.compressed_pubkey(),
            agent_base.compressed_pubkey(),
            nonce2,
            Network::Regtest,
        )
        .unwrap();

        // Distinct nonces produce completely unlinkable addresses, trade IDs, and ephemeral pubkeys.
        assert_ne!(s1.trade_id, s2.trade_id);
        assert_ne!(s1.escrow_script.address, s2.escrow_script.address);
        assert_ne!(s1.buyer_ephemeral_pubkey, s2.buyer_ephemeral_pubkey);
        assert_ne!(s1.seller_ephemeral_pubkey, s2.seller_ephemeral_pubkey);
        assert_ne!(s1.agent_ephemeral_pubkey, s2.agent_ephemeral_pubkey);

        // None of the static base keys appear in the ephemeral session.
        assert_ne!(s1.buyer_ephemeral_pubkey, buyer_base.compressed_pubkey());
        assert_ne!(s1.seller_ephemeral_pubkey, seller_base.compressed_pubkey());
        assert_ne!(s1.agent_ephemeral_pubkey, agent_base.compressed_pubkey());

        // Each party independently derives their matching ephemeral SecretKey.
        let buyer_eph_sk =
            derive_ephemeral_escrow_seckey(&buyer_base, &nonce1, EscrowRole::Buyer).unwrap();
        let seller_eph_sk =
            derive_ephemeral_escrow_seckey(&seller_base, &nonce1, EscrowRole::Seller).unwrap();
        let agent_eph_sk =
            derive_ephemeral_escrow_seckey(&agent_base, &nonce1, EscrowRole::Agent).unwrap();

        assert_eq!(buyer_eph_sk.compressed_pubkey(), s1.buyer_ephemeral_pubkey);
        assert_eq!(
            seller_eph_sk.compressed_pubkey(),
            s1.seller_ephemeral_pubkey
        );
        assert_eq!(agent_eph_sk.compressed_pubkey(), s1.agent_ephemeral_pubkey);

        // End-to-end P2SH funding + happy-path release signed with ephemeral keys.
        let terms = EscrowTerms {
            network: Network::Regtest,
            property_id: 1,
            amount: 50_000_000,
            topology: s1.topology.clone(),
            buyer_address: Address::p2pkh_from_pubkey(
                &buyer_eph_sk.compressed_pubkey(),
                Network::Regtest,
            ),
            seller_address: Address::p2pkh_from_pubkey(
                &seller_eph_sk.compressed_pubkey(),
                Network::Regtest,
            ),
            agent_fee_amount: 0,
            agent_fee_address: None,
            refund_locktime: 500_000,
        };

        let funding_utxo = UtxoInput {
            outpoint: OutPoint {
                txid: [0xaa; 32],
                vout: 0,
            },
            value_sats: 50_000,
            kind: SpendingKind::P2pkh,
            secret_key: Some(buyer_base.clone()),
        };
        let funded = build_funding_tx(
            &terms,
            vec![funding_utxo],
            vec![],
            Address::p2pkh_from_pubkey(&buyer_eph_sk.compressed_pubkey(), Network::Regtest),
            5,
            Some(20_000),
        )
        .unwrap();

        let release_draft = build_release_tx(
            &terms,
            funded.escrow_outpoint,
            funded.escrow_output_value_sats,
            None,
            &terms.seller_address,
            5,
        )
        .unwrap();

        let sig_b = sign_escrow_input(&release_draft, &buyer_eph_sk).unwrap();
        let sig_s = sign_escrow_input(&release_draft, &seller_eph_sk).unwrap();
        let finalized = finalize_escrow_spend(&release_draft, &[sig_b, sig_s], None).unwrap();

        let signers =
            verify_p2sh_multisig_script_sig(&finalized, 0, &s1.escrow_script.script_pubkey)
                .unwrap();
        assert_eq!(signers.len(), 2);
        assert!(signers.contains(&s1.buyer_ephemeral_pubkey));
        assert!(signers.contains(&s1.seller_ephemeral_pubkey));
        assert!(!signers.contains(&s1.agent_ephemeral_pubkey));
        // Static base pubkeys must NOT appear in the scriptSig signers!
        assert!(!signers.contains(&buyer_base.compressed_pubkey()));
        assert!(!signers.contains(&seller_base.compressed_pubkey()));
    }

    #[test]
    fn rejects_zero_nonce_and_duplicate_base_keys() {
        let a = test_sk(1).compressed_pubkey();
        let b = test_sk(2).compressed_pubkey();
        let c = test_sk(3).compressed_pubkey();

        assert!(
            PrivateEscrowSession::derive_2of3(a, b, c, [0u8; 32], Network::Regtest).is_err()
        );
        assert!(
            PrivateEscrowSession::derive_2of3(a, a, c, [1u8; 32], Network::Regtest).is_err()
        );
    }

    #[test]
    fn commerce_memo_encryption_roundtrip_and_tamper_rejection() {
        let buyer = test_sk(41);
        let seller = test_sk(42);
        let eavesdropper = test_sk(43);

        let invoice = b"{\"order\":\"INV-9981\",\"item\":\"Hardware Key\",\"ship\":\"Tor Drop\"}";
        let nonce = [0x5au8; 16];
        let env = encrypt_commerce_memo(&buyer, &seller.compressed_pubkey(), nonce, invoice)
            .unwrap();
        assert_ne!(env.ciphertext.as_slice(), invoice);

        let dec = decrypt_commerce_memo(&seller, &env).unwrap();
        assert_eq!(dec.as_slice(), invoice);

        // Bidirectional encryption with identical nonce MUST derive distinct keystreams!
        let rev = encrypt_commerce_memo(&seller, &buyer.compressed_pubkey(), nonce, invoice)
            .unwrap();
        assert_ne!(env.ciphertext, rev.ciphertext);
        assert_eq!(decrypt_commerce_memo(&buyer, &rev).unwrap().as_slice(), invoice);

        // Wrong recipient rejected.
        assert!(decrypt_commerce_memo(&eavesdropper, &env).is_err());

        // Tampered ciphertext rejected.
        let mut tampered_ct = env.clone();
        tampered_ct.ciphertext[0] ^= 0x01;
        assert!(decrypt_commerce_memo(&seller, &tampered_ct).is_err());

        // Tampered MAC rejected.
        let mut tampered_mac = env.clone();
        tampered_mac.mac[31] ^= 0x80;
        assert!(decrypt_commerce_memo(&seller, &tampered_mac).is_err());

        // Zero nonce and oversized memo rejected.
        assert!(encrypt_commerce_memo(&buyer, &seller.compressed_pubkey(), [0u8; 16], invoice).is_err());
        let big = vec![0x42u8; MAX_COMMERCE_MEMO_BYTES + 1];
        assert!(encrypt_commerce_memo(&buyer, &seller.compressed_pubkey(), nonce, &big).is_err());
    }

    #[test]
    fn cross_network_sessions_produce_distinct_trade_ids() {
        let a = test_sk(1).compressed_pubkey();
        let b = test_sk(2).compressed_pubkey();
        let c = test_sk(3).compressed_pubkey();
        let nonce = [0x99u8; 32];
        let s_main = PrivateEscrowSession::derive_2of3(a, b, c, nonce, Network::Mainnet).unwrap();
        let s_reg = PrivateEscrowSession::derive_2of3(a, b, c, nonce, Network::Regtest).unwrap();
        assert_ne!(s_main.trade_id, s_reg.trade_id);
        assert_ne!(s_main.escrow_script.address, s_reg.escrow_script.address);
    }

    #[test]
    fn blinded_receipt_commitment_binds_fields_and_salt() {
        let trade_id = [0x33u8; 32];
        let salt1 = [0x44u8; 32];
        let salt2 = [0x45u8; 32];

        let c1 = private_receipt_commitment(
            &trade_id,
            1,
            100_000_000,
            ReceiptOutcome::HappyPath,
            &salt1,
        )
        .unwrap();
        let c2 = private_receipt_commitment(
            &trade_id,
            1,
            100_000_000,
            ReceiptOutcome::HappyPath,
            &salt2,
        )
        .unwrap();
        let c_diff_amt = private_receipt_commitment(
            &trade_id,
            1,
            100_000_001,
            ReceiptOutcome::HappyPath,
            &salt1,
        )
        .unwrap();

        assert_ne!(c1, c2);
        assert_ne!(c1, c_diff_amt);
        assert!(private_receipt_commitment(&trade_id, 1, 100, ReceiptOutcome::HappyPath, &[0u8; 32]).is_err());
        assert!(private_receipt_commitment(&trade_id, 0, 100, ReceiptOutcome::HappyPath, &salt1).is_err());
        assert!(private_receipt_commitment(&trade_id, 1, 0, ReceiptOutcome::HappyPath, &salt1).is_err());
    }
}
