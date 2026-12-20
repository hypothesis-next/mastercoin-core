//! `mastercoin-shielded` — Production zero-dependency Mastercoin Phase 4 Shielded Pool Crate.
//!
//! Graduated from `contrib/mastercoin/poc-rs` under Phase 4 security gate **P4-F8**:
//! - [`zeroize`]: volatile memory scrubbing (`Drop` zeroization) & fixed-length byte
//!   comparison (`ct_eq_bytes` with `core::hint::black_box` barrier).
//! - [`secp256k1`]: field/scalar arithmetic, complete Jacobian `add_ct` / `double_ct` /
//!   `to_affine_ct`, and fixed-256-bit `mul_g_ct` / `scalar_mul_ct` hardened toward
//!   constant time + differential KATs (pre-audit; compiled machine code has not yet been
//!   formally verified — see module doc and `#[ignore]` `tests/timing_harness.rs`).
//! - [`shielded_m2`]: single-nullifier Triptych-only (`P4-F7`) Blinded Confidential Asset
//!   transfers with 64-bit Bulletproofs and 1-of-K Asset Surjection Proofs.
//! - [`pq_kem`]: FIPS 203 ML-KEM-768 (division-free Barrett reduction & `compress`,
//!   hardened toward constant time + differential ACVP/RFC/X-Wing KATs) + RFC 7748 X25519
//!   hybrid post-quantum note envelopes.
//! - [`wal`]: crash-safe checksummed WAL with torn-tail truncation (`recover_wal_truncate`)
//!   and 48-byte pool-bound `MSC1` L1 checkpoint codec.
//! - [`operator`]: production Rust federation operator signer HTTP daemon and M-of-N
//!   `QuorumCoordinator` retiring CPython from live secret-handling paths.
//! - [`subaddress`]: PQ-safe Monero-style shielded subaddresses (`msc1...` v2 + Envelope v3)
//!   with O(1) scanning, off-chain unlinkability, and read-only view keys.
//! - [`exit_l1`]: L1 production wiring for the #306 force-exit — `ExitTx` serializer
//!   (mempool-standard signed raw tx) and the confirmed-block `ConfirmedExitEvidence`
//!   producer with reorg-checked import.
//! - [`exit_wallet`]: holder-side #306 exit wallet — position + observed vault UTXO
//!   state to deterministic unsigned L1 exit bytes, strict raw-byte parsing, a
//!   documented payout floor the fee can never eat below, and finalize/audit.

pub mod bulletproofs;
pub mod denom;
pub mod exit_l1;
pub mod exit_wallet;
pub mod keccak;
pub mod l1_bridge;
pub mod merkle;
pub mod operator;
pub mod pool_server;
pub mod pq_kem;
pub mod secp256k1;
pub mod sha256;
pub mod force_exit;
pub mod shielded;
pub mod shielded_m2;
pub mod shielded_v2;
pub mod subaddress;
pub mod surjection;
pub mod swap_lock;
pub mod timing;
pub mod triptych;
pub mod wal;
pub mod wallet_daemon;
pub mod wallet_store;
pub mod zeroize;
