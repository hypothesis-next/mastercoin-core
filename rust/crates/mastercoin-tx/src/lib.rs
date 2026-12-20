//! Offline Mastercoin Class C transaction builder and signer library.

pub mod builder;
pub mod crypto;
pub mod quantum_hygiene;
pub mod wallet_quantum;
pub mod sighash;

pub use builder::{
    build_checkpoint_tx, build_checkpoint_tx_funded, build_class_c_tx,
    build_class_c_tx_with_hygiene, build_pq_recovery_bind_tx, build_send_to_many,
    build_send_to_many_with_hygiene, build_simple_send, build_simple_send_with_hygiene,
    BuildClassCRequest, BuildSendToManyRequest, BuildSimpleSendRequest, BuiltTransaction,
    SendToManyRecipient, SpendingKind, UtxoInput,
};
pub use crypto::{
    ecdsa_adaptor_decrypt, ecdsa_adaptor_extract, ecdsa_adaptor_sign, ecdsa_adaptor_verify,
    secp_extract_equivocation_key, secp_point_add, secp_point_from_scalar, secp_scalar_add_mod_n,
    secp_schnorr_attest_scalar, secp_schnorr_outcome_point, tagged_hash,
    validate_compressed_pubkey, verify_bip340_schnorr, verify_ecdsa_der, verify_ecdsa_der_sec1,
    EcdsaAdaptorSig, SecretKey, ECDSA_ADAPTOR_DLEQ_TAG,
};
pub use wallet_quantum::{
    build_migration_plan, parse_wallet_import, plan_wallet_migration_import, scan_wallet_entries,
    scan_wallet_import, McqrBindPlan, MigrationPlan, SweepSkeleton, WalletEntry,
    WalletEntryReport, WalletQuantumReport,
};
pub use quantum_hygiene::{
    audit_tx_quantum_exposure, classify_address_quantum_posture, classify_script_quantum_posture,
    enforce_builder_quantum_hygiene, QuantumHygienePolicy, ScriptQuantumPosture,
    TxQuantumAuditReport,
};
pub use sighash::{
    bip143_p2wpkh_sighash, bip143_p2wsh_sighash, bip341_keypath_sighash, legacy_p2pkh_sighash,
    sign_p2pkh_input, sign_p2sh_p2wpkh_input, sign_p2tr_keypath_input, sign_p2wpkh_input, PrevOut,
    SIGHASH_ALL, SIGHASH_DEFAULT,
};
