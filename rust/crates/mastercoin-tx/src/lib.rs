//! Offline Mastercoin Class C transaction builder and signer library.

pub mod builder;
pub mod crypto;
pub mod sighash;

pub use builder::{
    build_checkpoint_tx, build_checkpoint_tx_funded, build_class_c_tx, build_send_to_many,
    build_simple_send, BuildClassCRequest, BuildSendToManyRequest, BuildSimpleSendRequest,
    BuiltTransaction, SendToManyRecipient, SpendingKind, UtxoInput,
};
pub use crypto::{validate_compressed_pubkey, verify_ecdsa_der, verify_ecdsa_der_sec1, SecretKey};
pub use sighash::{
    bip143_p2wpkh_sighash, legacy_p2pkh_sighash, sign_p2pkh_input, sign_p2sh_p2wpkh_input,
    sign_p2wpkh_input, SIGHASH_ALL,
};
