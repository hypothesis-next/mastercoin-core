//! Offline Mastercoin Class C transaction builder and signer library.

pub mod builder;
pub mod crypto;
pub mod sighash;

pub use builder::{
    build_checkpoint_tx, build_checkpoint_tx_funded, build_class_c_tx, build_send_to_many,
    build_simple_send, BuildClassCRequest, BuildSendToManyRequest, BuildSimpleSendRequest,
    BuiltTransaction, SendToManyRecipient, SpendingKind, UtxoInput,
};
pub use crypto::{
    tagged_hash, validate_compressed_pubkey, verify_bip340_schnorr, verify_ecdsa_der,
    verify_ecdsa_der_sec1, SecretKey,
};
pub use sighash::{
    bip143_p2wpkh_sighash, bip341_keypath_sighash, legacy_p2pkh_sighash, sign_p2pkh_input,
    sign_p2sh_p2wpkh_input, sign_p2tr_keypath_input, sign_p2wpkh_input, PrevOut, SIGHASH_ALL,
    SIGHASH_DEFAULT,
};
