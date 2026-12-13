//! Zero-dependency Omni/Mastercoin wire protocol library.
//!
//! Shared foundation for `mastercoin-tx`, `mastercoin-proxy`, `mastercoin-shielded`,
//! and future standalone Rust indexers.

pub mod address;
pub mod base58;
pub mod dust;
pub mod error;
pub mod hash;
pub mod hex;
pub mod payload;
pub mod peg;
pub mod qsb;
pub mod script;
pub mod tx;
pub mod vsize;

pub use address::{Address, AddressKind, Network};
pub use dust::{
    get_dust_threshold, omni_dust_threshold, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
    DEFAULT_MIN_RELAY_TX_FEE_SAT_PER_KVB,
};
pub use error::WireError;
pub use payload::OmniPayload;
pub use peg::{BondWithdrawAction, PegConfig, PegMode, MAX_PEG_ORACLES, MIN_COVERAGE_BUFFER_BPS};
pub use qsb::{decode_qsb_address, encode_qsb_address, recognize_qsb_bare, QsbRecognition};
pub use script::{
    extract_tx_omni_class_c_payload, msc1_checkpoint_script, omni_class_c_script,
    parse_msc1_checkpoint_script, parse_omni_class_c_script, parse_op_return_pushes,
    MAX_OMNI_CLASS_C_PAYLOAD, MAX_OP_RETURN_RELAY, MSC1_CHECKPOINT_MARKER, OMNI_MARKER,
};
pub use tx::{OutPoint, Transaction, TxIn, TxOut, DEFAULT_SEQUENCE, MAX_MONEY_SATS, MAX_SERIALIZED_SIZE};
pub use vsize::{estimate_vsize, fee_sats, op_return_output_size, InputType, OutputType};
