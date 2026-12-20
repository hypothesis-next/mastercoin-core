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
pub mod pq_hash;
pub mod qsb;
pub mod script;
pub mod single_use;
pub mod tx;
pub mod vote;
pub mod vsize;

pub use address::{Address, AddressKind, Network};
pub use dust::{
    get_dust_threshold, omni_dust_threshold, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
    DEFAULT_MIN_RELAY_TX_FEE_SAT_PER_KVB,
};
pub use error::WireError;
pub use payload::OmniPayload;
pub use peg::{BondWithdrawAction, PegConfig, PegMode, MAX_PEG_ORACLES, MIN_COVERAGE_BUFFER_BPS};
pub use pq_hash::{
    ct_eq_32, derive_psk_hybrid_key, hash_commit_256, mcqr_claim_digest,
    verify_hash_commit_256, verify_hash_merkle_signature, HashMerkleKeypair, HashMerkleSignature,
    McqrBinding, McqrScheme, WotsPlusPublicKey, WotsPlusSecretKey, WotsPlusSignature,
    MAX_HASH_MERKLE_HEIGHT, MCQR_ANYDATA_LEN, MCQR_MAGIC, MCQR_VERSION, MIN_HASH_MERKLE_HEIGHT,
    WOTS_LEN, WOTS_SIG_BYTES,
};
pub use qsb::{decode_qsb_address, encode_qsb_address, recognize_qsb_bare, QsbRecognition};
pub use script::{
    extract_tx_omni_class_c_payload, msc1_checkpoint_script, omni_class_c_script,
    parse_msc1_checkpoint_script, parse_omni_class_c_script, parse_op_return_pushes,
    MAX_OMNI_CLASS_C_PAYLOAD, MAX_OP_RETURN_RELAY, MSC1_CHECKPOINT_MARKER, OMNI_MARKER,
};
pub use single_use::{
    parse_txid_hex_lowercase, parse_vout_canonical, CanonicalDepositKey, CanonicalOutpoint,
    NoncePoint33, SingleUseStore, WotsLeafKey, WotsLeafPinSet, MAX_SINGLE_USE_STORE_BYTES,
    MAX_WOTS_LEAF_PINS,
};
pub use tx::{OutPoint, Transaction, TxIn, TxOut, DEFAULT_SEQUENCE, MAX_MONEY_SATS, MAX_SERIALIZED_SIZE};
pub use vote::{
    network_tag, offchain_ballot_digest, proposal_id_from_hex, proposal_id_to_hex, McvtMessage,
    ProposalCreate, ProposalVote, FLAG_ALLOW_OFFCHAIN_BALLOTS, FLAG_INCLUDE_RESERVES,
    KNOWN_FLAGS_MASK, MAX_BPS, MAX_OPTIONS_COUNT, MAX_VOTE_WINDOW, MCVT_MAGIC, MCVT_VERSION,
    MIN_OPTIONS_COUNT, MIN_THRESHOLD_BPS, OFFCHAIN_BALLOT_DOMAIN, OPCODE_PROPOSAL_CREATE,
    OPCODE_PROPOSAL_VOTE, PROPOSAL_CREATE_LEN, PROPOSAL_VOTE_LEN,
};
pub use vsize::{estimate_vsize, fee_sats, op_return_output_size, InputType, OutputType};
