//! Tier 1 DAC / Token-Holder Voting wire format (`MCVT` v1) and off-chain ballot digest.
//!
//! Normative specification: `doc/mastercoin/DAC-VOTING-DESIGN.md` (§3.1–§3.2).
//!
//! All messages ride inside existing `MSC_TYPE_ANYDATA = 200` (active on mainnet from block 0)
//! with zero L1 consensus changes:
//! - `PROPOSAL_CREATE` (`0x01`): 58 bytes inside `AnyData` (66 bytes total Class C payload).
//! - `PROPOSAL_VOTE` (`0x02`): 39 bytes inside `AnyData` (47 bytes total Class C payload).

use crate::address::Network;
use crate::error::WireError;
use crate::hash::Sha256;
use crate::hex;
use crate::payload::OmniPayload;

/// 4-byte protocol magic `"MCVT"` (`0x4D 0x43 0x56 0x54`).
pub const MCVT_MAGIC: [u8; 4] = *b"MCVT";

/// Protocol version (`0x01`).
pub const MCVT_VERSION: u8 = 1;

/// Sub-opcode for `PROPOSAL_CREATE`.
pub const OPCODE_PROPOSAL_CREATE: u8 = 0x01;

/// Sub-opcode for `PROPOSAL_VOTE`.
pub const OPCODE_PROPOSAL_VOTE: u8 = 0x02;

/// Exact `AnyData` payload length for `PROPOSAL_CREATE` (bytes).
pub const PROPOSAL_CREATE_LEN: usize = 58;

/// Exact `AnyData` payload length for `PROPOSAL_VOTE` (bytes).
pub const PROPOSAL_VOTE_LEN: usize = 39;

/// Minimum non-abstain option count (`2`, e.g. Yes / No).
pub const MIN_OPTIONS_COUNT: u8 = 2;

/// Maximum non-abstain option count (`16`).
pub const MAX_OPTIONS_COUNT: u8 = 16;

/// Maximum basis points (`100.00%`).
pub const MAX_BPS: u16 = 10_000;

/// Minimum winning threshold in basis points (`50.01%` — strict majority, prevents ties).
pub const MIN_THRESHOLD_BPS: u16 = 5_001;

/// Maximum voting window in blocks (`4320` blocks, ~30 days).
pub const MAX_VOTE_WINDOW: u32 = 4_320;

/// `flags` bit 0: allow gasless off-chain signed ballots for this proposal.
pub const FLAG_ALLOW_OFFCHAIN_BALLOTS: u8 = 0x01;

/// `flags` bit 1: include `METADEX_RESERVE` + `SELLOFFER_RESERVE` in snapshot voting weight.
pub const FLAG_INCLUDE_RESERVES: u8 = 0x02;

/// Mask of all defined `flags` bits; bits 2..=7 are reserved and MUST be zero.
pub const KNOWN_FLAGS_MASK: u8 = FLAG_ALLOW_OFFCHAIN_BALLOTS | FLAG_INCLUDE_RESERVES;

/// Domain-separation prefix for Tier 1 off-chain signed ballots (`DAC-VOTING-DESIGN.md` §3.2).
pub const OFFCHAIN_BALLOT_DOMAIN: &[u8] = b"Mastercoin:DACVote:v1";

/// Tier 1 `PROPOSAL_CREATE` message (`AnyData` Type 200, opcode `0x01`, 58 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposalCreate {
    /// Target Omni property ID (`>= 1`).
    pub property_id: u32,
    /// Bitcoin block height used to compute voting weight (`<= proposal_block`).
    pub snapshot_height: u32,
    /// Final Bitcoin block height (inclusive) accepting votes (`> proposal_block`).
    pub close_height: u32,
    /// Number of non-abstain choices (`2..=16`; `0` is always Abstain).
    pub options_count: u8,
    /// Minimum participating weight in bps of eligible supply (`0..=10000`).
    pub quorum_bps: u16,
    /// Winning threshold in bps of non-abstain weight (`5001..=10000`).
    pub threshold_bps: u16,
    /// Bit 0: allow off-chain ballots; Bit 1: include reserves; Bits 2..=7: reserved (`0`).
    pub flags: u8,
    /// `SHA-256` of canonical UTF-8 JSON proposal document.
    pub proposal_hash: [u8; 32],
    /// Informational minimum share filter hint (`0..=10000`).
    pub min_proposer_bps: u16,
}

impl ProposalCreate {
    /// Validate static field bounds (independent of chain state).
    pub fn validate_static(&self) -> Result<(), WireError> {
        if self.property_id == 0 {
            return Err(WireError::InvalidPayload(
                "MCVT PROPOSAL_CREATE property_id must be >= 1".to_string(),
            ));
        }
        if self.close_height <= self.snapshot_height {
            return Err(WireError::InvalidPayload(
                "MCVT PROPOSAL_CREATE close_height must be > snapshot_height".to_string(),
            ));
        }
        if !(MIN_OPTIONS_COUNT..=MAX_OPTIONS_COUNT).contains(&self.options_count) {
            return Err(WireError::InvalidPayload(format!(
                "MCVT PROPOSAL_CREATE options_count {} out of range {}..={}",
                self.options_count, MIN_OPTIONS_COUNT, MAX_OPTIONS_COUNT
            )));
        }
        if self.quorum_bps > MAX_BPS {
            return Err(WireError::InvalidPayload(format!(
                "MCVT PROPOSAL_CREATE quorum_bps {} exceeds {}",
                self.quorum_bps, MAX_BPS
            )));
        }
        if !(MIN_THRESHOLD_BPS..=MAX_BPS).contains(&self.threshold_bps) {
            return Err(WireError::InvalidPayload(format!(
                "MCVT PROPOSAL_CREATE threshold_bps {} out of range {}..={}",
                self.threshold_bps, MIN_THRESHOLD_BPS, MAX_BPS
            )));
        }
        if (self.flags & !KNOWN_FLAGS_MASK) != 0 {
            return Err(WireError::InvalidPayload(format!(
                "MCVT PROPOSAL_CREATE reserved flag bits set: 0x{:02x}",
                self.flags
            )));
        }
        if self.min_proposer_bps > MAX_BPS {
            return Err(WireError::InvalidPayload(format!(
                "MCVT PROPOSAL_CREATE min_proposer_bps {} exceeds {}",
                self.min_proposer_bps, MAX_BPS
            )));
        }
        Ok(())
    }

    pub fn allow_offchain_ballots(&self) -> bool {
        (self.flags & FLAG_ALLOW_OFFCHAIN_BALLOTS) != 0
    }

    pub fn include_reserves(&self) -> bool {
        (self.flags & FLAG_INCLUDE_RESERVES) != 0
    }

    /// Encode into the exact 58-byte `MCVT` v1 `AnyData` payload.
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        self.validate_static()?;
        let mut out = Vec::with_capacity(PROPOSAL_CREATE_LEN);
        out.extend_from_slice(&MCVT_MAGIC);
        out.push(MCVT_VERSION);
        out.push(OPCODE_PROPOSAL_CREATE);
        out.extend_from_slice(&self.property_id.to_be_bytes());
        out.extend_from_slice(&self.snapshot_height.to_be_bytes());
        out.extend_from_slice(&self.close_height.to_be_bytes());
        out.push(self.options_count);
        out.extend_from_slice(&self.quorum_bps.to_be_bytes());
        out.extend_from_slice(&self.threshold_bps.to_be_bytes());
        out.push(self.flags);
        out.extend_from_slice(&self.proposal_hash);
        out.extend_from_slice(&self.min_proposer_bps.to_be_bytes());
        debug_assert_eq!(out.len(), PROPOSAL_CREATE_LEN);
        Ok(out)
    }

    /// Decode a 58-byte `MCVT` v1 `PROPOSAL_CREATE` payload.
    pub fn decode(data: &[u8]) -> Result<Self, WireError> {
        if data.len() != PROPOSAL_CREATE_LEN {
            return Err(WireError::InvalidPayload(format!(
                "MCVT PROPOSAL_CREATE must be {} bytes, got {}",
                PROPOSAL_CREATE_LEN,
                data.len()
            )));
        }
        if data[0..4] != MCVT_MAGIC {
            return Err(WireError::InvalidPayload("invalid MCVT magic".to_string()));
        }
        if data[4] != MCVT_VERSION {
            return Err(WireError::InvalidPayload(format!(
                "unsupported MCVT version {}",
                data[4]
            )));
        }
        if data[5] != OPCODE_PROPOSAL_CREATE {
            return Err(WireError::InvalidPayload(format!(
                "expected MCVT opcode 0x{:02x}, got 0x{:02x}",
                OPCODE_PROPOSAL_CREATE, data[5]
            )));
        }
        let property_id = u32::from_be_bytes([data[6], data[7], data[8], data[9]]);
        let snapshot_height = u32::from_be_bytes([data[10], data[11], data[12], data[13]]);
        let close_height = u32::from_be_bytes([data[14], data[15], data[16], data[17]]);
        let options_count = data[18];
        let quorum_bps = u16::from_be_bytes([data[19], data[20]]);
        let threshold_bps = u16::from_be_bytes([data[21], data[22]]);
        let flags = data[23];
        let mut proposal_hash = [0u8; 32];
        proposal_hash.copy_from_slice(&data[24..56]);
        let min_proposer_bps = u16::from_be_bytes([data[56], data[57]]);

        let msg = Self {
            property_id,
            snapshot_height,
            close_height,
            options_count,
            quorum_bps,
            threshold_bps,
            flags,
            proposal_hash,
            min_proposer_bps,
        };
        msg.validate_static()?;
        Ok(msg)
    }
}

/// Tier 1 `PROPOSAL_VOTE` message (`AnyData` Type 200, opcode `0x02`, 39 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposalVote {
    /// 32-byte display-order (big-endian) txid of the target `PROPOSAL_CREATE` transaction
    /// (matching `proposal_id_from_hex(&tx.txid_hex())`, NOT internal little-endian `tx.txid_bytes()`).
    pub proposal_id: [u8; 32],
    /// Ballot choice index (`0 = Abstain`, `1..=options_count`).
    pub choice: u8,
}

impl ProposalVote {
    pub fn validate_static(&self) -> Result<(), WireError> {
        if self.choice > MAX_OPTIONS_COUNT {
            return Err(WireError::InvalidPayload(format!(
                "MCVT PROPOSAL_VOTE choice {} exceeds maximum {}",
                self.choice, MAX_OPTIONS_COUNT
            )));
        }
        Ok(())
    }

    /// Encode into the exact 39-byte `MCVT` v1 `AnyData` payload.
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        self.validate_static()?;
        let mut out = Vec::with_capacity(PROPOSAL_VOTE_LEN);
        out.extend_from_slice(&MCVT_MAGIC);
        out.push(MCVT_VERSION);
        out.push(OPCODE_PROPOSAL_VOTE);
        out.extend_from_slice(&self.proposal_id);
        out.push(self.choice);
        debug_assert_eq!(out.len(), PROPOSAL_VOTE_LEN);
        Ok(out)
    }

    /// Decode a 39-byte `MCVT` v1 `PROPOSAL_VOTE` payload.
    pub fn decode(data: &[u8]) -> Result<Self, WireError> {
        if data.len() != PROPOSAL_VOTE_LEN {
            return Err(WireError::InvalidPayload(format!(
                "MCVT PROPOSAL_VOTE must be {} bytes, got {}",
                PROPOSAL_VOTE_LEN,
                data.len()
            )));
        }
        if data[0..4] != MCVT_MAGIC {
            return Err(WireError::InvalidPayload("invalid MCVT magic".to_string()));
        }
        if data[4] != MCVT_VERSION {
            return Err(WireError::InvalidPayload(format!(
                "unsupported MCVT version {}",
                data[4]
            )));
        }
        if data[5] != OPCODE_PROPOSAL_VOTE {
            return Err(WireError::InvalidPayload(format!(
                "expected MCVT opcode 0x{:02x}, got 0x{:02x}",
                OPCODE_PROPOSAL_VOTE, data[5]
            )));
        }
        let mut proposal_id = [0u8; 32];
        proposal_id.copy_from_slice(&data[6..38]);
        let choice = data[38];

        let msg = Self {
            proposal_id,
            choice,
        };
        msg.validate_static()?;
        Ok(msg)
    }
}

/// Decoded Tier 1 `MCVT` v1 voting message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McvtMessage {
    ProposalCreate(ProposalCreate),
    ProposalVote(ProposalVote),
}

impl McvtMessage {
    /// Encode to raw `AnyData` bytes.
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        match self {
            McvtMessage::ProposalCreate(c) => c.encode(),
            McvtMessage::ProposalVote(v) => v.encode(),
        }
    }

    /// Decode raw `AnyData` bytes starting with `"MCVT"`.
    pub fn decode(data: &[u8]) -> Result<Self, WireError> {
        if data.len() < 6 {
            return Err(WireError::InvalidPayload(format!(
                "MCVT payload too short: {} bytes",
                data.len()
            )));
        }
        if data[0..4] != MCVT_MAGIC {
            return Err(WireError::InvalidPayload("invalid MCVT magic".to_string()));
        }
        if data[4] != MCVT_VERSION {
            return Err(WireError::InvalidPayload(format!(
                "unsupported MCVT version {}",
                data[4]
            )));
        }
        match data[5] {
            OPCODE_PROPOSAL_CREATE => Ok(McvtMessage::ProposalCreate(ProposalCreate::decode(data)?)),
            OPCODE_PROPOSAL_VOTE => Ok(McvtMessage::ProposalVote(ProposalVote::decode(data)?)),
            op => Err(WireError::InvalidPayload(format!(
                "unknown MCVT opcode 0x{:02x}",
                op
            ))),
        }
    }

    /// Wrap this `MCVT` message in an `OmniPayload::AnyData` (Type 200).
    pub fn to_anydata_payload(&self) -> Result<OmniPayload, WireError> {
        Ok(OmniPayload::AnyData {
            data: self.encode()?,
        })
    }

    /// Inspect an `OmniPayload`; returns `None` if it is not an `AnyData` payload
    /// carrying the `"MCVT"` magic prefix, or `Some(Result)` if it is an `MCVT` payload.
    pub fn from_anydata_payload(payload: &OmniPayload) -> Option<Result<Self, WireError>> {
        match payload {
            OmniPayload::AnyData { data } if data.len() >= 4 && data[0..4] == MCVT_MAGIC => {
                Some(Self::decode(data))
            }
            _ => None,
        }
    }
}

/// Convert a 64-character hex txid string (Bitcoin display / big-endian order, e.g. `tx.txid_hex()`)
/// into 32 display-order proposal ID bytes.
pub fn proposal_id_from_hex(s: &str) -> Result<[u8; 32], WireError> {
    let bytes = hex::decode(s)?;
    if bytes.len() != 32 {
        return Err(WireError::InvalidHex(format!(
            "proposal_id must be 32 bytes (64 hex chars), got {} bytes",
            bytes.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Format a 32-byte proposal ID as 64 lowercase hex characters.
pub fn proposal_id_to_hex(id: &[u8; 32]) -> String {
    hex::encode(id)
}

/// Map `Network` to its canonical `DAC-VOTING-DESIGN.md` §3.2 network tag.
pub fn network_tag(network: Network) -> &'static str {
    match network {
        Network::Mainnet => "mainnet",
        Network::Testnet => "testnet",
        Network::Regtest => "regtest",
    }
}

/// Compute the deterministic, length-prefixed, domain-separated off-chain ballot digest
/// defined in `doc/mastercoin/DAC-VOTING-DESIGN.md` §3.2:
///
/// ```text
/// SHA256(
///     "Mastercoin:DACVote:v1" ||
///     len_u8(network_tag) || network_tag ||
///     proposal_id (32B) ||
///     len_u8(voter_address_utf8) || voter_address_utf8 ||
///     choice (u8) ||
///     nonce (u64 BE)
/// )
/// ```
pub fn offchain_ballot_digest(
    net_tag: &str,
    proposal_id: &[u8; 32],
    voter_address: &str,
    choice: u8,
    nonce: u64,
) -> Result<[u8; 32], WireError> {
    match net_tag {
        "mainnet" | "testnet" | "signet" | "regtest" => {}
        other => return Err(WireError::UnsupportedNetwork(other.to_string())),
    }
    if voter_address.is_empty() || voter_address.len() > u8::MAX as usize {
        return Err(WireError::InvalidAddress(format!(
            "voter_address length {} out of range 1..=255",
            voter_address.len()
        )));
    }
    if choice > MAX_OPTIONS_COUNT {
        return Err(WireError::InvalidPayload(format!(
            "offchain ballot choice {} exceeds maximum {}",
            choice, MAX_OPTIONS_COUNT
        )));
    }

    let mut hasher = Sha256::new();
    hasher.update(OFFCHAIN_BALLOT_DOMAIN);
    hasher.update(&[net_tag.len() as u8]);
    hasher.update(net_tag.as_bytes());
    hasher.update(proposal_id);
    hasher.update(&[voter_address.len() as u8]);
    hasher.update(voter_address.as_bytes());
    hasher.update(&[choice]);
    hasher.update(&nonce.to_be_bytes());
    Ok(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::script::omni_class_c_script;

    #[test]
    fn test_proposal_create_roundtrip_and_class_c_fit() {
        let hash = [0xAB; 32];
        let create = ProposalCreate {
            property_id: 31,
            snapshot_height: 850_000,
            close_height: 851_008,
            options_count: 3,
            quorum_bps: 2_000,
            threshold_bps: 6_667,
            flags: FLAG_ALLOW_OFFCHAIN_BALLOTS | FLAG_INCLUDE_RESERVES,
            proposal_hash: hash,
            min_proposer_bps: 100,
        };
        let encoded = create.encode().unwrap();
        assert_eq!(encoded.len(), PROPOSAL_CREATE_LEN);
        assert_eq!(&encoded[0..4], b"MCVT");
        assert_eq!(encoded[4], 1);
        assert_eq!(encoded[5], 0x01);
        assert_eq!(&encoded[6..10], &31u32.to_be_bytes());
        assert_eq!(&encoded[10..14], &850_000u32.to_be_bytes());
        assert_eq!(&encoded[14..18], &851_008u32.to_be_bytes());
        assert_eq!(encoded[18], 3);
        assert_eq!(&encoded[19..21], &2_000u16.to_be_bytes());
        assert_eq!(&encoded[21..23], &6_667u16.to_be_bytes());
        assert_eq!(encoded[23], 0x03);
        assert_eq!(&encoded[24..56], &hash);
        assert_eq!(&encoded[56..58], &100u16.to_be_bytes());

        let decoded = McvtMessage::decode(&encoded).unwrap();
        assert_eq!(decoded, McvtMessage::ProposalCreate(create.clone()));

        // Fits comfortably inside the 80-byte Class C OP_RETURN relay limit (66 bytes payload).
        let omni_payload = decoded.to_anydata_payload().unwrap();
        let raw_omni = omni_payload.encode();
        assert_eq!(raw_omni.len(), 4 + PROPOSAL_CREATE_LEN);
        let spk = omni_class_c_script(&raw_omni, true).unwrap();
        assert!(spk.len() <= 83);

        // Round-trip through OmniPayload::decode -> McvtMessage::from_anydata_payload.
        let omni_dec = OmniPayload::decode(&raw_omni).unwrap();
        let mcvt_dec = McvtMessage::from_anydata_payload(&omni_dec).unwrap().unwrap();
        assert_eq!(mcvt_dec, McvtMessage::ProposalCreate(create));
    }

    #[test]
    fn test_proposal_vote_roundtrip_and_class_c_fit() {
        let pid = proposal_id_from_hex(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        )
        .unwrap();
        assert_eq!(
            proposal_id_to_hex(&pid),
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        );

        let vote = ProposalVote {
            proposal_id: pid,
            choice: 1,
        };
        let encoded = vote.encode().unwrap();
        assert_eq!(encoded.len(), PROPOSAL_VOTE_LEN);
        assert_eq!(&encoded[0..4], b"MCVT");
        assert_eq!(encoded[4], 1);
        assert_eq!(encoded[5], 0x02);
        assert_eq!(&encoded[6..38], &pid);
        assert_eq!(encoded[38], 1);

        let decoded = McvtMessage::decode(&encoded).unwrap();
        assert_eq!(decoded, McvtMessage::ProposalVote(vote));

        let omni_payload = decoded.to_anydata_payload().unwrap();
        let spk = omni_class_c_script(&omni_payload.encode(), true).unwrap();
        assert!(spk.len() <= 83);
    }

    #[test]
    fn test_non_mcvt_anydata_is_ignored_cleanly() {
        let plain = OmniPayload::AnyData {
            data: b"hello world".to_vec(),
        };
        assert!(McvtMessage::from_anydata_payload(&plain).is_none());

        let short = OmniPayload::AnyData {
            data: b"MCV".to_vec(),
        };
        assert!(McvtMessage::from_anydata_payload(&short).is_none());
    }

    #[test]
    fn test_validation_rejects_invalid_fields_reserved_flags_and_trailing_bytes() {
        let valid = ProposalCreate {
            property_id: 1,
            snapshot_height: 100,
            close_height: 200,
            options_count: 2,
            quorum_bps: 1000,
            threshold_bps: 5001,
            flags: 0,
            proposal_hash: [0x11; 32],
            min_proposer_bps: 0,
        };

        // property_id == 0
        let mut bad = valid.clone();
        bad.property_id = 0;
        assert!(bad.encode().is_err());

        // close_height <= snapshot_height
        let mut bad = valid.clone();
        bad.close_height = 100;
        assert!(bad.encode().is_err());

        // options_count < 2 or > 16
        let mut bad = valid.clone();
        bad.options_count = 1;
        assert!(bad.encode().is_err());
        bad.options_count = 17;
        assert!(bad.encode().is_err());

        // quorum_bps > 10000
        let mut bad = valid.clone();
        bad.quorum_bps = 10_001;
        assert!(bad.encode().is_err());

        // threshold_bps < 5001 or > 10000
        let mut bad = valid.clone();
        bad.threshold_bps = 5_000;
        assert!(bad.encode().is_err());
        bad.threshold_bps = 10_001;
        assert!(bad.encode().is_err());

        // reserved flag bit set (bit 2 = 0x04)
        let mut bad = valid.clone();
        bad.flags = 0x04;
        assert!(bad.encode().is_err());

        // min_proposer_bps > 10000
        let mut bad = valid.clone();
        bad.min_proposer_bps = 10_001;
        assert!(bad.encode().is_err());

        // Trailing garbage byte rejected on decode
        let mut with_extra = valid.encode().unwrap();
        with_extra.push(0x00);
        assert!(McvtMessage::decode(&with_extra).is_err());

        // Bad version / opcode
        let mut bad_ver = valid.encode().unwrap();
        bad_ver[4] = 2;
        assert!(McvtMessage::decode(&bad_ver).is_err());

        let mut bad_op = valid.encode().unwrap();
        bad_op[5] = 0x03;
        assert!(McvtMessage::decode(&bad_op).is_err());

        // Vote choice > 16 rejected
        let bad_vote = ProposalVote {
            proposal_id: [0x22; 32],
            choice: 17,
        };
        assert!(bad_vote.encode().is_err());
    }

    #[test]
    fn test_offchain_ballot_digest_domain_separation_and_determinism() {
        let pid = [0x42; 32];
        let d_main = offchain_ballot_digest("mainnet", &pid, "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", 1, 7).unwrap();
        let d_signet = offchain_ballot_digest("signet", &pid, "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", 1, 7).unwrap();
        let d_nonce = offchain_ballot_digest("mainnet", &pid, "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", 1, 8).unwrap();
        let d_choice = offchain_ballot_digest("mainnet", &pid, "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", 2, 7).unwrap();

        assert_ne!(d_main, d_signet);
        assert_ne!(d_main, d_nonce);
        assert_ne!(d_main, d_choice);
        assert_eq!(
            d_main,
            offchain_ballot_digest(network_tag(Network::Mainnet), &pid, "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", 1, 7).unwrap()
        );

        // Reject unsupported network tags, empty addresses, and invalid choices
        assert!(offchain_ballot_digest("devnet", &pid, "1abc", 1, 0).is_err());
        assert!(offchain_ballot_digest("mainnet", &pid, "", 1, 0).is_err());
        assert!(offchain_ballot_digest("mainnet", &pid, "1abc", 17, 0).is_err());
    }
}
