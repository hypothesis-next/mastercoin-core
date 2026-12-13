//! Bitcoin P2PKH / P2SH address encoding, decoding, and scriptPubKey conversion.

use crate::base58;
use crate::error::WireError;
use crate::hash::hash160;
use crate::script;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    Mainnet,
    Testnet,
    Regtest,
}

impl Network {
    pub fn from_str_name(s: &str) -> Result<Self, WireError> {
        match s.to_ascii_lowercase().as_str() {
            "main" | "mainnet" => Ok(Network::Mainnet),
            "test" | "testnet" | "signet" => Ok(Network::Testnet),
            "regtest" => Ok(Network::Regtest),
            other => Err(WireError::UnsupportedNetwork(other.to_string())),
        }
    }

    pub fn p2pkh_version(self) -> u8 {
        match self {
            Network::Mainnet => 0x00,
            Network::Testnet | Network::Regtest => 0x6f,
        }
    }

    pub fn p2sh_version(self) -> u8 {
        match self {
            Network::Mainnet => 0x05,
            Network::Testnet | Network::Regtest => 0xc4,
        }
    }

    pub fn wif_version(self) -> u8 {
        match self {
            Network::Mainnet => 0x80,
            Network::Testnet | Network::Regtest => 0xef,
        }
    }

    pub fn bech32_hrp(self) -> &'static str {
        match self {
            Network::Mainnet => "bc",
            Network::Testnet => "tb",
            Network::Regtest => "bcrt",
        }
    }
}

/// Omni witness v0 version byte (`WITNESS_V0_BYTE` in `src/omnicore/rules.h:56`).
pub const OMNI_WITNESS_V0_BYTE: u8 = 0xFF;

/// Omni witness v1 Taproot version byte (`WITNESS_V1_BYTE` in `src/omnicore/rules.h:57`).
pub const OMNI_WITNESS_V1_BYTE: u8 = 0xFE;

/// BIP-350 Bech32m checksum constant for witness version >= 1.
const BECH32M_CONST: u32 = 0x2bc8_30a3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddressKind {
    P2pkh([u8; 20]),
    P2sh([u8; 20]),
    P2wpkh([u8; 20]),
    P2wsh([u8; 32]),
    P2tr([u8; 32]),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Address {
    pub network: Network,
    pub kind: AddressKind,
}

const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn bech32_polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let mut chk: u32 = 1;
    for &v in values {
        let top = chk >> 25;
        chk = ((chk & 0x1ffffff) << 5) ^ (v as u32);
        for (i, &g) in GEN.iter().enumerate() {
            if (top >> i) & 1 != 0 {
                chk ^= g;
            }
        }
    }
    chk
}

fn bech32_hrp_expand(hrp: &str) -> Vec<u8> {
    let mut ret = Vec::with_capacity(hrp.len() * 2 + 1);
    for b in hrp.bytes() {
        ret.push(b >> 5);
    }
    ret.push(0);
    for b in hrp.bytes() {
        ret.push(b & 31);
    }
    ret
}

fn bech32_convert_bits(data: &[u8], from_bits: u32, to_bits: u32, pad: bool) -> Result<Vec<u8>, WireError> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let maxv: u32 = (1 << to_bits) - 1;
    let mut ret = Vec::with_capacity((data.len() * from_bits as usize) / to_bits as usize + 1);
    for &value in data {
        if (value as u32) >> from_bits != 0 {
            return Err(WireError::InvalidAddress("invalid bech32 data value".to_string()));
        }
        acc = (acc << from_bits) | (value as u32);
        bits += from_bits;
        while bits >= to_bits {
            bits -= to_bits;
            ret.push(((acc >> bits) & maxv) as u8);
        }
    }
    if pad {
        if bits > 0 {
            ret.push(((acc << (to_bits - bits)) & maxv) as u8);
        }
    } else if bits >= from_bits || ((acc << (to_bits - bits)) & maxv) != 0 {
        return Err(WireError::InvalidAddress("invalid bech32 padding".to_string()));
    }
    Ok(ret)
}

fn bech32_encode_segwit(hrp: &str, witver: u8, program: &[u8]) -> String {
    let checksum_const = if witver == 0 { 1u32 } else { BECH32M_CONST };
    let mut data = Vec::with_capacity(1 + (program.len() * 8 + 4) / 5);
    data.push(witver);
    data.extend_from_slice(
        &bech32_convert_bits(program, 8, 5, true).expect("8->5 bit conversion is infallible"),
    );
    let mut values = bech32_hrp_expand(hrp);
    values.extend_from_slice(&data);
    values.extend_from_slice(&[0u8; 6]);
    let polymod = bech32_polymod(&values) ^ checksum_const;
    let mut out = String::with_capacity(hrp.len() + 1 + data.len() + 6);
    out.push_str(hrp);
    out.push('1');
    for &d in &data {
        out.push(BECH32_CHARSET[d as usize] as char);
    }
    for i in 0..6 {
        let idx = ((polymod >> (5 * (5 - i))) & 31) as usize;
        out.push(BECH32_CHARSET[idx] as char);
    }
    out
}

fn try_decode_segwit(s: &str) -> Result<Address, WireError> {
    if s.len() < 14 || s.len() > 90 {
        return Err(WireError::InvalidAddress(format!(
            "invalid bech32 address length {}",
            s.len()
        )));
    }
    let has_lower = s.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = s.bytes().any(|b| b.is_ascii_uppercase());
    if has_lower && has_upper {
        return Err(WireError::InvalidAddress(
            "mixed-case bech32 address".to_string(),
        ));
    }
    let lower = s.to_ascii_lowercase();
    let sep = lower
        .rfind('1')
        .ok_or_else(|| WireError::InvalidAddress("missing bech32 separator".to_string()))?;
    if sep < 1 || sep + 7 > lower.len() {
        return Err(WireError::InvalidAddress(
            "invalid bech32 separator position".to_string(),
        ));
    }
    let hrp = &lower[..sep];
    let network = match hrp {
        "bc" => Network::Mainnet,
        "tb" => Network::Testnet,
        "bcrt" => Network::Regtest,
        _ => {
            return Err(WireError::InvalidAddress(format!(
                "unsupported bech32 hrp '{}'",
                hrp
            )))
        }
    };
    let data_part = &lower[sep + 1..];
    let mut data = Vec::with_capacity(data_part.len());
    for b in data_part.bytes() {
        let idx = BECH32_CHARSET
            .iter()
            .position(|&c| c == b)
            .ok_or_else(|| {
                WireError::InvalidAddress(format!("invalid bech32 char '{}'", b as char))
            })?;
        data.push(idx as u8);
    }
    let mut values = bech32_hrp_expand(hrp);
    values.extend_from_slice(&data);
    let polymod = bech32_polymod(&values);
    if polymod != 1 && polymod != BECH32M_CONST {
        return Err(WireError::InvalidAddress(
            "invalid bech32/bech32m checksum".to_string(),
        ));
    }
    let payload_5bit = &data[..data.len() - 6];
    if payload_5bit.is_empty() {
        return Err(WireError::InvalidAddress(
            "empty bech32 witness payload".to_string(),
        ));
    }
    let witver = payload_5bit[0];
    let program = bech32_convert_bits(&payload_5bit[1..], 5, 8, false)?;
    match (witver, polymod, program.len()) {
        (0, 1, 20) => {
            let mut h = [0u8; 20];
            h.copy_from_slice(&program);
            Ok(Address {
                network,
                kind: AddressKind::P2wpkh(h),
            })
        }
        (0, 1, 32) => {
            let mut h = [0u8; 32];
            h.copy_from_slice(&program);
            Ok(Address {
                network,
                kind: AddressKind::P2wsh(h),
            })
        }
        (1, BECH32M_CONST, 32) => {
            let mut xonly = [0u8; 32];
            xonly.copy_from_slice(&program);
            Ok(Address {
                network,
                kind: AddressKind::P2tr(xonly),
            })
        }
        (0, _, _) => Err(WireError::InvalidAddress(
            "witness v0 requires BIP-173 Bech32 checksum and 20/32-byte program".to_string(),
        )),
        (1, _, _) => Err(WireError::InvalidAddress(
            "witness v1 Taproot requires BIP-350 Bech32m checksum and 32-byte x-only key"
                .to_string(),
        )),
        _ => Err(WireError::InvalidAddress(format!(
            "unsupported witness version {} (only v0 P2WPKH/P2WSH and v1 P2TR supported)",
            witver
        ))),
    }
}

impl Address {
    pub fn parse(s: &str) -> Result<Self, WireError> {
        let lower_prefix = s.get(..4).map(|p| p.to_ascii_lowercase());
        if matches!(
            lower_prefix.as_deref(),
            Some("bc1q") | Some("tb1q") | Some("bc1p") | Some("tb1p") | Some("bcrt")
        ) || s.get(..3).map_or(false, |p| {
            p.eq_ignore_ascii_case("bc1") || p.eq_ignore_ascii_case("tb1")
        }) {
            return try_decode_segwit(s);
        }

        let payload = base58::decode_check(s)?;
        if payload.len() != 21 {
            return Err(WireError::InvalidAddress(format!(
                "expected 21 decoded bytes, got {}",
                payload.len()
            )));
        }
        let ver = payload[0];
        let mut hash = [0u8; 20];
        hash.copy_from_slice(&payload[1..21]);
        match ver {
            0x00 => Ok(Address {
                network: Network::Mainnet,
                kind: AddressKind::P2pkh(hash),
            }),
            0x05 => Ok(Address {
                network: Network::Mainnet,
                kind: AddressKind::P2sh(hash),
            }),
            0x6f => Ok(Address {
                network: Network::Testnet,
                kind: AddressKind::P2pkh(hash),
            }),
            0xc4 => Ok(Address {
                network: Network::Testnet,
                kind: AddressKind::P2sh(hash),
            }),
            _ => Err(WireError::InvalidAddress(format!(
                "unsupported base58 version byte 0x{:02x}",
                ver
            ))),
        }
    }

    /// Encode a P2PKH address from a compressed 33-byte public key.
    pub fn p2pkh_from_pubkey(pubkey: &[u8; 33], network: Network) -> Self {
        Address {
            network,
            kind: AddressKind::P2pkh(hash160(pubkey)),
        }
    }

    /// Encode a P2SH-P2WPKH (`3...` / `2...`) address from a compressed 33-byte public key.
    pub fn p2sh_p2wpkh_from_pubkey(pubkey: &[u8; 33], network: Network) -> Self {
        let redeem = script::p2sh_p2wpkh_redeem_script(&hash160(pubkey));
        Address {
            network,
            kind: AddressKind::P2sh(hash160(&redeem)),
        }
    }

    /// Encode a native SegWit v0 P2WPKH (`bc1q...` / `tb1q...` / `bcrt1q...`) address
    /// from a compressed 33-byte public key.
    pub fn p2wpkh_from_pubkey(pubkey: &[u8; 33], network: Network) -> Self {
        Address {
            network,
            kind: AddressKind::P2wpkh(hash160(pubkey)),
        }
    }

    /// Encode a Taproot (SegWit v1, BIP-341/350) P2TR (`bc1p...` / `tb1p...` / `bcrt1p...`)
    /// address from a 32-byte x-only tweaked output public key.
    pub fn p2tr_from_xonly(xonly_output_key: &[u8; 32], network: Network) -> Self {
        Address {
            network,
            kind: AddressKind::P2tr(*xonly_output_key),
        }
    }

    /// Encode this address to its canonical string representation (Base58Check for
    /// P2PKH/P2SH, BIP-173 Bech32 for P2WPKH/P2WSH, BIP-350 Bech32m for P2TR).
    pub fn encode(&self) -> String {
        match self.kind {
            AddressKind::P2pkh(h) => {
                let mut payload = [0u8; 21];
                payload[0] = self.network.p2pkh_version();
                payload[1..].copy_from_slice(&h);
                base58::encode_check(&payload)
            }
            AddressKind::P2sh(h) => {
                let mut payload = [0u8; 21];
                payload[0] = self.network.p2sh_version();
                payload[1..].copy_from_slice(&h);
                base58::encode_check(&payload)
            }
            AddressKind::P2wpkh(h) => bech32_encode_segwit(self.network.bech32_hrp(), 0, &h),
            AddressKind::P2wsh(h) => bech32_encode_segwit(self.network.bech32_hrp(), 0, &h),
            AddressKind::P2tr(x) => bech32_encode_segwit(self.network.bech32_hrp(), 1, &x),
        }
    }

    /// Backwards-compatible alias for [`Address::encode`].
    pub fn to_base58(&self) -> String {
        self.encode()
    }

    /// Returns the 21-byte `[version || hash160]` encoding used by Omni payloads
    /// (e.g. `CreatePayload_FreezeTokens` / `AddressToBytes` in `createpayload.cpp`).
    /// For 32-byte witness programs (`P2wsh`, `P2tr`), use [`Address::to_omni_witness_address_bytes`].
    pub fn to_omni_address_bytes(&self) -> [u8; 21] {
        let mut out = [0u8; 21];
        match self.kind {
            AddressKind::P2pkh(h) => {
                out[0] = self.network.p2pkh_version();
                out[1..].copy_from_slice(&h);
            }
            AddressKind::P2sh(h) => {
                out[0] = self.network.p2sh_version();
                out[1..].copy_from_slice(&h);
            }
            AddressKind::P2wpkh(h) => {
                out[0] = OMNI_WITNESS_V0_BYTE;
                out[1..].copy_from_slice(&h);
            }
            AddressKind::P2wsh(_) | AddressKind::P2tr(_) => {
                panic!("P2WSH/P2TR requires 33-byte witness encoding; use to_omni_witness_address_bytes");
            }
        }
        out
    }

    /// Returns the 33-byte `[WITNESS_V0_BYTE || sha256]` (P2WSH) or
    /// `[WITNESS_V1_BYTE || xonly]` (P2TR) encoding for Omni freeze/unfreeze payloads.
    pub fn to_omni_witness_address_bytes(&self) -> Option<[u8; 33]> {
        match self.kind {
            AddressKind::P2wsh(h) => {
                let mut out = [0u8; 33];
                out[0] = OMNI_WITNESS_V0_BYTE;
                out[1..].copy_from_slice(&h);
                Some(out)
            }
            AddressKind::P2tr(x) => {
                let mut out = [0u8; 33];
                out[0] = OMNI_WITNESS_V1_BYTE;
                out[1..].copy_from_slice(&x);
                Some(out)
            }
            _ => None,
        }
    }

    pub fn script_pubkey(&self) -> Vec<u8> {
        match self.kind {
            AddressKind::P2pkh(h) => script::p2pkh_script_pubkey(&h),
            AddressKind::P2sh(h) => script::p2sh_script_pubkey(&h),
            AddressKind::P2wpkh(h) => script::p2wpkh_script_pubkey(&h),
            AddressKind::P2wsh(h) => script::p2wsh_script_pubkey(&h),
            AddressKind::P2tr(x) => script::p2tr_script_pubkey(&x),
        }
    }

    pub fn is_p2sh(&self) -> bool {
        matches!(self.kind, AddressKind::P2sh(_))
    }

    pub fn is_witness(&self) -> bool {
        matches!(
            self.kind,
            AddressKind::P2wpkh(_) | AddressKind::P2wsh(_) | AddressKind::P2tr(_)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bech32_v0_bip173_vectors_and_rejections() {
        // BIP-173 official mainnet P2WPKH vector
        let addr = Address::parse("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").unwrap();
        assert_eq!(addr.network, Network::Mainnet);
        assert!(addr.is_witness());
        assert_eq!(addr.encode(), "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
        assert_eq!(addr.script_pubkey().len(), 22);
        assert_eq!(addr.script_pubkey()[0], 0x00);
        assert_eq!(addr.script_pubkey()[1], 20);

        // BIP-173 official testnet P2WSH vector
        let p2wsh = Address::parse(
            "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7",
        )
        .unwrap();
        assert_eq!(p2wsh.network, Network::Testnet);
        assert_eq!(p2wsh.script_pubkey().len(), 34);
        assert_eq!(
            p2wsh.encode(),
            "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7"
        );
        assert_eq!(p2wsh.to_omni_witness_address_bytes().unwrap()[0], OMNI_WITNESS_V0_BYTE);

        // BIP-350 official mainnet Taproot (P2TR) vector
        let p2tr = Address::parse(
            "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
        )
        .unwrap();
        assert_eq!(p2tr.network, Network::Mainnet);
        assert!(p2tr.is_witness());
        assert_eq!(
            p2tr.encode(),
            "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"
        );
        assert_eq!(p2tr.script_pubkey().len(), 34);
        assert_eq!(p2tr.script_pubkey()[0], 0x51);
        assert_eq!(p2tr.script_pubkey()[1], 32);
        assert_eq!(p2tr.to_omni_witness_address_bytes().unwrap()[0], OMNI_WITNESS_V1_BYTE);

        // BIP-350 official testnet Taproot (P2TR) vector
        let tb_p2tr = Address::parse(
            "tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c",
        )
        .unwrap();
        assert_eq!(tb_p2tr.network, Network::Testnet);
        assert_eq!(
            tb_p2tr.encode(),
            "tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c"
        );

        // Regtest P2WPKH & P2TR roundtrips
        let pk = [0x02u8; 33];
        let rt = Address::p2wpkh_from_pubkey(&pk, Network::Regtest);
        let rt_str = rt.encode();
        assert!(rt_str.starts_with("bcrt1q"));
        assert_eq!(Address::parse(&rt_str).unwrap(), rt);

        let xonly = [0x11u8; 32];
        let rt_tr = Address::p2tr_from_xonly(&xonly, Network::Regtest);
        let rt_tr_str = rt_tr.encode();
        assert!(rt_tr_str.starts_with("bcrt1p"));
        assert_eq!(Address::parse(&rt_tr_str).unwrap(), rt_tr);

        // Reject mixed case, bad checksum, wrong Bech32/Bech32m checksum for witness version,
        // unsupported witness v2, and multi-byte UTF-8 without panicking
        assert!(Address::parse("bc1Qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").is_err());
        assert!(Address::parse("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5").is_err());
        // v1 encoded with legacy Bech32 (const=1) instead of Bech32m must be rejected
        assert!(Address::parse("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd").is_err());
        // v0 encoded with Bech32m instead of Bech32 must be rejected
        assert!(Address::parse("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh").is_err());
        // Witness v2 unsupported
        assert!(Address::parse("bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs").is_err());
        assert!(Address::parse("a€").is_err());
        assert!(Address::parse("🦀bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").is_err());
    }
}
