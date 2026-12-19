//! Bitcoin transaction & Omni Class C extraction matching `src/omnicore/omnicore.cpp`.

use std::collections::BTreeMap;

use mastercoin_wire::address::{OMNI_WITNESS_V0_BYTE, OMNI_WITNESS_V1_BYTE};
use mastercoin_wire::script::{
    extract_tx_omni_class_c_payload, OP_0, OP_1, OP_CHECKSIG, OP_DUP, OP_EQUAL, OP_EQUALVERIFY,
    OP_HASH160,
};
use mastercoin_wire::{Address, AddressKind, Network, OmniPayload, Transaction};

/// Mainnet Exodus HASH160 (`1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P`).
const EXODUS_MAINNET_PKH: [u8; 20] = [
    0x94, 0x6c, 0xb2, 0xe0, 0x80, 0x75, 0xbc, 0xba, 0xf1, 0x57, 0xe4, 0x7b, 0xcb, 0x67, 0xeb, 0x2b,
    0x23, 0x39, 0xd2, 0x42,
];

/// Testnet/regtest Exodus HASH160 (`mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv`).
const EXODUS_TESTNET_PKH: [u8; 20] = [
    0x64, 0x3c, 0xe1, 0x2b, 0x15, 0x90, 0x63, 0x30, 0x77, 0xb8, 0x62, 0x03, 0x16, 0xf4, 0x3a, 0x93,
    0x62, 0xef, 0x18, 0xe5,
];

pub fn is_exodus_address(addr: &Address) -> bool {
    match addr.kind {
        AddressKind::P2pkh(h) => h == EXODUS_MAINNET_PKH || h == EXODUS_TESTNET_PKH,
        _ => false,
    }
}

/// Activation height for an address type on `network`, mirroring
/// `src/omnicore/rules.cpp` consensus params (`None` = `NEVER_ACTIVATED_BLOCK`).
/// Mainnet: PUBKEYHASH 0, SCRIPTHASH 322000, WITNESS_V0/V1 never; every other
/// network in `Network` (testnet/signet, regtest): all 0.
fn activation_block(kind: &AddressKind, network: Network) -> Option<u32> {
    match kind {
        AddressKind::P2pkh(_) => Some(0),
        AddressKind::P2sh(_) => Some(if network == Network::Mainnet { 322_000 } else { 0 }),
        AddressKind::P2wpkh(_) | AddressKind::P2wsh(_) | AddressKind::P2tr(_) => {
            if network == Network::Mainnet { None } else { Some(0) }
        }
    }
}

/// Mirror of `IsAllowedOutputType` (`rules.cpp`) for the address-bearing
/// output types [`script_pubkey_to_address`] can produce.
pub fn is_allowed_output_type(kind: &AddressKind, network: Network, block_height: u32) -> bool {
    activation_block(kind, network).map_or(false, |h| h <= block_height)
}

/// Mirror of `IsAllowedInputType` (`rules.cpp`) for the same types; the
/// activation heights coincide with the output side for these types.
pub fn is_allowed_input_type(kind: &AddressKind, network: Network, block_height: u32) -> bool {
    activation_block(kind, network).map_or(false, |h| h <= block_height)
}

/// Convert a standard Bitcoin `scriptPubKey` (`P2PKH`, `P2SH`, `P2WPKH`, `P2WSH`, `P2TR`)
/// into its canonical `Address` for `network`.
pub fn script_pubkey_to_address(spk: &[u8], network: Network) -> Option<Address> {
    if spk.len() == 25
        && spk[0] == OP_DUP
        && spk[1] == OP_HASH160
        && spk[2] == 20
        && spk[23] == OP_EQUALVERIFY
        && spk[24] == OP_CHECKSIG
    {
        let mut h = [0u8; 20];
        h.copy_from_slice(&spk[3..23]);
        return Some(Address {
            network,
            kind: AddressKind::P2pkh(h),
        });
    }
    if spk.len() == 23 && spk[0] == OP_HASH160 && spk[1] == 20 && spk[22] == OP_EQUAL {
        let mut h = [0u8; 20];
        h.copy_from_slice(&spk[2..22]);
        return Some(Address {
            network,
            kind: AddressKind::P2sh(h),
        });
    }
    if spk.len() == 22 && spk[0] == OP_0 && spk[1] == 20 {
        let mut h = [0u8; 20];
        h.copy_from_slice(&spk[2..22]);
        return Some(Address {
            network,
            kind: AddressKind::P2wpkh(h),
        });
    }
    if spk.len() == 34 && spk[0] == OP_0 && spk[1] == 32 {
        let mut h = [0u8; 32];
        h.copy_from_slice(&spk[2..34]);
        return Some(Address {
            network,
            kind: AddressKind::P2wsh(h),
        });
    }
    if spk.len() == 34 && spk[0] == OP_1 && spk[1] == 32 {
        let mut x = [0u8; 32];
        x.copy_from_slice(&spk[2..34]);
        return Some(Address {
            network,
            kind: AddressKind::P2tr(x),
        });
    }
    None
}

/// Decode Omni's 21-byte or 33-byte address encoding used in Type 185/186 Freeze/Unfreeze payloads.
pub fn decode_omni_address_bytes(bytes: &[u8], network: Network) -> Option<Address> {
    match (bytes.first().copied(), bytes.len()) {
        (Some(0x00), 21) if network == Network::Mainnet => {
            let mut h = [0u8; 20];
            h.copy_from_slice(&bytes[1..21]);
            Some(Address {
                network,
                kind: AddressKind::P2pkh(h),
            })
        }
        (Some(0x05), 21) if network == Network::Mainnet => {
            let mut h = [0u8; 20];
            h.copy_from_slice(&bytes[1..21]);
            Some(Address {
                network,
                kind: AddressKind::P2sh(h),
            })
        }
        (Some(0x6f), 21) if network != Network::Mainnet => {
            let mut h = [0u8; 20];
            h.copy_from_slice(&bytes[1..21]);
            Some(Address {
                network,
                kind: AddressKind::P2pkh(h),
            })
        }
        (Some(0xc4), 21) if network != Network::Mainnet => {
            let mut h = [0u8; 20];
            h.copy_from_slice(&bytes[1..21]);
            Some(Address {
                network,
                kind: AddressKind::P2sh(h),
            })
        }
        (Some(v), 21) if v == OMNI_WITNESS_V0_BYTE => {
            let mut h = [0u8; 20];
            h.copy_from_slice(&bytes[1..21]);
            Some(Address {
                network,
                kind: AddressKind::P2wpkh(h),
            })
        }
        (Some(v), 33) if v == OMNI_WITNESS_V0_BYTE => {
            let mut h = [0u8; 32];
            h.copy_from_slice(&bytes[1..33]);
            Some(Address {
                network,
                kind: AddressKind::P2wsh(h),
            })
        }
        (Some(v), 33) if v == OMNI_WITNESS_V1_BYTE => {
            let mut x = [0u8; 32];
            x.copy_from_slice(&bytes[1..33]);
            Some(Address {
                network,
                kind: AddressKind::P2tr(x),
            })
        }
        _ => None,
    }
}

/// Extracted Omni Class C transaction ready for state-machine application.
#[derive(Debug, Clone)]
pub struct ParsedOmniTx {
    pub txid: String,
    pub sender: String,
    /// Highest-vout spendable non-Exodus output address (`strReference` in `omnicore.cpp`).
    pub reference: Option<String>,
    /// Map of `vout_idx -> address` for `SendToMany` (`addValidStmAddress` in `omnicore.cpp:986`).
    pub stm_outputs: BTreeMap<u8, String>,
    pub payload: OmniPayload,
    /// Raw Class C payload bytes exactly as they appeared on chain (without the 4-byte
    /// `"omni"` marker). Decode+re-encode does not round-trip for every historical
    /// payload (e.g. version 0 DEx sells gain a `sub_action` byte, trailing bytes are
    /// dropped), so `omni_getpayload` serves these bytes, matching `omnicored`.
    pub raw_payload: Vec<u8>,
}

/// Extract an Omni Class C transaction from a decoded Bitcoin `Transaction`
/// at `block_height`, applying the same input/output allow-list gates as
/// `omnicored` (`IsAllowedInputType` / `IsAllowedOutputType`, `rules.cpp`).
///
/// Returns `Ok(None)` if the transaction does not carry an `"omni"` Class C
/// `OP_RETURN`, or if the sender's input type is not allowed at this height
/// (`omnicore.cpp` -109: not an Omni transaction).
pub fn parse_class_c_tx(
    tx: &Transaction,
    sender: String,
    network: Network,
    block_height: u32,
) -> Result<Option<ParsedOmniTx>, String> {
    let Some((_opret_vout, raw_payload)) = extract_tx_omni_class_c_payload(tx) else {
        return Ok(None);
    };
    // F-3: sender input-type gate (vin[0] prevout type must be allowed).
    if let Ok(sender_addr) = Address::parse(&sender) {
        if !is_allowed_input_type(&sender_addr.kind, network, block_height) {
            return Ok(None);
        }
    }
    let payload = OmniPayload::decode(&raw_payload).map_err(|e| e.to_string())?;

    let mut non_exodus_outputs: Vec<String> = Vec::new();
    let mut stm_outputs = BTreeMap::new();
    for (vout_idx, txo) in tx.outputs.iter().enumerate() {
        if let Some(addr) = script_pubkey_to_address(&txo.script_pubkey, network) {
            // F-1: output allow-list gate, as in omnicore.cpp's address_data loop.
            if !is_allowed_output_type(&addr.kind, network, block_height) {
                continue;
            }
            if is_exodus_address(&addr) {
                continue;
            }
            let encoded = addr.encode();
            if vout_idx <= u8::MAX as usize {
                stm_outputs.insert(vout_idx as u8, encoded.clone());
            }
            non_exodus_outputs.push(encoded);
        }
    }

    // Exact parity with `src/omnicore/omnicore.cpp:1096-1126`:
    // If there are >= 2 non-Exodus spendable outputs, ignore the first output paying `sender`
    // as BTC change (`changeRemoved = true`), then pick the highest-vout remaining output.
    let reference = if non_exodus_outputs.len() <= 1 {
        non_exodus_outputs.into_iter().next()
    } else {
        let mut change_removed = false;
        let mut selected: Option<String> = None;
        for addr in non_exodus_outputs {
            if !change_removed && addr == sender {
                change_removed = true;
                continue;
            }
            selected = Some(addr);
        }
        selected
    };

    Ok(Some(ParsedOmniTx {
        txid: tx.txid_hex(),
        sender,
        reference,
        stm_outputs,
        payload,
        raw_payload,
    }))
}
