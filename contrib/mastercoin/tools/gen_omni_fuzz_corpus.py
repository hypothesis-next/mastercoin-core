#!/usr/bin/env python3
"""Generate seed corpora for Mastercoin Core's Omni parser libFuzzer targets.

Populates:
  <out_dir>/omni_payload_parse/  -- golden payload vectors from create_payload_tests.cpp
  <out_dir>/omni_script_parse/   -- P2PKH, P2SH, multisig, Class C OP_RETURN, QSB bare scripts, addresses
  <out_dir>/omni_parse_tx/       -- complete serialized Bitcoin transactions with Omni Class C payloads
"""

from __future__ import annotations

import argparse
import os
import struct
from pathlib import Path

# Golden payload vectors from src/omnicore/test/create_payload_tests.cpp
PAYLOAD_VECTORS_HEX = [
    ("simple_send", "00000000000000010000000005f5e100"),
    ("send_to_owners_v0", "00000003000000010000000005f5e100"),
    ("send_to_owners_v1", "00010003000000010000000005f5e10000000003"),
    ("send_all", "0000000402"),
    ("send_to_many_1", "000000070000000101010000000005f5e100"),
    ("send_to_many_3", "000000070000001f03010000000077359400020000000059682f000400000000b2d05e00"),
    ("dex_sell", "00010014000000010000000005f5e1000000000001312d000a000000000000271001"),
    ("dex_accept", "00000016000000010000000007bfa480"),
    ("metadex_trade", "0000001900000001000000000ee6b2800000001f000000012a05f200"),
    ("metadex_cancel_price", "0000001a00000001000000000ee6b2800000001f000000012a05f200"),
    ("metadex_cancel_pair", "0000001b000000010000001f"),
    ("metadex_cancel_eco", "0000001c01"),
    (
        "issuance_fixed",
        "0000003201000100000000436f6d70616e69657300426974636f696e204d696e696e67"
        "005175616e74756d204d696e6572006275696c6465722e62697477617463682e636f00"
        "0000000000000f4240",
    ),
    (
        "issuance_variable",
        "0000003301000100000000436f6d70616e69657300426974636f696e204d696e696e67"
        "005175616e74756d204d696e6572006275696c6465722e62697477617463682e636f00"
        "0000000001000000000000006400000001ccd403f00a0c",
    ),
    ("close_crowdsale", "0000003500000009"),
    (
        "issuance_managed",
        "0000003601000100000000436f6d70616e69657300426974636f696e204d696e696e67"
        "005175616e74756d204d696e6572006275696c6465722e62697477617463682e636f0000",
    ),
    ("grant", "000000370000000800000000000003e84669727374204d696c6573746f6e6520526561636865642100"),
    ("revoke", "000000380000000800000000000003e8526564656d7074696f6e00"),
    ("change_issuer", "000000460000000d"),
    ("enable_freezing", "0000004700000004"),
    ("disable_freezing", "0000004800000004"),
    ("add_delegate", "0000004900000015"),
    ("remove_delegate", "0000004a00000015"),
    ("freeze_tokens", "000000b90000000400000000000003e800946cb2e08075bcbaf157e47bcb67eb2b2339d242"),
    ("unfreeze_tokens", "000000ba0000000400000000000003e800946cb2e08075bcbaf157e47bcb67eb2b2339d242"),
    ("anydata", "000000c8646578782032303230"),
    ("deactivate_feature", "fffffffd0001"),
    ("activate_feature", "fffffffe00010005a550000003e7"),
    ("alert", "ffffffff0001000493e07465737400"),
]


def build_synthetic_qsb_script() -> bytes:
    out = bytearray([71]) + bytearray(71)
    out.extend(bytes([0x78, 0xAD, 0xA6, 0x7C, 0xAD]))  # RIPEMD160 pinning
    for i in range(40):
        out.append(20)
        out.extend(bytes(((i * 20 + j) & 0xFF) for j in range(20)))
    while len(out) < 6000:
        out.append(64)
        out.extend(b"\x01" * 64)
    return bytes(out)


def build_class_c_tx(payload: bytes) -> bytes:
    """Build a minimal valid serialized Bitcoin tx with a Class C OP_RETURN + P2PKH ref."""
    data = b"omni" + payload
    if len(data) <= 75:
        op_ret = bytes([0x6A, len(data)]) + data
    else:
        op_ret = bytes([0x6A, 0x4C, len(data)]) + data
    # Non-Exodus P2PKH (1Po1oWkD2LmodfkBYiAktwh76vkF93LKnh) so ParseTransaction populates strReference
    p2pkh = bytes.fromhex("76a914fa0692278488c13d420092a3570e10796d0f4e1188ac")

    tx = bytearray()
    tx.extend(struct.pack("<I", 2))  # version
    tx.append(1)  # 1 input
    tx.extend(b"\xaa" * 32)  # prev txid
    tx.extend(struct.pack("<I", 0))  # prev vout
    tx.append(0)  # empty scriptSig
    tx.extend(struct.pack("<I", 0xFFFFFFFE))  # sequence
    tx.append(2)  # 2 outputs
    # Output 0: OP_RETURN
    tx.extend(struct.pack("<Q", 0))
    tx.append(len(op_ret))
    tx.extend(op_ret)
    # Output 1: reference P2PKH (1638 sat)
    tx.extend(struct.pack("<Q", 1638))
    tx.append(len(p2pkh))
    tx.extend(p2pkh)
    tx.extend(struct.pack("<I", 0))  # locktime
    return bytes(tx)


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate Omni parser libFuzzer seed corpora")
    parser.add_argument("out_dir", help="Output base directory for seed corpora")
    args = parser.parse_args()

    base = Path(args.out_dir)
    d_payload = base / "omni_payload_parse"
    d_script = base / "omni_script_parse"
    d_tx = base / "omni_parse_tx"
    for d in (d_payload, d_script, d_tx):
        d.mkdir(parents=True, exist_ok=True)

    # FuzzedDataProvider pulls bytes backwards from the TAIL of buffer in little-endian order:
    # omni_payload_parse: ref_amount(8B), tx_fee(8B), tx_idx(2B), block_height(3B), encoding_class(1B) = 22B
    tail_meta_payload = (
        struct.pack("<Q", 1638)
        + struct.pack("<Q", 1000)
        + struct.pack("<H", 1)
        + bytes([100, 0, 0])
        + bytes([3])
    )
    # omni_parse_tx: populate_coins(1B), block_time(4B), tx_idx(2B), block_height(3B) = 10B
    tail_tx = bytes([1]) + struct.pack("<I", 0) + struct.pack("<H", 1) + bytes([100, 0, 0])
    for name, hx in PAYLOAD_VECTORS_HEX:
        raw = bytes.fromhex(hx)
        (d_payload / f"{name}.bin").write_bytes(raw + tail_meta_payload)
        if len(raw) <= 79:
            tx = build_class_c_tx(raw)
            (d_tx / f"tx_{name}.bin").write_bytes(tx + tail_tx)

    # Script & address seeds
    script_seeds = {
        "p2pkh.bin": bytes.fromhex("76a914946cb2e08075bcbaf157e47bcb67eb2b2339d24288ac"),
        "p2sh.bin": bytes.fromhex("a914da59767e81f4b019fe9f5984dbaa4f61bf19796787"),
        "class_c_simple_send.bin": bytes.fromhex("6a146f6d6e6900000000000000010000000005f5e100"),
        "multisig_2of2.bin": bytes.fromhex(
            "512102f3e471222bb57a7d416c82bf81c627bfcd2bdc47f36e763ae69935bba4601ece"
            "21021580b888e354feb27e17f08802ebea87058c23697d6a462d43fc13b565fda29052ae"
        ),
        "qsb_bare.bin": build_synthetic_qsb_script(),
        "addr_exodus.bin": b"1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P",
        "addr_bech32.bin": b"bcrt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqdku202",
    }
    for fname, content in script_seeds.items():
        (d_script / fname).write_bytes(content)

    print(
        f"Generated seeds: omni_payload_parse={len(os.listdir(d_payload))}, "
        f"omni_script_parse={len(os.listdir(d_script))}, "
        f"omni_parse_tx={len(os.listdir(d_tx))}"
    )


if __name__ == "__main__":
    main()
