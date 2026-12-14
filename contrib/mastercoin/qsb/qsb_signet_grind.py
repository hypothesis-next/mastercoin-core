#!/usr/bin/env python3
# Copyright (c) 2026 The Mastercoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSB Signet Milestone (#65) GPU Grind Driver & Independent Verifier.

Bridges Mastercoin Core's public-only `exportqsbgrind` RPC with an external
CUDA GPU solver (e.g., avihu28/Quantum-Safe-Bitcoin-Transactions/config_a/gpu)
and feeds the cryptographically verified solution back into `createqsbspend`.

Zero secret HORS preimages ever leave `omnicored`.

Credit: QSB designed and led by David Johnston (OmniLayer/Omni-QSB),
implemented by Bernardo, based on Config A from the QSB paper by Avihu Levy,
MIT licence, adopted into mastercoin-core with attribution.
"""

import argparse
import hashlib
import json
import shlex
import struct
import subprocess
import sys
from pathlib import Path

# secp256k1 curve parameters
SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
SECP_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
SECP_G = (SECP_GX, SECP_GY)


def _point_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % SECP_P == 0:
            return None
        lam = (3 * x1 * x1 * pow(2 * y1, SECP_P - 2, SECP_P)) % SECP_P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, SECP_P - 2, SECP_P)) % SECP_P
    x3 = (lam * lam - x1 - x2) % SECP_P
    y3 = (lam * (x1 - x3) - y1) % SECP_P
    return (x3, y3)


def _point_mul(k, point):
    k %= SECP_N
    if k == 0 or point is None:
        return None
    result = None
    addend = point
    while k:
        if k & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return result


def compress_pubkey(point) -> bytes:
    x, y = point
    prefix = b"\x02" if (y & 1) == 0 else b"\x03"
    return prefix + x.to_bytes(32, "big")


def encode_uncompressed_pubkey(point) -> bytes:
    x, y = point
    return b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")


def parse_minimal_der_with_hashtype(sig: bytes):
    """Strict BIP 66 DER + 1-byte sighash parser returning (r, s, hashtype) or None."""
    if len(sig) < 9 or len(sig) > 73:
        return None
    if sig[0] != 0x30 or sig[1] != len(sig) - 3:
        return None
    if sig[2] != 0x02:
        return None
    r_len = sig[3]
    if r_len == 0 or r_len > 33 or 5 + r_len >= len(sig):
        return None
    r_bytes = sig[4 : 4 + r_len]
    if r_bytes[0] & 0x80:
        return None
    if r_len > 1 and r_bytes[0] == 0x00 and not (r_bytes[1] & 0x80):
        return None
    if r_len == 33 and r_bytes[0] != 0x00:
        return None
    s_pos = 4 + r_len
    if sig[s_pos] != 0x02:
        return None
    s_len = sig[s_pos + 1]
    if s_len == 0 or s_len > 33 or r_len + s_len + 7 != len(sig):
        return None
    s_bytes = sig[s_pos + 2 : s_pos + 2 + s_len]
    if s_bytes[0] & 0x80:
        return None
    if s_len > 1 and s_bytes[0] == 0x00 and not (s_bytes[1] & 0x80):
        return None
    if s_len == 33 and s_bytes[0] != 0x00:
        return None
    r = int.from_bytes(r_bytes, "big")
    s = int.from_bytes(s_bytes, "big")
    if r <= 0 or r >= SECP_N or s <= 0 or s >= SECP_N:
        return None
    return (r, s, sig[-1])


def is_valid_der_low_s_puzzle(puzzle_hash: bytes) -> bool:
    parsed = parse_minimal_der_with_hashtype(puzzle_hash)
    if parsed is None:
        return False
    _, s, _ = parsed
    return s <= (SECP_N // 2)


def recover_pubkeys(sighash_bytes: bytes, der_sig_with_hashtype: bytes, include_uncompressed: bool = False):
    """Recover valid secp256k1 pubkeys for recid 0..3 (compressed 33B, plus uncompressed 65B when requested)."""
    parsed = parse_minimal_der_with_hashtype(der_sig_with_hashtype)
    if parsed is None:
        return []
    r, s, _ = parsed
    z = int.from_bytes(sighash_bytes, "big")
    r_inv = pow(r, SECP_N - 2, SECP_N)
    neg_z_rinv = (-z * r_inv) % SECP_N
    s_rinv = (s * r_inv) % SECP_N

    out = []
    for recid in range(4):
        x = r + (SECP_N if (recid & 2) else 0)
        if x >= SECP_P:
            continue
        y_sq = (pow(x, 3, SECP_P) + 7) % SECP_P
        y = pow(y_sq, (SECP_P + 1) // 4, SECP_P)
        if (y * y) % SECP_P != y_sq:
            continue
        if (y & 1) != (recid & 1):
            y = SECP_P - y
        q = _point_add(_point_mul(s_rinv, (x, y)), _point_mul(neg_z_rinv, SECP_G))
        if q is not None:
            out.append((recid, compress_pubkey(q)))
            if include_uncompressed:
                out.append((recid, encode_uncompressed_pubkey(q)))
    return out


def encode_varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def push_data_bytes(data: bytes) -> bytes:
    n = len(data)
    if n < 0x4C:
        return bytes([n]) + data
    if n <= 0xFF:
        return b"\x4c" + bytes([n]) + data
    if n <= 0xFFFF:
        return b"\x4d" + struct.pack("<H", n) + data
    return b"\x4e" + struct.pack("<I", n) + data


def find_and_delete(script: bytes, push_bytes: bytes) -> bytes:
    """Bitcoin Core script opcode-aligned FindAndDelete for a single push."""
    target = push_data_bytes(push_bytes)
    tlen = len(target)
    out = bytearray()
    i = 0
    n = len(script)
    while i < n:
        if script[i : i + tlen] == target:
            i += tlen
            continue
        op = script[i]
        step = 1
        if 1 <= op <= 75:
            step = 1 + op
        elif op == 0x4C and i + 1 < n:
            step = 2 + script[i + 1]
        elif op == 0x4D and i + 2 < n:
            step = 3 + int.from_bytes(script[i + 1 : i + 3], "little")
        elif op == 0x4E and i + 4 < n:
            step = 5 + int.from_bytes(script[i + 1 : i + 5], "little")
        out.extend(script[i : i + step])
        i += step
    return bytes(out)


def dsha256(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def puzzle_hash(pubkey_bytes: bytes, hash_mode: str) -> bytes:
    if hash_mode == "sha256":
        return hashlib.sha256(pubkey_bytes).digest()
    if hash_mode == "ripemd160":
        return hashlib.new("ripemd160", pubkey_bytes).digest()
    raise ValueError(f"Unsupported hash_mode: {hash_mode}")


def compute_legacy_sighash(bundle: dict, script_code: bytes, qsb_sequence: int, locktime: int, hashtype: int = 1) -> bytes:
    """Compute Bitcoin legacy SigVersion::BASE SignatureHash matching C++ SignatureHash()."""
    if not (0 <= qsb_sequence <= 0xFFFFFFFF):
        raise ValueError(f"qsb_sequence out of uint32 range: {qsb_sequence}")
    if not (0 <= locktime <= 0xFFFFFFFF):
        raise ValueError(f"locktime out of uint32 range: {locktime}")

    input_count = int(bundle.get("input_count", 2))
    vout_count = int(bundle.get("vout_count", 1))
    qsb_idx = int(bundle.get("qsb_input_index", input_count - 1))
    base_type = hashtype & 0x1F
    anyonecanpay = (hashtype & 0x80) != 0

    # Bitcoin Core SIGHASH_SINGLE bug: if nIn >= vout.size(), hash is uint256::ONE (little-endian 0x01 || 31*0x00)
    if base_type == 3 and qsb_idx >= vout_count:
        return b"\x01" + (b"\x00" * 31)

    helpers_preimage = bytes.fromhex(
        bundle.get("helpers_preimage_hex", bundle["txin0_preimage_hex"])
    )
    qsb_outpoint_hex = bundle.get("qsb_outpoint_prefix_hex", bundle["txin1_prefix_hex"])
    outputs_bytes = bytes.fromhex(
        bundle.get("serialized_outputs_hex", bundle["serialized_output_hex"])
    )

    if anyonecanpay:
        vin_bytes = (
            encode_varint(1)
            + bytes.fromhex(qsb_outpoint_hex)
            + encode_varint(len(script_code))
            + script_code
            + struct.pack("<I", qsb_sequence)
        )
    else:
        if base_type in (2, 3):
            # SIGHASH_NONE / SIGHASH_SINGLE blank other inputs' nSequence to 0
            blanked = bytearray()
            for off in range(0, len(helpers_preimage), 41):
                blanked.extend(helpers_preimage[off : off + 37])
                blanked.extend(b"\x00\x00\x00\x00")
            helpers_bytes = bytes(blanked)
        else:
            helpers_bytes = helpers_preimage
        vin_bytes = (
            encode_varint(input_count)
            + helpers_bytes
            + bytes.fromhex(qsb_outpoint_hex)
            + encode_varint(len(script_code))
            + script_code
            + struct.pack("<I", qsb_sequence)
        )

    if base_type == 2:  # SIGHASH_NONE
        vout_bytes = encode_varint(0)
    else:  # SIGHASH_ALL (and any non-standard base type defaults to ALL in Bitcoin Core)
        vout_bytes = encode_varint(vout_count) + outputs_bytes

    preimage = (
        struct.pack("<i", int(bundle["tx_version"]))
        + vin_bytes
        + vout_bytes
        + struct.pack("<I", locktime)
        + struct.pack("<I", hashtype & 0xFFFFFFFF)
    )
    return dsha256(preimage)


def compute_legacy_sighash_all(bundle: dict, script_code: bytes, qsb_sequence: int, locktime: int) -> bytes:
    return compute_legacy_sighash(bundle, script_code, qsb_sequence, locktime, hashtype=1)


def _check_puzzle_recoverable(bundle: dict, full_script: bytes, puzzle_sig: bytes, qsb_sequence: int, locktime: int) -> bool:
    """Verify both BIP 66 low-S DER and full secp256k1 key_puzzle EC recoverability."""
    if not is_valid_der_low_s_puzzle(puzzle_sig):
        return False
    puzzle_sc = find_and_delete(full_script, puzzle_sig)
    puzzle_ht = puzzle_sig[-1]
    puzzle_sh = compute_legacy_sighash(bundle, puzzle_sc, qsb_sequence, locktime, hashtype=puzzle_ht)
    return len(recover_pubkeys(puzzle_sh, puzzle_sig)) > 0


def verify_solution(bundle: dict, qsb_sequence: int, locktime: int, r1_indices, r2_indices):
    """Independently verify Pinning, Round 1, and Round 2 BIP 66 low-S DER + key_puzzle recovery."""
    if not (0 <= qsb_sequence <= 0xFFFFFFFF):
        return False, f"qsb_sequence out of uint32 range: {qsb_sequence}"
    if not (0 <= locktime <= 0xFFFFFFFF):
        return False, f"locktime out of uint32 range: {locktime}"

    all_dummies = bundle["round1_dummy_sigs"] + bundle["round2_dummy_sigs"]
    if len(set(all_dummies)) != len(all_dummies):
        return False, "Bundle has duplicate dummy_sigs across Round 1 and Round 2 (FindAndDelete collision)"

    full_script = bytes.fromhex(bundle["full_script_hex"])
    pin_sig = bytes.fromhex(bundle["pin_sig"])
    sig_r1 = bytes.fromhex(bundle["sig_r1"])
    sig_r2 = bytes.fromhex(bundle["sig_r2"])
    hash_mode = bundle["hash_mode"]

    # 1. Pinning check (8-way compressed + uncompressed nonce recovery + low-S DER + key_puzzle recovery)
    pin_sc = find_and_delete(full_script, pin_sig)
    pin_sh = compute_legacy_sighash_all(bundle, pin_sc, qsb_sequence, locktime)
    pin_hit = None
    for recid, pk in recover_pubkeys(pin_sh, pin_sig, include_uncompressed=True):
        ph = puzzle_hash(pk, hash_mode)
        if _check_puzzle_recoverable(bundle, full_script, ph, qsb_sequence, locktime):
            pin_hit = (recid, pk.hex(), ph.hex())
            break
    if pin_hit is None:
        return False, "Pinning puzzle FAILED: (sequence, locktime) does not yield a recoverable BIP 66 low-S DER puzzle"

    # 2. Round 1 & Round 2 checks (8-way compressed + uncompressed nonce recovery)
    for r_num, sig_r, dummy_key, indices, expected_len in [
        (1, sig_r1, "round1_dummy_sigs", r1_indices, bundle["t1_signed"] + bundle["t1_bonus"]),
        (2, sig_r2, "round2_dummy_sigs", r2_indices, bundle["t2_signed"] + bundle["t2_bonus"]),
    ]:
        if len(indices) != expected_len or len(set(indices)) != expected_len:
            return False, f"Round {r_num}: expected {expected_len} unique indices, got {indices}"
        dummies = bundle[dummy_key]
        sc = find_and_delete(full_script, sig_r)
        for idx in indices:
            if idx < 0 or idx >= len(dummies):
                return False, f"Round {r_num}: index {idx} out of range [0, {len(dummies)})"
            sc = find_and_delete(sc, bytes.fromhex(dummies[idx]))
        sh = compute_legacy_sighash_all(bundle, sc, qsb_sequence, locktime)
        hit = None
        for recid, pk in recover_pubkeys(sh, sig_r, include_uncompressed=True):
            ph = puzzle_hash(pk, hash_mode)
            if _check_puzzle_recoverable(bundle, full_script, ph, qsb_sequence, locktime):
                hit = (recid, pk.hex(), ph.hex())
                break
        if hit is None:
            return False, f"Round {r_num} puzzle FAILED: subset {indices} does not yield a recoverable BIP 66 low-S DER puzzle"

    return True, f"ALL 3 PUZZLES + KEY_PUZZLE RECOVERY VERIFIED (pin recid={pin_hit[0]}, hash_mode={hash_mode})"


def compute_gpu_ec_constants_for_sig(sig_bytes: bytes) -> dict:
    """Precompute secp256k1 scalar & affine point constants for recid 0/1 (x=r) and recid 2/3 (x=r+N)."""
    parsed = parse_minimal_der_with_hashtype(sig_bytes)
    if parsed is None:
        raise ValueError("invalid DER signature")
    r, s, hashtype = parsed
    r_inv = pow(r, SECP_N - 2, SECP_N)
    neg_r_inv = (-r_inv) % SECP_N
    u2 = (s * r_inv) % SECP_N
    y_sq = (pow(r, 3, SECP_P) + 7) % SECP_P
    y = pow(y_sq, (SECP_P + 1) // 4, SECP_P)
    if (y * y) % SECP_P != y_sq:
        raise ValueError(f"signature r={hex(r)} is not a valid secp256k1 x-coordinate")
    if y & 1:
        y = SECP_P - y
    u2r = _point_mul(u2, (r, y))
    entry = {
        "r": hex(r),
        "s": hex(s),
        "hashtype": hashtype,
        "r_inv": hex(r_inv),
        "neg_r_inv": hex(neg_r_inv),
        "u2R_x": hex(u2r[0]),
        "u2R_y": hex(u2r[1]),
        "r_plus_n_on_curve": False,
        "allow_uncompressed_key_nonce": True,
    }
    x_n = r + SECP_N
    if x_n < SECP_P:
        yn_sq = (pow(x_n, 3, SECP_P) + 7) % SECP_P
        yn = pow(yn_sq, (SECP_P + 1) // 4, SECP_P)
        if (yn * yn) % SECP_P == yn_sq:
            if yn & 1:
                yn = SECP_P - yn
            u2rn = _point_mul(u2, (x_n, yn))
            entry["r_plus_n_on_curve"] = True
            entry["u2R_n_x"] = hex(u2rn[0])
            entry["u2R_n_y"] = hex(u2rn[1])
    return entry


def run_cli(cli_args, method, *params):
    cmd = list(cli_args) + [method] + [str(p) for p in params]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"omnicore-cli {method} failed ({proc.returncode}): {proc.stderr.strip()}")
    out = proc.stdout.strip()
    try:
        return json.loads(out)
    except json.JSONDecodeError:
        return out


def cmd_prepare(args):
    cli = shlex.split(args.cli)
    if args.rpcwallet:
        cli.append(f"-rpcwallet={args.rpcwallet}")
    if args.helper_txid is not None or args.helper_vout is not None:
        if args.helper_txid is None or args.helper_vout is None:
            raise SystemExit("ERROR: --helper-txid and --helper-vout must be passed together")

    # Call exportqsbgrind via -named to avoid positional null ambiguity
    named_cmd = cli + [
        "-named",
        "exportqsbgrind",
        f"txid={args.txid}",
        f"vout={args.vout}",
        f"destination={args.destination}",
        f"fee_sat={args.fee_sat}",
    ]
    if args.omni_payload:
        named_cmd.append(f"omni_payload={args.omni_payload}")
    if args.helper_txid is not None:
        named_cmd += [f"helper_txid={args.helper_txid}", f"helper_vout={args.helper_vout}"]
    if args.helper2_txid is not None or args.helper2_vout is not None:
        if args.helper2_txid is None or args.helper2_vout is None:
            raise SystemExit("ERROR: --helper2-txid and --helper2-vout must be passed together")
        named_cmd += [f"helper2_txid={args.helper2_txid}", f"helper2_vout={args.helper2_vout}"]
    proc = subprocess.run(named_cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(f"ERROR: exportqsbgrind failed: {proc.stderr.strip()}")
    bundle = json.loads(proc.stdout)

    if bundle.get("contains_preimages", True) is not False:
        raise SystemExit("SAFETY ABORT: bundle did not assert contains_preimages=false")

    all_dummies = bundle.get("round1_dummy_sigs", []) + bundle.get("round2_dummy_sigs", [])
    if len(set(all_dummies)) != len(all_dummies):
        raise SystemExit("SAFETY ABORT: round1_dummy_sigs and round2_dummy_sigs contain duplicates")

    # Compute EC scalar & affine point constants (including r+N when dual-on-curve) for CUDA kernels
    gpu_constants = {}
    for label, key in [("pin", "pin_sig"), ("round1", "sig_r1"), ("round2", "sig_r2")]:
        try:
            gpu_constants[label] = compute_gpu_ec_constants_for_sig(bytes.fromhex(bundle[key]))
        except ValueError as exc:
            raise SystemExit(f"ERROR: invalid DER signature in bundle[{key}]: {exc}")

    bundle["gpu_ec_constants"] = gpu_constants
    out_path = Path(args.out)
    out_path.write_text(json.dumps(bundle, indent=2) + "\n")
    print(f"Wrote public-only QSB grind bundle to {out_path}")
    print(f"  funding: {bundle['funding_txid']}:{bundle['funding_vout']} ({bundle['funding_value_sat']} sats)")
    print(f"  helper:  {bundle['helper_txid']}:{bundle['helper_vout']} ({bundle['helper_value_sat']} sats)")
    if "helper2_txid" in bundle:
        print(f"  helper2: {bundle['helper2_txid']}:{bundle['helper2_vout']} ({bundle['helper2_value_sat']} sats)")
    if bundle.get("omni_payload_hex"):
        print(f"  payload: {bundle['omni_payload_hex']} ({len(bundle['omni_payload_hex']) // 2} bytes)")
    print(f"  dest:    {bundle['dest_address']} (dest_is_qsb={bundle['dest_is_qsb']}, output={bundle['output_value_sat']} sats, fee={bundle['fee_sat']} sats)")
    print(f"  config:  n={bundle['n']}, R1={bundle['t1_signed']}+{bundle['t1_bonus']}b, R2={bundle['t2_signed']}+{bundle['t2_bonus']}b, hash_mode={bundle['hash_mode']}")


def cmd_verify_hit(args):
    bundle = json.loads(Path(args.bundle).read_text())
    r1 = json.loads(args.round1_indices)
    r2 = json.loads(args.round2_indices)
    ok, msg = verify_solution(bundle, args.sequence, args.locktime, r1, r2)
    print(msg)
    sys.exit(0 if ok else 1)


def cmd_assemble(args):
    bundle = json.loads(Path(args.bundle).read_text())
    r1 = json.loads(args.round1_indices)
    r2 = json.loads(args.round2_indices)
    ok, msg = verify_solution(bundle, args.sequence, args.locktime, r1, r2)
    if not ok:
        raise SystemExit(f"REFUSING TO ASSEMBLE — local verification failed: {msg}")
    print(f"Local check passed: {msg}")

    cli = shlex.split(args.cli)
    if args.rpcwallet:
        cli.append(f"-rpcwallet={args.rpcwallet}")
    dest_arg = bundle.get("dest_payment_code") or bundle["dest_address"]
    cmd = cli + [
        "-named",
        "createqsbspend",
        f"txid={bundle['funding_txid']}",
        f"vout={bundle['funding_vout']}",
        f"destination={dest_arg}",
        f"locktime={args.locktime}",
        f"round1_indices={json.dumps(r1)}",
        f"round2_indices={json.dumps(r2)}",
        f"helper_txid={bundle['helper_txid']}",
        f"helper_vout={bundle['helper_vout']}",
        f"sequence={args.sequence}",
        f"fee_sat={bundle['fee_sat']}",
        "allow_unsolved_template=false",
    ]
    if bundle.get("omni_payload_hex"):
        cmd.append(f"omni_payload={bundle['omni_payload_hex']}")
    if "helper2_txid" in bundle:
        cmd += [f"helper2_txid={bundle['helper2_txid']}", f"helper2_vout={bundle['helper2_vout']}"]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(f"ERROR: createqsbspend failed: {proc.stderr.strip()}")
    res = json.loads(proc.stdout)
    print(json.dumps(res, indent=2))

    if args.test_accept:
        accept = run_cli(cli, "testmempoolaccept", json.dumps([res["rawtx"]]))
        print("testmempoolaccept:", json.dumps(accept, indent=2))
    if args.broadcast:
        txid = run_cli(cli, "sendrawtransaction", res["rawtx"])
        print("Broadcast txid:", txid)
        if res.get("dest_is_own_qsb"):
            print(
                f"Next step: omnicore-cli registerqsbfunding "
                f"{bundle['dest_address']} {txid} {res.get('dest_qsb_vout', 0)}"
            )
        elif res.get("dest_is_qsb"):
            print(
                f"Share with QSB recipient ({bundle['dest_address']}): "
                f"txid={txid} vout={res.get('dest_qsb_vout', 0)}"
            )


def main():
    parser = argparse.ArgumentParser(description="QSB Signet Milestone (#65) GPU grind driver & verifier")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_prep = sub.add_parser("prepare", help="Export public-only grind bundle from omnicored via exportqsbgrind")
    p_prep.add_argument("--cli", default="omnicore-cli -signet", help="omnicore-cli command prefix")
    p_prep.add_argument("--rpcwallet", default="", help="Optional wallet name")
    p_prep.add_argument("--txid", required=True, help="Funded QSB UTXO txid")
    p_prep.add_argument("--vout", type=int, required=True, help="Funded QSB UTXO vout")
    p_prep.add_argument("--destination", required=True, help="Destination address (classical or pending QSB qst1...)")
    p_prep.add_argument("--omni-payload", default="", help="Optional non-Omni OP_RETURN payload hex (e.g. 48-byte Shielded MSC1 anchor 4d534331...; <=80 bytes)")
    p_prep.add_argument("--helper-txid", default=None, help="Optional explicit helper UTXO txid")
    p_prep.add_argument("--helper-vout", type=int, default=None, help="Optional explicit helper UTXO vout")
    p_prep.add_argument("--helper2-txid", default=None, help="Optional explicit second helper UTXO txid (for Omni/Shielded OP_RETURN spends)")
    p_prep.add_argument("--helper2-vout", type=int, default=None, help="Optional explicit second helper UTXO vout")
    p_prep.add_argument("--fee-sat", type=int, default=31000, help="Fee in satoshis (default 31000)")
    p_prep.add_argument("--out", default="grind_bundle.json", help="Output JSON bundle path")
    p_prep.set_defaults(func=cmd_prepare)

    p_ver = sub.add_parser("verify-hit", help="Cryptographically verify a GPU solver solution locally")
    p_ver.add_argument("--bundle", required=True, help="Path to grind_bundle.json")
    p_ver.add_argument("--sequence", type=int, required=True, help="Solved QSB input nSequence")
    p_ver.add_argument("--locktime", type=int, required=True, help="Solved nLockTime")
    p_ver.add_argument("--round1-indices", required=True, help="JSON list of 9 Round 1 indices")
    p_ver.add_argument("--round2-indices", required=True, help="JSON list of 9 Round 2 indices")
    p_ver.set_defaults(func=cmd_verify_hit)

    p_asm = sub.add_parser("assemble", help="Verify hit, assemble signed spend tx via createqsbspend, and optionally broadcast")
    p_asm.add_argument("--cli", default="omnicore-cli -signet", help="omnicore-cli command prefix")
    p_asm.add_argument("--rpcwallet", default="", help="Optional wallet name")
    p_asm.add_argument("--bundle", required=True, help="Path to grind_bundle.json")
    p_asm.add_argument("--sequence", type=int, required=True, help="Solved QSB input nSequence")
    p_asm.add_argument("--locktime", type=int, required=True, help="Solved nLockTime")
    p_asm.add_argument("--round1-indices", required=True, help="JSON list of 9 Round 1 indices")
    p_asm.add_argument("--round2-indices", required=True, help="JSON list of 9 Round 2 indices")
    p_asm.add_argument("--test-accept", action="store_true", help="Run testmempoolaccept on the signed rawtx")
    p_asm.add_argument("--broadcast", action="store_true", help="Broadcast via sendrawtransaction")
    p_asm.set_defaults(func=cmd_assemble)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
