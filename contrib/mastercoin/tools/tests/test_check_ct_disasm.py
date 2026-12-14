"""Unit tests and live-binary CI gate for `check_ct_disasm.py` (Issue #262)."""

import shutil
import sys
import unittest
from pathlib import Path

from contrib.mastercoin.tools.check_ct_disasm import (
    audit_disassembly,
    run_objdump,
)

REPO_ROOT = Path(__file__).resolve().parents[4]
POC_RS_RELEASE_BIN = (
    REPO_ROOT / "contrib" / "mastercoin" / "poc-rs" / "target" / "release" / "mastercoin-shielded"
)

CLEAN_SYNTHETIC_X86_DISASM = """\
0000000000001000 <mastercoin_shielded::secp256k1::Fe::mul>:
    1000: 48 89 f8              mov    %rdi,%rax
    1003: 48 f7 e6              mul    %rsi
    1006: c3                    ret

0000000000001100 <mastercoin_shielded::secp256k1::Scalar::mul>:
    1100: 48 89 f8              mov    %rdi,%rax
    1103: 48 f7 e6              mul    %rsi
    1106: c3                    ret

0000000000001200 <mastercoin_shielded::secp256k1::JacPoint::add_ct>:
    1200: 48 31 c0              xor    %rax,%rax
    1203: c3                    ret

0000000000001300 <mastercoin_shielded::secp256k1::JacPoint::double_ct>:
    1300: 48 31 c0              xor    %rax,%rax
    1303: c3                    ret

0000000000001400 <mastercoin_shielded::secp256k1::scalar_mul_ct>:
    1400: 31 c9                 xor    %ecx,%ecx
    1402: 48 ff c1              inc    %rcx
    1405: 75 fb                 jne    1402 <mastercoin_shielded::secp256k1::scalar_mul_ct+0x2>
    1407: 75 f7                 jne    1400 <mastercoin_shielded::secp256k1::scalar_mul_ct>
    1409: c3                    ret

0000000000001500 <mastercoin_shielded::secp256k1::mul_g_ct>:
    1500: 85 ff                 test   %edi,%edi
    1502: 75 0a                 jne    150e <mastercoin_shielded::secp256k1::mul_g_ct+0xe>
    1504: 48 ff c1              inc    %rcx
    1507: 75 fb                 jne    1504 <mastercoin_shielded::secp256k1::mul_g_ct+0x4>
    1509: 75 f9                 jne    1504 <mastercoin_shielded::secp256k1::mul_g_ct+0x4>
    150b: c3                    ret
    150e: c3                    ret

0000000000001600 <mastercoin_shielded::pq_kem::ntt>:
    1600: 48 69 c0 01 0d 00 00  imul   $0xd01,%rax,%rax
    1607: c3                    ret
"""


class TestCheckCtDisasm(unittest.TestCase):
    def test_clean_x86_disasm_passes(self) -> None:
        violations, audits = audit_disassembly(CLEAN_SYNTHETIC_X86_DISASM)
        self.assertEqual(violations, [])
        self.assertEqual(len(audits), 7)

    def test_rejects_kyberslash_idiv_in_pq_kem(self) -> None:
        bad = CLEAN_SYNTHETIC_X86_DISASM + """
0000000000001700 <mastercoin_shielded::pq_kem::mlkem768_decaps>:
    1700: 99                    cltd
    1701: f7 f9                 idiv   %ecx
    1703: c3                    ret
"""
        violations, _ = audit_disassembly(bad)
        self.assertTrue(
            any("hardware division" in v and "mlkem768_decaps" in v for v in violations),
            f"expected idiv violation, got {violations}",
        )

    def test_rejects_aarch64_udiv_in_pq_kem(self) -> None:
        bad = CLEAN_SYNTHETIC_X86_DISASM + """
0000000000001800 <mastercoin_shielded::pq_kem::inv_ntt>:
    1800: 1ac10800      udiv    w0, w0, w1
    1804: d65f03c0      ret
"""
        violations, _ = audit_disassembly(bad)
        self.assertTrue(
            any("hardware division" in v and "inv_ntt" in v for v in violations),
            f"expected aarch64 udiv violation, got {violations}",
        )

    def test_rejects_llvm_branchification_in_fe_mul(self) -> None:
        bad = CLEAN_SYNTHETIC_X86_DISASM.replace(
            "1006: c3                    ret",
            "1006: 74 02                 je     100a <mastercoin_shielded::secp256k1::Fe::mul+0xa>\n"
            "    1008: 31 c0                 xor    %eax,%eax\n"
            "    100a: c3                    ret",
        )
        violations, _ = audit_disassembly(bad)
        self.assertTrue(
            any("Fe::mul" in v and "unexpected conditional branch" in v for v in violations),
            f"expected branch violation in Fe::mul, got {violations}",
        )

    def test_rejects_forward_branch_in_scalar_mul_ct(self) -> None:
        bad = CLEAN_SYNTHETIC_X86_DISASM.replace(
            "1400: 31 c9                 xor    %ecx,%ecx",
            "1400: 85 ff                 test   %edi,%edi\n"
            "    1402: 74 09                 je     140d <mastercoin_shielded::secp256k1::scalar_mul_ct+0xd>",
        )
        violations, _ = audit_disassembly(bad)
        self.assertTrue(
            any("scalar_mul_ct" in v and "forward conditional" in v for v in violations),
            f"expected forward branch violation in scalar_mul_ct, got {violations}",
        )

    def test_fails_closed_on_stripped_binary(self) -> None:
        violations, _ = audit_disassembly("0000000000001000 <main>:\n    1000: c3 ret\n")
        self.assertTrue(violations)

    def test_inlined_helpers_pass_when_ladders_and_ntt_are_clean(self) -> None:
        # Newer LLVM LTO may inline #[inline] Fe::mul / add_ct / double_ct into scalar_mul_ct / mul_g_ct;
        # the gate must still pass when the inlined ladders satisfy FIXED_LOOP_BRANCH_BOUNDS.
        inlined_only = """\
0000000000001400 <mastercoin_shielded::secp256k1::scalar_mul_ct>:
    1400: 31 c9                 xor    %ecx,%ecx
    1402: 48 ff c1              inc    %rcx
    1405: 75 fb                 jne    1402 <mastercoin_shielded::secp256k1::scalar_mul_ct+0x2>
    1407: 75 f7                 jne    1400 <mastercoin_shielded::secp256k1::scalar_mul_ct>
    1409: c3                    ret

0000000000001500 <mastercoin_shielded::secp256k1::mul_g_ct>:
    1500: 85 ff                 test   %edi,%edi
    1502: 75 0a                 jne    150e <mastercoin_shielded::secp256k1::mul_g_ct+0xe>
    1504: 48 ff c1              inc    %rcx
    1507: 75 fb                 jne    1504 <mastercoin_shielded::secp256k1::mul_g_ct+0x4>
    1509: 75 f9                 jne    1504 <mastercoin_shielded::secp256k1::mul_g_ct+0x4>
    150b: c3                    ret
    150e: c3                    ret

0000000000001600 <mastercoin_shielded::pq_kem::ntt>:
    1600: 48 69 c0 01 0d 00 00  imul   $0xd01,%rax,%rax
    1607: c3                    ret
"""
        violations, audits = audit_disassembly(inlined_only)
        self.assertEqual(violations, [])
        self.assertEqual(len(audits), 3)

    @unittest.skipUnless(
        sys.platform.startswith("linux")
        and shutil.which("objdump") is not None
        and POC_RS_RELEASE_BIN.is_file(),
        "live ELF objdump CI gate runs on Linux after `cargo build --release` of poc-rs",
    )
    def test_live_poc_rs_release_binary_disassembly(self) -> None:
        disasm = run_objdump(POC_RS_RELEASE_BIN)
        violations, audits = audit_disassembly(disasm, require_core_symbols=True)
        self.assertGreaterEqual(len(audits), 20)
        self.assertEqual(
            violations,
            [],
            f"CT disassembly audit failed on {POC_RS_RELEASE_BIN}:\n" + "\n".join(violations),
        )


if __name__ == "__main__":
    unittest.main()
