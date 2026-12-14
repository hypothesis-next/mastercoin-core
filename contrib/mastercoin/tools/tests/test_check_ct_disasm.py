"""Unit tests and live-binary CI gate for `check_ct_disasm.py` (Issue #262)."""

import os
import shutil
import sys
import unittest
from pathlib import Path

from contrib.mastercoin.tools.check_ct_disasm import (
    audit_disassembly,
    normalize_symbol_name,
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

# Same symbols in newer rustc v0 demangled format (`<crate::mod::Type>::method`)
CLEAN_SYNTHETIC_V0_DISASM = (
    CLEAN_SYNTHETIC_X86_DISASM
    .replace("<mastercoin_shielded::secp256k1::Fe::mul>", "<<mastercoin_shielded::secp256k1::Fe>::mul>")
    .replace("<mastercoin_shielded::secp256k1::Scalar::mul>", "<<mastercoin_shielded::secp256k1::Scalar>::mul>")
    .replace("<mastercoin_shielded::secp256k1::JacPoint::add_ct>", "<<mastercoin_shielded::secp256k1::JacPoint>::add_ct>")
    .replace("<mastercoin_shielded::secp256k1::JacPoint::double_ct>", "<<mastercoin_shielded::secp256k1::JacPoint>::double_ct>")
)


class TestCheckCtDisasm(unittest.TestCase):
    def test_normalize_symbol_name_handles_legacy_and_v0(self) -> None:
        self.assertEqual(
            normalize_symbol_name("mastercoin_shielded::secp256k1::Fe::mul"),
            "mastercoin_shielded::secp256k1::Fe::mul",
        )
        self.assertEqual(
            normalize_symbol_name("<mastercoin_shielded::secp256k1::Fe>::mul"),
            "mastercoin_shielded::secp256k1::Fe::mul",
        )
        self.assertEqual(
            normalize_symbol_name("<mastercoin_shielded::secp256k1::JacPoint>::add_ct::h0123456789abcdef"),
            "mastercoin_shielded::secp256k1::JacPoint::add_ct",
        )
        # Trait impls keep `<T as Trait>::fn` intact
        self.assertEqual(
            normalize_symbol_name("<mastercoin_shielded::secp256k1::AffinePoint as core::cmp::PartialEq>::eq"),
            "<mastercoin_shielded::secp256k1::AffinePoint as core::cmp::PartialEq>::eq",
        )

    def test_clean_legacy_and_v0_disasm_pass(self) -> None:
        violations_legacy, audits_legacy = audit_disassembly(CLEAN_SYNTHETIC_X86_DISASM)
        self.assertEqual(violations_legacy, [])
        self.assertEqual(len(audits_legacy), 7)

        violations_v0, audits_v0 = audit_disassembly(CLEAN_SYNTHETIC_V0_DISASM)
        self.assertEqual(violations_v0, [])
        self.assertEqual(len(audits_v0), 7)

    def test_rejects_jne_in_both_legacy_and_v0_demangled_helpers(self) -> None:
        helpers = [
            ("mastercoin_shielded::secp256k1::Fe::mul", "<mastercoin_shielded::secp256k1::Fe>::mul"),
            ("mastercoin_shielded::secp256k1::Scalar::mul", "<mastercoin_shielded::secp256k1::Scalar>::mul"),
            ("mastercoin_shielded::secp256k1::JacPoint::add_ct", "<mastercoin_shielded::secp256k1::JacPoint>::add_ct"),
            ("mastercoin_shielded::secp256k1::JacPoint::double_ct", "<mastercoin_shielded::secp256k1::JacPoint>::double_ct"),
            ("mastercoin_shielded::secp256k1::JacPoint::to_affine_ct", "<mastercoin_shielded::secp256k1::JacPoint>::to_affine_ct"),
            ("mastercoin_shielded::zeroize::ct_eq_u64s", "mastercoin_shielded::zeroize::ct_eq_u64s::h0123456789abcdef"),
        ]
        for legacy_name, v0_name in helpers:
            for sym_name in (legacy_name, v0_name):
                disasm = CLEAN_SYNTHETIC_X86_DISASM + f"""
0000000000002000 <{sym_name}>:
    2000: 85 ff                 test   %edi,%edi
    2002: 75 02                 jne    2006 <{sym_name}+0x6>
    2004: 31 c0                 xor    %eax,%eax
    2006: c3                    ret
"""
                violations, _ = audit_disassembly(disasm)
                self.assertTrue(
                    any("unexpected conditional branch" in v and sym_name in v for v in violations),
                    f"expected jne violation for {sym_name}, got {violations}",
                )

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

    def test_rejects_div_in_surjection_provers_keccak_and_zeroize(self) -> None:
        for sym in (
            "mastercoin_shielded::surjection::prove_asset_surjection",
            "mastercoin_shielded::shielded::prove_ring_spend",
            "mastercoin_shielded::shielded_v2::prove_transfer_v2",
            "mastercoin_shielded::shielded_m2::prove_transfer_m2",
            "mastercoin_shielded::keccak::keccak_f1600",
            "mastercoin_shielded::zeroize::ct_eq_bytes",
        ):
            bad = CLEAN_SYNTHETIC_X86_DISASM + f"""
0000000000001900 <{sym}>:
    1900: 48 f7 f1              div    %rcx
    1903: c3                    ret
"""
            violations, _ = audit_disassembly(bad)
            self.assertTrue(
                any("hardware division" in v and sym in v for v in violations),
                f"expected div violation in {sym}, got {violations}",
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

    def test_rejects_dead_store_eliminated_zeroize_stub(self) -> None:
        for sym in (
            "mastercoin_shielded::zeroize::zeroize_bytes",
            "mastercoin_shielded::zeroize::zeroize_u64s",
            "mastercoin_shielded::pq_kem::zeroize_bytes_local",
        ):
            elided = CLEAN_SYNTHETIC_X86_DISASM + f"""
0000000000002200 <{sym}>:
    2200: c3                    ret
"""
            violations, _ = audit_disassembly(elided)
            self.assertTrue(
                any("appears elided" in v and sym in v for v in violations),
                f"expected dead-store-elision violation for {sym}, got {violations}",
            )

    def test_inlined_helpers_pass_only_when_not_called_externally_and_scalar_mul_required(self) -> None:
        inlined_clean = """\
0000000000001100 <<mastercoin_shielded::secp256k1::Scalar>::mul>:
    1100: 48 89 f8              mov    %rdi,%rax
    1103: 48 f7 e6              mul    %rsi
    1106: c3                    ret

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
        violations, _ = audit_disassembly(inlined_clean)
        self.assertEqual(violations, [])

        # Missing standalone Scalar::mul MUST fail closed even if prove_triptych is present
        no_scalar_mul = inlined_clean.replace(
            "<<mastercoin_shielded::secp256k1::Scalar>::mul>",
            "<mastercoin_shielded::triptych::prove_triptych>",
        )
        v_missing_smul, _ = audit_disassembly(no_scalar_mul)
        self.assertTrue(
            any("Scalar::mul" in v for v in v_missing_smul),
            f"expected missing Scalar::mul failure, got {v_missing_smul}",
        )

        # If scalar_mul_ct calls Fe::mul externally while Fe::mul is absent from audited symbols, MUST fail!
        missing_external = inlined_clean.replace(
            "1402: 48 ff c1              inc    %rcx",
            "1402: e8 00 00 00 00        call   9000 <<mastercoin_shielded::secp256k1::Fe>::mul>",
        )
        violations2, _ = audit_disassembly(missing_external)
        self.assertTrue(
            any("Fe::mul" in v and "called externally" in v for v in violations2),
            f"expected external-call failure for missing Fe::mul, got {violations2}",
        )

    def test_live_rustc_forced_inlined_div_in_shielded_m2_is_caught(self) -> None:
        if not sys.platform.startswith("linux") or shutil.which("rustc") is None or shutil.which("objdump") is None:
            self.skipTest("live rustc+objdump forced-division check runs on Linux with rustc & objdump")
        import subprocess
        import tempfile

        src = """\
pub mod surjection {
    #[inline(always)]
    pub fn wrap_bad(idx: usize, k: usize) -> usize {
        idx % core::hint::black_box(k)
    }
}
pub mod shielded_m2 {
    #[inline(never)]
    pub fn prove_transfer_m2(i: usize, k: usize) -> usize {
        crate::surjection::wrap_bad(i, k)
    }
}
fn main() {
    std::process::exit(shielded_m2::prove_transfer_m2(7, 3) as i32);
}
"""
        with tempfile.TemporaryDirectory() as td:
            rs_path = Path(td) / "mastercoin_shielded.rs"
            bin_path = Path(td) / "mastercoin_shielded"
            rs_path.write_text(src, encoding="utf-8")
            subprocess.run(
                ["rustc", "-C", "opt-level=3", "--crate-name", "mastercoin_shielded", str(rs_path), "-o", str(bin_path)],
                check=True,
            )
            disasm = run_objdump(bin_path)
            violations, audits = audit_disassembly(disasm, require_core_symbols=False)
            self.assertGreaterEqual(len(audits), 1)
            self.assertTrue(
                any("hardware division" in v and "shielded_m2::prove_transfer_m2" in v for v in violations),
                f"expected forced inlined division in shielded_m2::prove_transfer_m2 to be caught, got {violations}",
            )

    def test_live_poc_rs_release_binary_disassembly(self) -> None:
        in_linux_ci = sys.platform.startswith("linux") and (
            os.environ.get("CI") == "true"
            or os.environ.get("GITHUB_ACTIONS") == "true"
            or os.environ.get("MASTERCOIN_REQUIRE_CT_DISASM") == "1"
        )
        has_objdump = shutil.which("objdump") is not None
        has_bin = POC_RS_RELEASE_BIN.is_file()

        if not sys.platform.startswith("linux"):
            self.skipTest("live ELF objdump CI gate runs on Linux")

        if not has_objdump or not has_bin:
            msg = (
                f"CT disassembly gate prerequisites missing on Linux "
                f"(objdump={has_objdump}, binary={POC_RS_RELEASE_BIN} exists={has_bin})"
            )
            if in_linux_ci:
                self.fail(msg)
            self.skipTest(msg)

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
