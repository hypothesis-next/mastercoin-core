# Milestone 8 — XMR Swap Security Audit

**Scope:** `contrib/mastercoin/poc/xmr_swap.py` (495 lines) — pure-Python Ed25519
arithmetic, the secp256k1↔Ed25519 cross-curve DLEQ proof, secp256k1 Schnorr
adaptor signatures, and the `XMRMastercoinSwapEngine` / `XMRSwapEscrow` PoC
swap engine.
**Base:** `maintained` @ `19d903c0f` · **Branch:** `muse/20261211-1757-m8-security-audit`
**Method:** adversarial code read plus executed probes — every claim below was
run against the code, not just read. Line numbers refer to `xmr_swap.py` on the
base unless a fix is noted. Supporting modules: `contrib/mastercoin/poc/crypto.py`.

**Verdict:** the core cryptography is correct — all four RFC 8032 §7.1 vectors
pass, the DLEQ and adaptor constructions behave as designed, and the engine's
claim path cross-checks the extracted secret against *both* curves before
settling. One crash bug was found and fixed (F1). The remaining findings are
API-hardening and PoC-scope items that must be settled **before** any live
Signet↔Stagenet build (issue #30) relies on this foundation. Nothing here is
safe for live secrets (see §5).

---

## 1. Ed25519 arithmetic vs RFC 8032 §7.1

`xmr_swap.py` implements point arithmetic only (no EdDSA sign/verify), so each
§7.1 vector was checked with the module's own arithmetic in two ways:
(a) key derivation — SHA-512 the seed, clamp per §5.1.5, multiply the
basepoint, compare with the vector public key; (b) the verification equation
`[S]B = R + [H(R‖A‖M)]A` for the vector signature, with `S < L` checked.

| Vector | Key derivation | Verify equation | S < L |
|---|---|---|---|
| TEST 1 (empty msg) | **PASS** | **PASS** | PASS |
| TEST 2 (msg `72`) | **PASS** | **PASS** | PASS |
| TEST 3 (msg `af82`) | **PASS** | **PASS** | PASS |
| TEST SHA(abc) (64-byte msg) | **PASS** | **PASS** | PASS |

Also **PASS**: basepoint compressed encoding is exactly
`586666…66` (§5.1); identity encodes as `01‖00…00`; `L·G = identity`;
`0·G = identity`; group law `a·G + b·G = (a+b)·G` (pre-existing test).

These checks are now permanent tests: `TestRFC8032KnownAnswers` in
`contrib/mastercoin/poc/test_m8_xmr_swap.py`.

### Findings

- **F1 — Medium — `ed_mul_g` crashed with `IndexError` on valid scalars**
  (`xmr_swap.py:138–156`). The precomputed table `_ED_G_POW2` had 252 entries,
  but a reduced scalar `k mod L` can have bit 252 set (any `k mod L ∈
  [2^252, L)`, e.g. `k = 2^252` or `k = L−1`), indexing one past the table.
  Honest values hit this with probability ~2⁻¹²⁸, but the claim path feeds it
  attacker-influenced input: `claim_l2_with_adaptor` computes
  `ed_mul_g(t_extracted)` where `t_extracted ∈ [0, N)` comes from a submitted
  signature — a crafted signature could force the crash instead of a clean
  `PermissionError`. **Fixed in this branch** (table extended to 253 entries;
  regression tests in `TestEd25519EncodingEdges`). This is the only
  `xmr_swap.py` behavior change in this job, under the crash-on-malformed-input
  exception.
- **F3 — Medium — no small-order / subgroup validation on decoded Ed25519
  points** (`ed_bytes_to_point`, `xmr_swap.py:121–130`). Decoding accepts any
  `y` with a recoverable `x`, including the identity and small-order points
  (probed: the order-2 point `y = p−1` decodes and round-trips).
  `verify_cross_curve_dleq` never checks that `T_ed` or the per-round `R_ed`
  lie in the prime-order subgroup or are non-identity. An honestly generated
  proof is unaffected, and the DLEQ equations still bind, but on the Monero
  side `T_ed` becomes key material, and small-order/cofactor handling is
  precisely the bug class that has burned Monero integrations before.
  *Recommendation (not patched — scheme change is Antony's call):* reject
  non-subgroup points in `verify_cross_curve_dleq` (`L·P == identity` and
  `P != identity` for `T_ed`). Non-canonical encodings *are* rejected
  (probed: `y ≥ p` and wrong lengths raise `ValueError`) — that part **PASSED**.
  **FIXED (job 20261212-0524, branch `muse/20261212-0524-m8-audit-fixes`):**
  `ed_bytes_to_point` in BOTH implementations now rejects small-order
  points at decode time via the cofactor check `[8]P == identity` (covers
  orders 1, 2, 4, 8, including the identity). DLEQ verification inherits
  the rejection for `T_ed` and every `R_ed`. Adversarial decode tests
  (identity, order-2, both order-4 encodings) fail after the fix and
  decoded before it, in both the Python and Rust suites.
- **F12 — Info — the Ed layer reduces scalars mod L instead of rejecting
  out-of-range values** (`ed_scalar_mul` `xmr_swap.py:100`, `ed_mul_g`
  `xmr_swap.py:145`; probed `(L+1)·G == G`). Standard for a group-law API and
  harmless here because the DLEQ prover range-checks `t` (see §2), but callers
  must not assume rejection. Behavior is now pinned by tests.

## 2. Cross-curve DLEQ (`prove_cross_curve_dleq` / `verify_cross_curve_dleq`)

Construction: Gugger/COMIT-style 1-bit-challenge protocol, 64 rounds by
default, secrets `t ∈ [1, 2^192)`, nonces `k ∈ [0, 2^250)` so `k + t < 2^251 <
L < N` — the zero-modular-wrap argument in the header comment checks out.

**PASSED** (all probed, now covered by `TestCrossCurveDLEQNegative`):
valid proof verifies; proof from mismatched secrets rejected on both curves;
tampered response rejected; tampered commitment `R_secp` rejected; replay
under a different context rejected; identity substituted for `T_ed` rejected;
out-of-range response (`s ≥ 2^250 + 2^192`) rejected; proofs with fewer than
32 rounds rejected; malformed point bytes return `False` (no crash);
`prove_cross_curve_dleq` rejects `t = 0`, `t < 0`, and `t ≥ 2^192`.
Challenge derivation is Fiat–Shamir over **all** commitments:
`SHA256("Mastercoin:CrossCurveDLEQ:v1" ‖ context ‖ T_secp ‖ T_ed ‖ R_1…R_n)`,
expanded via SHAKE256 — domain separation present, transcript binds both
statement points and every round commitment. Nonces and the adaptor secret
come from `secrets.randbelow` (`xmr_swap.py:190, 211`) — CSPRNG, **no use of
the `random` module anywhere in the file** (grep-verified).

### Findings

- **F4 — Low — the Fiat–Shamir hash concatenates fields without length
  prefixes** (`challenge_bits`, `xmr_swap.py:173–186`), unlike
  `crypto.hash_scalar` which length-prefixes every part. `context` is
  variable-length and sits directly before the fixed-length `T_secp`, so a
  context/`T` boundary split is theoretically ambiguous. In practice the
  engine always uses a 32-byte `swap_id` as context. *Recommendation:*
  length-prefix (or hash the context separately) in the Rust port.
  **FIXED (job 20261212-0524):** the transcript is now domain
  `Mastercoin:CrossCurveDLEQ:v2` with an 8-byte big-endian length prefix
  on EVERY field (domain, context, both statement points, every round
  commitment), implemented byte-for-byte identically in Python and Rust.
  The parity vectors were regenerated (commit notes record that F4
  forced the regeneration) and the full parity suite passes
  byte-for-byte against them.
- **F5 — Low — context binding is opt-in at the API level.** `context`
  defaults to `b""` in both prove and verify (`xmr_swap.py:198, 229`). The
  challenge always binds `T_secp`/`T_ed`, so a proof cannot be transplanted
  to *different* points; but two swaps sharing the same `T` (same `t`) with
  default context are not transcript-separated. The engine does pass
  `spec.swap_id` as context (`lock_l2_escrow`), so the construction **as
  used** binds each proof to its swap. *Recommendation:* make `context`
  mandatory (no default) in the production port.
  **FIXED (job 20261212-0524):** `context` is a required argument with
  no default in Python prove/verify, an empty context raises in the
  prover and never verifies; Rust prove returns `Err` and verify
  returns `false` on an empty context. The engine already passed
  `swap_id`; the parity-vector generator's V3 case (formerly an empty
  context) now uses the named context `m8-parity-v3-ctx`. No other call
  sites existed.
- **F13 — Info — soundness budget.** 1-bit challenges × 64 rounds ⇒ soundness
  error 2⁻⁶⁴. The verifier's floor of 32 rounds (`xmr_swap.py:231`) permits
  2⁻³² configurations; keep 64 in production. Statistical hiding follows from
  the 250-bit nonce vs 192-bit secret (~58-bit gap, as commented at
  `xmr_swap.py:160–161`). Nonce `k = 0` (identity commitment) is possible
  with probability 2⁻²⁵⁰ — harmless.

## 3. Adaptor signatures (`adaptor_pre_sign` / `pre_verify` / `complete` / `extract`)

**PASSED**: pre-signature verifies; pre-verify binds message and adaptor
point (wrong message or wrong `T` rejected); completed signature verifies
under `verify_completed_adaptor_sig`; `extract(complete(pre, t)) == t`;
tampered completed signature fails verification; completion with the wrong
`t` fails verification; garbage point bytes return `False` / raise
`ValueError`, never crash. Challenge uses domain `"Mastercoin:AdaptorSig:v1"`
via `crypto.hash_scalar` with length-prefixed parts (`xmr_swap.py:279–280`)
and binds `R + T`, the pubkey, and the message. Nonce source: 
`crypto.random_scalar()` (`crypto.py:248`), i.e. `os.urandom` — a CSPRNG;
**no `random`-module usage** (grep-verified in both files).

### Findings

- **F2 — Medium — `adaptor_extract` performs no validation at all**
  (`xmr_swap.py:335–337`). It returns `(s − ŝ) mod N` for *any*
  `completed_sig` — probed: extracting from a tampered signature silently
  returns a wrong in-range scalar, and there is no bounds check that the
  result is a plausible adaptor secret (`< 2^192`). The swap engine is safe
  because `claim_l2_with_adaptor` verifies the completed signature **and**
  re-derives both `T` points from the extracted value before settling
  (`xmr_swap.py:440–448`) — but the standalone API invites a future caller
  (e.g. the issue-#30 build) to skip those steps. *Recommendation (not
  patched — API change is Antony's call):* give `extract` a verifying
  variant, or document the verify-first contract on the function itself.
  **FIXED (job 20261212-0524):** Python `adaptor_extract` now takes the
  pubkey, message and both `T` points and validates internally — the
  completed signature must verify, the recovered scalar must lie in
  [1, 2^192), and it must re-derive BOTH `T_secp` and `T_ed`; any
  invalid input raises `ValueError` and no scalar is returned. The Rust
  `adaptor_extract` already validated against both points and returned
  `Option` (noted in its SECURITY NOTES); it is unchanged and its
  adversarial tests cover the tampered/wrong-commitment cases.
- **F6 — Low — `adaptor_complete` does not validate `t`**
  (`xmr_swap.py:314–320`): no range check and no check that `t·G` equals the
  supplied `T_secp_bytes`; `t` is silently reduced mod N (probed: `t + N`
  yields the identical signature). A wrong `t` produces a signature that
  simply fails downstream verification, so this fails safe, but the error
  surfaces far from its cause.
  **FIXED (job 20261212-0524):** Python `adaptor_complete` raises
  `ValueError` unless `t ∈ [1, N)` AND `t·G == T_secp`. Rust completion
  takes the range-checked `AdaptorSecret` type (structural [1, 2^192)
  enforcement) and now also returns `None` when `t` does not match the
  committed `T_secp` point.
- **F7 — Low — purely random adaptor nonces, no misuse resistance.**
  `adaptor_pre_sign` draws a fresh `os.urandom` nonce per signature
  (`xmr_swap.py:287` → `crypto.py:248`). That is sound while the OS CSPRNG is
  healthy, but there is no deterministic/hedged derivation (RFC 6979 /
  BIP-340-style): two pre-signatures reusing one nonce under the same key
  leak the key via `ŝ₁ − ŝ₂ = −(e₁ − e₂)·sk`. `pre_sign` also does not
  validate `sk ∈ [1, N)`. *Recommendation:* hedged nonce derivation in the
  Rust port.
  **FIXED (job 20261212-0524, both implementations):** the nonce is now
  `hash_scalar("Mastercoin:AdaptorNonce:v1", sk, msg, T_secp, CSPRNG(32))`
  via the shared length-prefixing `hash_scalar` — the CSPRNG stays in
  the mix, and the secret/message binding separates nonces even if the
  CSPRNG repeats. Python `adaptor_pre_sign` also range-checks
  `sk ∈ [1, N)`. Tests in both suites: two pre-signatures over the same
  key/message/point yield different nonce points and both complete to
  valid signatures. Parity vectors record the effective hedged nonce
  (`ADAPTOR_K` / `ADAPTOR2_K`) so the Rust with-nonce entry point still
  reproduces the Python signatures byte-for-byte.

## 4. Swap engine (`XMRMastercoinSwapEngine` / `XMRSwapEscrow`)

**PASSED**: duplicate `swap_id` rejected; non-positive amounts rejected;
escrow locks only after both the DLEQ proof (bound to `swap_id`) and the
adaptor pre-signature (over `claim_message()`, which binds asset, amounts,
both `T` points, taker key, and `refund_epoch`) verify; claim settles at most
once and refund at most once (double-claim probed in the pre-existing test);
claim requires a valid completed signature **and** an extracted `t` matching
both curves — there is no state transition that settles the L2 leg without
the adaptor secret being revealed; premature refund rejected; refund
requires the maker's Schnorr signature over
`"Mastercoin:XMRSwapRefund:v1" ‖ swap_id ‖ refund_epoch`.

### Findings

- **F8 — Low — `lock_l2_escrow` accepts an already-expired refund epoch**
  (`xmr_swap.py:397–422`). Probed: at `current_epoch = 100`, an escrow with
  `refund_epoch = 50` locks successfully and the maker can refund
  *immediately*. A taker who funds the XMR leg against such an escrow races
  an instant maker refund. *Recommendation:* require
  `refund_epoch > current_epoch` at lock time.
  **FIXED (job 20261212-0524):** `lock_l2_escrow` raises `ValueError`
  when `refund_epoch <= current_epoch`. Python engine only — the Rust
  port has no swap engine (its `XMRSwapEscrow` is a state container;
  the engine is a later stage), so there is no Rust mirror of this
  check yet.
- **F9 — Low — no claim deadline; post-timeout race is implicit.** Probed: a
  taker claim succeeds at epoch 60 against `refund_epoch = 20` if the maker
  has not refunded. After the timeout, claim and refund are a
  first-settler-wins race. That is defensible PoC semantics, but it is
  currently undocumented — a live build must state it explicitly, because
  the Monero leg's timing is outside this engine's view.
  **FIXED in the state-machine sense directed for job 20261212-0524:**
  claim/refund exclusivity is now explicit — both settlement paths go
  through `_require_unsettled`, which raises the dedicated
  `SwapAlreadySettledError` (a `ValueError` subclass) once a swap has
  settled by either path, and state-transition tests cover
  settle-by-claim-then-refund and settle-by-refund-then-claim. (The
  base already rejected double settlement with a plain `ValueError`;
  the fix names and pins the contract.) The post-timeout
  first-settler-wins race itself and the Monero-leg timing remain
  Stage D design work (issue #30), NOT settled by this fix. No Rust
  mirror exists (no Rust engine yet).
- **F10 — Info — the PoC engine never observes Monero.** There is no Monero
  view-key check, transaction proof, or confirmation count anywhere in the
  engine: L2 settlement security rests entirely on the adaptor cryptography
  (completing the signature is only possible once `t` is revealed, which is
  the Monero claim). The refund signature context binds only `swap_id` and
  `refund_epoch`, not amounts or `T` points — acceptable for the maker's own
  authorization, noted for completeness. Both are PoC-scope facts, not bugs;
  they define what issue #30 must add.

## 5. Python-layer limits — plain statement

This implementation is a **proof of concept for validating the construction,
not a custodian of secrets**:

- **Not constant-time.** `ed_scalar_mul` / `ed_mul_g` are double-and-add with
  secret-dependent branches (`xmr_swap.py:100–109, 145–156`), and CPython
  big-integer arithmetic is data-dependent in timing and memory access. Timing
  or cache observation leaks secret scalars.
- **No secret hygiene.** CPython cannot reliably zeroize keys; secrets live
  in immutable ints/bytes, may be copied by the GC, and can reach swap or
  core dumps.
- **Performance is not a control.** Pure-Python group operations are orders
  of magnitude slower than native code; timeouts/DoS envelopes differ
  completely from production.

**Do not use this Python layer with live (mainnet/stagenet-funded) secrets.
The Rust port is the production-secret path**; this code's role is the
reference construction and test oracle for that port. (F11 — **High** if this
layer were ever pointed at live secrets; Info within its stated PoC scope.)

**F11 CLOSED-BY-RULE (job 20261212-0524):** the boundary is now enforced,
not just stated. `enforce_test_only_environment()` in `xmr_swap.py` runs
at `XMRMastercoinSwapEngine` construction and again in
`lock_l2_escrow`: if `MASTERCOIN_POC_ENV` is `live`, `mainnet`,
`production` or `prod`, or `MASTERCOIN_ALLOW_LIVE_SECRETS=1` is set,
the engine raises `RuntimeError` and refuses to run. Default (unset) is
test-only and runs normally. Exactly what this does NOT enforce: it
cannot stop a caller from invoking the standalone cryptographic
functions (`adaptor_pre_sign`, DLEQ prove, …) directly outside the
engine — those remain reference implementations whose outputs must
never be trusted with live secrets. **Python is reference/test-only and
never handles live secrets; production is the Rust port.**

## 6. Findings summary

| ID | Severity | Where | Status |
|---|---|---|---|
| F1 | Medium | `ed_mul_g` table overflow crash, `xmr_swap.py:138–156` | **Fixed here** + regression tests |
| F2 | Medium | `adaptor_extract` validates nothing, `xmr_swap.py:335–337` | **FIXED in job 0524** (Python validates internally; Rust already validated) |
| F3 | Medium | No Ed25519 subgroup/small-order checks, `xmr_swap.py:121–130` | **FIXED in job 0524** (both implementations reject small-order at decode) |
| F4 | Low | DLEQ hash lacks length prefixes, `xmr_swap.py:173–186` | **FIXED in job 0524** (v2 length-prefixed transcript, both impls; parity vectors regenerated) |
| F5 | Low | DLEQ context optional (default `b""`), `xmr_swap.py:198, 229` | **FIXED in job 0524** (context mandatory, both impls) |
| F6 | Low | `adaptor_complete` doesn't validate `t`, `xmr_swap.py:314–320` | **FIXED in job 0524** (range + point-match, both impls) |
| F7 | Low | Random-only adaptor nonces; no `sk` range check, `xmr_swap.py:283–292` | **FIXED in job 0524** (hedged nonce, both impls; Python `sk` range check) |
| F8 | Low | Lock accepts `refund_epoch ≤ current_epoch`, `xmr_swap.py:397–422` | **FIXED in job 0524** (Python engine; no Rust engine exists yet) |
| F9 | Low | No claim deadline / implicit post-timeout race, `xmr_swap.py:424–461` | **FIXED in job 0524** as claim/refund exclusivity (`SwapAlreadySettledError` + transition tests); live-chain race remains Stage D |
| F10 | Info | Engine has no Monero-side observation (by PoC design) | Accepted/informational — scope note for issue #30 (confirmed job 0524, no code change) |
| F11 | High* | Python layer non-constant-time, no zeroization | **CLOSED-BY-RULE in job 0524** — runtime guard refuses live/mainnet environments; Python is reference/test-only, Rust is production |
| F12 | Info | Ed scalars reduce mod L silently, `xmr_swap.py:100, 145` | Accepted/informational — pinned by tests (confirmed job 0524, no code change) |
| F13 | Info | DLEQ soundness 2⁻⁶⁴ @ 64 rounds; verifier floor is 32 | Accepted/informational — keep 64 in production (confirmed job 0524, no code change) |

## 7. Test coverage added

`contrib/mastercoin/poc/test_m8_xmr_swap.py` grows from 2 to 21 test methods
(19 new, all passing; 14 subtests):
RFC 8032 §7.1 known-answer tests (key derivation + signature equation for
TEST 1/2/3 and SHA(abc), basepoint/identity encodings), encoding edge tests
(identity round-trip, wrong length, non-canonical rejection, scalar-reduction
semantics, F1 regression), DLEQ negative tests (mismatched secrets, tampered
response, tampered commitment, cross-context replay, round floor, response
range, garbage points, prover range checks), and adaptor negative tests
(tampered-signature extraction, wrong-secret completion, message/point
binding, garbage points). Full PoC suite on this branch: **58 tests, 45
passed, 13 failed** — versus the `maintained` baseline of **39 tests, 26
passed, 13 failed** in the same environment. The 13 failures are identical
before and after this branch and are all environmental: the `poc-rs` Rust
binary is not built on this machine (`FileNotFoundError` from
`default_rust_bin()`, and the HTTP-daemon test's `rust_verifier_active`
assertion downstream of the same missing binary). The M8 file itself is
fully green: **21/21 passed**. Zero `src/` changes.

## 8. Fix verification (job 20261212-0524, branch `muse/20261212-0524-m8-audit-fixes`)

Every finding above carries at least one test that fails on the base
branch and passes on the fix branch. Fail-before evidence was recorded
two ways: (a) the new test file against base code fails at collection
(`SwapAlreadySettledError` does not exist) and a standalone probe
against the base implementation showed F2 returning a wrong scalar
silently, F3 decoding the identity, F4 challenge bits identical to the
legacy v1 raw-concatenation recomputation, F5 accepting a default
empty context, F6 wrapping `t = N + 5` silently, and F11 constructing
the engine under `MASTERCOIN_POC_ENV=mainnet`; F8's fail-before was
probed in the original audit (§4). Pass-after, on the fix branch:

- Python M8 file: **31 passed, 24 subtests** (base: 21 passed).
- Full Python PoC suite: **55 passed / 13 failed**, versus the audit
  branch's 45/13 and maintained's 26/13 — the 13 failures are the
  identical pre-existing environmental set (poc-rs Rust binary not
  built on the Lenovo host), not increased.
- Rust poc-rs suite (cargo test --release, Linux): **39 passed /
  0 failed**, versus base 38/0 (+1 new audit-fixes test); the DLEQ and
  adaptor parity tests pass byte-for-byte against the regenerated
  vectors. The Rust suite cannot run on the Lenovo host itself (no
  cargo toolchain there — the same gap behind the 13 Python
  environmental failures), so it was run on an identical crate copy
  under Linux.
