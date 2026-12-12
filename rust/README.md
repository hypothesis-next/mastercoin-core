# Mastercoin Rust Workspace

Zero-dependency Rust crates for Mastercoin's non-consensus layers (Phase 2+ of
[`doc/mastercoin/REVIVAL-ROADMAP.md`](../doc/mastercoin/REVIVAL-ROADMAP.md)).
All crates compile offline with zero external dependencies for air-gapped signing,
Guix reproducibility, and minimal supply-chain surface.

## Crates

- **`mastercoin-wire`** (`crates/mastercoin-wire`): Shared protocol foundation.
  - Pure-Rust SHA-256, double-SHA-256, HMAC-SHA256, RIPEMD-160, HASH160, Base58Check.
  - Byte-for-byte Omni payload encoders & decoders matching `src/omnicore/createpayload.cpp`
    (verified against all golden vectors in `src/omnicore/test/create_payload_tests.cpp`).
  - Exact Bitcoin Core `GetDustThreshold` and Omni `OmniGetDustThreshold` (3×) matching
    `src/omnicore/test/script_dust_tests.cpp`.
  - Bitcoin BIP141 transaction serialization/deserialization, `txid`, `weight`, `vsize`,
    and the modeled fee estimator ported from `contrib/mastercoin/size.py`.
  - Class C `OP_RETURN` (`"omni"`), Privacy Foundation 40-byte `MSC1` checkpoint codecs,
    and QSB (`TX_QSB_BARE` recognition + `qs1`/`qst1`/`qsrt1` Bech32 addresses, matching PR #52).
- **`mastercoin-tx`** (`crates/mastercoin-tx`): Phase 2b offline Class C transaction
  builder & signer (`doc/mastercoin/OMNILAB-EVAL.md` §2(b)).
  - Generalized `build_class_c_tx` (all Omni payloads) + `build_checkpoint_tx` (`MSC1`) + `build-send` CLI.
  - P2SH-P2WPKH (`3...`) inputs, `--fee-utxo` (`omni_funded_send` rule),
    enforced 3× Omni dust discipline, and offline RFC 6979 low-S ECDSA signing (BIP 143 + legacy).
- **`mastercoin-proxy`** (`crates/mastercoin-proxy`): Phase 2a hardened read+broadcast
  JSON-RPC/ZMQ proxy (`doc/mastercoin/OMNILAB-EVAL.md` §2(a)).
  - Constant-time SHA-256 per-client API key auth (`read` vs `broadcast` classes), zero default creds.
  - Exact-match 23-read + 2-broadcast method allowlist (no prefix rules; excludes all wallet RPCs).
  - Per-key and per-IP token-bucket rate limits, global `max_inflight` cap, 1 MB req / 8 MB resp caps.
  - Local `sendrawtransaction` tx decode/size validation via `mastercoin-wire`, zero broadcast retries.
  - Read-only ZMQ `rawblock`/`rawtx` topic filter with rate cap and slow-consumer drop policy.
- **`mastercoin-issuer`** (`crates/mastercoin-issuer`): Phase 5 #11 managed-property &
  private stablecoin issuer operational layer.
  - Authenticated `mastercoin-proxy` JSON-RPC client and live compliance/reserve reporting
    (including Phase 4 auditor view-key binding).
  - Offline-signed issuer lifecycle workflows: `issue-managed` (Type 54), `enable-freezing` (71),
    `mint` (55), `burn` (56), `freeze`/`unfreeze` (185/186), `change-issuer` (70),
    `add-delegate`/`remove-delegate` (73/74), and `MSC1` checkpoint anchoring.

## Build & Test

```bash
cargo test --manifest-path rust/Cargo.toml
cargo build --release --manifest-path rust/Cargo.toml
```

Note: The Phase 4 Privacy Foundation prototype (`mastercoin-shielded`) remains at
`contrib/mastercoin/poc-rs/` so existing Python harness scripts in `contrib/mastercoin/poc/`
continue to find its binary unchanged.
