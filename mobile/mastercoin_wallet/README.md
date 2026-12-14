# Mastercoin Mobile Wallet (Flutter + `std`-only Rust FFI)

Cross-platform iOS & Android Light Wallet (`0 GB` blockchain) powered by [`rust/crates/mastercoin-mobile-ffi`](../../rust/crates/mastercoin-mobile-ffi/).

## Features (v1)
- **Universal Shielded Hybrid-PQ (`msc1...`):** ML-KEM-768 + X25519 stealth notes, 64-bit Bulletproofs, Triptych proofs, Shuffled Epoch Batching, and cover traffic.
- **Unlinkable PQ Subaddresses (`msc1...` v2):** Monero-style per-invoice subaddress derivation from a single seed.
- **Encrypted `MCW1` Vault & Checksummed `mscseed1...` Recovery:** Passphrase-encrypted on-device vault, backup export, recovery code reveal, and read-only Auditor View Key export.
- **Unified Send Studio:** Auto-classifies `msc1...`, `qsbt1...`, and `tb1q.../bc1...`, enforces the **Require Quantum-Safe** guard and **Privacy Downgrade** warning, and computes live fees/vsizes.
- **QSB Cloud-GPU Delegate:** Audits public-only `grind_bundle.json` for zero secrets and prepares Morpheus / RunPod / Colab / Local GPU jobs without ever exposing keys.
- **Unified Contacts:** Stores Shielded `msc1...`, QSB `qsbt1...`, and Public L1 addresses under one contact.

## Quick Test (100% Offline)
```sh
cargo build --release -p mastercoin-mobile-ffi --manifest-path ../../rust/Cargo.toml
flutter pub get --offline
flutter test
```

See [`doc/mastercoin/MOBILE-WALLET-DESIGN.md`](../../doc/mastercoin/MOBILE-WALLET-DESIGN.md) for iOS `XCFramework` and Android `jniLibs` cross-compilation instructions.
