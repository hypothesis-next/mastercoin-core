# Mastercoin Mobile Wallet Design & Architecture (iOS / Android · Flutter + Rust FFI)

Tracking issue: #229

## 1. Why a First-Party Mobile Wallet Is Required

No third-party Bitcoin or Omni mobile wallet supports Mastercoin Core's post-quantum and commerce stack:

- **Universal Shielded Hybrid-PQ (`msc1...`):** ML-KEM-768 + X25519 stealth envelopes, 64-bit Bulletproofs, Triptych decoy ring proofs, Shuffled Epoch Batching, PQ-safe Monero-style subaddresses (`msc1...` v2), `MCW1` authenticated encrypted backups, checksummed `mscseed1...` recovery codes, and read-only Auditor View Keys.
- **Quantum-Safe Bitcoin (`qsb1...` / `qsbt1...`):** Config A HORS UTXOs and zero-secret cloud-GPU delegation (phones audit public-only `grind_bundle.json` and delegate hash grinding without ever exposing private keys or HORS preimages).
- **Mastercoin L1 Class C + Gasless Sponsor:** Highest-`vout` Class C recipient reference ordering (skipping `ExodusAddress`), offline BIP143/BIP341 signing, and gasless sponsor relays (`0 sat` user BTC).
- **Zero-Sync Light Mode (`0 GB`):** Connects to `mastercoin-proxy` and `mastercoin-shielded-pool` (optionally fail-closed over Tor `.onion` via SOCKS5) with zero blockchain download on the phone.

---

## 2. Two-Layer Architecture

```text
┌──────────────────────────────────────────────────────────────────────┐
│  Flutter UI Shell (mobile/mastercoin_wallet/)                        │
│  Single iOS & Android codebase · Mastercoin Blue Material 3          │
│  Vault · Receive (msc1 + PQ Subaddr) · Send Studio · QSB GPU · Sec   │
│  Zero external pub.dev dependencies in core (offline testable)       │
├──────────────────────────────────────────────────────────────────────┤
│  dart:ffi  (lib/ffi/mastercoin_ffi.dart)  ←→  mastercoin_mobile.h    │
│  Panic-safe UTF-8 JSON C-ABI · Volatile-zeroizing input buffers      │
├──────────────────────────────────────────────────────────────────────┤
│  Rust Core (rust/crates/mastercoin-mobile-ffi/)                      │
│  std-only · ZERO crates.io deps · rlib + cdylib (.so/.dylib) +       │
│  staticlib (.a / XCFramework)                                        │
│  Wraps: mastercoin-shielded · mastercoin-tx · mastercoin-wire        │
└──────────────────────────────────────────────────────────────────────┘
```

### Security Invariants
1. **Single Audited Crypto Core:** Zero cryptographic code is reimplemented in Dart, Swift, or Kotlin.
2. **Opaque Session Handles:** Unlocked wallet keys (`root_seed`, `spend_sk`, `x25519_sk`, `mlkem768_dk`) remain strictly inside Rust's mutex-protected vault and are volatile-zeroized immediately on `mastercoin_mobile_wallet_lock(handle)`.
3. **Zeroizing FFI Input Marshaling:** Dart allocates input buffers via `mastercoin_mobile_alloc_bytes(len)` and frees them via `mastercoin_mobile_free_bytes(ptr, len)`, which scrubs passphrases and recovery codes from native heap memory before deallocation.
4. **Encrypted-at-Rest `MCW1` Storage:** The device persists only the passphrase-encrypted `MCW1` blob (100,000-round SHA3-256 KDF + SHAKE-256 stream + constant-time SHA3-256 MAC), sealed behind iOS Keychain / Secure Enclave (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`) and Android Keystore (`EncryptedSharedPreferences`) in native store builds.
5. **Fail-Closed Tor `.onion` Routing:** Specifying an `.onion` shielded pool endpoint without a `socks5_proxy` is rejected fail-closed (RFC 7686).
6. **Panic Boundary Safety:** Every `extern "C"` entrypoint wraps execution in `std::panic::catch_unwind` and enforces `MAX_FFI_INPUT_BYTES` (256 KiB) and `MAX_OPEN_SESSIONS` (16).

---

## 3. UX Note on 2,011-Char Hybrid-PQ `msc1...` Addresses on Mobile

Because FIPS 203 ML-KEM-768 encapsulation keys are 1,184 bytes, universal checksummed `msc1...` addresses (both v1 primary and v2 PQ subaddresses) are ~2,011 characters long:

- **Primary mobile sharing:** Native OS Share Sheet, AirDrop, Nearby Share, NFC tap, and compact `.msc-contact.json` cards.
- **QR codes:** Uppercase `MSC1...` fits inside a single QR Version 40 (Alphanumeric mode holds up to 4,296 chars), or an animated 2–3 frame UR QR for fast camera focus on older phones.

---

## 4. Building & Testing

### Local Linux / macOS Development & Offline CI Tests
```sh
# 1. Build & test the std-only Rust C-ABI shared/static library
cargo test --release -p mastercoin-mobile-ffi --manifest-path rust/Cargo.toml
cargo build --release -p mastercoin-mobile-ffi --manifest-path rust/Cargo.toml

# 2. Run live Flutter dart:ffi + widget tests (offline, zero pub.dev fetches)
cd mobile/mastercoin_wallet
flutter pub get --offline
flutter test
```

### Cross-Compiling for iOS (`XCFramework`)
```sh
rustup target add aarch64-apple-ios aarch64-apple-ios-sim
cargo build --release --target aarch64-apple-ios -p mastercoin-mobile-ffi --manifest-path rust/Cargo.toml
cargo build --release --target aarch64-apple-ios-sim -p mastercoin-mobile-ffi --manifest-path rust/Cargo.toml
xcodebuild -create-xcframework \
  -library rust/target/aarch64-apple-ios/release/libmastercoin_mobile.a \
  -headers rust/crates/mastercoin-mobile-ffi/include \
  -library rust/target/aarch64-apple-ios-sim/release/libmastercoin_mobile.a \
  -headers rust/crates/mastercoin-mobile-ffi/include \
  -output mobile/mastercoin_wallet/ios/Frameworks/MastercoinMobile.xcframework
```

### Cross-Compiling for Android (`jniLibs`)
```sh
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
# With Android NDK linker configured in .cargo/config.toml:
cargo build --release --target aarch64-linux-android -p mastercoin-mobile-ffi --manifest-path rust/Cargo.toml
# Copy rust/target/aarch64-linux-android/release/libmastercoin_mobile.so
# into mobile/mastercoin_wallet/android/app/src/main/jniLibs/arm64-v8a/
```

---

## 5. Roadmap (v1 → v2)

- **v1 (Shipped in this PR):** `mastercoin-mobile-ffi` C-ABI crate + Flutter 5-tab Light Wallet (`Vault`, `Receive` with universal `msc1...` & PQ subaddresses, `Send Studio` with address classifier + live Security/Cost Receipt + Quantum/Privacy guards, `QSB GPU` zero-secret auditor & delegator, `Security` with `MCW1` backup + `mscseed1...` recovery + Auditor View Key + Unified Contacts).
- **v1.1 (Native Platform Packaging):** Add `ios/` & `android/` Flutter runner scaffolding, iOS Keychain / Android Keystore `VaultStorage` adapters, Face ID / Biometric unlock, camera QR scanner (Version 40 + animated UR QR), and embedded Tor Arti / Orbot SOCKS5 helper.
- **v2 (Commerce & Atomic Swaps):** Expose `mastercoin-escrow` (ephemeral 2-of-3 escrow & local 2-hop Private Web-of-Trust) and `mastercoin-swap` (BTC/Mastercoin ↔ XMR atomic swaps) over `mastercoin-mobile-ffi`.
