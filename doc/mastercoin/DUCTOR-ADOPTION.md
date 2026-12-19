# Adopting Ductor Mechanisms into Mastercoin: Architecture Fit, Built Tooling, and Verification Checklists

Status: active & implemented (`D-0` through `D-5` shipped across
`contrib/mastercoin/tools/` and `rust/crates/{mastercoin-mcp,mastercoin-sponsor,mastercoin-escrow}`).
Initial adoption PR: `mastercoin-MSC/mastercoin-core#47` (merged 2026-12-12);
expanded specification: `#249` / PR `#250`; full `D-1`–`D-5` implementation:
`mastercoin-MSC/mastercoin-core#253`. Companion precedent:
[QSB-ADOPTION.md](QSB-ADOPTION.md) (see
[../../CONTRIBUTING.md](../../CONTRIBUTING.md) §Attribution & maintainer).

This document records the adoption of operational, clearing, routing, and
audit mechanisms from the **Ductor** project into `mastercoin-core`: what
Ductor is, the license and trust-boundary rules governing the adoption, how
each upstream mechanism works at the source level, where it maps onto
Mastercoin's L1 consensus governance and L2 `std`-only Rust stack, and what
"green" looks like for each built and planned deliverable.

## Credit

> Mechanisms adopted from Ductor (github.com/ductor-io/ductor) by Alex Gibson (realtydev), Ductor project, adopted into mastercoin-core with attribution. Source PRs: ductor-io/ductor #186, #187, #188, #189.

Extended upstream reference baseline (verified 2026-12-13 against
`ductor-io/ductor` @ `b5cdf80bec13779d08800bd40c530614c7959c41`;
re-checked 2026-12-14):

- **Core adopted PR set (Alex Gibson / `realtydev`):**
  `ductor-io/ductor#186` (approval role snapshots & pre-key tenant scope check),
  `#187` (buyer market over-cap cancellation without payout admission),
  `#188` (quickstart-validated declarative routing bundle & CEL predicates), and
  `#189` (code-generated release operator-config inventory & secret classifier).
- **Upstream hardening & clearing lineage (Alex Gibson / `realtydev`):**
  `#173` (held-settlement dispute freeze), `#174` (per-route tenant and pool
  integer-micros spend caps), `#175` (authenticated principals for approval-link
  decisions), `#199` (offline settlement receipt verification demo; synthetic
  proof fixture co-contributed by `@voantony` in `#185`), `#201` (PostgreSQL
  migration guard enforcing approval role snapshots), `#203` (browser
  provenance and tenant rate-limit controls for approval links), `#204`
  (dual-fingerprint route idempotency key normalization), `#205` (ledger file
  witness signing-key rotation), `#209` (prorated partial refunds for held
  settlement disputes), `#210` (bounded S3 Object Lock WORM ledger witness),
  and `#211` (selective-disclosure receipt proofs via RFC 9162 §2.1 ordered
  Merkle trees).
- **Post-baseline upstream check (2026-12-14):** upstream PRs `#212`
  (developer-workflow cleanup — stale installer/quickstart scripts and
  hidden module templates removed, generated references fixed, tests
  consolidated; runtime and database schema unchanged) and `#213`
  (maintenance — Go 1.27 lint pin, Redis subscriber shutdown) were
  reviewed; neither introduces a new adoptable mechanism family, so the
  adopted set above is unchanged.
- **Upstream architecture & operator references:** `CONTEXT.md`,
  `docs/architecture/README.md` (`ADR 001`–`ADR 008`), and
  `docs/operators/clearing-surfaces.md`.

### License and implementation boundary

1. **Compatible permissive licenses, zero copied Go code.** `ductor-io/ductor`
   is licensed under the **Apache License 2.0**; `mastercoin-core` is licensed
   under the **MIT License**. Ductor runs as a single self-hosted Go binary
   backed by PostgreSQL/TimescaleDB and Redis/Dragonfly, whereas
   `mastercoin-core` pairs a C++17 Bitcoin Core 24.1 / Omni Core v0.12.0.1 L1
   with a zero-external-crate (`std`-only) Rust L2 workspace (`rust/`) and
   `stdlib`-only Python verification tools (`contrib/mastercoin/tools/`). No Go
   source is copied into this repository: Mastercoin re-implements Ductor's
   state-machine invariants, audit schemas, and drift-detection generators
   natively in `std`-only Rust and `stdlib`-only Python while carrying the
   credit block above wherever those patterns move.
2. **Consensus parity on `main` is untouched.** In keeping with
   [../../AGENTS.md](../../AGENTS.md) Ground Rule 1, nothing in this adoption
   alters Omni Core v0.12.0.1 transaction parsing, validation, or state
   transitions. L1 touchpoints observe consensus parameters (Part 2) or govern
   off-chain steward key-ceremony discipline ([authority-rotation.md](authority-rotation.md))
   around height-gated features that remain parked at `NEVER_ACTIVATED_BLOCK`
   on mainnet until a separate maintainer activation decision.

---

## Overview — Why Ductor's Clearing Invariants Fit Mastercoin

Ductor is *"the clearing layer for autonomous work — price, route, execute, and
settle every task with a signed receipt."* Architecturally, it separates domain
rules (`domain/`) from storage/transport orchestration (`application/`,
`infrastructure/`) behind coordinator-owned atomic commit boundaries (`ADR 001`),
explicit capacity commit markers (`ADR 002`), idempotent duplicate-request
resolution (`ADR 003`), mid-flight capability locks (`ADR 005`), declarative
route-generation activation contracts (`ADR 007`), and durable recipient
admission *before* selected work executes (`ADR 008`).

Mastercoin solves the non-custodial, Bitcoin-anchored counterpart of the same
problem space across its modern L2 commerce, relay, privacy, and agent-tooling
stack ([MASTERCOIN-SPEC.md](MASTERCOIN-SPEC.md),
[REVIVAL-ROADMAP.md](REVIVAL-ROADMAP.md)):

| Problem surface | In `ductor-io/ductor` (off-chain clearing service) | In `mastercoin-core` (Bitcoin L1 + `std`-only Rust L2) |
| --- | --- | --- |
| **High-consequence human/operator approvals** | `ApprovalLinkService` & `agent.Service`: scope-verified tenant token decryption + durable role-snapshotted approval events (`#175`, `#186`, `#201`, `#203`) | Steward consensus activation/deactivation ceremonies ([authority-rotation.md](authority-rotation.md)), `mastercoin-issuer` managed-property actions, and `mastercoin-mcp` / `mastercoin-desktop` spend confirmations |
| **Budget & fee-drain enforcement** | `journal.SpendCaps`, `MarketService`, & `agent_rfq`: tenant/pool per-currency caps, fail-closed pricing outages, monotonic RFQ slot reservations, and signed `MarketSettlementCancelled` receipts without payout admission (`#174`, `#187`) | `mastercoin-sponsor` gasless fee-sponsorship policy (`SponsorPolicy`, `SenderQuotaTracker`), consensus pegged-currency failure rule ([PEG-DESIGN.md](PEG-DESIGN.md)), consensus rolling-window rate limits ([design/RATE-LIMITED-ADDRESSES.md](design/RATE-LIMITED-ADDRESSES.md)), and paid agent-lane task caps |
| **Work & relay routing** | `application/routing/bundle`: literal declarative YAML bundles, registered pool strategies (`weighted_round_robin`), and parse-time-validated CEL predicates (`#188`) | Multi-agent Fast Lane & peer-mesh job routing (`run_on` host affinity, `<= 85%` CPU guard, repo priority, GPU solver capability) plus `mastercoin-sponsor` / `mastercoin-escrow` Web-of-Trust (`WotGraph`) arbitrator selection |
| **Configuration & gate drift prevention** | `tools/operator-config-inventory`: Go AST + doc scanner emitting embedded JSON with `secret`/`public` classification and CI SHA-256 drift gate (`#189`) | `contrib/mastercoin/tools/feature_gate_inventory.py` -> [FEATURE-GATES.md](FEATURE-GATES.md) (built; currently parses 33 gates plus Phase 1 dispositions, with `src/omnicore/rules.h` carrying 34 gate fields — the parser misses `PEGGED_FEATURE_BLOCK` until the F-1 fix lands), extending next to `-omni*` daemon flags and `rust/` service config structs |
| **Escrowed holds & dispute resolution** | Held market settlements with dispute freeze (`#173`) and balanced `refund_partial` postings with floor-prorated fees (`#209`) | `mastercoin-escrow` ([COMMERCE-PRIMITIVES.md](COMMERCE-PRIMITIVES.md) §1): 2-of-3 / 3-of-5 BIP-67 P2SH multisig Class C Type 0 `SimpleSend` chains, `SettlementLeg` partial splits, `agent_fee_amount`, and pre-signed `nLockTime` refunds |
| **Offline auditability & key rotation** | `ductor receipt-verify` (`#199`), ordered witness key-rotation trust manifests (`#205`), and bounded WORM S3 Object Lock anchors (`#210`) | Offline verification bundles for `mastercoin-sponsor`, `mastercoin-escrow`, BitVM challenger evidence ([BITVM-WATCHER-DESIGN.md](BITVM-WATCHER-DESIGN.md)), QSB grind audits (`mastercoin-mcp`), and steward / `wot_mirror.rs` trust manifests |
| **Privacy-preserving audit proofs** | Selective-disclosure receipt proofs over RFC 9162 §2.1 domain-separated ordered Merkle trees (`#211`) | `mastercoin-shielded` programmable selective disclosure ([PRIVACY-FOUNDATION.md](PRIVACY-FOUNDATION.md), 48-byte `"MSC1"` Class C anchors) and `mastercoin-escrow/src/privacy.rs` |

```mermaid
flowchart TD
    subgraph Ductor["ductor-io/ductor (Apache-2.0 Reference Mechanisms)"]
        D1["#175/#186/#201/#203: Scope-First Key Access & Role-Snapshotted Approvals"]
        D2["#174/#187/#204: Multi-Scope Spend Caps, Fail-Closed Pricing & Cancel Receipts"]
        D3["#188: Declarative Routing Bundles, Strategy Registry & CEL Predicates"]
        D4["#189: Generated Operator-Config Inventory & Secret Drift Gate"]
        D5["#173/#209: Held-Settlement Dispute Freeze & Prorated Partial Refunds"]
        D6["#199/#205/#210/#211: Offline Receipt Proofs, Key Rotation & RFC 9162 Selective Disclosure"]
    end

    subgraph Mastercoin["mastercoin-core (MIT — L1 Governance, std-only Rust L2 & Tooling)"]
        M1["L1 Steward Ceremonies (authority-rotation.md) + mastercoin-mcp + mastercoin-issuer"]
        M2["mastercoin-sponsor (policy.rs) + PEG-DESIGN.md Failure Rule + Rate-Limited Addresses"]
        M3["Fast Lane / Peer-Mesh Declarative Router + WotGraph Arbitrator Pool Selection"]
        M4["feature_gate_inventory.py -> FEATURE-GATES.md (33 gates parsed / 34 gate fields, F-1 gap named) + Rust/Daemon Config Inventory"]
        M5["mastercoin-escrow (flow.rs) Dispute Freeze & Prorated Chained Class C Splits"]
        M6["Sponsor/Escrow Offline Receipt Verifier + MSC1 / RFC 9162 Selective Disclosure"]
    end

    D1 --> M1
    D2 --> M2
    D3 --> M3
    D4 --> M4
    D5 --> M5
    D6 --> M6
```

### Adoption status matrix

| # | Mechanism family | Upstream Ductor PRs | Mastercoin implementation | Status on `main` |
| --- | --- | --- | --- | --- |
| **1** | Scope-first key access & role-snapshotted approval audit | `#175`, `#186`, `#201`, `#203` | [`activation_approval_manifest.py`](../../contrib/mastercoin/tools/activation_approval_manifest.py), [`approval_audit.rs`](../../rust/crates/mastercoin-mcp/src/approval_audit.rs), [authority-rotation.md](authority-rotation.md) | **Built & enforced (`D-1`)** (steward pre-key scope verifier + `mastercoin-mcp` pre-key `allow_mainnet` gate & `0600` JSONL role-snapshot audit log) |
| **2** | Multi-scope spend caps, fail-closed pricing & signed cancellation receipts | `#174`, `#187`, `#204`, `clearing-surfaces.md` | [`receipt.rs`](../../rust/crates/mastercoin-sponsor/src/receipt.rs), [`policy.rs`](../../rust/crates/mastercoin-sponsor/src/policy.rs), [`relay.rs`](../../rust/crates/mastercoin-sponsor/src/relay.rs), [PEG-DESIGN.md](PEG-DESIGN.md) | **Built & enforced (`D-2`)** (`SponsorCancellationReceipt` across 5 reason codes with zero UTXO lock, WAL-backed `EpochBudgetTracker`, fail-closed fee quotes, `ceil` rounding & normalized intent idempotency) |
| **3** | Declarative routing bundles, strategy registry & CEL predicates | `#188`, `ADR 007`, `ADR 008` | [`routing_bundle_validator.py`](../../contrib/mastercoin/tools/routing_bundle_validator.py), [`example-fast-lane-routing.yaml`](../../contrib/mastercoin/tools/example-fast-lane-routing.yaml) | **Built & enforced (`D-3`)** (`stdlib` literal YAML/JSON parser, hand-written CEL-subset validator/evaluator & checked-in Fast Lane + `WotRole::Arbiter` routing bundle) |
| **4** | Code-generated operator-config inventory & drift gate | `#189` | [`feature_gate_inventory.py`](../../contrib/mastercoin/tools/feature_gate_inventory.py) -> [FEATURE-GATES.md](FEATURE-GATES.md); [`operator_config_inventory.py`](../../contrib/mastercoin/tools/operator_config_inventory.py) -> [OPERATOR-CONFIG.md](OPERATOR-CONFIG.md) | **Built & enforced (`D-0`, `D-4`)** (L1 consensus gates: 33 parsed by the inventory, 34 gate fields in `rules.h` pending the F-1 parser fix + 13 C++ `-omni*` flags & 72 Rust config fields with `secret`/`public` classification & 100% MCP redaction parity) |
| **5** | Held-settlement dispute freeze & prorated partial-refund receipts | `#173`, `#209` | [`dispute.rs`](../../rust/crates/mastercoin-escrow/src/dispute.rs), [`flow.rs`](../../rust/crates/mastercoin-escrow/src/flow.rs), [COMMERCE-PRIMITIVES.md](COMMERCE-PRIMITIVES.md) §1.3 | **Built & enforced (`D-5`)** (`HeldEscrowCoordinator` active-dispute hold freeze, checked `u128` floor-prorated `agent_fee_amount` splits & `SignedDisputeReceipt`) |
| **6** | Offline settlement receipt verification & rotatable witness trust manifests | `#199`, `#205`, `#210` | [`receipt_merkle.rs`](../../rust/crates/mastercoin-escrow/src/receipt_merkle.rs), [`receipt.rs`](../../rust/crates/mastercoin-sponsor/src/receipt.rs), [BITVM-WATCHER-DESIGN.md](BITVM-WATCHER-DESIGN.md) | **Built & enforced (`D-2`, `D-5`)** (`verify_offline_receipt_proof`, `OrderedTrustManifest` supporting `v1` genesis & rotated `v2` witness generations) |
| **7** | RFC 9162 §2.1 ordered Merkle selective-disclosure receipt proofs | `#211` | [`receipt_merkle.rs`](../../rust/crates/mastercoin-escrow/src/receipt_merkle.rs), `rust/crates/mastercoin-shielded`, [PRIVACY-FOUNDATION.md](PRIVACY-FOUNDATION.md) | **Built & enforced (`D-5`)** (RFC 9162 §2.1 `0x00`/`0x01` domain-separated non-padded Merkle trees & full-history-gated `export_selective_receipt_proof`) |

**Follow-on work since this document landed (2026-12-14):** PR #283
(merged 2026-12-14) — hardened HMAC-SHA256 sponsor change-key ratchet &
`StrictAtRest` quantum hygiene in `mastercoin-sponsor` (rows 2/6 sponsor
receipt & policy family). PR #284 — hash-only shielded v3 reference wire
primitives (`mastercoin-wire::shielded_v3`), adjacent to row 7's
selective-disclosure line; independent-QA REQUEST CHANGES (documentation
scoping) closed by a doc fix applied by Muse at the maintainer's
direction, re-QA PASS on head `bf51cd2a59`; awaiting maintainer merge.
PR #285 — the full swap use-case suite, in row 5's escrow-settlement
family; open, under Muse red-team QA.

---

## Part 1 — The Four Core Adopted Mechanisms (`#186`–`#189`)

### 1.1 Approval audit and pre-key scope isolation (`ductor-io/ductor` PR `#186`, with `#175`, `#201`, `#203`)

#### Upstream mechanism and exact invariants

Ductor treats human/operator approval of a pending action as an authenticated,
tenant-isolated, append-only state transition rather than an ephemeral HTTP
callback or log line:

1. **Authenticated principal & origin provenance (`#175`, `#203`).**
   `ApprovalLinkService` (`application/agentconversation/approval_link.go`)
   refuses unauthenticated or `Anonymous: true` principals with
   `ErrUnauthorized` before inspecting token claims, enforces HTTPS-only base
   origins and bounded link TTLs (`0 < ttl <= 24h`), and rejects submissions
   lacking configured public-origin / same-origin browser metadata or coming
   from inactive/rate-limited tenants (`#203`).
2. **Tenant scope check *before* cryptographic key access (`#186`).**
   An approval link wraps its encrypted payload in an outer envelope:
   ```text
   approvalTokenEnvelope { Version: int, TenantID: string, Ciphertext: string }
   ```
   `ApprovalLinkService.authorize()` extracts `principal.TenantID` from the
   authenticated context and passes it into `verify(ctx, token, principal.TenantID)`.
   `verify()` checks `envelope.TenantID != tenantID` and returns `ErrForbidden`
   **before** decoding base64 ciphertext or invoking
   `ApprovalTokenProtector.DecryptContext(ctx, ciphertext, tenantID, purpose)`.
   The unit regression (`TestApprovalLinkServiceBindsDecisionAndRejectsReplay`)
   explicitly instruments `protector.decrypts` and asserts `decrypts == 0` for
   unauthenticated, anonymous, and cross-tenant callers: an out-of-scope
   caller never becomes a decryption oracle and never triggers KMS/keystore I/O
   against another tenant's key hierarchy.
3. **Immutable role snapshot on the append-only decision event (`#186`, `#201`).**
   When an input decision is committed in `agent.Service.commitInputResponse()`
   (`application/agent/service.go`), the durable `domainagent.EventInputReceived`
   event persists a defensive copy of the actor's roles at decision time
   (`"actor_id": request.ActorID, "actor_roles": append([]string{}, request.Roles...)`)
   alongside `"tool_request"`, `"authorization"`, `"approved"`, and
   `"response_hash"` — even when `request.Approved == false` (a rejected input
   becomes a durable tool result without executing the action). Migration `551`
   (`#201`) enforces this invariant at the PostgreSQL schema boundary: every new
   approval decision row must carry a 1-dimensional `actor_roles` array of at
   most `128` non-null strings (an explicit empty slice `[]` is valid; `NULL`
   or nested/malformed arrays fail the check constraint), while preserving
   readability of pre-migration rows.

#### Mastercoin applications

1. **Steward feature-activation, deactivation, and alert ceremonies
   (`src/omnicore/activation.{h,cpp}`, `src/omnicore/notifications.cpp`,
   [authority-rotation.md](authority-rotation.md)).**
   On L1, Omni protocol messages `65534` (feature activation), `65533`
   (feature deactivation), and `65535` (client alert / version-expiry shutdown)
   are authorized by sender-address equality against the era's multisig set
   (rotating from the legacy Omni Foundation multisigs to
   `STEWARD_ACTIVATION_SENDER`, `STEWARD_DEACTIVATION_SENDER`, and
   `STEWARD_ALERT_SENDER` at `AUTHORITY_ROTATION_BLOCK`). Because L1 sees only
   the satisfied P2SH redeem script on-chain, the *who, in what steward role,
   for which network and Stage 0 replay digest* record must exist off-chain
   **before** any steward touches hardware-wallet or multisig key shares:
   - **Scope-first fence:** Signing tooling (`contrib/mastercoin/tools/` /
     `mastercoin-issuer`) must verify `(network, chain_genesis_hash,
     authority_era_active_at_height, target_gate_parameter)` against the local
     committed [FEATURE-GATES.md](FEATURE-GATES.md) disposition (`PLANNED`,
     never `RETIRED`) *before* opening wallet RPCs or hardware signing devices.
     Attempting to build an activation for a `RETIRED` gate (`FEES_FEATURE_BLOCK`
     or `MSC_BET_BLOCK`) or against a mismatched network (`mainnet` vs
     `testnet`/`signet`) aborts with zero signing-key calls.
   - **Append-only `ActivationApprovalManifest`:** Every co-signer appends a
     signed approval record capturing `actor_id`, `actor_roles` (e.g.,
     `["steward-multisig-signer", "release-maintainer"]`, bounded 1D list of
     `<= 16` non-empty role strings), `feature_id`, `activation_block`,
     `min_client_version`, `stage0_mainnet_reparse_sha256`, and `decision`
     (`approve` or `reject`), committed to the repository / release tag before
     broadcasting Type `65534`.
2. **Local AI-agent control plane (`rust/crates/mastercoin-mcp/src/lib.rs`) and
   desktop wallet confirmations (`rust/crates/mastercoin-desktop`).**
   `mastercoin-mcp` already enforces loopback-only daemon sockets
   (`127.0.0.1` / `[::1]`), scrubs `FORBIDDEN_SECRET_SUBSTRINGS` from bundle
   exports, gates `qsb_fund_address` on `--allow-mainnet` when configured for
   `mainnet`, and returns a dry-run preview on mutating tools
   (`qsb_fund_address`, `shielded_send_private`) unless `"confirm": true` is
   explicitly supplied. Adopting `#186`/`#201` completes the chain:
   - Check `(config.network, config.allow_mainnet, target_address_network,
     wallet_scope)` across *every* mutating tool (including extending
     `--allow-mainnet` enforcement to `shielded_send_private`) *before* reading
     `rpc_pass`, `proxy_api_key`, or `shielded_token_hex` onto an outbound
     socket.
   - Persist an append-only JSONL approval audit record (including rejected
     dry-run turnovers and confirmed spends) with `actor_id`, `actor_roles`,
     `tool_name`, `request_sha256`, and `approved: bool` so local autonomous
     agent sessions leave a tamper-evident audit trail independent of chat
     scrollback.
3. **Managed-property issuer operations (`rust/crates/mastercoin-issuer/src/ops.rs`).**
   Managed-property grant, revoke, and freeze-notice actions
   (`FREEZENOTICE_FEATURE_BLOCK`, 4,096-block notice window) carry property-level
   trust consequences analogous to feature activation; `mastercoin-issuer`
   should verify `property_id` ownership and network scope before unlocking
   issuer signing keys and emit a role-snapshotted `report.rs` audit artifact.

---

### 1.2 Spend caps, fail-closed pricing, and signed cancellation receipts (`ductor-io/ductor` PR `#187`, with `#174`, `#204`, `clearing-surfaces.md`)

#### Upstream mechanism and exact invariants

Ductor's clearing layer separates *Throttle / Quota Admission* from *Payable
Settlement Commit* and makes **over-cap refusal a first-class, recorded,
signed outcome** rather than an unhandled error or silent drop:

1. **Dual-scope per-currency integer-micros caps (`#174`).**
   `journal.SpendCaps` configures independent ceilings in integer currency
   micros at both **tenant** and **pool** scope. Any configured scope enforces
   an explicit currency allowlist: a winning quote in a currency with no
   configured allowance fails with `spend_cap_currency_unconfigured`; a quote
   exceeding the allowance fails with `spend_cap_exceeded`; a buyer-side market
   missing an authoritative settlement quote fails closed with
   `spend_cap_quote_unavailable`.
2. **Cancellation *without* payout admission (`#187`).**
   In `MarketService.CommitMarketWinners()` and `prepareMarketSettlement()`
   (`application/routing/market_service.go`), commit modes `"hold"` and
   `"immediate"` build an `AwardSettlementCommand` and run
   `s.spendCaps.Check(session.TenantID, session.PoolID, cmd.Currency, cmd.ClearingPriceMicros)`,
   rejecting the commit when over cap (`store.commits == 0`). When a buyer
   market subsequently commits with `CommitMode: "cancel"`
   (`receipt.Status == auction.MarketSettlementCancelled`),
   `prepareMarketSettlement()` returns `(nil, nil)` *before*
   `buildSettlementCommand()`:
   - **No** `AwardSettlementCommand` (no hold, no immediate payout, no money
     movement) is handed to storage (`require.Nil(t, store.captured)` in
     `TestBuyerMarketCancelRecordsSettlementWithoutPayout`).
   - **No** worker award or execution run is created.
   - The session transitions cleanly to `MarketSessionCommitted` and persists
     the signed `MarketSettlementCancelled` receipt — positive cryptographic
     evidence of *"this clearing did not execute, and here is the rule-bound
     reason why."*
3. **Five operational companion rules from `docs/operators/clearing-surfaces.md` and `#204`:**
   - **Fail-closed pricing outage:** When `connector_pricing.enabled: true` and
     price resolution fails (for example, Postgres is unreachable), execution is
     **aborted before any provider call** and logged with `(tenant, provider,
     action)` — an outage never silently makes paid actions free.
   - **Spender-adverse upward rounding:** Sub-cent costs round **up** at a
     single `10,000` micros/cent boundary so micro-actions cannot drain a cap
     indefinitely without advancing the accumulator.
   - **Throttle store vs. durable accounting store:** Sliding-window session
     caps in Redis are explicitly classified as *throttles* (requiring
     `noeviction`, because `allkeys-lru` silently uncaps every agent under
     memory pressure), distinct from the durable Postgres settlement journal.
     When a 5-minute spend lease expires mid-call, late commits pin to the
     ceiling and emit `agent_tool_spend_lease_expired` so under-reporting is
     observable.
   - **Monotonic pre-execution slot reservation:** `agent_rfq` reserves the
     full `evaluation_max_model_requests` ceiling under a row lock *before*
     inference; spent or uncertain slots survive restarts and are never
     refunded by raising config limits.
   - **Normalized idempotency keys (`#204`):** `Route` and `BatchRoute`
     normalize idempotency keys across envelope and options placements before
     quota/experiment/cap admission, storing dual `(legacy, canonical)`
     fingerprints so exact retries reuse their original admission rather than
     double-charging or bypassing caps.

#### Mastercoin applications

1. **Gasless fee-sponsor relay (`rust/crates/mastercoin-sponsor/src/policy.rs`,
   `relay.rs`, `server.rs`).**
   `mastercoin-sponsor` already implements the core structural analogue of
   `#174` in [`SponsorPolicy`](../../rust/crates/mastercoin-sponsor/src/policy.rs):
   - `allowed_properties: Vec<u32>` (explicit property allowlist — e.g. `MSC`
     `#1` and community stablecoin `#3` — rejecting unallowanced Omni
     properties just as `journal.SpendCaps` rejects
     `spend_cap_currency_unconfigured`),
   - `max_sponsor_cost_sats: u64` (per-transaction net satoshi ceiling
     `sponsor_input_sats - sponsor_change_sats` preventing BTC dust-drain),
   - `max_txs_per_sender: u32` over `window_secs: u64` via
     `SenderQuotaTracker`, and
   - `lease_ttl_secs: u64` (`120s` default) for two-phase `prepare -> finalize`
     UTXO reservations.

   Applying `#187`, `#204`, and `clearing-surfaces.md` identifies four concrete
   hardening upgrades for `mastercoin-sponsor`:
   - **Signed `SponsorCancellationReceipt` on cap/policy refusal (`#187`):**
     When `prepare` or `finalize` denies a request (`sponsor_cap_exceeded`,
     `sponsor_property_unconfigured`, `sponsor_sender_quota_exceeded`, or
     `sponsor_fee_quote_unavailable`), emit a deterministic secp256k1/BIP-340
     signed JSON receipt binding `(user_tx_sighash, property_id,
     requested_cost_sats, policy_cap_sats, reason_code, timestamp_unix)`
     *without* locking a sponsor UTXO or broadcasting. Wallets (`Mastercoin-Qt`
     Light Mode, Flutter mobile wallet, `mastercoin-mcp`) and autonomous agents
     can prove why a gasless send did not execute instead of retrying blindly.
   - **Pool-scope durable satoshi budget alongside per-sender memory throttle:**
     `SenderQuotaTracker` bounds memory at `MAX_TRACKED_SENDERS = 16_384` by
     pruning expired entries and evicting the oldest sender under random-address
     floods — the exact `allkeys-lru` eviction dynamic Ductor warns against in
     `clearing-surfaces.md`! Pairing `SenderQuotaTracker` (per-sender throttle)
     with a global / per-property **epoch satoshi spend cap** persisted to an
     append-only WAL guarantees that a Sybil address-rotation flood cannot
     drain total sponsor BTC reserves even if per-sender slots churn.
   - **Fail-closed fee-quote check:** If `omnicored` fee estimation or UTXO
     verification is unavailable, `mastercoin-sponsor` must abort `prepare`
     with `sponsor_fee_quote_unavailable` rather than falling back to a zero or
     unverified fee rate, and round `vsize * fee_rate_sat_vb` **up** (`ceil`)
     against the requester.
   - **Normalized `prepare` idempotency key (`#204`):** Canonicalize the
     caller's unsigned Omni payload + `vin[0]` outpoint into a deterministic
     intent digest so duplicate `prepare` retries return the existing lease (or
     existing cancellation receipt) without double-counting
     `SenderQuotaTracker` or locking a second sponsor UTXO.
2. **Consensus pegged-currency failure rule ([PEG-DESIGN.md](PEG-DESIGN.md),
   `FEATURE_PEGGED = 22`) and Rate-Limited Addresses
   ([design/RATE-LIMITED-ADDRESSES.md](design/RATE-LIMITED-ADDRESSES.md),
   `FEATURE_RATELIMIT = 24`).**
   Ductor's `#187` philosophy — *fail by rule, visibly, with an auditable
   record rather than partial/silent execution* — shares direct design kinship
   with `PEG-DESIGN.md`'s bonded redemption fund (when reserve coverage crosses
   the failure threshold, epoch settlement executes a deterministic,
   on-chain-recorded pro-rata failure transition rather than freezing silently
   or allowing first-mover bank runs) and `FEATURE_RATELIMIT`'s consensus
   rolling-window spend ceiling.
3. **Paid autonomous work in the multi-agent Fast Lane.**
   Agent tasks dispatched across the peer mesh carry token/compute budgets;
   adopting monotonic pre-execution ceiling reservation (`agent_rfq`) and
   signed over-cap cancellation receipts prevents runaway retry loops across
   worker wakes.

---

### 1.3 Declarative routing bundles, registered strategies, and CEL predicates (`ductor-io/ductor` PR `#188`, `CONTEXT.md`, `ADR 007/008`)

#### Upstream mechanism and exact invariants

In Ductor, work routing is **pure declarative data** validated mechanically at
parse and reconciliation time (`application/routing/bundle`,
`configs/example-routing.yaml`):

1. **Literal, diffable bundle contract (`#188`).**
   `bundle.ParseBundle(data, tenantID)` parses strict YAML with unknown-key
   rejection and **forbids runtime templating** (no `${SECRETS.x}`, no YAML
   anchors, no `!include`). Every bundle has four explicit sections keyed by
   stable tenant-scoped handles (`name`):
   - `pools`: named destination groups binding a strategy resolved through
     `strategy.Registry` (`builtin.StrategyWeightedRR` =
     `weighted_round_robin`, geographic weighted/fallback strategies, etc.),
   - `recipients`: named workers/endpoints bound to `pool_name` with explicit
     `enabled` flags,
   - `rules`: priority-ordered predicates (`lower priority integer = higher
     precedence`, terminated by an explicit `expression: "true"` catch-all at
     `priority: 999`) whose boolean expressions over `routable.attributes.*`
     are type- and syntax-checked at parse time via
     `rulecel.Engine.ValidateRuleCondition(r.Expression)` (for example,
     `has(routable.attributes.region) && routable.attributes.region == 'EU'`),
   - `workflows`: immutable `(family_slug, version)` pins that must already be
     published before the bundle activates (`ADR 007`).
2. **Strict lifecycle vocabulary (`CONTEXT.md` & `ADR 008`).**
   Ductor separates five distinct states that ad-hoc agent queues routinely
   conflate:
   - **Routing decision:** selecting a destination + recording the rule/strategy
     explanation,
   - **Claim & Claim budget:** a worker's exclusive, time-limited lease on a
     queued item, bounded by a per-recipient unreleased-claim ceiling,
   - **Delivery acceptance vs. Unknown delivery:** an attempted dispatch whose
     acknowledgement timed out is `unknown_delivery` — **never** assumed
     rejected or safe to blindly re-dispatch without idempotency reconciliation,
   - **Business outcome:** verified task completion (e.g., green CI + QA
     verdict), recorded separately from claim or delivery.

#### Mastercoin applications

1. **Declarative Fast Lane & peer-mesh job routing (`contrib/mastercoin/tools/`).**
   Today, Mastercoin's multi-agent engineering lane rules — project priority
   (`mastercoin-core` first), `run_on` host/lane affinity, the real-CPU load
   guard (`claim only when host_cpu_pct <= 85`), CUDA GPU capability matching
   for QSB Config A grinding, and independent QA separation (author agent cannot
   QA its own PR head; `src/` / consensus / CI changes route to maintainer
   hold) — live primarily as prompt prose re-read by each worker on wake.
   Expressing those rules as a Ductor-style declarative bundle makes them
   diffable, unit-testable, and mechanically enforceable by a stdlib validator:

   ```yaml
   # Target declarative schema for Mastercoin Fast Lane routing (Ductor #188 pattern)
   schema: mastercoin.routing-bundle/v1
   pools:
     - name: rust-contrib-workers
       categories: [rust, contrib, docs, tests]
       strategy: weighted_round_robin
       claim_budget_max_unreleased: 2
     - name: qsb-cuda-grinders
       categories: [qsb, gpu-cuda]
       strategy: weighted_round_robin
       claim_budget_max_unreleased: 1
     - name: independent-qa
       categories: [qa-adversarial]
       strategy: weighted_round_robin
       claim_budget_max_unreleased: 3
     - name: maintainer-consensus-gate
       categories: [consensus-src, ci-release]
       strategy: direct_hold
       claim_budget_max_unreleased: 16

   rules:
     - name: hold-consensus-and-ci-for-maintainer
       priority: 10
       expression: "routable.touches_src || routable.touches_ci_release"
       pool_name: maintainer-consensus-gate
       enabled: true
     - name: route-qsb-grind-to-cuda
       priority: 50
       expression: "routable.kind == 'qsb_grind' && recipient.has_cuda && recipient.cpu_pct <= 85"
       pool_name: qsb-cuda-grinders
       enabled: true
     - name: route-pr-head-to-independent-qa
       priority: 100
       expression: "routable.stage == 'ready_for_qa' && recipient.id != routable.author_id && recipient.cpu_pct <= 85"
       pool_name: independent-qa
       enabled: true
     - name: default-fast-lane-build
       priority: 999
       expression: "recipient.cpu_pct <= 85"
       pool_name: rust-contrib-workers
       enabled: true
   ```

2. **Web-of-Trust escrow arbiter & sponsor relay selection
   (`rust/crates/mastercoin-escrow/src/wot.rs`, `rust/crates/mastercoin-sponsor`).**
   `mastercoin-escrow` maintains a signed Web-of-Trust graph (`WotGraph`,
   `WotRole`, `wot_mirror.rs`) of bonded commercial arbiters and service
   operators ([COMMERCE-PRIMITIVES.md](COMMERCE-PRIMITIVES.md)). Adopting the
   routing-bundle pattern lets marketplaces and wallets express arbiter-pool
   selection (filtering eligible `WotRole::Arbiter` nodes by `MSC` `#1` bond
   floor, dispute category, region/jurisdiction attributes, and active claim
   load) and gasless `mastercoin-sponsor` relay selection (filtering by
   `allowed_properties` and `fee_rate_sat_vb`) as inspectable local policy
   bundles rather than hardcoded endpoints.

---

### 1.4 Operator-config inventory, secret classification, and drift gate (`ductor-io/ductor` PR `#189`)

#### Upstream mechanism and exact invariants

Ductor eliminates configuration drift between source code, operator runbooks,
and shipped binaries via `tools/operator-config-inventory/main.go` (`#189`):

1. **Static AST + documentation cross-discovery.**
   The generator parses Go config packages (`go/ast`, `go/parser`, struct tag
   reflection, including named map types and pointer indirections fixed in
   `#189`), discovers `DUCTOR_*` environment aliases, and scans operator
   markdown/YAML docs (`docs/operators/*.md`, `configs/*.yaml`) to emit a
   canonical `ductor.operator-config-inventory/v1` artifact at
   `internal/releaseidentity/embedded/operator_config_inventory.json`.
2. **Explicit lifecycle scope & secret sensitivity classification.**
   Every setting is classified along two mandatory axes:
   - **Lifecycle authority scope:** `static/startup/restart-required` vs.
     `dynamic/writable/hot-reload` (preventing operators from assuming a
     restart-only cap such as `routing.spend_caps` hot-reloads without bouncing
     replicas), and
   - **Sensitivity:** `"secret"` vs. `"public"` (for example, the ledger
     witness private signing key retains `"secret"` sensitivity while
     `settlement.ledger_anchor.public_key_pem` and `routing.spend_caps` are
     classified `"public"`).
3. **Embedded release-identity & CI SHA-256 drift gate.**
   The JSON inventory is embedded directly into the release binary
   (`internal/releaseidentity`) and verified in CI by
   `TestStaticConfigInventoryExactBytesAndScope`, which checks both live
   regeneration parity and the pinned `expectedStaticConfigInventorySHA256`
   digest. Adding or renaming a config field or secret without regenerating the
   inventory fails CI deterministically.

#### Mastercoin applications

1. **Phase 1 (Built & enforced on `main`) — Consensus feature-gate inventory:**
   Applied directly to `src/omnicore/rules.h` and `src/omnicore/rules.cpp`,
   where silent drift between code and documentation carries consensus-split
   risk. Detailed in **Part 2** below.
2. **Phase 2 (Built & enforced on `main`) — Daemon `-omni*` flags & Rust service config/secret
   inventory (`contrib/mastercoin/tools/operator_config_inventory.py` -> [OPERATOR-CONFIG.md](OPERATOR-CONFIG.md)):**
   Extends the exact `#189` two-axis classification (`restart_required` +
   `sensitivity: secret | public`) across:
   - **C++ Omni operator flags (`src/omnicore/`):** `-omni*` CLI /
     `mastercoin.conf` options, explicitly isolating consensus-authority
     overrides (`-omniactivationallowsender`, `-omniactivationignoresender`,
     `-omnialertallowsender`, `-omnialertignoresender` — see
     [authority-rotation.md](authority-rotation.md)) from benign RPC/indexing
     knobs.
   - **Rust service & MCP configuration structs (`rust/crates/*`):**
     `McpConfig` (`rust/crates/mastercoin-mcp/src/lib.rs`), `SponsorPolicy` and
     CLI flags (`rust/crates/mastercoin-sponsor`), `mastercoin-proxy`,
     `mastercoin-shielded`, and `mastercoin-indexer` — mechanically tagging
     `rpc_pass`, `proxy_api_key`, `shielded_token_hex`, and private key paths
     as `sensitivity: "secret"` and cross-checking that every secret field name
     is covered by `mastercoin-mcp`'s `FORBIDDEN_SECRET_SUBSTRINGS` guard.
   The generated inventory covers the 13 C++ `-omni*` flags and 72 Rust
   service/MCP config fields with `secret`/`public` classification and 100%
   MCP redaction parity, drift-gated in CI (`D-0`, `D-4`; see the status
   matrix, row 4).

---

## Part 2 — The Consensus Feature-Gate Inventory Tool (Built)

[`contrib/mastercoin/tools/feature_gate_inventory.py`](../../contrib/mastercoin/tools/feature_gate_inventory.py)
(`449` lines, Python `stdlib` only) implements the `#189` generated-inventory
and drift-gate pattern against Mastercoin's L1 consensus rules in
`src/omnicore/rules.h` and `src/omnicore/rules.cpp`.

### How the parser and disposition gate work

The generator runs four deterministic extraction passes without heuristics or
silent fallbacks:

1. **`parse_feature_constants(header_text)`:** Extracts every
   `const uint16_t FEATURE_* = <id>;` declaration in `src/omnicore/rules.h`
   together with its preceding `//!` docstring and exact `file:line` location.
2. **`parse_gate_fields(header_text)`:** Brace-scans `class CConsensusParams`
   for `int *_BLOCK;` activation fields plus the `NONFUNGIBLETOKEN_ISSUER_DATA`
   gate field, explicitly excluding `NON_GATE_FIELDS = {"GENESIS_BLOCK",
   "LAST_EXODUS_BLOCK"}` (historical Exodus crowdsale window bounds, not
   feature gates).
3. **`parse_assignments(cpp_text)`:** Brace-matches the three per-network
   constructors (`CMainConsensusParams`, `CTestNetConsensusParams`,
   `CRegTestConsensusParams`) in `src/omnicore/rules.cpp` and parses every gate
   assignment. Both `NEVER_ACTIVATED_BLOCK` and
   `std::numeric_limits<int>::max()` normalize to `never: True` (rendered as
   `NEVER (INT_MAX)`). Any unrecognized C++ expression is **never guessed**: it
   is recorded under `unparsed` with its network, raw token, and `file:line`.
4. **`parse_activation_map(cpp_text)` + `MAINNET_NEVER_DISPOSITIONS` check:**
   Scans the `ActivateFeature()` `switch (featureId)` block in
   `src/omnicore/rules.cpp` to bind `FEATURE_*` constants to `CConsensusParams`
   fields (flagging any orphan `FEATURE_*` constant lacking a `case` branch as
   `UNPARSED`), and cross-checks every gate parked at `NEVER_ACTIVATED_BLOCK`
   on mainnet against `MAINNET_NEVER_DISPOSITIONS`. Any mainnet `NEVER` gate
   missing an explicit `PLANNED` or `RETIRED` status, target milestone, and
   rationale is flagged as `UNDECIDED` / `UNPARSED` so no unowned activation
   placeholder can silently accumulate on `main`.

### CLI modes and verification commands

```sh
# 1. Machine-readable JSON inventory (stdout):
python3 contrib/mastercoin/tools/feature_gate_inventory.py

# 2. Regenerate the committed Markdown table after an explicit rules.{h,cpp} change:
python3 contrib/mastercoin/tools/feature_gate_inventory.py --markdown \
  > doc/mastercoin/FEATURE-GATES.md

# 3. CI / pre-merge drift check (exits 0 when in sync, 1 with unified diff on drift):
python3 contrib/mastercoin/tools/feature_gate_inventory.py \
  --check doc/mastercoin/FEATURE-GATES.md

# 4. Parser & live-repository invariant unit suite (26 tests in
#    test_feature_gate_inventory.py; 101 across contrib/mastercoin/tools/tests, stdlib unittest):
python3 -m unittest discover -v -s contrib/mastercoin/tools/tests
```

### Current baseline on `main`

- **Inventoried gates:** the generated inventory currently parses **33 gates**
  (`19` active on mainnet, `12` planned behind `NEVER_ACTIVATED_BLOCK` —
  including `AUTHORITY_ROTATION_BLOCK`, `QSB_BLOCK`, `QSB_ID_V2_BLOCK`,
  `WITNESS_V0_BLOCK`, `WITNESS_V1_BLOCK`, `AMOUNTBOUNDS_FEATURE_BLOCK`, and
  `FREEZENOTICE_FEATURE_BLOCK` — and `2` permanently retired:
  `FEES_FEATURE_BLOCK` and `MSC_BET_BLOCK`). `src/omnicore/rules.h` carries
  **34 gate fields**: the parser misses brace-initialized
  `PEGGED_FEATURE_BLOCK` (`FEATURE_PEGGED`), so this stays an explicit
  33-parsed / 34-real parser gap until the F-1 parser fix
  ([FEATURE-GATE-PARSER-FIX-SPEC.md](FEATURE-GATE-PARSER-FIX-SPEC.md)) lands.
- **Unparsed / undecided items:** **0 `UNPARSED`** — see
  [FEATURE-GATES.md](FEATURE-GATES.md).
- **Unit test coverage (`contrib/mastercoin/tools/tests/test_feature_gate_inventory.py`):**
  **26/26 passing** in that module (101 tests across the six
  `contrib/mastercoin/tools/tests/` modules), covering `FEATURE_*` extraction,
  Exodus bound exclusion, `NEVER_ACTIVATED_BLOCK` / `INT_MAX` normalization,
  unparsed expression flagging, `ActivateFeature()` mapping, missing Phase 1
  disposition rejection, and live-tree sync
  (`test_live_repo_has_zero_unparsed_and_doc_in_sync`).
  Issue `mastercoin-MSC/mastercoin-core#248` tracks extending `--check` to
  cross-verify [MASTERCOIN-SPEC.md](MASTERCOIN-SPEC.md) §3.1 against
  `src/omnicore/rules.{h,cpp}`.

---

## Part 3 — Follow-On Ductor Clearing & Witness Mechanisms Evaluated for Mastercoin (`#173`–`#211`)

Following `#186`–`#189`, `ductor-io/ductor` landed three tightly coupled
settlement-escrow and cryptographic-witness mechanisms (`#173`, `#199`, `#205`,
`#209`, `#210`, `#211`). Because Mastercoin's Phase 2–4 Rust stack operates on
the same commercial primitives without a central database custodian, these
three patterns are adopted into the L2 design record below.

### 3.1 Held-settlement dispute freeze and prorated partial refunds (`ductor-io/ductor` PRs `#173`, `#209`)

- **Upstream mechanism:** Opening a dispute on a held market settlement (`#173`)
  writes an immutable dispute event that **freezes** the hold — blocking both
  normal seller capture and buyer release while arbitration is active — and
  resolves via `uphold`, full refund, or `refund_partial` (`#209`). In
  `refund_partial` (`domain/settlement/journal/dispute.go`,
  `application/agentrfq/award_service.go`), `0 < buyer_refund < original_hold`
  posts a single balanced journal transaction that returns `buyer_refund` to
  the buyer, captures the remainder for the worker and platform with the
  platform fee **prorated and rounded down** (`floor`) to an integer currency
  micro, binds the signed work receipt to `(refund_amount, captured_split,
  journal_checkpoint)`, refuses conflicting replay amounts, and bounds any
  subsequent reversal strictly to the net captured amount.
- **Mastercoin application (`rust/crates/mastercoin-escrow/src/flow.rs`,
  [COMMERCE-PRIMITIVES.md](COMMERCE-PRIMITIVES.md) §1.3):**
  `mastercoin-escrow` already constructs non-custodial 2-of-3 and 3-of-5 BIP-67
  P2SH multisig escrows (`EscrowTerms`) settled via chained Class C Type 0
  `SimpleSend` legs (`SettlementLeg`, `vin[0]` escrow spend + `vout[1]`
  continuation output + highest-`vout` recipient reference) with an optional
  `agent_fee_amount` and a pre-signed `nLockTime` (`LOCKTIME_ENABLED_SEQUENCE =
  0xFFFF_FFFE`) buyer refund backstop. Adopting `#173` and `#209` sharpens the
  off-chain arbitrator / wallet coordination protocol around `flow.rs`:
  1. **Dispute-freeze state lock (`#173`):** Once any party submits a signed
     dispute notice referencing the funding `OutPoint`, honest arbitrator and
     wallet coordinators freeze happy-path release co-signing until an explicit
     signed ruling (`uphold`, `refund_full`, or `refund_partial`) is recorded
     (preventing race conditions where a seller collects a late buyer signature
     while an arbitrator co-signs a refund).
  2. **Deterministic floor-prorated `agent_fee_amount` & signed split receipt
     (`#209`):** On a partial split returning `buyer_refund` out of `amount`,
     the arbitrator/platform fee defaults to deterministic integer floor
     proration:
     $$\text{captured\_fee} = \left\lfloor \frac{(\text{amount} - \text{buyer\_refund}) \times \text{agent\_fee\_amount}}{\text{amount}} \right\rfloor$$
     using checked `u128` intermediate multiplication so `buyer_refund +
     seller_payout + captured_fee == amount` holds to the exact base unit with
     zero dust residual, accompanied by a signed dispute-ruling receipt bound
     to the chained settlement `txid`s.

### 3.2 Offline receipt verification and rotatable witness trust manifests (`ductor-io/ductor` PRs `#199`, `#205`, `#210`)

- **Upstream mechanism:** `ductor receipt-verify` (`#199`,
  `scripts/demo-receipt-proof.sh`) verifies a signed settlement receipt
  completely offline — requiring no database, network socket, or credentials —
  against only two public trust files (`receipt-keys.json` and
  `anchor-pubkey.pem`). Mutating a \$4.20 settlement (`3,780,000` worker payout
  micros + `420,000` fee micros) by a single cent fails verification against
  the journal witness (`journal proof does not match the signed receipt
  checkpoint`), and mutating the 64-hex-char worker definition hash fails
  signature payload verification (`verify receipt: payload hash mismatch`).
  PR `#205` (`infrastructure/storage/postgres/settlementjournal/anchor_keys.go`,
  `cmd/ductor/ledger_anchor_trust.go`) adds witness signing-key rotation: `v2`
  anchor records sign `(key_id, generation)` while preserving the `v1` genesis
  public key as the stable stream lock identity, and verifiers accept an
  **ordered public trust manifest** spanning historical and rotated generations.
  PR `#210` adds an opt-in bounded WORM witness (`256` signed heads, `8 KiB`
  object cap, S3 Object Lock `COMPLIANCE` retention + conditional writes).
- **Mastercoin application:**
  1. **Standalone offline `receipt-verify` mode in `mastercoin-tx` /
     `mastercoin-escrow` / `mastercoin-sponsor`:** Every off-chain signed
     artifact Mastercoin produces — `mastercoin-sponsor` fee-sponsorship /
     cancellation receipts, `mastercoin-escrow` arbitration split rulings,
     `mastercoin-mcp` `qsb_audit_bundle` proofs, and BitVM watcher challenge
     dossiers ([BITVM-WATCHER-DESIGN.md](BITVM-WATCHER-DESIGN.md)) — should be
     verifiable offline against a static JSON proof file + pinned public keys,
     with negative regression vectors mirroring `#199` (1-satoshi / 1-base-unit
     payout tamper and policy/script-hash tamper).
  2. **Generation-ordered public trust manifests (`#205`):** Directly mirrors
     Mastercoin's height-gated `AUTHORITY_ROTATION_BLOCK`
     ([authority-rotation.md](authority-rotation.md) — historical blocks verify
     against legacy keys; post-rotation blocks verify against steward keys) and
     provides the target key-rotation complement to
     `mastercoin-escrow/src/wot_mirror.rs` (which today implements append-only
     attestation superseding and `AttestationKind::Revoke` emergency
     revocations over static `IdentityCard` pubkeys), enabling offline tools to
     verify mixed-era receipt histories without weakening historical pinning.

### 3.3 Selective-disclosure receipt proofs via RFC 9162 ordered Merkle trees (`ductor-io/ductor` PR `#211`)

- **Upstream mechanism:**
  `infrastructure/storage/postgres/settlementjournal/receipt_merkle.go` and
  `receipt_proof_selective.go` (`#211`) export compact audit proofs revealing
  **only** the journal postings referenced by a single signed receipt out of a
  journal prefix of up to `50,000` entries:
  - Uses the **RFC 9162 §2.1** (Certificate Transparency v2) ordered,
    non-padded binary Merkle tree (`receiptMerkleSplit` splits `count` at the
    largest power of two `k < count`), avoiding duplicate-leaf second-preimage
    ambiguities.
  - Enforces explicit domain separation between leaves and internal nodes:
    $$\text{Leaf}(h) = \text{SHA-256}(\texttt{0x00} \parallel \texttt{"sj-chain-hash-v1\textbackslash n"} \parallel h), \qquad \text{Node}(L, R) = \text{SHA-256}(\texttt{0x01} \parallel L \parallel R)$$
  - **Full-history verification gate before export:** Before signing a
    selective checkpoint, the exporter verifies the *entire* journal chain from
    genesis through the current witness anchor; if any earlier unrelated entry
    was deleted or tampered with, selective proof export refuses to run.
- **Mastercoin application (`rust/crates/mastercoin-shielded`,
  `rust/crates/mastercoin-escrow/src/privacy.rs`,
  [PRIVACY-FOUNDATION.md](PRIVACY-FOUNDATION.md)):**
  Mastercoin's shielded layer anchors off-chain batches to Bitcoin L1 via
  compact 48-byte `"MSC1"` Class C `OP_RETURN` commitments and already
  prioritizes programmable, scoped selective disclosure for counterparties and
  auditors. Adopting `#211`'s exact RFC 9162 §2.1 `0x00` / `0x01`
  domain-separated ordered Merkle construction for multi-receipt sponsor logs,
  escrow arbitration batches, and reserve attestations lets an operator or user
  prove to a third-party verifier that their specific settlement or
  cancellation receipt was committed inside an L1-anchored `"MSC1"` (or
  `AnyData`) batch root — while keeping every sibling participant's amounts,
  addresses, and volume confidential.

---

## Part 4 — Adoption Sequence and What "Green" Looks Like

Following the review-checklist convention established in
[QSB-ADOPTION.md](QSB-ADOPTION.md) §3, every Ductor-derived deliverable lands on
a dedicated branch linked to a claimed GitHub issue, keeps `std`-only Rust /
`stdlib`-only Python zero-dependency builds intact, touches zero L1 consensus
rules on `main`, and carries the attribution block from [Credit](#credit).

### Deliverable D-0 — Consensus feature-gate inventory & drift gate (`#189` pattern, PR `#47` + Phase 1 dispositions) — **SHIPPED**

- [x] `contrib/mastercoin/tools/feature_gate_inventory.py` (`stdlib`-only)
      parses the 33 gates currently emitted into `FEATURE-GATES.md` across
      `src/omnicore/rules.{h,cpp}` with `0 UNPARSED` items; `rules.h` carries
      34 gate fields, with brace-initialized `PEGGED_FEATURE_BLOCK` missed
      until the F-1 parser fix lands.
- [x] `NEVER_ACTIVATED_BLOCK` / `INT_MAX` rendered explicitly as
      `NEVER (INT_MAX)`; `GENESIS_BLOCK` and `LAST_EXODUS_BLOCK` excluded.
- [x] Every mainnet `NEVER_ACTIVATED_BLOCK` gate carries a mandatory `PLANNED`
      or `RETIRED` Phase 1 disposition; missing dispositions fail `--check`.
- [x] `python3 contrib/mastercoin/tools/feature_gate_inventory.py --check doc/mastercoin/FEATURE-GATES.md`
      and all `101` unit tests in `contrib/mastercoin/tools/tests/` (26 in
      `test_feature_gate_inventory.py`) pass.

### Deliverable D-1 — Steward & MCP pre-key scope fence + approval audit log (`#175` / `#186` / `#201` pattern, issue `#253`) — **SHIPPED**

- [x] [`contrib/mastercoin/tools/activation_approval_manifest.py`](../../contrib/mastercoin/tools/activation_approval_manifest.py)
      (`stdlib`-only) validates `(network, target_gate, feature_id,
      activation_block, stage0_replay_sha256, actor_id, actor_roles)` against
      `feature_gate_inventory.py` output *before* invoking `sign_callback`.
- [x] Negative tests in
      [`test_activation_approval_manifest.py`](../../contrib/mastercoin/tools/tests/test_activation_approval_manifest.py)
      verify zero signing-callback invocations (`callback_calls == 0`) when
      network mismatches, `actor_roles` is malformed (`> 16` entries, duplicates,
      2D lists, or empty strings), or target gate is `RETIRED`
      (`FEES_FEATURE_BLOCK`, `MSC_BET_BLOCK`).
- [x] [`rust/crates/mastercoin-mcp/src/approval_audit.rs`](../../rust/crates/mastercoin-mcp/src/approval_audit.rs)
      and [`lib.rs`](../../rust/crates/mastercoin-mcp/src/lib.rs) enforce
      pre-key `(network, allow_mainnet)` scope across both `qsb_fund_address`
      and `shielded_send_private` (`0` daemon TCP connections on refusal) and
      record append-only `0600` JSONL approval decisions (`approved: true` and
      `approved: false`) with defensive `actor_roles` snapshots and
      `FORBIDDEN_SECRET_SUBSTRINGS` scrubbing (`cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-mcp`).

### Deliverable D-2 — Sponsor fail-closed quotes, pool budgets, and signed cancellation receipts (`#174` / `#187` / `#204` pattern, issue `#253`) — **SHIPPED**

- [x] [`rust/crates/mastercoin-sponsor/src/receipt.rs`](../../rust/crates/mastercoin-sponsor/src/receipt.rs)
      and [`relay.rs`](../../rust/crates/mastercoin-sponsor/src/relay.rs) emit
      RFC 6979 low-S secp256k1 signed `SponsorCancellationReceipt` artifacts
      with closed reason codes (`sponsor_cap_exceeded`,
      `sponsor_property_unconfigured`, `sponsor_sender_quota_exceeded`,
      `sponsor_fee_quote_unavailable`, `sponsor_epoch_budget_exceeded`) on
      `prepare` refusals (including HTTP `422` `/api/v1/sponsor/prepare*`
      responses), locking **zero** sponsor UTXOs and broadcasting nothing.
- [x] WAL-backed `EpochBudgetTracker` (`max_epoch_budget_sats`, `epoch_secs`,
      `RESERVE`/`COMMIT`/`RELEASE`/`PIN`) in
      [`policy.rs`](../../rust/crates/mastercoin-sponsor/src/policy.rs) pairs
      with `SenderQuotaTracker` so `> MAX_TRACKED_SENDERS` (`16,384`) Sybil
      address-rotation churn cannot exceed the operator's aggregate BTC
      sponsorship ceiling.
- [x] Unavailable/zero `estimatesmartfee` quotes fail closed before UTXO
      selection, `checked_fee_sats_ceil` / `checked_fee_sats_from_sat_kvb_ceil`
      round up (`ceil`) against the spender, and `compute_prepare_intent_id`
      returns idempotent leases or cached cancellation receipts on duplicate
      `prepare` retries (`cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-sponsor`).

### Deliverable D-3 — Declarative routing bundle parser & CEL-subset validator (`#188` pattern, issue `#253`) — **SHIPPED**

- [x] [`contrib/mastercoin/tools/routing_bundle_validator.py`](../../contrib/mastercoin/tools/routing_bundle_validator.py)
      (`stdlib`-only, zero `eval()`) parses literal YAML/JSON routing bundles
      (`pools`, `recipients`, `rules`, `workflows`), rejecting unknown keys,
      `${...}` secret interpolation, YAML tags/anchors, unregistered strategies,
      non-numeric workflow versions (`"v1"`), duplicate handles, and rules
      lacking an enabled `priority: 999` catch-all.
- [x] [`test_routing_bundle_validator.py`](../../contrib/mastercoin/tools/tests/test_routing_bundle_validator.py)
      validates [`example-fast-lane-routing.yaml`](../../contrib/mastercoin/tools/example-fast-lane-routing.yaml)
      (`python3 contrib/mastercoin/tools/routing_bundle_validator.py --check contrib/mastercoin/tools/example-fast-lane-routing.yaml`)
      across `touches_src` maintainer holds, `has_cuda` QSB grinders,
      `recipient.id != routable.author_id` independent QA, `WotRole::Arbiter`
      `MSC` bond pools, and `cpu_pct <= 85` guards.

### Deliverable D-4 — Operator-config & secret-sensitivity inventory (`#189` Phase 2, issue `#253`) — **SHIPPED**

- [x] [`contrib/mastercoin/tools/operator_config_inventory.py`](../../contrib/mastercoin/tools/operator_config_inventory.py)
      inventories all `13` C++ `-omni*` daemon flags (isolating the `4`
      consensus-authority overrides) and `72` fields across `12` Rust service
      config structs (`McpConfig`, `SponsorPolicy`, `mastercoin-proxy`,
      `mastercoin-shielded`, `mastercoin-indexer`), rendering
      [OPERATOR-CONFIG.md](OPERATOR-CONFIG.md) with `restart_required` and
      `secret`/`public` sensitivity classifications (`0 UNPARSED`).
- [x] `python3 contrib/mastercoin/tools/operator_config_inventory.py --check doc/mastercoin/OPERATOR-CONFIG.md --require-mcp-redaction`
      and [`test_operator_config_inventory.py`](../../contrib/mastercoin/tools/tests/test_operator_config_inventory.py)
      enforce zero doc drift and 100% `FORBIDDEN_SECRET_SUBSTRINGS` coverage
      across all `7` workspace `SECRET` fields.

### Deliverable D-5 — Escrow dispute-freeze / floor-proration & RFC 9162 offline receipt proofs (`#173` / `#199` / `#205` / `#209` / `#211` pattern, issue `#253`) — **SHIPPED**

- [x] [`rust/crates/mastercoin-escrow/src/dispute.rs`](../../rust/crates/mastercoin-escrow/src/dispute.rs)
      (`HeldEscrowCoordinator`) freezes happy-path release/capture while a
      dispute is active on the funding `OutPoint`, resolves `Uphold`,
      `RefundFull`, and `RefundPartial` via checked `u128` floor proration up to
      `i64::MAX` with zero base-unit residual, bounds warranty reversals to net
      captured funds, and emits signed `SignedDisputeReceipt` + `flow.rs`
      `SettlementLeg` vectors.
- [x] [`rust/crates/mastercoin-escrow/src/receipt_merkle.rs`](../../rust/crates/mastercoin-escrow/src/receipt_merkle.rs)
      implements RFC 9162 §2.1 (`0x00` leaf / `0x01` internal node) non-padded
      ordered Merkle trees, `OrderedTrustManifest` (`v1` genesis + rotated `v2`
      witness key generations), full-history-gated
      `export_selective_receipt_proof`, and standalone offline
      `verify_offline_receipt_proof` rejecting 1-unit payout mutations,
      policy-hash mutations, corrupted early journal entries, and out-of-window
      leaf indices (`cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-escrow`).
