# Shielded pool operator visibility — audit and minimisation design

Status: draft audit + design, filed by the Fast Lane privacy series
(jobs 20261215-2252 audit, 20261215-2253 edge correlation). Audit and
design only — no code changes proposed for merge by this document.
Code references are to `mastercoin-core` main at `0a026d8db8`,
crate `rust/crates/mastercoin-shielded`.

## 1. Baseline and scope

Monero's operator baseline is zero: there is no pool operator, no
intake server, and no bridge watcher, so no party holds a privileged
view of other people's transactions. Every item below that any
Mastercoin operator learns is, by that baseline, a gap. This audit
enumerates the view of three distinct roles, which are easy to
conflate and must not be:

- the **pool operator** (runs `pool_server.rs`: note state, transfer
  intake, epoch flush, swap records, WAL);
- the **checkpoint signers** (the 2-of-3 quorum in `operator.rs`,
  who attest pool checkpoints);
- the **bridge operator** (runs `l1_bridge.rs`: peg-in watching and
  peg-out broadcast).

## 2. Audit table — what each role learns

Severity is scored against the Monero baseline (zero operators):
High = links a person to a transaction or destination; Medium =
links transactions to each other or leaks global activity; Low =
public-by-design data whose exposure is a deployment concern.

| # | Item learned | Who | Where in code | Severity |
|---|---|---|---|---|
| 1 | Global activity: note count, nullifier count, pending epoch txs, flush policy, timing pads, state root — served to anyone who can reach the port, unauthenticated | anyone | `pool_server.rs` `GET /v2/status` (dispatch `handle_pool_http`, lines 1016–1262) | Low |
| 2 | The complete note graph: every note's index, commitment, `note_pk`, envelope, plus the full nullifier set, unauthenticated. Content is encrypted/commitment-hidden, but commitment + `note_pk` are stable cleartext identifiers | anyone | `pool_server.rs` `GET /v2/notes?since=N` | Medium |
| 3 | Latest quorum checkpoint incl. per-operator attestations, unauthenticated | anyone | `pool_server.rs` `GET /v2/checkpoint` | Low |
| 4 | Peg-in timing, the new note's commitment + `note_pk`, and the submitter's transport IP (unless proxied). The amount is **not** learned — see §3 | pool operator | `pool_server.rs` `POST /v2/pegin` (admin bearer) | Medium |
| 5 | Full transfer graph edge per transaction: every input nullifier + decoy `ring_indices`, every output commitment/`note_pk`/envelope, tx digest, exact submission timing, peer IP. Amounts are proof-hidden (Pedersen/Bulletproofs); the link between spent nullifiers and created outputs in one tx is not | pool operator | `pool_server.rs` `POST /v2/transfer` (no authentication), `POST /v2/epoch/submit` (same view, batched flush only decorrelates at flush granularity) | High |
| 6 | A complete, replayable transcript of every transfer (nullifiers, rings, outputs, order/timing by file position), written before state mutation, **unencrypted at rest** | pool operator (and anyone who obtains the file) | `wal.rs` `append_wal_record` / `WAL_REC_TRANSFER_M2` via `process_transfer` | High |
| 7 | Submitter IP addresses at transport. In code, `peer_ip` is passed only to the per-IP concurrency cap and is not logged or persisted by these files — but nothing in the protocol prevents an operator logging it out-of-band | pool operator | `pool_server.rs:898-911`, `operator.rs:180-191`, `wallet_daemon.rs:1719-1731` | Medium |
| 8 | Wallet network position by default: SOCKS5/Tor intake exists but is opt-in (`socks5_proxy: Option<String>`, default `None`), so a default wallet reveals its IP to the pool on every submission and every notes-sync, and its sync `since` index leaks position/timing interest | pool operator | `wallet_daemon.rs` `ShieldedWallet::socks5_proxy`, `http_request_via` (line 2938) | High |
| 9 | Swap linkage: the full adaptor lock — claim and refund transactions with the same nullifier set, ring indices, adaptor point, and claim/refund digests bound to one `swap_id` — stored as a pool record. Amounts stay proof-hidden; the two branches of one swap are linkable by construction | pool operator | `pool_server.rs` `process_swap_lock/claim/refund` (lines 1262+), `swap_lock.rs:659` `ShieldedPoolSwapRecord` | Medium |
| 10 | Peg-out destination and amount, in cleartext: `PendingPegout { asset_id, amount_atomic, exit_address, release_after_epoch }` is held in the watcher queue and persisted in the bridge state file (integrity-hashed, not encrypted) until broadcast | bridge operator | `l1_bridge.rs:279-286` `PendingPegout`, `queue_pegout`/`flush_pegouts`, bridge state save/load | High |
| 11 | Peg-in linkage: the watcher holds a cleartext map from L1 sender address to the recipient shielded address (`pegin_intents`) | bridge operator | `l1_bridge.rs` `L1BridgeWatcher::pegin_intents`, `register_pegin_intent` | High |
| 12 | Checkpoint signers learn only pool id, epoch, state root and attestation set — not individual transaction contents. The concentrated view is the pool operator's, not the signers' | checkpoint signers | `operator.rs:49-55` `QuorumCheckpoint` | Low |

There is **no** `/v2/pegout` or `/v2/withdraw` route in the pool
server dispatch: no withdrawal destination ever reaches the pool
operator through `pool_server.rs`. Destination exposure lives
entirely on the bridge side (rows 10–11). This was traced, not
assumed.

## 3. What the operator does NOT learn — verified

Note contents. `encrypt_hybrid_note_envelope`
(`wallet_daemon.rs:372`) encrypts the envelope — asset id, amount,
blinding factor, memo — to the **recipient's** hybrid keys
(X25519 public key + ML-KEM-768 encapsulation key), with a
SHAKE256 keystream and an envelope MAC derived from the hybrid
shared secret. Decryption (`decrypt_hybrid_envelope_inner`,
`wallet_daemon.rs:432`) requires the recipient's secret keys.
`pool_server.rs` contains no decrypt call: the pool operator cannot
read amounts or memos from envelopes it stores and serves. Amount
confidentiality inside the pool therefore holds against the
operator; what leaks is graph structure, timing, and network
metadata (rows 5–8), not values.

## 4. Minimisation design

Ordered by leverage against the table above.

1. **Default-on proxied intake (rows 7–8).** Make SOCKS5/Tor the
   default submission and sync path in the wallet, with direct TCP
   an explicit opt-out warning, not the silent default. This is a
   configuration change, not a protocol change, and removes the
   largest network-metadata leak. Residual: a global network
   observer is out of scope; the operator still sees submission
   timing.
2. **Encrypt the WAL at rest (row 6).** Encrypt WAL frames to a
   pool-held key (age-style or an operator-held symmetric key in a
   key file with strict permissions), so a copied WAL is not a
   transcript. Residual: a live operator still sees transfers as
   they arrive; this bounds breach/copy damage, not the operator's
   live view.
3. **Separate submission from state (row 5).** Longer-term: intake
   relayers accept encrypted submissions and forward them in
   shuffled batches (the epoch queue already batches; extend the
   batch boundary to intake), so no single server sees
   (IP, tx, arrival order) together. Honest limit: ZK verification
   requires the pool to see each transfer's nullifiers, rings and
   outputs — the intra-pool graph edge in row 5 cannot be removed
   by transport changes, only decorrelated in time. A design that
   claims otherwise is overselling.
4. **Bridge destination protection (rows 10–11).** Encrypt
   `exit_address` in `PendingPegout` to the bridge's own release
   key with the queue entry's plaintext reduced to
   (amount bucket, release epoch) until flush time — cross-reference
   the denomination-bucket spec in the edge-correlation document
   (job 2253), which already reduces the amount's identifying
   power. Encrypt `pegin_intents` values at rest the same way.
   Residual: at broadcast the bridge necessarily learns the
   destination it pays; minimisation here is about at-rest and
   queue exposure, and about not holding the link longer than the
   peg-out delay requires. Delete queue entries and intent records
   once consumed.
5. **Public-by-design endpoints (rows 1–3).** Wallet scanning
   needs the note/nullifier data; making it authenticated would
   hand the operator a per-wallet access log, which is worse.
   Keep the data public, document that any mirror can serve it,
   and encourage third-party mirrors so the operator is not the
   only source a wallet must talk to.
6. **Swap records (row 9).** Store the minimum the pool must
   retain (digests + status) and drop full branch transactions
   once a swap settles or refunds, subject to the force-exit
   invariant: nothing here may gate a user's unilateral exit
   (PRIVACY-FOUNDATION §2.4.4).

## 5. Residual operator view — stated honestly

After all of §4: the pool operator still observes transfer graph
edges and timing at verification time, and the bridge operator
still learns each peg-out destination at broadcast. Mastercoin's
shielded pool can approach Monero's fungibility for in-pool
holdings, but it has operators and Monero does not; the residual
view above is the honest price of the design, and minimisation
shrinks it without eliminating it. Any future claim of
Monero-grade privacy must be measured against this table and the
edge-correlation residuals (job 2253), not asserted.
