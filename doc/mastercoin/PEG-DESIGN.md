# Pegged currencies: hardened Phase A / Phase B design (bonded redemption fund)

Status: design specification, for implementation. No code in this document's
change. It is the blue-team counterpart to the red-team pass on the design
settled in issue #38 of this repository, and it answers, one by one, the
breaks in the seeded break list for that pass and every attack in the
adversarial map posted on #38 (2026-12-12). Where a break cannot be closed,
this document says so in §11 ("Known residuals") instead of designing around
it silently. A participant who reads §11 and buys in anyway has taken a
disclosed, priced risk. That is the standard this design is written to.

Source note: this document was originally written against the seeded break
list (items (a)–(g) below) plus the full adversarial map from #38, before the
red-team report landed. **Reconciliation (2026-12-12):** the red-team report
`doc/mastercoin/PEG-REDTEAM.md` has since landed on `maintained` alongside
this document, and every finding and amendment in it (§2.1–§2.12, §3.1–§3.12,
the §4 re-attacks, and the §5 summary conditions) has been checked against
this spec. The gaps that check found — bond-supply dilution (§3.1), bond-side
freezing eligibility (§3.2), the per-consumer tally table (§3.4), Phase A
naming (§3.8), divisibility and residual dust (§3.9), the fuzz precondition
(§3.11), and issuer lock-in (§3.12) — are closed by the amendments folded
into §4.1, §4.2, §6.1, §6.2, §7.1, §11 and §12 of this revision. Two red-team
recommendations are answered by a deliberate, reasoned alternative rather
than adopted literally, and the spec says so at the point of decision:
oracle silence defers settlement instead of falling back to Phase A terms
(§8.3; the red team's own §4.4 shows the fallback is itself an attack
surface), and the §2.3 supply cap is the per-operand `INT64_MAX` bound whose
128-bit product cannot overflow (§6.1), rather than a lower nominal cap.

**Prior-art amendments (2026-12-12):** the maintainer discussion on #38
surveyed the deployed peg systems before this spec's mechanisms were
finalised. The record of that survey — sources, credits, and the
ADOPT / ADAPT / REJECT / CANDIDATE verdicts — is
`doc/mastercoin/PEG-PRIOR-ART.md`. The amendments it produced are folded
into this revision: named coverage regimes and graduated issuance (§7.3,
Liquity / Curve LLAMMA), the OSM-style pending price (§8.2–§8.3, MakerDAO
OSM / Chronicle), the named invariants and amendment gates (§7.5, Fei /
Terra as gate tests), and the Ethena-derived operator requirements (§10).
The two CANDIDATEs (Reserve basket bond, Money On Chain junior tranche)
are recorded in PEG-PRIOR-ART.md only and are **not** part of this spec.

## 1. The design as settled (recap, normative)

- A **pegged property** is a managed property created with transaction type
  54 (`MSC_TYPE_CREATE_PROPERTY_MANUAL`) carrying a new **peg flag** (§3).
  The mechanism is bond-agnostic: any eligible property (§4.2) may be bonded,
  and no bond asset is blessed in the protocol.
- The issuer posts a **bond**: units of the bond property locked in a new
  tally reserve (§6). The protocol — not the issuer's promise — enforces
  redemption out of that reserve while it lasts.
- New transaction types (§5): bond deposit (57), issue-against-bond (58),
  redeem request (59), bond withdraw (60), price attestation (61, Phase B),
  oracle-set update (62, Phase B). Type 55 (grant) is **rejected** on flagged
  properties; flagged supply changes only through type 58 and redemption.
- **Phase A (in-kind):** redemption pays a fixed ratio of the bond property.
  No price feed exists in Phase A; coverage is 100% by construction.
- **Phase B (USD parity):** the pegged unit targets 1 USD. Price enters
  through t-of-n oracle attestations: a standalone heartbeat (§8) keeps a
  current price on-chain, and redemption settlement uses that price. Phase B
  adds exactly this and nothing else to Phase A.
- **Failure rule (both phases, from day one):** issuance freezes when
  coverage falls below the property's buffer; redemption is always open and
  pays every redeemer in an epoch the same pro-rata terms,
  `min(par, bond share)` (§7). No seniority, no auctions, no first-come
  advantage inside an epoch.
- **DLCs are the bond operator's off-protocol BTC hedge only** (§10). They
  are not a protocol guarantee, not collateral the protocol can seize, and
  not a redemption path for holders.

## 2. Parameters Antony decides

These are per-property at flag time unless noted. The values below stood as
RECOMMENDATIONs until the maintainer **adopted them as decided defaults on
12 Dec 2026**. The implementing change must not ship different defaults
without the maintainer's sign-off. The activation-block row is expressly
*not* part of the adopted package: the mainnet height remains a separate,
future maintainer decision.

| Parameter | Meaning | DECIDED (12 Dec 2026) |
|---|---|---|
| `coverage_buffer_bps` | Phase B issuance threshold | 12000 (120%) for a volatile bond asset; 10000 is the hard floor the code must reject below |
| `epoch_blocks` | Redemption epoch length | 6 blocks (~1 hour) |
| `staleness_blocks` (N) | Max age of last valid attestation for issuance | 144 blocks (~1 day) |
| `staleness_escalation_blocks` | Age of last completed round at which settlement escalates to STALE_EXIT (§8.3) | Derived: 10 × `staleness_blocks` (1440 blocks, ~10 days) — zero new wire or Entry fields (Item 1, decided 12 Dec 2026) |
| `withdraw_delay_blocks` | Bond-withdrawal timelock | 144 blocks (~1 day) |
| `min_redeem` | Minimum redemption size (base units) | Set per property at flag time; code requires > 0. For a 1-USD unit with 8 decimals, 100000000 (1 unit) |
| `attest_window_blocks` | Window in which t attestations form one price | 6 blocks |
| Feature activation block | `PEGGED_FEATURE_BLOCK`, mainnet | `NEVER_ACTIVATED_BLOCK` until Antony sets a height via the activation machinery (§9) |

## 3. The peg flag on type 54

Type 54's existing payload (ecosystem, property type, previous property id,
then the five null-terminated strings category / subcategory / name / url /
data, per `interpret_CreatePropertyManaged` in `src/omnicore/tx.cpp`) gains
an **optional trailing block**, present only when the peg feature is active
(§9) and bytes remain after the fifth string. Old payloads without the block
create ordinary managed properties, exactly as today. A trailing block when
the feature is not active makes the transaction invalid.

Trailing block, in order, all integers big-endian as elsewhere in the packet
format (the existing `SwapByteOrder16/32/64` convention):

| Field | Type | Notes |
|---|---|---|
| `peg_flag` | uint8 | Must be 1; any other value with trailing bytes present is invalid |
| `peg_mode` | uint8 | 1 = Phase A (in-kind), 2 = Phase B (USD parity). Immutable after creation |
| `bond_property` | uint32 | Property id of the bond asset (§4.2 eligibility) |
| `ratio_num` | uint64 | Phase A: bond base-units paid per `ratio_den` pegged base-units |
| `ratio_den` | uint64 | Must be > 0. Phase B: both ratio fields must be 0 |
| `coverage_buffer_bps` | uint16 | Phase B only; ≥ 10000. Phase A: must be 0 (100% by construction) |
| `epoch_blocks` | uint16 | > 0 |
| `min_redeem` | uint64 | > 0, in pegged base-units |
| `withdraw_delay_blocks` | uint16 | > 0 |
| `oracle_threshold` (t) | uint8 | Phase B only; 1 ≤ t ≤ `oracle_count` |
| `oracle_count` (n) | uint8 | Phase B only; t ≤ n ≤ 15 |
| oracle addresses | n × string | Null-terminated address strings, mirroring type 54's string style. Phase A: n = 0 and no strings |

Validation at creation: the sender becomes issuer as today; `bond_property`
must exist, must not equal the new property's id, and must satisfy §4.2.
A flagged property is `manual` (managed) as today, plus the restrictions of
§4.1 for its whole life. The flag and every field above are stored in the
property's `CMPSPInfo::Entry` (§9.2) and are immutable except the oracle set
(§8.4, timelocked) — in particular the ratio, buffer, epoch length and bond
property can never be changed after creation. An issuer who wants different
terms creates a new property; holders of the old one keep the terms they
bought.

## 4. Issuer powers, cut down exactly

The issuer is the most dangerous actor in this design (#38 adversarial map).
The leash is the following restriction table, enforced in the logic-math
layer for every transaction naming a flagged property. Anything not listed
behaves as it does today for unflagged properties.

### 4.1 Restriction table for flagged properties

| Tx | On a flagged property |
|---|---|
| 55 grant | **Invalid.** Supply enters only via 58, against locked bond |
| 56 revoke | Valid **only** against the issuer's own free `BALANCE` of the flagged property. It can never touch `BOND_RESERVE`, `REDEEM_RESERVE`, or any other address's balance. (Type 56 itself is unchanged for unflagged properties — "leave 56 alone" in #38 means the type is not redesigned; its reach on flagged properties is what is restricted.) Revoking own free balance only ever raises coverage, so the remaining power is harmless |
| 70 change issuer | **Invalid while the fund is live** — i.e. while supply > 0 or `bond_total` > 0 (red-team §3.12: the accountable issuer is the creating issuer for the life of the fund). Valid only once the fund is fully wound down (supply = 0 and bond = 0); an issuer who must rotate keys winds the fund down and re-flags. When a change does execute on a wound-down property, pending withdrawal requests by the old issuer are cancelled by the change |
| Delegation changes (feature 17) | **Invalid while the fund is live** (supply > 0 or `bond_total` > 0), on the same §3.12 ground: a delegate must not acquire issuance-adjacent powers the flag restrictions fence off. The delegate set at creation governs for the life of the fund |
| 71 enable freezing | **Invalid** on flagged properties. A flagged property can never have freezing enabled. This removes the freeze weapon against redeemers entirely rather than policing its use |
| 72 disable freezing | Invalid (moot — freezing can never be on) |
| 185 freeze / 186 unfreeze | Invalid on flagged properties (freezing is never enabled, so 185 already fails today; this line makes the intent explicit and testable) |
| Protocol settlement (§7) | Freeze state — of any other property, of the issuer, of the redeemer — **never blocks a settlement credit or debit**. Settlement is a protocol-internal tally move, not a send from the issuer. A payout credits the redeemer's `BALANCE` even if that address is frozen for the *bond* property by that property's own issuer; the credit lands, onward sending is that property's business. The bond escrow can therefore not be bricked by freezing the issuer, the escrow, or the redeemers — including by an outside issuer of the bond property freezing the depositing address, because settlement debits `BOND_RESERVE`, and the freeze check applies to sends from `BALANCE`, not to protocol reserve debits. Implementations must not route settlement through the ordinary send path |

### 4.2 Bond eligibility — the self-bonding break

An issuer who bonds a property they themselves can inflate holds both sides
of the peg. Rules at flag time and at every deposit:

1. `bond_property != ` the flagged property itself.
2. The bond property must not itself be a flagged pegged property (no
   recursive peg collateral in Phase A or B).
3. The bond property must be either (i) a **fixed-supply** property (type
   50 — its supply cannot be inflated by anyone), or (ii) a managed property
   whose issuer is **not** the flagged property's issuer and not its
   delegate. A managed property the same issuer controls is ineligible even
   if it is "a different asset": same key, same inflation power.
4. USDT (property #31) is not special-cased in code — it fails or passes by
   the rules above like anything else — but §11 records why it is a bad
   bond in practice (dead mint/redemption pipeline on this chain, external
   freeze power over the escrow addresses).
5. **Freezing-enabled bond is ineligible (red-team §3.2).** A property with
   freezing enabled (type 71 active) is ineligible as bond, checked at flag
   time and at every deposit. If freezing is enabled on a property that is
   already bonded, further deposits are invalid and, in Phase B, type 58
   issuance is invalid while it remains enabled — the bond issuer must not
   hold a lever over the escrow (§4.1 already makes settlement itself
   freeze-proof; this rule removes the lever over entry).
6. **Bond-supply dilution freezes issuance (red-team §3.1).** The bond
   property's total supply is recorded in the Entry at the first deposit
   (`bond_supply_at_deposit`, §9.2). Any later increase in the bond
   property's total supply (e.g. a type 55 grant by its issuer) makes
   type 58 issuance invalid in both phases until the issuer records a new
   deposit that re-establishes the recorded supply baseline. **Re-baseline
   guard (Item 4, 12 Dec 2026):** in Phase B, a re-baselining deposit is
   effective only if a price round has completed since the supply increase
   (`last_attestation_block` at or after the block of the grant that raised
   the supply) — a nominal 1-satoshi deposit cannot rubber-stamp an
   unpriced dilution grant. Printing more
   bond therefore visibly freezes the peg's own issuance — the
   supply-adjusted tightening §3.1 requires — instead of silently diluting
   escrowed units. Redemption is never affected.
7. **Divisibility match, Phase A (red-team §3.9).** For a Phase A flag, the
   bond property and the flagged property must share the same divisibility;
   a mismatched flag is invalid at creation. (Phase B's §7.2 formula
   normalises by each property's divisibility, so the rule is Phase A only,
   where the fixed unit ratio makes mismatch a confiscation channel.)
8. **Bridge bonds (Phase B; Item 4, decided 12 Dec 2026).** Where the bond
   property is itself a bridge-wrapped asset — dynamic supply driven by an
   external bridge — rule 6's recorded-supply test is administered through
   `backed_supply` (§5 type 61, §8.5): type 58 is valid only if
   `getTotalTokens(bond_property)` ≤ the active `backed_supply`. The naive
   L1 equality (`BTC in vault == wrapped supply`) is **not** a consensus
   rule: consensus cannot identify vault UTXOs among ordinary P2TR outputs,
   nor distinguish a bridge mint from a discretionary grant, so backing is
   *attested* under §8.5, never *measured* on L1. For non-bridge bonds
   (`backed_supply` = 0 in every round), rules 1–7 apply unmodified, in
   Phase A exactly as written (Phase A has no oracle set; nothing in this
   rule introduces one).

Residual collusion between two distinct issuers is real and is disclosed in
§11; the protocol cannot distinguish colluding keys from honest ones.

### 4.3 Insider exit

The issuer (and delegate) may hold and redeem the flagged property like
anyone else — banning them would need identity the protocol does not have —
but they get **no timing advantage the protocol can remove**:

- Their redeem requests enter the same epoch queue and settle on the epoch's
  single factor (§7). There is no instant-redemption path for anyone.
- Bond withdrawal is timelocked (§5, type 60) and can only ever take the
  **excess above the coverage requirement after all pending epochs settle**.
  An issuer who sees trouble coming cannot pull the bond ahead of queued
  redeemers: pending epochs have first claim on the reserve, by
  construction, because withdrawal executes against the post-settlement
  state.
- Issuance freeze is automatic on coverage (§7.3), not an issuer decision,
  so there is no freeze announcement to front-run — the state that freezes
  issuance is the same public state everyone reads.

What remains — the issuer *knows* first that they intend to stop supporting
the peg, and can sell on the open market before that is public — is an
information advantage, not a protocol one. §11 discloses it; epochs, pro
rata and heartbeats compress timing advantages, and nothing compresses
information advantages except disclosure.

## 5. New transaction types

Common packet header as today: uint16 transaction version, uint16 type,
then the fields below, big-endian. All amounts are uint64 base units on the
wire and must fit the int64 tally range (§6.1) after parsing. Every type
below is invalid before the peg feature activates (§9), invalid on
unflagged properties (except as noted), and invalid with trailing garbage
bytes beyond its layout.

### Type 57 — Bond deposit

| Field | Type |
|---|---|
| `property` | uint32 (the flagged property) |
| `amount` | uint64 (bond base-units to lock) |

Sender: any address (in practice the issuer or a bond operator; deposits are
a gift to the fund if anyone else makes one — the protocol does not need to
care who tops the fund up). Effect: `amount` of the Entry's `bond_property`
moves from the sender's `BALANCE` to the sender's `BOND_RESERVE` (§6);
`Entry.bond_total += amount`. The bond property must still satisfy §4.2 at
deposit time (an oracle-set-style change of the bond property's issuer to
the flagged issuer after flagging makes further deposits invalid; existing
bond is not confiscated — it stays redeemable-against, which only helps
holders). To bound per-depositor tranche bloat in `g_peg_bond_tranches`, a
deposit must meet the property's bond-equivalent dust floor: at least the
par bond amount corresponding to `Entry.min_redeem` (under the fixed ratio
in Phase A, or at the conservative price in Phase B once a price exists).

### Type 58 — Issue against bond

| Field | Type |
|---|---|
| `property` | uint32 (flagged) |
| `amount` | uint64 (pegged base-units to issue, to the sender) |

Sender: issuer or delegate only. This replaces type 55 for flagged
properties. Validity, checked against post-issuance state:

- Phase A: `bond_total ≥ ratio × (supply + amount)` under §6.1 arithmetic —
  the new units are fully backed at the fixed ratio before they exist.
- Phase B: heartbeat fresh (§8.3) **and** post-issuance coverage
  `bond_value ≥ coverage_buffer × (supply + amount)` (§7.3).
- Resulting supply must not overflow int64.

### Type 59 — Redeem request

| Field | Type |
|---|---|
| `property` | uint32 (flagged) |
| `amount` | uint64 (pegged base-units to redeem) |

Sender: any holder. Effect: `amount` moves from sender's `BALANCE` to
sender's `REDEEM_RESERVE` and a queue entry `(property, sender, amount,
epoch)` is recorded for the **current epoch** (§7.1). If the sender already
has an entry in the current epoch, the amounts merge into it — one entry
per (property, address, epoch), which is the aggregation rule of §7.4.
`amount < Entry.min_redeem` is invalid (dust rule, §7.4), except that a
request for the sender's *entire* remaining balance is valid even below the
minimum, so nobody is trapped in dust they can never redeem.
Cancellation: a second form of this type is **not** introduced; instead a
redeem request may be cancelled by a type 59 with `amount = 0` naming the
property, valid only before the final block of the epoch, returning the full
queued amount from `REDEEM_RESERVE` to `BALANCE`. After the final block
begins, requests are binding — see the boundary residual in §11.

### Type 60 — Bond withdraw

| Field | Type |
|---|---|
| `property` | uint32 (flagged) |
| `amount` | uint64 |
| `action` | uint8: 0 = request, 1 = execute, 2 = cancel |

Sender: the address that deposited the bond being withdrawn (withdrawals
return bond only to its depositing address, only from that address's own
`BOND_RESERVE` tranche). Request records `(property, sender, amount,
executable_block = current + withdraw_delay_blocks)`; only one pending
request per (property, sender) — a new request replaces and re-timelocks.
Execute is valid only at or after `executable_block`, only if no redemption
epoch is currently open with queued requests for this property, and only
for the **excess**: after the withdrawal, Phase A requires
`bond_total − amount ≥ ratio × supply`; Phase B requires post-withdrawal
coverage ≥ buffer at the last attested price, with a fresh heartbeat. If
the excess is smaller than `amount`, execute pays the excess (partial
execute) rather than failing — the requester asked for bond back, not for
an all-or-nothing. Cancel removes the request. A type 70 issuer change
cancels all pending requests (§4.1).

### Type 61 — Price attestation (Phase B heartbeat)

| Field | Type |
|---|---|
| `property` | uint32 (flagged, mode 2) |
| `price` | uint64 (USD price of one whole bond unit, scaled by 10^8) |
| `backed_supply` | uint64 — attested unencumbered net-deliverable backing for a bridge bond (§8.5); must be 0 for non-bridge bonds |

Sender: one of the Entry's oracle addresses. This is a standalone
transaction, not an attachment to a redeem request — that is the fix for
the Phase B pricing hole (§8). Semantics in §8.2; `backed_supply`
semantics in §8.5. Attestations carry no fee beyond the ordinary Bitcoin
transaction fee and move no balances.

### Type 62 — Oracle-set update (Phase B)

| Field | Type |
|---|---|
| `property` | uint32 (flagged, mode 2) |
| `oracle_threshold` | uint8 |
| `oracle_count` | uint8 |
| oracle addresses | n × null-terminated string |

Sender: issuer or delegate only. The new set **takes effect
`withdraw_delay_blocks` after inclusion**, never immediately; until then the
old set's attestations govern. This timelock is what stops an issuer from
swapping in a captured oracle set and printing a price in the same window.
The pending set and its effective block are Entry state (§9.2).

## 6. State: the bond tally, arithmetic, and reorg discipline

### 6.1 Checked 128-bit arithmetic (seeded break (c))

All peg math is done in unsigned 128-bit intermediates (`unsigned __int128`
or the codebase's equivalent), in exactly this order, everywhere — parser,
logic-math, and RPC display code alike:

1. Reject negative or > `INT64_MAX` inputs first. Tally amounts are int64
   (`CMPTally` balance records); wire uint64 values above `INT64_MAX` are
   invalid, never wrapped.
2. **Multiply before dividing.** Every product (`bond_total × amount`,
   `ratio_num × amount`, `price × bond_total`, `coverage_bps × supply`, …)
   is computed in 128-bit. Two int64-range operands multiply to < 2^126, so
   the intermediate cannot overflow; an implementation that multiplies in
   64-bit is non-conformant even if its tests pass on small numbers.
3. Divide once, **floor** (truncate toward zero). 
4. Range-check the quotient back into int64 before any tally update; a
   quotient above `INT64_MAX` makes the transaction invalid, never clamped.
5. **Rounding dust accrues to the fund.** Floor division at settlement pays
   the redeemer the floor; the fractional remainder simply stays in
   `BOND_RESERVE`. No dust is minted, burned, or paid to the issuer. Over
   many redemptions the fund keeps the crumbs — the safe direction.
6. **Residual dust at zero supply (red-team §3.9).** When supply reaches
   zero, any `BOND_RESERVE` remainder attributable solely to floor rounding
   across settled epochs (bounded by one bond base unit per settled
   request) is **unspendable in the reserve** — it is not payable to the
   issuer or any depositor via type 60, which removes the incentive to
   engineer the endgame. Genuine excess above that rounding bound remains
   withdrawable under §5's excess rule.

### 6.2 The bond tally reserve (seeded break (f))

`src/omnicore/tally.h` gains two tally types, appended before
`TALLY_TYPE_COUNT`:

- `BOND_RESERVE = 5` — bond property units locked as a redemption fund,
  held on the depositing address's tally for the **bond** property id.
- `REDEEM_RESERVE = 6` — flagged units queued for redemption in the open
  epoch, held on the redeemer's tally for the **flagged** property id.

Appending (not inserting) keeps the numeric values of the existing five
tally types unchanged. `getMoneyReserved()` must include both new reserves
so existing "available vs reserved" callers stay honest.

**Per-consumer tally table (red-team §3.4 — no defaults, every consumer is
named):**

| Consumer | `BOND_RESERVE` | `REDEEM_RESERVE` |
|---|---|---|
| `getMoneyReserved()` | Included | Included |
| Available-balance checks (send paths) | Excluded from available (locked) | Excluded from available (queued) |
| DEx / MetaDEx reserve paths | Not usable as offer/accept reserve; a deposit or trade must not draw on it | Not usable; queued units are claim-locked until settlement or cancellation |
| RPC balance reporting | Reported as its own field, never folded into available balance | Reported as its own field, never folded into available balance |
| Consensus hash (§6.2 below) | Included | Included |
| `getTotalTokens()` | **Included** | **Included** |
| Protocol settlement (§7.2) | Debited directly (not via the send path, §4.1) | Debited (burn) at settlement |

**`getTotalTokens()` is a named consumer (Item 4, 12 Dec 2026).** The
current implementation (`src/omnicore/omnicore.cpp`) sums four tally types
explicitly and does not loop `TALLY_TYPE_COUNT`; the implementing change
must include both reserves in it (the separate code fix tracks this).
Otherwise every type 57 deposit would *shrink* the reported supply of the
bond property and corrupt rule 6's baseline and §8.5's `backed_supply`
comparison — the two checks this design most depends on.

**Derived state (red-team §3.4).** Coverage and issuance-freeze state are
**computed from tallies and attestation state at validation time, never
stored as an authoritative flag** on the Entry. The stored Entry fields
`bond_total` and `last_price` (§9.2) are checkpoint/display copies that
must always equal the derived values and must be rebuilt from tallies and
the attestation record on reindex or reorg; a stored value that disagrees
with the derived value is a bug, and validation follows the derived value.
Derived state rewinds correctly under reorg by construction; stored state
does not.

**Reorg safety:** these are ordinary tally balances. They are updated only
inside block processing, persisted through the same tally persistence as
every other balance, and rolled back by the same disconnect/reorg path —
there is no side database of bond state that a reorg could leave stale.
The epoch queue (§7.1) is likewise derived state: entries are created by
type 59 during block processing and settled or un-settled deterministically
from the block sequence, so a reorg across an epoch boundary replays to
exactly the pre-boundary state. Any implementation that caches the queue
outside the block-processing state must rebuild it on reorg the way tallies
are rebuilt; a queue that survives a disconnect is a consensus bug.

**Consensus hash:** `GenerateConsensusString(const CMPTally&, …)` in
`src/omnicore/consensushash.cpp` gains both new reserves, extending the
stage-1 balances format from
`address|propertyid|balance|selloffer_reserve|accept_reserve|metadex_reserve`
to `…|metadex_reserve|bond_reserve|redeem_reserve`, and a record is no
longer "empty" if either new reserve is non-zero. This changes consensus
hash values from the activation block onward — which is precisely why it
must ship inside the feature activation (§9), never before it. A new stage
also hashes, per flagged property, `propertyid|bond_total|last_price|
last_attestation_block` so the Phase B price state is checkpoint-visible,
ordered by property id like stage 6.

## 7. Redemption epochs and the pro-rata rule

### 7.1 Epochs (seeded break (a))

Redemption is **batched by epoch**, not settled per transaction. Epoch `e`
of a property covers blocks `[creation_block + e×epoch_blocks, … +
epoch_blocks − 1]` (epochs are per-property, anchored at the creation
block so properties do not share boundaries). Type 59 requests during epoch
`e` queue. **Settlement happens in the first block of epoch `e+1`**, as
part of that block's processing, before any of that block's transactions
are applied, using the state at the **close of epoch `e`** (fund and supply
after the last block of `e`).

Unit-fairness vs value-fairness, honestly: pro rata in bond units stops a
*queue* run — nobody gains by being earlier in the epoch, because everyone
in the epoch gets the identical factor. It does not stop a *value* run when
the bond asset's price is falling between epochs: a holder who redeems in
epoch `e` locks epoch `e`'s factor, and if the bond falls, epoch `e+1`'s
factor is worse. Epochs compress that advantage to at most one epoch of
timing (RECOMMENDATION: ~1 hour) — they do not abolish it. §11 says this
again as a residual, because it is one.

**Phase A naming (red-team §3.8).** A Phase A property guarantees units,
not value, and must never be describable as USD-pegged: RPC and UI surfaces
must label a `peg_mode = 1` property as in-kind / fixed-ratio (the Entry
records the phase, §3, precisely so wallets can show it), and the words
"USD peg" are reserved for `peg_mode = 2`.

### 7.2 Settlement math

At epoch close, for flagged property with supply `S` (total issued,
including `REDEEM_RESERVE` — queued units are not burned until settlement),
fund `B` (`bond_total`, bond base-units), and queued total `Q`:

- Phase A par for amount `a`: `par(a) = a × ratio_num / ratio_den` (§6.1).
- Phase B par for amount `a`: the bond units whose attested USD value is
  `a` pegged units at 1 USD: `par(a) = a × 10^8 / last_price` (§6.1;
  `last_price` is USD per whole bond unit × 10^8, amounts in base units —
  implementations must keep the divisibility scaling of both properties in
  this formula and unit-test it; the formula as written assumes both
  amounts are first normalised to whole units by their property
  divisibility, then the result converted back to bond base-units, floor).
- Each queued request `i` of amount `a_i` is paid
  `pay_i = min(par(a_i), B × a_i / S)` (§6.1 order: the 128-bit product
  `B × a_i`, floor-divided by `S`).
  Because every `pay_i` uses the same `B` and `S`, the factor is identical
  for the whole epoch, `Σ pay_i ≤ B` holds by construction, and settlement
  can never overdraw the fund. If `B = 0`, every `pay_i = 0` and the queued
  units are still burned at settlement — the claim is extinguished at its
  pro-rata value, which is zero; holders are warned of exactly this in §11.
- Settlement debits `B` (from depositing addresses' `BOND_RESERVE` in
  deposit order — the order is observable but value-irrelevant since the
  asset is fungible), credits each `pay_i` to the redeemer's `BALANCE` of
  the bond property, burns each `a_i` (debit `REDEEM_RESERVE`, reduce
  supply), and reduces `Entry.bond_total` by `Σ pay_i`.

Settlement is protocol-internal: no transaction, no fee, no issuer action,
and no freeze check (§4.1) can block, delay, or reorder it. A fee spike or
a hostile miner can delay a *request* reaching the queue; it cannot censor
a *payout* that is already queued (§7.4).

### 7.3 Coverage and the issuance freeze

Phase B coverage at any moment: `cov = (last_price × B) / (10^8 × S)`
compared in basis points via §6.1 (multiply first). Rules:

**Named regimes (prior art: Liquity, PEG-PRIOR-ART.md §2).** The coverage
ratio places the property in exactly one of three named regimes, and the
regime is a **publicly computable state variable**: anyone can derive it
from `last_price`, `bond_total` and supply (§6.2 state), and RPC display of
the current regime is required (§12, item 7).

- **OPEN** — coverage ≥ `coverage_buffer_bps`. Issuance is open, subject
  to the §8.3 freshness rule and to the graduated floor below evaluated at
  the issuance's own size: an issuance that would land coverage inside
  CUSHION must satisfy the sliding floor; one that lands at or above the
  buffer is unconstrained by it.
- **CUSHION** — 100% ≤ coverage < `coverage_buffer_bps`. The peg is intact
  but the cushion is thin — said in those words in any user-facing text.
  Issuance is **capacity-limited, not off** (graduated issuance, below);
  redemption continues at par.
- **RECOVERY** — coverage < 100%. No issuance. Redemption continues at the
  pro-rata factor (< par). There is no freeze of redemption, ever, in
  either phase. The failure is loud: the factor is computable by anyone
  from public state.
- **STALE_EXIT** — no completed attestation round for more than
  `staleness_escalation_blocks` (§8.3; Item 1, decided 12 Dec 2026),
  whatever the last computed coverage was. Issuance and bond withdrawal
  stay frozen; redemptions settle at epoch boundaries at
  `min(par at the last active price, pro-rata share)`. STALE_EXIT is the
  escalation that keeps a dead oracle set from bricking the fund forever;
  its bounds and its one disclosed invariant break are §7.5 and §11.10.

**Graduated issuance in the buffer zone (prior art: Curve LLAMMA's
graduated response, adapted — PEG-PRIOR-ART.md §2).** Inside CUSHION, a
type 58 issuing `ΔS` new units against pre-issuance supply `S` is valid
only if the **post-issuance** coverage `cov'` (§6.1 order: 128-bit
products, floor division, all amounts in basis points) stays at or above a
sliding floor:

```
floor_bps(ΔS) = 10000 + (coverage_buffer_bps − 10000) × ΔS / (S + ΔS)
cov' ≥ floor_bps(ΔS)
```

The floor rises linearly in the issued fraction `ΔS / (S + ΔS)`: a
negligible issuance faces a floor of ≈100% and is permitted even deep in
the zone; an issuance comparable to the whole supply faces a floor
approaching `coverage_buffer_bps` and is in practice only possible from
OPEN. Issuance capacity therefore shrinks smoothly to zero as a single
issuance grows, instead of switching off at the buffer boundary. In OPEN
the rule reduces to the pre-amendment one (post-issuance coverage ≥
`coverage_buffer_bps` is *not* required of a graduated issuance that starts
in OPEN and lands in CUSHION only if it also satisfies the floor formula
evaluated at its own `ΔS` — implementations must apply the single formula
uniformly: a type 58 is valid iff `cov' ≥ max(10000, floor_bps(ΔS))` when
`cov' < coverage_buffer_bps`, and always valid (freshness aside) when
`cov' ≥ coverage_buffer_bps`).

Phase A has no coverage ratio to compute: type 58's full-backing check
(§5) *is* the coverage rule, and redemption at the fixed ratio can only
fall below par if bond leaves the fund outside redemption — which §4 and
§5 make impossible except by pro-rata settlement itself. (Bond *withdrawal*
of excess is not an exception: excess is defined as what is above full
backing.)

### 7.4 Fee spikes, dust, and aggregation (seeded break (e))

- **Seniority under fee spikes:** none exists at payout time — settlement
  needs no transaction (§7.2). At request time, a spike prices out small
  redeemers first; the mitigations are the epoch window itself (a request
  has `epoch_blocks` blocks to land, not one) and aggregation below. The
  residual — a sustained spike longer than an epoch still delays entry —
  is §11 material, not hidden.
- **Minimum size:** `min_redeem` (§3) makes dust-redemption griefing cost
  real money: an attacker cannot fill an epoch queue with thousands of
  zero-value entries, because each entry requires locking ≥ `min_redeem`
  (whole-balance exception aside, and that exception is bounded by the
  attacker's own balance).
- **Aggregation:** one queue entry per (property, address, epoch) (§5,
  type 59). Queue size is bounded by the number of *addresses* holding the
  property, not the number of transactions, so settlement work per epoch
  is bounded and an attacker cannot inflate it by splitting requests —
  splitting across *addresses* costs one funded address per entry and is
  disclosed as the bound it is.

### 7.5 Named invariants and amendment gates (prior art: PEG-PRIOR-ART.md §2)

Two invariants, proven by the round-2 worked example on issue #38, are
properties of the settlement rule itself and are named here so future
changes can be checked against them:

- **Coverage-neutrality of pro-rata settlement.** A settlement under §7.2
  pays every queued request the identical factor `B / S`; paying it
  reduces `B` and `S` in the same proportion, so the coverage ratio of the
  remaining fund is unchanged by the settlement itself. Redemption cannot
  be a run on coverage: settling early or late in the queue changes no
  other holder's coverage.
- **No cliff at par.** At exactly 100% coverage, par (§7.2 Phase B par)
  equals the pro-rata amount: `min(par(a), B × a / S)` is continuous
  through 100%, because at `B / S` = par the two terms coincide. There is
  no coverage level at which a one-unit change in the fund flips a
  redemption between par and a discounted factor.

Two gates bind any future amendment to this spec:

- **The Fei test.** No amendment may punish exit or let any party move the
  fund. An amendment that penalises redemption, gates it, or gives the
  issuer, an oracle, or any other party discretion over `BOND_RESERVE`
  movement fails this gate by definition.
- **The Terra test.** No amendment may break coverage-neutrality or
  introduce reflexivity (backing whose value derives from the pegged
  property itself). An amendment that does either must say so explicitly,
  in its own text, as a disclosed break of this invariant — it may not
  pass silently as a compatible change.

**Disclosed break, recorded under the Terra test's own terms (Item 1,
12 Dec 2026).** STALE_EXIT settlement (§8.3) at the last active price
preserves *downward* coverage-neutrality identically — settling at
`min(par_last, B · a / S)` never reduces remaining holders' coverage
(the derivative of post-settlement true coverage in the redeemed fraction
is ≥ 0 for every true price) — but it breaks *cross-epoch
value-neutrality* in two bounded directions. In a crash during the
blackout (true coverage < 100% < attested coverage), early redeemers take
an excess haircut of at most `(C_last − 1) / C_last` of their pro-rata
share (16.7% at the decided 12000 bps buffer), the difference accruing to
later holders or, on revival, to the issuer (bounded in §11.10). In a
rally during the blackout, redeemers extract depositor excess worth up to
`B / S − 1 / P_true` per unit. Both bounds shrink with the coverage
buffer; neither is hidden, and §11.10 prices the worst case.

## 8. Phase B oracles: the heartbeat (seeded break (d))

The original sketch had price enter only inside the redeem transaction.
That is a pricing hole: between redemptions the protocol knows no price,
so the coverage ratio — a dollar comparison — cannot be evaluated at
issuance time, which is when it matters. The fix is a standing heartbeat.

### 8.1 Oracle set

Registered at flag time (§3), changed only by type 62 with a timelock
(§5). Oracles are ordinary addresses; an oracle's attestation is valid
because the transaction is signed by that address — the same trust in
signatures the rest of the protocol uses. No oracle key can move funds.

### 8.2 Attestation semantics

- Type 61 transactions from distinct oracle addresses for the same property
  within `attest_window_blocks` (RECOMMENDATION: 6) form one **attestation
  round**. When a round reaches **t** distinct oracles, the round's price
  is the **median** of its t-or-more prices.
- **Pending price (prior art: MakerDAO OSM / Chronicle pending-price
  delay, PEG-PRIOR-ART.md §2).** A completed round does **not** set
  `Entry.last_price` directly. It sets `Entry.pending_price` to the median
  and `Entry.pending_block` to the block in which the round completed. The
  pending price becomes the active `Entry.last_price` **one epoch (§7.1)
  after the round completes**: at the first epoch boundary at or after
  `pending_block + epoch_blocks`, `last_price := pending_price`,
  `Entry.last_attestation_block := pending_block`, and the pending fields
  clear. **Settlement (§7.2)** always uses the **active** `last_price`,
  never the pending one — structurally guaranteeing every redeemer a **full
  epoch of cancel window at a known price**: any price that will settle an
  epoch was public — as pending — for the whole preceding epoch, so a holder
  who dislikes it can cancel under §5 before it can settle anything of
  theirs. **Issuance (type 58, §7.3) and bond withdrawal execution (type 60,
  §5)** use the **conservative price** `min(last_price, pending_price,
  next_pending_price)` across active and scheduled slots: on a pending drop,
  issuance and withdrawal tighten immediately (closing the 1-epoch issuer
  front-running window on 10–49% crashes below the 50% breaker); on a
  pending rise, they still wait the full epoch for `pending_price` to
  promote. A newer round completing while Slot 1 (`pending_*`) is already
  scheduled stages into Slot 2 (`next_pending_*`) so continuous heartbeats
  never starve Slot 1's promotion; if a third distinct round completes before
  Slot 1 promotes, Slot 2 retains `min(next_pending_price, median)` without
  advancing `next_pending_block` so an adverse mid-epoch price cannot be
  overwritten upward.
  This resolves the deferral cancel-window problem raised in the #38
  round-2 comment (2026-12-12); §8.3's deferral text is amended to match.
- Median, not mean: a single wild attestation inside a round moves the
  median by at most one position. A round whose median differs from the
  previous `last_price` by more than 50% is accepted (prices do crash) but
  does **not** unfreeze issuance until a second consecutive round confirms
  a price within 10% of it — a circuit breaker on issuance only; redemption
  settles at the latest **active** price (§8.2 pending-price rule), because
  freezing redemption is the one thing this design never does. (This
  breaker is also where the damping intuition of Reflexer's redemption
  rate survives in this design — as a brake on issuance, never as a
  floating redemption price; PEG-PRIOR-ART.md §2 records the rejection.)
- MetaDEx prices are **never** an input. Painting the bond property's
  MetaDEx price ahead of an attestation (adversarial map, #38) buys the
  painter nothing: oracles attest off-chain prices, and the protocol reads
  only oracle transactions.
- Individual attestations below threshold are stored only as the pending
  round (derived state, §6.2 reorg rules) and have no effect alone.

### 8.3 Staleness bound

Issuance (type 58, Phase B) is valid only if
`current_block − last_attestation_block ≤ staleness_blocks`
(RECOMMENDATION: N = 144). Silence is a liveness attack on issuance, and
the design lets it succeed *there* — frozen issuance is the safe failure.
Redemption settlement in a stale epoch: settlement is **deferred**, not
repriced — queued requests stay in `REDEEM_RESERVE`, epoch after epoch,
until a fresh round lands **and its price has become active under §8.2's
pending-price rule**, and then settle at that active price on the terms of
§7.2 with the fund and supply at the close of the epoch in which the price
became active. Deferred requests therefore settle at the first **active**
price after the stall, with the same one-epoch known-price guarantee as
any other settlement: the price was pending, in public, for a full epoch
before it could settle them. Requests may still be cancelled while
deferred (the cancel rule of §5 applies until the final block of the
settling epoch).

**Escalation — STALE_EXIT (Item 1, decided 12 Dec 2026).** Deferral is
not forever. When `current_block − last_attestation_block >
staleness_escalation_blocks` (10 × `staleness_blocks` = 1440, §2) **and**
no round is pending (`pending_block == 0`), the property enters the
STALE_EXIT regime (§7.3): queued requests settle at epoch boundaries at
`min(par at the last active price, B · a / S)` from §7.2, and type 58
issuance and type 60 withdrawal remain frozen. Two guards keep the
escalation honest:

- **Anti-reset.** Type 62 oracle-set updates and sub-threshold (< t)
  attestations **never** move `last_attestation_block`. Only a completed
  round does. An issuer cannot rotate the set to dead addresses every
  ~1,400 blocks and freeze redemption forever at zero cost — the attack
  permanent deferral invited.
- **Pending-round precedence.** If a round has completed and is pending
  its §8.2 one-epoch activation, escalation waits: settlement happens at
  the fresh price when it activates (≤ `epoch_blocks` later), never at
  the stale price 5 blocks before a known fresh price lands. The
  known-price cancel guarantee therefore holds in STALE_EXIT exactly as
  everywhere else.

Holders are told plainly (§11): a dead oracle set means no issuance, and
settlement only via STALE_EXIT at the last attested price after the
escalation bound, until the issuer rotates the set by type 62
(timelocked) or oracles resume. There is no emergency price and no admin
override; inventing one would hand the issuer the price, which is worse.
A bridge halt is never signalled by oracle silence — see §8.5.

### 8.4 What oracles can and cannot do

A bribed or compromised t-of-n can print a wrong price. The bounds on the
damage: a too-high price overpays redeemers in that epoch, bounded by the
fund itself (`Σ pay_i ≤ B` always — the fund can be drained early but never
overdrawn, and later redeemers' loss is the pro-rata rule working as
specified, in public, in one epoch, after which the price is visible to
everyone); a too-low price underpays one epoch's redeemers, who could have
cancelled before the final block. A few basis points of sustained bias
skims every redemption and is **not** detectable by the protocol — only by
comparing attested prices to public markets, which anyone can do because
every attestation is on-chain. §11 carries this as a residual. t-of-n
distributes the trust; it does not remove it.

### 8.5 Bridge backing: attested `backed_supply` (Item 4, decided 12 Dec 2026)

For a bridge bond (§4.2 rule 8), the backing question — how much BTC the
bridge can actually deliver — cannot be answered by consensus from L1
state (vault UTXOs are indistinguishable from personal wallets; bridge
mints are ordinary grants). It is therefore **attested**, through the same
t-of-n machinery as price, by the oracles fed by the watcher service
(BITVM-BRIDGE.md §7). Source questions: BITVM-BRIDGE.md §9 Q1–Q3.

- **Definition.** `backed_supply` = Σ(verified live vault
  net-deliverable BTC) − Σ(pending/committed operator peg-out claims +
  disputed/halted vaults). *Net-deliverable* is after the fixed-denomination
  carve-outs (miner-fee outputs, dust anchors, challenge bonds) embedded in
  the bridge's pre-signed graphs — gross vault BTC is never the figure.
  The round's value is the **median** of the t-or-more attestations, like
  price.
- **Activation without the price delay.** A completed round's
  `backed_supply` becomes active **on round completion**, not after
  §8.2's one-epoch pending delay. It never affects redemption payouts
  (settlement reads price and tallies only), so the delay's
  known-price protection has nothing to protect — and imposing it would
  let every honest third-party peg-in freeze issuance for 1–12 blocks
  while supply leads attestation (the Busy-Bridge stutter, §11.11).
- **Issuance rule.** Type 58 is valid only if
  `getTotalTokens(bond_property)` ≤ active `backed_supply`, in addition to
  the coverage and freshness rules. This is a tripwire in both directions:
  an unbacked grant freezes issuance in the very block it lands (supply
  jumps past the attested figure), and an L1 drain, dispute, fee skim, or
  council sweep with *no* Omni supply change freezes issuance at the next
  round (the attested figure drops below supply). Rule 6 alone saw
  neither.
- **Halts are priced, never silent.** During a bridge dispute or halt,
  oracles **keep attesting**: `price` is the wrapped asset's own
  secondary-market USD price (discount included), and `backed_supply`
  excludes the disputed/halted vaults, or is 0. Issuance freezes
  immediately through `backed_supply`; redemptions continue to settle at
  live attested prices; and STALE_EXIT (§8.3) is never triggered by a
  bridge event, because the feed never goes silent — the 1440-block
  escalation bound is shorter than BitVM2's ~2016-block dispute window,
  and settling a halted bridge's redemptions at the pre-halt price is
  precisely the failure this rule exists to prevent.
- **Non-bridge bonds.** `backed_supply` is 0 in every round; §4.2 rules
  1–7 govern, and the §8.5 issuance rule is inert.

## 9. Activation, storage, and DB format

### 9.1 Activation via the rules machinery

- New feature id in `src/omnicore/rules.h`: `FEATURE_PEGGED = 22` (the next
  unused id after `FEATURE_AMOUNTBOUNDS = 21`).
- `CMastercoinRules` gains `PEGGED_FEATURE_BLOCK`: mainnet
  `NEVER_ACTIVATED_BLOCK`, testnet `NEVER_ACTIVATED_BLOCK`, regtest `0` —
  mirroring how `FEES_FEATURE_BLOCK` etc. are staged per chain in
  `rules.cpp`.
- Activation uses the existing feature-activation transaction path
  (`ActivateFeature` in `rules.cpp`, tx types 65533–65535 family): the
  existing notice rule applies unchanged — no activation within the next
  2048 blocks, none further than the allowed notice range — and a minimum
  client version carrying this spec is set in the activation, so nodes too
  old to know the new tally types never try to follow the post-activation
  consensus hash.
- Before activation, every new transaction type is invalid and the type 54
  trailing block is invalid; the consensus-hash format (§6.2) switches at
  the activation block, not at the software release.

### 9.2 DB format note

`CMPSPInfo::Entry` (`src/omnicore/dbspinfo.h`) gains, appended at the **end**
of the existing `SERIALIZE_METHODS` list (after `historicalDelegates`):
`peg_flag` (bool), `peg_mode` (uint8), `bond_property` (uint32),
`ratio_num` / `ratio_den` (uint64), `coverage_buffer_bps` (uint16),
`epoch_blocks` (uint16), `min_redeem` (uint64),
`withdraw_delay_blocks` (uint16), `bond_total` (int64),
`bond_supply_at_deposit` (int64, §4.2 rule 6),
`last_price` (uint64), `last_attestation_block` (int32),
the oracle address list, and the pending oracle set with its effective
block. Following the NFT precedent noted in #38, **this bumps the DB
format**: appending fields changes the serialisation of every Entry, so a
node upgraded to this code cannot read a pre-upgrade SP database in place.
The implementing change must therefore ship with the same treatment as
past format bumps in this codebase — a versioned DB check that refuses to
start on an old-format database with a clear message, and a documented
**reindex from genesis** (or an offline migration tool, if one is written)
as the upgrade path. This is a real cost, charged to every node operator,
and it is stated here rather than discovered at release. Epoch queue
entries and pending attestation rounds are runtime/derived state (§6.2),
not new LevelDB stores.

## 10. The DLC hedge — operator-side, not a protocol guarantee (seeded break (g))

A DLC is a two-party contract; it cannot pay a bearer <redacted> from
locked BTC (#38, accepted correction). In this design DLCs appear in
exactly one place: the bond operator may hedge the bond asset's USD
exposure with DLCs whose oracle family overlaps the Phase B attestation
set, rolled at maturity. The protocol cannot see the hedge, cannot verify
it, and does not price it into coverage — coverage counts only bond
actually locked in `BOND_RESERVE`.

Roll gaps are the known failure: a DLC that matures in a volatile window
may find no counterparty willing to roll at the old terms, or at any
terms, exactly when the hedge is most needed; the operator can also simply
under-hedge and pocket the difference. The mitigations are operational,
not protocol: staggered tranches (e.g. two DLCs offset by half a term, so
only half the hedge can gap at once), maturities kept away from known
event windows, and published hedge attestations so the market can price
the operator's honesty.

**Operator requirements (prior art: Ethena's hedge-operations practice,
PEG-PRIOR-ART.md §2).** Alongside the staggered-tranche text above, an
operator of a Phase B property under this spec is required — as an
operator requirement, disclosed to holders, still not a protocol
guarantee — to:

- state a **maximum unhedged window**: the longest time the bond
  exposure may sit unhedged after a roll gap, a failed roll, or a new
  bond deposit, expressed in hours and published with the property's
  other terms before issuance opens; and
- keep a **hedge-ratio disclosure cadence**: publish the current hedge
  ratio (hedged exposure ÷ bond exposure) at least once per epoch
  (§7.1), in the same public place as the hedge attestations above, so a
  holder can see the hedge decaying before they have to infer it from a
  failure.

None of that is enforceable here, and this
document states the required wording for any user-facing material:

> The DLC hedge is operator-side and is NOT a protocol guarantee. The
> protocol guarantees only this: redemption pays the pro-rata share of the
> bond actually locked on-chain, on the terms of §7. Whether the operator
> hedged, and whether the hedge performed, does not change what the
> protocol pays.

## 11. Known residuals — what still breaks, disclosed rather than fixed

1. **Cross-epoch value runs remain.** Epochs + pro rata remove intra-epoch
   advantage; a falling bond asset still pays earlier epochs better than
   later ones (§7.1). One epoch of timing advantage is the compressed
   residue, not zero.
2. **Epoch-boundary knowledge.** Requests are binding only from the final
   block of an epoch (§5); a request in that block is placed knowing
   almost the whole epoch's fund and supply. Deposits and withdrawals
   executing in the same block still move the factor, so the knowledge is
   not perfect — but it is an advantage, it is the large holder's and the
   issuer's most of all, and it is disclosed here rather than designed
   away with machinery (commit–reveal redemption) whose complexity would
   be its own attack surface.
3. **Information advantages are not compressed.** The issuer knows first;
   the large holder can engineer a freeze scare, buy cheap from panicked
   holders on the market, and redeem at the protocol factor. Pro rata
   makes the *payout* fair; it does nothing about the trade *around* it.
   The design goal is no **free** nefariousness: every advantage costs
   the attacker something, happens in public, and is written down here
   before it happens in the wild.
4. **Oracle bias and bribery.** t-of-n + median bounds a single round's
   damage to the fund (§8.4); small sustained bias is undetectable by the
   protocol, and a dead oracle set freezes issuance and escalates
   settlement to STALE_EXIT after the §8.3 bound (it no longer freezes
   the peg forever — Item 1). Both are priced risks of Phase B. Phase A
   has neither, which is why Phase A ships first.
5. **Bond-asset failure is total.** If the bond property goes to zero
   (its issuer fails, its own peg breaks, its market vanishes), the
   pro-rata factor goes to zero with it and queued redemptions burn at
   zero (§7.2). The protocol fails loudly — the factor is public — and
   pays nothing. Bond choice is the holder's due diligence; §4.2 only
   removes the *protocol's own* reflexive traps (self-bonding, recursive
   pegs). Stated in the red team's words (§4.1), because they are the
   honest ones: **the protocol guarantees the mechanics of the fund and
   nothing about the bond's worth** — a worthless-but-scarce bond passes
   every protocol check, and no on-chain rule can distinguish "scarce
   because valuable" from "scarce because one person holds all of it".
   The pilot's choice of bond is a trust decision, not a protocol
   property. USDT specifically: a Tether freeze of a depositing address does
   not block settlement (§4.1), but Tether ending support — as it already
   has on this chain — strands the bond's off-chain value regardless of
   anything this protocol does.
6. **The hedge may not be there.** §10: roll gaps and under-hedging are
   invisible to the protocol. Holders who price the peg as if hedged are
   pricing a promise this document does not make.
7. **Miner ordering and censorship.** Ten-minute blocks blunt
   high-frequency games only. A miner can still order requests within the
   final epoch block (§11.2) and a sustained fee/censorship regime can
   delay requests past an epoch (§7.4). Payouts already queued cannot be
   censored.
8. **New-code risk is the catastrophic one.** A new tally reserve, a new
   Entry format, six new parsers: this protocol's last critical bug lived
   for years in exactly such fresh surface. The mitigations are process,
   and they are requirements on the implementing change, not hopes:
   regtest-first activation (§9.1), the full existing test suite plus new
   unit tests for §6.1 arithmetic at int64 boundary values, epoch
   settlement at boundary blocks, and reorg across an epoch boundary;
   fuzz targets for the three new parsers and the type 61 attestation
   payload, run before activation (red-team §3.11 — an activation
   precondition, not a follow-up); and independent review of the parser
   diffs before any mainnet activation height is proposed.
9. **Upgrade cost.** The DB format bump (§9.2) charges every node a
   reindex. There is no way to add Entry state without it in this
   codebase's serialisation scheme; the cost is accepted and disclosed.
10. **STALE_EXIT's clawback bound & property-level windfall sink (Item 1).**
    The escalation trades a 100% hostage problem for a bounded one. A
    colluding issuer and `n − t + 1` oracles who cut the feed ahead of a
    crash and play dead for 1440 blocks would otherwise salvage up to
    `(C_last − 1) / C_last` of the fund — 16.7% at the decided 12000 bps
    buffer, 0% whenever the peg was already at or below 100% — by settling
    panicked holders at the stale par and reviving the feed afterwards to
    reclaim the concentrated buffer. **Normative mitigation — the
    property-level windfall sink (`sunk_windfall_bond`):** whenever an epoch
    settles under STALE_EXIT, compute pre-settlement excess `pre_excess =
    max(0, bond_before − required_bond(supply_before, last_price))` and
    post-settlement excess `post_excess = max(0, bond_after −
    required_bond(supply_after, last_price))` (or `bond_after` if
    `supply_after == 0`), and monotonically increment `Entry.sunk_windfall_bond
    += max(0, post_excess − pre_excess)`. Both **Type 58 issuance** and
    **Type 60 withdrawal** evaluate against `effective_bond = max(0,
    bond_total − sunk_windfall_bond)` (while Type 59 redemptions still draw
    from full `bond_total`). Concentrated haircut windfall therefore stays
    permanently locked as backing — blocking both direct Type 60 withdrawal
    and Type 58 mint-and-redeem extraction by the issuer or any confederate
    depositor — while genuine pre-episode excess and fresh Type 57 deposits
    remain honestly withdrawable so an honest issuer hit by a real outage
    is not ruined.
11. **Bridge backing is attested, not measured (Item 4).** §8.5 routes
    the backing fact through t-of-n attestation: a colluding t-of-n plus
    the bridge issuer can sign a false `backed_supply`. Two bounds keep
    this honest-adjacent: unlike a price lie, a `backed_supply` lie is a
    permanently recorded, objectively falsifiable integer — watchers
    holding the bridge's transaction graph can prove it false from public
    data — and issuance routed through it inherits Phase B's existing
    t-of-n assumption rather than adding a new one. **Busy-Bridge stutter
    & attest-before-mint ordering:** if a bridge mints wrapped tokens
    before oracles attest the new vault, honest or adversarial small
    peg-ins can momentarily push `getTotalTokens(bond_property)` above
    `active_backed_supply` and pause Type 58 for up to one attestation
    window (≤ `attest_window_blocks`). Because BitVM2 vaults confirm on L1
    *before* the bridge emits the Omni Type 55 grant, bridge operators and
    watchers should follow **attest-before-mint**: include newly confirmed
    L1 vaults in `backed_supply` before (or in the same block as) emitting
    the corresponding Type 55 grant so `backed_supply` leads supply and
    honest or flooded peg-ins never trip Type 58. Where a bridge cannot
    enforce attest-before-mint, fixed-denomination vault minimums plus
    epoch-batched minting bound the stutter to at most one window per batch.

## 12. Implementation checklist (for the follow-up code change)

1. `tally.h`: append `BOND_RESERVE`, `REDEEM_RESERVE`; extend
   `getMoneyReserved()`.
2. `dbspinfo.h`: append the §9.2 Entry fields; DB version check + reindex
   path.
3. `tx.cpp` / `tx.h`: parsers and logic-math for types 57–62; type 54
   trailing block; restriction table §4.1 in the 55/56/70/71/72/185 paths
   for flagged properties; new tx type constants 57–62 in `omnicore.h`
   (the 57–62 range is unused today — verified against `MSC_TYPE_*`).
4. `consensushash.cpp`: stage-1 format extension + bond/price stage (§6.2).
5. `rules.h` / `rules.cpp`: `FEATURE_PEGGED = 22`, `PEGGED_FEATURE_BLOCK`
   per chain, activation through the existing machinery.
6. Block processing: epoch settlement hook at first block of each epoch
   (§7.2), withdrawal execution checks, oracle-set effectuation,
   attestation round completion — all inside block connect/disconnect so
   §6.2's reorg discipline holds.
7. RPC: create-payload helpers for 57–62 and the 54 trailing block;
   read-only display of coverage, epoch queue, last attestation age, and
   the current named coverage regime (§7.3: OPEN / CUSHION / RECOVERY /
   STALE_EXIT), plus the pending price and its activation epoch when one
   is pending (§8.2), plus the active `backed_supply` for bridge bonds
   (§8.5).
8. Tests: §11.8's list, plus §6.1 boundary arithmetic and §8.3 staleness
   deferral, plus fuzz targets for the types 57–62 and type 54 trailing
   block parsers (activation precondition, §11.8).
9. `omnicore.cpp`: `getTotalTokens()` includes `BOND_RESERVE` and
   `REDEEM_RESERVE` (§6.2) — tracked as its own code fix ahead of the
   implementing change.
10. Tests for the 12 Dec 2026 decisions: STALE_EXIT escalation at the
    exact bound, pending-round precedence, type 62 anti-reset, the
    §4.2 rule 6 re-baseline guard, and §8.5 tripwire behaviour (grant
    freeze in-block; drain freeze at next round; halt priced, never
    silent).

*End of spec.*
