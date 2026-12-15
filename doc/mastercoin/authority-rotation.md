# Authority rotation

This document describes the protocol authorities of the Mastercoin (Omni)
layer — who can activate and deactivate features and who can broadcast
alerts — and the height-gated rotation that transfers those authorities
from the legacy Omni Foundation sender sets to the fork steward's own
sender sets.

## The authorities

Three kinds of protocol messages are gated by a hardcoded sender
whitelist, judged at transaction parse time by plain sender-address
equality (the multisig requirement itself is enforced by the Bitcoin
script: to send from a P2SH multisig address, the spend must satisfy its
redeem script). There is no signature or pubkey check in the Omni code.

| Message | Type | Gate | Power |
| --- | --- | --- | --- |
| Feature activation | 65534 | `CheckActivationAuthorization` (`src/omnicore/activation.cpp`) | Schedule a feature to go live at a future block, with a minimum client version |
| Feature deactivation | 65533 | `CheckDeactivationAuthorization` (`src/omnicore/activation.cpp`) | Disable a feature immediately (emergency use; deactivating the MetaDEx also closes open trades) |
| Alert | 65535 | `CheckAlertAuthorization` (`src/omnicore/notifications.cpp`) | Display a warning in clients; a client-version-expiry alert from the deactivation-grade sender additionally forces nodes to shut down and upgrade (`GetClientExpiryShutdownSender`) |

The legacy sets are Omni Foundation multisigs over five people named in
the comment blocks in `activation.cpp` (Zathras, Dexx, J.R. Willett,
Craig Sellars, Adam Chamely): a 4-of-5 and a 3-of-3 for activation, a
3-of-5 for deactivation, and four individual addresses plus the
deactivation multisig for alerts.

Node-local overrides exist for testing and emergencies
(`-omniactivationallowsender` / `-omniactivationignoresender` and
`-omnialertallowsender` / `-omnialertignoresender`). They apply on top of
whichever era's set is active and are unchanged by the rotation; a node
running with them displays a permanent "authorization has been modified"
warning.

The Exodus address is **not** an authority: it confers no ongoing
protocol privilege, is woven into the parsing of historical
transactions, and is not touched by the rotation.

## Why rotate

The legacy holders are largely inactive. That makes the dormant
multisigs a locked door — no parked feature (FREEZENOTICE, AMOUNTBOUNDS, or
any other) could ever be activated again — and a live liability: the
whitelists are honored by every running node today, so if any of the
stale keys were ever compromised, whoever held them could activate or
deactivate features and force client shutdowns. A maintained fork needs
an authority that is actually held by people who are actually present.

The steward principle: **multisig seats are offered to whoever proves to
be a trustworthy steward** — people who show up, do the work, and can be
reached — rather than remaining reserved for holders who no longer
participate.

## The mechanism: height-gated rotation

A naive swap of the whitelist strings would break the fork against its
own history: activations and alerts are re-derived from the chain
whenever state is rebuilt, so a fresh reparse under swapped strings
would reject the historical activation transactions sent by the legacy
multisigs, and the rebuilt consensus state would diverge from every
node that parsed incrementally.

The rotation is therefore height-gated by a new consensus parameter,
`AUTHORITY_ROTATION_BLOCK` (`src/omnicore/rules.h` / `rules.cpp`):

- **Below** the rotation block, only the legacy sender sets are
  authorized. Reparse and replay of mainnet history are exact.
- **At or above** the rotation block, only the steward sender sets are
  authorized: one activation multisig, one deactivation multisig (which
  is also the client-expiry shutdown authority), and an alert set of
  that multisig plus one individual alert address.

Defaults per network:

- **Mainnet: never (not scheduled).** The rotation ships inert; nothing
  changes on mainnet until a release sets a real rotation height.
- **Testnet: block 0.** Rotated from the start, so the steward sets and
  the mechanism are exercised by default.
- **Regtest: block 0.** Same, mirroring testnet.

Nodes that do not upgrade keep honoring the legacy sets and will reject
the steward's activations after the rotation height, so the rotation
height and its release must be coordinated and announced like any other
consensus change.

## Release checklist

The steward addresses in this change (`STEWARD_ACTIVATION_SENDER`,
`STEWARD_DEACTIVATION_SENDER`, `STEWARD_ALERT_SENDER` in
`src/omnicore/activation.h`) are syntactically valid **placeholders**,
marked `PLACEHOLDER` in the source. Before a release that schedules the
rotation:

1. **Supply the real addresses.** Create the re-issued steward
   multisig(s) and replace the three placeholder constants, including
   the membership comment blocks in `activation.cpp`.
2. **Set the real height.** Set the mainnet `AUTHORITY_ROTATION_BLOCK`
   to the agreed rotation height, far enough in the future for the
   ecosystem to upgrade.
3. **Announce with lead time.** Publish the rotation height, the new
   sender addresses and the upgrade deadline through the usual release
   channels well before the height is reached.
4. **Verify.** Confirm the unit tests
   (`omnicore_activation_tests`, `omnicore_alert_tests`) pin both eras
   and the boundary, and run a full mainnet reparse on the release
   candidate to confirm the consensus hash is unchanged.
