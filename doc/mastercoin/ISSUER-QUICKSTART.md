# Issuer Quick-Start: Issue and Send a Token

A short path for a small issuer to (1) get test coins, (2) issue a token,
(3) send it, and (4) check balances and the transaction — on public signet,
or on local regtest. Every command and argument order below was checked
against the RPC definitions in this tree (see "Verify" at the end).

Binary names: the autotools primary targets are `omnicored` and `omnicore-cli`
(also the Guix/CI artifact names). `mastercoind` and `mastercoin-cli` are
installed aliases alongside them (symlinks on Unix, copies on Windows) and are
used in the examples below.

## 0. Start the node

Signet (public test network):

```sh
mastercoind -signet -daemon
```

`-signet` is equivalent to `-chain=signet`. To use a local regtest node
instead, substitute `-regtest` for `-signet` in this guide:

```sh
mastercoind -regtest -daemon
```

Pass the same `-signet` / `-regtest` flag to every `mastercoin-cli` call.
Wait until `mastercoin-cli -signet getblockchaininfo` shows the chain
synced before continuing.

If wallet RPCs report that no wallet is loaded, create one first:

```sh
mastercoin-cli -signet createwallet "issuer"
```

## 1. Get test coins

On signet, get signet coins from a public signet faucet, sent to a new
address of yours:

```sh
mastercoin-cli -signet getnewaddress
```

On regtest, mine your own instead (101 blocks, so the first coinbase
matures):

```sh
ADDR=$(mastercoin-cli -regtest getnewaddress)
mastercoin-cli -regtest generatetoaddress 101 "$ADDR"
```

## 2. Issue a token

Fixed supply (tokens are created once, in this transaction):

```sh
mastercoin-cli -signet omni_sendissuancefixed \
  "<fromaddress>" 2 1 0 "Demo" "Test" "Demo Token" "" "" "1000000"
```

Argument order: `fromaddress ecosystem type previousid category
subcategory name url data amount`. Use ecosystem `2` (test ecosystem) for
practice tokens; `type` is `1` for indivisible or `2` for divisible
tokens; `previousid` is `0` for a new token with no predecessor. The
command returns the issuance transaction id.

Managed supply (create the property first, mint later with grants):

```sh
mastercoin-cli -signet omni_sendissuancemanaged \
  "<fromaddress>" 2 1 0 "Demo" "Test" "Demo Token" "" ""
mastercoin-cli -signet omni_sendgrant "<fromaddress>" "" <propertyid> "7000"
```

`omni_sendissuancemanaged` takes the same leading arguments as the fixed
variant minus `amount`; `omni_sendgrant` takes `fromaddress toaddress
propertyid amount` (`toaddress` may be `""` to grant to the sender). Find
your new `<propertyid>` with `omni_listproperties` (step 4).

Note: managed type `5` (non-fungible) is not activated on signet, so
`omni_sendissuancemanaged` with type `5` fails there; it is available on
regtest.

## 3. Send tokens

```sh
mastercoin-cli -signet omni_send "<fromaddress>" "<toaddress>" <propertyid> "100.0"
```

Argument order: `fromaddress toaddress propertyid amount`. The command
returns the transaction id. Wait for at least one confirmation before
checking balances.

## 4. Check balances and the transaction

```sh
mastercoin-cli -signet omni_getbalance "<address>" <propertyid>
mastercoin-cli -signet omni_gettransaction "<txid>"
mastercoin-cli -signet omni_getproperty <propertyid>
mastercoin-cli -signet omni_listproperties
```

`omni_getbalance` takes `address propertyid`; `omni_gettransaction`
takes `txid`; `omni_getproperty` takes `propertyid`;
`omni_listproperties` takes no arguments.

## Address types: signet/regtest vs mainnet

On signet, testnet, and regtest, native SegWit (`bech32`) and Taproot
(`bech32m`) addresses work for Omni sends: `WITNESS_V0_BLOCK` and
`WITNESS_V1_BLOCK` are `0` (active from genesis) there. On mainnet both
stay at `NEVER_ACTIVATED_BLOCK`, preserving `v0.12.0.1` behaviour, so
mainnet Omni sends must use legacy (`P2PKH`) or `P2SH` addresses — e.g.
`getnewaddress "" legacy`.

## Verify

Every command and argument order above was checked against these files:

- `omni_sendissuancefixed`, `omni_sendissuancemanaged`, `omni_sendgrant`,
  `omni_send` — `src/omnicore/rpctx.cpp` (`RPCHelpMan` argument lists)
- `omni_getbalance`, `omni_gettransaction`, `omni_listproperties`,
  `omni_getproperty` — `src/omnicore/rpc.cpp` (`RPCHelpMan` argument lists)
- `getnewaddress` — `src/wallet/rpc/addresses.cpp`; `generatetoaddress` —
  `src/rpc/mining.cpp`; `createwallet` — `src/wallet/rpc/wallet.cpp`;
  `getblockchaininfo` — `src/rpc/blockchain.cpp`
- `-signet` / `-chain=signet` — `src/chainparamsbase.cpp`,
  `src/chainparams.cpp`; `[signet]` config section — `doc/bitcoin-conf.md`
- Address-type gates — `src/omnicore/rules.cpp`
  (`WITNESS_V0_BLOCK`, `WITNESS_V1_BLOCK`)
- `mastercoind` / `mastercoin-cli` alias names — `src/Makefile.am` and `README.md`

NOT BUILT, NOT TESTED: the node was not started and no command above was
executed; this guide is verified against source only.
