# Running mastercoin-indexer next to electrs

This guide is for wallet developers who already run [electrs](https://github.com/romanz/electrs) and want to add Mastercoin (Omni) balances and transaction details for their users. The recommended setup is to run `mastercoin-indexer` as a separate server next to electrs. electrs needs no changes.

All behaviour described here is what is on `main` in [`rust/crates/mastercoin-indexer/`](../../rust/crates/mastercoin-indexer/). Anything not yet built is marked **planned**.

## Why a companion server, not an electrs plugin

In [romanz/electrs discussion #1385](https://github.com/romanz/electrs/discussions/1385) we asked whether electrs has an extension point for an optional Omni-aware index. The reply ([comment](https://github.com/romanz/electrs/discussions/1385#discussioncomment-20442756), from a community member, not an electrs maintainer) found that it does not today. `Tracker::sync` in `src/tracker.rs` works directly on electrs's single database, and the Electrum RPC dispatch in `src/electrum.rs` is hard-wired. Adding a secondary index inside electrs would mean maintaining a fork, or waiting for electrs to design an extension API.

Running the indexer as its own server avoids both. electrs keeps serving Bitcoin data exactly as before, and the indexer serves Mastercoin state. If electrs ever adds an extension API, we can look at it then.

## Architecture

```
                 JSON-RPC (getblock verbosity 3)        JSON-RPC
  Bitcoin node ─────────────────────────────────► electrs ──────────► wallet  (BTC balance, UTXOs, history)
  (bitcoind or        │
   mastercoind)       │ JSON-RPC (getblock verbosity 3)
                      └─────────────────────────► mastercoin-indexer ──► wallet  (Mastercoin balances, properties, tx details)
                                                        HTTP JSON-RPC, default 127.0.0.1:8338
```

- One Bitcoin node feeds both services. The indexer reads full blocks with `getblock(hash, 3)`, which needs Bitcoin Core 23.0 or later because that call returns each input's `prevout`. `txindex` is not required.
- The node can be plain `bitcoind` or `mastercoind`/`omnicored`. The indexer parses and applies the Omni transactions itself, so the node does not need to be Omni-aware.
- The wallet asks electrs (Electrum protocol) for Bitcoin data and asks the indexer (HTTP JSON-RPC) for Mastercoin state.
- The indexer is read-only. It never signs or holds keys. It does forward a short allowlist of Bitcoin RPCs to the node, including `sendrawtransaction`, so treat its port like any other node RPC port (see [Security notes](#security-notes)).

## Setup

### 1. Build

```sh
cargo build --release --manifest-path rust/Cargo.toml --bin mastercoin-indexer
# binary: rust/target/release/mastercoin-indexer
```

The crate is `std`-only, with no `crates.io` dependencies.

### 2. Run the server

```sh
mastercoin-indexer serve \
    --listen 127.0.0.1:8338 \
    --rpc 127.0.0.1:8332 --rpc-user <user> --rpc-pass <pass> \
    --network mainnet \
    --save-snapshot /var/lib/mastercoin-indexer/state.snap
```

On start, `serve` syncs to the node's current tip, opens the listener, and then polls the node for new blocks in the background.

Flags for `serve` (from `src/main.rs`):

| Flag | Required | Default | Notes |
|---|---|---|---|
| `--rpc <ip:port>` | yes | none | Node JSON-RPC address. Must be an IP address and port, not a hostname. |
| `--rpc-user`, `--rpc-pass` | yes | none | Node RPC credentials (`rpcuser`/`rpcpassword`). Cookie auth is not supported. |
| `--network` | no | `regtest` | `mainnet`, `testnet` or `regtest`. Set it explicitly for mainnet. |
| `--listen <ip:port>` | no | `127.0.0.1:8338` | Where the JSON-RPC server listens. |
| `--poll-ms <ms>` | no | `1000` | How often to check the node for new blocks. Values below 100 are raised to 100. |
| `--load-snapshot <path>` | no | none | Start from a saved snapshot instead of syncing from block 1. |
| `--save-snapshot <path>` | no | none | Write the state to this file after the initial sync and after each poll that connects blocks. |
| `--serve-user`, `--serve-pass` | no | none | Turn on HTTP Basic Auth for JSON-RPC requests. Both must be set together. |

There is no config file. All settings are command-line flags.

Initial sync starts at block 1 unless `--load-snapshot` is used. On a long chain this takes a while, so run with `--save-snapshot` and restart with both `--load-snapshot` and `--save-snapshot` pointing at the same file. A snapshot is refused if it is from another network, is ahead of the node, or its tip hash does not match the node's block at that height.

### 3. One-shot sync and parity check (optional)

```sh
mastercoin-indexer sync \
    --rpc 127.0.0.1:8332 --rpc-user <user> --rpc-pass <pass> \
    --network mainnet --save-snapshot /var/lib/mastercoin-indexer/state.snap \
    --verify-omnicored
```

`sync` indexes a height range (`--from-height`, `--to-height`) and prints a JSON summary with the tip, counts and `state_hash`. `--verify-omnicored` compares every indexed balance, reserved and frozen amount against `omni_getbalance` on the node, so it needs a Mastercoin/Omni node, not plain `bitcoind`.

### 4. Check it is up

`GET /healthz` needs no auth and returns the tip height and hash, counts and `state_hash`:

```sh
curl -s http://127.0.0.1:8338/healthz
```

## Calling the indexer

JSON-RPC requests are HTTP `POST` with one JSON object per request. JSON-RPC batch arrays are not supported.

```sh
curl -s -u <serve-user>:<serve-pass> -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"1.0","id":1,"method":"omni_getallbalancesforaddress","params":["<address>"]}' \
  http://127.0.0.1:8338/
```

(Leave out `-u` if `--serve-user`/`--serve-pass` are not set.)

### Balances

| Method | Params | Returns |
|---|---|---|
| `omni_getbalance` | `[address, propertyid]` | `{"balance","reserved","frozen"}` as decimal strings, matching omnicored. |
| `omni_getallbalancesforaddress` | `[address]` | Array of `{"propertyid","name","balance","reserved","frozen"}` for every property where the address has a balance or reserved amount. This is the usual call for a wallet's asset list. |
| `omni_getallbalancesforid` | `[propertyid]` or `[propertyid, count]` or `[propertyid, count, startafter]` | Array of `{"address","balance","reserved","frozen"}` for the holders of one property, sorted by address. |

`omni_getallbalancesforid` with only a property id returns every holder, or error `-8` if the reply would exceed 7 MiB. To read a longer list, page through it:

1. Call with a `count` from 1 to 10000.
2. Pass the last `address` you received as `startafter` to get the next page.
3. Stop when a page comes back empty.

`count` and `startafter` exist only in the indexer, not in `omnicored`. Each page is read from the current state, so balances can change between pages if a block arrives. To detect that, compare `state_hash` from `omni_getinfo` before the first page and after the last one.

### Transaction details and history

| Method | Params | Returns |
|---|---|---|
| `omni_gettransaction` | `[txid]` | `txid`, `sendingaddress`, `referenceaddress` (if any), `version`, `type_int`, `type`, `propertyid`, `divisible`, `amount`, `valid`, `invalidreason` (if invalid), `block`, `positioninblock`, `confirmations`. `ismine` is always `false`. Returns error `-5` if the txid is not an indexed Omni transaction. After a snapshot load (or a partial `--from-height` sync), the `-5` message adds that history prior to `historyfromheight` (see `omni_getinfo`) was not indexed, so `-5` must not be read as proof the txid is not a Mastercoin transaction when the tx could be below that height. `omni_getpayload` uses the same `-5` wording. |
| `omni_getpayload` | `[txid]` | `{"payload","payloadsize"}` for the indexed Omni transaction. Returns the same `-5` error wording as `omni_gettransaction` when the txid is not indexed. |
| `omni_listblocktransactions` | `[height]` | Array of indexed Omni txids in that block. Returns error `-8` if the height is above the indexer's tip. |
| `omni_listblockstransactions` | `[firstblock, lastblock]` | Array of indexed Omni txids across the inclusive block range. Returns error `-8` if the span exceeds 10,000 blocks or the response would exceed 7 MiB (fails closed, never truncates). |
| `omni_getaddresstxhistory` | `[address, count?, skip?, startblock?, endblock?]` | Array of indexed Omni transaction objects (same shape as `omni_gettransaction`, most-recent-first) involving the address. Defaults: `count=10`, `skip=0`, `startblock=0`, `endblock=999999999`; error `-8` if `count` exceeds 1,000. |

**Address history is served by `omni_getaddresstxhistory`.** The indexer returns indexed Omni transactions for the address, most-recent-first, with optional paging (`count`, `skip`) and block bounds (`startblock`, `endblock`). A wallet that prefers to combine electrs history with `omni_gettransaction` can still do so: ask electrs for the address's Bitcoin transaction history (the Electrum `blockchain.scripthash.get_history` call), then call `omni_gettransaction` for each txid and keep the results where `sendingaddress` or `referenceaddress` is the address. That costs one indexer call per Bitcoin transaction of the address. On a genesis sync (`historyfromheight` is `0`, see `omni_getinfo`), a `-5` error means the transaction is not a Mastercoin transaction; after a snapshot load, check `omni_getinfo`'s `historyfromheight` first and skip on `-5` only when the tx cannot be below that height.

### Other read-only methods

| Method | Params |
|---|---|
| `omni_getinfo` | none |
| `omni_getstatehash` | none |
| `omni_getproperty` | `[propertyid]` |
| `omni_listproperties` | none |
| `omni_getorderbook` | `[propertyid]` or `[propertyid, desired_propertyid]` |
| `omni_getactivemarkets` | none |
| `omni_getnonfungibletokens` | `[address]` or `[address, propertyid]` |
| `omni_getnonfungibletokendata` | `[propertyid, tokenstart]` or `[propertyid, tokenstart, tokenend]` |
| `omni_getpegstatus` | `[propertyid]` |
| `omni_getactivations` | none |
| `omni_listproposals` | none or `[propertyid]` |
| `omni_getproposal` | `[proposalid]` |
| `omni_getpqrecovery` | `[address]` or `[address, cutoff_height]` |
| `omni_verifypqclaim` | `[sender_address, cutoff_height, new_pq_destination, sig_hex]`, optional 5th `network` |

`omni_getinfo` returns `omnicoreversion`, `block`, `blocktime`, `totaltransactions`, `validtransactions`, `state_hash`, `mastercoin_indexer`, and `historyfromheight` (numeric): the lowest height from which transaction history is indexed, `0` on a genesis sync and snapshot `tip + 1` after a snapshot load. Prefer this field over parsing `-5` error text when deciding whether a missing txid could pre-date the index.

The 22 `omni_*` methods in the three tables above are all served on `main`; `omni_getpayload`, `omni_listblockstransactions`, and `omni_getaddresstxhistory` shipped via #240 / PR #332.

The indexer also forwards these Bitcoin RPCs to the node: `getblockcount`, `getblockchaininfo`, `getblockhash`, `getblock`, `getrawtransaction`, `sendrawtransaction`, `testmempoolaccept`, `estimatesmartfee`, `getmempoolinfo`. A wallet that already uses electrs does not need them. Any other method returns `-32601 Method not found`.

## Reorgs

- A background poller checks the node every `--poll-ms`. If the indexer's tip is above the node's tip, or the node's block hash at the indexer's tip height differs, it rolls back one block at a time until the tips agree, then connects the new blocks.
- Rollback restores an in-memory copy of the state saved before each of the last **64** blocks. Reorgs deeper than 64 blocks cannot be rolled back. The poller then logs `warning: poll sync error: ...` on every poll and the served state stays on the old chain. To recover, stop the server, delete the snapshot, and resync from scratch.
- Before connecting each block, the indexer checks that the block's parent hash matches its own tip. If a reorg happens mid-sync, it stops that pass with an error and retries on the next poll.
- A snapshot loaded at startup has no rollback copies for blocks before it. A reorg that reaches back to or past the loaded tip cannot be rolled back, and needs the same resync.
- Wallets should treat recent Mastercoin confirmations the same way they treat recent Bitcoin confirmations: show them as pending until they are deep enough. `omni_getstatehash` returns `tip_height`, `tip_hash` and `state_hash`, so a wallet can notice when the tip hash changes at the same height.

## Security notes

- Keep the indexer on `127.0.0.1` or behind your own authenticated reverse proxy. It forwards `sendrawtransaction` to the node, and without `--serve-user`/`--serve-pass` its JSON-RPC port has no authentication.
- The server handles at most 64 connections at once and returns `503` above that. Request bodies are limited to 1 MiB, and each request has a 15-second deadline.
- `Transfer-Encoding` is not supported. Send requests with a `Content-Length` header.

## Current gaps for wallets

- No JSON-RPC batch requests.
- No Electrum-protocol interface. Wallets speak HTTP JSON-RPC to the indexer.
- No push notifications. Wallets poll, or watch electrs for new blocks and then query the indexer.
