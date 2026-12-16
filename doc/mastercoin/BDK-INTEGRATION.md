# Building Mastercoin transactions with BDK

Wallets built on [BDK](https://github.com/bitcoindevkit/bdk) (`bdk_wallet`) can create L1 Class C Mastercoin transactions today, with no fork or patch, by setting a custom output ordering on `TxBuilder`.

Credit: Lucas Vale Queiroz ([@LucasValeQueiroz](https://github.com/LucasValeQueiroz)) answered this in [bitcoindevkit/bdk discussion #2495](https://github.com/bitcoindevkit/bdk/discussions/2495#discussioncomment-20440028). The snippet below is his, lightly annotated.

## The rule BDK has to respect

`omnicored` takes the **highest-`vout` spendable non-`OP_RETURN` output** as the token recipient and skips the Exodus address ([spec §3.4](MASTERCOIN-SPEC.md)). Change must sit at a strictly lower `vout` than the recipient.

`TxOrdering::Untouched` is not enough: BDK appends the change output after your recipients, which gives change the higher `vout`. `TxOrdering::Custom` sorts **all** outputs, including the `add_data()` `OP_RETURN` and the wallet-generated change, before the PSBT is finalized.

## Example

```rust
let recipient_spk = recipient_addr.script_pubkey();
let ordering = TxOrdering::Custom {
    input_sort: Arc::new(|_, _| core::cmp::Ordering::Equal),
    output_sort: Arc::new(move |a, b| {
        let rank = |out: &TxOut| -> u8 {
            if out.script_pubkey.is_op_return() { 0 }
            else if out.script_pubkey == recipient_spk { 2 } // highest non-OP_RETURN vout
            else { 1 } // change placed lower
        };
        rank(a).cmp(&rank(b))
    }),
};

builder
    .add_data(&omni_payload)
    .add_recipient(recipient_addr.script_pubkey(), dust_amount)
    .ordering(ordering);
```

## Caveats

- **Sending to your own change script.** If the token recipient has the same `scriptPubKey` as the wallet's change output, both rank `2`. Avoid that, or add a tie-break (for example on `out.value`) so the intended output lands last.
- **Sender attribution.** Mastercoin derives the sender from the transaction's inputs, so spend only coins from the sending address: select them explicitly with `add_utxos(...)` and `manually_selected_only()`.
- **Send-To-Many (type 7).** With several recipients, rank each recipient by the output index the payload references instead of the single-recipient rank above.
- **Out of scope here.** QSB helper spends, `mastercoin-sponsor` PSBTs, escrow, swap legs, DLC CETs and L2 shielded transactions follow their own builders in this repo.

Status: documentation of an upstream answer. A regression test of this ordering is tracked separately; until it lands, check the resulting `vout` layout before broadcasting.
