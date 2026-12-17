//! Exact-match JSON-RPC method allowlist (`doc/mastercoin/OMNILAB-EVAL.md` §2(a)).
//!
//! No prefix rules (`omni_get*` / `omni_list*`) are ever permitted: wallet-scoped
//! methods such as `omni_getwalletbalances` and `gettransaction` are explicitly excluded.

use crate::config::KeyClass;

/// Exact-match read-only allowlist (43 methods).
pub const READ_ALLOWLIST: &[&str] = &[
    // Bitcoin Core chain & fee reads
    "getblockchaininfo",
    "getnetworkinfo",
    "getbestblockhash",
    "getblockhash",
    "getblockheader",
    "getblock",
    "getrawtransaction",
    "gettxout",
    "getmempoolinfo",
    "estimatesmartfee",
    // Omni Layer non-wallet reads
    "omni_getinfo",
    "omni_getproperty",
    "omni_listproperties",
    "omni_getbalance",
    "omni_getallbalancesforaddress",
    "omni_getallbalancesforid",
    "omni_gettransaction",
    "omni_getpayload",
    "omni_listtransactions",
    "omni_listblocktransactions",
    "omni_listblockstransactions",
    "omni_getactivations",
    "omni_getcurrentconsensushash",
    // Omni Phase 3 non-wallet reads (NFTs & consensus-pegged currencies)
    "omni_getnonfungibletokens",
    "omni_getnonfungibletokendata",
    "omni_getpegstatus",
    // Omni MetaDEx / DEx & mempool non-wallet reads (Phase 5 Step 12a)
    "omni_getorderbook",
    "omni_getactivemarkets",
    "omni_gettrade",
    "omni_gettradehistoryforaddress",
    "omni_gettradehistoryforpair",
    "omni_getmetadexhash",
    "omni_getactivedexsells",
    "omni_listpendingtransactions",
    // Omni Tier 1 DAC voting non-wallet reads (DAC-VOTING-DESIGN.md §3.4)
    "omni_listproposals",
    "omni_getproposal",
    // Omni L1 MCQR quantum-emergency recovery non-wallet reads (HASH-ONLY-CRYPTO-RESILIENCE.md §3.3)
    "omni_getpqrecovery",
    "omni_verifypqclaim",
    // Omni crowdsale, grant, NFT range & balance-hash non-wallet reads (#239)
    "omni_getcrowdsale",
    "omni_getactivecrowdsales",
    "omni_getgrants",
    "omni_getnonfungibletokenranges",
    "omni_getbalanceshash",
];

/// Exact-match broadcast allowlist (1 method, requires `Broadcast` key class and local tx validation).
pub const BROADCAST_ALLOWLIST: &[&str] = &["sendrawtransaction"];

/// Classify an RPC method into its required key class, or `None` if disallowed.
pub fn classify_method(method: &str) -> Option<KeyClass> {
    if READ_ALLOWLIST.contains(&method) {
        Some(KeyClass::Read)
    } else if BROADCAST_ALLOWLIST.contains(&method) {
        Some(KeyClass::Broadcast)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_exact_allowlist_and_wallet_exclusions() {
        assert_eq!(READ_ALLOWLIST.len(), 43);
        assert_eq!(BROADCAST_ALLOWLIST.len(), 1);

        // Included reads (including estimatesmartfee, NFT/peg, MetaDEx/DEx, DAC voting, MCQR recovery, and crowdsale/grant reads)
        for allowed in &[
            "estimatesmartfee",
            "omni_getbalance",
            "omni_getcurrentconsensushash",
            "omni_getnonfungibletokens",
            "omni_getnonfungibletokendata",
            "omni_getpegstatus",
            "omni_getorderbook",
            "omni_getactivemarkets",
            "omni_gettrade",
            "omni_gettradehistoryforaddress",
            "omni_gettradehistoryforpair",
            "omni_getmetadexhash",
            "omni_getactivedexsells",
            "omni_listpendingtransactions",
            "omni_listproposals",
            "omni_getproposal",
            "omni_getpqrecovery",
            "omni_verifypqclaim",
            "omni_getcrowdsale",
            "omni_getactivecrowdsales",
            "omni_getgrants",
            "omni_getnonfungibletokenranges",
            "omni_getbalanceshash",
        ] {
            assert_eq!(
                classify_method(allowed),
                Some(KeyClass::Read),
                "method '{}' must be allowlisted as Read",
                allowed
            );
        }

        // Included broadcast
        assert_eq!(
            classify_method("sendrawtransaction"),
            Some(KeyClass::Broadcast)
        );

        // Legacy `*_MP` aliases are never allowlisted
        for method in READ_ALLOWLIST.iter().chain(BROADCAST_ALLOWLIST) {
            assert!(!method.ends_with("_MP"), "legacy alias '{}' must NOT be allowlisted", method);
        }

        // Explicitly disallowed wallet / dangerous / mutating DEx / unvalidated broadcast methods
        for forbidden in &[
            "omni_sendrawtx",
            "omni_getwalletbalances",
            "omni_getwalletaddressbalances",
            "gettransaction",
            // Read-only, but they take the backend wallet (`ismine`, STO recipient filter)
            "omni_gettransactions",
            "omni_getaddresstxhistory",
            "omni_getsto",
            "omni_send",
            "omni_funded_send",
            "omni_sendissuancefixed",
            "omni_sendtrade",
            "omni_sendcanceltradesbyprice",
            "omni_sendcanceltradesbypair",
            "omni_sendcancelalltrades",
            "omni_senddexsell",
            "omni_senddexaccept",
            "sendtoaddress",
            "dumpprivkey",
            "stop",
            "omni_getfuturemethod",
        ] {
            assert_eq!(
                classify_method(forbidden),
                None,
                "method '{}' must NOT be allowlisted",
                forbidden
            );
        }
    }
}
