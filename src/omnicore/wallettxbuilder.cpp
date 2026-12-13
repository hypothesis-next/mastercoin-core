#include <omnicore/wallettxbuilder.h>

#include <omnicore/encoding.h>
#include <omnicore/errors.h>
#include <omnicore/log.h>
#include <omnicore/mempool.h>
#include <omnicore/omnicore.h>
#include <omnicore/parsing.h>
#include <omnicore/rules.h>
#include <omnicore/script.h>
#include <omnicore/dbtransaction.h>
#include <omnicore/utilsbitcoin.h>
#include <omnicore/walletutils.h>

#include <consensus/amount.h>
#include <base58.h>
#include <coins.h>
#include <consensus/validation.h>
#include <core_io.h>
#include <interfaces/wallet.h>
#include <key_io.h>
#include <validation.h>
#include <net.h>
#include <node/context.h>
#include <node/transaction.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <script/sign.h>
#include <script/standard.h>
#include <sync.h>
#include <txmempool.h>
#include <uint256.h>
#ifdef ENABLE_WALLET
#include <wallet/coincontrol.h>
#include <wallet/coinselection.h>
#include <wallet/wallet.h>
using namespace wallet;
#endif

#include <stdint.h>
#include <string>
#include <utility>
#include <vector>

using mastercore::AddressToPubKey;
using mastercore::GetHeight;
using mastercore::IsAllowedAddressType;
using mastercore::UseEncodingClassC;

/**
 * Checks, if all non-empty addresses can be used as sender or receiver of an
 * Omni transaction in the next block, see IsAllowedAddressType().
 */
static bool AreAddressTypesAllowed(const std::vector<std::string>& addresses)
{
    const int nNextBlock = GetHeight() + 1;

    for (const std::string& address : addresses) {
        if (address.empty()) continue;
        const CTxDestination dest = DecodeDestination(address);
        if (std::holds_alternative<QSBHash>(dest)) {
            PrintToLog("%s: ERROR: QSB address %s cannot be paid via standard wallet tx builder without its full bare script\n", __func__, address);
            return false;
        }
        if (!IsAllowedAddressType(dest, nNextBlock)) {
            PrintToLog("%s: ERROR: address type of %s is not allowed at block %d\n", __func__, address, nNextBlock);
            return false;
        }
    }

    return true;
}

/** Creates and sends a transaction with multiple receivers. */
int WalletTxBuilder(
        const std::string& senderAddress,
        const std::vector<std::string>& receiverAddresses,
        const std::string& redemptionAddress,
        int64_t referenceAmount,
        const std::vector<unsigned char>& payload,
        uint256& retTxid,
        std::string& retRawTx,
        bool commit,
        interfaces::Wallet* iWallet,
        CAmount minFee)
{
#ifdef ENABLE_WALLET
    if (!iWallet) return MP_ERR_WALLET_ACCESS;

    // Refuse senders and receivers the Omni Layer would not recognize yet
    std::vector<std::string> addressesToCheck{senderAddress};
    addressesToCheck.insert(addressesToCheck.end(), receiverAddresses.begin(), receiverAddresses.end());
    if (!AreAddressTypesAllowed(addressesToCheck)) return MP_ERR_ADDRESS_TYPE;

    // Determine the class to send the transaction via - default is Class C
    int omniTxClass = OMNI_CLASS_C;
    if (!UseEncodingClassC(payload.size() + 1 /* OP_RETURN */ + 2 /* pushdata opcodes */)) omniTxClass = OMNI_CLASS_B;

    // Prepare the transaction - first setup some vars
    CCoinControl coinControl;
    coinControl.m_mininum_fee = minFee;
    coinControl.m_subtract_fee_from_change = true;
    std::vector<std::pair<CScript, int64_t> > vecSend;

    // Next, we set the change address to the sender
    coinControl.destChange = DecodeDestination(senderAddress);

    // Amount required for outputs
    CAmount outputAmount{0};

    // Encode the data outputs
    switch(omniTxClass) {
        case OMNI_CLASS_B: { // declaring vars in a switch here so use an explicit code block
            CPubKey redeemingPubKey;
            const std::string& sAddress = redemptionAddress.empty() ? senderAddress : redemptionAddress;
            if (!AddressToPubKey(iWallet, sAddress, redeemingPubKey)) {
                return MP_REDEMP_BAD_VALIDATION;
            }
            if (!OmniCore_Encode_ClassB(senderAddress, redeemingPubKey, payload, vecSend, &outputAmount)) { return MP_ENCODING_ERROR; }
        break; }
        case OMNI_CLASS_C:
            if(!OmniCore_Encode_ClassC(payload,vecSend)) { return MP_ENCODING_ERROR; }
        break;
    }

    // Then add a paytopubkeyhash output for the recipient (if needed) - note we do this last as we want this to be the highest vout
    if (!receiverAddresses.empty()) {
        for (const std::string& receiverAddress : receiverAddresses) {
            CScript scriptPubKey = GetScriptForDestination(DecodeDestination(receiverAddress));
            if (!scriptPubKey.empty()) {
                outputAmount += 0 < referenceAmount ? referenceAmount : OmniGetDustThreshold(scriptPubKey);
                vecSend.push_back(std::make_pair(scriptPubKey, 0 < referenceAmount ? referenceAmount : OmniGetDustThreshold(scriptPubKey)));
            }
        }
    }

    // Create CRecipients for outputs
    std::vector<CRecipient> vecRecipients;
    for (size_t i = 0; i < vecSend.size(); ++i) {
        const std::pair<CScript, int64_t>& vec = vecSend[i];
        CRecipient recipient = {vec.first, vec.second, false};
        vecRecipients.push_back(recipient);
    }

    std::string strFailReason;
    CTransactionRef wtxNew;
    CAmount nFeeRet{0};

    auto nFeeRequired = std::max(minFee, iWallet->getMinimumFee(1000, coinControl, nullptr, nullptr));

    while (true) {
        auto selected = mastercore::SelectCoins(*iWallet, senderAddress, coinControl, outputAmount + nFeeRequired);

        // Did not select anything at all!
        if (!coinControl.HasSelected()) {
            return MP_ERR_INPUTSELECT_FAIL;
        }

        // Could not select to enough to cover outputs and fee
        if (selected < outputAmount + nFeeRequired) {
            return MP_INPUTS_INVALID;
        }

        // Ask the wallet to create the transaction (note mining fee determined by Bitcoin Core params)
        int nChangePosInOut = vecRecipients.size();
        auto result = iWallet->createTransaction(vecRecipients, coinControl, true /* sign */, nChangePosInOut, nFeeRet, false, &nFeeRequired);

        if (result.has_value()) {
            wtxNew = result.value();
            break;
        }

        if (nFeeRet == nFeeRequired) {
            strFailReason = ErrorString(result).original;
            break;
        }
        nFeeRet = nFeeRequired;
        PrintToLog("%s: Increase fee to: %d\n", __func__, nFeeRequired);
    }

    if (!wtxNew) {
        PrintToLog("%s: ERROR: wallet transaction creation failed: %s\n", __func__, strFailReason);
        return MP_ERR_CREATE_TX;
    }

    // If this request is only to create, but not commit the transaction then display it and exit
    if (!commit) {
        retRawTx = EncodeHexTx(*wtxNew);
        return 0;
    } else {
        // Commit the transaction to the wallet and broadcast)
        PrintToLog("%s: %s; nFeeRet = %d\n", __func__, wtxNew->ToString(), nFeeRet);
        iWallet->commitTransaction(wtxNew, {}, {});
        retTxid = wtxNew->GetHash();
        return 0;
    }
#else
    return MP_ERR_WALLET_ACCESS;
#endif
}

/** Creates and sends a transaction. */
int WalletTxBuilder(
        const std::string& senderAddress,
        const std::string& receiverAddress,
        const std::string& redemptionAddress,
        int64_t referenceAmount,
        const std::vector<unsigned char>& payload,
        uint256& retTxid,
        std::string& retRawTx,
        bool commit,
        interfaces::Wallet* iWallet,
        CAmount minFee)
{
    std::vector<std::string> receiverAddresses;
    if (!receiverAddress.empty()) {
        receiverAddresses.push_back(receiverAddress);
    }

    return WalletTxBuilder(
            senderAddress,
            receiverAddresses,
            redemptionAddress,
            referenceAmount,
            payload,
            retTxid,
            retRawTx,
            commit,
            iWallet,
            minFee);
}


int GetDryPayloadOutputCount(
        const std::string& senderAddress,
        const std::string& redemptionAddress,
        const std::vector<unsigned char>& payload,
        interfaces::Wallet* iWallet)
{
#ifdef ENABLE_WALLET
    if (!iWallet) {
        return MP_ERR_WALLET_ACCESS;
    }

    // Determine the class to send the transaction via - default is Class C
    int omniTxClass = OMNI_CLASS_C;
    if (!UseEncodingClassC(payload.size() + 1 /* OP_RETURN */ + 2 /* pushdata opcodes */)) {
        omniTxClass = OMNI_CLASS_B;
    }

    std::vector<std::pair<CScript, int64_t> > vecSend;
    CAmount outputAmount{0};

    // Encode the data outputs
    switch (omniTxClass) {
        case OMNI_CLASS_B: {
            CPubKey redeemingPubKey;
            const std::string& sAddress = redemptionAddress.empty() ? senderAddress : redemptionAddress;
            if (!AddressToPubKey(iWallet, sAddress, redeemingPubKey)) {
                return MP_REDEMP_BAD_VALIDATION;
            }
            if (!OmniCore_Encode_ClassB(senderAddress, redeemingPubKey, payload, vecSend, &outputAmount)) {
                return MP_ENCODING_ERROR;
            }
            break;
        }
        case OMNI_CLASS_C: {
            if(!OmniCore_Encode_ClassC(payload, vecSend)) {
                return MP_ENCODING_ERROR;
            }
            break;
        }
    }

    return vecSend.size();

#else
    return MP_ERR_WALLET_ACCESS;
#endif
}

#ifdef ENABLE_WALLET
/**
 * Creates and sends a raw transaction by selecting the coins of the sender
 * the transaction requires (an input anchoring the sender, plus the output
 * amounts and fees as far as the sender can cover them) and, for any
 * shortfall, enough coins from a fee source. Change is sent back to the
 * sender, except when the fee source is also the receiver: then there is no
 * separate reference output, and the change output doubles as the reference
 * output, so the change goes to the fee source in that case.
 */
int CreateFundedTransaction(
        const std::string& senderAddress,
        const std::string& receiverAddress,
        const std::string& feeAddress,
        const std::vector<unsigned char>& payload,
        uint256& retTxid,
        interfaces::Wallet* iWallet)
{
    if (!iWallet) {
        return MP_ERR_WALLET_ACCESS;
    }

    // Refuse senders and receivers the Omni Layer would not recognize yet
    if (!AreAddressTypesAllowed({senderAddress, receiverAddress, feeAddress})) {
        return MP_ERR_ADDRESS_TYPE;
    }

    if (!UseEncodingClassC(payload.size())) {
        return MP_ENCODING_ERROR;
    }

    // add payload output
    std::vector<std::pair<CScript, int64_t> > vecSend;
    if (!OmniCore_Encode_ClassC(payload, vecSend)) {
        return MP_ENCODING_ERROR;
    }

    // Maximum number of expected outputs
    std::vector<CTxOut>::size_type max_outputs = 2;

    // add reference output, if there is one
    if (!receiverAddress.empty() && receiverAddress != feeAddress) {
        max_outputs = 3;
        CScript scriptPubKey = GetScriptForDestination(DecodeDestination(receiverAddress));
        vecSend.push_back(std::make_pair(scriptPubKey, OmniGetDustThreshold(scriptPubKey)));
    }

    // convert into recipients objects
    std::vector<CRecipient> vecRecipients;
    for (size_t i = 0; i < vecSend.size(); ++i) {
        const std::pair<CScript, int64_t>& vec = vecSend[i];
        CRecipient recipient = {vec.first, vec.second, false};
        vecRecipients.push_back(recipient);
    }

    bool fSuccess = false;
    std::string strFailReason;
    int nChangePosRet = 0; // add change first

    // Set the change address. Change goes back to the sender, as in the other
    // Omni wallet builders (WalletTxBuilder, CreateDExTransaction): the fee
    // source only covers the transaction costs, it does not collect the
    // sender's remaining bitcoins. Exception: if the receiver is the fee
    // address, there is no separate reference output, and the change output
    // doubles as the reference output (see the "send to self without change"
    // check below), so the change must go to the fee address in that case.
    CCoinControl coinControl;
    coinControl.destChange = DecodeDestination(receiverAddress == feeAddress ? feeAddress : senderAddress);
    // Only the coins pre-selected below may be used: the sender's coins,
    // plus coins of the fee source if the sender cannot cover the costs
    // alone. The wallet must not pull in any other coins of the wallet,
    // mirroring the other Omni wallet builders, which also work with
    // pre-selected coins only.
    coinControl.m_allow_other_inputs = false;

    // Amount required for the outputs (the payload output carries no value)
    CAmount outputAmount{0};
    for (const CRecipient& recipient : vecRecipients) {
        outputAmount += recipient.nAmount;
    }

    CAmount nFeeRet{0};
    CTransactionRef wtxNew;

    // Select only the sender coins the transaction requires, mirroring
    // WalletTxBuilder: enough to cover the outputs and the estimated fee.
    // Any shortfall is topped up by pre-selecting coins of the fee source,
    // so the transaction is created from the pre-selected coins alone. If
    // the wallet reports a higher required fee, select more coins and
    // retry. Previously, SelectAllCoins was used instead, and because every
    // pre-selected coin is consumed by the wallet, a funded send spent the
    // sender's whole UTXO set and sent the remainder to the fee address as
    // change.
    CAmount nFeeRequired = iWallet->getMinimumFee(1000, coinControl, nullptr, nullptr);

    // The sender's pre-selected coins, remembered before any fee source
    // coins are selected, so the rebuilt transaction below can put a
    // sender coin first (the sender of a Class C transaction is identified
    // by the address of its first input)
    std::set<COutPoint> senderInputs;

    while (true) {
        CAmount nSenderSelected = mastercore::SelectCoins(*iWallet, senderAddress, coinControl, outputAmount + nFeeRequired);

        if (!coinControl.HasSelected()) {
            PrintToLog("%s: ERROR: sender %s has no coins\n", __func__, senderAddress);
            return MP_INPUTS_INVALID;
        }

        if (senderInputs.empty()) {
            std::vector<COutPoint> vSelectedInputs;
            coinControl.ListSelected(vSelectedInputs);
            senderInputs.insert(vSelectedInputs.begin(), vSelectedInputs.end());
        }

        // Top up from the fee source, if the sender cannot cover the
        // outputs and the estimated fee on its own
        if (nSenderSelected < outputAmount + nFeeRequired) {
            mastercore::SelectCoins(*iWallet, feeAddress, coinControl, outputAmount + nFeeRequired - nSenderSelected);
        }

        nChangePosRet = 0; // add change first
        auto result = iWallet->createTransaction(vecRecipients, coinControl, false /* sign */, nChangePosRet, nFeeRet, true /* omni */, &nFeeRequired);

        if (result.has_value()) {
            fSuccess = true;
            wtxNew = result.value();
            break;
        }

        if (nFeeRet == nFeeRequired) {
            strFailReason = ErrorString(result).original;
            break;
        }
        nFeeRet = nFeeRequired;
        PrintToLog("%s: Increase fee to: %d\n", __func__, nFeeRequired);
    }

    if (fSuccess && nChangePosRet == -1 && receiverAddress == feeAddress) {
        fSuccess = false;
        strFailReason = "send to self without change";
    }

    if (fSuccess && wtxNew->vout.size() > max_outputs)
    {
        strFailReason = "more outputs than expected";
        PrintToLog("%s: ERROR: more outputs than expected (Max expected %d, actual %d)\n Failed transaction: %s\n",
                   __func__, max_outputs, wtxNew->vout.size(), wtxNew->ToString());
    }

    // to restore the original order of inputs, create a new transaction and add
    // inputs and outputs step by step
    CMutableTransaction tx;

    if (fSuccess)
    {
        std::set<COutPoint> addedInputs;

        // add the sender's pre-selected coins first: the sender of a
        // Class C transaction is identified by the address of its first
        // input, so a fee source coin must not precede them
        std::vector<COutPoint> vSelectedInputs;
        coinControl.ListSelected(vSelectedInputs);
        for(const COutPoint& txIn : vSelectedInputs) {
            if (senderInputs.count(txIn)) {
                tx.vin.push_back(CTxIn(txIn));
                addedInputs.insert(txIn);
            }
        }

        // add the remaining inputs (the fee source's pre-selected coins,
        // and any sender coins selected on a retry) in the order chosen
        // by the wallet
        for(const CTxIn& txin : wtxNew->vin) {
            if (!addedInputs.count(txin.prevout)) {
                tx.vin.push_back(txin);
                addedInputs.insert(txin.prevout);
            }
        }

        // add outputs
        for(const CTxOut& txOut : wtxNew->vout) {
            tx.vout.push_back(txOut);
        }
    }

    // lock selected outputs for this transaction // TODO: could be removed?
    if (fSuccess) {
        for(const CTxIn& txIn : tx.vin) {
            bool write_to_db = false;
            iWallet->lockCoin(txIn.prevout, write_to_db);
        }
    }

    if (!fSuccess) {
        PrintToLog("%s: ERROR: wallet transaction creation failed: %s\n", __func__, strFailReason);
        return MP_ERR_CREATE_TX;
    }

    // Sign the rebuilt transaction with the wallet's own signing path --
    // the same CWallet::SignTransaction that createTransaction(sign=true)
    // uses for the other Omni wallet builders. Signing the inputs one by
    // one via interfaces::Wallet::produceSignature cannot work here: it
    // obtains the signing provider through GetSolvingProvider, which for
    // descriptor wallets deliberately withholds the private keys, so no
    // input of a descriptor wallet could ever be signed that way. (With a
    // legacy wallet the provider is keystore-backed, which is why the
    // manual loop appeared to work.) CWallet::SignTransaction instead
    // lets every scriptPubKeyMan sign with its private keys, and builds
    // the prevout coins from the wallet's own transactions -- every input
    // above is a pre-selected wallet coin, so all of them are covered.
    CWallet* pwallet = iWallet->wallet();
    if (!pwallet) {
        return MP_ERR_WALLET_ACCESS;
    }

    {
        LOCK(pwallet->cs_wallet);
        if (!pwallet->SignTransaction(tx)) {
            PrintToLog("%s: ERROR: wallet transaction signing failed\n", __func__);
            return MP_ERR_CREATE_TX;
        }
    }

    // send the transaction

    CTransactionRef ctx(MakeTransactionRef(std::move(tx)));
    iWallet->commitTransaction(ctx, {}, {});
    retTxid = ctx->GetHash();

    return 0;
}

/**
 * Used by the omni_senddexpay RPC call to creates and send a
 * transaction to pay for an accepted offer on the traditional DEx.
 */
int CreateDExTransaction(interfaces::Wallet* pwallet, const std::string& buyerAddress, const std::string& sellerAddress, const CAmount& nAmount, uint256& txid)
{
    if (!pwallet) {
        return MP_ERR_WALLET_ACCESS;
    }

    // Refuse a buyer or seller the Omni Layer would not recognize yet
    if (!AreAddressTypesAllowed({buyerAddress, sellerAddress})) {
        return MP_ERR_ADDRESS_TYPE;
    }

    // Set the change address to the sender
    CCoinControl coinControl;
    coinControl.m_subtract_fee_from_change = true;
    coinControl.destChange = DecodeDestination(buyerAddress);

    // Create scripts for outputs
    CScript exodus = GetScriptForDestination(ExodusAddress());
    CScript destScript = GetScriptForDestination(DecodeDestination(sellerAddress));

    // Calculate dust for Exodus output
    CAmount dust = OmniGetDustThreshold(exodus);

    // Create CRecipients for outputs
    std::vector<CRecipient> vecRecipients;
    vecRecipients.push_back({exodus, dust, false}); // Exodus
    vecRecipients.push_back({destScript, nAmount, false}); // Seller

    std::string strFailReason;
    CTransactionRef wtxNew;
    CAmount nFeeRet{0};
    CAmount outputAmount{nAmount + dust};

    auto nFeeRequired = pwallet->getMinimumFee(1000, coinControl, nullptr, nullptr);

    while (true) {
        auto selected = mastercore::SelectCoins(*pwallet, buyerAddress, coinControl, outputAmount + nFeeRequired);

        // Did not select anything at all!
        if (!coinControl.HasSelected()) {
            return MP_ERR_INPUTSELECT_FAIL;
        }

        // Could not select to enough to cover outputs and fee
        if (selected < outputAmount + nFeeRequired) {
            return MP_INPUTS_INVALID;
        }

        // Ask the wallet to create the transaction (note mining fee determined by Bitcoin Core params)
        int nChangePosInOut = -1;
        auto result = pwallet->createTransaction(vecRecipients, coinControl, true /* sign */, nChangePosInOut, nFeeRet, false, &nFeeRequired);

        if (result.has_value()) {
            wtxNew = result.value();
            break;
        }

        if (nFeeRet == nFeeRequired) {
            strFailReason = ErrorString(result).original;
            break;
        }
        nFeeRet = nFeeRequired;
        PrintToLog("%s: Increase fee to: %d\n", __func__, nFeeRequired);
    }

    if (!wtxNew) {
        PrintToLog("%s: ERROR: wallet transaction creation failed: %s\n", __func__, strFailReason);
        return MP_ERR_CREATE_TX;
    }

    // Commit the transaction to the wallet and broadcast
    pwallet->commitTransaction(wtxNew, {}, {});
    txid = wtxNew->GetHash();

    return 0;
}
#endif
