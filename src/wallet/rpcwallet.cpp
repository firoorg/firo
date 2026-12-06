// Copyright (c) 2010 Satoshi Nakamoto// Copyright (c) 2016-2019 The Firo Core developers
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "amount.h"
#include "base58.h"
#include "chain.h"
#include "consensus/validation.h"
#include "core_io.h"
#include "init.h"
#include "validation.h"
#include "llmq/quorums_instantsend.h"
#include "llmq/quorums_chainlocks.h"
#include "net.h"
#include "policy/policy.h"
#include "policy/rbf.h"
#include "rpc/server.h"
#include "script/sign.h"
#include "timedata.h"
#include "util.h"
#include "utilstrencodings.h"
#include "utilmoneystr.h"
#include "wallet.h"
#include "walletdb.h"
#include "walletexcept.h"
#include "masternode-payments.h"
#include "bip47/paymentchannel.h"
#include "bip47/account.h"
#include "wallet/coincontrol.h"
#include "wallet/sparkspendbatch.h"
#include "rpcdump.h"
#include "spark/assetstate.h"
#include "spark/state.h"
#include "libspark/spats/nft_holding.h"

#include <stdint.h>

#include <boost/assign/list_of.hpp>

#include <univalue.h>

int64_t nWalletUnlockTime;
static CCriticalSection cs_nWalletUnlockTime;

CWallet *GetWalletForJSONRPCRequest(const JSONRPCRequest& request)
{
    return pwalletMain;
}

std::string HelpRequiringPassphrase(CWallet * const pwallet)
{
    return pwallet && pwallet->IsCrypted()
        ? "\nRequires wallet passphrase to be set with walletpassphrase call."
        : "";
}

bool EnsureWalletIsAvailable(CWallet * const pwallet, bool avoidException)
{
    if (!pwallet) {
        if (!avoidException)
            throw JSONRPCError(RPC_METHOD_NOT_FOUND, "Method not found (disabled)");
        else
            return false;
    }
    return true;
}


void EnsureSparkWalletIsAvailable()
{
    if (!pwalletMain || !pwalletMain->sparkWallet) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Spark wallet is not available for this wallet (legacy or disabled)");
    }
}

void EnsureWalletIsUnlocked(CWallet * const pwallet)
{
    if (pwallet->IsLocked()) {
        throw JSONRPCError(RPC_WALLET_UNLOCK_NEEDED, "Error: Please enter the wallet passphrase with walletpassphrase first.");
    }
}

bool ValidMultiMint(CWallet * const pwallet, const UniValue& data){
    std::vector<std::string> keys = data.getKeys();
    CAmount totalValue = 0;
    int totalInputs = 0;
    int denomination;
    int64_t amount;
    BOOST_FOREACH(const std::string& denominationStr, keys){
        denomination = std::stoi(denominationStr.c_str());
        amount = data[denominationStr].get_int();
        totalInputs += amount;
        totalValue += denomination * amount * COIN;
    }

    return ((totalValue <= pwallet->GetBalance()) &&
            (totalInputs <= ZC_MINT_LIMIT));

}

void WalletTxToJSON(const CWalletTx& wtx, UniValue& entry)
{
    int confirms = wtx.GetDepthInMainChain();
    bool fLLMQLocked = llmq::quorumInstantSendManager->IsLocked(wtx.GetHash());
    bool chainlock = false;
    if (confirms > 0) {
        chainlock = llmq::chainLocksHandler->HasChainLock(mapBlockIndex[wtx.hashBlock]->nHeight, wtx.hashBlock);
    }
    entry.push_back(Pair("confirmations", confirms));
    entry.push_back(Pair("instantlock", fLLMQLocked));
    entry.push_back(Pair("chainlock", chainlock));
    if (wtx.IsCoinBase())
        entry.push_back(Pair("generated", true));
    if (confirms > 0)
    {
        entry.push_back(Pair("blockhash", wtx.hashBlock.GetHex()));
        entry.push_back(Pair("blockindex", wtx.nIndex));
        entry.push_back(Pair("blocktime", mapBlockIndex[wtx.hashBlock]->GetBlockTime()));
    } else {
        entry.push_back(Pair("trusted", wtx.IsTrusted()));
    }
    uint256 hash = wtx.GetHash();
    entry.push_back(Pair("txid", hash.GetHex()));
    UniValue conflicts(UniValue::VARR);
    BOOST_FOREACH(const uint256& conflict, wtx.GetConflicts())
        conflicts.push_back(conflict.GetHex());
    entry.push_back(Pair("walletconflicts", conflicts));
    entry.push_back(Pair("time", wtx.GetTxTime()));
    entry.push_back(Pair("timereceived", (int64_t)wtx.nTimeReceived));

    // Add opt-in RBF status
    std::string rbfStatus = "no";
    if (confirms <= 0) {
        LOCK(mempool.cs);
        RBFTransactionState rbfState = IsRBFOptIn(wtx, mempool);
        if (rbfState == RBF_TRANSACTIONSTATE_UNKNOWN)
            rbfStatus = "unknown";
        else if (rbfState == RBF_TRANSACTIONSTATE_REPLACEABLE_BIP125)
            rbfStatus = "yes";
    }
    entry.push_back(Pair("bip125-replaceable", rbfStatus));

    BOOST_FOREACH(const PAIRTYPE(std::string,std::string)& item, wtx.mapValue)
        entry.push_back(Pair(item.first, item.second));
}

std::string AccountFromValue(const UniValue& value)
{
    std::string strAccount = value.get_str();
    if (strAccount == "*")
        throw JSONRPCError(RPC_WALLET_INVALID_ACCOUNT_NAME, "Invalid account name");
    return strAccount;
}

UniValue getnewaddress(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() > 1)
        throw std::runtime_error(
            "getnewaddress ( \"account\" )\n"
            "\nReturns a new Firo address for receiving payments.\n"
            "If 'account' is specified (DEPRECATED), it is added to the address book \n"
            "so payments received with the address will be credited to 'account'.\n"
            "\nArguments:\n"
            "1. \"account\"        (string, optional) DEPRECATED. The account name for the address to be linked to. If not provided, the default account \"\" is used. It can also be set to the empty string \"\" to represent the default account. The account does not need to exist, it will be created if there is no account by the given name.\n"
            "\nResult:\n"
            "\"firoaddress\"    (string) The new Firo address\n"
            "\nExamples:\n"
            + HelpExampleCli("getnewaddress", "")
            + HelpExampleRpc("getnewaddress", "")
        );

    LOCK2(cs_main, pwallet->cs_wallet);

    // Parse the account first so we don't generate a key if there's an error
    std::string strAccount;
    if (request.params.size() > 0)
        strAccount = AccountFromValue(request.params[0]);

    if (!pwallet->IsLocked()) {
        pwallet->TopUpKeyPool();
    }

    // Generate a new key that is added to wallet
    CPubKey newKey;
    if (!pwallet->GetKeyFromPool(newKey)) {
        throw JSONRPCError(RPC_WALLET_KEYPOOL_RAN_OUT, "Error: Keypool ran out, please call keypoolrefill first");
    }
    CKeyID keyID = newKey.GetID();

    pwallet->SetAddressBook(keyID, strAccount, "receive");

    return CBitcoinAddress(keyID).ToString();
}

UniValue getnewexchangeaddress(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() > 1)
        throw std::runtime_error("");

    LOCK2(cs_main, pwallet->cs_wallet);

    if (!pwallet->IsLocked()) {
        pwallet->TopUpKeyPool();
    }

    // Generate a new key or use existing one and convert it to exchange address format
    CKeyID keyID;
    if (request.params.size() == 0) {
        CPubKey newKey;
        if (!pwallet->GetKeyFromPool(newKey)) {
            throw JSONRPCError(RPC_WALLET_KEYPOOL_RAN_OUT, "Error: Keypool ran out, please call keypoolrefill first");
        }
        keyID = newKey.GetID();
        pwallet->SetAddressBook(keyID, "", "receive");
    }
    else {
        // out of four tx destinations types only CKeyID (P2PKH) is supported here
        class CTxDestinationVisitor : public boost::static_visitor<CKeyID> {
        public:
            CTxDestinationVisitor() {}
            CKeyID operator() (const CNoDestination&) const {return CKeyID();}
            CKeyID operator() (const CKeyID& keyID) const {return keyID;}
            CKeyID operator() (const CExchangeKeyID&) const {return CKeyID();}
            CKeyID operator() (const CScriptID&) const {return CKeyID();}
        };

        CBitcoinAddress existingKey(request.params[0].get_str());
        if (!existingKey.IsValid()) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid Firo address");
        }

        keyID = boost::apply_visitor(CTxDestinationVisitor(), existingKey.Get());
        if (keyID.IsNull()) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Must be P2PKH address");
        }
    }

    CBitcoinAddress newAddress;
    newAddress.SetExchange(keyID);

    pwallet->SetAddressBook(newAddress.Get(), "", "receive");

    return newAddress.ToString();
}

CBitcoinAddress GetAccountAddress(CWallet * const pwallet, std::string strAccount, bool bForceNew=false)
{
    CPubKey pubKey;
    if (!pwallet->GetAccountPubkey(pubKey, strAccount, bForceNew)) {
        throw JSONRPCError(RPC_WALLET_KEYPOOL_RAN_OUT, "Error: Keypool ran out, please call keypoolrefill first");
    }

    return CBitcoinAddress(pubKey.GetID());
}

UniValue getaccountaddress(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() != 1)
        throw std::runtime_error(
            "getaccountaddress \"account\"\n"
            "\nDEPRECATED. Returns the current Firo address for receiving payments to this account.\n"
            "\nArguments:\n"
            "1. \"account\"       (string, required) The account name for the address. It can also be set to the empty string \"\" to represent the default account. The account does not need to exist, it will be created and a new address created  if there is no account by the given name.\n"
            "\nResult:\n"
            "\"firoaddress\"   (string) The account Firo address\n"
            "\nExamples:\n"
            + HelpExampleCli("getaccountaddress", "")
            + HelpExampleCli("getaccountaddress", "\"\"")
            + HelpExampleCli("getaccountaddress", "\"myaccount\"")
            + HelpExampleRpc("getaccountaddress", "\"myaccount\"")
        );

    LOCK2(cs_main, pwallet->cs_wallet);

    // Parse the account first so we don't generate a key if there's an error
    std::string strAccount = AccountFromValue(request.params[0]);

    UniValue ret(UniValue::VSTR);

    ret = GetAccountAddress(pwallet, strAccount).ToString();
    return ret;
}


UniValue getrawchangeaddress(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() > 1)
        throw std::runtime_error(
            "getrawchangeaddress\n"
            "\nReturns a new Firo address, for receiving change.\n"
            "This is for use with raw transactions, NOT normal use.\n"
            "\nResult:\n"
            "\"address\"    (string) The address\n"
            "\nExamples:\n"
            + HelpExampleCli("getrawchangeaddress", "")
            + HelpExampleRpc("getrawchangeaddress", "")
       );

    LOCK2(cs_main, pwallet->cs_wallet);

    if (!pwallet->IsLocked()) {
        pwallet->TopUpKeyPool();
    }

    CReserveKey reservekey(pwallet);
    CPubKey vchPubKey;
    if (!reservekey.GetReservedKey(vchPubKey))
        throw JSONRPCError(RPC_WALLET_KEYPOOL_RAN_OUT, "Error: Keypool ran out, please call keypoolrefill first");

    reservekey.KeepKey();

    CKeyID keyID = vchPubKey.GetID();

    return CBitcoinAddress(keyID).ToString();
}


UniValue setaccount(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() < 1 || request.params.size() > 2)
        throw std::runtime_error(
            "setaccount \"firoaddress\" \"account\"\n"
            "\nDEPRECATED. Sets the account associated with the given address.\n"
            "\nArguments:\n"
            "1. \"firoaddress\"  (string, required) The Firo address to be associated with an account.\n"
            "2. \"account\"         (string, required) The account to assign the address to.\n"
            "\nExamples:\n"
            + HelpExampleCli("setaccount", "\"1D1ZrZNe3JUo7ZycKEYQQiQAWd9y54F4XX\" \"tabby\"")
            + HelpExampleRpc("setaccount", "\"1D1ZrZNe3JUo7ZycKEYQQiQAWd9y54F4XX\", \"tabby\"")
        );

    LOCK2(cs_main, pwallet->cs_wallet);

    CBitcoinAddress address(request.params[0].get_str());
    if (!address.IsValid())
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid Firo address");

    std::string strAccount;
    if (request.params.size() > 1)
        strAccount = AccountFromValue(request.params[1]);

    // Only add the account if the address is yours.
    if (IsMine(*pwallet, address.Get())) {
        // Detect when changing the account of an address that is the 'unused current key' of another account:
        if (pwallet->mapAddressBook.count(address.Get())) {
            std::string strOldAccount = pwallet->mapAddressBook[address.Get()].name;
            if (address == GetAccountAddress(pwallet, strOldAccount)) {
                GetAccountAddress(pwallet, strOldAccount, true);
            }
        }
        pwallet->SetAddressBook(address.Get(), strAccount, "receive");
    }
    else
        throw JSONRPCError(RPC_MISC_ERROR, "setaccount can only be used with own address");

    return NullUniValue;
}


UniValue getaccount(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() != 1)
        throw std::runtime_error(
            "getaccount \"firoaddress\"\n"
            "\nDEPRECATED. Returns the account associated with the given address.\n"
            "\nArguments:\n"
            "1. \"firoaddress\"  (string, required) The Firo address for account lookup.\n"
            "\nResult:\n"
            "\"accountname\"        (string) the account address\n"
            "\nExamples:\n"
            + HelpExampleCli("getaccount", "\"1D1ZrZNe3JUo7ZycKEYQQiQAWd9y54F4XX\"")
            + HelpExampleRpc("getaccount", "\"1D1ZrZNe3JUo7ZycKEYQQiQAWd9y54F4XX\"")
        );

    LOCK2(cs_main, pwallet->cs_wallet);

    CBitcoinAddress address(request.params[0].get_str());
    if (!address.IsValid())
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid Firo address");

    std::string strAccount;
    std::map<CTxDestination, CAddressBookData>::iterator mi = pwallet->mapAddressBook.find(address.Get());
    if (mi != pwallet->mapAddressBook.end() && !(*mi).second.name.empty()) {
        strAccount = (*mi).second.name;
    }
    return strAccount;
}

UniValue setmininput(const JSONRPCRequest& request)
{
    if (request.fHelp || request.params.size() < 1 || request.params.size() > 1)
        throw std::runtime_error(
                "setmininput <amount>\n"
                        "<amount> is a real and is rounded to the nearest 0.00000001");

    // Amount
    int64_t nAmount = 0;
    if (request.params[0].get_real() != 0.0)
        nAmount = AmountFromValue(request.params[0]);        // rejects 0.0 amounts

    nMinimumInputValue = nAmount;
    return true;
}


UniValue getaddressesbyaccount(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() != 1)
        throw std::runtime_error(
            "getaddressesbyaccount \"account\"\n"
            "\nDEPRECATED. Returns the list of addresses for the given account.\n"
            "\nArguments:\n"
            "1. \"account\"        (string, required) The account name.\n"
            "\nResult:\n"
            "[                     (json array of string)\n"
            "  \"firoaddress\"  (string) a Firo address associated with the given account\n"
            "  ,...\n"
            "]\n"
            "\nExamples:\n"
            + HelpExampleCli("getaddressesbyaccount", "\"tabby\"")
            + HelpExampleRpc("getaddressesbyaccount", "\"tabby\"")
        );

    LOCK2(cs_main, pwallet->cs_wallet);

    std::string strAccount = AccountFromValue(request.params[0]);

    // Find all addresses that have the given account
    UniValue ret(UniValue::VARR);
    for (const auto& item : pwallet->mapAddressBook) {
        const CBitcoinAddress& address = item.first;
        const std::string& strName = item.second.name;
        if (strName == strAccount)
            ret.push_back(address.ToString());
    }
    return ret;
}

static void SendMoney(CWallet * const pwallet, const CTxDestination &address, CAmount nValue, bool fSubtractFeeFromAmount, CWalletTx& wtxNew)
{
    CAmount curBalance = pwallet->GetBalance();

    // Check amount
    if (nValue <= 0)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid amount");

    if (nValue > curBalance)
        throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, "Insufficient funds");

    if (pwallet->GetBroadcastTransactions() && !g_connman) {
        throw JSONRPCError(RPC_CLIENT_P2P_DISABLED, "Error: Peer-to-peer functionality missing or disabled");
    }

    // Parse Firo address
    CScript scriptPubKey = GetScriptForDestination(address);

    // Create and send the transaction
    CReserveKey reservekey(pwallet);
    CAmount nFeeRequired;
    std::string strError;
    std::vector<CRecipient> vecSend;
    int nChangePosRet = -1;
    CRecipient recipient = {scriptPubKey, nValue, fSubtractFeeFromAmount};
    vecSend.push_back(recipient);
    if (!pwallet->CreateTransaction(vecSend, wtxNew, reservekey, nFeeRequired, nChangePosRet, strError)) {
        if (!fSubtractFeeFromAmount && nValue + nFeeRequired > curBalance)
            strError = strprintf("Error: This transaction requires a transaction fee of at least %s", FormatMoney(nFeeRequired));
        throw JSONRPCError(RPC_WALLET_ERROR, strError);
    }
    CValidationState state;
    if (!pwallet->CommitTransaction(wtxNew, reservekey, g_connman.get(), state)) {
        strError = strprintf("Error: The transaction was rejected! Reason given: %s", state.GetRejectReason());
        throw JSONRPCError(RPC_WALLET_ERROR, strError);
    }
}


static void ValidateFeeSubtractionAmount(CAmount nAmount, bool fSubtractFeeFromAmount, const std::string& strAddress)
{
    if (fSubtractFeeFromAmount) {
        // Estimate typical transaction size for a simple send (1 input, 2 outputs)
        // Typical sizes: 1 input ~150 bytes, 2 outputs ~68 bytes, overhead ~10 bytes
        unsigned int estimatedTxSize = 230; // Conservative estimate for simple transaction
        
        // Get estimated fee using wallet's fee calculation with default confirmation target
        CAmount estimatedFee = CWallet::GetMinimumFee(estimatedTxSize, 6, mempool); // 6 blocks = ~1 hour
        
        if (nAmount <= estimatedFee) {
            throw JSONRPCError(RPC_TYPE_ERROR, strprintf("Amount %s is too small when subtracting fee from address %s. Estimated fee is %s, so amount must be greater than the fee.", FormatMoney(nAmount), strAddress, FormatMoney(estimatedFee)));
        }
    }
}

static int RegisteredAssetPrecision(const Scalar& assetType)
{
    const auto type = spark::GetSpatsScalarAsUint64(assetType);
    if (!type)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid asset type");
    LOCK(cs_main);
    const auto entry = spark::CSparkState::GetState()->GetAssetState().Get(*type);
    if (!entry)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Asset is not registered");
    if (entry->precision > 8)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid asset precision");
    return entry->precision;
}

static std::string FormatAssetAmount(std::uint64_t amount, int precision);

/** Parse an asset amount in that asset's registered decimal precision. */
static CAmount AmountFromAssetValue(const UniValue& value, int precision)
{
    if (!value.isNum() && !value.isStr())
        throw JSONRPCError(RPC_TYPE_ERROR, "Amount is not a number or string");
    CAmount amount = 0;
    if (!spark::ParseAssetAmount(value.getValStr(), precision, amount) || amount <= 0)
        throw JSONRPCError(RPC_TYPE_ERROR, "Invalid asset amount");
    return amount;
}

UniValue consolidateaddress(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;

    if (request.fHelp || request.params.size() < 1 || request.params.size() > 2)
        throw std::runtime_error(
            "consolidateaddress \"address\" ( dryrun )\n"
            "\nPreview or submit one consolidation batch back to the same transparent address.\n"
            "Only confirmed, spendable, unlocked outputs at this exact address are used.\n"
            "Known masternode collateral outputs are excluded, even if unlocked.\n"
            "The fee is deducted from the returned amount. No other address subsidizes the batch.\n"
            "\nArguments:\n"
            "1. \"address\" (string, required) The transparent address to consolidate.\n"
            "2. dryrun      (boolean, optional, default=true) Preview without signing or spending.\n"
            "              Set false to submit one batch; an encrypted wallet must be unlocked.\n"
            "\nResult:\n"
            "{\n"
            "  \"address\": \"address\", (string) The input and return address\n"
            "  \"dryrun\": true,        (boolean) Whether this is a preview\n"
            "  \"eligible_outputs\": n, (numeric) Confirmed, spendable, unlocked outputs at this address\n"
            "  \"inputs\": n,           (numeric) Outputs combined in this batch\n"
            "  \"amount\": amount,      (numeric) Amount returned after the fee, in " + CURRENCY_UNIT + "\n"
            "  \"fee\": amount,         (numeric) Network fee, in " + CURRENCY_UNIT + "\n"
            "  \"size\": n,             (numeric) Estimated maximum signed size in bytes\n"
            "  \"size_limited\": false, (boolean) Whether transaction size or sigops require multiple batches\n"
            "  \"txid\": \"txid\",       (string) Submitted transaction ID (dryrun=false only)\n"
            "  \"remaining_outputs\": n (numeric) Eligible outputs left, excluding the unconfirmed return (dryrun=false only)\n"
            "}\n"
            "\nEach call plans against the current wallet. A preview does not reserve its inputs or fee.\n"
            "\nExamples:\n"
            + HelpExampleCli("consolidateaddress", "\"address\"")
            + HelpExampleCli("consolidateaddress", "\"address\" false")
            + HelpExampleRpc("consolidateaddress", "\"address\", true"));

    RPCTypeCheck(request.params, {UniValue::VSTR, UniValue::VBOOL});
    const CBitcoinAddress address(request.params[0].get_str());
    if (!address.IsValid())
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid transparent address");
    const bool dryrun = request.params.size() < 2 || request.params[1].get_bool();

    LOCK2(cs_main, pwallet->cs_wallet);
    if (!dryrun) {
        EnsureWalletIsUnlocked(pwallet);
        if (pwallet->GetBroadcastTransactions() && !g_connman)
            throw JSONRPCError(RPC_CLIENT_P2P_DISABLED, "Error: Peer-to-peer functionality missing or disabled");
    }
    const CTxDestination destination = address.Get();
    ConsolidationPlan plan;
    CWalletTx transaction;
    CReserveKey reserveKey(pwallet);
    CAmount fee = 0;
    std::string error;
    if (dryrun) {
        plan = pwallet->GetConsolidationPlan(destination);
        if (!plan.error.empty())
            throw JSONRPCError(RPC_WALLET_ERROR, plan.error);
    } else if (!pwallet->CreateConsolidationTransaction(destination, transaction, reserveKey, fee, error, &plan)) {
        throw JSONRPCError(RPC_WALLET_ERROR, error);
    }

    UniValue result(UniValue::VOBJ);
    result.push_back(Pair("address", address.ToString()));
    result.push_back(Pair("dryrun", dryrun));
    result.push_back(Pair("eligible_outputs", int64_t(plan.eligibleCount)));
    result.push_back(Pair("inputs", int64_t(plan.inputs.size())));
    result.push_back(Pair("size", int64_t(plan.signedBytes)));
    result.push_back(Pair("size_limited", plan.sizeLimited));
    if (dryrun) {
        result.push_back(Pair("amount", ValueFromAmount(plan.total - plan.fee)));
        result.push_back(Pair("fee", ValueFromAmount(plan.fee)));
        return result;
    }

    CValidationState state;
    if (!pwallet->CommitTransaction(transaction, reserveKey, g_connman.get(), state, true))
        throw JSONRPCError(RPC_WALLET_ERROR, "Transaction rejected: " + state.GetRejectReason());

    const auto groups = pwallet->GetConsolidationCoins(destination);
    const auto remaining = groups.find(destination);
    result.push_back(Pair("amount", ValueFromAmount(transaction.tx->vout[0].nValue)));
    result.push_back(Pair("fee", ValueFromAmount(fee)));
    result.push_back(Pair("txid", transaction.GetHash().GetHex()));
    result.push_back(Pair("remaining_outputs", int64_t(remaining == groups.end() ? 0 : remaining->second.size())));
    return result;
}

UniValue sendtoaddress(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || (request.params.size() < 1 || request.params.size() > 5))
        throw std::runtime_error(
            "sendtoaddress \"address\" amount ( \"comment\" \"comment-to\" subtractfeefromamount )\n"
            "or\n"
            "sendtoaddress '{\"address\":{\"amount\":value, \"subtractFee\":bool, \"memo\":string, \"comment\":string, \"comment_to\":string}, ...}'\n"
            "\nSend an amount to a given address. Supports transparent, Spark addresses and Spark names.\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nArguments (simple format):\n"
            "1. \"address\"  (string, required) The address to send to (transparent, Spark address, or Spark name).\n"
            "2. \"amount\"      (numeric or string, required) The amount in " + CURRENCY_UNIT + " to send. eg 0.1\n"
            "3. \"comment\"     (string, optional) A comment used to store what the transaction is for. \n"
            "                             This is not part of the transaction, just kept in your wallet.\n"
            "4. \"comment_to\"  (string, optional) A comment to store the name of the person or organization \n"
            "                             to which you're sending the transaction. This is not part of the \n"
            "                             transaction, just kept in your wallet.\n"
            "5. subtractfeefromamount  (boolean, optional, default=false) The fee will be deducted from the amount being sent.\n"
            "                             The recipient will receive less firo than you enter in the amount field.\n"
            "\nArguments (JSON format for multiple addresses):\n"
            "{\n"
            "  \"address\":{\n"
            "    \"amount\": numeric,        (required) The amount in " + CURRENCY_UNIT + " to send\n"
            "    \"subtractFee\": bool,      (optional) The fee will be deducted from the amount being sent (false as default)\n"
            "    \"memo\": string,           (optional, Spark only) A memo to include with Spark transactions\n"
            "    \"comment\": string,        (optional) A comment for this payment\n"
            "    \"comment_to\": string      (optional) A comment for the recipient\n"
            "  },\n"
            "  ...\n"
            "}\n"
            "\nResult:\n"
            "\"txid\" or [\"txid1\", \"txid2\", ...] (string or array) Transaction ID(s). Multiple transactions may be created \n"
            "                                    for different address types (transparent, Spark).\n"
            "\nExamples (Simple format):\n"
            + HelpExampleCli("sendtoaddress", "\"TH8UvVbGXZGVjbakCpRjYhJbqKqrJVNtBP\" 0.1")
            + HelpExampleCli("sendtoaddress", "\"TH8UvVbGXZGVjbakCpRjYhJbqKqrJVNtBP\" 0.1 \"donation\" \"seans outpost\"")
            + HelpExampleCli("sendtoaddress", "\"TH8UvVbGXZGVjbakCpRjYhJbqKqrJVNtBP\" 0.1 \"\" \"\" true")
            + HelpExampleCli("sendtoaddress", "\"sr1hk87wuh660mss6vnxjf0syt4p6r6ptew97de3dvz698tl7p5p3w7h4m4hcw74mxnqhtz70r7gyydcx6pmkfmnew9q4z0c0muga3sd83h786znjx74ccsjwm284aswppqf2jd0sssendlj\" 0.1")
            + HelpExampleCli("sendtoaddress", "\"@alice\" 0.1")
            + HelpExampleRpc("sendtoaddress", "\"TH8UvVbGXZGVjbakCpRjYhJbqKqrJVNtBP\", 0.1, \"donation\", \"seans outpost\"")
            + "\nExamples (JSON format for multiple addresses):\n"
            + HelpExampleCli("sendtoaddress", "'{\"TH8UvVbGXZGVjbakCpRjYhJbqKqrJVNtBP\":{\"amount\":0.01, \"subtractFee\": false}}'")
            + HelpExampleCli("sendtoaddress", "'{\"sr1hk87wuh660mss6vnxjf0syt4p6r6ptew97de3dvz698tl7p5p3w7h4m4hcw74mxnqhtz70r7gyydcx6pmkfmnew9q4z0c0muga3sd83h786znjx74ccsjwm284aswppqf2jd0sssendlj\":{\"amount\":0.01, \"memo\":\"test_memo\", \"subtractFee\": false}}'")
            + HelpExampleCli("sendtoaddress", "'{\"TH8UvVbGXZGVjbakCpRjYhJbqKqrJVNtBP\":{\"amount\":0.01, \"subtractFee\": false, \"comment\":\"rent\"}, \"sr1hk87...\":{\"amount\":0.02, \"memo\":\"secret\", \"subtractFee\": false}}'")
            + HelpExampleCli("sendtoaddress", "'{\"PM8TJTLJbPRGxSbc8EJi42Wrr6QbNSaSSVJ5Y3E4pbCYiTHUskHg13935Ubb7q8tx9GVbh2UuRnBc3WSyJHhUrw8KhprKnn9eDznYGieTzFcwQRya4GA\":{\"amount\":0.01, \"subtractFee\": false}}'")
            + HelpExampleRpc("sendtoaddress", "{\"TH8UvVbGXZGVjbakCpRjYhJbqKqrJVNtBP\":{\"amount\":0.01, \"subtractFee\": false}, \"sr1hk87...\":{\"amount\":0.01, \"memo\":\"test_memo\", \"subtractFee\": false}}")
        );

    EnsureWalletIsUnlocked(pwallet);
    LOCK2(cs_main, pwallet->cs_wallet);

    // Check if we're using the simple format (address, amount, ...) or the JSON format ({address:{amount:...},...})
    bool isSimpleFormat = (request.params.size() >= 2);
    
    // Handle simple format (backward compatibility)
    if (isSimpleFormat) {
        std::string strAddress = request.params[0].get_str();
        
        // Handle Spark names (starts with @)
        if (!strAddress.empty() && strAddress[0] == '@') {
            CSparkNameManager *sparkNameManager = CSparkNameManager::GetInstance();
            std::string sparkAddressStr;
            if (!sparkNameManager->GetSparkAddress(strAddress.substr(1), sparkAddressStr)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, std::string("Spark name not found: ") + strAddress);
            }
            strAddress = sparkAddressStr;
        }
        
        // Amount
        CAmount nAmount = AmountFromValue(request.params[1]);
        if (nAmount <= 0)
            throw JSONRPCError(RPC_TYPE_ERROR, "Invalid amount for send");
        
        // Wallet comments
        CWalletTx wtx;
        if (request.params.size() > 2 && !request.params[2].isNull() && !request.params[2].get_str().empty())
            wtx.mapValue["comment"] = request.params[2].get_str();
        if (request.params.size() > 3 && !request.params[3].isNull() && !request.params[3].get_str().empty())
            wtx.mapValue["to"]      = request.params[3].get_str();
            
        bool fSubtractFeeFromAmount = false;
        if (request.params.size() > 4)
            fSubtractFeeFromAmount = request.params[4].get_bool();
            
        // Validate that amount is reasonable when fee is being subtracted
        ValidateFeeSubtractionAmount(nAmount, fSubtractFeeFromAmount, strAddress);
            
        // 1. Handle Spark Address, check if Spark address
        try {
            const spark::Params* sparkParams = spark::Params::get_default();
            spark::Address sparkAddress(sparkParams);
            unsigned char coinNetwork = sparkAddress.decode(strAddress);
            unsigned char network = spark::GetNetworkType();
            
            if (coinNetwork != network) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, std::string("Invalid address, wrong network type: ") + strAddress);
            }
            
            // Ensure Spark is allowed
            EnsureSparkWalletIsAvailable();
            if (!spark::IsSparkAllowed()) {
                throw JSONRPCError(RPC_WALLET_ERROR, "Spark is not activated yet");
            }
            
            // Use transparent funds to send to Spark address
            try {
                // First check if Spark is allowed
                if (!spark::IsSparkAllowed()) {
                    throw JSONRPCError(RPC_WALLET_ERROR, "Spark is not activated yet");
                }
                
                // Check if we have enough transparent balance
                if (pwallet->GetBalance() < nAmount) {
                    throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, 
                        strprintf("Insufficient transparent funds, have %s, need at least %s", 
                                 FormatMoney(pwallet->GetBalance()), FormatMoney(nAmount)));
                }
                
                // Set up the mint data
                spark::MintedCoinData mintData;
                mintData.address = sparkAddress;
                mintData.memo = wtx.mapValue["comment"]; // Use comment as memo for Spark addresses
                mintData.v = nAmount;
                
                std::vector<spark::MintedCoinData> outputs;
                outputs.push_back(mintData);
                
                // Set up for transaction creation
                std::vector<std::pair<CWalletTx, CAmount>> wtxAndFee;
                std::list<CReserveKey> reservekeys;
                std::string strError;
                
                // Configure coin control to ensure transparent funds
                CCoinControl coinControl;
                coinControl.nCoinType = CoinType::ALL_COINS;  // Use all available coins
                
                // Debug logging to help diagnose the issue
                LogPrintf("Attempting to create Spark mint transaction to %s for amount %s\n", 
                          sparkAddress.encode(spark::GetNetworkType()), FormatMoney(nAmount));

                strError = pwallet->MintAndStoreSpark(outputs,
                                                      wtxAndFee,
                                                      fSubtractFeeFromAmount,
                                                      false, // fSplit
                                                      false, // autoMintAll
                                                      false, // fAskFee
                                                      &coinControl);
                if (!strError.empty()) {
                    LogPrintf("Failed to create Spark mint transaction: %s\n", strError);
                    throw JSONRPCError(RPC_WALLET_ERROR, 
                        std::string("Failed to create transaction: ") + strError);
                }
                
                if (wtxAndFee.empty()) {
                    LogPrintf("No transactions returned from CreateSparkMintTransactions\n");
                    throw JSONRPCError(RPC_WALLET_ERROR, 
                        "Transaction creation failed: No transactions returned");
                }
                
                // Commit the transaction
                CValidationState state;
                CReserveKey reservekey(pwallet);
                CWalletTx& wtx = wtxAndFee[0].first;
                
                LogPrintf("Committing Spark mint transaction with %zu inputs and %zu outputs\n", 
                          wtx.tx->vin.size(), wtx.tx->vout.size());
                
                if (!pwallet->CommitTransaction(wtx, reservekey, g_connman.get(), state)) {
                    LogPrintf("Failed to commit transaction: %s\n", state.GetRejectReason());
                    throw JSONRPCError(RPC_WALLET_ERROR, 
                        std::string("Error committing transaction: ") + state.GetRejectReason());
                }
                
                return wtx.GetHash().GetHex();
            } catch (const WalletLocked&) {
                LogPrintf("Exception when sending to Spark address (simple format): wallet is locked\n");
                throw JSONRPCError(RPC_WALLET_UNLOCK_NEEDED, "Failed to send to Spark address: wallet is locked");
            } catch (const std::exception &e) {
                LogPrintf("Exception when sending to Spark address (simple format): %s\n", e.what());
                throw JSONRPCError(RPC_WALLET_ERROR, 
                    std::string("Failed to send to Spark address: ") + e.what());
            }
        } catch (const std::exception &e) {
        }
        
        // 2. Handle Transparent Address
        CBitcoinAddress address(strAddress);
        if (!address.IsValid())
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid Firo address");
            
        SendMoney(pwallet, address.Get(), nAmount, fSubtractFeeFromAmount, wtx);
        
        return wtx.GetHash().GetHex();
    }
    // Handle JSON format (with support for multiple addresses)
    else {
        UniValue sendTo;
        if (request.params[0].isStr()) {
            // Parse JSON string parameter 
            if (!sendTo.read(request.params[0].get_str())) {
                throw JSONRPCError(RPC_PARSE_ERROR, "Invalid JSON string");
            }
            if (!sendTo.isObject()) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "JSON parameter must be an object");
            }
        } else {
            // Direct object parameter
            sendTo = request.params[0].get_obj();
        }
        
        std::vector<std::string> keys = sendTo.getKeys();
        if (keys.empty()) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "At least one address must be provided");
        }

        // Categorize addresses by type
        std::vector<CRecipient> transparentRecipients;
        std::vector<std::pair<spark::OutputCoinData, bool>> sparkRecipients;
        const spark::Params* sparkParams = spark::Params::get_default();
        unsigned char network = spark::GetNetworkType();
        std::set<CBitcoinAddress> setTransparentAddresses;
        CAmount totalTransparentAmount = 0;
        CAmount totalSparkAmount = 0;

        // Collect comments for wallet metadata
        std::string firstComment = "";
        std::string firstCommentTo = "";
        std::vector<std::string> transparentComments;
        std::vector<std::string> transparentCommentsTo;

        // ====== Process Addresses ======
        // Process each address and categorize by type and create recipient entries
        for (const std::string& strAddress : keys) {
            UniValue addressValue = sendTo[strAddress];
            
            if (!addressValue.isObject()) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, std::string("Parameters for address must be an object: ") + strAddress);
            }
            
            UniValue params = addressValue.get_obj();
            
            // Extract common parameters
            CAmount nAmount = 0;
            if (params.exists("amount")) {
                nAmount = AmountFromValue(params["amount"]);
            } else {
                throw JSONRPCError(RPC_INVALID_PARAMETER, std::string("Invalid parameters, no amount: ") + strAddress);
            }
            
            if (nAmount <= 0)
                throw JSONRPCError(RPC_TYPE_ERROR, "Invalid amount for send, pass positive value");

            bool subtractFee = false;  // default value
            if (params.exists("subtractFee")) {
                subtractFee = params["subtractFee"].get_bool();
            }

            // Validate that amount is reasonable when fee is being subtracted
            ValidateFeeSubtractionAmount(nAmount, subtractFee, strAddress);

            std::string memo = "";
            if (params.exists("memo")) {
                memo = params["memo"].get_str();
            }

            // Handle comments for wallet metadata
            std::string comment = "";
            if (params.exists("comment")) {
                comment = params["comment"].get_str();
                if (firstComment.empty()) {
                    firstComment = comment;
                }
            }
            
            std::string comment_to = "";
            if (params.exists("comment_to")) {
                comment_to = params["comment_to"].get_str();
                if (firstCommentTo.empty()) {
                    firstCommentTo = comment_to;
                }
            }

            std::string resolvedAddress = strAddress;
            
            // 1. Handle Spark names (starts with @)
            if (!strAddress.empty() && strAddress[0] == '@') {
                CSparkNameManager *sparkNameManager = CSparkNameManager::GetInstance();
                std::string sparkAddressStr;
                if (!sparkNameManager->GetSparkAddress(strAddress.substr(1), sparkAddressStr)) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, std::string("Spark name not found: ") + strAddress);
                }
                resolvedAddress = sparkAddressStr;
            }

            // 2. Handle Spark Address, check if Spark address
            try {
                spark::Address sparkAddress(sparkParams);
                unsigned char coinNetwork = sparkAddress.decode(resolvedAddress);
                if (coinNetwork != network) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, std::string("Invalid address, wrong network type: ") + strAddress);
                }
                
                // Add to Spark recipients
                spark::OutputCoinData data;
                data.address = sparkAddress;
                // Use memo if provided, otherwise use comment as memo for Spark addresses
                data.memo = memo.empty() ? comment : memo;
                data.v = nAmount;
                sparkRecipients.push_back(std::make_pair(data, subtractFee));
                totalSparkAmount += nAmount;
                continue;
            } catch (const std::exception &) {
            }

            // 4. Handle Transparent Address, check if transparent address
            CBitcoinAddress address(resolvedAddress);
            if (!address.IsValid()) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, std::string("Invalid address: ") + strAddress);
            }
            
            if (setTransparentAddresses.count(address)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, std::string("Invalid parameter, duplicated address: ") + strAddress);
            }
            setTransparentAddresses.insert(address);
            
            if (!comment.empty()) {
                transparentComments.push_back(comment);
            }
            if (!comment_to.empty()) {
                transparentCommentsTo.push_back(comment_to);
            }
            
            CScript scriptPubKey = GetScriptForDestination(address.Get());
            CRecipient recipient = {scriptPubKey, nAmount, subtractFee, {}, {}};
            transparentRecipients.push_back(recipient);
            totalTransparentAmount += nAmount;
        }
        // ============================================

        // ====== Balance Checking ======
        // Transparent checking
        if (!transparentRecipients.empty()) {
            CAmount transparentBalance = pwallet->GetBalance();
            CAmount totalTransparentNeeded = totalTransparentAmount;
            if (transparentBalance < totalTransparentNeeded) {
                throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, "Insufficient transparent funds");
            }
        }
        // Spark checking
        if (!sparkRecipients.empty()) {
            EnsureSparkWalletIsAvailable();
            CAmount sparkBalance = pwallet->sparkWallet->getAvailableBalance();
            if (sparkBalance < totalSparkAmount) {
                throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, "Insufficient Spark funds");
            }
        }
        // ============================================

        // Transactions ids that we return at the end
        std::vector<std::string> txids;

        // ====== Handle Transactions ======
        // Handle Spark transactions
        if (!sparkRecipients.empty()) {
            EnsureSparkWalletIsAvailable();
            if (!spark::IsSparkAllowed()) {
                throw JSONRPCError(RPC_WALLET_ERROR, "Spark is not activated yet");
            }
            
            // Configure coin control to ensure transparent funds
            CCoinControl coinControl;
            coinControl.nCoinType = CoinType::ALL_COINS;  // Use all available coins
            
            try {
                // Check if we have enough transparent balance
                CAmount totalNeeded = 0;
                for (const auto& recipientPair : sparkRecipients) {
                    totalNeeded += recipientPair.first.v;
                }
                
                if (pwallet->GetBalance() < totalNeeded) {
                    throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, 
                        strprintf("Insufficient transparent funds, have %s, need at least %s", 
                                 FormatMoney(pwallet->GetBalance()), FormatMoney(totalNeeded)));
                }
                
                // Convert from spark::OutputCoinData to spark::MintedCoinData for minting
                std::vector<spark::MintedCoinData> outputs;
                std::vector<bool> subtractFeeFromOutputs;
                
                for (const auto& recipientPair : sparkRecipients) {
                    const auto& recipientData = recipientPair.first;
                    
                    spark::MintedCoinData mintData;
                    mintData.address = recipientData.address;
                    mintData.memo = recipientData.memo;
                    mintData.v = recipientData.v;
                    
                    outputs.push_back(mintData);
                    subtractFeeFromOutputs.push_back(recipientPair.second);
                }
                // Subtract the fee from the amount
                // Handle per-output fee subtraction for Spark addresses
                bool hasAnySubtractFee = false;
                for (bool shouldSubtract : subtractFeeFromOutputs) {
                    if (shouldSubtract) {
                        hasAnySubtractFee = true;
                        break;
                    }
                }
                
                if (hasAnySubtractFee) {
                    // Estimate the fee first with a dummy transaction
                    std::vector<std::pair<CWalletTx, CAmount>> dummyWtxAndFee;
                    CAmount estimatedTotalFee = 0;
                    std::list<CReserveKey> dummyReserveKeys;
                    int dummyChangePosRet = -1;
                    std::string dummyStrError;
                    
                    // Create a temporary copy of outputs for fee estimation
                    std::vector<spark::MintedCoinData> tempOutputs = outputs;
                    
                    bool estimateSuccess = pwallet->CreateSparkMintTransactions(
                        tempOutputs,
                        dummyWtxAndFee,
                        estimatedTotalFee,
                        dummyReserveKeys,
                        dummyChangePosRet,
                        false,
                        dummyStrError, 
                        false,
                        &coinControl,
                        false
                    );
                    
                    if (estimateSuccess && !dummyWtxAndFee.empty()) {
                        std::vector<size_t> subtractFeeIndices;
                        // Calculate fee per output that needs fee subtraction
                        for (size_t i = 0; i < subtractFeeFromOutputs.size(); i++) {
                            if (subtractFeeFromOutputs[i]) {
                                subtractFeeIndices.push_back(i);
                            }
                        }
                        
                        if (!subtractFeeIndices.empty()) {
                            CAmount totalEstimatedFee = dummyWtxAndFee[0].second;
                            CAmount feePerOutput = totalEstimatedFee / static_cast<CAmount>(subtractFeeIndices.size());
                            CAmount remainingFee = totalEstimatedFee % static_cast<CAmount>(subtractFeeIndices.size());
                            
                            // Subtract fee from the specified outputs
                            for (size_t i = 0; i < subtractFeeIndices.size(); i++) {
                                size_t idx = subtractFeeIndices[i];
                                CAmount feeToSubtract = feePerOutput;
                                if (static_cast<CAmount>(i) < remainingFee) {
                                    feeToSubtract += 1; // Distribute remainder
                                }
                                
                                if (static_cast<CAmount>(outputs[idx].v) > feeToSubtract) {
                                    outputs[idx].v -= static_cast<uint64_t>(feeToSubtract);
                                } else {
                                    throw JSONRPCError(RPC_WALLET_ERROR, 
                                        strprintf("Amount too small to subtract fee from output %zu", idx));
                                }
                            }
                        }
                    }
                }
                
                // Create a mint transaction using transparent funds
                std::vector<std::pair<CWalletTx, CAmount>> wtxAndFee;
                std::list<CReserveKey> reservekeys;
                std::string strError;

                // Debug logging
                LogPrintf("Attempting to create Spark mint transaction for %zu recipients\n", outputs.size());
                for (size_t i = 0; i < outputs.size(); i++) {
                    LogPrintf("  Recipient %zu: %s for amount %s\n", 
                              i, outputs[i].address.encode(spark::GetNetworkType()), FormatMoney(outputs[i].v));
                }
                
                strError = pwallet->MintAndStoreSpark(
                    outputs,
                    wtxAndFee,
                    false, // fSubtractFeeFromAmount - already handled per output
                    false, // fSplit
                    false, // autoMintAll
                    false, // fAskFee
                    &coinControl);
                
                if (!strError.empty()) {
                    LogPrintf("Failed to create Spark mint transaction: %s\n", strError);
                    throw JSONRPCError(RPC_WALLET_ERROR, 
                        std::string("Failed to create transaction: ") + strError);
                }
                
                if (wtxAndFee.empty()) {
                    LogPrintf("No transactions returned from CreateSparkMintTransactions\n");
                    throw JSONRPCError(RPC_WALLET_ERROR, 
                        "Transaction creation failed: No transactions returned");
                }
                
                // Commit the transactions
                for (auto& pair : wtxAndFee) {
                    CWalletTx& wtx = pair.first;
                    CAmount fee = pair.second;
                    
                    CValidationState state;
                    CReserveKey reservekey(pwallet);
                    
                    LogPrintf("Committing Spark mint transaction with %zu inputs and %zu outputs, fee=%s\n", 
                              wtx.tx->vin.size(), wtx.tx->vout.size(), FormatMoney(fee));
                    
                    if (!pwallet->CommitTransaction(wtx, reservekey, g_connman.get(), state)) {
                        LogPrintf("Failed to commit transaction: %s\n", state.GetRejectReason());
                        throw JSONRPCError(RPC_WALLET_ERROR, 
                            std::string("Error committing transaction: ") + state.GetRejectReason());
                    }
                    
                    txids.push_back(wtx.GetHash().GetHex());
                }
            } catch (const WalletLocked&) {
                LogPrintf("Exception when sending to Spark address (JSON format): wallet is locked\n");
                throw JSONRPCError(RPC_WALLET_UNLOCK_NEEDED, "Failed to send to Spark address: wallet is locked");
            } catch (const std::exception &e) {
                LogPrintf("Exception when sending to Spark address (JSON format): %s\n", e.what());
                throw JSONRPCError(RPC_WALLET_ERROR, 
                    std::string("Failed to send to Spark address: ") + e.what());
            }
        }

        // Handle transparent transactions
        if (!transparentRecipients.empty()) {
            if (pwallet->GetBroadcastTransactions() && !g_connman) {
                throw JSONRPCError(RPC_CLIENT_P2P_DISABLED, "Error: Peer-to-peer functionality missing or disabled");
            }
            
            CWalletTx wtx;
            
            // Add transaction comments collected during address processing
            // Concatenate unique transparent comments (avoid duplicates)
            if (!transparentComments.empty()) {
                std::set<std::string> uniqueComments;
                for (const std::string& comment : transparentComments) {
                    if (!comment.empty()) {
                        uniqueComments.insert(comment);
                    }
                }
                
                if (!uniqueComments.empty()) {
                    std::string combinedComment = "";
                    bool first = true;
                    for (const std::string& comment : uniqueComments) {
                        if (!first) combinedComment += "; ";
                        combinedComment += comment;
                        first = false;
                    }
                    wtx.mapValue["comment"] = combinedComment;
                }
            } else if (!firstComment.empty()) {
                wtx.mapValue["comment"] = firstComment;
            }
            
            if (!transparentCommentsTo.empty()) {
                std::set<std::string> uniqueCommentsTo;
                for (const std::string& commentTo : transparentCommentsTo) {
                    if (!commentTo.empty()) {
                        uniqueCommentsTo.insert(commentTo);
                    }
                }
                
                if (!uniqueCommentsTo.empty()) {
                    std::string combinedCommentTo = "";
                    bool first = true;
                    for (const std::string& commentTo : uniqueCommentsTo) {
                        if (!first) combinedCommentTo += "; ";
                        combinedCommentTo += commentTo;
                        first = false;
                    }
                    wtx.mapValue["to"] = combinedCommentTo;
                }
            } else if (!firstCommentTo.empty()) {
                wtx.mapValue["to"] = firstCommentTo;
            }
            
            CReserveKey keyChange(pwallet);
            CAmount nFeeRequired = 0;
            int nChangePosRet = -1;
            std::string strFailReason;
            
            bool fCreated = pwallet->CreateTransaction(transparentRecipients, wtx, keyChange, nFeeRequired, nChangePosRet, strFailReason);
            if (!fCreated)
                throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, strFailReason);
            
            CValidationState state;
            if (!pwallet->CommitTransaction(wtx, keyChange, g_connman.get(), state)) {
                strFailReason = strprintf("Transaction commit failed:: %s", state.GetRejectReason());
                throw JSONRPCError(RPC_WALLET_ERROR, strFailReason);
            }
            
            txids.push_back(wtx.GetHash().GetHex());
        }
        // ============================================

        // Return transactions ids
        // Note: Transactions on the same type will be one transaction
        //  to prevent multiple small transactions + small fees
        if (txids.size() == 1) {
            return UniValue(txids[0]);
        } else {
            UniValue result(UniValue::VARR);
            for (const std::string& txid : txids) {
                result.push_back(txid);
            }
            return result;
        }
    }
}

UniValue sendtransparent(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || (request.params.size() < 1 || request.params.size() > 5))
        throw std::runtime_error(
            "sendtransparent \"address\" amount ( \"comment\" \"comment-to\" subtractfeefromamount )\n"
            "or\n"
            "sendtransparent '{\"address\":{\"amount\":value, \"subtractFee\":bool, \"memo\":string, \"comment\":string, \"comment_to\":string}, ...}'\n"
            "\nSend an amount to a given address. Supports transparent, Spark addresses and Spark names.\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nArguments (simple format):\n"
            "1. \"address\"  (string, required) The address to send to (transparent, Spark address, or Spark name).\n"
            "2. \"amount\"      (numeric or string, required) The amount in " + CURRENCY_UNIT + " to send. eg 0.1\n"
            "3. \"comment\"     (string, optional) A comment used to store what the transaction is for. \n"
            "                             This is not part of the transaction, just kept in your wallet.\n"
            "4. \"comment_to\"  (string, optional) A comment to store the name of the person or organization \n"
            "                             to which you're sending the transaction. This is not part of the \n"
            "                             transaction, just kept in your wallet.\n"
            "5. subtractfeefromamount  (boolean, optional, default=false) The fee will be deducted from the amount being sent.\n"
            "                             The recipient will receive less firo than you enter in the amount field.\n"
            "\nArguments (JSON format for multiple addresses):\n"
            "{\n"
            "  \"address\":{\n"
            "    \"amount\": numeric,        (required) The amount in " + CURRENCY_UNIT + " to send\n"
            "    \"subtractFee\": bool,      (optional) The fee will be deducted from the amount being sent (false as default)\n"
            "    \"memo\": string,           (optional, Spark only) A memo to include with Spark transactions\n"
            "    \"comment\": string,        (optional) A comment for this payment\n"
            "    \"comment_to\": string      (optional) A comment for the recipient\n"
            "  },\n"
            "  ...\n"
            "}\n"
            "\nResult:\n"
            "\"txid\" or [\"txid1\", \"txid2\", ...] (string or array) Transaction ID(s). Multiple transactions may be created \n"
            "                                    for different address types (transparent, Spark).\n"
            "\nExamples (Simple format):\n"
            + HelpExampleCli("sendtransparent", "\"TH8UvVbGXZGVjbakCpRjYhJbqKqrJVNtBP\" 0.1")
            + HelpExampleCli("sendtransparent", "\"TH8UvVbGXZGVjbakCpRjYhJbqKqrJVNtBP\" 0.1 \"donation\" \"seans outpost\"")
            + HelpExampleCli("sendtransparent", "\"TH8UvVbGXZGVjbakCpRjYhJbqKqrJVNtBP\" 0.1 \"\" \"\" true")
            + HelpExampleCli("sendtransparent", "\"sr1hk87wuh660mss6vnxjf0syt4p6r6ptew97de3dvz698tl7p5p3w7h4m4hcw74mxnqhtz70r7gyydcx6pmkfmnew9q4z0c0muga3sd83h786znjx74ccsjwm284aswppqf2jd0sssendlj\" 0.1")
            + HelpExampleCli("sendtransparent", "\"@alice\" 0.1")
            + HelpExampleRpc("sendtransparent", "\"TH8UvVbGXZGVjbakCpRjYhJbqKqrJVNtBP\", 0.1, \"donation\", \"seans outpost\"")
            + "\nExamples (JSON format for multiple addresses):\n"
            + HelpExampleCli("sendtransparent", "'{\"TH8UvVbGXZGVjbakCpRjYhJbqKqrJVNtBP\":{\"amount\":0.01, \"subtractFee\": false}}'")
            + HelpExampleCli("sendtransparent", "'{\"sr1hk87wuh660mss6vnxjf0syt4p6r6ptew97de3dvz698tl7p5p3w7h4m4hcw74mxnqhtz70r7gyydcx6pmkfmnew9q4z0c0muga3sd83h786znjx74ccsjwm284aswppqf2jd0sssendlj\":{\"amount\":0.01, \"memo\":\"test_memo\", \"subtractFee\": false}}'")
            + HelpExampleCli("sendtransparent", "'{\"TH8UvVbGXZGVjbakCpRjYhJbqKqrJVNtBP\":{\"amount\":0.01, \"subtractFee\": false, \"comment\":\"rent\"}, \"sr1hk87...\":{\"amount\":0.02, \"memo\":\"secret\", \"subtractFee\": false}}'")
            + HelpExampleCli("sendtransparent", "'{\"PM8TJTLJbPRGxSbc8EJi42Wrr6QbNSaSSVJ5Y3E4pbCYiTHUskHg13935Ubb7q8tx9GVbh2UuRnBc3WSyJHhUrw8KhprKnn9eDznYGieTzFcwQRya4GA\":{\"amount\":0.01, \"subtractFee\": false}}'")
            + HelpExampleRpc("sendtransparent", "{\"TH8UvVbGXZGVjbakCpRjYhJbqKqrJVNtBP\":{\"amount\":0.01, \"subtractFee\": false}, \"sr1hk87...\":{\"amount\":0.01, \"memo\":\"test_memo\", \"subtractFee\": false}}")
        );

    // Create a new request and call sendtoaddress
    JSONRPCRequest newRequest;
    newRequest.authUser = request.authUser;
    newRequest.strMethod = "sendtoaddress";
    newRequest.params = request.params;
    newRequest.fHelp = request.fHelp;
    newRequest.URI = request.URI;
    return sendtoaddress(newRequest);
}

UniValue listaddressgroupings(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp)
        throw std::runtime_error(
            "listaddressgroupings\n"
            "\nLists groups of addresses which have had their common ownership\n"
            "made public by common use as inputs or as the resulting change\n"
            "in past transactions\n"
            "\nResult:\n"
            "[\n"
            "  [\n"
            "    [\n"
            "      \"firoaddress\",     (string) The Firo address\n"
            "      amount,                 (numeric) The amount in " + CURRENCY_UNIT + "\n"
            "      \"account\"             (string, optional) DEPRECATED. The account\n"
            "    ]\n"
            "    ,...\n"
            "  ]\n"
            "  ,...\n"
            "]\n"
            "\nExamples:\n"
            + HelpExampleCli("listaddressgroupings", "")
            + HelpExampleRpc("listaddressgroupings", "")
        );

    LOCK2(cs_main, pwallet->cs_wallet);

    UniValue jsonGroupings(UniValue::VARR);
    std::map<CTxDestination, CAmount> balances = pwallet->GetAddressBalances();
    for (std::set<CTxDestination> grouping : pwallet->GetAddressGroupings()) {
        UniValue jsonGrouping(UniValue::VARR);
        BOOST_FOREACH(CTxDestination address, grouping)
        {
            UniValue addressInfo(UniValue::VARR);
            addressInfo.push_back(CBitcoinAddress(address).ToString());
            addressInfo.push_back(ValueFromAmount(balances[address]));
            {
                if (pwallet->mapAddressBook.find(CBitcoinAddress(address).Get()) != pwallet->mapAddressBook.end()) {
                    addressInfo.push_back(pwallet->mapAddressBook.find(CBitcoinAddress(address).Get())->second.name);
                }
            }
            jsonGrouping.push_back(addressInfo);
        }
        jsonGroupings.push_back(jsonGrouping);
    }
    return jsonGroupings;
}

UniValue listaddressbalances(const JSONRPCRequest& request)
{
    CWallet* const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;

    if (request.fHelp || request.params.size() > 1)
        throw std::runtime_error(
            "listaddressbalances ( minamount )\n"
            "\nLists addresses of this wallet and their balances\n"
            "\nArguments:\n"
            "1. minamount               (numeric, optional, default=0) Minimum balance in " + CURRENCY_UNIT + " an address should have to be shown in the list\n"
            "\nResult:\n"
            "{\n"
            "  \"address\": amount,       (string) The dash address and the amount in " + CURRENCY_UNIT + "\n"
            "  ,...\n"
            "}\n"
            "\nExamples:\n"
            + HelpExampleCli("listaddressbalances", "")
            + HelpExampleCli("listaddressbalances", "10")
            + HelpExampleRpc("listaddressbalances", "")
            + HelpExampleRpc("listaddressbalances", "10")
        );

    LOCK2(cs_main, pwallet->cs_wallet);

    CAmount nMinAmount = 0;
    if (request.params.size() > 0)
        nMinAmount = AmountFromValue(request.params[0]);

    if (nMinAmount < 0)
        throw JSONRPCError(RPC_TYPE_ERROR, "Invalid amount");

    UniValue jsonBalances(UniValue::VOBJ);
    std::map<CTxDestination, CAmount> balances = pwallet->GetAddressBalances();
    for (auto& balance : balances)
        if (balance.second >= nMinAmount)
            jsonBalances.push_back(Pair(CBitcoinAddress(balance.first).ToString(), ValueFromAmount(balance.second)));

    return jsonBalances;
}

UniValue signmessage(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() != 2)
        throw std::runtime_error(
            "signmessage \"firoaddress\" \"message\"\n"
            "\nSign a message with the private key of an address"
            + HelpRequiringPassphrase(pwallet) + "\n"
            "\nArguments:\n"
            "1. \"firoaddress\"  (string, required) The Firo address to use for the private key.\n"
            "2. \"message\"         (string, required) The message to create a signature of.\n"
            "\nResult:\n"
            "\"signature\"          (string) The signature of the message encoded in base 64\n"
            "\nExamples:\n"
            "\nUnlock the wallet for 30 seconds\n"
            + HelpExampleCli("walletpassphrase", "\"mypassphrase\" 30") +
            "\nCreate the signature\n"
            + HelpExampleCli("signmessage", "\"1D1ZrZNe3JUo7ZycKEYQQiQAWd9y54F4XX\" \"my message\"") +
            "\nVerify the signature\n"
            + HelpExampleCli("verifymessage", "\"1D1ZrZNe3JUo7ZycKEYQQiQAWd9y54F4XX\" \"signature\" \"my message\"") +
            "\nAs json rpc\n"
            + HelpExampleRpc("signmessage", "\"1D1ZrZNe3JUo7ZycKEYQQiQAWd9y54F4XX\", \"my message\"")
        );

    LOCK2(cs_main, pwallet->cs_wallet);

    EnsureWalletIsUnlocked(pwallet);

    std::string strAddress = request.params[0].get_str();
    std::string strMessage = request.params[1].get_str();

    CBitcoinAddress addr(strAddress);
    if (!addr.IsValid())
        throw JSONRPCError(RPC_TYPE_ERROR, "Invalid address");

    CKeyID keyID;
    if (!addr.GetKeyID(keyID))
        throw JSONRPCError(RPC_TYPE_ERROR, "Address does not refer to key");

    CKey key;
    if (!pwallet->GetKey(keyID, key)) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Private key not available");
    }

    CHashWriter ss(SER_GETHASH, 0);
    ss << strMessageMagic;
    ss << strMessage;

    std::vector<unsigned char> vchSig;
    if (!key.SignCompact(ss.GetHash(), vchSig))
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Sign failed");

    return EncodeBase64(&vchSig[0], vchSig.size());
}


UniValue signmessagewithsparkaddress(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() != 2)
        throw std::runtime_error(
            "signmessagewithsparkaddress \"sparkaddress\" \"message\"\n"
            "\nSign a message with a Spark address using an ownership proof committed to the message hash."
            + HelpRequiringPassphrase(pwallet) + "\n"
            "\nArguments:\n"
            "1. \"sparkaddress\"   (string, required) The Spark address whose key will be used to sign.\n"
            "2. \"message\"        (string, required) The message to create a signature of.\n"
            "\nResult:\n"
            "\"signature\"         (string) The ownership proof signature as a hex string\n"
            "\nExamples:\n"
            "\nUnlock the wallet for 30 seconds\n"
            + HelpExampleCli("walletpassphrase", "\"mypassphrase\" 30") +
            "\nCreate the signature\n"
            + HelpExampleCli("signmessagewithsparkaddress", "\"sr1...\" \"my message\"") +
            "\nVerify the signature\n"
            + HelpExampleCli("verifymessagewithsparkaddress", "\"sr1...\" \"signature\" \"my message\"") +
            "\nAs json rpc\n"
            + HelpExampleRpc("signmessagewithsparkaddress", "\"sr1...\", \"my message\"")
        );

    LOCK2(cs_main, pwallet->cs_wallet);

    EnsureWalletIsUnlocked(pwallet);
    EnsureSparkWalletIsAvailable();

    std::string strAddress = request.params[0].get_str();
    std::string strMessage = request.params[1].get_str();

    const spark::Params* params = spark::Params::get_default();
    spark::Address address(params);
    unsigned char coinNetwork;
    try {
        coinNetwork = address.decode(strAddress);
    } catch (const std::exception&) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid Spark address");
    }
    if (coinNetwork != spark::GetNetworkType())
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Spark address is for a different network");

    try {
        return pwallet->sparkWallet->SignMessage(address, strMessage);
    } catch (const WalletLocked&) {
        throw JSONRPCError(RPC_WALLET_UNLOCK_NEEDED, "Unable to generate spend key, wallet may be locked");
    } catch (const std::exception& e) {
        throw JSONRPCError(RPC_WALLET_ERROR, e.what());
    }
}

UniValue getreceivedbyaddress(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() < 1 || request.params.size() > 3)
        throw std::runtime_error(
            "getreceivedbyaddress \"firoaddress\" ( minconf addlocked )\n"
            "\nReturns the total amount received by the given firoaddress in transactions with at least minconf confirmations.\n"
            "\nArguments:\n"
            "1. \"firoaddress\"  (string, required) The Firo address for transactions.\n"
            "2. minconf             (numeric, optional, default=1) Only include transactions confirmed at least this many times.\n"
            "3. addlocked           (bool, optional, default=false) Whether to include transactions locked via InstantSend.\n"
            "\nResult:\n"
            "amount   (numeric) The total amount in " + CURRENCY_UNIT + " received at this address.\n"
            "\nExamples:\n"
            "\nThe amount from transactions with at least 1 confirmation\n"
            + HelpExampleCli("getreceivedbyaddress", "\"1D1ZrZNe3JUo7ZycKEYQQiQAWd9y54F4XX\"") +
            "\nThe amount including unconfirmed transactions, zero confirmations\n"
            + HelpExampleCli("getreceivedbyaddress", "\"1D1ZrZNe3JUo7ZycKEYQQiQAWd9y54F4XX\" 0") +
            "\nThe amount with at least 2 confirmation, very safe\n"
            + HelpExampleCli("getreceivedbyaddress", "\"1D1ZrZNe3JUo7ZycKEYQQiQAWd9y54F4XX\" 2") +
            "\nAs a json rpc call\n"
            + HelpExampleRpc("getreceivedbyaddress", "\"1D1ZrZNe3JUo7ZycKEYQQiQAWd9y54F4XX\", 2")
       );

    LOCK2(cs_main, pwallet->cs_wallet);

    // Firo address
    CBitcoinAddress address = CBitcoinAddress(request.params[0].get_str());
    if (!address.IsValid())
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid Firo address");
    CScript scriptPubKey = GetScriptForDestination(address.Get());
    if (!IsMine(*pwallet, scriptPubKey)) {
        return ValueFromAmount(0);
    }

    // Minimum confirmations
    int nMinDepth = 1;
    if (request.params.size() > 1)
        nMinDepth = request.params[1].get_int();
    bool fAddLocked = (request.params.size() > 2 && request.params[2].get_bool());

    // Tally
    CAmount nAmount = 0;
    for (const std::pair<const uint256, CWalletTx>& pairWtx : pwallet->mapWallet) {
        const CWalletTx& wtx = pairWtx.second;
        if (wtx.IsCoinBase() || !CheckFinalTx(*wtx.tx))
            continue;

        BOOST_FOREACH(const CTxOut& txout, wtx.tx->vout)
            if (txout.scriptPubKey == scriptPubKey)
                if ((wtx.GetDepthInMainChain() >= nMinDepth) || (fAddLocked && wtx.IsLockedByLLMQInstantSend()))
                    nAmount += txout.nValue;
    }

    return  ValueFromAmount(nAmount);
}


UniValue getreceivedbyaccount(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() < 1 || request.params.size() > 3)
        throw std::runtime_error(
            "getreceivedbyaccount \"account\" ( minconf addlocked )\n"
            "\nDEPRECATED. Returns the total amount received by addresses with <account> in transactions with at least [minconf] confirmations.\n"
            "\nArguments:\n"
            "1. \"account\"      (string, required) The selected account, may be the default account using \"\".\n"
            "2. minconf          (numeric, optional, default=1) Only include transactions confirmed at least this many times.\n"
            "3. addlocked      (bool, optional, default=false) Whether to include transactions locked via InstantSend.\n"
            "\nResult:\n"
            "amount              (numeric) The total amount in " + CURRENCY_UNIT + " received for this account.\n"
            "\nExamples:\n"
            "\nAmount received by the default account with at least 1 confirmation\n"
            + HelpExampleCli("getreceivedbyaccount", "\"\"") +
            "\nAmount received at the tabby account including unconfirmed amounts with zero confirmations\n"
            + HelpExampleCli("getreceivedbyaccount", "\"tabby\" 0") +
            "\nThe amount with at least 2 confirmation, very safe\n"
            + HelpExampleCli("getreceivedbyaccount", "\"tabby\" 2") +
            "\nAs a json rpc call\n"
            + HelpExampleRpc("getreceivedbyaccount", "\"tabby\", 2")
        );

    LOCK2(cs_main, pwallet->cs_wallet);

    // Minimum confirmations
    int nMinDepth = 1;
    if (request.params.size() > 1)
        nMinDepth = request.params[1].get_int();
    bool fAddLocked = (request.params.size() > 2 && request.params[2].get_bool());

    // Get the set of pub keys assigned to account
    std::string strAccount = AccountFromValue(request.params[0]);
    std::set<CTxDestination> setAddress = pwallet->GetAccountAddresses(strAccount);

    // Tally
    CAmount nAmount = 0;
    for (const std::pair<const uint256, CWalletTx>& pairWtx : pwallet->mapWallet) {
        const CWalletTx& wtx = pairWtx.second;
        if (wtx.IsCoinBase() || !CheckFinalTx(*wtx.tx))
            continue;

        BOOST_FOREACH(const CTxOut& txout, wtx.tx->vout)
        {
            CTxDestination address;
            if (ExtractDestination(txout.scriptPubKey, address) && IsMine(*pwallet, address) && setAddress.count(address)) {
                if ((wtx.GetDepthInMainChain() >= nMinDepth) || (fAddLocked && wtx.IsLockedByLLMQInstantSend()))
                    nAmount += txout.nValue;
            }
        }
    }

    return ValueFromAmount(nAmount);
}


UniValue getbalance(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() > 4)
        throw std::runtime_error(
            "getbalance ( \"account\" minconf include_watchonly )\n"
            "\nIf account is not specified, returns the server's total available balance.\n"
            "If account is specified (DEPRECATED), returns the balance in the account.\n"
            "Note that the account \"\" is not the same as leaving the parameter out.\n"
            "The server total may be different to the balance in the default \"\" account.\n"
            "\nArguments:\n"
            "1. \"account\"         (string, optional) DEPRECATED. The account string may be given as a\n"
            "                     specific account name to find the balance associated with wallet keys in\n"
            "                     a named account, or as the empty string (\"\") to find the balance\n"
            "                     associated with wallet keys not in any named account, or as \"*\" to find\n"
            "                     the balance associated with all wallet keys regardless of account.\n"
            "                     When this option is specified, it calculates the balance in a different\n"
            "                     way than when it is not specified, and which can count spends twice when\n"
            "                     there are conflicting pending transactions (such as those created by\n"
            "                     the bumpfee command), temporarily resulting in low or even negative\n"
            "                     balances. In general, account balance calculation is not considered\n"
            "                     reliable and has resulted in confusing outcomes, so it is recommended to\n"
            "                     avoid passing this argument.\n"
            "2. minconf           (numeric, optional, default=1) Only include transactions confirmed at least this many times.\n"
            "3. include_watchonly (bool, optional, default=false) Also include balance in watch-only addresses (see 'importaddress')\n"
            "4. addlocked      (bool, optional, default=false) Whether to include the value of transactions locked via InstantSend in the wallet's balance.\n"
            "\nResult:\n"
            "amount              (numeric) The total amount in " + CURRENCY_UNIT + " received for this account.\n"
            "\nExamples:\n"
            "\nThe total amount in the wallet\n"
            + HelpExampleCli("getbalance", "") +
            "\nThe total amount in the wallet at least 5 blocks confirmed\n"
            + HelpExampleCli("getbalance", "\"*\" 6") +
            "\nAs a json rpc call\n"
            + HelpExampleRpc("getbalance", "\"*\", 6")
        );

    LOCK2(cs_main, pwallet->cs_wallet);

    if (request.params.size() == 0)
        return  ValueFromAmount(pwallet->GetBalance());

    const std::string* account = request.params[0].get_str() != "*" ? &request.params[0].get_str() : nullptr;

    int nMinDepth = 1;
    if (request.params.size() > 1)
        nMinDepth = request.params[1].get_int();
    isminefilter filter = ISMINE_SPENDABLE;
    if(request.params.size() > 2)
        if(request.params[2].get_bool())
            filter = filter | ISMINE_WATCH_ONLY;

    bool fAddLocked = (request.params.size() > 3 && request.params[3].get_bool());

    return ValueFromAmount(pwallet->GetLegacyBalance(filter, nMinDepth, account, fAddLocked));
}

UniValue getprivatebalance(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() != 0)
        throw std::runtime_error(
            "getprivatebalance\n"
            "\nReturns  private balance.\n"
            "Private balance is the sum of all confirmed spark mints which are created by the wallet.\n"
            "\nResult:\n"
            "amount              (numeric) The confirmed private balance in " + CURRENCY_UNIT + ".\n"
            "\nExamples:\n"
            "\nThe total amount in the wallet\n"
            + HelpExampleCli("getprivatebalance", "")
            + HelpExampleRpc("getprivatebalance", "")
        );

    EnsureSparkWalletIsAvailable();
    LOCK2(cs_main, pwallet->cs_wallet);

    return  ValueFromAmount(pwallet->sparkWallet->getAvailableBalance());
}

UniValue gettotalbalance(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }


    if (request.fHelp || request.params.size() != 0)
        throw std::runtime_error(
            "gettotalbalance\n"
            "\nReturns total (transparent + Spark private) balance.\n"
            "Transparent balance is the sum of UTXO amounts.\n"
            "Private balance is confirmed Spark funds when Spark wallet is enabled; otherwise 0.\n"
            "\nResult:\n"
            "amount              (numeric) The total balance in " + CURRENCY_UNIT + " for the wallet.\n"
            "\nExamples:\n"
            "\nThe total amount in the wallet\n"
            + HelpExampleCli("gettotalbalance", "")
            + HelpExampleRpc("gettotalbalance", "")
        );

    LOCK2(cs_main, pwallet->cs_wallet);

    const CAmount transparent = pwallet->GetBalance();
    CAmount spark = 0;
    if (pwallet->sparkWallet) {
        spark = pwallet->sparkWallet->getAvailableBalance();
    }
    return ValueFromAmount(transparent + spark);
}

UniValue getunconfirmedbalance(const JSONRPCRequest &request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() > 0)
        throw std::runtime_error(
                "getunconfirmedbalance\n"
                "Returns the server's total unconfirmed balance\n");

    LOCK2(cs_main, pwallet->cs_wallet);

    return ValueFromAmount(pwallet->GetUnconfirmedBalance());
}


UniValue movecmd(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
    	    return NullUniValue;
    }

    if (request.fHelp || request.params.size() < 3 || request.params.size() > 5)
        throw std::runtime_error(
            "move \"fromaccount\" \"toaccount\" amount ( minconf \"comment\" )\n"
            "\nDEPRECATED. Move a specified amount from one account in your wallet to another.\n"
            "\nArguments:\n"
            "1. \"fromaccount\"   (string, required) The name of the account to move funds from. May be the default account using \"\".\n"
            "2. \"toaccount\"     (string, required) The name of the account to move funds to. May be the default account using \"\".\n"
            "3. amount            (numeric) Quantity of " + CURRENCY_UNIT + " to move between accounts.\n"
            "4. (dummy)           (numeric, optional) Ignored. Remains for backward compatibility.\n"
            "5. \"comment\"       (string, optional) An optional comment, stored in the wallet only.\n"
            "\nResult:\n"
            "true|false           (boolean) true if successful.\n"
            "\nExamples:\n"
            "\nMove 0.01 " + CURRENCY_UNIT + " from the default account to the account named tabby\n"
            + HelpExampleCli("move", "\"\" \"tabby\" 0.01") +
            "\nMove 0.01 " + CURRENCY_UNIT + " timotei to akiko with a comment and funds have 2 confirmations\n"
            + HelpExampleCli("move", "\"timotei\" \"akiko\" 0.01 6 \"happy birthday!\"") +
            "\nAs a json rpc call\n"
            + HelpExampleRpc("move", "\"timotei\", \"akiko\", 0.01, 6, \"happy birthday!\"")
        );

    LOCK2(cs_main, pwallet->cs_wallet);

    std::string strFrom = AccountFromValue(request.params[0]);
    std::string strTo = AccountFromValue(request.params[1]);
    CAmount nAmount = AmountFromValue(request.params[2]);
    if (nAmount <= 0)
        throw JSONRPCError(RPC_TYPE_ERROR, "Invalid amount for send");
    if (request.params.size() > 3)
        // unused parameter, used to be nMinDepth, keep type-checking it though
        (void)request.params[3].get_int();
    std::string strComment;
    if (request.params.size() > 4)
        strComment = request.params[4].get_str();

    if (!pwallet->AccountMove(strFrom, strTo, nAmount, strComment)) {
        throw JSONRPCError(RPC_DATABASE_ERROR, "database error");
    }

    return true;
}


UniValue sendfrom(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() < 3 || request.params.size() > 6)
        throw std::runtime_error(
            "sendfrom \"fromaccount\" \"toaddress\" amount ( minconf \"comment\" \"comment_to\" )\n"
            "\nDEPRECATED (use sendtoaddress). Sent an amount from an account to a bitcoin address."
            + HelpRequiringPassphrase(pwallet) + "\n"
            "\nArguments:\n"
            "1. \"fromaccount\"       (string, required) The name of the account to send funds from. May be the default account using \"\".\n"
            "                       Specifying an account does not influence coin selection, but it does associate the newly created\n"
            "                       transaction with the account, so the account's balance computation and transaction history can reflect\n"
            "                       the spend.\n"
            "2. \"toaddress\"         (string, required) The Firo address to send funds to.\n"
            "3. amount                (numeric or string, required) The amount in " + CURRENCY_UNIT + " (transaction fee is added on top).\n"
            "4. minconf               (numeric, optional, default=1) Only use funds with at least this many confirmations.\n"
            "5. \"comment\"           (string, optional) A comment used to store what the transaction is for. \n"
            "                                     This is not part of the transaction, just kept in your wallet.\n"
            "6. \"comment_to\"        (string, optional) An optional comment to store the name of the person or organization \n"
            "                                     to which you're sending the transaction. This is not part of the transaction, \n"
            "                                     it is just kept in your wallet.\n"
            "\nResult:\n"
            "\"txid\"                 (string) The transaction id.\n"
            "\nExamples:\n"
            "\nSend 0.01 " + CURRENCY_UNIT + " from the default account to the address, must have at least 1 confirmation\n"
            + HelpExampleCli("sendfrom", "\"\" \"1M72Sfpbz1BPpXFHz9m3CdqATR44Jvaydd\" 0.01") +
            "\nSend 0.01 from the tabby account to the given address, funds must have at least 2 confirmations\n"
            + HelpExampleCli("sendfrom", "\"tabby\" \"1M72Sfpbz1BPpXFHz9m3CdqATR44Jvaydd\" 0.01 2 \"donation\" \"seans outpost\"") +
            "\nAs a json rpc call\n"
            + HelpExampleRpc("sendfrom", "\"tabby\", \"1M72Sfpbz1BPpXFHz9m3CdqATR44Jvaydd\", 0.01, 2, \"donation\", \"seans outpost\"")
        );

    LOCK2(cs_main, pwallet->cs_wallet);

    std::string strAccount = AccountFromValue(request.params[0]);
    CBitcoinAddress address(request.params[1].get_str());
    if (!address.IsValid())
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid Firo address");
    CAmount nAmount = AmountFromValue(request.params[2]);
    if (nAmount <= 0)
        throw JSONRPCError(RPC_TYPE_ERROR, "Invalid amount for send");
    int nMinDepth = 1;
    if (request.params.size() > 3)
        nMinDepth = request.params[3].get_int();

    CWalletTx wtx;
    wtx.strFromAccount = strAccount;
    if (request.params.size() > 4 && !request.params[4].isNull() && !request.params[4].get_str().empty())
        wtx.mapValue["comment"] = request.params[4].get_str();
    if (request.params.size() > 5 && !request.params[5].isNull() && !request.params[5].get_str().empty())
        wtx.mapValue["to"]      = request.params[5].get_str();

    EnsureWalletIsUnlocked(pwallet);

    // Check funds
    CAmount nBalance = pwallet->GetLegacyBalance(ISMINE_SPENDABLE, nMinDepth, &strAccount);
    if (nAmount > nBalance)
        throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, "Account has insufficient funds");

    SendMoney(pwallet, address.Get(), nAmount, false, wtx);

    return wtx.GetHash().GetHex();
}


UniValue sendmany(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() < 2 || request.params.size() > 5)
        throw std::runtime_error(
            "sendmany \"fromaccount\" '{\"address\":amount,...}' ( minconf \"comment\" '[\"address\",...]' )\n"
            "\nSend multiple times from transparent balance to various address types. Amounts are double-precision floating point numbers."
            + HelpRequiringPassphrase(pwallet) + "\n"
            "\nArguments:\n"
            "1. \"fromaccount\"         (string, required) DEPRECATED. The account to send the funds from. Should be \"\" for the default account\n"
            "2. \"amounts\"             (string, required) A json object with addresses and amounts\n"
            "    {\n"
            "      \"address\":amount   (numeric or string) The address is the key (transparent, Spark, or Spark name), the numeric amount (can be string) in " + CURRENCY_UNIT + " is the value\n"
            "      ,...\n"
            "    }\n"
            "3. minconf                 (numeric, optional, default=1) Only use the balance confirmed at least this many times.\n"
            "4. \"comment\"             (string, optional) A comment\n"
            "5. subtractfeefrom         (array, optional) A json array with addresses.\n"
            "                           The fee will be equally deducted from the amount of each selected address.\n"
            "                           Those recipients will receive less bitcoins than you enter in their corresponding amount field.\n"
            "                           If no addresses are specified here, the sender pays the fee.\n"
            "    [\n"
            "      \"address\"          (string) Subtract fee from this address\n"
            "      ,...\n"
            "    ]\n"
            "\nResult:\n"
            "\"txid\"                   (string) The transaction id for the send. Only 1 transaction is created regardless of \n"
            "                                    the number of addresses.\n"
            "\nExamples:\n"
            "\nSend amounts to different address types:\n"
            + HelpExampleCli("sendmany", "\"\" '{\"TH8UvVbGXZGVjbakCpRjYhJbqKqrJVNtBP\":0.01,\"sr1hk87wuh660mss6vnxjf0syt4p6r6ptew97de3dvz698tl7p5p3w7h4m4hcw74mxnqhtz70r7gyydcx6pmkfmnew9q4z0c0muga3sd83h786znjx74ccsjwm284aswppqf2jd0sssendlj\":0.02}'") +
            "\nSend to transparent and Spark addresses with confirmation and comment:\n"
            + HelpExampleCli("sendmany", "\"\" '{\"TH8UvVbGXZGVjbakCpRjYhJbqKqrJVNtBP\":0.01,\"@alice\":0.02}' 6 \"testing\"") +
            "\nSend amounts with fee subtracted from specific addresses:\n"
            + HelpExampleCli("sendmany", "\"\" '{\"TH8UvVbGXZGVjbakCpRjYhJbqKqrJVNtBP\":0.01,\"sr1hk87wuh660mss6vnxjf0syt4p6r6ptew97de3dvz698tl7p5p3w7h4m4hcw74mxnqhtz70r7gyydcx6pmkfmnew9q4z0c0muga3sd83h786znjx74ccsjwm284aswppqf2jd0sssendlj\":0.02}' 1 \"\" '[\"TH8UvVbGXZGVjbakCpRjYhJbqKqrJVNtBP\"]'") +
            "\nAs a json rpc call\n"
            + HelpExampleRpc("sendmany", "\"\", \"{\\\"TH8UvVbGXZGVjbakCpRjYhJbqKqrJVNtBP\\\":0.01,\\\"sr1hk87wuh660mss6vnxjf0syt4p6r6ptew97de3dvz698tl7p5p3w7h4m4hcw74mxnqhtz70r7gyydcx6pmkfmnew9q4z0c0muga3sd83h786znjx74ccsjwm284aswppqf2jd0sssendlj\\\":0.02}\", 6, \"testing\"")
        );

    LOCK2(cs_main, pwallet->cs_wallet);

    if (pwallet->GetBroadcastTransactions() && !g_connman) {
        throw JSONRPCError(RPC_CLIENT_P2P_DISABLED, "Error: Peer-to-peer functionality missing or disabled");
    }

    std::string strAccount = AccountFromValue(request.params[0]);
    UniValue sendTo = request.params[1].get_obj();

    CWalletTx wtx;
    wtx.strFromAccount = strAccount;
    if (request.params.size() > 3 && !request.params[3].isNull() && !request.params[3].get_str().empty())
        wtx.mapValue["comment"] = request.params[3].get_str();

    UniValue subtractFeeFromAmount(UniValue::VARR);
    if (request.params.size() > 4)
        subtractFeeFromAmount = request.params[4].get_array();

    std::set<CBitcoinAddress> setAddress;
    std::vector<CRecipient> vecSend;

    // Convert sendmany format to sendtoaddress JSON format
    UniValue convertedSendTo(UniValue::VOBJ);
    std::vector<std::string> keys = sendTo.getKeys();
    bool isFirstAddress = true;
    BOOST_FOREACH(const std::string& name_, keys)
    {
        CAmount nAmount = AmountFromValue(sendTo[name_]);
        if (nAmount <= 0)
            throw JSONRPCError(RPC_TYPE_ERROR, "Invalid amount for send");

        // Check if this address should have fee subtracted
        bool fSubtractFeeFromAmount = false;
        for (unsigned int idx = 0; idx < subtractFeeFromAmount.size(); idx++) {
            const UniValue& addr = subtractFeeFromAmount[idx];
            if (addr.get_str() == name_)
                fSubtractFeeFromAmount = true;
        }

        // Validate that amount is reasonable when fee is being subtracted
        ValidateFeeSubtractionAmount(nAmount, fSubtractFeeFromAmount, name_);

        // Create JSON object for this address in sendtoaddress format
        UniValue addressParams(UniValue::VOBJ);
        addressParams.push_back(Pair("amount", ValueFromAmount(nAmount)));
        addressParams.push_back(Pair("subtractFee", fSubtractFeeFromAmount));
        
        // Add comment only to the first address to avoid duplication
        if (isFirstAddress && !wtx.mapValue["comment"].empty()) {
            addressParams.push_back(Pair("comment", wtx.mapValue["comment"]));
            isFirstAddress = false;
        }
        
        convertedSendTo.push_back(Pair(name_, addressParams));
    }

    // Create a new JSONRPCRequest for sendtoaddress
    JSONRPCRequest convertedRequest;
    convertedRequest.fHelp = false;
    convertedRequest.params = UniValue(UniValue::VARR);
    convertedRequest.params.push_back(convertedSendTo);
    
    // Forward to sendtoaddress implementation which handles all address types
    return sendtoaddress(convertedRequest);
}

// Defined in rpc/misc.cpp
extern CScript _createmultisig_redeemScript(CWallet * const pwallet, const UniValue& params);

UniValue addmultisigaddress(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() < 2 || request.params.size() > 3)
    {
        std::string msg = "addmultisigaddress nrequired [\"key\",...] ( \"account\" )\n"
            "\nAdd a nrequired-to-sign multisignature address to the wallet.\n"
            "Each key is a Firo address or hex-encoded public key.\n"
            "If 'account' is specified (DEPRECATED), assign address to that account.\n"

            "\nArguments:\n"
            "1. nrequired        (numeric, required) The number of required signatures out of the n keys or addresses.\n"
            "2. \"keys\"         (string, required) A json array of Firo addresses or hex-encoded public keys\n"
            "     [\n"
            "       \"address\"  (string) Firo address or hex-encoded public key\n"
            "       ...,\n"
            "     ]\n"
            "3. \"account\"      (string, optional) DEPRECATED. An account to assign the addresses to.\n"

            "\nResult:\n"
            "\"address\"         (string) A Firo address associated with the keys.\n"

            "\nExamples:\n"
            "\nAdd a multisig address from 2 addresses\n"
            + HelpExampleCli("addmultisigaddress", "2 \"[\\\"16sSauSf5pF2UkUwvKGq4qjNRzBZYqgEL5\\\",\\\"171sgjn4YtPu27adkKGrdDwzRTxnRkBfKV\\\"]\"") +
            "\nAs json rpc call\n"
            + HelpExampleRpc("addmultisigaddress", "2, \"[\\\"16sSauSf5pF2UkUwvKGq4qjNRzBZYqgEL5\\\",\\\"171sgjn4YtPu27adkKGrdDwzRTxnRkBfKV\\\"]\"")
        ;
        throw std::runtime_error(msg);
    }

    LOCK2(cs_main, pwallet->cs_wallet);

    std::string strAccount;
    if (request.params.size() > 2)
        strAccount = AccountFromValue(request.params[2]);

    // Construct using pay-to-script-hash:
    CScript inner = _createmultisig_redeemScript(pwallet, request.params);
    CScriptID innerID(inner);
    pwallet->AddCScript(inner);

    pwallet->SetAddressBook(innerID, strAccount, "send");
    return CBitcoinAddress(innerID).ToString();
}

class Witnessifier : public boost::static_visitor<bool>
{
public:
    CWallet * const pwallet;
    CScriptID result;

    Witnessifier(CWallet *_pwallet) : pwallet(_pwallet) {}

    bool operator()(const CNoDestination &dest) const { return false; }

    bool operator()(const CKeyID &keyID) {
        CPubKey pubkey;
        if (pwallet) {
            CScript basescript = GetScriptForDestination(keyID);
            isminetype typ;
            typ = IsMine(*pwallet, basescript, SIGVERSION_WITNESS_V0);
            if (typ != ISMINE_SPENDABLE && typ != ISMINE_WATCH_SOLVABLE)
                return false;
            CScript witscript = GetScriptForWitness(basescript);
            pwallet->AddCScript(witscript);
            result = CScriptID(witscript);
            return true;
        }
        return false;
    }

    bool operator()(const CExchangeKeyID &/*keyID*/) {
        // can't witnessify this
        return false;
    }

    bool operator()(const CScriptID &scriptID) {
        CScript subscript;
        if (pwallet && pwallet->GetCScript(scriptID, subscript)) {
            int witnessversion;
            std::vector<unsigned char> witprog;
            if (subscript.IsWitnessProgram(witnessversion, witprog)) {
                result = scriptID;
                return true;
            }
            isminetype typ;
            typ = IsMine(*pwallet, subscript, SIGVERSION_WITNESS_V0);
            if (typ != ISMINE_SPENDABLE && typ != ISMINE_WATCH_SOLVABLE)
                return false;
            CScript witscript = GetScriptForWitness(subscript);
            pwallet->AddCScript(witscript);
            result = CScriptID(witscript);
            return true;
        }
        return false;
    }
};

UniValue addwitnessaddress(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() < 1 || request.params.size() > 1)
    {
        std::string msg = "addwitnessaddress \"address\"\n"
            "\nAdd a witness address for a script (with pubkey or redeemscript known).\n"
            "It returns the witness script.\n"

            "\nArguments:\n"
            "1. \"address\"       (string, required) An address known to the wallet\n"

            "\nResult:\n"
            "\"witnessaddress\",  (string) The value of the new address (P2SH of witness script).\n"
            "}\n"
        ;
        throw std::runtime_error(msg);
    }

    {
        LOCK(cs_main);
        if (!IsWitnessEnabled(chainActive.Tip(), Params().GetConsensus()) && !GetBoolArg("-walletprematurewitness", false)) {
            throw JSONRPCError(RPC_WALLET_ERROR, "Segregated witness not enabled on network");
        }
    }

    CBitcoinAddress address(request.params[0].get_str());
    if (!address.IsValid())
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid Firo address");

    Witnessifier w(pwallet);
    CTxDestination dest = address.Get();
    bool ret = boost::apply_visitor(w, dest);
    if (!ret) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Public key or redeemscript not known to wallet, or the key is uncompressed");
    }

    pwallet->SetAddressBook(w.result, "", "receive");

    return CBitcoinAddress(w.result).ToString();
}

struct tallyitem
{
    CAmount nAmount;
    int nConf;
    std::vector<uint256> txids;
    bool fIsWatchonly;
    tallyitem()
    {
        nAmount = 0;
        nConf = std::numeric_limits<int>::max();
        fIsWatchonly = false;
    }
};

UniValue ListReceived(CWallet * const pwallet, const UniValue& params, bool fByAccounts, bool fAddLocked)
{
    // Minimum confirmations
    int nMinDepth = 1;
    if (params.size() > 0)
        nMinDepth = params[0].get_int();

    // Whether to include empty accounts
    bool fIncludeEmpty = false;
    if (params.size() > 1)
        fIncludeEmpty = params[1].get_bool();

    isminefilter filter = ISMINE_SPENDABLE;
    if(params.size() > 2)
        if(params[2].get_bool())
            filter = filter | ISMINE_WATCH_ONLY;

    // Tally
    std::map<CBitcoinAddress, tallyitem> mapTally;
    for (const std::pair<const uint256, CWalletTx>& pairWtx : pwallet->mapWallet) {
        const CWalletTx& wtx = pairWtx.second;

        if (wtx.IsCoinBase() || !CheckFinalTx(*wtx.tx))
            continue;

        int nDepth = wtx.GetDepthInMainChain();
        if ((nDepth < nMinDepth) && !(fAddLocked && wtx.IsLockedByLLMQInstantSend()))
            continue;

        BOOST_FOREACH(const CTxOut& txout, wtx.tx->vout)
        {
            CTxDestination address;
            if (!ExtractDestination(txout.scriptPubKey, address))
                continue;

            isminefilter mine = IsMine(*pwallet, address);
            if(!(mine & filter))
                continue;

            tallyitem& item = mapTally[address];
            item.nAmount += txout.nValue;
            item.nConf = std::min(item.nConf, nDepth);
            item.txids.push_back(wtx.GetHash());
            if (mine & ISMINE_WATCH_ONLY)
                item.fIsWatchonly = true;
        }
    }

    // Reply
    UniValue ret(UniValue::VARR);
    std::map<std::string, tallyitem> mapAccountTally;
    for (const auto& item : pwallet->mapAddressBook) {
        const CBitcoinAddress& address = item.first;
        const std::string& strAccount = item.second.name;
        std::map<CBitcoinAddress, tallyitem>::iterator it = mapTally.find(address);
        if (it == mapTally.end() && !fIncludeEmpty)
            continue;

        CAmount nAmount = 0;
        int nConf = std::numeric_limits<int>::max();
        bool fIsWatchonly = false;
        if (it != mapTally.end())
        {
            nAmount = (*it).second.nAmount;
            nConf = (*it).second.nConf;
            fIsWatchonly = (*it).second.fIsWatchonly;
        }

        if (fByAccounts)
        {
            tallyitem& _item = mapAccountTally[strAccount];
            _item.nAmount += nAmount;
            _item.nConf = std::min(_item.nConf, nConf);
            _item.fIsWatchonly = fIsWatchonly;
        }
        else
        {
            UniValue obj(UniValue::VOBJ);
            if(fIsWatchonly)
                obj.push_back(Pair("involvesWatchonly", true));
            obj.push_back(Pair("address",       address.ToString()));
            obj.push_back(Pair("account",       strAccount));
            obj.push_back(Pair("amount",        ValueFromAmount(nAmount)));
            obj.push_back(Pair("confirmations", (nConf == std::numeric_limits<int>::max() ? 0 : nConf)));
            if (!fByAccounts)
                obj.push_back(Pair("label", strAccount));
            UniValue transactions(UniValue::VARR);
            if (it != mapTally.end())
            {
                BOOST_FOREACH(const uint256& _item, (*it).second.txids)
                {
                    transactions.push_back(_item.GetHex());
                }
            }
            obj.push_back(Pair("txids", transactions));
            ret.push_back(obj);
        }
    }

    if (fByAccounts)
    {
        for (std::map<std::string, tallyitem>::iterator it = mapAccountTally.begin(); it != mapAccountTally.end(); ++it)
        {
            CAmount nAmount = (*it).second.nAmount;
            int nConf = (*it).second.nConf;
            UniValue obj(UniValue::VOBJ);
            if((*it).second.fIsWatchonly)
                obj.push_back(Pair("involvesWatchonly", true));
            obj.push_back(Pair("account",       (*it).first));
            obj.push_back(Pair("amount",        ValueFromAmount(nAmount)));
            obj.push_back(Pair("confirmations", (nConf == std::numeric_limits<int>::max() ? 0 : nConf)));
            ret.push_back(obj);
        }
    }

    return ret;
}

UniValue listreceivedbyaddress(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() > 3)
        throw std::runtime_error(
            "listreceivedbyaddress ( minconf include_empty include_watchonly)\n"
            "\nList balances by receiving address.\n"
            "\nArguments:\n"
            "1. minconf           (numeric, optional, default=1) The minimum number of confirmations before payments are included.\n"
            "2. include_empty     (bool, optional, default=false) Whether to include addresses that haven't received any payments.\n"
            "3. include_watchonly (bool, optional, default=false) Whether to include watch-only addresses (see 'importaddress').\n"
            "4. addlocked         (bool, optional, default=false) Whether to include transactions locked via InstantSend.\n"


            "\nResult:\n"
            "[\n"
            "  {\n"
            "    \"involvesWatchonly\" : true,        (bool) Only returned if imported addresses were involved in transaction\n"
            "    \"address\" : \"receivingaddress\",  (string) The receiving address\n"
            "    \"account\" : \"accountname\",       (string) DEPRECATED. The account of the receiving address. The default account is \"\".\n"
            "    \"amount\" : x.xxx,                  (numeric) The total amount in " + CURRENCY_UNIT + " received by the address\n"
            "    \"confirmations\" : n,               (numeric) The number of confirmations of the most recent transaction included\n"
            "    \"label\" : \"label\",               (string) A comment for the address/transaction, if any\n"
            "    \"txids\": [\n"
            "       n,                                (numeric) The ids of transactions received with the address \n"
            "       ...\n"
            "    ]\n"
            "  }\n"
            "  ,...\n"
            "]\n"

            "\nExamples:\n"
            + HelpExampleCli("listreceivedbyaddress", "")
            + HelpExampleCli("listreceivedbyaddress", "6 true")
            + HelpExampleRpc("listreceivedbyaddress", "6, true, true, true")
        );

    LOCK2(cs_main, pwallet->cs_wallet);

    bool fAddLocked = (request.params.size() > 3 && request.params[3].get_bool());

    return ListReceived(pwallet, request.params, false, fAddLocked);
}

UniValue listreceivedbyaccount(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() > 3)
        throw std::runtime_error(
            "listreceivedbyaccount ( minconf include_empty include_watchonly)\n"
            "\nDEPRECATED. List balances by account.\n"
            "\nArguments:\n"
            "1. minconf           (numeric, optional, default=1) The minimum number of confirmations before payments are included.\n"
            "2. include_empty     (bool, optional, default=false) Whether to include accounts that haven't received any payments.\n"
            "3. include_watchonly (bool, optional, default=false) Whether to include watch-only addresses (see 'importaddress').\n"
            "4. addlocked         (bool, optional, default=false) Whether to include transactions locked via InstantSend.\n"

            "\nResult:\n"
            "[\n"
            "  {\n"
            "    \"involvesWatchonly\" : true,   (bool) Only returned if imported addresses were involved in transaction\n"
            "    \"account\" : \"accountname\",  (string) The account name of the receiving account\n"
            "    \"amount\" : x.xxx,             (numeric) The total amount received by addresses with this account\n"
            "    \"confirmations\" : n,          (numeric) The number of confirmations of the most recent transaction included\n"
            "    \"label\" : \"label\"           (string) A comment for the address/transaction, if any\n"
            "  }\n"
            "  ,...\n"
            "]\n"

            "\nExamples:\n"
            + HelpExampleCli("listreceivedbyaccount", "")
            + HelpExampleCli("listreceivedbyaccount", "6 true")
            + HelpExampleRpc("listreceivedbyaccount", "6, true, true, true")
        );

    LOCK2(cs_main, pwallet->cs_wallet);

    bool fAddLocked = (request.params.size() > 3 && request.params[3].get_bool());

    return ListReceived(pwallet, request.params, true, fAddLocked);
}

static void MaybePushAddress(UniValue & entry, const CTxDestination &dest, CBitcoinAddress &addr)
{
    if (addr.Set(dest))
        entry.push_back(Pair("address", addr.ToString()));
}

static bool OwnedAssetOutput(CWallet* pwallet, const CWalletTx& wtx, int vout, CSparkOutputTx& output)
{
    output.SetNull();
    if (!pwallet || !pwallet->sparkWallet || !wtx.tx || vout < 0 ||
        static_cast<unsigned int>(vout) >= wtx.tx->vout.size())
        return false;
    const CTxOut& txout = wtx.tx->vout[vout];
    if (!txout.scriptPubKey.IsSparkMintType())
        return false;
    try {
        spark::Coin coin(spark::Params::get_default());
        spark::ParseSparkMintCoin(txout.scriptPubKey, coin);
        coin.setSerialContext(spark::getSerialContext(*wtx.tx));
        const auto data = pwallet->sparkWallet->identifyOwnedCoin(coin);
        if (!data)
            return false;
        const auto assetType = spark::GetSpatsScalarAsUint64(data->a);
        const auto identifier = spark::GetSpatsScalarAsUint64(data->iota);
        if (!assetType || (*assetType == 0 && (!identifier || *identifier == 0)))
            return false;
        output.address = pwallet->sparkWallet->getMyCoinAddress(coin).encode(spark::GetNetworkType());
        output.amount = static_cast<int64_t>(data->v);
        output.assetType = *assetType;
        output.identifier = identifier ? *identifier : 0;
        return true;
    } catch (const std::exception&) {
        return false;
    }
}

static const char* SpatsSentCategory(const CWalletTx& wtx)
{
    try {
        if (const auto op = spark::GetSparkAssetTxData(*wtx.tx)) {
            if (op->isRegister())
                return "spatsregister";
            if (op->isModify())
                return "spatsmodify";
            if (op->isTransfer())
                return "spatstransfer";
        }
    } catch (const std::bad_alloc&) {
        throw;
    } catch (const std::exception&) {
    }
    if (wtx.tx->HasSpatsBurn())
        return "spatsburn";
    if (wtx.tx->IsSpatsMint())
        return "spatsmint";
    if (!wtx.tx->vin.empty() && !wtx.tx->vin[0].scriptSig.empty() &&
        wtx.tx->vin[0].scriptSig[0] == OP_SPATSSPEND)
        return "spatsspend";
    return nullptr;
}

void ListTransactions(CWallet * const pwallet, const CWalletTx& wtx, const std::string& strAccount, int nMinDepth, bool fLong, UniValue& ret, const isminefilter& filter)
{
    CAmount nFee;
    std::string strSentAccount;
    std::list<COutputEntry> listReceived;
    std::list<COutputEntry> listSent;
    CBitcoinAddress addr;

    wtx.GetAmounts(listReceived, listSent, nFee, strSentAccount, filter);

    bool fAllAccounts = (strAccount == std::string("*"));
    bool involvesWatchonly = wtx.IsFromMe(ISMINE_WATCH_ONLY);

    // A registry modify or transfer spends Spark coins and returns only change,
    // which GetAmounts omits. Keep one fee row so the SPATS category is visible.
    if (listSent.empty() && nFee != 0 && SpatsSentCategory(wtx))
        listSent.push_back({CNoDestination(), 0, -1});

    // Sent
    if ((!listSent.empty() || nFee != 0) && (fAllAccounts || strAccount == strSentAccount))
    {
        BOOST_FOREACH(const COutputEntry& s, listSent)
        {
            UniValue entry(UniValue::VOBJ);
            if (involvesWatchonly || (::IsMine(*pwallet, s.destination) & ISMINE_WATCH_ONLY)) {
                entry.push_back(Pair("involvesWatchonly", true));
            }
            entry.push_back(Pair("account", strSentAccount));
            MaybePushAddress(entry, s.destination, addr);

            CSparkOutputTx output;
            if (s.vout >= 0 && static_cast<unsigned int>(s.vout) < wtx.tx->vout.size() &&
                wtx.tx->IsSparkTransaction()) {
                const CTxOut& txout = wtx.tx->vout[s.vout];
                if (txout.scriptPubKey.IsSparkMintType()) {
                    if(pwallet->GetSparkOutputTx(txout.scriptPubKey, output)) {
                        entry.push_back(Pair("address", output.address));
                    }
                }
            }

            const bool assetOutput = !output.address.empty() && (output.assetType != 0 || output.identifier != 0);
            if (assetOutput) {
                const char* spatsCategory = SpatsSentCategory(wtx);
                entry.push_back(Pair("category", spatsCategory ? spatsCategory : "spatsspend"));
            } else if (wtx.tx->HasNoRegularInputs()) {
                entry.push_back(Pair("category", "spend"));
            }
            else if (wtx.tx->IsZerocoinMint() || wtx.tx->IsSigmaMint() || wtx.tx->IsLelantusMint() || wtx.tx->IsSparkMint()) {
                entry.push_back(Pair("category", "mint"));
            }
            else if (wtx.tx->IsSpatsMint()) {
                entry.push_back(Pair("category", "spatsmint"));
            }
            else {
                entry.push_back(Pair("category", "send"));
            }

            if (assetOutput) {
                int precision = 0;
                {
                    LOCK(cs_main);
                    const auto asset = spark::CSparkState::GetState()->GetAssetState().Get(output.assetType);
                    if (asset && asset->precision <= 8)
                        precision = asset->precision;
                }
                // amount stays a FIRO number. The asset quantity is assetAmount.
                entry.push_back(Pair("amount", ValueFromAmount(0)));
                entry.push_back(Pair("assetAmount", "-" + FormatAssetAmount(static_cast<std::uint64_t>(output.amount), precision)));
                entry.push_back(Pair("assetType", output.assetType));
                entry.push_back(Pair("identifier", output.identifier));
            } else if (!output.address.empty())
                entry.push_back(Pair("amount", ValueFromAmount(-output.amount)));
            else
                entry.push_back(Pair("amount", ValueFromAmount(-s.amount)));

            if (pwallet->mapAddressBook.count(s.destination)) {
                entry.push_back(Pair("label", pwallet->mapAddressBook[s.destination].name));
            }
            if (s.vout >= 0)
                entry.push_back(Pair("vout", s.vout));
            entry.push_back(Pair("fee", ValueFromAmount(-nFee)));
            if (fLong)
                WalletTxToJSON(wtx, entry);
            entry.push_back(Pair("abandoned", wtx.isAbandoned()));
            ret.push_back(entry);
        }
    }

    // Received
    if (listReceived.size() > 0 && ((wtx.GetDepthInMainChain() >= nMinDepth) || wtx.IsLockedByLLMQInstantSend()))
    {
        BOOST_FOREACH(const COutputEntry& r, listReceived)
        {
            std::string account;
            if (pwallet->mapAddressBook.count(r.destination)) {
                account = pwallet->mapAddressBook[r.destination].name;
            }
            if (fAllAccounts || (account == strAccount))
            {
                UniValue entry(UniValue::VOBJ);
                if (involvesWatchonly || (::IsMine(*pwallet, r.destination) & ISMINE_WATCH_ONLY)) {
                    entry.push_back(Pair("involvesWatchonly", true));
                }
                entry.push_back(Pair("account", account));
                MaybePushAddress(entry, r.destination, addr);
                CSparkOutputTx receivedAsset;
                const bool assetOutput = OwnedAssetOutput(pwallet, wtx, r.vout, receivedAsset);
                if (assetOutput && !receivedAsset.address.empty())
                    entry.push_back(Pair("address", receivedAsset.address));
                if (wtx.IsCoinBase())
                {
                    int txHeight = chainActive.Height() - wtx.GetDepthInMainChain();

                    bool its_znode_payment = false;
                    if (!fSkipMnpayoutCheck) {
                        std::vector<CTxOut> voutMasternodePaymentsRet;
                        mnpayments.GetBlockTxOuts(txHeight, GetTime(), CAmount(), voutMasternodePaymentsRet);
                        //compare address of payee to addr.
                        for(CTxOut const & out : voutMasternodePaymentsRet) {
                            CTxDestination payeeDest;
                            ExtractDestination(out.scriptPubKey, payeeDest);
                            CBitcoinAddress payeeAddr(payeeDest);

                            if(addr.ToString() == payeeAddr.ToString()) {
                                its_znode_payment = true;
                            }
                        }
                    }
                    if(its_znode_payment){
                        entry.push_back(Pair("category", "znode"));
                    }
                    else if (wtx.GetDepthInMainChain() < 1)
                        entry.push_back(Pair("category", "orphan"));
                    else if (wtx.GetBlocksToMaturity() > 0)
                        entry.push_back(Pair("category", "immature"));
                    else
                        entry.push_back(Pair("category", "generate"));
                }
                else {
                    entry.push_back(Pair("category", "receive"));
                }
                if (assetOutput) {
                    int precision = 0;
                    {
                        LOCK(cs_main);
                        const auto asset = spark::CSparkState::GetState()->GetAssetState().Get(receivedAsset.assetType);
                        if (asset && asset->precision <= 8)
                            precision = asset->precision;
                    }
                    entry.push_back(Pair("amount", ValueFromAmount(0)));
                    entry.push_back(Pair("assetAmount", FormatAssetAmount(static_cast<std::uint64_t>(receivedAsset.amount), precision)));
                    entry.push_back(Pair("assetType", receivedAsset.assetType));
                    entry.push_back(Pair("identifier", receivedAsset.identifier));
                } else
                    entry.push_back(Pair("amount", ValueFromAmount(r.amount)));
                if (pwallet->mapAddressBook.count(r.destination)) {
                    entry.push_back(Pair("label", account));
                }
                entry.push_back(Pair("vout", r.vout));
                if (fLong)
                    WalletTxToJSON(wtx, entry);
                ret.push_back(entry);
            }
        }
    }
}

void AcentryToJSON(const CAccountingEntry& acentry, const std::string& strAccount, UniValue& ret)
{
    bool fAllAccounts = (strAccount == std::string("*"));

    if (fAllAccounts || acentry.strAccount == strAccount)
    {
        UniValue entry(UniValue::VOBJ);
        entry.push_back(Pair("account", acentry.strAccount));
        entry.push_back(Pair("category", "move"));
        entry.push_back(Pair("time", acentry.nTime));
        entry.push_back(Pair("amount", ValueFromAmount(acentry.nCreditDebit)));
        entry.push_back(Pair("otheraccount", acentry.strOtherAccount));
        entry.push_back(Pair("comment", acentry.strComment));
        ret.push_back(entry);
    }
}

UniValue listtransactions(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() > 4)
        throw std::runtime_error(
            "listtransactions ( \"account\" count skip include_watchonly)\n"
            "\nReturns up to 'count' most recent transactions skipping the first 'from' transactions for account 'account'.\n"
            "\nArguments:\n"
            "1. \"account\"    (string, optional) DEPRECATED. The account name. Should be \"*\".\n"
            "2. count          (numeric, optional, default=10) The number of transactions to return\n"
            "3. skip           (numeric, optional, default=0) The number of transactions to skip\n"
            "4. include_watchonly (bool, optional, default=false) Include transactions to watch-only addresses (see 'importaddress')\n"
            "\nResult:\n"
            "[\n"
            "  {\n"
            "    \"account\":\"accountname\",       (string) DEPRECATED. The account name associated with the transaction. \n"
            "                                                It will be \"\" for the default account.\n"
            "    \"address\":\"firoaddress\",    (string) The Firo address of the transaction. Not present for \n"
            "                                                move transactions (category = move).\n"
            "    \"category\":\"send|receive|move\", (string) The transaction category. 'move' is a local (off blockchain)\n"
            "                                                transaction between accounts, and not associated with an address,\n"
            "                                                transaction id or block. 'send' and 'receive' transactions are \n"
            "                                                associated with an address, transaction id and block details\n"
            "    \"amount\": x.xxx,          (numeric) The amount in " + CURRENCY_UNIT + ". This is negative for the 'send' category, and for the\n"
            "                                         'move' category for moves outbound. It is positive for the 'receive' category,\n"
            "                                         and for the 'move' category for inbound funds. A Spark asset output is 0 here.\n"
            "    \"assetAmount\": \"x.xxx\", (string) Spark asset quantity in the asset's precision. Negative for a send, positive for a receive.\n"
            "    \"assetType\": n,           (numeric) Spark asset type. Present for an asset output.\n"
            "    \"identifier\": n,          (numeric) Spark asset identifier. 0 for a fungible asset.\n"
            "    \"label\": \"label\",       (string) A comment for the address/transaction, if any\n"
            "    \"vout\": n,                (numeric) the vout value\n"
            "    \"fee\": x.xxx,             (numeric) The amount of the fee in " + CURRENCY_UNIT + ". This is negative and only available for the \n"
            "                                         'send' category of transactions.\n"
            "    \"confirmations\": n,       (numeric) The number of confirmations for the transaction. Available for 'send' and \n"
            "                                         'receive' category of transactions. Negative confirmations indicate the\n"
            "                                         transation conflicts with the block chain\n"
            "    \"instantlock\" : true|false, (bool) Current transaction lock state. Available for 'send' and 'receive' category of transactions.\n"
            "    \"chainlock\" : true|false, (bool) The state of the corresponding block chainlock\n"
            "    \"trusted\": xxx,           (bool) Whether we consider the outputs of this unconfirmed transaction safe to spend.\n"
            "    \"blockhash\": \"hashvalue\", (string) The block hash containing the transaction. Available for 'send' and 'receive'\n"
            "                                          category of transactions.\n"
            "    \"blockindex\": n,          (numeric) The index of the transaction in the block that includes it. Available for 'send' and 'receive'\n"
            "                                          category of transactions.\n"
            "    \"blocktime\": xxx,         (numeric) The block time in seconds since epoch (1 Jan 1970 GMT).\n"
            "    \"txid\": \"transactionid\", (string) The transaction id. Available for 'send' and 'receive' category of transactions.\n"
            "    \"time\": xxx,              (numeric) The transaction time in seconds since epoch (midnight Jan 1 1970 GMT).\n"
            "    \"timereceived\": xxx,      (numeric) The time received in seconds since epoch (midnight Jan 1 1970 GMT). Available \n"
            "                                          for 'send' and 'receive' category of transactions.\n"
            "    \"comment\": \"...\",       (string) If a comment is associated with the transaction.\n"
            "    \"otheraccount\": \"accountname\",  (string) DEPRECATED. For the 'move' category of transactions, the account the funds came \n"
            "                                          from (for receiving funds, positive amounts), or went to (for sending funds,\n"
            "                                          negative amounts).\n"
            "    \"bip125-replaceable\": \"yes|no|unknown\",  (string) Whether this transaction could be replaced due to BIP125 (replace-by-fee);\n"
            "                                                     may be unknown for unconfirmed transactions not in the mempool\n"
            "    \"abandoned\": xxx          (bool) 'true' if the transaction has been abandoned (inputs are respendable). Only available for the \n"
            "                                         'send' category of transactions.\n"
            "  }\n"
            "]\n"

            "\nExamples:\n"
            "\nList the most recent 10 transactions in the systems\n"
            + HelpExampleCli("listtransactions", "") +
            "\nList transactions 100 to 120\n"
            + HelpExampleCli("listtransactions", "\"*\" 20 100") +
            "\nAs a json rpc call\n"
            + HelpExampleRpc("listtransactions", "\"*\", 20, 100")
        );

    LOCK2(cs_main, pwallet->cs_wallet);

    std::string strAccount = "*";
    if (request.params.size() > 0)
        strAccount = request.params[0].get_str();
    int nCount = 10;
    if (request.params.size() > 1)
        nCount = request.params[1].get_int();
    int nFrom = 0;
    if (request.params.size() > 2)
        nFrom = request.params[2].get_int();
    isminefilter filter = ISMINE_SPENDABLE;
    if(request.params.size() > 3)
        if(request.params[3].get_bool())
            filter = filter | ISMINE_WATCH_ONLY;

    if (nCount < 0)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Negative count");
    if (nFrom < 0)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Negative from");

    UniValue ret(UniValue::VARR);

    const CWallet::TxItems & txOrdered = pwallet->wtxOrdered;

    // iterate backwards until we have nCount items to return:
    for (CWallet::TxItems::const_reverse_iterator it = txOrdered.rbegin(); it != txOrdered.rend(); ++it)
    {
        CWalletTx *const pwtx = (*it).second.first;
        if (pwtx != 0)
            ListTransactions(pwallet, *pwtx, strAccount, 0, true, ret, filter);
        CAccountingEntry *const pacentry = (*it).second.second;
        if (pacentry != 0)
            AcentryToJSON(*pacentry, strAccount, ret);

        if ((int)ret.size() >= (nCount+nFrom)) break;
    }
    // ret is newest to oldest

    if (nFrom > (int)ret.size())
        nFrom = ret.size();
    if ((nFrom + nCount) > (int)ret.size())
        nCount = ret.size() - nFrom;

    std::vector<UniValue> arrTmp = ret.getValues();

    std::vector<UniValue>::iterator first = arrTmp.begin();
    std::advance(first, nFrom);
    std::vector<UniValue>::iterator last = arrTmp.begin();
    std::advance(last, nFrom+nCount);

    if (last != arrTmp.end()) arrTmp.erase(last, arrTmp.end());
    if (first != arrTmp.begin()) arrTmp.erase(arrTmp.begin(), first);

    std::reverse(arrTmp.begin(), arrTmp.end()); // Return oldest to newest

    ret.clear();
    ret.setArray();
    ret.push_backV(arrTmp);

    return ret;
}

UniValue listaccounts(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() > 2)
        throw std::runtime_error(
            "listaccounts ( minconf include_watchonly)\n"
            "\nDEPRECATED. Returns Object that has account names as keys, account balances as values.\n"
            "\nArguments:\n"
            "1. minconf             (numeric, optional, default=1) Only include transactions with at least this many confirmations\n"
            "2. include_watchonly   (bool, optional, default=false) Include balances in watch-only addresses (see 'importaddress')\n"
            "3. addlocked           (bool, optional, default=false) Whether to include transactions locked via InstantSend.\n"
            "\nResult:\n"
            "{                      (json object where keys are account names, and values are numeric balances\n"
            "  \"account\": x.xxx,  (numeric) The property name is the account name, and the value is the total balance for the account.\n"
            "  ...\n"
            "}\n"
            "\nExamples:\n"
            "\nList account balances where there at least 1 confirmation\n"
            + HelpExampleCli("listaccounts", "") +
            "\nList account balances including zero confirmation transactions\n"
            + HelpExampleCli("listaccounts", "0") +
            "\nList account balances for 2 or more confirmations\n"
            + HelpExampleCli("listaccounts", "2") +
            "\nAs json rpc call\n"
            + HelpExampleRpc("listaccounts", "2")
        );

    LOCK2(cs_main, pwallet->cs_wallet);

    int nMinDepth = 1;
    if (request.params.size() > 0)
        nMinDepth = request.params[0].get_int();
    isminefilter includeWatchonly = ISMINE_SPENDABLE;
    if(request.params.size() > 1)
        if(request.params[1].get_bool())
            includeWatchonly = includeWatchonly | ISMINE_WATCH_ONLY;
    bool fAddLocked = (request.params.size() > 2 && request.params[2].get_bool());
    std::map<std::string, CAmount> mapAccountBalances;
    for (const auto& entry : pwallet->mapAddressBook) {
        if (IsMine(*pwallet, entry.first) & includeWatchonly) {  // This address belongs to me
            mapAccountBalances[entry.second.name] = 0;
        }
    }

    for (const std::pair<const uint256, CWalletTx>& pairWtx : pwallet->mapWallet) {
        const CWalletTx& wtx = pairWtx.second;
        CAmount nFee;
        std::string strSentAccount;
        std::list<COutputEntry> listReceived;
        std::list<COutputEntry> listSent;
        int nDepth = wtx.GetDepthInMainChain();
        if (wtx.GetBlocksToMaturity() > 0 || nDepth < 0)
            continue;
        wtx.GetAmounts(listReceived, listSent, nFee, strSentAccount, includeWatchonly);
        mapAccountBalances[strSentAccount] -= nFee;
        BOOST_FOREACH(const COutputEntry& s, listSent)
            mapAccountBalances[strSentAccount] -= s.amount;
        if ((nDepth >= nMinDepth) || (fAddLocked && wtx.IsLockedByLLMQInstantSend()))
        {
            BOOST_FOREACH(const COutputEntry& r, listReceived)
                if (pwallet->mapAddressBook.count(r.destination)) {
                    mapAccountBalances[pwallet->mapAddressBook[r.destination].name] += r.amount;
                }
                else
                    mapAccountBalances[""] += r.amount;
        }
    }

    const std::list<CAccountingEntry> & acentries = pwallet->laccentries;
    BOOST_FOREACH(const CAccountingEntry& entry, acentries)
        mapAccountBalances[entry.strAccount] += entry.nCreditDebit;

    UniValue ret(UniValue::VOBJ);
    BOOST_FOREACH(const PAIRTYPE(std::string, CAmount)& accountBalance, mapAccountBalances) {
        ret.push_back(Pair(accountBalance.first, ValueFromAmount(accountBalance.second)));
    }
    return ret;
}

UniValue listsinceblock(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp)
        throw std::runtime_error(
            "listsinceblock ( \"blockhash\" target_confirmations include_watchonly)\n"
            "\nGet all transactions in blocks since block [blockhash], or all transactions if omitted\n"
            "\nArguments:\n"
            "1. \"blockhash\"            (string, optional) The block hash to list transactions since\n"
            "2. target_confirmations:    (numeric, optional) The confirmations required, must be 1 or more\n"
            "3. include_watchonly:       (bool, optional, default=false) Include transactions to watch-only addresses (see 'importaddress')"
            "\nResult:\n"
            "{\n"
            "  \"transactions\": [\n"
            "    \"account\":\"accountname\",       (string) DEPRECATED. The account name associated with the transaction. Will be \"\" for the default account.\n"
            "    \"address\":\"firoaddress\",    (string) The Firo address of the transaction. Not present for move transactions (category = move).\n"
            "    \"category\":\"send|receive\",     (string) The transaction category. 'send' has negative amounts, 'receive' has positive amounts.\n"
            "    \"amount\": x.xxx,          (numeric) The amount in " + CURRENCY_UNIT + ". This is negative for the 'send' category, and for the 'move' category for moves \n"
            "                                          outbound. It is positive for the 'receive' category, and for the 'move' category for inbound funds.\n"
            "    \"vout\" : n,               (numeric) the vout value\n"
            "    \"fee\": x.xxx,             (numeric) The amount of the fee in " + CURRENCY_UNIT + ". This is negative and only available for the 'send' category of transactions.\n"
            "    \"confirmations\": n,       (numeric) The number of confirmations for the transaction. Available for 'send' and 'receive' category of transactions.\n"
            "                                          When it's < 0, it means the transaction conflicted that many blocks ago.\n"
            "    \"instantlock\" : true|false, (bool) Current transaction lock state. Available for 'send' and 'receive' category of transactions.\n"
            "    \"chainlock\" : true|false, (bool) The state of the corresponding block chainlock\n"
            "    \"blockhash\": \"hashvalue\",     (string) The block hash containing the transaction. Available for 'send' and 'receive' category of transactions.\n"
            "    \"blockindex\": n,          (numeric) The index of the transaction in the block that includes it. Available for 'send' and 'receive' category of transactions.\n"
            "    \"blocktime\": xxx,         (numeric) The block time in seconds since epoch (1 Jan 1970 GMT).\n"
            "    \"txid\": \"transactionid\",  (string) The transaction id. Available for 'send' and 'receive' category of transactions.\n"
            "    \"time\": xxx,              (numeric) The transaction time in seconds since epoch (Jan 1 1970 GMT).\n"
            "    \"timereceived\": xxx,      (numeric) The time received in seconds since epoch (Jan 1 1970 GMT). Available for 'send' and 'receive' category of transactions.\n"
            "    \"bip125-replaceable\": \"yes|no|unknown\",  (string) Whether this transaction could be replaced due to BIP125 (replace-by-fee);\n"
            "                                                   may be unknown for unconfirmed transactions not in the mempool\n"
            "    \"abandoned\": xxx,         (bool) 'true' if the transaction has been abandoned (inputs are respendable). Only available for the 'send' category of transactions.\n"
            "    \"comment\": \"...\",       (string) If a comment is associated with the transaction.\n"
            "    \"label\" : \"label\"       (string) A comment for the address/transaction, if any\n"
            "    \"to\": \"...\",            (string) If a comment to is associated with the transaction.\n"
             "  ],\n"
            "  \"lastblock\": \"lastblockhash\"     (string) The hash of the last block\n"
            "}\n"
            "\nExamples:\n"
            + HelpExampleCli("listsinceblock", "")
            + HelpExampleCli("listsinceblock", "\"000000000000000bacf66f7497b7dc45ef753ee9a7d38571037cdb1a57f663ad\" 6")
            + HelpExampleRpc("listsinceblock", "\"000000000000000bacf66f7497b7dc45ef753ee9a7d38571037cdb1a57f663ad\", 6")
        );

    LOCK2(cs_main, pwallet->cs_wallet);

    const CBlockIndex *pindex = NULL;
    int target_confirms = 1;
    isminefilter filter = ISMINE_SPENDABLE;

    if (request.params.size() > 0)
    {
        uint256 blockId;

        blockId.SetHex(request.params[0].get_str());
        BlockMap::iterator it = mapBlockIndex.find(blockId);
        if (it != mapBlockIndex.end())
        {
            pindex = it->second;
            if (chainActive[pindex->nHeight] != pindex)
            {
                // the block being asked for is a part of a deactivated chain;
                // we don't want to depend on its perceived height in the block
                // chain, we want to instead use the last common ancestor
                pindex = chainActive.FindFork(pindex);
            }
        }
        else
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid blockhash");
    }

    if (request.params.size() > 1)
    {
        target_confirms = request.params[1].get_int();

        if (target_confirms < 1)
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter");
    }

    if (request.params.size() > 2 && request.params[2].get_bool())
    {
        filter = filter | ISMINE_WATCH_ONLY;
    }

    int depth = pindex ? (1 + chainActive.Height() - pindex->nHeight) : -1;

    UniValue transactions(UniValue::VARR);

    for (const std::pair<const uint256, CWalletTx>& pairWtx : pwallet->mapWallet) {
        CWalletTx tx = pairWtx.second;

        if (depth == -1 || tx.GetDepthInMainChain() < depth)
            ListTransactions(pwallet, tx, "*", 0, true, transactions, filter);
    }

    CBlockIndex *pblockLast = chainActive[chainActive.Height() + 1 - target_confirms];
    uint256 lastblock = pblockLast ? pblockLast->GetBlockHash() : uint256();

    UniValue ret(UniValue::VOBJ);
    ret.push_back(Pair("transactions", transactions));
    ret.push_back(Pair("lastblock", lastblock.GetHex()));

    return ret;
}

UniValue gettransaction(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() < 1 || request.params.size() > 2)
        throw std::runtime_error(
            "gettransaction \"txid\" ( include_watchonly )\n"
            "\nGet detailed information about in-wallet transaction <txid>\n"
            "\nArguments:\n"
            "1. \"txid\"                  (string, required) The transaction id\n"
            "2. \"include_watchonly\"     (bool, optional, default=false) Whether to include watch-only addresses in balance calculation and details[]\n"
            "\nResult:\n"
            "{\n"
            "  \"amount\" : x.xxx,        (numeric) The transaction amount in " + CURRENCY_UNIT + "\n"
            "  \"fee\": x.xxx,            (numeric) The amount of the fee in " + CURRENCY_UNIT + ". This is negative and only available for the \n"
            "                              'send' category of transactions.\n"
            "  \"confirmations\" : n,     (numeric) The number of confirmations\n"
            "  \"instantlock\" : true|false, (bool) Current transaction lock state\n"
            "  \"chainlock\" : true|false, (bool) The state of the corresponding block chainlock\n"
            "  \"confirmations\" : n,     (numeric) The number of blockchain confirmations\n"
            "  \"blockhash\" : \"hash\",  (string) The block hash\n"
            "  \"blockindex\" : xx,       (numeric) The index of the transaction in the block that includes it\n"
            "  \"blocktime\" : ttt,       (numeric) The time in seconds since epoch (1 Jan 1970 GMT)\n"
            "  \"txid\" : \"transactionid\",   (string) The transaction id.\n"
            "  \"time\" : ttt,            (numeric) The transaction time in seconds since epoch (1 Jan 1970 GMT)\n"
            "  \"timereceived\" : ttt,    (numeric) The time received in seconds since epoch (1 Jan 1970 GMT)\n"
            "  \"bip125-replaceable\": \"yes|no|unknown\",  (string) Whether this transaction could be replaced due to BIP125 (replace-by-fee);\n"
            "                                                   may be unknown for unconfirmed transactions not in the mempool\n"
            "  \"details\" : [\n"
            "    {\n"
            "      \"account\" : \"accountname\",  (string) DEPRECATED. The account name involved in the transaction, can be \"\" for the default account.\n"
            "      \"address\" : \"firoaddress\",   (string) The Firo address involved in the transaction\n"
            "      \"category\" : \"send|receive\",    (string) The category, either 'send' or 'receive'\n"
            "      \"amount\" : x.xxx,                 (numeric) The amount in " + CURRENCY_UNIT + "\n"
            "      \"label\" : \"label\",              (string) A comment for the address/transaction, if any\n"
            "      \"vout\" : n,                       (numeric) the vout value\n"
            "      \"fee\": x.xxx,                     (numeric) The amount of the fee in " + CURRENCY_UNIT + ". This is negative and only available for the \n"
            "                                           'send' category of transactions.\n"
            "      \"abandoned\": xxx                  (bool) 'true' if the transaction has been abandoned (inputs are respendable). Only available for the \n"
            "                                           'send' category of transactions.\n"
            "    }\n"
            "    ,...\n"
            "  ],\n"
            "  \"hex\" : \"data\"         (string) Raw data for transaction\n"
            "}\n"

            "\nExamples:\n"
            + HelpExampleCli("gettransaction", "\"1075db55d416d3ca199f55b6084e2115b9345e16c5cf302fc80e9d5fbf5d48d\"")
            + HelpExampleCli("gettransaction", "\"1075db55d416d3ca199f55b6084e2115b9345e16c5cf302fc80e9d5fbf5d48d\" true")
            + HelpExampleRpc("gettransaction", "\"1075db55d416d3ca199f55b6084e2115b9345e16c5cf302fc80e9d5fbf5d48d\"")
        );

    LOCK2(cs_main, pwallet->cs_wallet);

    uint256 hash;
    hash.SetHex(request.params[0].get_str());

    isminefilter filter = ISMINE_SPENDABLE;
    if(request.params.size() > 1)
        if(request.params[1].get_bool())
            filter = filter | ISMINE_WATCH_ONLY;

    UniValue entry(UniValue::VOBJ);
    if (!pwallet->mapWallet.count(hash)) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid or non-wallet transaction id");
    }
    const CWalletTx& wtx = pwallet->mapWallet[hash];

    CAmount nCredit = wtx.GetCredit(filter);
    CAmount nDebit = wtx.GetDebit(filter);
    CAmount nNet = nCredit - nDebit;
    CAmount nFee = (wtx.IsFromMe(filter) ? wtx.tx->GetValueOut() - nDebit : 0);
    if (wtx.tx->IsSparkSpend()) {
        try {
            if (!wtx.tx->vin.empty() && !wtx.tx->vin[0].scriptSig.empty() &&
                wtx.tx->vin[0].scriptSig[0] == OP_SPATSSPEND) {
                nFee = -spark::GetSparkFee(*wtx.tx);
            } else {
                nFee = -spark::GetSparkSpendFee(*wtx.tx);
            }
        }
        catch (const std::exception &) {
            // do nothing
        }
    }

    entry.push_back(Pair("amount", ValueFromAmount(nNet - nFee)));

    if (wtx.IsFromMe(filter))
        entry.push_back(Pair("fee", ValueFromAmount(nFee)));

    WalletTxToJSON(wtx, entry);

    UniValue details(UniValue::VARR);
    ListTransactions(pwallet, wtx, "*", 0, false, details, filter);
    entry.push_back(Pair("details", details));

    std::string strHex = EncodeHexTx(static_cast<CTransaction>(wtx), RPCSerializationFlags());
    entry.push_back(Pair("hex", strHex));

    return entry;
}

UniValue abandontransaction(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() != 1)
        throw std::runtime_error(
            "abandontransaction \"txid\"\n"
            "\nMark in-wallet transaction <txid> as abandoned\n"
            "This will mark this transaction and all its in-wallet descendants as abandoned which will allow\n"
            "for their inputs to be respent.  It can be used to replace \"stuck\" or evicted transactions.\n"
            "It only works on transactions which are not included in a block and are not currently in the mempool.\n"
            "It has no effect on transactions which are already conflicted or abandoned.\n"
            "\nArguments:\n"
            "1. \"txid\"    (string, required) The transaction id\n"
            "\nResult:\n"
            "\nExamples:\n"
            + HelpExampleCli("abandontransaction", "\"1075db55d416d3ca199f55b6084e2115b9345e16c5cf302fc80e9d5fbf5d48d\"")
            + HelpExampleRpc("abandontransaction", "\"1075db55d416d3ca199f55b6084e2115b9345e16c5cf302fc80e9d5fbf5d48d\"")
        );

    LOCK2(cs_main, pwallet->cs_wallet);

    uint256 hash;
    hash.SetHex(request.params[0].get_str());

    if (!pwallet->mapWallet.count(hash)) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid or non-wallet transaction id");
    }
    if (!pwallet->AbandonTransaction(hash)) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Transaction not eligible for abandonment");
    }

    return NullUniValue;
}


UniValue backupwallet(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() != 1)
        throw std::runtime_error(
            "backupwallet \"destination\"\n"
            "\nSafely copies current wallet file to destination, which can be a directory or a path with filename.\n"
            "\nArguments:\n"
            "1. \"destination\"   (string) The destination directory or file\n"
            "\nExamples:\n"
            + HelpExampleCli("backupwallet", "\"backup.dat\"")
            + HelpExampleRpc("backupwallet", "\"backup.dat\"")
        );

    // WARNING: don't lock any mutexes here before calling into pwallet->BackupWallet() due to it can cause dead
    // lock. Here is the example scenario that will cause dead lock if we lock cs_wallet before calling into
    // pwallet->BackupWallet():
    //
    // 1. Other threads construct CWalletDB without locking cs_wallet. This is safe because CWalletDB is a thread safe.
    // 2. This RPC get invoked. Then it lock cs_wallet before calling into pwallet->BackupWallet().
    // 3. pwallet->BackupWallet() will loop until the CWalletDB in the step 1 closed.
    // 4. Thread in step 1 try to lock cs_wallet while CWalletDB still open but it will wait forever due to it already
    //    locked by this RPC.
    //
    // We don't need to worry about pwallet->BackupWallet() due to it already thread safe.

    std::string strDest = request.params[0].get_str();
    if (!pwallet->BackupWallet(strDest)) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Error: Wallet backup failed!");
    }

    return NullUniValue;
}


UniValue keypoolrefill(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() > 1)
        throw std::runtime_error(
            "keypoolrefill ( newsize )\n"
            "\nFills the keypool."
            + HelpRequiringPassphrase(pwallet) + "\n"
            "\nArguments\n"
            "1. newsize     (numeric, optional, default=100) The new keypool size\n"
            "\nExamples:\n"
            + HelpExampleCli("keypoolrefill", "")
            + HelpExampleRpc("keypoolrefill", "")
        );

    LOCK2(cs_main, pwallet->cs_wallet);

    // 0 is interpreted by TopUpKeyPool() as the default keypool size given by -keypool
    unsigned int kpSize = 0;
    if (request.params.size() > 0) {
        if (request.params[0].get_int() < 0)
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter, expected valid size.");
        kpSize = (unsigned int)request.params[0].get_int();
    }

    EnsureWalletIsUnlocked(pwallet);
    pwallet->TopUpKeyPool(kpSize);

    if (pwallet->GetKeyPoolSize() < kpSize) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Error refreshing keypool.");
    }

    return NullUniValue;
}


static void LockWallet(CWallet* pWallet, int64_t nRelockTime)
{
    LOCK(pWallet->cs_wallet);
    // Skip if this is not the most recent relock callback. walletpassphrase()
    // may have been called again in the meantime (extending the timeout), or
    // walletlock() may have already locked the wallet and reset nRelockTime.
    if (pWallet->nRelockTime != nRelockTime)
        return;
    pWallet->nRelockTime = 0;
    pWallet->Lock();
}

UniValue walletpassphrase(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (pwallet->IsCrypted() && (request.fHelp || request.params.size() != 2)) {
        throw std::runtime_error(
            "walletpassphrase \"passphrase\" timeout\n"
            "\nStores the wallet decryption key in memory for 'timeout' seconds.\n"
            "This is needed prior to performing transactions related to private keys such as sending firos\n"
            "\nArguments:\n"
            "1. \"passphrase\"     (string, required) The wallet passphrase\n"
            "2. timeout            (numeric, required) The time to keep the decryption key in seconds.\n"
            "\nNote:\n"
            "Issuing the walletpassphrase command while the wallet is already unlocked will set a new unlock\n"
            "time that overrides the old one.\n"
            "\nExamples:\n"
            "\nunlock the wallet for 60 seconds\n"
            + HelpExampleCli("walletpassphrase", "\"my pass phrase\" 60") +
            "\nLock the wallet again (before 60 seconds)\n"
            + HelpExampleCli("walletlock", "") +
            "\nAs json rpc call\n"
            + HelpExampleRpc("walletpassphrase", "\"my pass phrase\", 60")
        );
    }

    // Prevent concurrent walletpassphrase calls for the same wallet. Without
    // this, two overlapping calls can update nRelockTime and schedule the
    // relock timer in opposite orders, so the slower call installs the last
    // timer while the faster call owns nRelockTime. The stale callback then
    // does nothing (see LockWallet) and no timer is left, i.e. the wallet stays
    // unlocked past the requested timeout.
    //
    // This has to be a separate lock rather than cs_wallet, because it is held
    // across RPCRunLater() below, which blocks on the relock callback, which in
    // turn takes cs_wallet.
    LOCK(pwallet->cs_unlock);

    int64_t nSleepTime;
    int64_t nRelockTime;
    {
        LOCK2(cs_main, pwallet->cs_wallet);

        if (request.fHelp)
            return true;
        if (!pwallet->IsCrypted()) {
            throw JSONRPCError(RPC_WALLET_WRONG_ENC_STATE, "Error: running with an unencrypted wallet, but walletpassphrase was called.");
        }

        // Note that the walletpassphrase is stored in request.params[0] which is not mlock()ed
        SecureString strWalletPass;
        strWalletPass.reserve(100);
        // TODO: get rid of this .c_str() by implementing SecureString::operator=(std::string)
        // Alternately, find a way to make request.params[0] mlock()'d to begin with.
        strWalletPass = request.params[0].get_str().c_str();

        nSleepTime = request.params[1].get_int64();
        // Timeout cannot be negative, otherwise it will relock immediately
        if (nSleepTime < 0) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Timeout cannot be negative.");
        }
        // Clamp the timeout so GetTime() + nSleepTime cannot overflow
        // nRelockTime (same bound as upstream Bitcoin Core's MAX_SLEEP_TIME)
        constexpr int64_t MAX_SLEEP_TIME = 100000000;
        if (nSleepTime > MAX_SLEEP_TIME) {
            nSleepTime = MAX_SLEEP_TIME;
        }

        if (strWalletPass.length() > 0)
        {
            if (!pwallet->Unlock(strWalletPass)) {
                throw JSONRPCError(RPC_WALLET_PASSPHRASE_INCORRECT, "Error: The wallet passphrase entered was incorrect.");
            }
        }
        else
            throw std::runtime_error(
                "walletpassphrase <passphrase> <timeout>\n"
                "Stores the wallet decryption key in memory for <timeout> seconds.");

        pwallet->TopUpKeyPool();

        pwallet->nRelockTime = GetTime() + nSleepTime;
        nRelockTime = pwallet->nRelockTime;
    }

    // Schedule the relock *after* releasing cs_wallet, but still under cs_unlock.
    // RPCRunLater() erases any previously scheduled lockwallet timer, and
    // destroying a libevent timer blocks until that timer's callback has finished
    // executing. When the callback (LockWallet) happens to be running at that
    // moment it is itself waiting for cs_wallet, so holding the lock across this
    // call deadlocks the RPC worker against the HTTP event loop thread. Because
    // the RPC worker also holds cs_main, every other thread that needs cs_main
    // then piles up behind it and the whole node stops making progress.
    AssertLockNotHeld(pwallet->cs_wallet);
    RPCRunLater(strprintf("lockwallet(%s)", pwallet->strWalletFile), boost::bind(LockWallet, pwallet, nRelockTime), nSleepTime);

    return NullUniValue;
}


UniValue walletpassphrasechange(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (pwallet->IsCrypted() && (request.fHelp || request.params.size() != 2)) {
        throw std::runtime_error(
            "walletpassphrasechange \"oldpassphrase\" \"newpassphrase\"\n"
            "\nChanges the wallet passphrase from 'oldpassphrase' to 'newpassphrase'.\n"
            "\nArguments:\n"
            "1. \"oldpassphrase\"      (string) The current passphrase\n"
            "2. \"newpassphrase\"      (string) The new passphrase\n"
            "\nExamples:\n"
            + HelpExampleCli("walletpassphrasechange", "\"old one\" \"new one\"")
            + HelpExampleRpc("walletpassphrasechange", "\"old one\", \"new one\"")
        );
    }

    LOCK2(cs_main, pwallet->cs_wallet);

    if (request.fHelp)
        return true;
    if (!pwallet->IsCrypted()) {
        throw JSONRPCError(RPC_WALLET_WRONG_ENC_STATE, "Error: running with an unencrypted wallet, but walletpassphrasechange was called.");
    }

    // TODO: get rid of these .c_str() calls by implementing SecureString::operator=(std::string)
    // Alternately, find a way to make request.params[0] mlock()'d to begin with.
    SecureString strOldWalletPass;
    strOldWalletPass.reserve(100);
    strOldWalletPass = request.params[0].get_str().c_str();

    SecureString strNewWalletPass;
    strNewWalletPass.reserve(100);
    strNewWalletPass = request.params[1].get_str().c_str();

    if (strOldWalletPass.length() < 1 || strNewWalletPass.length() < 1)
        throw std::runtime_error(
            "walletpassphrasechange <oldpassphrase> <newpassphrase>\n"
            "Changes the wallet passphrase from <oldpassphrase> to <newpassphrase>.");

    if (!pwallet->ChangeWalletPassphrase(strOldWalletPass, strNewWalletPass)) {
        throw JSONRPCError(RPC_WALLET_PASSPHRASE_INCORRECT, "Error: The wallet passphrase entered was incorrect.");
    }

    return NullUniValue;
}


UniValue walletlock(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (pwallet->IsCrypted() && (request.fHelp || request.params.size() != 0)) {
        throw std::runtime_error(
            "walletlock\n"
            "\nRemoves the wallet encryption key from memory, locking the wallet.\n"
            "After calling this method, you will need to call walletpassphrase again\n"
            "before being able to call any methods which require the wallet to be unlocked.\n"
            "\nExamples:\n"
            "\nSet the passphrase for 2 minutes to perform a transaction\n"
            + HelpExampleCli("walletpassphrase", "\"my pass phrase\" 120") +
            "\nPerform a send (requires passphrase set)\n"
            + HelpExampleCli("sendtoaddress", "\"1M72Sfpbz1BPpXFHz9m3CdqATR44Jvaydd\" 1.0") +
            "\nClear the passphrase since we are done before 2 minutes is up\n"
            + HelpExampleCli("walletlock", "") +
            "\nAs json rpc call\n"
            + HelpExampleRpc("walletlock", "")
        );
    }

    LOCK2(cs_main, pwallet->cs_wallet);

    if (request.fHelp)
        return true;
    if (!pwallet->IsCrypted()) {
        throw JSONRPCError(RPC_WALLET_WRONG_ENC_STATE, "Error: running with an unencrypted wallet, but walletlock was called.");
    }

    pwallet->Lock();
    pwallet->nRelockTime = 0;

    return NullUniValue;
}


UniValue encryptwallet(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (!pwallet->IsCrypted() && (request.fHelp || request.params.size() != 1)) {
        throw std::runtime_error(
            "encryptwallet \"passphrase\"\n"
            "\nEncrypts the wallet with 'passphrase'. This is for first time encryption.\n"
            "After this, any calls that interact with private keys such as sending or signing \n"
            "will require the passphrase to be set prior the making these calls.\n"
            "Use the walletpassphrase call for this, and then walletlock call.\n"
            "If the wallet is already encrypted, use the walletpassphrasechange call.\n"
            "Note that this will shutdown the server.\n"
            "\nArguments:\n"
            "1. \"passphrase\"    (string) The pass phrase to encrypt the wallet with. It must be at least 1 character, but should be long.\n"
            "\nExamples:\n"
            "\nEncrypt you wallet\n"
            + HelpExampleCli("encryptwallet", "\"my pass phrase\"") +
            "\nNow set the passphrase to use the wallet, such as for signing or sending bitcoin\n"
            + HelpExampleCli("walletpassphrase", "\"my pass phrase\"") +
            "\nNow we can so something like sign\n"
            + HelpExampleCli("signmessage", "\"firoaddress\" \"test message\"") +
            "\nNow lock the wallet again by removing the passphrase\n"
            + HelpExampleCli("walletlock", "") +
            "\nAs a json rpc call\n"
            + HelpExampleRpc("encryptwallet", "\"my pass phrase\"")
        );
    }

    LOCK2(cs_main, pwallet->cs_wallet);

    if (request.fHelp)
        return true;
    if (pwallet->IsCrypted()) {
        throw JSONRPCError(RPC_WALLET_WRONG_ENC_STATE, "Error: running with an encrypted wallet, but encryptwallet was called.");
    }

    // TODO: get rid of this .c_str() by implementing SecureString::operator=(std::string)
    // Alternately, find a way to make request.params[0] mlock()'d to begin with.
    SecureString strWalletPass;
    strWalletPass.reserve(100);
    strWalletPass = request.params[0].get_str().c_str();

    if (strWalletPass.length() < 1)
        throw std::runtime_error(
            "encryptwallet <passphrase>\n"
            "Encrypts the wallet with <passphrase>.");

    if (!pwallet->EncryptWallet(strWalletPass)) {
        throw JSONRPCError(RPC_WALLET_ENCRYPTION_FAILED, "Error: Failed to encrypt the wallet.");
    }

    // BDB seems to have a bad habit of writing old data into
    // slack space in .dat files; that is bad if the old data is
    // unencrypted private keys. So:
    StartShutdown();

    return "wallet encrypted; Firo server stopping, restart to run with encrypted wallet.";
}

UniValue lockunspent(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() < 1 || request.params.size() > 2)
        throw std::runtime_error(
            "lockunspent unlock ([{\"txid\":\"txid\",\"vout\":n},...])\n"
            "\nUpdates list of temporarily unspendable outputs.\n"
            "Temporarily lock (unlock=false) or unlock (unlock=true) specified transaction outputs.\n"
            "If no transaction outputs are specified when unlocking then all current locked transaction outputs are unlocked.\n"
            "A locked transaction output will not be chosen by automatic coin selection, when spending bitcoins.\n"
            "Locks are stored in memory only. Nodes start with zero locked outputs, and the locked output list\n"
            "is always cleared (by virtue of process exit) when a node stops or fails.\n"
            "Also see the listunspent call\n"
            "\nArguments:\n"
            "1. unlock            (boolean, required) Whether to unlock (true) or lock (false) the specified transactions\n"
            "2. \"transactions\"  (string, optional) A json array of objects. Each object the txid (string) vout (numeric)\n"
            "     [           (json array of json objects)\n"
            "       {\n"
            "         \"txid\":\"id\",    (string) The transaction id\n"
            "         \"vout\": n         (numeric) The output number\n"
            "       }\n"
            "       ,...\n"
            "     ]\n"

            "\nResult:\n"
            "true|false    (boolean) Whether the command was successful or not\n"

            "\nExamples:\n"
            "\nList the unspent transactions\n"
            + HelpExampleCli("listunspent", "") +
            "\nLock an unspent transaction\n"
            + HelpExampleCli("lockunspent", "false \"[{\\\"txid\\\":\\\"a08e6907dbbd3d809776dbfc5d82e371b764ed838b5655e72f463568df1aadf0\\\",\\\"vout\\\":1}]\"") +
            "\nList the locked transactions\n"
            + HelpExampleCli("listlockunspent", "") +
            "\nUnlock the transaction again\n"
            + HelpExampleCli("lockunspent", "true \"[{\\\"txid\\\":\\\"a08e6907dbbd3d809776dbfc5d82e371b764ed838b5655e72f463568df1aadf0\\\",\\\"vout\\\":1}]\"") +
            "\nAs a json rpc call\n"
            + HelpExampleRpc("lockunspent", "false, \"[{\\\"txid\\\":\\\"a08e6907dbbd3d809776dbfc5d82e371b764ed838b5655e72f463568df1aadf0\\\",\\\"vout\\\":1}]\"")
        );

    LOCK2(cs_main, pwallet->cs_wallet);

    if (request.params.size() == 1)
        RPCTypeCheck(request.params, boost::assign::list_of(UniValue::VBOOL));
    else
        RPCTypeCheck(request.params, boost::assign::list_of(UniValue::VBOOL)(UniValue::VARR));

    bool fUnlock = request.params[0].get_bool();

    if (request.params.size() == 1) {
        if (fUnlock)
            pwallet->UnlockAllCoins();
        return true;
    }

    UniValue outputs = request.params[1].get_array();
    for (unsigned int idx = 0; idx < outputs.size(); idx++) {
        const UniValue& output = outputs[idx];
        if (!output.isObject())
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter, expected object");
        const UniValue& o = output.get_obj();

        RPCTypeCheckObj(o,
            {
                {"txid", UniValueType(UniValue::VSTR)},
                {"vout", UniValueType(UniValue::VNUM)},
            });

        std::string txid = find_value(o, "txid").get_str();
        if (!IsHex(txid))
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter, expected hex txid");

        int nOutput = find_value(o, "vout").get_int();
        if (nOutput < 0)
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter, vout must be positive");

        COutPoint outpt(uint256S(txid), nOutput);

        if (fUnlock)
            pwallet->UnlockCoin(outpt);
        else
            pwallet->LockCoin(outpt);
    }

    return true;
}

UniValue listlockunspent(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() > 0)
        throw std::runtime_error(
            "listlockunspent\n"
            "\nReturns list of temporarily unspendable outputs.\n"
            "See the lockunspent call to lock and unlock transactions for spending.\n"
            "\nResult:\n"
            "[\n"
            "  {\n"
            "    \"txid\" : \"transactionid\",     (string) The transaction id locked\n"
            "    \"vout\" : n                      (numeric) The vout value\n"
            "  }\n"
            "  ,...\n"
            "]\n"
            "\nExamples:\n"
            "\nList the unspent transactions\n"
            + HelpExampleCli("listunspent", "") +
            "\nLock an unspent transaction\n"
            + HelpExampleCli("lockunspent", "false \"[{\\\"txid\\\":\\\"a08e6907dbbd3d809776dbfc5d82e371b764ed838b5655e72f463568df1aadf0\\\",\\\"vout\\\":1}]\"") +
            "\nList the locked transactions\n"
            + HelpExampleCli("listlockunspent", "") +
            "\nUnlock the transaction again\n"
            + HelpExampleCli("lockunspent", "true \"[{\\\"txid\\\":\\\"a08e6907dbbd3d809776dbfc5d82e371b764ed838b5655e72f463568df1aadf0\\\",\\\"vout\\\":1}]\"") +
            "\nAs a json rpc call\n"
            + HelpExampleRpc("listlockunspent", "")
        );

    LOCK2(cs_main, pwallet->cs_wallet);

    std::vector<COutPoint> vOutpts;
    pwallet->ListLockedCoins(vOutpts);

    UniValue ret(UniValue::VARR);

    BOOST_FOREACH(COutPoint &outpt, vOutpts) {
        UniValue o(UniValue::VOBJ);

        o.push_back(Pair("txid", outpt.hash.GetHex()));
        o.push_back(Pair("vout", (int)outpt.n));
        ret.push_back(o);
    }

    return ret;
}

UniValue settxfee(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
	return NullUniValue;
    }

    if (request.fHelp || request.params.size() < 1 || request.params.size() > 1)
        throw std::runtime_error(
            "settxfee amount\n"
            "\nSet the transaction fee per kB. Overwrites the paytxfee parameter.\n"
            "\nArguments:\n"
            "1. amount         (numeric or string, required) The transaction fee in " + CURRENCY_UNIT + "/kB\n"
            "\nResult\n"
            "true|false        (boolean) Returns true if successful\n"
            "\nExamples:\n"
            + HelpExampleCli("settxfee", "0.00000001 FIRO")
            + HelpExampleRpc("settxfee", "0.00000001 FIRO")
        );

    LOCK2(cs_main, pwallet->cs_wallet);

    // Amount
    CAmount nAmount = AmountFromValue(request.params[0]);

    payTxFee = CFeeRate(nAmount, 1000);
    return true;
}

UniValue getwalletinfo(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() != 0)
        throw std::runtime_error(
            "getwalletinfo\n"
            "Returns an object containing various wallet state info.\n"
            "\nResult:\n"
            "{\n"
            "  \"walletversion\": xxxxx,       (numeric) the wallet version\n"
            "  \"balance\": xxxxxxx,           (numeric) the total confirmed balance of the wallet in " + CURRENCY_UNIT + "\n"
            "  \"unconfirmed_balance\": xxx,   (numeric) the total unconfirmed balance of the wallet in " + CURRENCY_UNIT + "\n"
            "  \"immature_balance\": xxxxxx,   (numeric) the total immature balance of the wallet in " + CURRENCY_UNIT + "\n"
            "  \"txcount\": xxxxxxx,           (numeric) the total number of transactions in the wallet\n"
            "  \"keypoololdest\": xxxxxx,      (numeric) the timestamp (seconds since Unix epoch) of the oldest pre-generated key in the key pool\n"
            "  \"keypoolsize\": xxxx,          (numeric) how many new keys are pre-generated\n"
            "  \"unlocked_until\": ttt,        (numeric) the timestamp in seconds since epoch (midnight Jan 1 1970 GMT) that the wallet is unlocked for transfers, or 0 if the wallet is locked\n"
            "  \"paytxfee\": x.xxxx,           (numeric) the transaction fee configuration, set in " + CURRENCY_UNIT + "/kB\n"
            "  \"hdmasterkeyid\": \"<hash160>\" (string) the Hash160 of the HD master pubkey\n"
            "}\n"
            "\nExamples:\n"
            + HelpExampleCli("getwalletinfo", "")
            + HelpExampleRpc("getwalletinfo", "")
        );

    LOCK2(cs_main, pwallet->cs_wallet);

    UniValue obj(UniValue::VOBJ);
    obj.push_back(Pair("walletversion", pwallet->GetVersion()));
    obj.push_back(Pair("balance",       ValueFromAmount(pwallet->GetBalance())));
    obj.push_back(Pair("unconfirmed_balance", ValueFromAmount(pwallet->GetUnconfirmedBalance())));
    obj.push_back(Pair("immature_balance",    ValueFromAmount(pwallet->GetImmatureBalance())));
    obj.push_back(Pair("txcount",       (int)pwallet->mapWallet.size()));
    obj.push_back(Pair("keypoololdest", pwallet->GetOldestKeyPoolTime()));
    obj.push_back(Pair("keypoolsize",   (int)pwallet->GetKeyPoolSize()));
    if (pwallet->IsCrypted()) {
        obj.push_back(Pair("unlocked_until", pwallet->nRelockTime));
    }
    obj.push_back(Pair("paytxfee",      ValueFromAmount(payTxFee.GetFeePerK())));
    CKeyID masterKeyID = pwallet->GetHDChain().masterKeyID;
    if (!masterKeyID.IsNull())
         obj.push_back(Pair("hdmasterkeyid", masterKeyID.GetHex()));
    return obj;
}

UniValue resendwallettransactions(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() != 0)
        throw std::runtime_error(
            "resendwallettransactions\n"
            "Immediately re-broadcast unconfirmed wallet transactions to all peers.\n"
            "Intended only for testing; the wallet code periodically re-broadcasts\n"
            "automatically.\n"
            "Returns array of transaction ids that were re-broadcast.\n"
            );

    if (!g_connman)
        throw JSONRPCError(RPC_CLIENT_P2P_DISABLED, "Error: Peer-to-peer functionality missing or disabled");

    LOCK2(cs_main, pwallet->cs_wallet);

    std::vector<uint256> txids = pwallet->ResendWalletTransactionsBefore(GetTime(), g_connman.get());
    UniValue result(UniValue::VARR);
    BOOST_FOREACH(const uint256& txid, txids)
    {
        result.push_back(txid.ToString());
    }
    return result;
}

UniValue listunspent(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() > 4)
        throw std::runtime_error(
            "listunspent ( minconf maxconf  [\"addresses\",...] [include_unsafe] )\n"
            "\nReturns array of unspent transaction outputs\n"
            "with between minconf and maxconf (inclusive) confirmations.\n"
            "Optionally filter to only include txouts paid to specified addresses.\n"
            "\nArguments:\n"
            "1. minconf          (numeric, optional, default=1) The minimum confirmations to filter\n"
            "2. maxconf          (numeric, optional, default=9999999) The maximum confirmations to filter\n"
            "3. \"addresses\"    (string) A json array of Firo addresses to filter\n"
            "    [\n"
            "      \"address\"   (string) Firo address\n"
            "      ,...\n"
            "    ]\n"
            "4. include_unsafe (bool, optional, default=true) Include outputs that are not safe to spend\n"
            "                  because they come from unconfirmed untrusted transactions or unconfirmed\n"
            "                  replacement transactions (cases where we are less sure that a conflicting\n"
            "                  transaction won't be mined).\n"
            "\nResult\n"
            "[                   (array of json object)\n"
            "  {\n"
            "    \"txid\" : \"txid\",          (string) the transaction id \n"
            "    \"vout\" : n,               (numeric) the vout value\n"
            "    \"address\" : \"address\",    (string) the Firo address\n"
            "    \"account\" : \"account\",    (string) DEPRECATED. The associated account, or \"\" for the default account\n"
            "    \"scriptPubKey\" : \"key\",   (string) the script key\n"
            "    \"amount\" : x.xxx,         (numeric) the transaction output amount in " + CURRENCY_UNIT + "\n"
            "    \"confirmations\" : n,      (numeric) The number of confirmations\n"
            "    \"redeemScript\" : n        (string) The redeemScript if scriptPubKey is P2SH\n"
            "    \"spendable\" : xxx,        (bool) Whether we have the private keys to spend this output\n"
            "    \"solvable\" : xxx          (bool) Whether we know how to spend this output, ignoring the lack of keys\n"
            "  }\n"
            "  ,...\n"
            "]\n"

            "\nExamples\n"
            + HelpExampleCli("listunspent", "")
            + HelpExampleCli("listunspent", "6 9999999 \"[\\\"1PGFqEzfmQch1gKD3ra4k18PNj3tTUUSqg\\\",\\\"1LtvqCaApEdUGFkpKMM4MstjcaL4dKg8SP\\\"]\"")
            + HelpExampleRpc("listunspent", "6, 9999999 \"[\\\"1PGFqEzfmQch1gKD3ra4k18PNj3tTUUSqg\\\",\\\"1LtvqCaApEdUGFkpKMM4MstjcaL4dKg8SP\\\"]\"")
        );

    int nMinDepth = 1;
    if (request.params.size() > 0 && !request.params[0].isNull()) {
        RPCTypeCheckArgument(request.params[0], UniValue::VNUM);
        nMinDepth = request.params[0].get_int();
    }

    int nMaxDepth = 9999999;
    if (request.params.size() > 1 && !request.params[1].isNull()) {
        RPCTypeCheckArgument(request.params[1], UniValue::VNUM);
        nMaxDepth = request.params[1].get_int();
    }

    std::set<CBitcoinAddress> setAddress;
    if (request.params.size() > 2 && !request.params[2].isNull()) {
        RPCTypeCheckArgument(request.params[2], UniValue::VARR);
        UniValue inputs = request.params[2].get_array();
        for (unsigned int idx = 0; idx < inputs.size(); idx++) {
            const UniValue& input = inputs[idx];
            CBitcoinAddress address(input.get_str());
            if (!address.IsValid())
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, std::string("Invalid Firo address: ")+input.get_str());
            if (setAddress.count(address))
                throw JSONRPCError(RPC_INVALID_PARAMETER, std::string("Invalid parameter, duplicated address: ")+input.get_str());
           setAddress.insert(address);
        }
    }

    bool include_unsafe = true;
    if (request.params.size() > 3 && !request.params[3].isNull()) {
        RPCTypeCheckArgument(request.params[3], UniValue::VBOOL);
        include_unsafe = request.params[3].get_bool();
    }

    UniValue results(UniValue::VARR);
    std::vector<COutput> vecOutputs;
    assert(pwallet != NULL);
    LOCK2(cs_main, pwallet->cs_wallet);
    pwallet->AvailableCoins(vecOutputs, !include_unsafe, NULL, true);
    BOOST_FOREACH(const COutput& out, vecOutputs) {
        if (out.nDepth < nMinDepth || out.nDepth > nMaxDepth)
            continue;

        CTxDestination address;
        const CScript& scriptPubKey = out.tx->tx->vout[out.i].scriptPubKey;
        bool fValidAddress = ExtractDestination(scriptPubKey, address);

        if (setAddress.size() && (!fValidAddress || !setAddress.count(address)))
            continue;

        UniValue entry(UniValue::VOBJ);
        entry.push_back(Pair("txid", out.tx->GetHash().GetHex()));
        entry.push_back(Pair("vout", out.i));

        if (fValidAddress) {
            entry.push_back(Pair("address", CBitcoinAddress(address).ToString()));

            if (pwallet->mapAddressBook.count(address)) {
                entry.push_back(Pair("account", pwallet->mapAddressBook[address].name));
            }

            if (scriptPubKey.IsPayToScriptHash()) {
                const CScriptID& hash = boost::get<CScriptID>(address);
                CScript redeemScript;
                if (pwallet->GetCScript(hash, redeemScript)) {
                    entry.push_back(Pair("redeemScript", HexStr(redeemScript.begin(), redeemScript.end())));
                }
            }
        }

        entry.push_back(Pair("scriptPubKey", HexStr(scriptPubKey.begin(), scriptPubKey.end())));
        entry.push_back(Pair("amount", ValueFromAmount(out.tx->tx->vout[out.i].nValue)));
        entry.push_back(Pair("confirmations", out.nDepth));
        entry.push_back(Pair("spendable", out.fSpendable));
        entry.push_back(Pair("solvable", out.fSolvable));
        results.push_back(entry);
    }

    return results;
}

UniValue fundrawtransaction(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() < 1 || request.params.size() > 2)
        throw std::runtime_error(
                            "fundrawtransaction \"hexstring\" ( options )\n"
                            "\nAdd inputs to a transaction until it has enough in value to meet its out value.\n"
                            "This will not modify existing inputs, and will add at most one change output to the outputs.\n"
                            "No existing outputs will be modified unless \"subtractFeeFromOutputs\" is specified.\n"
                            "Note that inputs which were signed may need to be resigned after completion since in/outputs have been added.\n"
                            "The inputs added will not be signed, use signrawtransaction for that.\n"
                            "Note that all existing inputs must have their previous output transaction be in the wallet.\n"
                            "Note that all inputs selected must be of standard form and P2SH scripts must be\n"
                            "in the wallet using importaddress or addmultisigaddress (to calculate fees).\n"
                            "You can see whether this is the case by checking the \"solvable\" field in the listunspent output.\n"
                            "Only pay-to-pubkey, multisig, and P2SH versions thereof are currently supported for watch-only\n"
                            "\nArguments:\n"
                            "1. \"hexstring\"           (string, required) The hex string of the raw transaction\n"
                            "2. options                 (object, optional)\n"
                            "   {\n"
                            "     \"changeAddress\"          (string, optional, default pool address) The Firo address to receive the change\n"
                            "     \"changePosition\"         (numeric, optional, default random) The index of the change output\n"
                            "     \"includeWatching\"        (boolean, optional, default false) Also select inputs which are watch only\n"
                            "     \"lockUnspents\"           (boolean, optional, default false) Lock selected unspent outputs\n"
                            "     \"reserveChangeKey\"       (boolean, optional, default true) Reserves the change output key from the keypool\n"
                            "     \"feeRate\"                (numeric, optional, default not set: makes wallet determine the fee) Set a specific feerate (" + CURRENCY_UNIT + " per KB)\n"
                            "     \"subtractFeeFromOutputs\" (array, optional) A json array of integers.\n"
                            "                              The fee will be equally deducted from the amount of each specified output.\n"
                            "                              The outputs are specified by their zero-based index, before any change output is added.\n"
                            "                              Those recipients will receive less bitcoins than you enter in their corresponding amount field.\n"
                            "                              If no outputs are specified here, the sender pays the fee.\n"
                            "                                  [vout_index,...]\n"
                            "   }\n"
                            "                         for backward compatibility: passing in a true instead of an object will result in {\"includeWatching\":true}\n"
                            "\nResult:\n"
                            "{\n"
                            "  \"hex\":       \"value\", (string)  The resulting raw transaction (hex-encoded string)\n"
                            "  \"fee\":       n,         (numeric) Fee in " + CURRENCY_UNIT + " the resulting transaction pays\n"
                            "  \"changepos\": n          (numeric) The position of the added change output, or -1\n"
                            "}\n"
                            "\nExamples:\n"
                            "\nCreate a transaction with no inputs\n"
                            + HelpExampleCli("createrawtransaction", "\"[]\" \"{\\\"myaddress\\\":0.01}\"") +
                            "\nAdd sufficient unsigned inputs to meet the output value\n"
                            + HelpExampleCli("fundrawtransaction", "\"rawtransactionhex\"") +
                            "\nSign the transaction\n"
                            + HelpExampleCli("signrawtransaction", "\"fundedtransactionhex\"") +
                            "\nSend the transaction\n"
                            + HelpExampleCli("sendrawtransaction", "\"signedtransactionhex\"")
                            );

    RPCTypeCheck(request.params, boost::assign::list_of(UniValue::VSTR));

    CTxDestination changeAddress = CNoDestination();
    int changePosition = -1;
    bool includeWatching = false;
    bool lockUnspents = false;
    bool reserveChangeKey = true;
    CFeeRate feeRate = CFeeRate(0);
    bool overrideEstimatedFeerate = false;
    UniValue subtractFeeFromOutputs;
    std::set<int> setSubtractFeeFromOutputs;

    if (request.params.size() > 1) {
      if (request.params[1].type() == UniValue::VBOOL) {
        // backward compatibility bool only fallback
        includeWatching = request.params[1].get_bool();
      }
      else {
        RPCTypeCheck(request.params, boost::assign::list_of(UniValue::VSTR)(UniValue::VOBJ));

        UniValue options = request.params[1];

        RPCTypeCheckObj(options,
            {
                {"changeAddress", UniValueType(UniValue::VSTR)},
                {"changePosition", UniValueType(UniValue::VNUM)},
                {"includeWatching", UniValueType(UniValue::VBOOL)},
                {"lockUnspents", UniValueType(UniValue::VBOOL)},
                {"reserveChangeKey", UniValueType(UniValue::VBOOL)},
                {"feeRate", UniValueType()}, // will be checked below
                {"subtractFeeFromOutputs", UniValueType(UniValue::VARR)},
            },
            true, true);

        if (options.exists("changeAddress")) {
            CBitcoinAddress address(options["changeAddress"].get_str());

            if (!address.IsValid())
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "changeAddress must be a valid Firo address");

            changeAddress = address.Get();
        }

        if (options.exists("changePosition"))
            changePosition = options["changePosition"].get_int();

        if (options.exists("includeWatching"))
            includeWatching = options["includeWatching"].get_bool();

        if (options.exists("lockUnspents"))
            lockUnspents = options["lockUnspents"].get_bool();

        if (options.exists("reserveChangeKey"))
            reserveChangeKey = options["reserveChangeKey"].get_bool();

        if (options.exists("feeRate"))
        {
            feeRate = CFeeRate(AmountFromValue(options["feeRate"]));
            overrideEstimatedFeerate = true;
        }

        if (options.exists("subtractFeeFromOutputs"))
            subtractFeeFromOutputs = options["subtractFeeFromOutputs"].get_array();
      }
    }

    // parse hex string from parameter
    CMutableTransaction tx;
    if (!DecodeHexTx(tx, request.params[0].get_str(), true))
        throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "TX decode failed");

    if (tx.vout.size() == 0)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "TX must have at least one output");

    if (changePosition != -1 && (changePosition < 0 || (unsigned int)changePosition > tx.vout.size()))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "changePosition out of bounds");

    for (unsigned int idx = 0; idx < subtractFeeFromOutputs.size(); idx++) {
        int pos = subtractFeeFromOutputs[idx].get_int();
        if (setSubtractFeeFromOutputs.count(pos))
            throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Invalid parameter, duplicated position: %d", pos));
        if (pos < 0)
            throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Invalid parameter, negative position: %d", pos));
        if (pos >= int(tx.vout.size()))
            throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Invalid parameter, position too large: %d", pos));
        setSubtractFeeFromOutputs.insert(pos);
    }

    CAmount nFeeOut;
    std::string strFailReason;

    if (!pwallet->FundTransaction(tx, nFeeOut, overrideEstimatedFeerate, feeRate, changePosition, strFailReason, includeWatching, lockUnspents, setSubtractFeeFromOutputs, reserveChangeKey, changeAddress)) {
        throw JSONRPCError(RPC_INTERNAL_ERROR, strFailReason);
    }

    UniValue result(UniValue::VOBJ);
    result.push_back(Pair("hex", EncodeHexTx(tx)));
    result.push_back(Pair("changepos", changePosition));
    result.push_back(Pair("fee", ValueFromAmount(nFeeOut)));

    return result;
}

static CScript SparkMintOutputScript(const CWallet* pwallet, const CSparkMintMeta& meta)
{
    if (meta.coin != spark::Coin()) {
        try {
            CDataStream serialized(SER_NETWORK, PROTOCOL_VERSION);
            serialized << meta.coin;
            opcodetype opcode = OP_SPARKMINT;
            if (meta.type == spark::COIN_TYPE_SPEND || meta.type == spark::COIN_TYPE_SPEND_V2)
                opcode = OP_SPARKSMINT;
            else if (meta.IsSpats())
                opcode = OP_SPATSMINT;
            CScript script;
            script << opcode;
            script.insert(script.end(), serialized.begin(), serialized.end());
            return script;
        } catch (const std::exception&) {
        }
    }

    const spark::Coin expected = pwallet->sparkWallet->getCoinFromMeta(meta);
    CTransactionRef tx;
    {
        LOCK2(cs_main, pwallet->cs_wallet);
        if (const CWalletTx* wtx = pwallet->GetWalletTx(meta.txid))
            tx = wtx->tx;
    }
    if (!tx) {
        uint256 hashBlock;
        if (!GetTransaction(meta.txid, tx, Params().GetConsensus(), hashBlock))
            return CScript();
    }
    for (const CTxOut& txout : tx->vout) {
        if (!txout.scriptPubKey.IsSparkMintType())
            continue;
        spark::Coin parsed(spark::Params::get_default());
        try {
            spark::ParseSparkMintCoin(txout.scriptPubKey, parsed);
        } catch (const std::bad_alloc&) {
            throw;
        } catch (const std::exception&) {
            continue;
        }
        if (parsed == expected)
            return txout.scriptPubKey;
    }
    return CScript();
}

UniValue listunspentsparkmints(const std::pair<Scalar, Scalar>& identifier, const CWallet* pwallet, std::optional<int> assetPrecision = std::nullopt)
{
    UniValue results(UniValue::VARR);
    std::list<CSparkMintMeta> coins = pwallet->sparkWallet->GetAvailableSparkCoins(identifier);

    BOOST_FOREACH(const auto& coin, coins)
    {
        UniValue entry(UniValue::VOBJ);
        entry.push_back(Pair("txid", coin.txid.GetHex()));
        entry.push_back(Pair("nHeight", coin.nHeight));
        entry.push_back(Pair("memo", coin.memo));

        const CScript script = SparkMintOutputScript(pwallet, coin);
        entry.push_back(Pair("scriptPubKey", HexStr(script.begin(), script.end())));
        if (assetPrecision)
            entry.push_back(Pair("amount", FormatAssetAmount(coin.v, *assetPrecision)));
        else
            entry.push_back(Pair("amount", ValueFromAmount(coin.v)));
        entry.push_back(Pair("coin", coin.coin.getHash().GetHex()));
        results.push_back(entry);
    }

    return results;
}

UniValue listunspentsparkmints(const JSONRPCRequest& request) {
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() != 0) {
        throw std::runtime_error(
                "listunspentsparkmints\n"
                "\nList this wallet's unspent private FIRO coins.\n"
                "The wallet must be unlocked. Spark asset coins are not included;\n"
                "use listunspentspatsmints for those.\n"
                "\nResult:\n"
                "[\n"
                "  {\n"
                "    \"txid\": \"hex\",          (string) Mint transaction id\n"
                "    \"nHeight\": n,            (numeric) Block height of the confirmed coin\n"
                "    \"memo\": \"text\",          (string)\n"
                "    \"scriptPubKey\": \"hex\",   (string)\n"
                "    \"amount\": n,             (numeric) FIRO amount\n"
                "    \"coin\": \"hex\"            (string) Coin hash\n"
                "  },\n"
                "  ...\n"
                "]\n"
                "\nExamples:\n"
                + HelpExampleCli("listunspentsparkmints", "")
                + HelpExampleRpc("listunspentsparkmints", "")
        );
    }

    if (pwallet->IsLocked()) {
        throw JSONRPCError(RPC_WALLET_UNLOCK_NEEDED,
                           "Error: Please enter the wallet passphrase with walletpassphrase first.");
    }

    EnsureSparkWalletIsAvailable();
    assert(pwallet != NULL);

    std::pair<Scalar, Scalar> identifier = std::make_pair(Scalar(uint64_t(0)), Scalar(uint64_t(0)));
    return listunspentsparkmints(identifier, pwallet);
}

UniValue listunspentspatsmints(const JSONRPCRequest& request) {
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() != 2) {
        throw std::runtime_error(
                "listunspentspatsmints a iota\n"
                "\nList this wallet's unspent private coins of one registered Spark asset.\n"
                "FIRO coins are not included; use listunspentsparkmints for those.\n"
                "The wallet must be unlocked. Mint those coins with mintspats.\n"
                "Spend them with spendspark, passing the same a and iota. There is no separate SPATS spend call.\n"
                "a is assetType and iota is identifier from listsparkassets.\n"
                "iota is 0 for a fungible asset and the NFT identifier otherwise.\n"
                "amount uses that asset's precision, the same amount mintspats, spendspark, and listsparkassets use.\n"
                "\nArguments:\n"
                "1. a                   (numeric, required) Asset type\n"
                "2. iota                (numeric, required) Asset identifier\n"
                "\nResult:\n"
                "[\n"
                "  {\n"
                "    \"txid\": \"hex\",           (string) Mint transaction id\n"
                "    \"nHeight\": n,            (numeric) Block height of the confirmed coin\n"
                "    \"memo\": \"text\",          (string)\n"
                "    \"scriptPubKey\": \"hex\",   (string)\n"
                "    \"amount\": \"x.xx\",        (string) Amount in the asset's registered precision\n"
                "    \"coin\": \"hex\"            (string) Coin hash\n"
                "  },\n"
                "  ...\n"
                "]\n"
                "\nExamples:\n"
                "\nList unspent coins of asset type 1, fungible identifier 0:\n"
                + HelpExampleCli("listunspentspatsmints", "1 0")
                + HelpExampleRpc("listunspentspatsmints", "1, 0")
                + "\nSpend 0.50 display units of that same asset with spendspark:\n"
                + HelpExampleCli("spendspark", "'{\"sr1xtw3yd6v4ghgz873exv2r5nzfwryufxjzzz4xr48gl4jmh7fxml4568xr0nsdd7s4l5as2h50gakzjqrqpm7yrecne8ut8ylxzygj8klttsgm37tna4jk06acl2azph0dq4yxdqqgwa60\":{\"amount\":\"0.50\",\"a\":1,\"iota\":0}}'")
        );
    }

    if (pwallet->IsLocked()) {
        throw JSONRPCError(RPC_WALLET_UNLOCK_NEEDED,
                           "Error: Please enter the wallet passphrase with walletpassphrase first.");
    }

    EnsureSparkWalletIsAvailable();

    UniValue results(UniValue::VARR);
    assert(pwallet);

    Scalar a(request.params[0].get_uint64());
    Scalar iota(request.params[1].get_uint64());

    if (a.isZero())
        throw JSONRPCError(RPC_INVALID_PARAMETER, "a must be a Spark asset type, not 0. Use listunspentsparkmints for FIRO coins.");

    std::pair<Scalar, Scalar> identifier = std::make_pair(a, iota);
    return listunspentsparkmints(identifier, pwallet, RegisteredAssetPrecision(a));
}

UniValue listsparkmints(const std::pair<Scalar, Scalar>& identifier, const CWallet* pwallet, std::optional<int> assetPrecision = std::nullopt)
{
    UniValue results(UniValue::VARR);
    std::unordered_map<uint256, CSparkMintMeta> coins_ = pwallet->sparkWallet->getMintMap();

    // sort the result so you can easily compare when testing
    std::vector<std::pair<uint256, CSparkMintMeta> > coins;
    for (const auto& coin : coins_) {
        if (coin.second.MatchesMintList(identifier.first, identifier.second))
            coins.push_back(coin);
    }
    sort(coins.begin(), coins.end(),
         [](decltype(coins)::const_reference m1, decltype(coins)::const_reference m2)->bool {
             CDataStream ds1(SER_DISK, CLIENT_VERSION), ds2(SER_DISK, CLIENT_VERSION);
             ds1 << m1;
             ds2 << m2;
             return ds1.str() < ds2.str();
         });

    BOOST_FOREACH(const auto& coin, coins)
    {
        UniValue entry(UniValue::VOBJ);
        entry.push_back(Pair("txid", coin.second.txid.GetHex()));
        entry.push_back(Pair("nHeight", coin.second.nHeight));
        entry.push_back(Pair("nId", coin.second.nId));
        entry.push_back(Pair("isUsed", coin.second.isUsed));
        entry.push_back(Pair("lTagHash", coin.first.GetHex()));
        entry.push_back(Pair("memo", SanitizeString(coin.second.memo)));

        const CScript script = SparkMintOutputScript(pwallet, coin.second);
        entry.push_back(Pair("scriptPubKey", HexStr(script.begin(), script.end())));
        if (assetPrecision)
            entry.push_back(Pair("amount", FormatAssetAmount(coin.second.v, *assetPrecision)));
        else
            entry.push_back(Pair("amount", ValueFromAmount(coin.second.v)));
        results.push_back(entry);
    }

    return results;
}

UniValue listsparkmints(const JSONRPCRequest& request) {
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() > 0) {
        throw std::runtime_error(
                "listsparkmints\n"
                "\nList every private FIRO coin in this wallet, including spent coins.\n"
                "The wallet must be unlocked. Spark asset coins are not included;\n"
                "use listspatsmints for those.\n"
                "\nResult:\n"
                "[\n"
                "  {\n"
                "    \"txid\": \"hex\",          (string)\n"
                "    \"nHeight\": n,            (numeric) Block height, -1 if unconfirmed\n"
                "    \"nId\": n,                (numeric) Coin id in its anonymity set\n"
                "    \"isUsed\": true|false,    (boolean)\n"
                "    \"lTagHash\": \"hex\",       (string) Key for setsparkmintstatus\n"
                "    \"memo\": \"text\",          (string)\n"
                "    \"scriptPubKey\": \"hex\",   (string)\n"
                "    \"amount\": n              (numeric) FIRO amount\n"
                "  },\n"
                "  ...\n"
                "]\n"
                "\nExamples:\n"
                + HelpExampleCli("listsparkmints", "")
                + HelpExampleRpc("listsparkmints", "")
        );
    }

    if (pwallet->IsLocked()) {
        throw JSONRPCError(RPC_WALLET_UNLOCK_NEEDED,
                           "Error: Please enter the wallet passphrase with walletpassphrase first.");
    }

    EnsureSparkWalletIsAvailable();
    assert(pwallet != NULL);

    std::pair<Scalar, Scalar> identifier = std::make_pair(Scalar(uint64_t(0)), Scalar(uint64_t(0)));
    return listsparkmints(identifier, pwallet);
}

UniValue listspatsmints(const JSONRPCRequest& request) {
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() != 2) {
        throw std::runtime_error(
                "listspatsmints a iota\n"
                "\nList every private coin of one registered Spark asset in this wallet, including spent coins.\n"
                "FIRO coins are not included; use listsparkmints for those.\n"
                "The wallet must be unlocked. a is assetType and iota is identifier from listsparkassets.\n"
                "amount uses that asset's precision.\n"
                "\nArguments:\n"
                "1. a                   (numeric, required) Asset type\n"
                "2. iota                (numeric, required) Asset identifier\n"
                "\nResult:\n"
                "[\n"
                "  {\n"
                "    \"txid\": \"hex\",          (string)\n"
                "    \"nHeight\": n,            (numeric) Block height, -1 if unconfirmed\n"
                "    \"nId\": n,                (numeric) Coin id in its anonymity set\n"
                "    \"isUsed\": true|false,    (boolean)\n"
                "    \"lTagHash\": \"hex\",       (string) Key for setsparkmintstatus\n"
                "    \"memo\": \"text\",          (string)\n"
                "    \"scriptPubKey\": \"hex\",   (string)\n"
                "    \"amount\": \"x.xx\",        (string) Amount in the asset's registered precision\n"
                "  },\n"
                "  ...\n"
                "]\n"
                "\nExamples:\n"
                "\nList every coin of asset type 1, fungible identifier 0:\n"
                + HelpExampleCli("listspatsmints", "1 0")
                + HelpExampleRpc("listspatsmints", "1, 0")
        );
    }

    if (pwallet->IsLocked()) {
        throw JSONRPCError(RPC_WALLET_UNLOCK_NEEDED,
                           "Error: Please enter the wallet passphrase with walletpassphrase first.");
    }

    EnsureSparkWalletIsAvailable();

    Scalar a(request.params[0].get_uint64());
    Scalar iota(request.params[1].get_uint64());

    if (a.isZero())
        throw JSONRPCError(RPC_INVALID_PARAMETER, "a must be a Spark asset type, not 0. Use listsparkmints for FIRO coins.");

    std::pair<Scalar, Scalar> identifier = std::make_pair(a, iota);
    return listsparkmints(identifier, pwallet, RegisteredAssetPrecision(a));
}

UniValue getsparkdefaultaddress(const JSONRPCRequest& request) {
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() > 0) {
        throw std::runtime_error(
                "getsparkdefaultaddress\n"
                "\nReturn this wallet's default Spark address.\n"
                "\nResult:\n"
                "[                   (array) One element\n"
                "  \"address\"         (string) Encoded Spark address\n"
                "]\n"
                "\nExamples:\n"
                + HelpExampleCli("getsparkdefaultaddress", "")
                + HelpExampleRpc("getsparkdefaultaddress", "")
        );
    }

    EnsureSparkWalletIsAvailable();

    assert(pwallet != NULL);

    spark::Address address = pwallet->sparkWallet->getDefaultAddress();
    unsigned char network = spark::GetNetworkType();
    UniValue result(UniValue::VARR);
    result.push_back(address.encode(network));
    return result;
}

UniValue getnewsparkaddress(const JSONRPCRequest& request) {
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() > 0) {
        throw std::runtime_error(
                "getnewsparkaddress\n"
                "\nGenerate a new Spark address and store it as a receive address.\n"
                "\nResult:\n"
                "[                   (array) One element\n"
                "  \"address\"         (string) Encoded Spark address\n"
                "]\n"
                "\nExamples:\n"
                + HelpExampleCli("getnewsparkaddress", "")
                + HelpExampleRpc("getnewsparkaddress", "")
        );
    }

    EnsureSparkWalletIsAvailable();

    assert(pwallet != NULL);

    spark::Address address = pwallet->sparkWallet->generateNewAddress();
    unsigned char network = spark::GetNetworkType();

    pwallet->SetSparkAddressBook(address.encode(network), "", "receive");

    UniValue result(UniValue::VARR);
    result.push_back(address.encode(network));
    return result;
}

UniValue getallsparkaddresses(const JSONRPCRequest& request) {
    CWallet *const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() > 0) {
        throw std::runtime_error(
                "getallsparkaddresses\n"
                "\nReturn every Spark address in this wallet.\n"
                "\nResult:\n"
                "{                         (object) Diversifier index mapped to its address\n"
                "  \"index\": \"address\",    (string) Encoded Spark address\n"
                "  ...\n"
                "}\n"
                "\nExamples:\n"
                + HelpExampleCli("getallsparkaddresses", "")
                + HelpExampleRpc("getallsparkaddresses", "")
        );
    }

    EnsureSparkWalletIsAvailable();

    assert(pwallet != NULL);

    std::unordered_map<int32_t, spark::Address> addresses = pwallet->sparkWallet->getAllAddresses();
    unsigned char network = spark::GetNetworkType();
    UniValue results(UniValue::VOBJ);
    for (auto &itr : addresses) {

        results.push_back(Pair(std::to_string(itr.first), itr.second.encode(network)));
    }
    return results;
}


UniValue listsparkspends(const JSONRPCRequest& request) {
    CWallet *const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() > 0) {
        throw std::runtime_error(
                "listsparkspends\n"
                "\nList Spark spend records stored by this wallet. Spark asset spends are not included.\n"
                "\nResult:\n"
                "[\n"
                "  {\n"
                "    \"txid\": \"hex\",       (string) Spend transaction id\n"
                "    \"lTagHash\": \"hex\",   (string)\n"
                "    \"lTag\": \"hex\",       (string) Link tag\n"
                "    \"amount\": n          (numeric) Coin value in the smallest FIRO unit\n"
                "  },\n"
                "  ...\n"
                "]\n"
                "\nExamples:\n"
                + HelpExampleCli("listsparkspends", "")
                + HelpExampleRpc("listsparkspends", "")
        );
    }

    EnsureSparkWalletIsAvailable();
    assert(pwallet != NULL);

    std::list<CSparkSpendEntry> spends = pwallet->sparkWallet->ListSparkSpends();

    UniValue results(UniValue::VARR);
    for (auto &itr : spends) {
        if (pwallet->sparkWallet->getMintMeta(itr.lTagHash).IsSpats())
            continue;

        UniValue entry(UniValue::VOBJ);
        entry.push_back(Pair("txid", itr.hashTx.GetHex()));
        entry.push_back(Pair("lTagHash", itr.lTagHash.GetHex()));
        entry.push_back(Pair("lTag", itr.lTag.GetHex()));
        entry.push_back(Pair("amount", itr.amount));
        results.push_back(entry);
    }
    return results;
}

UniValue getsparkbalance(const JSONRPCRequest& request) {
    CWallet *const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() > 0) {
        throw std::runtime_error(
                "getsparkbalance\n"
                "\nReturn this wallet's private FIRO balance.\n"
                "Amounts are integers in the smallest FIRO unit. Spark assets are not included;\n"
                "use listsparkassets for those balances.\n"
                "\nResult:\n"
                "{\n"
                "  \"availableBalance\": n,     (numeric) Confirmed balance that can be spent\n"
                "  \"unconfirmedBalance\": n,   (numeric) Balance from unconfirmed coins\n"
                "  \"fullBalance\": n           (numeric) availableBalance plus unconfirmedBalance\n"
                "}\n"
                "\nExamples:\n"
                + HelpExampleCli("getsparkbalance", "")
                + HelpExampleRpc("getsparkbalance", "")
        );
    }

    EnsureSparkWalletIsAvailable();
    assert(pwallet != NULL);

    UniValue results(UniValue::VOBJ);
    results.push_back(Pair("availableBalance",pwallet->sparkWallet->getAvailableBalance()));
    results.push_back(Pair("unconfirmedBalance",pwallet->sparkWallet->getUnconfirmedBalance()));
    results.push_back(Pair("fullBalance",pwallet->sparkWallet->getFullBalance()));

    return results;
}

UniValue getsparkaddressbalance(const JSONRPCRequest& request) {
    CWallet *const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() != 1) {
        throw std::runtime_error(
                "getsparkaddressbalance \"address\"\n"
                "\nReturn the private FIRO balance of one Spark address in this wallet.\n"
                "Amounts are integers in the smallest FIRO unit.\n"
                "\nArguments:\n"
                "1. \"address\"                 (string, required) Spark address\n"
                "\nResult:\n"
                "{\n"
                "  \"availableBalance: \": n,   (numeric) Confirmed balance that can be spent\n"
                "  \"unconfirmedBalance: \": n, (numeric) Balance from unconfirmed coins\n"
                "  \"fullBalance: \": n         (numeric) availableBalance plus unconfirmedBalance\n"
                "}\n"
                "\nExamples:\n"
                + HelpExampleCli("getsparkaddressbalance", "\"sr1...\"")
                + HelpExampleRpc("getsparkaddressbalance", "\"sr1...\"")
        );
    }

    EnsureSparkWalletIsAvailable();
    assert(pwallet != NULL);

    std::string strAddress = request.params[0].get_str();
    const spark::Params* params = spark::Params::get_default();
    unsigned char network = spark::GetNetworkType();
    spark::Address address(params);
    unsigned char coinNetwork;
    try {
        coinNetwork = address.decode(strAddress);
    } catch (const std::exception &) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, std::string("Invalid Spark address: ")+strAddress);
    }

    if (coinNetwork != network)
        throw JSONRPCError(RPC_INVALID_PARAMETER, std::string("Invalid address, wrong network type: ")+strAddress);


    UniValue results(UniValue::VOBJ);
    results.push_back(Pair("availableBalance: ",pwallet->sparkWallet->getAddressAvailableBalance(address)));
    results.push_back(Pair("unconfirmedBalance: ",pwallet->sparkWallet->getAddressUnconfirmedBalance(address)));
    results.push_back(Pair("fullBalance: ",pwallet->sparkWallet->getAddressFullBalance(address)));

    return results;
}

UniValue resetsparkmints(const JSONRPCRequest& request) {
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() != 0)
        throw std::runtime_error(
                "resetsparkmints\n"
                "\nMark every Spark mint in this wallet unused and unconfirmed.\n"
                "Rescan or reindex afterward so the wallet reads their real status again.\n"
                "Run this only for testing, and only if you understand what it does.\n"
                "\nResult:\n"
                "null\n"
                "\nExamples:\n"
                + HelpExampleCli("resetsparkmints", "")
                + HelpExampleRpc("resetsparkmints", "")
        );

    EnsureSparkWalletIsAvailable();

    std::vector<CSparkMintMeta> listMints;
    CWalletDB walletdb(pwallet->strWalletFile);
    listMints = pwallet->sparkWallet->ListSparkMints();

    BOOST_FOREACH(CSparkMintMeta& mint, listMints) {
        mint.isUsed = false;
        mint.nHeight = -1;
        pwallet->sparkWallet->updateMint(mint, walletdb);
    }

    return NullUniValue;
}

UniValue setsparkmintstatus(const JSONRPCRequest& request) {
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() != 2)
        throw std::runtime_error(
                "setsparkmintstatus \"lTagHash\" isused\n"
                + HelpRequiringPassphrase(pwallet) + "\n"
                "\nMark one Spark mint used or unused.\n"
                "lTagHash comes from listsparkmints, or from listspatsmints for a Spark asset coin.\n"
                "Unknown hashes are ignored.\n"
                "\nArguments:\n"
                "1. \"lTagHash\"        (string, required) Mint link-tag hash\n"
                "2. isused            (boolean, required) true marks the mint used\n"
                "\nResult:\n"
                "null\n"
                "\nExamples:\n"
                + HelpExampleCli("setsparkmintstatus", "\"hash\" true")
                + HelpExampleRpc("setsparkmintstatus", "\"hash\", true")
        );

    EnsureSparkWalletIsAvailable();

    uint256 lTagHash;
    lTagHash.SetHex(request.params[0].get_str());

    bool fStatus = true;
    fStatus = request.params[1].get_bool();

    EnsureWalletIsUnlocked(pwallet);
    pwallet->sparkWallet->WaitForPendingTasks();
    CWalletDB walletdb(pwallet->strWalletFile);
    CSparkMintMeta coinMeta = pwallet->sparkWallet->getMintMeta(lTagHash);

    if (coinMeta != CSparkMintMeta()) {
        coinMeta.isUsed = fStatus;
        pwallet->sparkWallet->updateMint(coinMeta, walletdb);
    }

    return NullUniValue;
}

UniValue mintspark(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() == 0 || request.params.size() > 3)
        throw std::runtime_error(
            "mintspark '{\"address\":{\"amount\":n,\"memo\":\"...\"},...}' ( subtractFeeFromAmount '[\"fromAddress\",...]' )\n"
            + HelpRequiringPassphrase(pwallet) + "\n"
            "\nMint transparent funds to Spark addresses. This converts transparent " + CURRENCY_UNIT + " into private Spark coins.\n"
            "\nArguments:\n"
            "1. recipients               (object, required) A JSON object mapping Spark addresses to mint details\n"
            "   {\n"
            "     \"sparkAddress\": {     (object) The Spark address as key\n"
            "       \"amount\": n,        (numeric or string, required) The amount in " + CURRENCY_UNIT + " to mint\n"
            "       \"memo\": \"text\"      (string, optional, default=\"\") An optional memo attached to the mint\n"
            "     },\n"
            "     ...\n"
            "   }\n"
            "2. subtractFeeFromAmount    (boolean, optional, default=false) If true, the fee is deducted from the mint amounts\n"
            "3. fromAddresses            (array, optional) A JSON array of transparent Firo addresses to use as inputs\n"
            "   [\n"
            "     \"address\",            (string) A transparent Firo address\n"
            "     ...\n"
            "   ]\n"
            "\nResult:\n"
            "[                           (array) Array of transaction IDs\n"
            "  \"txid\",                  (string) The transaction ID of the mint transaction\n"
            "  ...\n"
            "]\n"
            "\nExamples:\n"
            "\nMint 0.01 " + CURRENCY_UNIT + " to a Spark address with a memo:\n"
            + HelpExampleCli("mintspark", "'{\"sr1xtw3yd6v4ghgz873exv2r5nzfwryufxjzzz4xr48gl4jmh7fxml4568xr0nsdd7s4l5as2h50gakzjqrqpm7yrecne8ut8ylxzygj8klttsgm37tna4jk06acl2azph0dq4yxdqqgwa60\":{\"amount\":0.01,\"memo\":\"test_memo\"}}'") +
            "\nMint to multiple Spark addresses:\n"
            + HelpExampleCli("mintspark", "'{\"sr1xtw3yd6v4ghgz873exv2r5nzfwryufxjzzz4xr48gl4jmh7fxml4568xr0nsdd7s4l5as2h50gakzjqrqpm7yrecne8ut8ylxzygj8klttsgm37tna4jk06acl2azph0dq4yxdqqgwa60\":{\"amount\":0.01,\"memo\":\"memo1\"},\"sr1x7gcqdy670l2v4p9h2m4n5zgzde9y6ht86egffa0qrq40c6z329yfgvu8vyf99tgvnq4hwshvfxxhfzuyvz8dr3lt32j70x8l34japg73ca4w6z9x7c7ryd2gnafg9eg3gpr90gtunraw\":{\"amount\":0.02,\"memo\":\"\"}}'") +
            "\nMint with fee subtracted from amount and using specific source addresses:\n"
            + HelpExampleCli("mintspark", "'{\"sr1xtw3yd6v4ghgz873exv2r5nzfwryufxjzzz4xr48gl4jmh7fxml4568xr0nsdd7s4l5as2h50gakzjqrqpm7yrecne8ut8ylxzygj8klttsgm37tna4jk06acl2azph0dq4yxdqqgwa60\":{\"amount\":0.5,\"memo\":\"\"}}' true '[\"THhFWpJTDNyo6vL75kpob7UWVfwwp8t6kD\"]'") +
            "\nJSON-RPC example:\n"
            + HelpExampleRpc("mintspark", "\"{\\\"sr1xtw3yd6v4ghgz873exv2r5nzfwryufxjzzz4xr48gl4jmh7fxml4568xr0nsdd7s4l5as2h50gakzjqrqpm7yrecne8ut8ylxzygj8klttsgm37tna4jk06acl2azph0dq4yxdqqgwa60\\\":{\\\"amount\\\":1,\\\"memo\\\":\\\"test\\\"}}\"")
        );
    EnsureWalletIsUnlocked(pwallet);
    EnsureSparkWalletIsAvailable();

    // Ensure spark mints is already accepted by network so users will not lost their coins
    // due to other nodes will treat it as garbage data.
    if (!spark::IsSparkAllowed()) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Spark is not activated yet");
    }

    UniValue sendTo = request.params[0].get_obj();

    std::vector<std::string> keys = sendTo.getKeys();
    const spark::Params* params = spark::Params::get_default();
    unsigned char network = spark::GetNetworkType();

    std::vector<spark::MintedCoinData> outputs;
    BOOST_FOREACH(const std::string& name_, keys)
    {
        spark::Address address(params);
        unsigned char coinNetwork;
        try {
            coinNetwork = address.decode(name_);
        } catch (const std::exception &) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, std::string("Invalid Spark address: ")+name_);
        }

        if (coinNetwork != network)
            throw JSONRPCError(RPC_INVALID_PARAMETER, std::string("Invalid address, wrong network type: ")+name_);
        UniValue amountAndMemo = sendTo[name_].get_obj();

        CAmount nAmount(0);
        if (amountAndMemo.exists("amount"))
            nAmount = AmountFromValue(amountAndMemo["amount"]);
        else
            throw JSONRPCError(RPC_INVALID_PARAMETER, std::string("Invalid parameters, no amount: ")+name_);

        std::string memo = "";
        if (amountAndMemo.exists("memo"))
            memo = amountAndMemo["memo"].get_str();

        if (nAmount <= 0)
            throw JSONRPCError(RPC_TYPE_ERROR, "Invalid amount for send");
        LogPrintf("rpcWallet.mintSpark() nAmount = %d \n", nAmount);

        spark::MintedCoinData data;
        data.address = address;
        data.memo = memo;
        data.v = nAmount;
        outputs.push_back(data);
    }
    bool subtractFeeFromAmount = false;
    if (request.params.size() > 1)
        subtractFeeFromAmount = request.params[1].get_bool();

    CCoinControl coinControl;
    if (request.params.size() > 2) {
        UniValue sendFrom = request.params[2].get_array();
        std::vector<COutput> vAvailableCoins;
        pwalletMain->AvailableCoins(vAvailableCoins, true);
        for (unsigned int idx = 0; idx < sendFrom.size(); idx++)
        {
            std::string name_ =sendFrom[idx].get_str();
            CBitcoinAddress address(name_);
            if (!address.IsValid())
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, std::string("Invalid Firo address: ") + name_);
            CScript scriptPubKey = GetScriptForDestination(address.Get());
            for (const auto& itr : vAvailableCoins) {
                if (itr.tx->tx->vout[itr.i].scriptPubKey != scriptPubKey) {
                    continue;
                }
                coinControl.Select(COutPoint(itr.tx->GetHash(), itr.i));
            }
        }

    }

    std::vector<std::pair<CWalletTx, CAmount>> wtxAndFee;
    std::string strError = pwallet->MintAndStoreSpark(outputs, wtxAndFee, subtractFeeFromAmount, false, false, false, &coinControl);
    if (strError != "")
        throw JSONRPCError(RPC_WALLET_ERROR, strError);

    UniValue result(UniValue::VARR);
    for(const auto& wtx : wtxAndFee) {
        result.push_back(wtx.first.GetHash().GetHex());
    }

    return result;
}

UniValue mintspats(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() != 2)
        throw std::runtime_error(
            "mintspats \"address\" '{\"amount\":amount, \"a\":n, \"iota\":n, \"memo\":\"memo\"}'\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nCreate one private coin of a registered Spark asset. This wallet must control the asset's admin.\n"
            "Spend it with spendspark, using the same a and iota. There is no separate SPATS spend call.\n"
            "amount uses the asset precision from listsparkassets. listunspentspatsmints shows\n"
            "that same amount.\n"
            "A Spark admin authorizes the mint with a Spark spend. A transparent admin authorizes\n"
            "it by spending one transparent output of that admin address.\n"
            "\nArguments:\n"
            "1. \"address\"          (string, required) Spark address that receives the minted coin.\n"
            "2. output             (object, required)\n"
            "   {\n"
            "     \"amount\": amount, (numeric or string, required) Amount in the asset's registered precision\n"
            "     \"a\": n,           (numeric, required) Asset type from listsparkassets\n"
            "     \"iota\": n,        (numeric, required) 0 for a fungible asset, otherwise the NFT identifier\n"
            "     \"memo\": \"memo\"    (string, optional) Memo stored with the minted coin\n"
            "   }\n"
            "\nResult:\n"
            "\"txid\"               (string) The transaction id. One transaction is created.\n"
            "\nExamples:\n"
            "\nMint 0.01 units of asset type 1 to a Spark address:\n"
            + HelpExampleCli("mintspats", "\"sr1xtw3yd6v4ghgz873exv2r5nzfwryufxjzzz4xr48gl4jmh7fxml4568xr0nsdd7s4l5as2h50gakzjqrqpm7yrecne8ut8ylxzygj8klttsgm37tna4jk06acl2azph0dq4yxdqqgwa60\" '{\"amount\":0.01,\"a\":1,\"iota\":0,\"memo\":\"test_memo\"}'")
            + HelpExampleRpc("mintspats", "\"sr1xtw3yd6v4ghgz873exv2r5nzfwryufxjzzz4xr48gl4jmh7fxml4568xr0nsdd7s4l5as2h50gakzjqrqpm7yrecne8ut8ylxzygj8klttsgm37tna4jk06acl2azph0dq4yxdqqgwa60\", {\"amount\":0.01, \"a\":1, \"iota\":0, \"memo\":\"test_memo\"}")
        );
    EnsureWalletIsUnlocked(pwallet);
    EnsureSparkWalletIsAvailable();

    // Ensure spats mints is already accepted by network so users will not lose their coins
    // due to other nodes will treat it as garbage data.
    if (!spark::IsSpatsStarted()) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Spats is not activated yet");
    }

    std::string str_addr = request.params[0].get_str();
    const spark::Params* params = spark::Params::get_default();
    unsigned char network = spark::GetNetworkType();

    UniValue data = request.params[1].get_obj();
    spark::MintedCoinData output;

    spark::Address sparkAddr(params);
    try {
        if (sparkAddr.decode(str_addr) != network)
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Spark address is for the wrong network");
    } catch (const UniValue&) {
        throw;
    } catch (const std::exception&) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Spark address required to receive the mint");
    }
    output.address = sparkAddr;

    if (data.exists("a"))
        output.a = Scalar(data["a"].get_uint64());
    else
        throw JSONRPCError(RPC_INVALID_PARAMETER, std::string("a is not specified"));

    if (data.exists("iota"))
        output.iota = Scalar(data["iota"].get_uint64());
    else
        throw JSONRPCError(RPC_INVALID_PARAMETER, std::string("iota is not specified"));

    CAmount nAmount(0);
    if (data.exists("amount"))
        nAmount = AmountFromAssetValue(data["amount"], RegisteredAssetPrecision(output.a));
    else
        throw JSONRPCError(RPC_INVALID_PARAMETER, std::string("Invalid parameters, no amount"));

    std::string memo = "";
    if (data.exists("memo"))
        memo = data["memo"].get_str();

    LogPrintf("rpcWallet.mintspats() nAmount = %d \n", nAmount);

    output.memo = memo;
    output.v = nAmount;

    CWalletTx wtx;
    try {
        wtx = pwallet->MintAndStoreSpats(output, nullptr);
    } catch (const std::exception& e) {
        throw JSONRPCError(RPC_WALLET_ERROR, strprintf("Spats mint failed: %s", e.what()));
    }

    return wtx.GetHash().GetHex();
}

UniValue createsparkasset(const JSONRPCRequest& request) {
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() != 1)
        throw std::runtime_error(
            "createsparkasset"
            + HelpRequiringPassphrase(pwallet) + "\n"
            "\nRegister a Spark asset. This does not mint coins.\n"
            "A registration fee is paid in " + CURRENCY_UNIT + " from Spark balances, based on symbol length:\n"
            "1 letter costs 1000, 2 letters cost 100, 3 to 5 letters cost 10, and 6 to 16 letters cost 1.\n"
            "Mint with mintspats. Spend with spendspark, using assetType and identifier from listsparkassets.\n"
            "\nArguments:\n"
            "1. asset                 (object, required)\n"
            "   {\n"
            "     \"symbol\": \"xxx\",       (string, required) ASCII letters only\n"
            "     \"name\": \"xxx\",         (string, required)\n"
            "     \"maxSupply\": n,          (numeric, required) raw units; 0 = no cap\n"
            "     \"adminAddress\": \"xxx\", (string, optional) Spark or transparent admin controlled by this wallet; default is the wallet Spark address\n"
            "     \"description\": \"xxx\",  (string, optional)\n"
            "     \"metadata\": \"xxx\",     (string, optional)\n"
            "     \"precision\": n,          (numeric, optional, default 8, or 0 for an NFT, maximum 8)\n"
            "     \"isNFT\": true|false,     (boolean, optional, default false)\n"
            "     \"identifier\": n          (numeric, optional) NFT id; only valid when isNFT is true\n"
            "   }\n"
            "\nResult:\n"
            "{\n"
            "  \"txid\": \"hash\",          (string) transaction id\n"
            "  \"fee\": n                 (numeric) registration fee in " + CURRENCY_UNIT + "\n"
            "}\n"
            "\nExamples:\n"
            "\nRegister a fungible asset. maxSupply is raw units: precision 2 makes 1000000 equal 10000.00.\n"
            + HelpExampleCli("createsparkasset", "'{\"symbol\":\"FIROX\",\"name\":\"Example\",\"maxSupply\":1000000,\"adminAddress\":\"sr1xtw3yd6v4ghgz873exv2r5nzfwryufxjzzz4xr48gl4jmh7fxml4568xr0nsdd7s4l5as2h50gakzjqrqpm7yrecne8ut8ylxzygj8klttsgm37tna4jk06acl2azph0dq4yxdqqgwa60\",\"description\":\"Example asset\",\"metadata\":\"{}\",\"precision\":2}'")
            + HelpExampleRpc("createsparkasset", "{\"symbol\":\"FIROX\",\"name\":\"Example\",\"maxSupply\":1000000,\"adminAddress\":\"sr1xtw3yd6v4ghgz873exv2r5nzfwryufxjzzz4xr48gl4jmh7fxml4568xr0nsdd7s4l5as2h50gakzjqrqpm7yrecne8ut8ylxzygj8klttsgm37tna4jk06acl2azph0dq4yxdqqgwa60\",\"description\":\"Example asset\",\"metadata\":\"{}\",\"precision\":2}")
            + "\nRegister an NFT. identifier must be greater than 0.\n"
            + HelpExampleCli("createsparkasset", "'{\"symbol\":\"ART\",\"name\":\"Example item\",\"maxSupply\":1,\"adminAddress\":\"sr1xtw3yd6v4ghgz873exv2r5nzfwryufxjzzz4xr48gl4jmh7fxml4568xr0nsdd7s4l5as2h50gakzjqrqpm7yrecne8ut8ylxzygj8klttsgm37tna4jk06acl2azph0dq4yxdqqgwa60\",\"description\":\"One item\",\"metadata\":\"{}\",\"precision\":0,\"isNFT\":true,\"identifier\":7}'")
            + HelpExampleRpc("createsparkasset", "{\"symbol\":\"ART\",\"name\":\"Example item\",\"maxSupply\":1,\"adminAddress\":\"sr1xtw3yd6v4ghgz873exv2r5nzfwryufxjzzz4xr48gl4jmh7fxml4568xr0nsdd7s4l5as2h50gakzjqrqpm7yrecne8ut8ylxzygj8klttsgm37tna4jk06acl2azph0dq4yxdqqgwa60\",\"description\":\"One item\",\"metadata\":\"{}\",\"precision\":0,\"isNFT\":true,\"identifier\":7}")
        );
    EnsureWalletIsUnlocked(pwallet);
    EnsureSparkWalletIsAvailable();

    UniValue arguments = request.params[0].get_obj();
    if (!arguments.exists("symbol"))
        throw JSONRPCError(RPC_WALLET_ERROR, strprintf("symbol is a required argument"));
    std::string symbol = arguments["symbol"].get_str();
    if (!arguments.exists("name"))
        throw JSONRPCError(RPC_WALLET_ERROR, strprintf("name is a required argument"));

    unsigned char network = spark::GetNetworkType();
    std::string adminAddress = pwallet->sparkWallet->getDefaultAddress().encode(network);
    if (arguments.exists("adminAddress"))
		adminAddress = arguments["adminAddress"].get_str();
    bool isNFT = false;
    if (arguments.exists("isNFT"))
        isNFT = arguments["isNFT"].get_bool();

    std::uint64_t identifier = 0;
    if (isNFT) {
    	if (arguments.exists("identifier")) {
        	identifier = arguments["identifier"].get_uint64();
            if (pwallet->sparkWallet->NFTIdentifierExists(symbol, identifier))
                throw JSONRPCError(RPC_WALLET_ERROR, strprintf("identifier already exists"));
    	} else {
            identifier = pwallet->sparkWallet->GetNFTIdentifier(symbol);
    	}
    } else {
        if (arguments.exists("identifier")) {
        	throw JSONRPCError(RPC_WALLET_ERROR, strprintf("identifier is needed only for NFTs"));
        }
    }

    spark::CSparkAssetTxData assetData;
    assetData.setSymbol(symbol);
    assetData.setName(arguments["name"].get_str());
    assetData.setAdminPublicAddress(adminAddress);
    assetData.setOperationType(spark::CSparkAssetTxData::OperationType::opRegister);
    assetData.setIdentifier(identifier);
    if (isNFT)
        assetData.setAssetKind(spark::AssetKind::NonFungible);

    if (arguments.exists("description"))
		assetData.setDescription(arguments["description"].get_str());

    if (arguments.exists("metadata"))
		assetData.setMetadata(arguments["metadata"].get_str());

    int precision = isNFT ? 0 : 8;
    if (arguments.exists("precision"))
        precision = arguments["precision"].get_int();
    if (isNFT && precision != 0)
        throw JSONRPCError(RPC_WALLET_ERROR, "An NFT must use precision 0");
    if (precision < 0 || precision > 8)
        throw JSONRPCError(RPC_WALLET_ERROR, strprintf("precision could be up to 8"));
    assetData.setPrecision(precision);

    if (arguments.exists("maxSupply"))
		assetData.setMaxSupply(arguments["maxSupply"].get_uint64());
    else
        throw JSONRPCError(RPC_WALLET_ERROR, strprintf("maxSupply is a required argument"));

    std::string error;
    if (!assetData.Verify(error))
        throw JSONRPCError(RPC_WALLET_ERROR, error);

    const size_t symbolSize = symbol.size();
    const auto& regFees = Params().GetConsensus().nSpatsRegFee;
    if (symbolSize >= regFees.size() || regFees[symbolSize] < 0)
        throw JSONRPCError(RPC_WALLET_ERROR, "Unable to register, invalid fee");
    const CAmount registrationFee = static_cast<CAmount>(regFees[symbolSize]) * COIN;

    CAmount txFee;
    CWalletTx wtx;
    try {
       wtx = pwallet->CreateAndStoreAsset(assetData, txFee);
    } catch (const std::exception& e) {
       throw JSONRPCError(RPC_WALLET_ERROR, strprintf("Asset create failed: %s", e.what()));
    }

    UniValue result(UniValue::VOBJ);
    result.push_back(Pair("txid", wtx.GetHash().GetHex()));
    result.push_back(Pair("fee", ValueFromAmount(registrationFee)));
    return result;
}

UniValue modifysparkassetname(const JSONRPCRequest& request) {
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() != 1)
        throw std::runtime_error(
            "modifysparkassetname"
            + HelpRequiringPassphrase(pwallet) + "\n"
            "\nChange the name of a Spark asset.\n"
            "\nArguments:\n"
            "1. asset            (object, required)\n"
            "   {\n"
            "     \"symbol\": \"xxx\",  (string, required)\n"
            "     \"name\": \"xxx\"     (string, required) new name\n"
            "   }\n"
            "\nResult:\n"
            "\"txid\"                 (string) transaction id\n"
            "\nExamples:\n"
            + HelpExampleCli("modifysparkassetname", "'{\"symbol\":\"FIROX\",\"name\":\"New name\"}'")
            + HelpExampleRpc("modifysparkassetname", "{\"symbol\":\"FIROX\",\"name\":\"New name\"}")
        );
    EnsureWalletIsUnlocked(pwallet);
    EnsureSparkWalletIsAvailable();

    UniValue arguments = request.params[0].get_obj();
    if (!arguments.exists("symbol"))
        throw JSONRPCError(RPC_WALLET_ERROR, strprintf("symbol is a required argument"));
    std::string symbol = arguments["symbol"].get_str();

    spark::CSparkAssetTxData assetData;
    assetData.setSymbol(symbol);
    assetData.setOperationType(spark::CSparkAssetTxData::OperationType::opModifyName);

    std::optional<std::uint64_t> assetType;
    std::optional<spark::CSparkAssetDBEntry> assetEntry;
    {
        LOCK(cs_main);
        spark::CSparkState* sparkState = spark::CSparkState::GetState();
        assetType = sparkState->GetAssetState().GetAssetTypeBySymbol(symbol);
        if (assetType.has_value())
            assetEntry = sparkState->GetAssetState().Get(assetType.value());
    }
    if (!assetType.has_value())
        throw JSONRPCError(RPC_WALLET_ERROR, strprintf("Asset by this symbol does not exist"));
    if (!assetEntry.has_value())
        throw JSONRPCError(RPC_WALLET_ERROR, strprintf("Asset by this assetType does not exist"));



    if (!arguments.exists("name")) {
        throw JSONRPCError(RPC_WALLET_ERROR, strprintf("New name is not provided"));
    } else
        assetData.setName(arguments["name"].get_str());

    assetData.setDataFromDBentry(assetEntry.value());

    std::string error;
    if (!assetData.Verify(error))
        throw JSONRPCError(RPC_WALLET_ERROR, error);

    CAmount txFee;
    CWalletTx wtx;
    try {
       wtx = pwallet->CreateAndStoreAsset(assetData, txFee);
    } catch (const std::exception& e) {
       throw JSONRPCError(RPC_WALLET_ERROR, strprintf("Asset modify failed: %s", e.what()));
    }

    return wtx.GetHash().GetHex();
}

UniValue modifysparkassetmetadata(const JSONRPCRequest& request) {
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() != 1)
        throw std::runtime_error(
            "modifysparkassetmetadata"
            + HelpRequiringPassphrase(pwallet) + "\n"
            "\nChange the metadata of a Spark asset.\n"
            "\nArguments:\n"
            "1. asset               (object, required)\n"
            "   {\n"
            "     \"symbol\": \"xxx\",     (string, required)\n"
            "     \"metadata\": \"xxx\"    (string, required)\n"
            "   }\n"
            "\nResult:\n"
            "\"txid\"                    (string) transaction id\n"
            "\nExamples:\n"
            + HelpExampleCli("modifysparkassetmetadata", "'{\"symbol\":\"FIROX\",\"metadata\":\"{}\"}'")
            + HelpExampleRpc("modifysparkassetmetadata", "{\"symbol\":\"FIROX\",\"metadata\":\"{}\"}")
        );
    EnsureWalletIsUnlocked(pwallet);
    EnsureSparkWalletIsAvailable();

    UniValue arguments = request.params[0].get_obj();
    if (!arguments.exists("symbol"))
        throw JSONRPCError(RPC_WALLET_ERROR, strprintf("symbol is a required argument"));
    std::string symbol = arguments["symbol"].get_str();

    spark::CSparkAssetTxData assetData;
    assetData.setSymbol(symbol);
    assetData.setOperationType(spark::CSparkAssetTxData::OperationType::opModifyMetadata);

    std::optional<std::uint64_t> assetType;
    std::optional<spark::CSparkAssetDBEntry> assetEntry;
    {
        LOCK(cs_main);
        spark::CSparkState* sparkState = spark::CSparkState::GetState();
        assetType = sparkState->GetAssetState().GetAssetTypeBySymbol(symbol);
        if (assetType.has_value())
            assetEntry = sparkState->GetAssetState().Get(assetType.value());
    }
    if (!assetType.has_value())
        throw JSONRPCError(RPC_WALLET_ERROR, strprintf("Asset by this symbol does not exist"));
    if (!assetEntry.has_value())
        throw JSONRPCError(RPC_WALLET_ERROR, strprintf("Asset by this assetType does not exist"));



    if (!arguments.exists("metadata")) {
        throw JSONRPCError(RPC_WALLET_ERROR, strprintf("Metadata is not provided"));
    } else
        assetData.setMetadata(arguments["metadata"].get_str());

    assetData.setDataFromDBentry(assetEntry.value());

    std::string error;
    if (!assetData.Verify(error))
        throw JSONRPCError(RPC_WALLET_ERROR, error);

    CAmount txFee;
    CWalletTx wtx;
    try {
       wtx = pwallet->CreateAndStoreAsset(assetData, txFee);
    } catch (const std::exception& e) {
       throw JSONRPCError(RPC_WALLET_ERROR, strprintf("Asset modify failed: %s", e.what()));
    }

    return wtx.GetHash().GetHex();
}

UniValue modifysparkassetdescription(const JSONRPCRequest& request) {
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() != 1)
        throw std::runtime_error(
            "modifysparkassetdescription"
            + HelpRequiringPassphrase(pwallet) + "\n"
            "\nChange the description of a Spark asset.\n"
            "\nArguments:\n"
            "1. asset                  (object, required)\n"
            "   {\n"
            "     \"symbol\": \"xxx\",        (string, required)\n"
            "     \"description\": \"xxx\"    (string, required)\n"
            "   }\n"
            "\nResult:\n"
            "\"txid\"                       (string) transaction id\n"
            "\nExamples:\n"
            + HelpExampleCli("modifysparkassetdescription", "'{\"symbol\":\"FIROX\",\"description\":\"Updated\"}'")
            + HelpExampleRpc("modifysparkassetdescription", "{\"symbol\":\"FIROX\",\"description\":\"Updated\"}")
        );
    EnsureWalletIsUnlocked(pwallet);
    EnsureSparkWalletIsAvailable();

    UniValue arguments = request.params[0].get_obj();
    if (!arguments.exists("symbol"))
        throw JSONRPCError(RPC_WALLET_ERROR, strprintf("symbol is a required argument"));
    std::string symbol = arguments["symbol"].get_str();

    spark::CSparkAssetTxData assetData;
    assetData.setSymbol(symbol);
    assetData.setOperationType(spark::CSparkAssetTxData::OperationType::opModifyDescription);

    std::optional<std::uint64_t> assetType;
    std::optional<spark::CSparkAssetDBEntry> assetEntry;
    {
        LOCK(cs_main);
        spark::CSparkState* sparkState = spark::CSparkState::GetState();
        assetType = sparkState->GetAssetState().GetAssetTypeBySymbol(symbol);
        if (assetType.has_value())
            assetEntry = sparkState->GetAssetState().Get(assetType.value());
    }
    if (!assetType.has_value())
        throw JSONRPCError(RPC_WALLET_ERROR, strprintf("Asset by this symbol does not exist"));
    if (!assetEntry.has_value())
        throw JSONRPCError(RPC_WALLET_ERROR, strprintf("Asset by this assetType does not exist"));



    if (!arguments.exists("description")) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Description is not provided");
    } else
        assetData.setDescription(arguments["description"].get_str());

    assetData.setDataFromDBentry(assetEntry.value());

    std::string error;
    if (!assetData.Verify(error))
        throw JSONRPCError(RPC_WALLET_ERROR, error);

    CAmount txFee;
    CWalletTx wtx;
    try {
       wtx = pwallet->CreateAndStoreAsset(assetData, txFee);
    } catch (const std::exception& e) {
       throw JSONRPCError(RPC_WALLET_ERROR, strprintf("Asset modify failed: %s", e.what()));
    }

    return wtx.GetHash().GetHex();
}

static bool LedgerHasSparkCoin(const secp_primitives::GroupElement& serial, const secp_primitives::GroupElement& commitment)
{
    return spark::CSparkState::GetState()->HasCoinSerialAndCommitment(serial, commitment);
}

static bool SparkTagIsSpent(const secp_primitives::GroupElement& tag)
{
    LOCK2(cs_main, mempool.cs);
    return spark::CSparkState::GetState()->IsUsedLTag(tag) || mempool.sparkState.HasLTag(tag);
}

UniValue provespatsnftholding(const JSONRPCRequest& request)
{
    CWallet* const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;

    if (request.fHelp || request.params.size() != 2)
        throw std::runtime_error(
            "provespatsnftholding \"symbol\" \"message\"\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nProve that this wallet currently holds the NFT with this symbol.\n"
            "The proof is bound to the message. It reveals the coin's link tag, so a verifier\n"
            "can see a later spend of that same NFT, but not who received it.\n"
            "\nArguments:\n"
            "1. \"symbol\"     (string, required) NFT ticker\n"
            "2. \"message\"    (string, required) Message the proof is bound to\n"
            "\nResult:\n"
            "{\n"
            "  \"holding\": \"hex\",     (string) Proof and coin statement\n"
            "  \"assetType\": n,        (numeric) Asset type\n"
            "  \"identifier\": n        (numeric) NFT identifier\n"
            "}\n"
            "\nExamples:\n"
            + HelpExampleCli("provespatsnftholding", "\"ART\" \"ticket-17\"")
            + HelpExampleRpc("provespatsnftholding", "\"ART\", \"ticket-17\"")
        );

    EnsureWalletIsUnlocked(pwallet);
    EnsureSparkWalletIsAvailable();

    const std::string symbol = request.params[0].get_str();
    const std::string messageText = request.params[1].get_str();
    std::optional<spark::CSparkAssetDBEntry> entry;
    std::optional<std::uint64_t> assetType;
    {
        LOCK(cs_main);
        const spark::CAssetState& registry = spark::CSparkState::GetState()->GetAssetState();
        assetType = registry.GetAssetTypeBySymbol(symbol);
        if (assetType)
            entry = registry.Get(*assetType);
    }
    if (!entry || !assetType)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Asset is not registered");
    if (entry->assetKind != static_cast<std::uint8_t>(spark::AssetKind::NonFungible))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Holding proofs are for NFTs");

    const std::list<CSparkMintMeta> held = pwallet->sparkWallet->GetAvailableSparkCoins(
        std::make_pair(Scalar(*assetType), Scalar(entry->identifier)));
    const CSparkMintMeta* nft = nullptr;
    for (const CSparkMintMeta& meta : held) {
        if (meta.v != 1)
            continue;
        if (nft)
            throw JSONRPCError(RPC_WALLET_ERROR, "More than one unspent coin of this NFT");
        nft = &meta;
    }
    if (!nft)
        throw JSONRPCError(RPC_WALLET_ERROR, "This wallet does not hold that NFT");

    const spark::Params* params = spark::Params::get_default();
    spark::SpendKey spendKey(params);
    try {
        spendKey = std::move(pwallet->sparkWallet->generateSpendKey(params));
    } catch (const WalletLocked&) {
        throw JSONRPCError(RPC_WALLET_UNLOCK_NEEDED, "Unable to generate spend key, wallet may be locked");
    } catch (const std::exception&) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Unable to generate spend key");
    }
    const spark::FullViewKey fullView(spendKey);
    const Scalar serial = spark::SparkUtils::hash_ser(nft->k, nft->serial_context) +
        spark::SparkUtils::hash_Q2(spendKey.get_s1(), Scalar(uint64_t(nft->i))) +
        spendKey.get_s2();
    const secp_primitives::GroupElement tag = (params->get_U() + fullView.get_D().inverse()) * serial.inverse();
    const Scalar asset = Scalar(*assetType);
    const Scalar identifier = Scalar(entry->identifier);
    const std::vector<unsigned char> message(messageText.begin(), messageText.end());

    spark::NftHoldingProof proof;
    try {
        proof = spark::ProveNftHolding(
            params,
            nft->coin.S,
            nft->coin.C,
            tag,
            asset,
            identifier,
            serial,
            spendKey.get_r(),
            spark::SparkUtils::hash_val(nft->k),
            message);
    } catch (const std::exception& e) {
        throw JSONRPCError(RPC_WALLET_ERROR, e.what());
    }

    CDataStream stream(SER_NETWORK, PROTOCOL_VERSION);
    stream << proof;
    UniValue result(UniValue::VOBJ);
    result.push_back(Pair("holding", HexStr(stream.begin(), stream.end())));
    result.push_back(Pair("assetType", *assetType));
    result.push_back(Pair("identifier", entry->identifier));
    return result;
}

UniValue verifyspatsnftholding(const JSONRPCRequest& request)
{
    if (request.fHelp || request.params.size() != 2)
        throw std::runtime_error(
            "verifyspatsnftholding \"holding\" \"message\"\n"
            "\nVerify an NFT holding proof. The coin must be on this node's ledger and its link tag\n"
            "must be unspent. The message must be the one the proof was bound to.\n"
            "\nArguments:\n"
            "1. \"holding\"    (string, required) Hex proof from provespatsnftholding\n"
            "2. \"message\"    (string, required) Message the proof must be bound to\n"
            "\nResult:\n"
            "{\n"
            "  \"valid\": true|false,   (boolean) Proof, coin, and unspent tag all check\n"
            "  \"spent\": true|false,   (boolean) The link tag has already been published in a spend\n"
            "  \"assetType\": n,        (numeric) Asset type bound by the proof\n"
            "  \"identifier\": n        (numeric) NFT identifier bound by the proof\n"
            "}\n"
            "\nExamples:\n"
            + HelpExampleCli("verifyspatsnftholding", "\"hex\" \"ticket-17\"")
            + HelpExampleRpc("verifyspatsnftholding", "\"hex\", \"ticket-17\"")
        );

    spark::NftHoldingProof proof;
    try {
        const std::vector<unsigned char> bytes = ParseHex(request.params[0].get_str());
        CDataStream stream(bytes, SER_NETWORK, PROTOCOL_VERSION);
        stream >> proof;
        if (!stream.empty())
            throw std::runtime_error("trailing data");
    } catch (const std::exception&) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Holding proof is not valid hex");
    }

    const std::string messageText = request.params[1].get_str();
    const std::vector<unsigned char> message(messageText.begin(), messageText.end());
    const bool proofOk = spark::VerifyNftHolding(spark::Params::get_default(), proof, message, LedgerHasSparkCoin);
    const auto assetType = spark::GetSpatsScalarAsUint64(proof.a);
    const auto identifier = spark::GetSpatsScalarAsUint64(proof.iota);
    const bool named = assetType.has_value() && identifier.has_value();
    bool nft = false;
    if (named) {
        LOCK(cs_main);
        const auto entry = spark::CSparkState::GetState()->GetAssetState().Get(*assetType);
        nft = entry && entry->assetKind == static_cast<std::uint8_t>(spark::AssetKind::NonFungible);
    }
    const bool spent = SparkTagIsSpent(proof.T);

    UniValue result(UniValue::VOBJ);
    result.push_back(Pair("valid", proofOk && nft && !spent));
    result.push_back(Pair("spent", spent));
    result.push_back(Pair("assetType", named ? UniValue(*assetType) : NullUniValue));
    result.push_back(Pair("identifier", named ? UniValue(*identifier) : NullUniValue));
    return result;
}

UniValue sparkassetreceive(const JSONRPCRequest& request) {
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() < 1 || request.params.size() > 2)
        throw std::runtime_error(
            "sparkassetreceive \"symbol\" ( \"address\" )\n"
            + HelpRequiringPassphrase(pwallet) + "\n"
            "\nCreate receiver data for a Spark asset transfer. Signs the asset type, current\n"
            "admin, and receive address so the current admin can transfer to you.\n"
            "\nArguments:\n"
            "1. \"symbol\"              (string, required) asset ticker\n"
            "2. \"address\"             (string, optional) Spark or transparent address to receive admin; default is the wallet Spark address\n"
            "\nResult:\n"
            "\"address:hexproof\"       (string) hand this string to the current admin\n"
            "\nExamples:\n"
            + HelpExampleCli("sparkassetreceive", "\"FIROX\"")
            + HelpExampleRpc("sparkassetreceive", "\"FIROX\"")
        );
    EnsureWalletIsUnlocked(pwallet);
    EnsureSparkWalletIsAvailable();

    const std::string symbol = request.params[0].get_str();
    const std::string address = request.params.size() > 1 ? request.params[1].get_str() : std::string();
    try {
        return pwallet->sparkWallet->CreateSpatsAssetReceiveData(symbol, address);
    } catch (const std::exception& e) {
        throw JSONRPCError(RPC_WALLET_ERROR, e.what());
    }
}

UniValue sparkassettransfer(const JSONRPCRequest& request) {
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() != 1)
        throw std::runtime_error(
            "sparkassettransfer"
            + HelpRequiringPassphrase(pwallet) + "\n"
            "\nTransfer administration of a Spark asset.\n"
            "The receiver creates data with sparkassetreceive. Pass that string here;\n"
            "it is parsed, checked against the registry, and placed in the transaction.\n"
            "\nArguments:\n"
            "1. asset               (object, required)\n"
            "   {\n"
            "     \"symbol\": \"xxx\",     (string, required)\n"
            "     \"receive\": \"xxx\"     (string, required) address:hexproof from sparkassetreceive\n"
            "   }\n"
            "\nResult:\n"
            "\"txid\"                    (string) transaction id\n"
            "\nExamples:\n"
            + HelpExampleCli("sparkassettransfer", "'{\"symbol\":\"FIROX\",\"receive\":\"spr1...:ab\"}'")
            + HelpExampleRpc("sparkassettransfer", "{\"symbol\":\"FIROX\",\"receive\":\"spr1...:ab\"}")
        );
    EnsureWalletIsUnlocked(pwallet);
    EnsureSparkWalletIsAvailable();

    UniValue arguments = request.params[0].get_obj();
    if (!arguments.exists("symbol"))
        throw JSONRPCError(RPC_WALLET_ERROR, strprintf("symbol is a required argument"));
    std::string symbol = arguments["symbol"].get_str();
    if (!arguments.exists("receive"))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "receive is a required argument");

    std::string receiveAddress;
    std::vector<unsigned char> receiveProof;
    if (!spark::ParseSpatsAssetReceiveData(arguments["receive"].get_str(), receiveAddress, receiveProof))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid receive data");

    spark::CSparkAssetTxData assetData;
    assetData.setSymbol(symbol);
    assetData.setOperationType(spark::CSparkAssetTxData::OperationType::opTransfer);

    std::optional<std::uint64_t> assetType;
    std::optional<spark::CSparkAssetDBEntry> assetEntry;
    {
        LOCK(cs_main);
        spark::CSparkState* sparkState = spark::CSparkState::GetState();
        assetType = sparkState->GetAssetState().GetAssetTypeBySymbol(symbol);
        if (assetType.has_value())
            assetEntry = sparkState->GetAssetState().Get(assetType.value());
    }
    if (!assetType.has_value())
        throw JSONRPCError(RPC_WALLET_ERROR, strprintf("Asset by this symbol does not exist"));
    if (!assetEntry.has_value())
        throw JSONRPCError(RPC_WALLET_ERROR, strprintf("Asset by this assetType does not exist"));

    if (!spark::VerifySpatsAssetReceiverProof(
            *assetType, assetEntry->adminPublicAddress, receiveAddress, receiveProof))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid receiver ownership proof");

    assetData.setTransferAddress(receiveAddress);
    assetData.setReceiverProof(std::move(receiveProof));
    assetData.setDataFromDBentry(assetEntry.value());

    std::string error;
    if (!assetData.Verify(error))
        throw JSONRPCError(RPC_WALLET_ERROR, error);

    CAmount txFee;
    CWalletTx wtx;
    try {
       wtx = pwallet->CreateAndStoreAsset(assetData, txFee);
    } catch (const std::exception& e) {
       throw JSONRPCError(RPC_WALLET_ERROR, strprintf("Asset transfer failed: %s", e.what()));
    }

    return wtx.GetHash().GetHex();
}

static std::string FormatAssetAmount(std::uint64_t amount, int precision)
{
    if (precision < 0)
        precision = 0;
    if (precision > 8)
        precision = 8;
    if (precision == 0)
        return std::to_string(amount);
    std::uint64_t scale = 1;
    for (int i = 0; i < precision; ++i)
        scale *= 10;
    const std::uint64_t whole = amount / scale;
    std::uint64_t frac = amount % scale;
    std::string fracStr = std::to_string(frac);
    if (fracStr.size() < static_cast<size_t>(precision))
        fracStr.insert(0, static_cast<size_t>(precision) - fracStr.size(), '0');
    return strprintf("%u.%s", whole, fracStr);
}

static bool WalletIsAssetAdmin(CWallet* pwallet, const std::string& admin)
{
    if (!pwallet)
        return false;
    try {
        spark::Address sparkAdmin(spark::Params::get_default());
        if (sparkAdmin.decode(admin) == spark::GetNetworkType())
            return pwallet->sparkWallet && pwallet->sparkWallet->isAddressMine(sparkAdmin);
    } catch (const std::exception&) {
    }
    CBitcoinAddress address(admin);
    if (!address.IsValid())
        return false;
    return pwallet->IsMine(CTxOut(0, GetScriptForDestination(address.Get()))) == ISMINE_SPENDABLE;
}

/** Copy well-formed UTF-8 and replace each invalid byte with U+FFFD. */
static std::string ReplaceInvalidUtf8(const std::string& in)
{
    static const char replacement[] = "\xEF\xBF\xBD";
    std::string out;
    out.reserve(in.size());
    const unsigned char* s = reinterpret_cast<const unsigned char*>(in.data());
    const unsigned char* end = s + in.size();
    while (s < end) {
        const unsigned char lead = *s;
        if (lead < 0x80) {
            out.push_back(static_cast<char>(lead));
            ++s;
            continue;
        }
        std::size_t need = 0;
        uint32_t codepoint = 0;
        if ((lead & 0xE0) == 0xC0) {
            need = 2;
            codepoint = lead & 0x1F;
        } else if ((lead & 0xF0) == 0xE0) {
            need = 3;
            codepoint = lead & 0x0F;
        } else if ((lead & 0xF8) == 0xF0) {
            need = 4;
            codepoint = lead & 0x07;
        } else {
            out.append(replacement);
            ++s;
            continue;
        }
        if (static_cast<std::size_t>(end - s) < need) {
            out.append(replacement);
            ++s;
            continue;
        }
        bool ok = true;
        for (std::size_t i = 1; i < need; ++i) {
            if ((s[i] & 0xC0) != 0x80) {
                ok = false;
                break;
            }
            codepoint = (codepoint << 6) | (s[i] & 0x3F);
        }
        if (ok && ((need == 2 && codepoint < 0x80) ||
                   (need == 3 && codepoint < 0x800) ||
                   (need == 4 && codepoint < 0x10000) ||
                   codepoint > 0x10FFFF ||
                   (codepoint >= 0xD800 && codepoint <= 0xDFFF)))
            ok = false;
        if (!ok) {
            out.append(replacement);
            ++s;
            continue;
        }
        out.append(reinterpret_cast<const char*>(s), need);
        s += need;
    }
    return out;
}

static UniValue SparkAssetToUniv(CWallet* pwallet, std::uint64_t assetType, const spark::CSparkAssetDBEntry& entry, std::uint64_t circulating)
{
    const int precision = entry.precision > 8 ? 8 : static_cast<int>(entry.precision);
    const bool nft = entry.assetKind == static_cast<uint8_t>(spark::AssetKind::NonFungible);
    CAmount balance = 0;
    if (pwallet && pwallet->sparkWallet) {
        balance = pwallet->sparkWallet->GetAvailableSparkBalance(
            std::make_pair(Scalar(assetType), Scalar(entry.identifier)));
    }
    UniValue result(UniValue::VOBJ);
    result.push_back(Pair("assetType", static_cast<int64_t>(assetType)));
    result.push_back(Pair("symbol", entry.symbol));
    result.push_back(Pair("name", ReplaceInvalidUtf8(entry.name)));
    result.push_back(Pair("description", ReplaceInvalidUtf8(entry.description)));
    result.push_back(Pair("metadata", ReplaceInvalidUtf8(entry.metadata)));
    result.push_back(Pair("kind", nft ? "nft" : "fungible"));
    result.push_back(Pair("identifier", entry.identifier));
    result.push_back(Pair("precision", precision));
    result.push_back(Pair("maxSupply", entry.maxSupply == 0 ? "0" : FormatAssetAmount(entry.maxSupply, precision)));
    result.push_back(Pair("circulatingSupply", FormatAssetAmount(circulating, precision)));
    result.push_back(Pair("balance", FormatAssetAmount(static_cast<std::uint64_t>(balance < 0 ? 0 : balance), precision)));
    result.push_back(Pair("adminAddress", entry.adminPublicAddress));
    result.push_back(Pair("isAdmin", WalletIsAssetAdmin(pwallet, entry.adminPublicAddress)));
    result.push_back(Pair("txid", entry.registeringTxid.GetHex()));
    result.push_back(Pair("height", entry.nHeight));
    return result;
}

UniValue listsparkassets(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() != 0)
        throw std::runtime_error(
            "listsparkassets\n"
            "\nList every registered Spark asset.\n"
            "Amounts use the asset precision. maxSupply \"0\" means there is no cap.\n"
            "assetType and identifier are the numbers for mintspats, spendspark, and listunspentspatsmints.\n"
            "listunspentspatsmints shows each coin in this same precision.\n"
            "balance is this wallet's spendable amount. isAdmin is true when this wallet controls the admin address.\n"
            "\nResult:\n"
            "[\n"
            "  {\n"
            "    \"assetType\": n,              (numeric) chain-assigned asset type\n"
            "    \"symbol\": \"xxx\",           (string)\n"
            "    \"name\": \"xxx\",             (string)\n"
            "    \"description\": \"xxx\",      (string)\n"
            "    \"metadata\": \"xxx\",         (string)\n"
            "    \"kind\": \"fungible|nft\",    (string)\n"
            "    \"identifier\": n,             (numeric) 0 for a fungible asset\n"
            "    \"precision\": n,              (numeric)\n"
            "    \"maxSupply\": \"x.xx\",       (string) \"0\" means no cap\n"
            "    \"circulatingSupply\": \"x.xx\", (string)\n"
            "    \"balance\": \"x.xx\",         (string) spendable amount in this wallet\n"
            "    \"adminAddress\": \"xxx\",     (string)\n"
            "    \"isAdmin\": true|false,       (boolean)\n"
            "    \"txid\": \"xxx\",             (string) registration transaction\n"
            "    \"height\": n                  (numeric)\n"
            "  },\n"
            "  ...\n"
            "]\n"
            "\nExamples:\n"
            + HelpExampleCli("listsparkassets", "")
            + HelpExampleRpc("listsparkassets", "")
        );

    EnsureSparkWalletIsAvailable();
    LOCK(cs_main);
    const spark::CAssetState& registry = spark::CSparkState::GetState()->GetAssetState();
    UniValue result(UniValue::VARR);
    for (const auto& item : registry.Entries()) {
        if (item.second.empty())
            continue;
        const std::uint64_t circulating = registry.GetCirculatingSupply(item.first, item.second.front().identifier);
        result.push_back(SparkAssetToUniv(pwallet, item.first, item.second.front(), circulating));
    }
    return result;
}

UniValue getsparkasset(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() != 1)
        throw std::runtime_error(
            "getsparkasset \"symbol\"\n"
            "\nReturn one registered Spark asset by ticker.\n"
            "The fields match listsparkassets.\n"
            "\nArguments:\n"
            "1. \"symbol\"              (string, required) asset ticker\n"
            "\nResult:\n"
            "{\n"
            "  \"assetType\": n,        (numeric)\n"
            "  \"symbol\": \"xxx\",     (string)\n"
            "  \"balance\": \"x.xx\",   (string) spendable amount in this wallet\n"
            "  \"isAdmin\": true|false, (boolean)\n"
            "  ...\n"
            "}\n"
            "\nExamples:\n"
            + HelpExampleCli("getsparkasset", "\"FIROX\"")
            + HelpExampleRpc("getsparkasset", "\"FIROX\"")
        );

    EnsureSparkWalletIsAvailable();
    const std::string symbol = request.params[0].get_str();
    LOCK(cs_main);
    const spark::CAssetState& registry = spark::CSparkState::GetState()->GetAssetState();
    const auto assetType = registry.GetAssetTypeBySymbol(symbol);
    if (!assetType)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Asset is not registered");
    const auto entry = registry.Get(*assetType);
    if (!entry)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Asset is not registered");
    const std::uint64_t circulating = registry.GetCirculatingSupply(*assetType, entry->identifier);
    return SparkAssetToUniv(pwallet, *assetType, *entry, circulating);
}

UniValue automintspark(const JSONRPCRequest& request) {
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() != 0)
        throw std::runtime_error(
                "automintspark\n"
                + HelpRequiringPassphrase(pwallet) + "\n"
                "\nMint the spendable transparent balance to this wallet's default Spark address.\n"
                "The fee is taken from that amount. A large balance can produce more than one transaction.\n"
                "\nResult:\n"
                "[                   (array) One transaction id for each mint transaction\n"
                "  \"txid\",           (string)\n"
                "  ...\n"
                "]\n"
                "\nExamples:\n"
                + HelpExampleCli("automintspark", "")
                + HelpExampleRpc("automintspark", "")
        );

    EnsureWalletIsUnlocked(pwallet);
    EnsureSparkWalletIsAvailable();

    // Ensure spark mints is already accepted by network so users will not lost their coins
    // due to other nodes will treat it as garbage data.
    if (!spark::IsSparkAllowed()) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Spark is not activated yet");
    }

    std::vector<std::pair<CWalletTx, CAmount>> wtxAndFee;
    std::vector<spark::MintedCoinData> outputs;
    std::string strError = pwallet->MintAndStoreSpark(outputs, wtxAndFee, true, true, true);

    if (strError != "")
        throw JSONRPCError(RPC_WALLET_ERROR, strError);

    UniValue result(UniValue::VARR);
    for(const auto& wtx : wtxAndFee) {
        result.push_back(wtx.first.GetHash().GetHex());
    }

    return result;
}

UniValue spendspark(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() != 1)
        throw std::runtime_error(
                "spendspark '{\"address\":{...},...}'\n"
                + HelpRequiringPassphrase(pwallet) + "\n"
                "\nSpend private coins in one transaction.\n"
                "Each key is a transparent address, a Spark address, or @sparkname.\n"
                "Omit a and iota to spend FIRO. Mint a Spark asset with mintspats, then spend it here\n"
                "by setting a and iota from listsparkassets.\n"
                "An asset amount uses that asset's precision. subtractFee is required on a FIRO output\n"
                "and is rejected on an asset output, because the fee is paid in FIRO.\n"
                "\nArguments:\n"
                "1. recipients                  (object, required)\n"
                "   {\n"
                "     \"address\": {\n"
                "       \"amount\": n,          (numeric or string, required)\n"
                "       \"subtractFee\": bool,  (boolean, required for FIRO)\n"
                "       \"memo\": \"text\",       (string, optional) Spark outputs only\n"
                "       \"a\": n,               (numeric, optional) Asset type. Omit for FIRO.\n"
                "       \"iota\": n             (numeric, optional) 0 for a fungible asset, otherwise the NFT identifier\n"
                "     },\n"
                "     \"burn\": [amount, a, iota] (array, optional) Burn a fungible asset. iota is 0.\n"
                "   }\n"
                "\nResult:\n"
                "\"txid\"                       (string) One transaction is created\n"
                "\nExamples:\n"
                "\nSend FIRO to a transparent address:\n"
                + HelpExampleCli("spendspark", "'{\"TR1FW48J6ozpRu25U8giSDdTrdXXUYau7U\":{\"amount\":0.01,\"subtractFee\":false}}'") +
                "\nSend FIRO to a transparent address and two Spark addresses:\n"
                + HelpExampleCli("spendspark", "'{\"TR1FW48J6ozpRu25U8giSDdTrdXXUYau7U\":{\"amount\":0.01,\"subtractFee\":false},\"sr1...\":{\"amount\":0.01,\"memo\":\"test_memo\",\"subtractFee\":false}}'") +
                "\nSend 0.50 units of asset type 1:\n"
                + HelpExampleCli("spendspark", "'{\"sr1xtw3yd6v4ghgz873exv2r5nzfwryufxjzzz4xr48gl4jmh7fxml4568xr0nsdd7s4l5as2h50gakzjqrqpm7yrecne8ut8ylxzygj8klttsgm37tna4jk06acl2azph0dq4yxdqqgwa60\":{\"amount\":\"0.50\",\"a\":1,\"iota\":0,\"memo\":\"pay\"}}'") +
                "\nBurn 0.25 units of asset type 1:\n"
                + HelpExampleCli("spendspark", "'{\"burn\":[\"0.25\",1,0]}'") +
                "\nAs a JSON-RPC call:\n"
                + HelpExampleRpc("spendspark", "{\"TR1FW48J6ozpRu25U8giSDdTrdXXUYau7U\":{\"amount\":0.01,\"subtractFee\":false}}")
        );

    EnsureWalletIsUnlocked(pwallet);
    EnsureSparkWalletIsAvailable();

    // Ensure spark mints is already accepted by network so users will not lost their coins
    // due to other nodes will treat it as garbage data.
    if (!spark::IsSparkAllowed()) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Spark is not activated yet");
    }

    std::vector<CRecipient> recipients;
    std::vector<std::pair<spark::OutputCoinData, bool>> privateRecipients;
    std::vector<spark::OutputCoinData> spatsRecipients;

    UniValue sendTo;
    if (request.params[0].isStr()) {
        // Parse JSON string parameter 
        if (!sendTo.read(request.params[0].get_str())) {
            throw JSONRPCError(RPC_PARSE_ERROR, "Invalid JSON string");
        }
        if (!sendTo.isObject()) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "JSON parameter must be an object");
        }
    } else {
        // Direct object parameter
        sendTo = request.params[0].get_obj();
    }
    std::vector<std::string> keys = sendTo.getKeys();
    const spark::Params* params = spark::Params::get_default();
    std::set<CBitcoinAddress> setAddress;
    unsigned char network = spark::GetNetworkType();
    std::pair<CAmount, std::pair<Scalar, Scalar>> burn;

    BOOST_FOREACH(const std::string& name_, keys)
    {
        spark::Address sAddress(params);
        FIRO_UNUSED unsigned char coinNetwork;
        bool isSparkAddress;
        std::string sparkAddressStr;

        if (!name_.empty() && name_[0] == '@') {
            LOCK(cs_main);

            CSparkNameManager *sparkNameManager = CSparkNameManager::GetInstance();
            if (!sparkNameManager->GetSparkAddress(name_.substr(1), sparkAddressStr))
                throw JSONRPCError(RPC_INVALID_PARAMETER, std::string("Spark name not found: ")+name_);
        } else if (!name_.empty() && name_ == "burn") {
            UniValue burn_(UniValue::VARR);
			burn_ = sendTo[name_].get_array();
            if (burn_.size() != 3) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "For burn you have to provide amount and asset identifier!");
            }
            if (!burn_[0].isNum() && !burn_[0].isStr())
                throw JSONRPCError(RPC_TYPE_ERROR, "Burn amount is not a number or string");
            burn.second.first = Scalar(burn_[1].get_uint64());
            burn.second.second = Scalar(burn_[2].get_uint64());
            burn.first = AmountFromAssetValue(burn_[0], RegisteredAssetPrecision(burn.second.first));
            continue;
        } else {
            sparkAddressStr = name_;
        }

        try {
            unsigned char coinNetwork = sAddress.decode(sparkAddressStr);
            isSparkAddress = true;
            if (coinNetwork != network)
                throw JSONRPCError(RPC_INVALID_PARAMETER, std::string("Invalid address, wrong network type: ")+name_);
        } catch (const std::exception &) {
            isSparkAddress = false;
        }

        if (isSparkAddress) {
            UniValue amountAndMemo = sendTo[name_].get_obj();
            std::string memo = "";
            if (amountAndMemo.exists("memo"))
                memo = amountAndMemo["memo"].get_str();

            spark::OutputCoinData data;
            data.address = sAddress;
            data.memo = memo;

            if (amountAndMemo.exists("a"))
                 data.a = Scalar(amountAndMemo["a"].get_uint64());

            if (amountAndMemo.exists("iota"))
                data.iota = Scalar(amountAndMemo["iota"].get_uint64());
            const bool isAssetOutput = data.a != Scalar(uint64_t(0)) || data.iota != Scalar(uint64_t(0));

            CAmount nAmount(0);
            if (!amountAndMemo.exists("amount"))
                throw JSONRPCError(RPC_INVALID_PARAMETER, std::string("Invalid parameters, no amount: ")+name_);
            if (isAssetOutput)
                nAmount = AmountFromAssetValue(amountAndMemo["amount"], RegisteredAssetPrecision(data.a));
            else
                nAmount = AmountFromValue(amountAndMemo["amount"]);
            if (!isAssetOutput && nAmount <= 0)
                throw JSONRPCError(RPC_TYPE_ERROR, "Invalid amount for send");
            data.v = nAmount;

            bool subtractFee = false;
            if (isAssetOutput) {
                // The fee is FIRO. It must not be taken from the asset amount.
                if (amountAndMemo.exists("subtractFee") && amountAndMemo["subtractFee"].get_bool())
                    throw JSONRPCError(RPC_INVALID_PARAMETER, std::string("subtractFee cannot be taken from a SPATS asset amount: ") + name_);
            } else if (amountAndMemo.exists("subtractFee")) {
                subtractFee = amountAndMemo["subtractFee"].get_bool();
            } else {
                throw JSONRPCError(RPC_INVALID_PARAMETER, std::string("Invalid parameters, no subtractFee: ") + name_);
            }

            if (nAmount <= 0)
                throw JSONRPCError(RPC_TYPE_ERROR, "Invalid amount for send");
            ValidateFeeSubtractionAmount(nAmount, subtractFee, name_);

            if (isAssetOutput)
                spatsRecipients.push_back(data);
            else
                privateRecipients.push_back(std::make_pair(data, subtractFee));
            continue;
        }

        CBitcoinAddress address(name_);
        if (address.IsValid()) {
            if (setAddress.count(address))
                throw JSONRPCError(RPC_INVALID_PARAMETER,
                                   std::string("Invalid parameter, duplicated address: ") + name_);
            setAddress.insert(address);

            CScript scriptPubKey = GetScriptForDestination(address.Get());

            UniValue amountObj = sendTo[name_].get_obj();
            if ((amountObj.exists("a") && amountObj["a"].get_uint64() != 0) ||
                (amountObj.exists("iota") && amountObj["iota"].get_uint64() != 0))
                throw JSONRPCError(RPC_INVALID_PARAMETER,
                    std::string("Asset outputs require a Spark address: ") + name_);

            CAmount nAmount(0);
            if (amountObj.exists("amount"))
                nAmount = AmountFromValue(amountObj["amount"]);
            else
                throw JSONRPCError(RPC_INVALID_PARAMETER, std::string("Invalid parameters, no amount: ") + name_);
            if (nAmount <= 0)
                throw JSONRPCError(RPC_TYPE_ERROR, "Invalid amount for send");

            bool fSubtractFeeFromAmount = false;
            if (amountObj.exists("subtractFee"))
                fSubtractFeeFromAmount = amountObj["subtractFee"].get_bool();
            else
                throw JSONRPCError(RPC_INVALID_PARAMETER, std::string("Invalid parameters, no subtractFee: ") + name_);

            // Validate that amount is reasonable when fee is being subtracted
            ValidateFeeSubtractionAmount(nAmount, fSubtractFeeFromAmount, name_);

            CRecipient recipient = {scriptPubKey, nAmount, fSubtractFeeFromAmount, {}, {}};
            recipients.push_back(recipient);

            continue;
        }

        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, std::string("Invalid Firo address: ") + name_);
    }

    CAmount fee;
    CWalletTx wtx;
    try {
        wtx = pwallet->SpendAndStoreSpark(recipients, privateRecipients, spatsRecipients, fee, burn);
    } catch (const SparkFundsFragmented& e) {
        throw JSONRPCError(RPC_WALLET_ERROR,
            std::string(e.what()) + " Use spendsparksplit instead.");
    } catch (const SparkSpendCommitFailed& e) {
        throw JSONRPCError(RPC_WALLET_ERROR, e.what());
    } catch (const std::exception& e) {
        throw JSONRPCError(RPC_WALLET_ERROR, strprintf("Spark spend creation failed: %s", e.what()));
    }

    return wtx.GetHash().GetHex();
}

UniValue spendsparksplit(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() != 1)
        throw std::runtime_error(
                "spendsparksplit '{\"address\":{...},...}'\n"
                + HelpRequiringPassphrase(pwallet) + "\n"
                "\nSpend private FIRO, splitting the payment across single-input transactions\n"
                "when no one Spark coin can fund it. This does not spend Spark assets.\n"
                "Each key is a transparent address, a Spark address, or @sparkname.\n"
                "subtractFee is required on every output.\n"
                "\nArguments:\n"
                "1. recipients                  (object, required)\n"
                "   {\n"
                "     \"address\": {\n"
                "       \"amount\": n,          (numeric or string, required) Amount in " + CURRENCY_UNIT + "\n"
                "       \"subtractFee\": bool,  (boolean, required)\n"
                "       \"memo\": \"text\"        (string, optional) Spark outputs only\n"
                "     }\n"
                "   }\n"
                "\nResult:\n"
                "[                              (array) Always an array, including when one transaction is created\n"
                "  \"txid\",                      (string)\n"
                "  ...\n"
                "]\n"
                "\nExamples:\n"
                + HelpExampleCli("spendsparksplit", "'{\"TR1FW48J6ozpRu25U8giSDdTrdXXUYau7U\":{\"amount\":0.01,\"subtractFee\":false}}'")
                + HelpExampleRpc("spendsparksplit", "{\"TR1FW48J6ozpRu25U8giSDdTrdXXUYau7U\":{\"amount\":0.01,\"subtractFee\":false}}")
        );

    EnsureWalletIsUnlocked(pwallet);
    EnsureSparkWalletIsAvailable();

    if (!spark::IsSparkAllowed()) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Spark is not activated yet");
    }

    std::vector<CRecipient> recipients;
    std::vector<std::pair<spark::OutputCoinData, bool>> privateRecipients;

    UniValue sendTo;
    if (request.params[0].isStr()) {
        if (!sendTo.read(request.params[0].get_str())) {
            throw JSONRPCError(RPC_PARSE_ERROR, "Invalid JSON string");
        }
        if (!sendTo.isObject()) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "JSON parameter must be an object");
        }
    } else {
        sendTo = request.params[0].get_obj();
    }

    std::vector<std::string> keys = sendTo.getKeys();
    const spark::Params* params = spark::Params::get_default();
    std::set<CBitcoinAddress> setAddress;
    unsigned char network = spark::GetNetworkType();

    BOOST_FOREACH(const std::string& name_, keys)
    {
        spark::Address sAddress(params);
        bool isSparkAddress;
        std::string sparkAddressStr;

        if (!name_.empty() && name_[0] == '@') {
            LOCK(cs_main);

            CSparkNameManager *sparkNameManager = CSparkNameManager::GetInstance();
            if (!sparkNameManager->GetSparkAddress(name_.substr(1), sparkAddressStr))
                throw JSONRPCError(RPC_INVALID_PARAMETER, std::string("Spark name not found: ")+name_);
        } else {
            sparkAddressStr = name_;
        }

        try {
            unsigned char coinNetwork = sAddress.decode(sparkAddressStr);
            isSparkAddress = true;
            if (coinNetwork != network)
                throw JSONRPCError(RPC_INVALID_PARAMETER, std::string("Invalid address, wrong network type: ")+name_);
        } catch (const std::exception &) {
            isSparkAddress = false;
        }

        if (isSparkAddress) {
            UniValue amountAndMemo = sendTo[name_].get_obj();
            if ((amountAndMemo.exists("a") && amountAndMemo["a"].get_uint64() != 0) ||
                (amountAndMemo.exists("iota") && amountAndMemo["iota"].get_uint64() != 0))
                throw JSONRPCError(RPC_INVALID_PARAMETER,
                    std::string("spendsparksplit cannot spend Spark assets: ") + name_);
            CAmount nAmount(0);
            if (amountAndMemo.exists("amount"))
                nAmount = AmountFromValue(amountAndMemo["amount"]);
            else
                throw JSONRPCError(RPC_INVALID_PARAMETER, std::string("Invalid parameters, no amount: ")+name_);

            if (nAmount <= 0)
                throw JSONRPCError(RPC_TYPE_ERROR, "Invalid amount for send");

            std::string memo = "";
            if (amountAndMemo.exists("memo"))
                memo = amountAndMemo["memo"].get_str();

            bool subtractFee = false;
            if (amountAndMemo.exists("subtractFee"))
                subtractFee = amountAndMemo["subtractFee"].get_bool();
            else
                throw JSONRPCError(RPC_INVALID_PARAMETER, std::string("Invalid parameters, no subtractFee: ")+name_);

            ValidateFeeSubtractionAmount(nAmount, subtractFee, name_);

            spark::OutputCoinData data;
            data.address = sAddress;
            data.memo = memo;
            data.v = nAmount;
            privateRecipients.push_back(std::make_pair(data, subtractFee));
            continue;
        }

        CBitcoinAddress address(name_);
        if (address.IsValid()) {
            if (setAddress.count(address))
                throw JSONRPCError(RPC_INVALID_PARAMETER,
                                   std::string("Invalid parameter, duplicated address: ") + name_);
            setAddress.insert(address);

            CScript scriptPubKey = GetScriptForDestination(address.Get());

            UniValue amountObj = sendTo[name_].get_obj();
            if ((amountObj.exists("a") && amountObj["a"].get_uint64() != 0) ||
                (amountObj.exists("iota") && amountObj["iota"].get_uint64() != 0))
                throw JSONRPCError(RPC_INVALID_PARAMETER,
                    std::string("spendsparksplit cannot spend Spark assets: ") + name_);
            CAmount nAmount(0);
            if (amountObj.exists("amount"))
                nAmount = AmountFromValue(amountObj["amount"]);
            else
                throw JSONRPCError(RPC_INVALID_PARAMETER, std::string("Invalid parameters, no amount: ") + name_);
            if (nAmount <= 0)
                throw JSONRPCError(RPC_TYPE_ERROR, "Invalid amount for send");

            bool fSubtractFeeFromAmount = false;
            if (amountObj.exists("subtractFee"))
                fSubtractFeeFromAmount = amountObj["subtractFee"].get_bool();
            else
                throw JSONRPCError(RPC_INVALID_PARAMETER, std::string("Invalid parameters, no subtractFee: ") + name_);

            ValidateFeeSubtractionAmount(nAmount, fSubtractFeeFromAmount, name_);

            CRecipient recipient = {scriptPubKey, nAmount, fSubtractFeeFromAmount, {}, {}};
            recipients.push_back(recipient);
            continue;
        }

        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, std::string("Invalid Firo address: ") + name_);
    }

    CAmount fee;
    try {
        std::vector<CWalletTx> wtxs = pwallet->SpendAndStoreSparkSingleInput(
            recipients, privateRecipients, fee);
        UniValue result(UniValue::VARR);
        for (const CWalletTx& wtx : wtxs) {
            result.push_back(wtx.GetHash().GetHex());
        }
        return result;
    } catch (const sparkspendbatch::SparkSpendBatchPartialFailure& e) {
        throw JSONRPCError(RPC_WALLET_ERROR, e.what());
    } catch (const SparkFundsFragmented& e) {
        throw JSONRPCError(RPC_WALLET_ERROR, e.what());
    } catch (const InsufficientFunds& e) {
        throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, e.what());
    } catch (const std::exception& e) {
        throw JSONRPCError(RPC_WALLET_ERROR, e.what());
    }
}

UniValue sendspark(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() != 1)
        throw std::runtime_error(
                "sendspark '{\"address\":{...},...}'\n"
                + HelpRequiringPassphrase(pwallet) + "\n"
                "\nSame arguments and result as spendspark.\n"
                "Each key is a transparent address, a Spark address, or @sparkname.\n"
                "Omit a and iota to spend FIRO. Set both from listsparkassets to spend a Spark asset.\n"
                "subtractFee is required on a FIRO output and is rejected on an asset output.\n"
                "\nArguments:\n"
                "1. recipients                  (object, required)\n"
                "   {\n"
                "     \"address\": {\n"
                "       \"amount\": n,          (numeric or string, required)\n"
                "       \"subtractFee\": bool,  (boolean, required for FIRO)\n"
                "       \"memo\": \"text\",       (string, optional) Spark outputs only\n"
                "       \"a\": n,               (numeric, optional) Asset type. Omit for FIRO.\n"
                "       \"iota\": n             (numeric, optional) 0 for a fungible asset, otherwise the NFT identifier\n"
                "     },\n"
                "     \"burn\": [amount, a, iota] (array, optional) Burn a fungible asset. iota is 0.\n"
                "   }\n"
                "\nResult:\n"
                "\"txid\"                       (string) One transaction is created\n"
                "\nExamples:\n"
                + HelpExampleCli("sendspark", "'{\"TR1FW48J6ozpRu25U8giSDdTrdXXUYau7U\":{\"amount\":0.01,\"subtractFee\":false}}'")
                + HelpExampleRpc("sendspark", "{\"sr1...\":{\"amount\":\"0.50\",\"a\":1,\"iota\":0}}")
        );

    // Create a new request and call spendspark
    JSONRPCRequest newRequest;
    newRequest.authUser = request.authUser;
    newRequest.strMethod = "spendspark";
    newRequest.params = request.params;
    newRequest.fHelp = request.fHelp;
    newRequest.URI = request.URI;
    return spendspark(newRequest);
}


UniValue sendsparkmany(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() < 2 || request.params.size() > 4)
        throw std::runtime_error(
            "sendsparkmany \"fromaccount\" '{\"address\":amount,...}' ( \"comment\" '[\"address\",...]' )\n"
            "\nSpend private FIRO to several addresses. This does not spend Spark assets."
            + HelpRequiringPassphrase(pwallet) + "\n"
            "\nArguments:\n"
            "1. \"fromaccount\"         (string, required) Ignored. Pass \"\".\n"
            "2. amounts               (object, required) Address mapped to a FIRO amount\n"
            "    {\n"
            "      \"address\": amount  (numeric or string) Transparent address, Spark address, or @sparkname\n"
            "      ,...\n"
            "    }\n"
            "3. \"comment\"             (string, optional) Memo for a testnet Spark address (st...) or @sparkname.\n"
            "                         At most 31 bytes. A mainnet Spark address does not receive it.\n"
            "4. subtractfeefrom       (array, optional) Addresses whose amount pays the fee.\n"
            "                         Recipients listed here receive less FIRO. Otherwise the sender pays the fee.\n"
            "    [\n"
            "      \"address\",         (string)\n"
            "      ...\n"
            "    ]\n"
            "\nResult:\n"
            "\"txid\"                   (string) The transaction id for the send. Only 1 transaction is created regardless of \n"
            "                                    the number of addresses.\n"
            "\nExamples:\n"
            "\nSend amounts to different address types using Spark balance:\n"
            + HelpExampleCli("sendsparkmany", "\"\" '{\"TY2VzjuPgnhjx3G8NmSmUGr9orShiBqrDc\":0.001,\"TDkSCRA8jAZ9kyeYC36cQTEeWTQiNa6PtF\":0.001}'") +
            "\nSend to transparent and Spark addresses with comment:\n"
            + HelpExampleCli("sendsparkmany", "\"\" '{\"TY2VzjuPgnhjx3G8NmSmUGr9orShiBqrDc\":0.001,\"st172la2wfu5npkcunze9ufx0n7d4p65xmv7ktqy0ethw4ynl838yr3esd3rmg933prnlga8uhn0p4gn8r9hm4wjj2yd0xzerrvp6zlmn5e9w2jdgns2nlmyd9vzue7p85c0kpxsxsnmerqk\":0.002}' \"test payment\"") +
            "\nSend amounts with fee subtracted from specific addresses:\n"
            + HelpExampleCli("sendsparkmany", "\"\" '{\"TH8UvVbGXZGVjbakCpRjYhJbqKqrJVNtBP\":0.01,\"sr1hk87wuh660mss6vnxjf0syt4p6r6ptew97de3dvz698tl7p5p3w7h4m4hcw74mxnqhtz70r7gyydcx6pmkfmnew9q4z0c0muga3sd83h786znjx74ccsjwm284aswppqf2jd0sssendlj\":0.02}' '[\"TH8UvVbGXZGVjbqKqrJVNtBP\"]'") +
            "\nAs a json rpc call\n"
            + HelpExampleRpc("sendsparkmany", "\"\", \"{\\\"TY2VzjuPgnhjx3G8NmSmUGr9orShiBqrDc\\\":0.001,\\\"TDkSCRA8jAZ9kyeYC36cQTEeWTQiNa6PtF\\\":0.001}\", \"test payment\"")
        );

    LOCK2(cs_main, pwallet->cs_wallet);

    std::string strAccount = AccountFromValue(request.params[0]);
    
    // Handle both string and object formats like sendtoaddress does
    UniValue sendTo;
    if (request.params[1].isStr()) {
        // Parse JSON string parameter 
        if (!sendTo.read(request.params[1].get_str())) {
            throw JSONRPCError(RPC_PARSE_ERROR, "Invalid JSON string");
        }
        if (!sendTo.isObject()) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "JSON parameter must be an object");
        }
    } else if (request.params[1].isObject()) {
        // Direct object parameter
        sendTo = request.params[1].get_obj();
    } else {
        throw JSONRPCError(RPC_TYPE_ERROR, "Second parameter must be a JSON object or string");
    }

    // Handle comment parameter (parameter 3)
    std::string comment;
    if (request.params.size() > 2 && !request.params[2].isNull() && !request.params[2].get_str().empty()) {
        comment = request.params[2].get_str();
        LogPrintf("sendsparkmany: Using comment: %s\n", comment);
    }
    
    UniValue subtractFeeFromAmount(UniValue::VARR);
    if (request.params.size() > 3) {
        // Handle both string and array formats for subtractFeeFromAmount (now parameter 4)
        if (request.params[3].isStr()) {
            // Parse JSON string parameter 
            if (!subtractFeeFromAmount.read(request.params[3].get_str())) {
                throw JSONRPCError(RPC_PARSE_ERROR, "Invalid JSON string for subtractFeeFromAmount");
            }
            if (!subtractFeeFromAmount.isArray()) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "subtractFeeFromAmount JSON parameter must be an array");
            }
        } else if (request.params[3].isArray()) {
            // Direct array parameter
            subtractFeeFromAmount = request.params[3].get_array();
        } else {
            throw JSONRPCError(RPC_TYPE_ERROR, "Fourth parameter (subtractFeeFromAmount) must be a JSON array or string");
        }
    }

    // Convert sendsparkmany format to spendspark format
    UniValue convertedSendTo(UniValue::VOBJ);
    std::vector<std::string> keys = sendTo.getKeys();
    BOOST_FOREACH(const std::string& name_, keys)
    {
        CAmount nAmount = AmountFromValue(sendTo[name_]);
        if (nAmount <= 0)
            throw JSONRPCError(RPC_TYPE_ERROR, "Invalid amount for send");

        // Check if this address should have fee subtracted
        bool fSubtractFeeFromAmount = false;
        for (unsigned int idx = 0; idx < subtractFeeFromAmount.size(); idx++) {
            const UniValue& addr = subtractFeeFromAmount[idx];
            if (addr.get_str() == name_)
                fSubtractFeeFromAmount = true;
        }

        // Validate that amount is reasonable when fee is being subtracted
        ValidateFeeSubtractionAmount(nAmount, fSubtractFeeFromAmount, name_);

        // Create JSON object for this address in spendspark format
        UniValue addressParams(UniValue::VOBJ);
        addressParams.push_back(Pair("amount", ValueFromAmount(nAmount)));
        addressParams.push_back(Pair("subtractFee", fSubtractFeeFromAmount));
        
        // The comment is a memo only for a testnet Spark address or a Spark name.
        if (!comment.empty()) {
            const bool isSparkName = !name_.empty() && name_[0] == '@';
            const bool isTestnetSpark = name_.size() >= 2 && name_.compare(0, 2, "st") == 0;
            if (isSparkName || isTestnetSpark) {
                addressParams.push_back(Pair("memo", comment));
                LogPrintf("sendsparkmany: Added comment as memo for Spark address %s: %s\n", name_, comment);
            }
        }
        
        convertedSendTo.push_back(Pair(name_, addressParams));
    }

    // Create a new JSONRPCRequest for spendspark
    JSONRPCRequest convertedRequest;
    convertedRequest.fHelp = false;
    convertedRequest.params = UniValue(UniValue::VARR);
    convertedRequest.params.push_back(convertedSendTo);

    
    LogPrintf("sendsparkmany: Converted JSON object: %s\n", convertedSendTo.write());
    
    return spendspark(convertedRequest);
}


UniValue registersparkname(const JSONRPCRequest& request) {
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() < 3 || request.params.size() > 6) {
        throw std::runtime_error(
                "registersparkname \"name\" \"sparkaddress\" years ( \"additionaldata\" )\n"
                "registersparkname \"name\" \"sparkaddress\" years \"oldsparkaddress\" \"transferproof\" ( \"additionaldata\" )\n"
                + HelpRequiringPassphrase(pwallet) + "\n"
                "\nRegister a Spark name, or transfer one to a new Spark address.\n"
                "The name is 1 to 20 characters. years is 1 to 15.\n"
                "To transfer, the current owner first signs the hash from requestsparknametransfer\n"
                "with transfersparkname. Pass that hex proof here. The name, addresses, years,\n"
                "and additional data must be the values that were signed.\n"
                "\nArguments:\n"
                "1. \"name\"              (string, required) Spark name\n"
                "2. \"sparkaddress\"      (string, required) Spark address the name resolves to\n"
                "3. years               (numeric, required) Registration length, from 1 to 15\n"
                "4. \"additionaldata\"    (string, optional) Extra text on a registration.\n"
                "                         On a transfer, argument 4 is \"oldsparkaddress\" and argument 5 is \"transferproof\".\n"
                "                         \"additionaldata\" is then argument 6.\n"
                "\nResult:\n"
                "\"txid\"                 (string)\n"
                "\nExamples:\n"
                + HelpExampleCli("registersparkname", "\"alice\" \"sr1...\" 1")
                + HelpExampleRpc("registersparkname", "\"alice\", \"sr1...\", 1")
        );
    }

    EnsureWalletIsUnlocked(pwallet);
    EnsureSparkWalletIsAvailable();

    int chainHeight;
    {
        LOCK(cs_main);
        chainHeight = chainActive.Height() + 1;
    }

    const auto &consensusParams = Params().GetConsensus();

    // Ensure spark mints is already accepted by network so users will not lost their coins
    // due to other nodes will treat it as garbage data.
    if (!spark::IsSparkAllowed(chainHeight) ||
        chainHeight < consensusParams.nSparkNamesStartBlock) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Spark names are not activated yet");
    }

    bool fTransfer = request.params.size() > 4;
    if (fTransfer && chainHeight < consensusParams.nSparkNamesV2StartBlock) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Spark name transfers are not activated yet");
    }

    if (!fTransfer && request.params.size() > 4)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameters");

    std::string sparkName = request.params[0].get_str();
    std::string sparkAddress = request.params[1].get_str();
    std::string additionalData;

    int numberOfYears = request.params[2].get_int();
    if (numberOfYears < 1 || numberOfYears > 15)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid number of years");

    std::size_t additionalDataIndex = fTransfer ? 5 : 3;
    if (request.params.size() > additionalDataIndex)
        additionalData = request.params[additionalDataIndex].get_str();

    if (sparkName.empty() || sparkName.size() > 20)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid spark name");

    CSparkNameTxData    sparkNameData;
    sparkNameData.nVersion = chainHeight >= consensusParams.nSparkNamesV2StartBlock ? CSparkNameTxData::CURRENT_VERSION : 1;
    sparkNameData.operationType = fTransfer ? CSparkNameTxData::opTransfer : CSparkNameTxData::opRegister;
    sparkNameData.name = sparkName;
    sparkNameData.sparkAddress = sparkAddress;
    sparkNameData.additionalInfo = additionalData;
    sparkNameData.sparkNameValidityBlocks = numberOfYears * 365*24*24;

    if (fTransfer) {
        sparkNameData.oldSparkAddress = request.params[3].get_str();
        std::string transferProofHex = request.params[4].get_str();
        // sanity check
        if (transferProofHex.size() > 2048)
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid transfer proof");
        sparkNameData.transferOwnershipProof = ParseHex(request.params[4].get_str());
    }

    CSparkNameManager *sparkNameManager = CSparkNameManager::GetInstance();
    std::string errorDescription;
    if (!sparkNameManager->ValidateSparkNameData(sparkNameData, errorDescription))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Error creating spark name: "+ errorDescription);

    CAmount sparkNameFee = consensusParams.nSparkNamesFee[sparkName.size()]*COIN*numberOfYears;
    CAmount fee;
    CWalletTx wtx;
    try {
        wtx = pwallet->CreateSparkNameTransaction(
            sparkNameData, sparkNameFee, fee, nullptr, chainHeight);
    } catch (const std::exception &x) {
        throw JSONRPCError(RPC_WALLET_ERROR, std::string("Spark name registration failed: ") + x.what());
    }

    {
        CValidationState state;
        CReserveKey reserveKey(pwallet);
        if (!pwallet->CommitTransaction(wtx, reserveKey, g_connman.get(), state, true)) {
            std::string rejectReason = FormatStateMessage(state);
            throw JSONRPCError(RPC_WALLET_ERROR,
                "Spark name transaction was rejected" +
                (rejectReason.empty() ? std::string() : ": " + rejectReason));
        }
    }

    return wtx.GetHash().GetHex();
}

UniValue requestsparknametransfer(const JSONRPCRequest &request) {
    if (request.fHelp || request.params.size() < 4 || request.params.size() > 5) {
        throw std::runtime_error(
            "requestsparknametransfer \"name\" \"newsparkaddress\" years \"oldsparkaddress\" ( \"additionaldata\" )\n"
            "\nBuild the hash the current Spark name owner signs with transfersparkname.\n"
            "This does not create a transaction. years is 1 to 15, and the name is 1 to 20 characters.\n"
            "Pass the same values later to registersparkname.\n"
            "\nArguments:\n"
            "1. \"name\"              (string, required) Spark name\n"
            "2. \"newsparkaddress\"   (string, required) Spark address that will own the name\n"
            "3. years               (numeric, required) Registration length, from 1 to 15\n"
            "4. \"oldsparkaddress\"   (string, required) Current owner's Spark address\n"
            "5. \"additionaldata\"    (string, optional) Extra text stored with the name\n"
            "\nResult:\n"
            "\"hash\"                 (string) Hex hash for transfersparkname\n"
            "\nExamples:\n"
            + HelpExampleCli("requestsparknametransfer", "\"alice\" \"sr1...\" 1 \"sr1...\"")
            + HelpExampleRpc("requestsparknametransfer", "\"alice\", \"sr1...\", 1, \"sr1...\"")
        );
    }

    if (request.params.size() < 4 || request.params.size() > 5)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameters");

    // Use the next-block height: the resulting transfer transaction will be validated at
    // chainActive.Height() + 1, so the v2.1 inputsHash decision must be made against that
    // height (matching GetSparkNameFeeScript) to stay valid across the activation boundary.
    int chainHeight;
    {
        LOCK(cs_main);
        chainHeight = chainActive.Height() + 1;
    }
    const auto &consensusParams = Params().GetConsensus();
    if (chainHeight < consensusParams.nSparkNamesV2StartBlock) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Spark name transfers are not activated yet");
    }

    std::string sparkName = request.params[0].get_str();
    std::string sparkAddress = request.params[1].get_str();
    std::string additionalData;

    int numberOfYears = request.params[2].get_int();
    if (numberOfYears < 1 || numberOfYears > 15)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid number of years");

    std::string oldSparkAddress = request.params[3].get_str();

    if (request.params.size() >= 5)
        additionalData = request.params[4].get_str();

    if (sparkName.empty() || sparkName.size() > 20)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid spark name");

    CSparkNameTxData    sparkNameData;
    sparkNameData.nVersion = CSparkNameTxData::CURRENT_VERSION;
    sparkNameData.name = sparkName;
    sparkNameData.sparkAddress = sparkAddress;
    sparkNameData.oldSparkAddress = oldSparkAddress;
    sparkNameData.additionalInfo = additionalData;
    sparkNameData.sparkNameValidityBlocks = numberOfYears * 365*24*24;
    sparkNameData.operationType = CSparkNameTxData::opTransfer;

    // V2.1+: bind inputsHash to the name's current expiration height so the proof
    // is specific to this registration cycle and cannot be replayed after the name
    // expires and is re-registered at the same address.
    if (chainHeight >= consensusParams.nSparkNamesV21StartBlock) {
        CSparkNameManager *sparkNameManager = CSparkNameManager::GetInstance();
        try {
            uint64_t expirationHeight = sparkNameManager->GetSparkNameBlockHeight(sparkName);
            CHashWriter hw(SER_GETHASH, PROTOCOL_VERSION);
            hw << expirationHeight;
            sparkNameData.inputsHash = hw.GetHash();
        } catch (const std::exception &x) {
            throw JSONRPCError(RPC_INVALID_PARAMETER,
                std::string("Spark name not found or not active: ") + x.what());
        }
    }

    CHashWriter ss(SER_GETHASH, PROTOCOL_VERSION);
    ss << sparkNameData;

    CHashWriter hashStream(SER_GETHASH, PROTOCOL_VERSION);
    hashStream << "SparkNameTransferProof";
    hashStream << sparkNameData.oldSparkAddress << sparkNameData.sparkAddress;
    hashStream << ss.GetHash();

    return hashStream.GetHash().ToString();
}

UniValue transfersparkname(const JSONRPCRequest &request) {
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() != 2) {
        throw std::runtime_error(
            "transfersparkname \"oldsparkaddress\" \"requesthash\"\n"
            + HelpRequiringPassphrase(pwallet) + "\n"
            "\nSign a Spark name transfer request. This wallet must own oldsparkaddress.\n"
            "requesthash comes from requestsparknametransfer. Give the result to the caller\n"
            "of registersparkname as transferproof.\n"
            "\nArguments:\n"
            "1. \"oldsparkaddress\"   (string, required) Spark address that currently owns the name\n"
            "2. \"requesthash\"       (string, required) Hex hash from requestsparknametransfer\n"
            "\nResult:\n"
            "\"proof\"                (string) Hex ownership proof\n"
            "\nExamples:\n"
            + HelpExampleCli("transfersparkname", "\"sr1...\" \"hash\"")
            + HelpExampleRpc("transfersparkname", "\"sr1...\", \"hash\"")
        );
    }

    EnsureWalletIsUnlocked(pwallet);
    EnsureSparkWalletIsAvailable();

    const spark::Params* params = spark::Params::get_default();
    spark::SpendKey spendKey(params);
    try {
        spendKey = std::move(pwallet->sparkWallet->generateSpendKey(params));
    } catch (const WalletLocked&) {
        throw JSONRPCError(RPC_WALLET_UNLOCK_NEEDED, "Unable to generate spend key, wallet may be locked");
    } catch (const std::exception&) {
        throw std::runtime_error(_("Unable to generate spend key."));
    }

    std::string oldSparkAddress = request.params[0].get_str();
    std::string requestHash = request.params[1].get_str();

    spark::Address  address(spark::Params::get_default());
    try {
        address.decode(oldSparkAddress);
    } catch (std::exception& e) {
        throw std::runtime_error(_("Invalid spark address"));
    }

    if (!pwallet->sparkWallet->isAddressMine(address))
        throw std::runtime_error(_("Spark address doesn't belong to the wallet"));
    
    spark::Scalar m;
    try {
        m.SetHex(requestHash);
    }
    catch (const std::exception &) {
        throw std::runtime_error("Failed to set hex for scalar, try again");
    }

    spark::OwnershipProof ownProof;
    address.prove_own(m, spendKey, spark::FullViewKey(spendKey), ownProof);

    CDataStream ownStream(SER_NETWORK, PROTOCOL_VERSION);
    ownStream << ownProof;
    
    return HexStr(ownStream.begin(), ownStream.end());
}

UniValue identifysparkcoins(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() != 1)
        throw std::runtime_error(
                "identifysparkcoins \"txid\"\n"
                "\nScan one transaction for private coins that belong to this wallet and record them.\n"
                "Balances are private FIRO amounts in the smallest unit, before and after the scan.\n"
                "\nArguments:\n"
                "1. \"txid\"                    (string, required) Transaction id\n"
                "\nResult:\n"
                "{\n"
                "  \"Old availableBalance\": n,   (numeric)\n"
                "  \"Old unconfirmedBalance\": n, (numeric)\n"
                "  \"Old fullBalance\": n,        (numeric)\n"
                "  \"availableBalance\": n,       (numeric)\n"
                "  \"unconfirmedBalance\": n,     (numeric)\n"
                "  \"fullBalance\": n             (numeric)\n"
                "}\n"
                "\nExamples:\n"
                + HelpExampleCli("identifysparkcoins", "\"txid\"")
                + HelpExampleRpc("identifysparkcoins", "\"txid\"")
        );

    EnsureSparkWalletIsAvailable();

    uint256 txHash;
    txHash.SetHex(request.params[0].get_str());

    CTransactionRef tx;
    uint256 hashBlock;
    if (!GetTransaction(txHash, tx,  Params().GetConsensus(), hashBlock))
        throw std::runtime_error(
                "Transaction is not found by the given txHash.");
    CWalletDB walletdb(pwallet->strWalletFile);

    UniValue results(UniValue::VOBJ);
    results.push_back(Pair("Old availableBalance",pwallet->sparkWallet->getAvailableBalance()));
    results.push_back(Pair("Old unconfirmedBalance",pwallet->sparkWallet->getUnconfirmedBalance()));
    results.push_back(Pair("Old fullBalance",pwallet->sparkWallet->getFullBalance()));

    if (tx->IsSparkTransaction() && !tx->IsCoinBase()) {
        auto coins =  spark::GetSparkMintCoins(*tx);
        uint256 txHash = tx->GetHash();
        pwallet->sparkWallet->UpdateMintState(coins, txHash, walletdb);
    }

    results.push_back(Pair("availableBalance",pwallet->sparkWallet->getAvailableBalance()));
    results.push_back(Pair("unconfirmedBalance",pwallet->sparkWallet->getUnconfirmedBalance()));
    results.push_back(Pair("fullBalance",pwallet->sparkWallet->getFullBalance()));

    return results;
}

UniValue getsparkcoinaddr(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() != 1)
        throw std::runtime_error(
                "getsparkcoinaddr \"txid\"\n"
                "\nReturn private FIRO coins from this wallet that were created by txid.\n"
                "Spark asset coins are not included.\n"
                "\nArguments:\n"
                "1. \"txid\"            (string, required) Transaction id\n"
                "\nResult:\n"
                "[\n"
                "  {\n"
                "    \"address\": \"xxx\",  (string) Spark address that received the coin\n"
                "    \"memo\": \"text\",    (string)\n"
                "    \"amount\": n        (numeric) FIRO amount\n"
                "  },\n"
                "  ...\n"
                "]\n"
                "\nExamples:\n"
                + HelpExampleCli("getsparkcoinaddr", "\"txid\"")
                + HelpExampleRpc("getsparkcoinaddr", "\"txid\"")
        );

    EnsureSparkWalletIsAvailable();

    uint256 txHash;
    txHash.SetHex(request.params[0].get_str());

    CTransactionRef tx;
    uint256 hashBlock;
    GetTransaction(txHash, tx,  Params().GetConsensus(), hashBlock);

    UniValue results(UniValue::VARR);;
    assert(pwallet != NULL);

    std::unordered_map<uint256, CSparkMintMeta> coins = pwallet->sparkWallet->getMintMap();
    unsigned char network = spark::GetNetworkType();

    for (const auto& coin : coins)
    {
        if (txHash == coin.second.txid && !coin.second.IsSpats()) {
            spark::Address address = pwallet->sparkWallet->getAddress(coin.second.i);
            UniValue entry(UniValue::VOBJ);
            entry.push_back(Pair("address", address.encode(network)));
            entry.push_back(Pair("memo", SanitizeString(coin.second.memo)));
            entry.push_back(Pair("amount", ValueFromAmount(coin.second.v)));
            results.push_back(entry);
        }
    }

    return results;
}


UniValue removetxmempool(const JSONRPCRequest& request) {
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() != 1)
        throw std::runtime_error(
                "removetxmempool <txid>\n"
                + HelpRequiringPassphrase(pwallet));

    uint256 hash;
    hash.SetHex(request.params[0].get_str());

    if (pwallet->IsLocked())
        throw JSONRPCError(RPC_WALLET_UNLOCK_NEEDED,
                           "Error: Please enter the wallet passphrase with walletpassphrase first.");

    LOCK(cs_main);
    {
        LOCK(mempool.cs);
        if (mempool.exists(hash)) {
            LogPrintf("[Ooops], Uncomplete function\n");
            CTransactionRef tx;
            tx = txpools.get(hash);
            txpools.removeRecursive(*tx);
            return NullUniValue;
        }
    }

    return NullUniValue;
}

UniValue removetxwallet(const JSONRPCRequest& request) {
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() != 1)
        throw std::runtime_error("removetxwallet <txid>\n" + HelpRequiringPassphrase(pwallet));

    uint256 hash;
    hash.SetHex(request.params[0].get_str());

    if (pwallet->IsLocked())
        throw JSONRPCError(RPC_WALLET_UNLOCK_NEEDED, "Error: Please enter the wallet passphrase with walletpassphrase first.");

    pwallet->EraseFromWallet(hash);
    return NullUniValue;
}


// Calculate the size of the transaction assuming all signatures are max size
// Use DummySignatureCreator, which inserts 72 byte signatures everywhere.
// TODO: re-use this in CWallet::CreateTransaction (right now
// CreateTransaction uses the constructed dummy-signed tx to do a priority
// calculation, but we should be able to refactor after priority is removed).
// NOTE: this requires that all inputs must be in mapWallet (eg the tx should
// be IsAllFromMe).
int64_t CalculateMaximumSignedTxSize(CWallet * const pwallet, const CTransaction &tx)
{
    CMutableTransaction txNew(tx);
    std::vector<std::pair<CWalletTx *, unsigned int>> vCoins;
    // Look up the inputs.  We should have already checked that this transaction
    // IsAllFromMe(ISMINE_SPENDABLE), so every input should already be in our
    // wallet, with a valid index into the vout array.
    for (auto& input : tx.vin) {
        const auto mi = pwallet->mapWallet.find(input.prevout.hash);
        assert(mi != pwallet->mapWallet.end() && input.prevout.n < mi->second.tx->vout.size());
        vCoins.emplace_back(std::make_pair(&(mi->second), input.prevout.n));
    }
    if (!pwallet->DummySignTx(txNew, vCoins)) {
        // This should never happen, because IsAllFromMe(ISMINE_SPENDABLE)
        // implies that we can sign for every input.
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Transaction contains inputs that cannot be signed");
    }
    return GetVirtualTransactionSize(txNew);
}

UniValue bumpfee(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() < 1 || request.params.size() > 2) {
        throw std::runtime_error(
            "bumpfee \"txid\" ( options ) \n"
            "\nBumps the fee of an opt-in-RBF transaction T, replacing it with a new transaction B.\n"
            "An opt-in RBF transaction with the given txid must be in the wallet.\n"
            "The command will pay the additional fee by decreasing (or perhaps removing) its change output.\n"
            "If the change output is not big enough to cover the increased fee, the command will currently fail\n"
            "instead of adding new inputs to compensate. (A future implementation could improve this.)\n"
            "The command will fail if the wallet or mempool contains a transaction that spends one of T's outputs.\n"
            "By default, the new fee will be calculated automatically using estimatefee.\n"
            "The user can specify a confirmation target for estimatefee.\n"
            "Alternatively, the user can specify totalFee, or use RPC setpaytxfee to set a higher fee rate.\n"
            "At a minimum, the new fee rate must be high enough to pay an additional new relay fee (incrementalfee\n"
            "returned by getnetworkinfo) to enter the node's mempool.\n"
            "\nArguments:\n"
            "1. txid                  (string, required) The txid to be bumped\n"
            "2. options               (object, optional)\n"
            "   {\n"
            "     \"confTarget\"        (numeric, optional) Confirmation target (in blocks)\n"
            "     \"totalFee\"          (numeric, optional) Total fee (NOT feerate) to pay, in satoshis.\n"
            "                         In rare cases, the actual fee paid might be slightly higher than the specified\n"
            "                         totalFee if the tx change output has to be removed because it is too close to\n"
            "                         the dust threshold.\n"
            "     \"replaceable\"       (boolean, optional, default true) Whether the new transaction should still be\n"
            "                         marked bip-125 replaceable. If true, the sequence numbers in the transaction will\n"
            "                         be left unchanged from the original. If false, any input sequence numbers in the\n"
            "                         original transaction that were less than 0xfffffffe will be increased to 0xfffffffe\n"
            "                         so the new transaction will not be explicitly bip-125 replaceable (though it may\n"
            "                         still be replacable in practice, for example if it has unconfirmed ancestors which\n"
            "                         are replaceable).\n"
            "   }\n"
            "\nResult:\n"
            "{\n"
            "  \"txid\":    \"value\",   (string)  The id of the new transaction\n"
            "  \"origfee\":  n,         (numeric) Fee of the replaced transaction\n"
            "  \"fee\":      n,         (numeric) Fee of the new transaction\n"
            "  \"errors\":  [ str... ] (json array of strings) Errors encountered during processing (may be empty)\n"
            "}\n"
            "\nExamples:\n"
            "\nBump the fee, get the new transaction\'s txid\n" +
            HelpExampleCli("bumpfee", "<txid>"));
    }

    RPCTypeCheck(request.params, boost::assign::list_of(UniValue::VSTR)(UniValue::VOBJ));
    uint256 hash;
    hash.SetHex(request.params[0].get_str());

    // retrieve the original tx from the wallet
    LOCK2(cs_main, pwallet->cs_wallet);
    EnsureWalletIsUnlocked(pwallet);
    if (!pwallet->mapWallet.count(hash)) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid or non-wallet transaction id");
    }
    CWalletTx& wtx = pwallet->mapWallet[hash];

    if (pwallet->HasWalletSpend(hash)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Transaction has descendants in the wallet");
    }

    {
        LOCK(mempool.cs);
        auto it = mempool.mapTx.find(hash);
        if (it != mempool.mapTx.end() && it->GetCountWithDescendants() > 1) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Transaction has descendants in the mempool");
        }
    }

    if (wtx.GetDepthInMainChain() != 0) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Transaction has been mined, or is conflicted with a mined transaction");
    }

    if (!SignalsOptInRBF(wtx)) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Transaction is not BIP 125 replaceable");
    }

    if (wtx.mapValue.count("replaced_by_txid")) {
        throw JSONRPCError(RPC_WALLET_ERROR, strprintf("Cannot bump transaction %s which was already bumped by transaction %s", hash.ToString(), wtx.mapValue.at("replaced_by_txid")));
    }

    // check that original tx consists entirely of our inputs
    // if not, we can't bump the fee, because the wallet has no way of knowing the value of the other inputs (thus the fee)
    if (!pwallet->IsAllFromMe(wtx, ISMINE_SPENDABLE)) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Transaction contains inputs that don't belong to this wallet");
    }

    // figure out which output was change
    // if there was no change output or multiple change outputs, fail
    int nOutput = -1;
    for (size_t i = 0; i < wtx.tx->vout.size(); ++i) {
        if (pwallet->IsChange(wtx.tx->GetHash(), wtx.tx->vout[i])) {
            if (nOutput != -1) {
                throw JSONRPCError(RPC_WALLET_ERROR, "Transaction has multiple change outputs");
            }
            nOutput = i;
        }
    }
    if (nOutput == -1) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Transaction does not have a change output");
    }

    // Calculate the expected size of the new transaction.
    int64_t txSize = GetVirtualTransactionSize(*(wtx.tx));
    const int64_t maxNewTxSize = CalculateMaximumSignedTxSize(pwallet, *wtx.tx);

    // optional parameters
    bool specifiedConfirmTarget = false;
    int newConfirmTarget = nTxConfirmTarget;
    CAmount totalFee = 0;
    bool replaceable = true;
    if (request.params.size() > 1) {
        UniValue options = request.params[1];
        RPCTypeCheckObj(options,
            {
                {"confTarget", UniValueType(UniValue::VNUM)},
                {"totalFee", UniValueType(UniValue::VNUM)},
                {"replaceable", UniValueType(UniValue::VBOOL)},
            },
            true, true);

        if (options.exists("confTarget") && options.exists("totalFee")) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "confTarget and totalFee options should not both be set. Please provide either a confirmation target for fee estimation or an explicit total fee for the transaction.");
        } else if (options.exists("confTarget")) {
            specifiedConfirmTarget = true;
            newConfirmTarget = options["confTarget"].get_int();
            if (newConfirmTarget <= 0) { // upper-bound will be checked by estimatefee/smartfee
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid confTarget (cannot be <= 0)");
            }
        } else if (options.exists("totalFee")) {
            totalFee = options["totalFee"].get_int64();
            CAmount requiredFee = CWallet::GetRequiredFee(maxNewTxSize);
            if (totalFee < requiredFee ) {
                throw JSONRPCError(RPC_INVALID_PARAMETER,
                                   strprintf("Insufficient totalFee (cannot be less than required fee %s)",
                                             FormatMoney(requiredFee)));
            }
        }

        if (options.exists("replaceable")) {
            replaceable = options["replaceable"].get_bool();
        }
    }

    // calculate the old fee and fee-rate
    CAmount nOldFee = wtx.GetDebit(ISMINE_SPENDABLE) - wtx.tx->GetValueOut();
    CFeeRate nOldFeeRate(nOldFee, txSize);
    CAmount nNewFee;
    CFeeRate nNewFeeRate;
    // The wallet uses a conservative WALLET_INCREMENTAL_RELAY_FEE value to
    // future proof against changes to network wide policy for incremental relay
    // fee that our node may not be aware of.
    CFeeRate walletIncrementalRelayFee = CFeeRate(WALLET_INCREMENTAL_RELAY_FEE);
    if (::incrementalRelayFee > walletIncrementalRelayFee) {
        walletIncrementalRelayFee = ::incrementalRelayFee;
    }

    if (totalFee > 0) {
        CAmount minTotalFee = nOldFeeRate.GetFee(maxNewTxSize) + ::incrementalRelayFee.GetFee(maxNewTxSize);
        if (totalFee < minTotalFee) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Insufficient totalFee, must be at least %s (oldFee %s + incrementalFee %s)",
                                                                FormatMoney(minTotalFee), FormatMoney(nOldFeeRate.GetFee(maxNewTxSize)), FormatMoney(::incrementalRelayFee.GetFee(maxNewTxSize))));
        }
        nNewFee = totalFee;
        nNewFeeRate = CFeeRate(totalFee, maxNewTxSize);
    } else {
        // if user specified a confirm target then don't consider any global payTxFee
        if (specifiedConfirmTarget) {
            nNewFee = CWallet::GetMinimumFee(maxNewTxSize, newConfirmTarget, mempool, CAmount(0));
        }
        // otherwise use the regular wallet logic to select payTxFee or default confirm target
        else {
            nNewFee = CWallet::GetMinimumFee(maxNewTxSize, newConfirmTarget, mempool);
        }

        nNewFeeRate = CFeeRate(nNewFee, maxNewTxSize);

        // New fee rate must be at least old rate + minimum incremental relay rate
        // walletIncrementalRelayFee.GetFeePerK() should be exact, because it's initialized
        // in that unit (fee per kb).
        // However, nOldFeeRate is a calculated value from the tx fee/size, so
        // add 1 satoshi to the result, because it may have been rounded down.
        if (nNewFeeRate.GetFeePerK() < nOldFeeRate.GetFeePerK() + 1 + walletIncrementalRelayFee.GetFeePerK()) {
            nNewFeeRate = CFeeRate(nOldFeeRate.GetFeePerK() + 1 + walletIncrementalRelayFee.GetFeePerK());
            nNewFee = nNewFeeRate.GetFee(maxNewTxSize);
        }
    }

    // Check that in all cases the new fee doesn't violate maxTxFee
     if (nNewFee > maxTxFee) {
         throw JSONRPCError(RPC_WALLET_ERROR,
                            strprintf("Specified or calculated fee %s is too high (cannot be higher than maxTxFee %s)",
                                      FormatMoney(nNewFee), FormatMoney(maxTxFee)));
     }

    // check that fee rate is higher than mempool's minimum fee
    // (no point in bumping fee if we know that the new tx won't be accepted to the mempool)
    // This may occur if the user set TotalFee or paytxfee too low, if fallbackfee is too low, or, perhaps,
    // in a rare situation where the mempool minimum fee increased significantly since the fee estimation just a
    // moment earlier. In this case, we report an error to the user, who may use totalFee to make an adjustment.
    CFeeRate minMempoolFeeRate = mempool.GetMinFee(GetArg("-maxmempool", DEFAULT_MAX_MEMPOOL_SIZE) * 1000000);
    if (nNewFeeRate.GetFeePerK() < minMempoolFeeRate.GetFeePerK()) {
        throw JSONRPCError(RPC_WALLET_ERROR, strprintf("New fee rate (%s) is less than the minimum fee rate (%s) to get into the mempool. totalFee value should to be at least %s or settxfee value should be at least %s to add transaction.", FormatMoney(nNewFeeRate.GetFeePerK()), FormatMoney(minMempoolFeeRate.GetFeePerK()), FormatMoney(minMempoolFeeRate.GetFee(maxNewTxSize)), FormatMoney(minMempoolFeeRate.GetFeePerK())));
    }

    // Now modify the output to increase the fee.
    // If the output is not large enough to pay the fee, fail.
    CAmount nDelta = nNewFee - nOldFee;
    assert(nDelta > 0);
    CMutableTransaction tx(*(wtx.tx));
    CTxOut* poutput = &(tx.vout[nOutput]);
    if (poutput->nValue < nDelta) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Change output is too small to bump the fee");
    }

    // If the output would become dust, discard it (converting the dust to fee)
    poutput->nValue -= nDelta;
    if (poutput->nValue <= poutput->GetDustThreshold(::dustRelayFee)) {
        LogPrint("rpc", "Bumping fee and discarding dust output\n");
        nNewFee += poutput->nValue;
        tx.vout.erase(tx.vout.begin() + nOutput);
    }

    // Mark new tx not replaceable, if requested.
    if (!replaceable) {
        for (auto& input : tx.vin) {
            if (input.nSequence < 0xfffffffe) input.nSequence = 0xfffffffe;
        }
    }

    // sign the new tx
    CTransaction txNewConst(tx);
    int nIn = 0;
    for (auto& input : tx.vin) {
        std::map<uint256, CWalletTx>::const_iterator mi = pwallet->mapWallet.find(input.prevout.hash);
        assert(mi != pwallet->mapWallet.end() && input.prevout.n < mi->second.tx->vout.size());
        const CScript& scriptPubKey = mi->second.tx->vout[input.prevout.n].scriptPubKey;
        const CAmount& amount = mi->second.tx->vout[input.prevout.n].nValue;
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(pwallet, &txNewConst, nIn, amount, SIGHASH_ALL), scriptPubKey, sigdata)) {
            throw JSONRPCError(RPC_WALLET_ERROR, "Can't sign transaction.");
        }
        UpdateTransaction(tx, nIn, sigdata);
        nIn++;
    }

    // commit/broadcast the tx
    CReserveKey reservekey(pwallet);
    CWalletTx wtxBumped(pwallet, MakeTransactionRef(std::move(tx)));
    wtxBumped.mapValue = wtx.mapValue;
    wtxBumped.mapValue["replaces_txid"] = hash.ToString();
    wtxBumped.vOrderForm = wtx.vOrderForm;
    wtxBumped.strFromAccount = wtx.strFromAccount;
    wtxBumped.fTimeReceivedIsTxTime = true;
    wtxBumped.fFromMe = true;
    CValidationState state;
    if (!pwallet->CommitTransaction(wtxBumped, reservekey, g_connman.get(), state)) {
        // NOTE: CommitTransaction never returns false, so this should never happen.
        throw JSONRPCError(RPC_WALLET_ERROR, strprintf("Error: The transaction was rejected! Reason given: %s", state.GetRejectReason()));
    }

    UniValue vErrors(UniValue::VARR);
    if (state.IsInvalid()) {
        // This can happen if the mempool rejected the transaction.  Report
        // what happened in the "errors" response.
        vErrors.push_back(strprintf("Error: The transaction was rejected: %s", FormatStateMessage(state)));
    }

    // mark the original tx as bumped
    if (!pwallet->MarkReplaced(wtx.GetHash(), wtxBumped.GetHash())) {
        // TODO: see if JSON-RPC has a standard way of returning a response
        // along with an exception. It would be good to return information about
        // wtxBumped to the caller even if marking the original transaction
        // replaced does not succeed for some reason.
        vErrors.push_back("Error: Created new bumpfee transaction but could not mark the original transaction as replaced.");
    }

    UniValue result(UniValue::VOBJ);
    result.push_back(Pair("txid", wtxBumped.GetHash().GetHex()));
    result.push_back(Pair("origfee", ValueFromAmount(nOldFee)));
    result.push_back(Pair("fee", ValueFromAmount(nNewFee)));
    result.push_back(Pair("errors", vErrors));

    return result;
}

/******************************************************************************/
/*                                                                            */
/*                              BIP47                                         */
/*                                                                            */
/******************************************************************************/

UniValue listrapaddresses(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    auto help = []() {
        throw std::runtime_error(
            "listrapaddresses verbose \n"
            "Lists all existing receiving RAP addresses with labels. \n"
            "verbose: (bool, optional) - displays all used and next(unused) addresses for each RAP address,\n"
            "\t\tas well as all sending RAP addresses with addresses.\n"
            "Example:\n" +
            HelpExampleCli("listrapaddresses true", ""));
    };

    if (request.fHelp || request.params.size() > 1) {
        help();
    }
    bool verbose = false;
    if (request.params.size() == 1)
        try {
            verbose = request.params[0].getBool();
        } catch (...) {
            help();
        }

    UniValue result(UniValue::VARR);

    if (!verbose) {
        std::vector<bip47::CPaymentCodeDescription> descriptions;
        {
            LOCK(pwallet->cs_wallet);
            descriptions = pwallet->ListPcodes();
        }
        for(bip47::CPaymentCodeDescription const & info : descriptions) {
            UniValue r(UniValue::VOBJ);
            r.push_back(Pair("RAPaddr", std::get<1>(info).toString()));
            r.push_back(Pair("Label",std::get<2>(info)));
            r.push_back(Pair("NotificationAddr",std::get<3>(info).ToString()));
            result.push_back(r);
        }
        return result;
    }

    {
        UniValue r(UniValue::VOBJ);
        LOCK(pwallet->cs_wallet);
        pwallet->GetBip47Wallet()->enumerateReceivers(
            [&result](bip47::CAccountReceiver const & receiver)->bool {
                UniValue r(UniValue::VOBJ);
                r.push_back(Pair("MyRAPaddr", receiver.getMyPcode().toString()));
                r.push_back(Pair("Label", receiver.getLabel()));
                r.push_back(Pair("NotificationAddr",receiver.getMyNotificationAddress().ToString()));
                size_t n = 0;
                for(bip47::CPaymentChannel const & pchannel : receiver.getPchannels()) {
                    r.push_back(Pair(std::string("TheirRapAddr"), pchannel.getTheirPcode().toString()));
                    n = 0;
                    for(bip47::MyAddrContT::value_type const & addr: pchannel.generateMyUsedAddresses()) {
                        r.push_back(Pair(std::string("MyUsed") + std::to_string(n++), addr.first.ToString()));
                    }
                    n = 0;
                    for(bip47::MyAddrContT::value_type const & addr: pchannel.generateMyNextAddresses()) {
                        r.push_back(Pair(std::string("MyNext") + std::to_string(n++), addr.first.ToString()));
                    }
                }
                result.push_back(r);
                return true;
            }
        );
    }
    {
        UniValue r(UniValue::VOBJ);
        LOCK(pwallet->cs_wallet);
        pwallet->GetBip47Wallet()->enumerateSenders(
            [&result](bip47::CAccountSender  const & sender)->bool {
                UniValue r(UniValue::VOBJ);
                r.push_back(Pair("TheirRapAddr", sender.getTheirPcode().toString()));
                r.push_back(Pair("NotificationTxid", sender.getNotificationTxId().ToString()));
                size_t n = 0;
                for(bip47::TheirAddrContT::value_type const & addr : sender.getTheirUsedAddresses())
                    r.push_back(Pair(std::string("TheirUsed") + std::to_string(n++), addr.ToString()));
                r.push_back(Pair(std::string("TheirNext") + std::to_string(n), sender.getTheirNextSecretAddress().ToString()));
                result.push_back(r);
                return true;
            }
        );
    }
    return result;
}

UniValue createrapaddress(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    std::function<void()> help = []()
    {
        throw std::runtime_error(
            "createrapaddress  \"label\"\n"
            "Creates a new labeled RAP address. \n"
            "The label should be unique and non-empty. \n"
            "Example:\n" +
            HelpExampleCli("createrapaddress", "<label>"));
    };

    if (request.fHelp || request.params.size() < 1 or request.params.size() > 2) {
        help();
    }

    UniValue result;
    std::string const label = request.params[0].get_str();
    if (label.empty()) {
        help();
    }

    std::vector<bip47::CPaymentCodeDescription> pcodes;
    {
        LOCK(pwallet->cs_wallet);
        pcodes = pwallet->ListPcodes();
    }
    if (std::find_if(pcodes.begin(), pcodes.end(), [&label](bip47::CPaymentCodeDescription const & pcode){ return  std::get<2>(pcode) == label; }) != pcodes.end()) {
        help();
    }

    LOCK(pwallet->cs_wallet);
    EnsureWalletIsUnlocked(pwallet);
    result.setStr(pwallet->GeneratePcode(label).toString());
    return result;
}

UniValue sendtorapaddress(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() < 2 || request.params.size() > 5)
        throw std::runtime_error(
            "sendtorapaddress \"RapAddress\" amount ( \"comment\" \"comment-to\" subtractfeefromamount )\n"
            "\nSend an amount to a given RAP address.\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nArguments:\n"
            "1. \"RapAddress\"  (string, required) The RAP address to send to.\n"
            "2. \"amount\"      (numeric or string, required) The amount in " + CURRENCY_UNIT + " to send. eg 0.1\n"
            "3. \"comment\"     (string, optional) A comment used to store what the transaction is for. \n"
            "                             This is not part of the transaction, just kept in your wallet.\n"
            "4. \"comment_to\"         (string, optional) A comment to store the name of the person or organization \n"
            "                             to which you're sending the transaction. This is not part of the \n"
            "                             transaction, just kept in your wallet.\n"
            "5. subtractfeefromamount  (boolean, optional, default=false) The fee will be deducted from the amount being sent.\n"
            "                             The recipient will receive less bitcoins than you enter in the amount field.\n"
            "\nResult:\n"
            "\"txid\"                  (string) The transaction id.\n"
            "\nExamples:\n"
            + HelpExampleCli("sendtorapaddress", "\"PM8TJTLJbPRGxSbc8EJi42Wrr6QbNSaSSVJ5Y3E4pbCYiTHUskHg13935Ubb7q8tx9GVbh2UuRnBc3WSyJHhUrw8KhprKnn9eDznYGieTzFcwQRya4GA\" 0.1")
            + HelpExampleCli("sendtorapaddress", "\"PM8TJTLJbPRGxSbc8EJi42Wrr6QbNSaSSVJ5Y3E4pbCYiTHUskHg13935Ubb7q8tx9GVbh2UuRnBc3WSyJHhUrw8KhprKnn9eDznYGieTzFcwQRya4GA\" 0.1 \"donation\" \"seans outpost\"")
            + HelpExampleCli("sendtorapaddress", "\"PM8TJTLJbPRGxSbc8EJi42Wrr6QbNSaSSVJ5Y3E4pbCYiTHUskHg13935Ubb7q8tx9GVbh2UuRnBc3WSyJHhUrw8KhprKnn9eDznYGieTzFcwQRya4GA\" 0.1 \"\" \"\" true")
            + HelpExampleRpc("sendtorapaddress", "\"PM8TJTLJbPRGxSbc8EJi42Wrr6QbNSaSSVJ5Y3E4pbCYiTHUskHg13935Ubb7q8tx9GVbh2UuRnBc3WSyJHhUrw8KhprKnn9eDznYGieTzFcwQRya4GA\", 0.1, \"donation\", \"seans outpost\"")
        );

    bip47::CPaymentCode theirPcode(request.params[0].get_str());

    // Amount
    CAmount nAmount = AmountFromValue(request.params[1]);
    if (nAmount <= 0)
        throw JSONRPCError(RPC_TYPE_ERROR, "Invalid amount for send");

    LOCK2(cs_main, pwallet->cs_wallet);

    EnsureWalletIsUnlocked(pwallet);

    CBitcoinAddress address = pwallet->GetTheirNextAddress(theirPcode);

    // Wallet comments
    CWalletTx wtx;
    if (request.params.size() > 2 && !request.params[2].isNull() && !request.params[2].get_str().empty())
        wtx.mapValue["comment"] = request.params[2].get_str();
    if (request.params.size() > 3 && !request.params[3].isNull() && !request.params[3].get_str().empty())
        wtx.mapValue["to"]      = request.params[3].get_str();

    bool fSubtractFeeFromAmount = false;
    if (request.params.size() > 4)
        fSubtractFeeFromAmount = request.params[4].get_bool();

    SendMoney(pwallet, address.Get(), nAmount, fSubtractFeeFromAmount, wtx);

    pwallet->GenerateTheirNextAddress(theirPcode);

    return wtx.GetHash().GetHex();
}

UniValue setusednumber(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() < 2 || request.params.size() > 5)
        throw std::runtime_error(
            "setusednumber \"RapAddress\" number\n"
            "\nIncrease the number of used addresses for a RAP address.\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nArguments:\n"
            "1. \"paymentcode\"  (string, required) The RAP address.\n"
            "2. \"number\"       (int32_t, required) The number of used addresses which a RAP address will have after this call.\n"
            "                                        If the current number of used addresses is greater than the provides, the call has no effect."
            "\nResult:\n"
            "\"numberOfUsed\"    (int32_t) The number of used addresses after the call.\n"
            "\nExamples:\n"
            + HelpExampleCli("setusednumber", "\"PM8TJTLJbPRGxSbc8EJi42Wrr6QbNSaSSVJ5Y3E4pbCYiTHUskHg13935Ubb7q8tx9GVbh2UuRnBc3WSyJHhUrw8KhprKnn9eDznYGieTzFcwQRya4GA\" 20")
        );

    bip47::CPaymentCode pcode(request.params[0].get_str());
    size_t const number = ParseInt32V(request.params[1], "number");

    boost::optional<bip47::CPaymentCodeDescription> pcodeDesc;
    {
        LOCK(pwallet->cs_wallet);
        pcodeDesc = pwallet->FindPcode(pcode);
    }

    if(!pcodeDesc)
        throw std::runtime_error("RAP address not found: " + pcode.toString());

    if(std::get<4>(*pcodeDesc) == bip47::CPaymentCodeSide::Receiver)
            EnsureWalletIsUnlocked(pwallet);

    LOCK2(cs_main, pwallet->cs_wallet);

    size_t numberOfUsed = pwallet->SetUsedAddressNumber(pcode, number);

    return UniValue(int(numberOfUsed));
}

/******************************************************************************/

static const CRPCCommand commands[] =
{ //  category              name                        actor (function)           okSafeMode
    //  --------------------- ------------------------    -----------------------    ----------
    { "rawtransactions",    "fundrawtransaction",       &fundrawtransaction,       false,  {"hexstring","options"} },
    { "hidden",             "resendwallettransactions", &resendwallettransactions, true,   {} },
    { "wallet",             "abandontransaction",       &abandontransaction,       false,  {"txid"} },
    { "wallet",             "addmultisigaddress",       &addmultisigaddress,       true,   {"nrequired","keys","account"} },
    { "wallet",             "addwitnessaddress",        &addwitnessaddress,        true,   {"address"} },
    { "wallet",             "backupwallet",             &backupwallet,             true,   {"destination"} },
    { "wallet",             "bumpfee",                  &bumpfee,                  true,   {"txid", "options"} },
    { "wallet",             "consolidateaddress",       &consolidateaddress,       false,  {"address", "dryrun"} },
    { "wallet",             "dumpprivkey",              &dumpprivkey_firo,         true,   {"address"}  },
    { "wallet",             "dumpsparkviewkey",         &dumpsparkviewkey,         true,   {}  },
    { "wallet",             "dumpwallet",               &dumpwallet_firo,          true,   {"filename"} },
    { "wallet",             "encryptwallet",            &encryptwallet,            true,   {"passphrase"} },
    { "wallet",             "getaccountaddress",        &getaccountaddress,        true,   {"account"} },
    { "wallet",             "getaccount",               &getaccount,               true,   {"address"} },
    { "wallet",             "getaddressesbyaccount",    &getaddressesbyaccount,    true,   {"account"} },
    { "wallet",             "getbalance",               &getbalance,               false,  {"account","minconf","include_watchonly","addlocked"} },
    { "wallet",             "getprivatebalance",        &getprivatebalance,        false,  {} },
    { "wallet",             "gettotalbalance",          &gettotalbalance,          false,  {} },
    { "wallet",             "getnewaddress",            &getnewaddress,            true,   {"account"} },
    { "hidden",             "getnewexchangeaddress",    &getnewexchangeaddress,    true, {} },
    { "wallet",             "getrawchangeaddress",      &getrawchangeaddress,      true,   {} },
    { "wallet",             "getreceivedbyaccount",     &getreceivedbyaccount,     false,  {"account","minconf","addlocked"} },
    { "wallet",             "getreceivedbyaddress",     &getreceivedbyaddress,     false,  {"address","minconf","addlocked"} },
    { "wallet",             "gettransaction",           &gettransaction,           false,  {"txid","include_watchonly"} },
    { "wallet",             "getunconfirmedbalance",    &getunconfirmedbalance,    false,  {} },
    { "wallet",             "getwalletinfo",            &getwalletinfo,            false,  {} },
    { "wallet",             "importmulti",              &importmulti,              true,   {"requests","options"} },
    { "wallet",             "importprivkey",            &importprivkey,            true,   {"privkey","label","rescan"} },
    { "wallet",             "importwallet",             &importwallet,             true,   {"filename"} },
    { "wallet",             "importaddress",            &importaddress,            true,   {"address","label","rescan","p2sh"} },
    { "wallet",             "importprunedfunds",        &importprunedfunds,        true,   {"rawtransaction","txoutproof"} },
    { "wallet",             "importpubkey",             &importpubkey,             true,   {"pubkey","label","rescan"} },
    { "wallet",             "keypoolrefill",            &keypoolrefill,            true,   {"newsize"} },
    { "wallet",             "listaccounts",             &listaccounts,             false,  {"minconf","include_watchonly","addlocked"} },
    { "wallet",             "listaddressgroupings",     &listaddressgroupings,     false,  {} },
    { "wallet",             "listaddressbalances",      &listaddressbalances,      false,  {"minamount"} },
    { "wallet",             "listlockunspent",          &listlockunspent,          false,  {} },
    { "wallet",             "listreceivedbyaccount",    &listreceivedbyaccount,    false,  {"minconf","include_empty","include_watchonly","addlocked"} },
    { "wallet",             "listreceivedbyaddress",    &listreceivedbyaddress,    false,  {"minconf","include_empty","include_watchonly","addlocked"} },
    { "wallet",             "listsinceblock",           &listsinceblock,           false,  {"blockhash","target_confirmations","include_watchonly"} },
    { "wallet",             "listtransactions",         &listtransactions,         false,  {"account","count","skip","include_watchonly"} },
    { "wallet",             "listunspent",              &listunspent,              false,  {"minconf","maxconf","addresses","include_unsafe"} },
    { "wallet",             "lockunspent",              &lockunspent,              true,   {"unlock","transactions"} },
    { "wallet",             "move",                     &movecmd,                  false,  {"fromaccount","toaccount","amount","minconf","comment"} },
    { "wallet",             "sendfrom",                 &sendfrom,                 false,  {"fromaccount","toaddress","amount","minconf","comment","comment_to"} },
    { "wallet",             "sendmany",                 &sendmany,                 false,  {"fromaccount","amounts","minconf","comment","subtractfeefrom"} },
    { "wallet",             "sendtoaddress",            &sendtoaddress,            false,  {"address","amount","comment","comment_to","subtractfeefromamount"} },
    { "wallet",             "sendtransparent",          &sendtransparent,          false,  {"address","amount","comment","comment_to","subtractfeefromamount"} },
    { "wallet",             "setaccount",               &setaccount,               true,   {"address","account"} },
    { "wallet",             "settxfee",                 &settxfee,                 true,   {"amount"} },
    { "wallet",             "signmessage",              &signmessage,              true,   {"address","message"} },
    { "wallet",             "signmessagewithsparkaddress", &signmessagewithsparkaddress, true, {"sparkaddress","message"} },
    { "wallet",             "walletlock",               &walletlock,               true,   {} },
    { "wallet",             "walletpassphrasechange",   &walletpassphrasechange,   true,   {"oldpassphrase","newpassphrase"} },
    { "wallet",             "walletpassphrase",         &walletpassphrase,         true,   {"passphrase","timeout"} },
    { "wallet",             "removeprunedfunds",        &removeprunedfunds,        true,   {"txid"} },

    { "wallet",             "setmininput",              &setmininput,              false, {} },
    { "wallet",             "removetxmempool",          &removetxmempool,          false, {} },
    { "wallet",             "removetxwallet",           &removetxwallet,           false, {} },

    //spark
    { "wallet",             "listunspentsparkmints",  &listunspentsparkmints,  false, {} },
    { "wallet",             "listunspentspatsmints",  &listunspentspatsmints,  false },
    { "wallet",             "listsparkmints",         &listsparkmints,         false, {} },
    { "wallet",             "listspatsmints",         &listspatsmints,         false },
    { "wallet",             "listsparkspends",        &listsparkspends,        false, {} },
    { "wallet",             "getsparkdefaultaddress", &getsparkdefaultaddress, false, {} },
    { "wallet",             "getallsparkaddresses",   &getallsparkaddresses,   false, {} },
    { "wallet",             "getnewsparkaddress",     &getnewsparkaddress,     false, {} },
    { "wallet",             "getsparkbalance",        &getsparkbalance,        false, {} },
    { "wallet",             "getsparkaddressbalance", &getsparkaddressbalance, false, {} },
    { "wallet",             "resetsparkmints",        &resetsparkmints,        false, {} },
    { "wallet",             "setsparkmintstatus",     &setsparkmintstatus,     false, {} },
    { "wallet",             "mintspark",              &mintspark,              true,  {} },
    { "wallet",             "mintspats",              &mintspats,              false },
    { "wallet",             "createsparkasset",       &createsparkasset,       false, {} },
    { "wallet",             "listsparkassets",        &listsparkassets,        false, {} },
    { "wallet",             "getsparkasset",          &getsparkasset,          false, {"symbol"} },
    { "wallet",             "modifysparkassetname",   &modifysparkassetname,   false, {} },
    { "wallet",             "modifysparkassetmetadata", &modifysparkassetmetadata, false, {} },
    { "wallet",             "modifysparkassetdescription", &modifysparkassetdescription, false, {} },
    { "wallet",             "sparkassetreceive",      &sparkassetreceive,  false, {"symbol","address"} },
    { "wallet",             "provespatsnftholding",   &provespatsnftholding,   false, {"symbol","message"} },
    { "wallet",             "verifyspatsnftholding",  &verifyspatsnftholding,  false, {"holding","message"} },
    { "wallet",             "sparkassettransfer",     &sparkassettransfer, false, {} },
    { "wallet",             "automintspark",          &automintspark,          false, {} },
    { "wallet",             "spendspark",             &spendspark,             false, {} },
    { "wallet",             "spendsparksplit",        &spendsparksplit,        false, {} },
    { "wallet",             "sendspark",              &sendspark,              false, {} },
    { "wallet",             "sendsparkmany",          &sendsparkmany,          false, {"fromaccount","amounts","comment","subtractfeefrom"} },
    { "wallet",             "identifysparkcoins",     &identifysparkcoins,     false, {} },
    { "wallet",             "getsparkcoinaddr",       &getsparkcoinaddr,       false, {} },
    { "wallet",             "registersparkname",      &registersparkname,      false, {} },
    { "wallet",             "requestsparknametransfer", &requestsparknametransfer, false,  {} },
    { "wallet",             "transfersparkname",        &transfersparkname,        false,  {} },

    //bip47
    { "bip47",              "createrapaddress",         &createrapaddress,         true,   {} },
    { "bip47",              "sendtorapaddress",         &sendtorapaddress,         true,   {} },
    { "bip47",              "listrapaddresses",         &listrapaddresses,         true,   {} },
    { "bip47",              "setusednumber",            &setusednumber,            true,   {} }
};

void RegisterWalletRPCCommands(CRPCTable &t)
{
    if (GetBoolArg("-disablewallet", false))
        return;

    for (unsigned int vcidx = 0; vcidx < ARRAYLEN(commands); vcidx++)
        t.appendCommand(commands[vcidx].name, &commands[vcidx]);
}
