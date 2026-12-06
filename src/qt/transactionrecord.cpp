// Copyright (c) 2011-2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "transactionrecord.h"

#include <QApplication>

#include "base58.h"
#include "consensus/consensus.h"
#include "validation.h"
#include "timedata.h"
#include "wallet/wallet.h"
#include "spark/state.h"
#include "spark/sparkwallet.h"
#include "bip47/bip47utils.h"

#include <stdint.h>

#include <boost/foreach.hpp>

/* Return positive answer if transaction should be shown in list.
 */
bool TransactionRecord::showTransaction(const CWalletTx &wtx)
{
    if (wtx.IsCoinBase())
    {
        // Ensures we show generated coins / mined transactions at depth 1
        if (!wtx.IsInMainChain())
        {
            return false;
        }
    }
    return true;
}

static void AttachAssetAmount(TransactionRecord& record, std::uint64_t raw, std::uint64_t assetType, std::uint64_t identifier, bool outgoing)
{
    record.hasAssetAmount = true;
    record.assetOutgoing = outgoing;
    record.assetAmount = raw;
    record.assetPrecision = 0;
    record.assetSymbol.clear();
    if (assetType == 0)
        return;
    LOCK(cs_main);
    const auto entry = spark::CSparkState::GetState()->GetAssetState().Get(assetType);
    if (!entry)
        return;
    record.assetPrecision = entry->precision > 8 ? 8 : static_cast<int>(entry->precision);
    record.assetSymbol = entry->symbol;
}

QString TransactionRecord::formatAssetAmount() const
{
    if (!hasAssetAmount)
        return QString();
    int precision = assetPrecision;
    if (precision < 0)
        precision = 0;
    if (precision > 8)
        precision = 8;
    QString text;
    if (precision == 0) {
        text = QString::number(static_cast<qulonglong>(assetAmount));
    } else {
        std::uint64_t scale = 1;
        for (int i = 0; i < precision; ++i)
            scale *= 10;
        text = QString::number(static_cast<qulonglong>(assetAmount / scale)) +
            QLatin1Char('.') +
            QString::number(static_cast<qulonglong>(assetAmount % scale)).rightJustified(precision, QLatin1Char('0'));
    }
    if (assetOutgoing)
        text.prepend(QLatin1Char('-'));
    if (!assetSymbol.empty())
        text += QLatin1Char(' ') + QString::fromStdString(assetSymbol);
    return text;
}

/*
 * Decompose CWallet transaction to model transaction records.
 */
QList<TransactionRecord> TransactionRecord::decomposeTransaction(const CWallet *wallet, const CWalletTx &wtx)
{
    QList<TransactionRecord> parts;
    int64_t nTime = wtx.GetTxTime();
    CAmount nCredit = wtx.GetCredit(ISMINE_ALL);
    CAmount nDebit = wtx.GetDebit(ISMINE_ALL);
    CAmount nNet = nCredit - nDebit;
    uint256 hash = wtx.GetHash();
    std::map<std::string, std::string> mapValue = wtx.mapValue;

    try {
        if (const auto op = spark::GetSparkAssetTxData(*wtx.tx)) {
            TransactionRecord rec(hash, nTime);
            rec.involvesWatchAddress = false;
            rec.debit = -nDebit;
            rec.credit = nCredit;
            rec.address = op->getSymbol();
            if (op->isRegister())
                rec.type = TransactionRecord::SpatsRegister;
            else if (op->isModify())
                rec.type = TransactionRecord::SpatsModify;
            else if (op->isTransfer())
                rec.type = TransactionRecord::SpatsTransfer;
            if (rec.type != TransactionRecord::Other) {
                parts.append(rec);
                return parts;
            }
        }
    } catch (const std::bad_alloc&) {
        throw;
    } catch (const std::exception&) {
    }

    if (wtx.tx->IsSpatsTransaction()) {
        TransactionRecord rec(hash, nTime);
        rec.involvesWatchAddress = false;
        rec.debit = -nDebit;
        rec.credit = nCredit;

        if (wtx.tx->IsSpatsMint()) {
            rec.type = TransactionRecord::SpatsMint;
            rec.address = "Spats Mint";
            for (const CTxOut& txout : wtx.tx->vout) {
                if (!txout.scriptPubKey.IsSpatsMint())
                    continue;
                try {
                    spark::MintTransaction mint(spark::Params::get_default());
                    spark::OwnershipProof proof;
                    spark::ParseSpatsMintTransaction(txout.scriptPubKey, mint, proof, nullptr);
                    std::vector<spark::Coin> coins;
                    mint.getCoins(coins);
                    if (coins.empty())
                        continue;
                    const auto mintedType = spark::GetSpatsScalarAsUint64(coins[0].a);
                    const auto mintedId = spark::GetSpatsScalarAsUint64(coins[0].iota);
                    if (mintedType && mintedId)
                        AttachAssetAmount(rec, coins[0].v, *mintedType, *mintedId, nDebit > 0);
                } catch (const std::exception&) {
                }
                break;
            }
        }
        else if (wtx.tx->HasSpatsBurn()) {
            rec.type = TransactionRecord::SpatsBurn;
            rec.address = "Spats Burn";
            for (const CTxOut& txout : wtx.tx->vout) {
                if (!txout.scriptPubKey.IsSpatsBurn())
                    continue;
                std::pair<Scalar, Scalar> assetId;
                CAmount amount = 0;
                if (!spark::ParseSpatsBurn(txout.scriptPubKey, assetId, amount) || amount < 0)
                    continue;
                const auto burnedType = spark::GetSpatsScalarAsUint64(assetId.first);
                const auto burnedId = spark::GetSpatsScalarAsUint64(assetId.second);
                if (burnedType && burnedId)
                    AttachAssetAmount(rec, static_cast<std::uint64_t>(amount), *burnedType, *burnedId, true);
                break;
            }
        }
        parts.append(rec);
        return parts;
    }

    bool isAllSigmaSpendFromMe = false;
    if (wtx.tx->vin[0].IsSigmaSpend()) {
        isAllSigmaSpendFromMe = (wallet->IsMine(wtx.tx->vin[0], *wtx.tx) & ISMINE_SPENDABLE);
    }

    if (wtx.tx->IsZerocoinSpend() || isAllSigmaSpendFromMe) {
        CAmount nTxFee = nDebit - wtx.tx->GetValueOut();

        bool first = true;

        bool isAllToMe = true;
        std::string addresses = "";
        bool involvesWatchAddress = false;
        bool firstAddress = true;

        for (const CTxOut& txout : wtx.tx->vout) {
            isminetype mine = wallet->IsMine(txout, *wtx.tx);
            if (!mine) {
                isAllToMe = false;
                break;
            } else if (!txout.scriptPubKey.IsSigmaMint() && !txout.scriptPubKey.IsLelantusJMint()) {
                CTxDestination address;
                ExtractDestination(txout.scriptPubKey, address);
                if (firstAddress) {
                    addresses.append(CBitcoinAddress(address).ToString());
                    firstAddress = false;
                } else
                    addresses.append(", " + CBitcoinAddress(address).ToString());
            }
            if(mine & ISMINE_WATCH_ONLY)
                involvesWatchAddress = true;
        }

        if (isAllToMe) {
            TransactionRecord sub(hash, nTime);
            sub.involvesWatchAddress = involvesWatchAddress;
            sub.type = TransactionRecord::SpendToSelf;
            sub.address = addresses;
            sub.idx = parts.size();
            sub.debit = -nTxFee;
            parts.append(sub);
        } else {
            for (const CTxOut& txout : wtx.tx->vout) {
                if (wtx.IsChange(txout) || txout.scriptPubKey.IsLelantusJMint()) {
                    continue;
                }
                isminetype mine = wallet->IsMine(txout, *wtx.tx);

                TransactionRecord sub(hash, nTime);
                CTxDestination address;
                sub.idx = parts.size();
                if (mine) {
                    sub.involvesWatchAddress = mine & ISMINE_WATCH_ONLY;
                    if (ExtractDestination(txout.scriptPubKey, address) && IsMine(*wallet, address)) {
                        sub.type = TransactionRecord::SpendToSelf;
                        sub.address = CBitcoinAddress(address).ToString();
                        sub.credit = txout.nValue;
                    }
                } else {
                    if (!bip47::utils::GetMaskedPcode(txout).empty())
                        continue;
                    ExtractDestination(txout.scriptPubKey, address);
                    sub.type = TransactionRecord::SpendToAddress;
                    sub.address = CBitcoinAddress(address).ToString();
                    sub.debit = -txout.nValue;
                    if (first) {
                        sub.debit -= nTxFee;
                        first = false;
                    }
                }
                boost::optional<bip47::CPaymentCodeDescription> pcode = wallet->FindPcode(address);
                if(pcode)
                {
                    sub.type = TransactionRecord::SendToPcode;
                    sub.pcode = std::get<1>(*pcode).toString();
                }
                parts.append(sub);
            }
        }
    }
    else if (wtx.tx->IsZerocoinRemint()) {
        TransactionRecord sub(hash, nTime);
        sub.type = TransactionRecord::SpendToSelf;
        CAmount txAmount = 0;
        for (const CTxOut &txout: wtx.tx->vout)
            txAmount += txout.nValue;
        sub.idx = parts.size();
        sub.debit = -txAmount;
        sub.credit = txAmount;
        sub.address = QCoreApplication::translate("firo-core", "Zerocoin->Sigma remint").toStdString();
        parts.append(sub);
    }
    else if (nNet > 0 || wtx.IsCoinBase())
    {
        //
        // Credit
        //

        for(unsigned int i = 0; i < wtx.tx->vout.size(); i++)
        {
            const CTxOut& txout = wtx.tx->vout[i];
            isminetype mine = wallet->IsMine(txout, *wtx.tx);
            if (mine)
            {
                TransactionRecord sub(hash, nTime);
                CTxDestination address;
                sub.idx = i; // vout index
                sub.credit = txout.nValue;
                sub.involvesWatchAddress = mine & ISMINE_WATCH_ONLY;

                if(ExtractDestination(txout.scriptPubKey, address) && IsMine(*wallet, address))
                {
                    // Received by Bitcoin Address
                    sub.type = TransactionRecord::RecvWithAddress;
                    sub.address = CBitcoinAddress(address).ToString();
                } else if(txout.scriptPubKey.IsSparkMint() || txout.scriptPubKey.IsSparkSMint()) {
                    sub.type = TransactionRecord::RecvSpark;
                    bool ok = true;
                    spark::Coin coin(spark::Params::get_default());
                    try {
                        spark::ParseSparkMintCoin(txout.scriptPubKey, coin);
                    } catch (std::invalid_argument&) {
                        ok = false;
                    }
                    if (ok && pwalletMain && pwalletMain->sparkWallet) {
                        coin.setSerialContext(spark::getSerialContext(*wtx.tx));
                        spark::Address addr = pwalletMain->sparkWallet->getMyCoinAddress(coin);
                        unsigned char network = spark::GetNetworkType();
                        sub.address = addr.encode(network);
                        if (const auto data = pwalletMain->sparkWallet->identifyOwnedCoin(coin)) {
                            const auto assetType = spark::GetSpatsScalarAsUint64(data->a);
                            const auto identifier = spark::GetSpatsScalarAsUint64(data->iota);
                            if (assetType && *assetType != 0) {
                                AttachAssetAmount(sub, data->v, *assetType, identifier ? *identifier : 0, false);
                                sub.credit = 0;
                            } else {
                                sub.credit = data->v;
                            }
                        } else {
                            sub.credit = pwalletMain->sparkWallet->getMyCoinV(coin);
                        }
                    }
                } else
                {
                    // Received by IP connection (deprecated features), or a multisignature or other non-simple transaction
                    sub.type = TransactionRecord::RecvFromOther;
                    sub.address = mapValue["from"];
                }
                if (wtx.IsCoinBase())
                {
                    // Generated
                    sub.type = TransactionRecord::Generated;
                }
                boost::optional<bip47::CPaymentCodeDescription> pcode = wallet->FindPcode(address);
                if(pcode)
                {
                    sub.type = TransactionRecord::RecvWithPcode;
                    sub.pcode = std::get<1>(*pcode).toString();
                }
                parts.append(sub);
            }
        }
    }
    else
    {
        bool involvesWatchAddress = false;
        isminetype fAllFromMe = ISMINE_SPENDABLE;
        BOOST_FOREACH(const CTxIn& txin, wtx.tx->vin)
        {
            isminetype mine = wallet->IsMine(txin, *wtx.tx);
            if(mine & ISMINE_WATCH_ONLY) involvesWatchAddress = true;
            if(fAllFromMe > mine) fAllFromMe = mine;
        }

        isminetype fAllToMe = ISMINE_SPENDABLE;
        BOOST_FOREACH(const CTxOut& txout, wtx.tx->vout)
        {
            isminetype mine = wallet->IsMine(txout, *wtx.tx);
            if(mine & ISMINE_WATCH_ONLY) involvesWatchAddress = true;
            if(fAllToMe > mine) fAllToMe = mine;
        }

        if(wtx.tx->IsSigmaMint() && !wtx.tx->IsSigmaSpend())
            fAllToMe = ISMINE_SPENDABLE;

        if (fAllFromMe && fAllToMe)
        {
            CAmount nChange = wtx.GetChange();
            if (wtx.tx->IsSigmaMint() || wtx.tx->IsZerocoinMint() || wtx.tx->IsLelantusMint())
            {
                // Mint to self
                parts.append(TransactionRecord(hash, nTime, TransactionRecord::Anonymize, "",
                    -(nDebit - nChange), 0));
            } else if (wtx.tx->IsSparkMint()) {
                parts.append(TransactionRecord(hash, nTime, TransactionRecord::MintSparkToSelf, "",
                    -(nDebit - nChange), 0));
            } else if (wtx.tx->IsSparkSpend()) {
                CAmount fee = 0;
                try {
                    if (!wtx.tx->vin.empty() &&
                        !wtx.tx->vin[0].scriptSig.empty() &&
                        wtx.tx->vin[0].scriptSig[0] == OP_SPATSSPEND) {
                        fee = spark::GetSparkFee(*wtx.tx);
                    } else {
                        fee = spark::GetSparkSpendFee(*wtx.tx);
                    }
                } catch (...) {
                }
                const bool spatsSpend = !wtx.tx->vin.empty() &&
                    !wtx.tx->vin[0].scriptSig.empty() &&
                    wtx.tx->vin[0].scriptSig[0] == OP_SPATSSPEND;
                parts.append(TransactionRecord(hash, nTime,
                    spatsSpend ? TransactionRecord::SpatsSpend : TransactionRecord::SpendSparkToSelf, "",
                    -(fee), 0));
            } else {
                // Payment to self
                parts.append(TransactionRecord(hash, nTime, TransactionRecord::SendToSelf, "",
                    -(nDebit - nChange), nCredit - nChange));
                parts.last().involvesWatchAddress = involvesWatchAddress;   // maybe pass to TransactionRecord as constructor argument
            }
        }
        else if (fAllFromMe)
        {
            //
            // Debit
            //
            CAmount nTxFee = nDebit - wtx.tx->GetValueOut();
            const bool privateSpend = wtx.tx->IsSparkSpend() || spark::IsSpatsSpendTransaction(*wtx.tx);

            if (privateSpend && wtx.tx->vin.size() > 0) {
                try {
                    nTxFee = spark::GetSparkFee(*wtx.tx);
                }
                catch (...) {
                    //do nothing
                }
            }

            for (unsigned int nOut = 0; nOut < wtx.tx->vout.size(); nOut++)
            {
                const CTxOut& txout = wtx.tx->vout[nOut];
                TransactionRecord sub(hash, nTime);
                sub.idx = nOut;
                sub.involvesWatchAddress = involvesWatchAddress;
                CSparkOutputTx output;

                if(wallet->IsMine(txout, *wtx.tx))
                {
                    // Ignore parts sent to self, as this is usually the change
                    // from a transaction sent back to our own address.
                    continue;
                }

                CTxDestination address;
                if(ExtractDestination(txout.scriptPubKey, address))
                {
                    // Sent to Bitcoin Address
                    sub.type = TransactionRecord::SendToAddress;
                    sub.address = CBitcoinAddress(address).ToString();
                    boost::optional<bip47::CPaymentCodeDescription> pcode = wallet->FindPcode(address);
                    if(pcode)
                    {
                        sub.type = TransactionRecord::SendToPcode;
                        sub.pcode = std::get<1>(*pcode).toString();
                    }
                    if(privateSpend)
                    {
                        sub.type = spark::IsSpatsSpendTransaction(*wtx.tx)
                            ? TransactionRecord::SpatsSpend
                            : TransactionRecord::SpendSparkTo;
                    }
                }
                else if(wtx.tx->IsZerocoinMint() || wtx.tx->IsSigmaMint() || wtx.tx->IsLelantusMint())
                {
                    sub.type = TransactionRecord::Anonymize;
                }
                else if(wtx.tx->IsSparkMint())
                {
                    sub.type = TransactionRecord::MintSparkTo;
                    if(wallet->GetSparkOutputTx(txout.scriptPubKey, output)) {
                        sub.address = output.address;
                    }
                }
                else if(privateSpend)
                {
                    sub.type = spark::IsSpatsSpendTransaction(*wtx.tx)
                        ? TransactionRecord::SpatsSpend
                        : TransactionRecord::SpendSparkTo;
                    if(wallet->GetSparkOutputTx(txout.scriptPubKey, output)) {
                        sub.address = output.address;
                    }
                }
                else
                {
                    // Sent to IP, or other non-address transaction like OP_EVAL
                    sub.type = TransactionRecord::SendToOther;
                    sub.address = mapValue["to"];
                }

                const bool assetOutput = output.assetType != 0 || output.identifier != 0;
                if (assetOutput && output.amount >= 0) {
                    AttachAssetAmount(sub, static_cast<std::uint64_t>(output.amount), output.assetType, output.identifier, true);
                    sub.debit = 0;
                } else {
                    CAmount nValue = 0;
                    if(privateSpend && wallet->validateSparkAddress(output.address))
                    {
                        nValue = output.amount;
                    } else {
                        nValue = txout.nValue;
                    }
                    // The fee is FIRO. Do not add it to a raw asset amount.
                    if (nTxFee > 0)
                    {
                        nValue += nTxFee;
                        nTxFee = 0;
                    }
                    sub.debit = -nValue;
                }
                parts.append(sub);
            }
            if (nTxFee > 0) {
                TransactionRecord feeRecord(hash, nTime, TransactionRecord::Other, "", -nTxFee, 0);
                feeRecord.idx = static_cast<int>(wtx.tx->vout.size());
                feeRecord.involvesWatchAddress = involvesWatchAddress;
                parts.append(feeRecord);
            }
        }
        else
        {
            // A received asset coin has no FIRO value, so nNet stays 0 and the
            // credit branch above never runs.
            bool recordedAsset = false;
            if (pwalletMain && pwalletMain->sparkWallet) {
                for (unsigned int i = 0; i < wtx.tx->vout.size(); ++i) {
                    const CTxOut& txout = wtx.tx->vout[i];
                    if (!txout.scriptPubKey.IsSparkMint() && !txout.scriptPubKey.IsSparkSMint() && !txout.scriptPubKey.IsSpatsMint())
                        continue;
                    if (!wallet->IsMine(txout, *wtx.tx))
                        continue;
                    spark::Coin coin(spark::Params::get_default());
                    try {
                        spark::ParseSparkMintCoin(txout.scriptPubKey, coin);
                        coin.setSerialContext(spark::getSerialContext(*wtx.tx));
                        const auto data = pwalletMain->sparkWallet->identifyOwnedCoin(coin);
                        if (!data)
                            continue;
                        const auto assetType = spark::GetSpatsScalarAsUint64(data->a);
                        const auto identifier = spark::GetSpatsScalarAsUint64(data->iota);
                        if (!assetType || *assetType == 0)
                            continue;
                        TransactionRecord sub(hash, nTime);
                        sub.idx = static_cast<int>(i);
                        sub.type = TransactionRecord::RecvSpark;
                        sub.address = pwalletMain->sparkWallet->getMyCoinAddress(coin).encode(spark::GetNetworkType());
                        AttachAssetAmount(sub, data->v, *assetType, identifier ? *identifier : 0, false);
                        parts.append(sub);
                        recordedAsset = true;
                    } catch (const std::exception&) {
                    }
                }
            }
            if (!recordedAsset) {
                parts.append(TransactionRecord(hash, nTime, TransactionRecord::Other, "", nNet, 0));
                parts.last().involvesWatchAddress = involvesWatchAddress;
            }
        }
    }

    return parts;
}

void TransactionRecord::updateStatus(const CWalletTx &wtx, int numISLocks, int chainLockHeight)
{
    AssertLockHeld(cs_main);
    // Determine transaction status

    // Find the block the tx is in
    CBlockIndex* pindex = NULL;
    BlockMap::iterator mi = mapBlockIndex.find(wtx.hashBlock);
    if (mi != mapBlockIndex.end())
        pindex = (*mi).second;

    // Sort order, unrecorded transactions sort to the top
    status.sortKey = strprintf("%010d-%01d-%010u-%03d",
        (pindex ? pindex->nHeight : std::numeric_limits<int>::max()),
        (wtx.IsCoinBase() ? 1 : 0),
        wtx.nTimeReceived,
        idx);
    status.countsForBalance = wtx.IsTrusted() && !(wtx.GetBlocksToMaturity() > 0);
    status.depth = wtx.GetDepthInMainChain();
    status.cur_num_blocks = chainActive.Height();
    status.cachedNumISLocks = numISLocks;
    status.cachedChainLockHeight = chainLockHeight;

    if (!CheckFinalTx(wtx))
    {
        if (wtx.tx->nLockTime < LOCKTIME_THRESHOLD)
        {
            status.status = TransactionStatus::OpenUntilBlock;
            status.open_for = wtx.tx->nLockTime - chainActive.Height();
        }
        else
        {
            status.status = TransactionStatus::OpenUntilDate;
            status.open_for = wtx.tx->nLockTime;
        }
    }
    // For generated transactions, determine maturity
    else if(type == TransactionRecord::Generated)
    {
        if (wtx.GetBlocksToMaturity() > 0)
        {
            status.status = TransactionStatus::Immature;

            if (wtx.IsInMainChain())
            {
                status.matures_in = wtx.GetBlocksToMaturity();

                // Check if the block was requested by anyone
                if (GetAdjustedTime() - wtx.nTimeReceived > 2 * 60 && wtx.GetRequestCount() == 0)
                    status.status = TransactionStatus::MaturesWarning;
            }
            else
            {
                status.status = TransactionStatus::NotAccepted;
            }
        }
        else
        {
            status.status = TransactionStatus::Confirmed;
        }
    }
    else
    {
        status.lockedByInstantSend = wtx.IsLockedByLLMQInstantSend();
        if (status.depth < 0)
        {
            status.status = TransactionStatus::Conflicted;
        }
        else if (GetAdjustedTime() - wtx.nTimeReceived > 2 * 60 && wtx.GetRequestCount() == 0)
        {
            status.status = TransactionStatus::Offline;
        }
        else if (status.depth == 0)
        {
            status.status = TransactionStatus::Unconfirmed;
            if (wtx.isAbandoned())
                status.status = TransactionStatus::Abandoned;
        }
        else if (status.depth < RecommendedNumConfirmations && !wtx.IsChainLocked())
        {
            status.status = TransactionStatus::Confirming;
        }
        else
        {
            status.status = TransactionStatus::Confirmed;
        }
    }

}

bool TransactionRecord::statusUpdateNeeded(int numISLocks, int chainLockHeight)
{
    AssertLockHeld(cs_main);
    return status.cur_num_blocks != chainActive.Height()
        || status.cachedNumISLocks != numISLocks
        || status.cachedChainLockHeight != chainLockHeight;
}

QString TransactionRecord::getTxID() const
{
    return QString::fromStdString(hash.ToString());
}

int TransactionRecord::getOutputIndex() const
{
    return idx;
}
