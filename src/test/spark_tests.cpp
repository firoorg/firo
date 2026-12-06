#include "../chainparams.h"
#include "../batchproof_container.h"
#include "../pow.h"
#include "../consensus/consensus.h"
#include "../script/sign.h"
#include "../script/standard.h"
#include "../validation.h"
#include "../evo/specialtx.h"
#include "../validationinterface.h"
#include "../wallet/coincontrol.h"
#include "../libspark/spats/nft_holding.h"
#include "../spark/state.h"
#include "../wallet/walletexcept.h"
#include "../wallet/wallet.h"
#include "../net.h"
#include "../miner.h"
#include "../policy/policy.h"
#include "../hash.h"
#include "../rpc/server.h"
#include "../logging.h"
#include "../ui_interface.h"

#include "test_bitcoin.h"
#include "fixtures.h"
#include <univalue.h>
#include <iostream>
#include <set>
#include <boost/scope_exit.hpp>
#include <boost/test/unit_test.hpp>

void ListTransactions(CWallet* const pwallet, const CWalletTx& wtx, const std::string& strAccount, int nMinDepth, bool fLong, UniValue& ret, const isminefilter& filter);
UniValue createsparkasset(const JSONRPCRequest& request);
UniValue mintspats(const JSONRPCRequest& request);
UniValue listsparkassets(const JSONRPCRequest& request);
UniValue getsparkasset(const JSONRPCRequest& request);
UniValue spendspark(const JSONRPCRequest& request);
UniValue provespatsnftholding(const JSONRPCRequest& request);
UniValue verifyspatsnftholding(const JSONRPCRequest& request);

namespace spark {

    // Generate a random char vector from a random scalar
    static std::vector<unsigned char> random_char_vector() {
        Scalar temp;
        temp.randomize();
        std::vector<unsigned char> result;
        result.resize(SCALAR_ENCODING);
        temp.serialize(result.data());
        return result;
    }


class SparkTests : public SparkTestingSetup
{
public:
    SparkTests() :
          SparkTestingSetup(),
          sparkState(CSparkState::GetState()),
          consensus(::Params().GetConsensus()) {
    }

    ~SparkTests() {
          sparkState->Reset();
    }

    void ExtractSpend(CTransaction const &tx,
                      std::vector<spark::Coin>& coins,
                      std::vector<GroupElement>& lTags) {
        if (tx.vin[0].scriptSig.IsSparkSpend()) {
            coins.clear();
            coins =  spark::GetSparkMintCoins(tx);
            lTags.clear();
            lTags =  spark::GetSparkUsedTags(tx);
        }
    }

    CBlock GetCBlock(CBlockIndex const *blockIdx) {
        CBlock block;
        if (!ReadBlockFromDisk(block, blockIdx, ::Params().GetConsensus())) {
            throw std::invalid_argument("No block index data");
        }

        return block;
    }

    CTransaction GenerateCustomSparkSpend(
        const std::vector<CSparkMintMeta>& selected,
        CAmount transparentAmount,
        uint64_t coverSetIdOffset = 0,
        SpendTransactionVersion version = SpendTransactionVersion::V1,
        uint64_t unusedCoverSetId = 0,
        int maxCoverSetHeight = -1,
        bool omitStateHash = false)
    {
        BOOST_REQUIRE(!selected.empty());

        const auto* params = spark::Params::get_default();
        const SpendKey spendKey = pwalletMain->sparkWallet->generateSpendKey(params);
        const FullViewKey fullViewKey(spendKey);

        CMutableTransaction tx;
        CScript spendScript;
        spendScript << OP_SPARKSPEND;
        tx.vin.emplace_back(
            COutPoint(), spendScript, std::numeric_limits<uint32_t>::max());
        tx.vout.emplace_back(transparentAmount, script);
        tx.nVersion = 3;
        tx.nType = version == SpendTransactionVersion::V2
            ? TRANSACTION_SPARK_V2
            : TRANSACTION_SPARK;
        tx.vExtraPayload.clear();
        const uint256 metadataHash = tx.GetHash();

        std::vector<InputCoinData> inputs;
        std::map<uint64_t, uint256> blockHashes;
        std::unordered_map<uint64_t, CoverSetData> coverSetData;
        std::unordered_map<uint64_t, std::vector<Coin>> coverSets;
        CAmount totalInput = 0;

        const auto addCoverSet = [&](int groupId, uint64_t wireGroupId) {
            if (coverSetData.count(wireGroupId)) {
                return;
            }

            uint256 blockHash;
            std::vector<Coin> coverSet;
            std::vector<unsigned char> setHash;
            BOOST_REQUIRE(sparkState->GetCoinSetForSpend(
                &chainActive,
                maxCoverSetHeight >= 0
                    ? maxCoverSetHeight
                    : chainActive.Height() - (ZC_MINT_CONFIRMATIONS - 1),
                groupId,
                blockHash,
                coverSet,
                setHash) >= 2);

            CoverSetData data;
            data.cover_set_size = coverSet.size();
            if (!omitStateHash)
                data.cover_set_representation = std::move(setHash);
            data.cover_set_representation.insert(
                data.cover_set_representation.end(),
                metadataHash.begin(),
                metadataHash.end());
            coverSetData[wireGroupId] = std::move(data);
            coverSets[wireGroupId] = std::move(coverSet);
            blockHashes[wireGroupId] = blockHash;
        };

        for (const auto& meta : selected) {
            int groupId = meta.nId;
            CSparkState::SparkCoinGroupInfo nextGroup;
            if (cmp::greater(sparkState->GetLatestCoinID(), groupId) &&
                sparkState->GetCoinGroupInfo(groupId + 1, nextGroup) &&
                nextGroup.firstBlock->nHeight <= meta.nHeight) {
                ++groupId;
            }
            const uint64_t wireGroupId =
                static_cast<uint64_t>(groupId) + coverSetIdOffset;
            addCoverSet(groupId, wireGroupId);

            Coin coin = pwalletMain->sparkWallet->getCoinFromMeta(meta);
            std::size_t index = 0;
            while (index < coverSets.at(wireGroupId).size() &&
                   coverSets.at(wireGroupId)[index] != coin) {
                ++index;
            }
            BOOST_REQUIRE(index < coverSets.at(wireGroupId).size());

            IdentifiedCoinData identified;
            identified.i = meta.i;
            identified.d = meta.d;
            identified.v = meta.v;
            identified.k = meta.k;
            identified.memo = meta.memo;
            const RecoveredCoinData recovered =
                coin.recover(fullViewKey, identified);

            InputCoinData input;
            input.cover_set_id = wireGroupId;
            input.index = index;
            input.s = recovered.s;
            input.T = recovered.T;
            input.v = meta.v;
            input.k = meta.k;
            inputs.push_back(std::move(input));
            totalInput += meta.v;
        }

        if (unusedCoverSetId) {
            addCoverSet(static_cast<int>(unusedCoverSetId), unusedCoverSetId);
        }

        const CAmount fee = CENT;
        BOOST_REQUIRE(totalInput > transparentAmount + fee);
        OutputCoinData change;
        change.address = pwalletMain->sparkWallet->getChangeAddress();
        change.v = totalInput - transparentAmount - fee;
        change.memo = "";

        SpendTransaction spend(
            params,
            fullViewKey,
            spendKey,
            inputs,
            coverSetData,
            coverSets,
            fee,
            transparentAmount,
            {change},
            version,
            uint256(),
            blockHashes);

        CDataStream payload(SER_NETWORK, PROTOCOL_VERSION);
        payload << spend;
        tx.vExtraPayload.assign(payload.begin(), payload.end());

        for (const auto& outCoin : spend.getOutCoins()) {
            CDataStream encoded(SER_NETWORK, PROTOCOL_VERSION);
            encoded << outCoin;
            CScript mintScript;
            mintScript << OP_SPARKSMINT;
            mintScript.insert(mintScript.end(), encoded.begin(), encoded.end());
            tx.vout.emplace_back(0, mintScript);
        }

        return CTransaction(tx);
    }

    std::string SparkAdminAddress()
    {
        return pwalletMain->sparkWallet->getDefaultAddress().encode(spark::GetNetworkType());
    }

    CMutableTransaction CreateAssetTx(spark::CSparkAssetTxData asset)
    {
        CAmount fee;
        return CMutableTransaction(*pwalletMain->CreateOrModifyAsset(asset, fee).tx);
    }

    uint64_t RegisterSparkAsset(const std::string& symbol, uint64_t maxSupply = 0)
    {
        spark::CSparkAssetTxData asset;
        asset.setOperationType(spark::CSparkAssetTxData::opRegister);
        asset.setSymbol(symbol);
        asset.setName(symbol);
        asset.setAdminPublicAddress(SparkAdminAddress());
        asset.setMaxSupply(maxSupply);
        CMutableTransaction tx = CreateAssetTx(asset);
        mempool.clear();
        BOOST_REQUIRE(GenerateBlock({tx}));
        const auto assetType = sparkState->GetAssetState().GetAssetTypeBySymbol(symbol);
        BOOST_REQUIRE(assetType);
        return *assetType;
    }

    static bool CheckAssetTx(const CMutableTransaction& tx, std::string* reason = nullptr)
    {
        LOCK(cs_main);
        CCoinsViewCache view(pcoinsTip);
        CValidationState state;
        CSparkAssetPending pending;
        CSparkAssetTxEffects effects;
        const bool ok = CheckSparkAssetTransaction(
            CTransaction(tx), view, state, chainActive.Height() + 1, false, true, pending, effects);
        if (reason)
            *reason = state.GetRejectReason();
        return ok;
    }

public:
     CSparkState *sparkState;
     Consensus::Params const &consensus;

};

// Restore Spark activation heights by assignment. Calling
// UpdateRegtestSparkSingleInputHeight(INT_MAX) throws when Chaum V2 is still
// the regtest default (700), and a throw from a test destructor terminates.
struct RestoreSparkActivationHeights {
    Consensus::Params& consensus;
    int singleInput;
    int v2;

    RestoreSparkActivationHeights()
        : consensus(const_cast<Consensus::Params&>(::Params().GetConsensus()))
        , singleInput(consensus.nSparkSingleInputStartBlock)
        , v2(consensus.nSparkChaumV2StartBlock)
    {
    }

    ~RestoreSparkActivationHeights()
    {
        consensus.nSparkSingleInputStartBlock = singleInput;
        consensus.nSparkChaumV2StartBlock = v2;
    }
};

// Restore wallet broadcast after tests that enable it so SpendAndStoreSpark
// can reach the mempool.
struct RestoreBroadcastSetting {
    CWallet* wallet;
    bool enabled;

    RestoreBroadcastSetting()
        : wallet(::pwalletMain)
        , enabled(::pwalletMain->GetBroadcastTransactions())
    {
    }

    ~RestoreBroadcastSetting()
    {
        wallet->SetBroadcastTransactions(enabled);
    }
};

static CScript MakeSpatsBurnScript(uint64_t assetType, uint64_t identifier, CAmount amount)
{
    CScript script;
    script << OP_SPATSBURN;
    CDataStream payload(SER_NETWORK, PROTOCOL_VERSION);
    payload << std::make_pair(Scalar(assetType), Scalar(identifier));
    payload << amount;
    script.insert(script.end(), payload.begin(), payload.end());
    return script;
}

BOOST_FIXTURE_TEST_SUITE(spark_tests, SparkTests)

BOOST_AUTO_TEST_CASE(schnorr_proof)
{
    auto params = Params::get_default();

    MintTransaction mintTransaction(params);
    BOOST_CHECK(mintTransaction.verify());
}

BOOST_AUTO_TEST_CASE(spats_mint_spend_bind_hash)
{
    const std::vector<unsigned char> prefix = {OP_SPATSMINT, 0x01, 0x02};
    const uint256 first = spark::GetSpatsMintSpendBindHash(10 * COIN, prefix);
    const uint256 same = spark::GetSpatsMintSpendBindHash(10 * COIN, prefix);
    std::vector<unsigned char> changedPrefix = prefix;
    changedPrefix.push_back(0x03);

    BOOST_CHECK(first == same);
    BOOST_CHECK(first != spark::GetSpatsMintSpendBindHash(10 * COIN, changedPrefix));
    BOOST_CHECK(first != spark::GetSpatsMintSpendBindHash(11 * COIN, prefix));
    BOOST_CHECK(first != uint256());
}

BOOST_AUTO_TEST_CASE(wallet_address_ownership)
{
    CSparkWallet* wallet = pwalletMain->sparkWallet.get();
    const Address ownAddress = wallet->generateNewAddress();
    BOOST_CHECK(wallet->isAddressMine(ownAddress));
    BOOST_CHECK(wallet->isAddressMine(ownAddress.encode(GetNetworkType())));
    BOOST_CHECK(wallet->isAddressMine(wallet->getDefaultAddress()));
    BOOST_CHECK(wallet->isAddressMine(wallet->getAddress(123)));
    BOOST_CHECK(wallet->isAddressMine(wallet->getChangeAddress()));

    const FullViewKey ownFullViewKey(wallet->generateSpendKey(Params::get_default()));
    const IncomingViewKey ownViewKey(ownFullViewKey);
    const Address highDiversifierAddress(ownViewKey, uint64_t{1} << 31);
    BOOST_CHECK(wallet->isAddressMine(highDiversifierAddress));
    BOOST_CHECK(wallet->isAddressMine(highDiversifierAddress.encode(GetNetworkType())));

    const SpendKey foreignSpendKey(Params::get_default());
    const FullViewKey foreignFullViewKey(foreignSpendKey);
    const IncomingViewKey foreignViewKey(foreignFullViewKey);
    const Address foreignAddress(foreignViewKey, 1);
    BOOST_CHECK(!wallet->isAddressMine(foreignAddress));
    BOOST_CHECK(!wallet->isAddressMine(foreignAddress.encode(GetNetworkType())));
    BOOST_CHECK(!wallet->isAddressMine("not a Spark address"));
}

BOOST_AUTO_TEST_CASE(is_spark_allowed)
{
    auto start = ::Params().GetConsensus().nSparkStartBlock;
    auto startSpats = ::Params().GetConsensus().nSpatsStartBlock;

    BOOST_CHECK(!IsSparkAllowed(0));
    BOOST_CHECK(!IsSparkAllowed(start - 1));
    BOOST_CHECK(IsSparkAllowed(start));
    BOOST_CHECK(IsSparkAllowed(start + 1));
    BOOST_CHECK(!IsSpatsStarted(0));
    BOOST_CHECK(!IsSpatsStarted(startSpats - 1));
    BOOST_CHECK(IsSpatsStarted(startSpats));
    BOOST_CHECK(IsSpatsStarted(startSpats + 1));
}

BOOST_AUTO_TEST_CASE(spark_fee_rejects_missing_spend_input)
{
    CMutableTransaction missingInput;
    missingInput.nVersion = 3;
    missingInput.nType = TRANSACTION_SPARK_V2;
    BOOST_CHECK(CTransaction(missingInput).IsSparkSpend());
    BOOST_CHECK_THROW(GetSparkFee(CTransaction(missingInput)), CBadTxIn);

    CMutableTransaction emptyScript = missingInput;
    emptyScript.vin.resize(1);
    BOOST_CHECK_THROW(GetSparkFee(CTransaction(emptyScript)), CBadTxIn);

    CMutableTransaction otherScript = emptyScript;
    otherScript.vin[0].scriptSig << OP_0;
    BOOST_CHECK_THROW(GetSparkFee(CTransaction(otherScript)), CBadTxIn);
}

BOOST_AUTO_TEST_CASE(spats_spend_before_spats_activation)
{
    GenerateBlocks(500);
    std::vector<CMutableTransaction> txs;
    GenerateMints({10 * COIN, 10 * COIN}, txs);
    mempool.clear();
    BOOST_REQUIRE(GenerateBlock(txs));
    GenerateBlocks(10);
    BOOST_REQUIRE(chainActive.Height() < ::Params().GetConsensus().nSpatsStartBlock);
    BOOST_REQUIRE(!IsSpatsStarted());

    CMutableTransaction spend(GenerateSparkSpend({1 * COIN}, {}, nullptr));
    BOOST_REQUIRE(!spend.vin.empty() && !spend.vin[0].scriptSig.empty());
    spend.vin[0].scriptSig[0] = OP_SPATSSPEND;

    BOOST_CHECK(!IsSparkSpendFormatAllowed(
        CTransaction(spend), chainActive.Height()));

    CValidationState state;
    CSparkTxInfo info;
    BOOST_CHECK(!CheckSparkTransaction(
        CTransaction(spend), state, spend.GetHash(), false, chainActive.Height(), false, true, &info));
    int dos = 0;
    BOOST_CHECK(state.IsInvalid(dos));
    BOOST_CHECK_EQUAL(dos, 100);
    BOOST_CHECK_EQUAL(state.GetRejectReason(),
        "CheckSparkSpendTransaction: spats spend before spats activation");

    CValidationState mempoolState;
    BOOST_CHECK(!CheckSparkTransaction(
        CTransaction(spend), mempoolState, spend.GetHash(), false, INT_MAX, false, true, nullptr));
    int mempoolDos = -1;
    BOOST_REQUIRE(mempoolState.IsInvalid(mempoolDos));
    BOOST_CHECK_EQUAL(mempoolDos, 0);
    BOOST_CHECK_EQUAL(mempoolState.GetRejectReason(),
        "CheckSparkSpendTransaction: spats spend before spats activation");

    CMutableTransaction mintTx;
    mintTx.vin.emplace_back(COutPoint(uint256S("01"), 0));
    CScript mintScript;
    mintScript << OP_SPATSMINT;
    mintTx.vout.emplace_back(0, mintScript);

    // Below activation the mint prefix is an ordinary output.
    CValidationState mintState;
    CSparkTxInfo mintInfo;
    BOOST_CHECK(CheckSparkTransaction(
        CTransaction(mintTx), mintState, mintTx.GetHash(), false, chainActive.Height(), false, true, &mintInfo));
    BOOST_CHECK(mintInfo.mints.empty());

    CValidationState mintMempoolState;
    BOOST_CHECK(CheckSparkTransaction(
        CTransaction(mintTx), mintMempoolState, mintTx.GetHash(), false, INT_MAX, false, true, nullptr));

    const int activeHeight = ::Params().GetConsensus().nSpatsStartBlock;
    CValidationState mintActiveState;
    BOOST_CHECK(!CheckSparkTransaction(
        CTransaction(mintTx), mintActiveState, mintTx.GetHash(), false, activeHeight, false, true, &mintInfo));
    BOOST_CHECK_EQUAL(mintActiveState.GetRejectReason(),
        "CTransaction::CheckTransaction() : SpatsMint parsing failure.");

    CMutableTransaction burnTx;
    burnTx.vin.emplace_back(COutPoint(uint256S("11"), 0));
    burnTx.vout.emplace_back(0, MakeSpatsBurnScript(1, 0, 5 * COIN));

    CValidationState burnState;
    BOOST_CHECK(CheckTransaction(
        CTransaction(burnTx), burnState, true, burnTx.GetHash(), false, chainActive.Height()));

    CValidationState burnMempoolState;
    BOOST_CHECK(CheckTransaction(
        CTransaction(burnTx), burnMempoolState, true, burnTx.GetHash(), false, INT_MAX));

    CValidationState transparentBurnState;
    BOOST_CHECK(!CheckTransaction(
        CTransaction(burnTx), transparentBurnState, true, burnTx.GetHash(), false, activeHeight));
    BOOST_CHECK_EQUAL(transparentBurnState.GetRejectReason(), "bad-spats-burn");

    CMutableTransaction coinbase;
    coinbase.vin.resize(1);
    coinbase.vin[0].scriptSig = CScript() << 1 << OP_0;
    coinbase.vout.emplace_back(0, MakeSpatsBurnScript(1, 0, 1 * COIN));
    CValidationState coinbaseBurnEarly;
    BOOST_CHECK(CheckTransaction(
        CTransaction(coinbase), coinbaseBurnEarly, true, coinbase.GetHash(), false, chainActive.Height()));
    CValidationState coinbaseBurnState;
    BOOST_CHECK(!CheckTransaction(
        CTransaction(coinbase), coinbaseBurnState, true, coinbase.GetHash(), false, activeHeight));
    BOOST_CHECK_EQUAL(coinbaseBurnState.GetRejectReason(), "bad-spats-burn");

    CScript coinbaseMint;
    coinbaseMint << OP_SPATSMINT;
    coinbase.vout[0].scriptPubKey = coinbaseMint;
    CValidationState coinbaseMintEarly;
    BOOST_CHECK(CheckTransaction(
        CTransaction(coinbase), coinbaseMintEarly, true, coinbase.GetHash(), false, chainActive.Height()));
    CValidationState coinbaseMintState;
    BOOST_CHECK(!CheckTransaction(
        CTransaction(coinbase), coinbaseMintState, true, coinbase.GetHash(), false, activeHeight));
    BOOST_CHECK_EQUAL(coinbaseMintState.GetRejectReason(), "bad-spats-coinbase-mint");

    CMutableTransaction sparkBurn = spend;
    sparkBurn.vout.emplace_back(0, MakeSpatsBurnScript(1, 0, 1 * COIN));
    CValidationState sparkBurnState;
    BOOST_CHECK(!CheckTransaction(
        CTransaction(sparkBurn), sparkBurnState, true, sparkBurn.GetHash(), false, chainActive.Height()));
    BOOST_CHECK_NE(sparkBurnState.GetRejectReason(), "bad-spats-burn");

    mempool.clear();
    sparkState->Reset();
}

BOOST_AUTO_TEST_CASE(spats_forms_follow_activation_height)
{
    const Consensus::Params& params = ::Params().GetConsensus();
    const int below = params.nSpatsStartBlock - 1;
    const int active = params.nSpatsStartBlock;
    BOOST_REQUIRE(below >= params.nSparkChaumV2StartBlock);
    BOOST_REQUIRE(below >= params.DIP0003Height);

    CMutableTransaction transparent;
    transparent.nVersion = 3;
    transparent.nType = TRANSACTION_SPARK_V2;
    transparent.vin.emplace_back(COutPoint(uint256S("21"), 0));
    transparent.vin[0].scriptSig << OP_1;
    transparent.vout.emplace_back(COIN, CScript() << OP_TRUE);
    BOOST_CHECK(!CTransaction(transparent).IsSparkSpend());
    BOOST_CHECK(!CTransaction(transparent).IsSparkSpendV1());

    CMutableTransaction v1Transparent = transparent;
    v1Transparent.nType = TRANSACTION_SPARK;
    BOOST_CHECK(CTransaction(v1Transparent).IsSparkSpendV1());

    CBlockIndex prev;
    prev.nHeight = below - 1;
    CValidationState specialEarly;
    BOOST_CHECK(!CheckSpecialTx(CTransaction(transparent), &prev, specialEarly));
    BOOST_CHECK_EQUAL(specialEarly.GetRejectReason(), "bad-tx-type");
    CValidationState contextEarly;
    BOOST_CHECK(!ContextualCheckTransaction(
        CTransaction(transparent), contextEarly, params, &prev));
    BOOST_CHECK_EQUAL(contextEarly.GetRejectReason(), "bad-txns-spark-before-spats");
    CValidationState v1Context;
    BOOST_CHECK(ContextualCheckTransaction(
        CTransaction(v1Transparent), v1Context, params, &prev));

    prev.nHeight = active - 1;
    CValidationState specialActive;
    BOOST_CHECK(CheckSpecialTx(CTransaction(transparent), &prev, specialActive));
    CValidationState contextActive;
    BOOST_CHECK(ContextualCheckTransaction(
        CTransaction(transparent), contextActive, params, &prev));

    CMutableTransaction sparkSpend = transparent;
    sparkSpend.vin[0].scriptSig = CScript() << OP_SPARKSPEND;
    BOOST_CHECK(CTransaction(sparkSpend).IsSparkSpendV2());
    prev.nHeight = below - 1;
    CValidationState spendEarly;
    BOOST_CHECK(CheckSpecialTx(CTransaction(sparkSpend), &prev, spendEarly));
    CValidationState spendContext;
    BOOST_CHECK(ContextualCheckTransaction(
        CTransaction(sparkSpend), spendContext, params, &prev));

    CMutableTransaction legacyMint;
    legacyMint.vin.emplace_back(COutPoint(uint256S("22"), 0));
    CScript mintScript;
    mintScript << OP_SPATSMINT;
    legacyMint.vout.emplace_back(COIN, mintScript);
    CValidationState mintEarly;
    BOOST_CHECK(CheckTransaction(
        CTransaction(legacyMint), mintEarly, true, legacyMint.GetHash(), false, below));
    CValidationState mintActive;
    BOOST_CHECK(!CheckTransaction(
        CTransaction(legacyMint), mintActive, true, legacyMint.GetHash(), false, active));
    BOOST_CHECK_EQUAL(mintActive.GetRejectReason(), "bad-spats-mint-nvalue");

    legacyMint.vout[0].nValue = 0;
    CValidationState zeroEarly;
    BOOST_CHECK(CheckTransaction(
        CTransaction(legacyMint), zeroEarly, true, legacyMint.GetHash(), false, below));
    CValidationState zeroActive;
    BOOST_CHECK(!CheckTransaction(
        CTransaction(legacyMint), zeroActive, true, legacyMint.GetHash(), false, active));
    BOOST_CHECK_EQUAL(zeroActive.GetRejectReason(),
        "CTransaction::CheckTransaction() : SpatsMint parsing failure.");
}

BOOST_AUTO_TEST_CASE(parse_spark_mintscript)
{
    auto params = Params::get_default();

    // Generate keys
    const SpendKey spend_key(params);
    const FullViewKey full_view_key(spend_key);
    const IncomingViewKey incoming_view_key(full_view_key);

    const uint64_t i = 12345;
    const uint64_t v = 1;
    const std::string memo = "test memo";

    // Generate address
    const Address address(incoming_view_key, i);

    MintedCoinData mintedCoin;
    mintedCoin.address = address;
    mintedCoin.v = v;
    mintedCoin.memo = memo;

    std::vector<MintedCoinData> outputs;
    outputs.push_back(mintedCoin);

    spark::MintTransaction sparkMint(params, outputs, random_char_vector());
    std::vector<CDataStream> serializedCoins = sparkMint.getMintedCoinsSerialized();

    CScript script;
    script << OP_SPARKMINT;
    script.insert(script.end(), serializedCoins[0].begin(), serializedCoins[0].end());

    // coin parse test
    spark::Coin parsedCoin(params);
    ParseSparkMintCoin(script, parsedCoin);

    std::vector<Coin> coins;
    sparkMint.getCoins(coins);

    BOOST_CHECK(parsedCoin == coins[0]);

    // transaction parse test

    std::vector<CScript> scripts;
    scripts.push_back(script);

    MintTransaction mintTransaction(params);
    ParseSparkMintTransaction(scripts, mintTransaction);

    BOOST_CHECK(mintTransaction.verify());

    scripts[0].resize(script.size() - 1);
    BOOST_CHECK_THROW(ParseSparkMintTransaction(scripts, mintTransaction), std::invalid_argument);

    // the same for spats
    MintedCoinData mintedAssetCoin;
    mintedAssetCoin.address = address;
    mintedAssetCoin.v = v;
    mintedAssetCoin.memo = memo;
    mintedAssetCoin.a = Scalar(uint64_t(2));
    mintedAssetCoin.iota = Scalar(uint64_t(0));

    outputs.clear();
    outputs.push_back(mintedCoin);

    spark::MintTransaction spatsMint(params, outputs, random_char_vector());
    serializedCoins = spatsMint.getMintedCoinsSerialized();

    CScript spatsScript;
    spatsScript << OP_SPATSMINT;
    spatsScript.insert(spatsScript.end(), serializedCoins[0].begin(), serializedCoins[0].end());

    // coin parse test
    spark::Coin parsedSpatsCoin(params);
    ParseSparkMintCoin(spatsScript, parsedSpatsCoin);

    coins.clear();
    spatsMint.getCoins(coins);

    BOOST_CHECK(parsedSpatsCoin == coins[0]);

    // transaction parse test
    scripts.clear();
    scripts.push_back(spatsScript);

    MintTransaction spatsMintTransaction(params);
    ParseSparkMintTransaction(scripts, spatsMintTransaction);

    BOOST_CHECK(spatsMintTransaction.verify());

    scripts[0].resize(script.size() - 1);
    BOOST_CHECK_THROW(ParseSparkMintTransaction(scripts, spatsMintTransaction), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(parse_spark_smint)
{
    auto params = Params::get_default();

    // Generate keys
    const SpendKey spend_key(params);
    const FullViewKey full_view_key(spend_key);
    const IncomingViewKey incoming_view_key(full_view_key);

    const uint64_t i = 12345;
    const uint64_t v = 1;
    const std::string memo = "test memo";

    // Generate address
    const Address address(incoming_view_key, i);

    spark::Coin coin(params, 0, (Scalar().randomize()), address, v, memo, random_char_vector(), {}, {});

    CScript script(OP_SPARKSMINT);

    CDataStream serialized(SER_NETWORK, PROTOCOL_VERSION);
    serialized << coin;
    script.insert(script.end(), serialized.begin(), serialized.end());

    spark::Coin parsedCoin(params);
    ParseSparkMintCoin(script, parsedCoin);

    BOOST_CHECK_NO_THROW(coin.identify(incoming_view_key));

    BOOST_CHECK(coin == parsedCoin);

    parsedCoin.S.randomize();
    BOOST_CHECK_THROW(parsedCoin.identify(incoming_view_key), std::runtime_error);

    spark::Coin parsedCoin2(params);
    ParseSparkMintCoin(script, parsedCoin2);

    BOOST_CHECK(coin == parsedCoin2);

    // parse invalid
    script.resize(script.size() - 1);
    BOOST_CHECK_THROW(ParseSparkMintCoin(script, coin), std::invalid_argument);

    Scalar a = Scalar(uint64_t(0));
    Scalar iota = Scalar(uint64_t(0));
    spark::Coin coin2(params, 2, (Scalar().randomize()), address, v, memo, random_char_vector(), a, iota);

    // spent output mints have the same structure for all types of assets (base and generic)
    CScript script2(OP_SPARKSMINT);

    CDataStream serialized2(SER_NETWORK, PROTOCOL_VERSION);
    serialized2 << coin2;
    script2.insert(script2.end(), serialized2.begin(), serialized2.end());

    spark::Coin parsedCoin3(params);
    ParseSparkMintCoin(script2, parsedCoin3);

    BOOST_CHECK_NO_THROW(coin2.identify(incoming_view_key));

    BOOST_CHECK(coin2 == parsedCoin3);

    parsedCoin3.S.randomize();
    BOOST_CHECK_THROW(parsedCoin3.identify(incoming_view_key), std::runtime_error);

    spark::Coin parsedCoin4(params);
    ParseSparkMintCoin(script2, parsedCoin4);

    BOOST_CHECK(coin2 == parsedCoin4);

    // parse invalid
    script2.resize(script.size() - 1);
    BOOST_CHECK_THROW(ParseSparkMintCoin(script2, coin2), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(get_outpoint)
{
    pwalletMain->SetBroadcastTransactions(true);
    GenerateBlocks(500);

    std::vector<CAmount> amounts{2, 10};
    std::vector<CMutableTransaction> txs;
    auto mints = GenerateMints(amounts, txs);

    BOOST_CHECK_EQUAL(mints.size(), amounts.size());

    auto mint = mints[0];
    auto nonCommitted = mints[1];
    auto tx = txs[0];
    size_t mintIdx = 0;

    for (; mintIdx < tx.vout.size(); mintIdx++) {
        if (tx.vout[mintIdx].scriptPubKey.IsSparkMint()) {
            break;
        }
    }

    auto prevHeight = chainActive.Tip()->nHeight;
    mempool.clear();
    auto blockIdx = GenerateBlock({txs[0]});

    BOOST_CHECK_EQUAL(prevHeight + 1, chainActive.Tip()->nHeight);

    CBlock block;
    BOOST_CHECK(ReadBlockFromDisk(block, blockIdx, ::Params().GetConsensus()));

    // verify
    COutPoint expectedOut(tx.GetHash(), mintIdx);

    spark::Coin coin = pwalletMain->sparkWallet->getCoinFromMeta(mint);

    // GetOutPointFromBlock
    COutPoint out;
    BOOST_CHECK(GetOutPointFromBlock(out, coin, block));
    BOOST_CHECK(expectedOut == out);

    spark::Coin nonCommittedCoin = pwalletMain->sparkWallet->getCoinFromMeta(nonCommitted);

    BOOST_CHECK(!GetOutPointFromBlock(out, nonCommittedCoin, block));

    // GetOutPoint
    //  by coin
    out = COutPoint();
    BOOST_CHECK(GetOutPoint(out, coin));
    BOOST_CHECK(expectedOut == out);
    BOOST_CHECK(!GetOutPoint(out, nonCommittedCoin));

    // by coin hash
    out = COutPoint();
    uint256 coin_hash = primitives::GetSparkCoinHash(coin);
    BOOST_CHECK(GetOutPoint(out, coin_hash));
    BOOST_CHECK(expectedOut == out);

    uint256 non_commited_coin_hash = primitives::GetSparkCoinHash(nonCommittedCoin);
    BOOST_CHECK(!GetOutPoint(out, non_commited_coin_hash));

    prevHeight = chainActive.Tip()->nHeight;
    GenerateBlock({txs[1]});
    BOOST_CHECK_EQUAL(prevHeight + 1, chainActive.Tip()->nHeight);
    //check the same after spats started
    // generate untill spats activation block eached
    GenerateBlocks(::Params().GetConsensus().nSpatsStartBlock - chainActive.Tip()->nHeight);
    BOOST_CHECK(IsSpatsStarted());

    txs.clear();
    mints = GenerateMints(amounts, txs);
    BOOST_CHECK_EQUAL(mints.size(), amounts.size());

    mint = mints[0];
    nonCommitted = mints[1];
    tx = txs[0];
    mintIdx = 0;

    for (; mintIdx < tx.vout.size(); mintIdx++) {
        if (tx.vout[mintIdx].scriptPubKey.IsSparkMint()) {
            break;
        }
    }

    prevHeight = chainActive.Tip()->nHeight;
    mempool.clear();
    blockIdx = GenerateBlock({txs[0]});
    BOOST_CHECK_EQUAL(prevHeight + 1, chainActive.Tip()->nHeight);
    CBlock block1;
    BOOST_CHECK(ReadBlockFromDisk(block1, blockIdx, ::Params().GetConsensus()));

    // verify
    COutPoint expectedOut1(tx.GetHash(), mintIdx);

    coin = pwalletMain->sparkWallet->getCoinFromMeta(mint);

    // GetOutPointFromBlock
    out = COutPoint();
    BOOST_CHECK(GetOutPointFromBlock(out, coin, block1));

    BOOST_CHECK(expectedOut1 == out);

    nonCommittedCoin = pwalletMain->sparkWallet->getCoinFromMeta(nonCommitted);

    BOOST_CHECK(!GetOutPointFromBlock(out, nonCommittedCoin, block1));

    // GetOutPoint
    //  by coin
    out = COutPoint();
    BOOST_CHECK(GetOutPoint(out, coin));
    BOOST_CHECK(expectedOut1 == out);
    BOOST_CHECK(!GetOutPoint(out, nonCommittedCoin));

    // by coin hash
    out = COutPoint();
    coin_hash = primitives::GetSparkCoinHash(coin);
    BOOST_CHECK(GetOutPoint(out, coin_hash));
    BOOST_CHECK(expectedOut1 == out);

    non_commited_coin_hash = primitives::GetSparkCoinHash(nonCommittedCoin);
    BOOST_CHECK(!GetOutPoint(out, non_commited_coin_hash));
    mempool.clear();
    sparkState->Reset();
}

BOOST_AUTO_TEST_CASE(build_spark_state)
{
    pwalletMain->SetBroadcastTransactions(true);

    GenerateBlocks(500);
    // generate mints
    std::vector<CMutableTransaction> txs;
    auto mints = GenerateMints({1 * COIN, 2 * COIN, 3 * COIN, 4 * COIN}, txs);
    mempool.clear();
    GenerateBlock({txs[0], txs[1]});
    auto blockIdx1 = chainActive.Tip();
    auto block1 = GetCBlock(blockIdx1);

    GenerateBlock({txs[2], txs[3]});
    auto blockIdx2 = chainActive.Tip();
    auto block2 = GetCBlock(blockIdx2);

    BOOST_CHECK(BuildSparkStateFromIndex(&chainActive));
    BOOST_CHECK(sparkState->HasCoin(pwalletMain->sparkWallet->getCoinFromMeta(mints[0])));
    BOOST_CHECK(sparkState->HasCoin(pwalletMain->sparkWallet->getCoinFromMeta(mints[1])));
    BOOST_CHECK(sparkState->HasCoin(pwalletMain->sparkWallet->getCoinFromMeta(mints[2])));
    BOOST_CHECK(sparkState->HasCoin(pwalletMain->sparkWallet->getCoinFromMeta(mints[3])));
    mempool.clear();
    sparkState->Reset();
}

//the same after spats start
BOOST_AUTO_TEST_CASE(build_new_spark_state)
{
    pwalletMain->SetBroadcastTransactions(true);

    GenerateBlocks(::Params().GetConsensus().nSpatsStartBlock + 1);
    // generate mints
    std::vector<CMutableTransaction> txs;
    auto mints = GenerateMints({1 * COIN, 2 * COIN, 3 * COIN, 4 * COIN}, txs);
    mempool.clear();
    GenerateBlock({txs[0], txs[1]});
    auto blockIdx1 = chainActive.Tip();
    auto block1 = GetCBlock(blockIdx1);

    GenerateBlock({txs[2], txs[3]});
    auto blockIdx2 = chainActive.Tip();
    auto block2 = GetCBlock(blockIdx2);

    BOOST_CHECK(BuildSparkStateFromIndex(&chainActive));
    BOOST_CHECK(sparkState->HasCoin(pwalletMain->sparkWallet->getCoinFromMeta(mints[0])));
    BOOST_CHECK(sparkState->HasCoin(pwalletMain->sparkWallet->getCoinFromMeta(mints[1])));
    BOOST_CHECK(sparkState->HasCoin(pwalletMain->sparkWallet->getCoinFromMeta(mints[2])));
    BOOST_CHECK(sparkState->HasCoin(pwalletMain->sparkWallet->getCoinFromMeta(mints[3])));
    mempool.clear();
    sparkState->Reset();
}

BOOST_AUTO_TEST_CASE(connect_and_disconnect_block)
{
    pwalletMain->SetBroadcastTransactions(true);
    GenerateBlocks(500);

    struct Checker {
        // expected state.
        std::vector<spark::Coin> coins;
        std::vector<GroupElement> lTags;

        // first group
        CBlockIndex *first = nullptr;
        CBlockIndex *last = nullptr;

        int lastId = 0;

        // real state
        CSparkState *state;

        void Verify() const {
            auto const &spends = state->GetSpends();
            BOOST_CHECK_EQUAL(lTags.size(), spends.size());
            for (auto const &lTag : lTags) {
                BOOST_CHECK_MESSAGE(spends.count(lTag), "lTag is not found on state");
            }

            auto const &mints = state->GetMints();
            BOOST_CHECK_EQUAL(coins.size(), mints.size());
            for (auto const &c : coins)
                BOOST_CHECK_MESSAGE(mints.count(c), "public is not found on state");

            auto retrievedId = state->GetLatestCoinID();

            CSparkState::SparkCoinGroupInfo group;
            state->GetCoinGroupInfo(retrievedId, group);
            BOOST_CHECK_EQUAL(lastId, retrievedId);
            BOOST_CHECK_EQUAL(first, group.firstBlock);
            BOOST_CHECK_EQUAL(last, group.lastBlock);
            BOOST_CHECK_EQUAL(coins.size(), group.nCoins);
        }
    } checker;

    checker.state = sparkState;
    // Cache empty checker
    auto emptyChecker = checker;
    auto connect_disconnect = [this](Checker& checker, Checker& emptyChecker) {
        // util function
        auto reconnect = [](CBlock const &block) {
            std::shared_ptr<CBlock const> sharedBlock =
                    std::make_shared<CBlock const>(block);

            CValidationState state;
            ActivateBestChain(state, ::Params(), sharedBlock);
        };



        std::vector<CMutableTransaction> mintTxs;
        auto mints = GenerateMints({3 * COIN, 2 * COIN}, mintTxs);
        std::vector<CMutableTransaction> mintTxs2;
        auto mints2 = GenerateMints({3 * COIN }, mintTxs2);

        mempool.clear();
        // Generate some txs which contain mints
        auto blockIdx1 = GenerateBlock({mintTxs[0], mintTxs[1]});
        BOOST_CHECK(blockIdx1);
        auto block1 = GetCBlock(blockIdx1);

        if (checker.coins.empty())
            checker.first = blockIdx1;
        checker.coins.push_back(pwalletMain->sparkWallet->getCoinFromMeta(mints[0]));
        checker.coins.push_back(pwalletMain->sparkWallet->getCoinFromMeta(mints[1]));

        checker.last = blockIdx1;

        checker.lastId = 1;
        checker.Verify();

        // Generate empty blocks should not affect state
        GenerateBlocks(10);
        checker.Verify();

        // Add spend tx

        // Create two txs which contains same serial.
        CCoinControl coinControl;
        {
            auto tx = mintTxs[0];
            auto it = std::find_if(tx.vout.begin(), tx.vout.end(), [](CTxOut const &out) -> bool {
                return out.scriptPubKey.IsSparkMint();
            });
            BOOST_CHECK(it != tx.vout.end());
            coinControl.Select(COutPoint(tx.GetHash(), std::distance(tx.vout.begin(), it)));
        }

        auto sTx1 = GenerateSparkSpend({1 * COIN}, {}, &coinControl);

        // Finish queued updates before forcing the input unspent for a duplicate.
        pwalletMain->sparkWallet->FinishTasks();

        // Update isused status
        {
            CSparkMintMeta meta = pwalletMain->sparkWallet->getMintMeta(mints[0].k);

            BOOST_CHECK(meta != CSparkMintMeta());
            BOOST_CHECK(meta.isUsed);

            meta.isUsed = false;
            pwalletMain->sparkWallet->updateMintInMemory(meta);
            meta = CSparkMintMeta();
            meta = pwalletMain->sparkWallet->getMintMeta(mints[0].k);
            BOOST_CHECK(!meta.isUsed);
        }

        std::size_t old_size = mempool.size();
        // Construct a duplicate without committing it. SpendAndStoreSpark now
        // rejects the mempool conflict before returning, while this test needs the
        // transaction below to exercise block-level rejection.
        CAmount duplicateFee = 0;
        CWalletTx duplicateWalletTx =
            pwalletMain->CreateSparkSpendTransaction(
                {{script, COIN, false}}, {}, duplicateFee, &coinControl);
        BOOST_REQUIRE(duplicateWalletTx.tx);
        CTransaction dupTx1(*duplicateWalletTx.tx);

        // check that it is not accepted into mempool
        BOOST_CHECK(old_size == mempool.size());

        std::vector<spark::Coin> dupNewCoins1;
        std::vector<GroupElement> dupTags1;
        ExtractSpend(dupTx1, dupNewCoins1, dupTags1);

        std::vector<spark::Coin> newCoins1;
        std::vector<GroupElement> tags1;
        ExtractSpend(sTx1, newCoins1, tags1);
        BOOST_CHECK_EQUAL(1, newCoins1.size());
        BOOST_CHECK_EQUAL(1, tags1.size());
        BOOST_CHECK(dupTags1[0] == tags1[0]);

        mempool.clear();

        auto blockIdx2 = GenerateBlock({sTx1});
        BOOST_REQUIRE(blockIdx2);

        auto block2 = GetCBlock(blockIdx2);

        auto cacheChecker = checker;
        checker.coins.push_back(newCoins1.front());
        checker.lTags.push_back(tags1.front());
        checker.last = blockIdx2;

        checker.Verify();

        // state should be rolled back
        BOOST_CHECK(DisconnectBlocks(1));
        BOOST_CHECK_EQUAL(chainActive.Tip()->nHeight, blockIdx2->nHeight - 1);
        cacheChecker.Verify();

        // reconnect
        reconnect(block2);
        checker.Verify();

        // add more block contain both mint and serial
        auto sTx2 = GenerateSparkSpend({1 * COIN}, {}, nullptr);

        std::vector<spark::Coin> newCoins2;
        std::vector<GroupElement> tags2;
        ExtractSpend(sTx2, newCoins2, tags2);
        BOOST_CHECK_EQUAL(1, newCoins2.size());
        BOOST_CHECK_EQUAL(1, tags2.size());

        BOOST_CHECK(mempool.size() == 1);
        mempool.clear();
        std::vector<CMutableTransaction> blockTX;
        auto blockIdx3 = GenerateBlock({mintTxs2[0], CMutableTransaction(sTx2)});
        BOOST_CHECK(blockIdx3);
        auto block3 = GetCBlock(blockIdx3);

        checker.coins.insert(checker.coins.end(), newCoins2.begin(), newCoins2.end());
        checker.coins.push_back(pwalletMain->sparkWallet->getCoinFromMeta(mints2[0]));
        checker.lTags.push_back(tags2[0]);
        checker.last = blockIdx3;
        checker.Verify();

        // Clear state and rebuild
        sparkState->Reset();
        emptyChecker.Verify();

        BuildSparkStateFromIndex(&chainActive);
        checker.Verify();

        // Disconnect all and reconnect
        std::vector<CBlock> blocks;
        while (chainActive.Tip() != chainActive.Genesis()) {
            blocks.push_back(GetCBlock(chainActive.Tip()));
            DisconnectBlocks(1);
        }

        emptyChecker.Verify();

        for (auto const &block : blocks) {
            reconnect(block);
        }

        checker.Verify();

        // double spend
        auto currentBlock = chainActive.Tip()->nHeight;
        BOOST_CHECK(!GenerateBlock({dupTx1}));
        BOOST_CHECK_EQUAL(currentBlock, chainActive.Tip()->nHeight);
        mempool.clear();
    };

    connect_disconnect(checker, emptyChecker);
    GenerateBlocks(910);
    connect_disconnect(checker, emptyChecker);

    mempool.clear();
    sparkState->Reset();
}

BOOST_AUTO_TEST_CASE(checktransaction)
{
    GenerateBlocks(500);

    // mints
    std::vector<CMutableTransaction> txs;
    GenerateMints({110 * COIN}, txs);
    auto &tx = txs[0];

    CValidationState state;
    CSparkTxInfo info;
    BOOST_CHECK(CheckSparkTransaction(
            txs[0], state, tx.GetHash(), false, chainActive.Height(), true, true, &info));

    std::vector<spark::Coin> expectedCoins = spark::GetSparkMintCoins(tx);
    BOOST_CHECK(expectedCoins == info.mints);

    // Drop the probe mint from the mempool so later mints cannot chain off its
    // unconfirmed change. Mining only the spend mints would then miss inputs.
    mempool.clear();
    txpools.getStemTxPool().clear();

    // spend
    txs.clear();
    pwalletMain->SetBroadcastTransactions(true);
    auto mints = GenerateMints({10 * COIN, 1 * COIN}, txs);
    mempool.clear();

    auto currentBlock = chainActive.Tip()->nHeight;
    GenerateBlock(txs);
    BOOST_CHECK_EQUAL(currentBlock, chainActive.Tip()->nHeight -1);

    GenerateBlocks(10);

    auto outputAmount = 1 * COIN;
    FIRO_UNUSED auto mintAmount = 2 * CENT - CENT; // a cent as fee
    CAmount fee;
    CWalletTx wtx = pwalletMain->SpendAndStoreSpark({{script, outputAmount, false}}, {}, {}, fee, {});

    CMutableTransaction spendTx(wtx);
    auto spend = ParseSparkSpend(spendTx);

    // test get join split amounts
    BOOST_CHECK_EQUAL(1, GetSpendInputs(spendTx));

    info = CSparkTxInfo();

    BOOST_CHECK(CheckSparkTransaction(
            spendTx, state, spendTx.GetHash(), false, chainActive.Height(), false, true, &info));

    auto &lTags = spend.getUsedLTags();
    auto &ids = spend.getCoinGroupIds();

    for (size_t i = 0; i != lTags.size(); i++) {
        bool hasLTag = false;
        BOOST_CHECK_MESSAGE(hasLTag = (info.spentLTags.count(lTags[i]) > 0), "No linking tag as expected");
        if (hasLTag) {
            BOOST_CHECK_MESSAGE(cmp::equal(ids[i], info.spentLTags[lTags[i]]), "linking tag group id is invalid");
        }
    }

    info = CSparkTxInfo();
    BOOST_CHECK(CheckSparkTransaction(
            spendTx, state, spendTx.GetHash(), false, chainActive.Height(), false, true, &info));

    info.spTransactions.clear();
    BOOST_CHECK(!CheckSparkTransaction(
            spendTx, state, spendTx.GetHash(), false, chainActive.Height(), false, true, &info));

    mempool.clear();
    sparkState->Reset();
}

BOOST_AUTO_TEST_CASE(checktransactionspats)
{
    GenerateBlocks(2000);

    // mints
    std::vector<CMutableTransaction> txs;
    GenerateMints({110 * COIN}, txs);
    auto &tx = txs[0];

    CValidationState state;
    CSparkTxInfo info;
    BOOST_CHECK(CheckSparkTransaction(
            txs[0], state, tx.GetHash(), false, chainActive.Height(), true, true, &info));

    std::vector<spark::Coin> expectedCoins = spark::GetSparkMintCoins(tx);
    BOOST_CHECK(expectedCoins == info.mints);

    // spend
    txs.clear();
    pwalletMain->SetBroadcastTransactions(true);
    auto mints = GenerateMints({10 * COIN, 2 * COIN, 1 * COIN}, txs);
    mempool.clear();

    auto currentBlock = chainActive.Tip()->nHeight;
    GenerateBlock(txs);
    BOOST_CHECK_EQUAL(currentBlock, chainActive.Tip()->nHeight -1);

    GenerateBlocks(10);

    auto outputAmount = 1 * COIN;
    CAmount fee;
    std::pair<CAmount, std::pair<Scalar, Scalar>> burn;
    CWalletTx wtx = pwalletMain->SpendAndStoreSpark({{script, outputAmount, false}}, {}, {}, fee, burn);

    CMutableTransaction spendTx(wtx);
    auto spend = ParseSparkSpend(spendTx);

    // test get join split amounts
    BOOST_CHECK_EQUAL(1, GetSpendInputs(spendTx));

    info = CSparkTxInfo();

    BOOST_CHECK(CheckSparkTransaction(
            spendTx, state, spendTx.GetHash(), false, chainActive.Height(), false, true, &info));

    auto &lTags = spend.getUsedLTags();
    auto &ids = spend.getCoinGroupIds();

    for (size_t i = 0; i != lTags.size(); i++) {
        bool hasLTag = false;
        BOOST_CHECK_MESSAGE(hasLTag = (info.spentLTags.count(lTags[i]) > 0), "No linking tag as expected");
        if (hasLTag) {
            BOOST_CHECK_MESSAGE(ids[i] == static_cast<uint64_t>(info.spentLTags[lTags[i]]), "linking tag group id is invalid");
        }
    }

    info = CSparkTxInfo();
    BOOST_CHECK(CheckSparkTransaction(
            spendTx, state, spendTx.GetHash(), false, chainActive.Height(), false, true, &info));

    info.spTransactions.clear();
    BOOST_CHECK(!CheckSparkTransaction(
            spendTx, state, spendTx.GetHash(), false, chainActive.Height(), false, true, &info));

    mempool.clear();
    const uint64_t assetType = RegisterSparkAsset("CHECKSPATS");

    auto address = pwalletMain->sparkWallet->getDefaultAddress();
    spark::MintedCoinData minted;
    minted.address = address;
    minted.v = 100 * 10000;
    minted.memo = "";
    minted.a = Scalar(assetType);
    minted.iota = Scalar(uint64_t(0));
    wtx = pwalletMain->MintAndStoreSpats(minted);

    CMutableTransaction mintTx(wtx);
    BOOST_CHECK(CheckSparkTransaction(
        mintTx, state, mintTx.GetHash(), false, chainActive.Height(), false, true, &info));
    BOOST_CHECK(CheckAssetTx(mintTx));

    currentBlock = chainActive.Tip()->nHeight;
    mempool.clear();

    GenerateBlock({mintTx});

    BOOST_CHECK_EQUAL(currentBlock, chainActive.Tip()->nHeight -1);
    BOOST_CHECK_EQUAL(sparkState->GetAssetState().GetCirculatingSupply(assetType, 0), minted.v);

    spark::OutputCoinData output;
    output.address = address;
    output.v = 25 * 10000;
    output.memo = "";
    output.a = Scalar(assetType);
    output.iota = Scalar(uint64_t(0));

    wtx = pwalletMain->SpendAndStoreSpark({}, {}, {output, output}, fee, burn);

    CMutableTransaction spatsTX(wtx);
    BOOST_CHECK(CheckSparkTransaction(
        spatsTX, state, mintTx.GetHash(), false, chainActive.Height(), false, true, &info));

    mempool.clear();
    sparkState->Reset();
}

BOOST_AUTO_TEST_CASE(spats_wallet_constructs_burn)
{
    GenerateBlocks(2000);
    BOOST_REQUIRE(IsSpatsStarted());

    pwalletMain->SetBroadcastTransactions(true);
    std::vector<CMutableTransaction> txs;
    GenerateMints({10 * COIN, 10 * COIN, 10 * COIN}, txs);
    mempool.clear();
    GenerateBlock(txs);
    GenerateBlocks(10);

    const uint64_t assetType = RegisterSparkAsset("BURNABLE");
    auto address = pwalletMain->sparkWallet->getDefaultAddress();
    spark::MintedCoinData minted;
    minted.address = address;
    minted.v = 100 * 10000;
    minted.memo = "";
    minted.a = Scalar(assetType);
    minted.iota = Scalar(uint64_t(0));
    CWalletTx mintWtx = pwalletMain->MintAndStoreSpats(minted);
    mempool.clear();
    BOOST_REQUIRE(GenerateBlock({CMutableTransaction(mintWtx)}));
    BOOST_CHECK_EQUAL(sparkState->GetAssetState().GetCirculatingSupply(assetType, 0), minted.v);

    const auto findBurn = [](const CTransaction& tx) {
        for (size_t i = 0; i < tx.vout.size(); ++i) {
            if (tx.vout[i].scriptPubKey.IsSpatsBurn())
                return i;
        }
        return tx.vout.size();
    };
    const auto checkSpend = [](const CMutableTransaction& tx) {
        CValidationState state;
        CSparkTxInfo info;
        return CheckSparkTransaction(
            tx, state, tx.GetHash(), false, chainActive.Height(), false, true, &info);
    };

    CAmount fee;
    std::pair<CAmount, std::pair<Scalar, Scalar>> partialBurn;
    partialBurn.first = 40 * 10000;
    partialBurn.second = {Scalar(assetType), Scalar(uint64_t(0))};
    CWalletTx partialWtx = pwalletMain->SpendAndStoreSpark({}, {}, {}, fee, partialBurn);
    CMutableTransaction partialTx(partialWtx);
    const size_t partialBurnIdx = findBurn(partialTx);
    BOOST_REQUIRE(partialBurnIdx < partialTx.vout.size());
    BOOST_CHECK_EQUAL(partialTx.vout[partialBurnIdx].nValue, 0);
    {
        std::pair<Scalar, Scalar> parsedId;
        CAmount parsedAmount = 0;
        BOOST_REQUIRE(ParseSpatsBurn(partialTx.vout[partialBurnIdx].scriptPubKey, parsedId, parsedAmount));
        BOOST_CHECK_EQUAL(parsedAmount, partialBurn.first);
        BOOST_CHECK(parsedId.first == partialBurn.second.first);
        BOOST_CHECK(parsedId.second.isZero());
    }
    BOOST_CHECK(CTransaction(partialTx).IsSparkSpendV2());
    BOOST_REQUIRE(!partialTx.vin.empty() && !partialTx.vin[0].scriptSig.empty());
    BOOST_CHECK_EQUAL(partialTx.vin[0].scriptSig[0], OP_SPATSSPEND);
    BOOST_CHECK(CTransaction(partialTx).HasSpatsBurn());
    BOOST_CHECK(checkSpend(partialTx));
    BOOST_CHECK(CheckAssetTx(partialTx));
    {
        CMutableTransaction twoBurns = partialTx;
        twoBurns.vout.push_back(twoBurns.vout[partialBurnIdx]);
        std::string reason;
        BOOST_CHECK(!CheckAssetTx(twoBurns, &reason));
        BOOST_CHECK_EQUAL(reason, "bad-spats-burn");
    }

    {
        std::pair<CAmount, std::pair<Scalar, Scalar>> noBurn;
        CMutableTransaction plainTx(pwalletMain->SpendAndStoreSpark(
            {{script, 1 * COIN, false}}, {}, {}, fee, noBurn));
        BOOST_REQUIRE(checkSpend(plainTx));
        CMutableTransaction fakeBurn = plainTx;
        fakeBurn.vout.emplace_back(0, MakeSpatsBurnScript(assetType, 0, partialBurn.first));
        BOOST_CHECK(!checkSpend(fakeBurn));
        std::string reason;
        BOOST_CHECK(!CheckAssetTx(fakeBurn, &reason));
        BOOST_CHECK_EQUAL(reason, "bad-spats-burn");
    }

    mempool.clear();
    BOOST_REQUIRE(GenerateBlock({partialTx}));
    BOOST_CHECK_EQUAL(
        sparkState->GetAssetState().GetCirculatingSupply(assetType, 0),
        minted.v - partialBurn.first);

    std::pair<CAmount, std::pair<Scalar, Scalar>> fullBurn;
    fullBurn.first = minted.v - partialBurn.first;
    fullBurn.second = {Scalar(assetType), Scalar(uint64_t(0))};
    CWalletTx fullWtx = pwalletMain->SpendAndStoreSpark({}, {}, {}, fee, fullBurn);
    CMutableTransaction fullTx(fullWtx);
    const size_t fullBurnIdx = findBurn(fullTx);
    BOOST_REQUIRE(fullBurnIdx < fullTx.vout.size());
    BOOST_CHECK_EQUAL(fullTx.vout[fullBurnIdx].nValue, 0);
    {
        std::pair<Scalar, Scalar> parsedId;
        CAmount parsedAmount = 0;
        BOOST_REQUIRE(ParseSpatsBurn(fullTx.vout[fullBurnIdx].scriptPubKey, parsedId, parsedAmount));
        BOOST_CHECK_EQUAL(parsedAmount, fullBurn.first);
    }
    BOOST_CHECK(CTransaction(fullTx).HasSpatsBurn());
    BOOST_CHECK(checkSpend(fullTx));
    BOOST_CHECK(CheckAssetTx(fullTx));

    mempool.clear();
    BOOST_REQUIRE(GenerateBlock({fullTx}));
    BOOST_CHECK_EQUAL(sparkState->GetAssetState().GetCirculatingSupply(assetType, 0), 0u);
    BOOST_REQUIRE(DisconnectBlocks(1));
    BOOST_CHECK_EQUAL(
        sparkState->GetAssetState().GetCirculatingSupply(assetType, 0),
        minted.v - partialBurn.first);

    mempool.clear();
    sparkState->Reset();
}

BOOST_AUTO_TEST_CASE(spats_balance_is_separate_from_firo)
{
    GenerateBlocks(2000);
    BOOST_REQUIRE(IsSpatsStarted());
    pwalletMain->SetBroadcastTransactions(true);
    std::vector<CMutableTransaction> funding;
    GenerateMints({10 * COIN, 10 * COIN, 10 * COIN}, funding);
    mempool.clear();
    BOOST_REQUIRE(GenerateBlock(funding));
    GenerateBlocks(10);
    auto* wallet = pwalletMain->sparkWallet.get();

    const uint64_t assetType = RegisterSparkAsset("BALANCE");
    const auto assetId = std::make_pair(Scalar(assetType), Scalar(uint64_t(0)));
    const auto otherId = std::make_pair(Scalar(assetType + 1), Scalar(uint64_t(0)));
    BOOST_CHECK_EQUAL(wallet->GetAvailableSparkBalance(assetId), 0);

    spark::MintedCoinData minted;
    minted.address = wallet->getDefaultAddress();
    minted.v = 250000;
    minted.memo = "";
    minted.a = Scalar(assetType);
    minted.iota = Scalar(uint64_t(0));
    CWalletTx mintWtx = pwalletMain->MintAndStoreSpats(minted);
    wallet->WaitForPendingTasks();
    mempool.clear();
    BOOST_REQUIRE(GenerateBlock({CMutableTransaction(mintWtx)}));
    GenerateBlocks(2);
    wallet->WaitForPendingTasks();

    BOOST_CHECK_EQUAL(wallet->GetAvailableSparkBalance(assetId), minted.v);
    BOOST_CHECK_EQUAL(wallet->GetAvailableSparkBalance(otherId), 0);
    const auto sparkBalance = wallet->getSparkBalance();
    BOOST_CHECK_EQUAL(sparkBalance.first, wallet->getAvailableBalance());
    BOOST_CHECK_EQUAL(sparkBalance.second, wallet->getUnconfirmedBalance());

    mempool.clear();
    sparkState->Reset();
}

BOOST_AUTO_TEST_CASE(spats_listtransactions_categories)
{
    GenerateBlocks(2000);
    BOOST_REQUIRE(IsSpatsStarted());

    std::vector<CMutableTransaction> txs;
    GenerateMints({50 * COIN, 50 * COIN, 50 * COIN, 50 * COIN, 50 * COIN}, txs);
    mempool.clear();
    BOOST_REQUIRE(GenerateBlock(txs));
    GenerateBlocks(10);

    const auto sentCategory = [](const CWalletTx& created) {
        const auto stored = pwalletMain->mapWallet.find(created.GetHash());
        BOOST_REQUIRE(stored != pwalletMain->mapWallet.end());
        UniValue entries(UniValue::VARR);
        ListTransactions(pwalletMain, stored->second, "*", 0, false, entries, ISMINE_SPENDABLE);
        std::string category;
        for (size_t i = 0; i < entries.size(); ++i) {
            if (find_value(entries[i], "fee").isNull())
                continue;
            const std::string label = find_value(entries[i], "category").get_str();
            if (category.empty())
                category = label;
            else
                BOOST_CHECK_EQUAL(label, category);
        }
        BOOST_REQUIRE(!category.empty());
        return category;
    };

    CAmount fee;
    const std::string admin = SparkAdminAddress();
    spark::CSparkAssetTxData reg;
    reg.setOperationType(spark::CSparkAssetTxData::opRegister);
    reg.setSymbol("HIST");
    reg.setName("Hist");
    reg.setAdminPublicAddress(admin);
    reg.setMaxSupply(0);
    const CWalletTx regWtx = pwalletMain->CreateAndStoreAsset(reg, fee);
    BOOST_CHECK_EQUAL(sentCategory(regWtx), "spatsregister");

    mempool.clear();
    BOOST_REQUIRE(GenerateBlock({CMutableTransaction(regWtx)}));
    const auto assetType = sparkState->GetAssetState().GetAssetTypeBySymbol("HIST");
    BOOST_REQUIRE(assetType);

    spark::CSparkAssetTxData modify;
    modify.setOperationType(spark::CSparkAssetTxData::opModifyName);
    modify.setSymbol("HIST");
    modify.setName("Renamed");
    modify.setAdminPublicAddress(admin);
    const CWalletTx modifyWtx = pwalletMain->CreateAndStoreAsset(modify, fee);
    BOOST_CHECK_EQUAL(sentCategory(modifyWtx), "spatsmodify");

    const std::string newAdmin = pwalletMain->sparkWallet->generateNewAddress().encode(spark::GetNetworkType());
    const std::string receive = pwalletMain->sparkWallet->CreateSpatsAssetReceiveData("HIST", newAdmin);
    std::string receiveAddress;
    std::vector<unsigned char> receiveProof;
    BOOST_REQUIRE(spark::ParseSpatsAssetReceiveData(receive, receiveAddress, receiveProof));
    spark::CSparkAssetTxData transfer;
    transfer.setOperationType(spark::CSparkAssetTxData::opTransfer);
    transfer.setSymbol("HIST");
    transfer.setAdminPublicAddress(admin);
    transfer.setTransferAddress(receiveAddress);
    transfer.setReceiverProof(std::move(receiveProof));
    const CWalletTx transferWtx = pwalletMain->CreateAndStoreAsset(transfer, fee);
    BOOST_CHECK_EQUAL(sentCategory(transferWtx), "spatstransfer");

    spark::MintedCoinData minted;
    minted.address = pwalletMain->sparkWallet->getDefaultAddress();
    minted.v = 250000;
    minted.memo = "";
    minted.a = Scalar(*assetType);
    minted.iota = Scalar(uint64_t(0));
    const CWalletTx mintWtx = pwalletMain->MintAndStoreSpats(minted);
    BOOST_REQUIRE(mintWtx.tx->IsSpatsMint());
    BOOST_REQUIRE(!mintWtx.tx->vin.empty() && !mintWtx.tx->vin[0].scriptSig.empty());
    BOOST_CHECK_EQUAL(mintWtx.tx->vin[0].scriptSig[0], OP_SPATSSPEND);
    BOOST_CHECK_EQUAL(sentCategory(mintWtx), "spatsmint");

    mempool.clear();
    BOOST_REQUIRE(GenerateBlock({CMutableTransaction(mintWtx)}));

    spark::OutputCoinData output;
    output.address = pwalletMain->sparkWallet->generateNewAddress();
    output.v = 100000;
    output.memo = "";
    output.a = minted.a;
    output.iota = minted.iota;
    std::pair<CAmount, std::pair<Scalar, Scalar>> noBurn;
    const CWalletTx spendWtx = pwalletMain->SpendAndStoreSpark({}, {}, {output}, fee, noBurn);
    BOOST_CHECK(!spendWtx.tx->IsSpatsMint());
    BOOST_CHECK(!spendWtx.tx->HasSpatsBurn());
    BOOST_CHECK_EQUAL(sentCategory(spendWtx), "spatsspend");

    mempool.clear();
    sparkState->Reset();
}

BOOST_AUTO_TEST_CASE(spats_asset_rpcs)
{
    GenerateBlocks(2000);
    BOOST_REQUIRE(IsSpatsStarted());

    std::vector<CMutableTransaction> txs;
    GenerateMints(std::vector<CAmount>(12, 50 * COIN), txs);
    mempool.clear();
    BOOST_REQUIRE(GenerateBlock(txs));
    GenerateBlocks(10);

    const auto call = [](UniValue (*method)(const JSONRPCRequest&), UniValue params) {
        JSONRPCRequest request;
        request.params = std::move(params);
        return method(request);
    };
    const auto expectError = [](UniValue (*method)(const JSONRPCRequest&), UniValue params, const char* fragment) {
        JSONRPCRequest request;
        request.params = std::move(params);
        try {
            method(request);
            BOOST_FAIL("expected RPC error");
        } catch (const UniValue& error) {
            const std::string message = find_value(error, "message").get_str();
            BOOST_CHECK_MESSAGE(message.find(fragment) != std::string::npos, message);
        }
    };
    const auto mineTxids = [&](const std::vector<std::string>& txids) {
        std::vector<CMutableTransaction> blockTxs;
        for (const std::string& txidHex : txids) {
            const auto stored = pwalletMain->mapWallet.find(uint256S(txidHex));
            BOOST_REQUIRE(stored != pwalletMain->mapWallet.end());
            blockTxs.emplace_back(stored->second);
        }
        mempool.clear();
        BOOST_REQUIRE(GenerateBlock(blockTxs));
        pwalletMain->sparkWallet->WaitForPendingTasks();
    };
    const auto assetBySymbol = [&](const std::string& symbol) {
        const UniValue listed = call(::listsparkassets, UniValue(UniValue::VARR));
        for (size_t i = 0; i < listed.size(); ++i) {
            if (find_value(listed[i], "symbol").get_str() == symbol)
                return listed[i];
        }
        BOOST_FAIL("missing spark asset");
        return UniValue();
    };
    const auto registerAsset = [&](const std::string& symbol, const std::string& name, int precision, uint64_t maxSupply, bool nft, int64_t identifier) {
        UniValue create(UniValue::VOBJ);
        create.pushKV("symbol", symbol);
        create.pushKV("name", name);
        create.pushKV("maxSupply", maxSupply);
        create.pushKV("precision", precision);
        if (nft) {
            create.pushKV("isNFT", UniValue(true));
            create.pushKV("identifier", identifier);
        }
        UniValue params(UniValue::VARR);
        params.push_back(create);
        const UniValue result = call(::createsparkasset, params);
        BOOST_CHECK_EQUAL(result["fee"].getValStr(), ValueFromAmount(static_cast<CAmount>(::Params().GetConsensus().nSpatsRegFee[symbol.size()]) * COIN).getValStr());
        return result["txid"].get_str();
    };

    UniValue badFungible(UniValue::VOBJ);
    badFungible.pushKV("symbol", "BADID");
    badFungible.pushKV("name", "Bad");
    badFungible.pushKV("maxSupply", uint64_t(10));
    badFungible.pushKV("precision", 0);
    badFungible.pushKV("identifier", int64_t(1));
    UniValue badParams(UniValue::VARR);
    badParams.push_back(badFungible);
    expectError(::createsparkasset, badParams, "identifier is needed only for NFTs");
    badFungible = UniValue(UniValue::VOBJ);
    badFungible.pushKV("symbol", "PRECHI");
    badFungible.pushKV("name", "Too fine");
    badFungible.pushKV("maxSupply", uint64_t(10));
    badFungible.pushKV("precision", 9);
    badParams.clear();
    badParams.setArray();
    badParams.push_back(badFungible);
    expectError(::createsparkasset, badParams, "precision could be up to 8");

    const std::string wholeTxid = registerAsset("WHOLE", "Whole units", 0, 1000, false, 0);
    const std::string rpcxTxid = registerAsset("RPCX", "Rpc asset", 2, 100000, false, 0);
    const std::string fineTxid = registerAsset("FINE", "Fine units", 8, 100000000, false, 0);
    const std::string nftTxid = registerAsset("ITEM", "One item", 0, 1, true, 7);
    mineTxids({wholeTxid, rpcxTxid, fineTxid, nftTxid});

    const UniValue listed = call(::listsparkassets, UniValue(UniValue::VARR));
    BOOST_REQUIRE_EQUAL(listed.size(), 4u);
    const UniValue whole = assetBySymbol("WHOLE");
    const UniValue rpcx = assetBySymbol("RPCX");
    const UniValue fine = assetBySymbol("FINE");
    const UniValue nft = assetBySymbol("ITEM");
    BOOST_CHECK_EQUAL(find_value(whole, "kind").get_str(), "fungible");
    BOOST_CHECK_EQUAL(find_value(whole, "precision").get_int(), 0);
    BOOST_CHECK_EQUAL(find_value(whole, "identifier").get_int64(), 0);
    BOOST_CHECK_EQUAL(find_value(whole, "maxSupply").get_str(), "1000");
    BOOST_CHECK_EQUAL(find_value(whole, "balance").get_str(), "0");
    BOOST_CHECK(find_value(whole, "isAdmin").get_bool());
    BOOST_CHECK_EQUAL(find_value(rpcx, "kind").get_str(), "fungible");
    BOOST_CHECK_EQUAL(find_value(rpcx, "precision").get_int(), 2);
    BOOST_CHECK_EQUAL(find_value(rpcx, "maxSupply").get_str(), "1000.00");
    BOOST_CHECK_EQUAL(find_value(rpcx, "balance").get_str(), "0.00");
    BOOST_CHECK_EQUAL(find_value(rpcx, "txid").get_str(), rpcxTxid);
    BOOST_CHECK_EQUAL(find_value(fine, "precision").get_int(), 8);
    BOOST_CHECK_EQUAL(find_value(fine, "maxSupply").get_str(), "1.00000000");
    BOOST_CHECK_EQUAL(find_value(fine, "circulatingSupply").get_str(), "0.00000000");
    BOOST_CHECK_EQUAL(find_value(nft, "kind").get_str(), "nft");
    BOOST_CHECK_EQUAL(find_value(nft, "precision").get_int(), 0);
    BOOST_CHECK_EQUAL(find_value(nft, "identifier").get_int64(), 7);
    BOOST_CHECK_EQUAL(find_value(nft, "maxSupply").get_str(), "1");
    BOOST_CHECK_EQUAL(find_value(nft, "balance").get_str(), "0");
    BOOST_CHECK(find_value(nft, "isAdmin").get_bool());
    const int64_t wholeType = find_value(whole, "assetType").get_int64();
    const int64_t rpcxType = find_value(rpcx, "assetType").get_int64();
    const int64_t fineType = find_value(fine, "assetType").get_int64();
    const int64_t nftType = find_value(nft, "assetType").get_int64();
    BOOST_CHECK(wholeType != rpcxType && rpcxType != fineType && fineType != nftType);

    UniValue getParams(UniValue::VARR);
    getParams.push_back("RPCX");
    const UniValue got = call(::getsparkasset, getParams);
    BOOST_CHECK_EQUAL(find_value(got, "assetType").get_int64(), rpcxType);
    BOOST_CHECK_EQUAL(find_value(got, "name").get_str(), "Rpc asset");
    getParams.clear();
    getParams.setArray();
    getParams.push_back("MISSING");
    expectError(::getsparkasset, getParams, "Asset is not registered");

    const std::string address = pwalletMain->sparkWallet->getDefaultAddress().encode(spark::GetNetworkType());
    const auto mintParams = [&](const std::string& amount, int64_t type, int64_t iota) {
        UniValue mint(UniValue::VOBJ);
        mint.pushKV("amount", amount);
        mint.pushKV("a", type);
        mint.pushKV("iota", iota);
        UniValue params(UniValue::VARR);
        params.push_back(address);
        params.push_back(mint);
        return params;
    };
    const auto rejectMint = [&](const std::string& txid, const char* reasonText) {
        const auto stored = pwalletMain->mapWallet.find(uint256S(txid));
        BOOST_REQUIRE(stored != pwalletMain->mapWallet.end());
        std::string reason;
        BOOST_CHECK(!CheckAssetTx(CMutableTransaction(stored->second), &reason));
        BOOST_CHECK_EQUAL(reason, reasonText);
    };
    expectError(::mintspats, mintParams("12.5", wholeType, 0), "Invalid asset amount");
    expectError(::mintspats, mintParams("1.555", rpcxType, 0), "Invalid asset amount");
    expectError(::mintspats, mintParams("0", rpcxType, 0), "Invalid asset amount");
    expectError(::mintspats, mintParams("0.000000001", fineType, 0), "Invalid asset amount");
    expectError(::mintspats, mintParams("1.50", rpcxType + 1000000, 0), "Asset is not registered");

    UniValue spend(UniValue::VOBJ);
    UniValue output(UniValue::VOBJ);
    output.pushKV("amount", "0.10");
    output.pushKV("a", rpcxType);
    output.pushKV("iota", int64_t(0));
    output.pushKV("subtractFee", UniValue(true));
    spend.pushKV(address, output);
    UniValue spendParams(UniValue::VARR);
    spendParams.push_back(spend);
    expectError(::spendspark, spendParams, "subtractFee cannot be taken from a SPATS asset amount");

    UniValue transparentSpend(UniValue::VOBJ);
    UniValue transparentOutput(UniValue::VOBJ);
    transparentOutput.pushKV("amount", "0.10");
    transparentOutput.pushKV("a", rpcxType);
    transparentOutput.pushKV("iota", int64_t(0));
    transparentOutput.pushKV("subtractFee", UniValue(false));
    transparentSpend.pushKV(::Params().GetConsensus().stage3CommunityFundAddress, transparentOutput);
    UniValue transparentParams(UniValue::VARR);
    transparentParams.push_back(transparentSpend);
    expectError(::spendspark, transparentParams, "Asset outputs require a Spark address");

    expectError(::mintspats, mintParams("2", nftType, 7), "NFT mint value must be 1");
    rejectMint(call(::mintspats, mintParams("1.00", rpcxType, 1)).get_str(), "spats-mint-wrong-identifier");
    rejectMint(call(::mintspats, mintParams("1", nftType, 0)).get_str(), "spats-mint-wrong-identifier");

    const std::string wholeMint = call(::mintspats, mintParams("12", wholeType, 0)).get_str();
    const std::string rpcxMint = call(::mintspats, mintParams("1.50", rpcxType, 0)).get_str();
    const std::string fineMint = call(::mintspats, mintParams("0.00000001", fineType, 0)).get_str();
    const std::string nftMint = call(::mintspats, mintParams("1", nftType, 7)).get_str();
    mineTxids({wholeMint, rpcxMint, fineMint, nftMint});

    const auto expectHolding = [&](const std::string& symbol, const char* amount, CAmount raw, uint64_t iota) {
        UniValue params(UniValue::VARR);
        params.push_back(symbol);
        const UniValue holding = call(::getsparkasset, params);
        BOOST_CHECK_EQUAL(find_value(holding, "circulatingSupply").get_str(), amount);
        BOOST_CHECK_EQUAL(find_value(holding, "balance").get_str(), amount);
        BOOST_CHECK_EQUAL(
            pwalletMain->sparkWallet->GetAvailableSparkBalance(
                std::make_pair(Scalar(uint64_t(find_value(holding, "assetType").get_int64())), Scalar(iota))),
            raw);
    };
    expectHolding("WHOLE", "12", 12, 0);
    expectHolding("RPCX", "1.50", 150, 0);
    expectHolding("FINE", "0.00000001", 1, 0);
    expectHolding("ITEM", "1", 1, 7);
    BOOST_CHECK_EQUAL(find_value(assetBySymbol("ITEM"), "kind").get_str(), "nft");

    const std::list<CSparkMintMeta> fineCoins = pwalletMain->sparkWallet->GetAvailableSparkCoins(
        std::make_pair(Scalar(uint64_t(fineType)), Scalar(uint64_t(0))));
    BOOST_REQUIRE_EQUAL(fineCoins.size(), 1u);
    const CSparkMintMeta& unit = fineCoins.front();
    const std::string unitMessage = "one-unit";
    const std::vector<unsigned char> unitMessageBytes(unitMessage.begin(), unitMessage.end());
    const auto* params = Params::get_default();
    const SpendKey spendKey = pwalletMain->sparkWallet->generateSpendKey(params);
    const FullViewKey fullView(spendKey);
    const Scalar serial = SparkUtils::hash_ser(unit.k, unit.serial_context) +
        SparkUtils::hash_Q2(spendKey.get_s1(), Scalar(uint64_t(unit.i))) +
        spendKey.get_s2();
    const GroupElement tag = (params->get_U() + fullView.get_D().inverse()) * serial.inverse();
    const NftHoldingProof external = ProveNftHolding(
        params, unit.coin.S, unit.coin.C, tag,
        Scalar(uint64_t(fineType)), Scalar(uint64_t(0)),
        serial, spendKey.get_r(), SparkUtils::hash_val(unit.k), unitMessageBytes);
    BOOST_CHECK(VerifyNftHolding(params, external, unitMessageBytes, [](const GroupElement&, const GroupElement&) { return true; }));
    BOOST_CHECK(sparkState->HasCoinSerialAndCommitment(unit.coin.S, unit.coin.C));
    CDataStream proofStream(SER_NETWORK, PROTOCOL_VERSION);
    proofStream << external;
    UniValue unitParams(UniValue::VARR);
    unitParams.push_back(HexStr(proofStream.begin(), proofStream.end()));
    unitParams.push_back(unitMessage);
    BOOST_CHECK(!find_value(call(::verifyspatsnftholding, unitParams), "valid").get_bool());

    UniValue nftProof(UniValue::VARR);
    nftProof.push_back("ITEM");
    nftProof.push_back("ticket-17");
    const UniValue proved = call(::provespatsnftholding, nftProof);
    UniValue nftVerify(UniValue::VARR);
    nftVerify.push_back(find_value(proved, "holding").get_str());
    nftVerify.push_back("ticket-17");
    BOOST_CHECK(find_value(call(::verifyspatsnftholding, nftVerify), "valid").get_bool());

    const bool previousBroadcast = pwalletMain->GetBroadcastTransactions();
    pwalletMain->SetBroadcastTransactions(true);
    const std::size_t walletSize = pwalletMain->mapWallet.size();
    expectError(::mintspats, mintParams("989", wholeType, 0), "spats-mint-exceeds-max-supply");
    BOOST_CHECK_EQUAL(pwalletMain->mapWallet.size(), walletSize);
    pwalletMain->SetBroadcastTransactions(previousBroadcast);

    rejectMint(call(::mintspats, mintParams("1", nftType, 7)).get_str(), "spats-nft-already-minted");
    expectHolding("ITEM", "1", 1, 7);

    UniValue burn(UniValue::VARR);
    burn.push_back("0.40");
    burn.push_back(UniValue(rpcxType));
    burn.push_back(UniValue(int64_t(0)));
    UniValue burnRequest(UniValue::VOBJ);
    burnRequest.pushKV("burn", burn);
    UniValue burnParams(UniValue::VARR);
    burnParams.push_back(burnRequest);
    const std::string burnTxid = call(::spendspark, burnParams).get_str();
    const auto burned = pwalletMain->mapWallet.find(uint256S(burnTxid));
    BOOST_REQUIRE(burned != pwalletMain->mapWallet.end());
    BOOST_CHECK(burned->second.tx->HasSpatsBurn());
    mineTxids({burnTxid});

    expectHolding("RPCX", "1.10", 110, 0);
    expectHolding("WHOLE", "12", 12, 0);
    expectHolding("FINE", "0.00000001", 1, 0);
    BOOST_CHECK_EQUAL(
        sparkState->GetAssetState().GetCirculatingSupply(static_cast<uint64_t>(rpcxType), 0),
        110u);

    mempool.clear();
    sparkState->Reset();
}

BOOST_AUTO_TEST_CASE(spats_coin_control_selects_fungibles)
{
    CSparkMintMeta fungible;
    fungible.v = 40 * 10000;
    fungible.type = COIN_TYPE_MINT_V2;
    fungible.a = Scalar(uint64_t(2));
    fungible.iota = Scalar(uint64_t(0));

    CCoinControl coinControl;
    coinControl.Select(COutPoint(uint256S("1"), 0));
    const std::pair<Scalar, Scalar> assetId(Scalar(uint64_t(2)), Scalar(uint64_t(0)));

    int64_t change = 0;
    std::vector<CSparkMintMeta> selected;
    BOOST_REQUIRE(pwalletMain->sparkWallet->GetCoinsToSpend(
        fungible.v, selected, {fungible}, change, &coinControl, assetId));
    BOOST_REQUIRE_EQUAL(selected.size(), 1u);
    BOOST_CHECK_EQUAL(selected[0].v, fungible.v);
    BOOST_CHECK(selected[0].iota.isZero());
    BOOST_CHECK_EQUAL(change, 0);

    CSparkMintMeta sparkCoin;
    sparkCoin.v = 10 * COIN;
    sparkCoin.type = COIN_TYPE_MINT;
    sparkCoin.a = Scalar(uint64_t(0));
    sparkCoin.iota = Scalar(uint64_t(0));
    sparkCoin.coin.a = Scalar(uint64_t(0));
    sparkCoin.coin.iota = Scalar(uint64_t(0));
    selected.clear();
    BOOST_CHECK_THROW(
        pwalletMain->sparkWallet->GetCoinsToSpend(
            1, selected, {sparkCoin}, change, &coinControl, assetId),
        InsufficientFunds);

    CSparkMintMeta otherAsset;
    otherAsset.v = 30 * 10000;
    otherAsset.type = COIN_TYPE_MINT_V2;
    otherAsset.a = Scalar(uint64_t(9));
    otherAsset.iota = Scalar(uint64_t(0));
    selected.clear();
    BOOST_CHECK_THROW(
        pwalletMain->sparkWallet->GetCoinsToSpend(
            1, selected, {fungible, otherAsset}, change, &coinControl,
            std::make_pair(Scalar(uint64_t(9)), Scalar(uint64_t(1)))),
        InsufficientFunds);
    selected.clear();
    BOOST_REQUIRE(pwalletMain->sparkWallet->GetCoinsToSpend(
        fungible.v, selected, {fungible, otherAsset}, change, &coinControl, assetId));
    BOOST_REQUIRE_EQUAL(selected.size(), 1u);
    BOOST_CHECK(selected[0].a == fungible.a);

    // Asset id published on the coin, with metadata fields still zero.
    CSparkMintMeta onCoin;
    onCoin.v = 25 * 10000;
    onCoin.type = COIN_TYPE_MINT_V2;
    onCoin.a = Scalar(uint64_t(0));
    onCoin.iota = Scalar(uint64_t(0));
    onCoin.coin.a = Scalar(uint64_t(2));
    onCoin.coin.iota = Scalar(uint64_t(0));
    BOOST_REQUIRE(onCoin.IsSpats());
    selected.clear();
    BOOST_REQUIRE(pwalletMain->sparkWallet->GetCoinsToSpend(
        onCoin.v, selected, {onCoin}, change, &coinControl, assetId));
    BOOST_REQUIRE_EQUAL(selected.size(), 1u);
    BOOST_CHECK_EQUAL(selected[0].v, onCoin.v);
    selected.clear();
    BOOST_CHECK_THROW(
        pwalletMain->sparkWallet->GetCoinsToSpend(
            1, selected, {onCoin}, change, &coinControl),
        InsufficientFunds);
}

BOOST_AUTO_TEST_CASE(spats_mint_bound_to_spend)
{
    GenerateBlocks(2000);
    BOOST_REQUIRE(IsSpatsStarted());

    pwalletMain->SetBroadcastTransactions(true);
    std::vector<CMutableTransaction> txs;
    GenerateMints({10 * COIN, 10 * COIN, 10 * COIN}, txs);
    mempool.clear();
    GenerateBlock(txs);
    GenerateBlocks(10);

    const auto check = [](const CMutableTransaction& tx) {
        CValidationState state;
        CSparkTxInfo info;
        return CheckSparkTransaction(
            tx, state, tx.GetHash(), false, chainActive.Height(), false, true, &info);
    };
    const auto findMint = [](const CMutableTransaction& tx) {
        for (size_t i = 0; i < tx.vout.size(); ++i) {
            if (tx.vout[i].scriptPubKey.IsSpatsMint())
                return i;
        }
        return tx.vout.size();
    };

    const uint64_t assetType = RegisterSparkAsset("BOUNDMINT");

    auto address = pwalletMain->sparkWallet->getDefaultAddress();
    spark::MintedCoinData minted;
    minted.address = address;
    minted.v = 100 * 10000;
    minted.memo = "";
    minted.a = Scalar(assetType);
    minted.iota = Scalar(uint64_t(0));

    CAmount fee;
    CMutableTransaction mintTx(pwalletMain->sparkWallet->CreateSpatsMintTransaction({minted, address}, fee));
    const size_t mintIdx = findMint(mintTx);
    BOOST_REQUIRE(mintIdx < mintTx.vout.size());
    BOOST_CHECK_EQUAL(mintTx.vout[mintIdx].nValue, 0);
    BOOST_CHECK(CTransaction(mintTx).IsSparkSpendV2());
    BOOST_CHECK(check(mintTx));
    BOOST_CHECK(CheckAssetTx(mintTx));

    {
        CMutableTransaction v1Type = mintTx;
        v1Type.nType = TRANSACTION_SPARK;
        BOOST_CHECK(!check(v1Type));
    }

    // Swap in another well-formed mint coin with the same value.
    {
        const auto spend = ParseSpatsSpend(mintTx);
        const auto& tags = spend.getUsedLTags();
        CDataStream serialContext(SER_NETWORK, PROTOCOL_VERSION);
        serialContext << tags;
        spark::MintTransaction otherMint(
            spark::Params::get_default(),
            {minted},
            std::vector<unsigned char>(serialContext.begin(), serialContext.end()),
            true);
        CDataStream otherCoin = otherMint.getMintedCoinsSerialized().front();

        const CScript& original = mintTx.vout[mintIdx].scriptPubKey;
        BOOST_REQUIRE_EQUAL(original.size(), 1 + otherCoin.size() + OwnershipProof::memoryRequired());

        CScript swapped;
        swapped << OP_SPATSMINT;
        swapped.insert(swapped.end(), otherCoin.begin(), otherCoin.end());
        swapped.insert(swapped.end(), original.begin() + 1 + otherCoin.size(), original.end());
        BOOST_REQUIRE(swapped != original);

        CMutableTransaction tampered = mintTx;
        tampered.vout[mintIdx].scriptPubKey = swapped;
        BOOST_CHECK(!check(tampered));
    }

    // The registered Spark admin must sign the mint through the ownership suffix.
    {
        const CScript& original = mintTx.vout[mintIdx].scriptPubKey;
        const size_t prefixSize = original.size() - OwnershipProof::memoryRequired();

        CMutableTransaction stripped = mintTx;
        stripped.vout[mintIdx].scriptPubKey = CScript(original.begin(), original.begin() + prefixSize);
        std::string reason;
        BOOST_CHECK(!CheckAssetTx(stripped, &reason));
        BOOST_CHECK_EQUAL(reason, "spats-mint-ownership-missing");

        const auto* params = spark::Params::get_default();
        const SpendKey spendKey = pwalletMain->sparkWallet->generateSpendKey(params);
        const IncomingViewKey incomingViewKey{FullViewKey(spendKey)};
        Scalar m;
        m.randomize();
        OwnershipProof proof;
        address.prove_own(m, spendKey, incomingViewKey, proof);
        CDataStream serializedProof(SER_NETWORK, PROTOCOL_VERSION);
        serializedProof << proof;

        CMutableTransaction forged = stripped;
        CScript& mintScript = forged.vout[mintIdx].scriptPubKey;
        mintScript.insert(mintScript.end(), serializedProof.begin(), serializedProof.end());
        BOOST_CHECK(!CheckAssetTx(forged, &reason));
        BOOST_CHECK_EQUAL(reason, "spats-mint-ownership-invalid");

        OwnershipProof identity;
        CDataStream identityProof(SER_NETWORK, PROTOCOL_VERSION);
        identityProof << identity;
        CMutableTransaction identityMint = stripped;
        CScript& identityScript = identityMint.vout[mintIdx].scriptPubKey;
        identityScript.insert(identityScript.end(), identityProof.begin(), identityProof.end());
        BOOST_CHECK(!CheckAssetTx(identityMint, &reason));
        BOOST_CHECK_EQUAL(reason, "spats-mint-ownership-invalid");
    }

    // Drop the mint output.
    {
        CMutableTransaction tampered = mintTx;
        tampered.vout.erase(tampered.vout.begin() + mintIdx);
        BOOST_CHECK(!check(tampered));
    }

    // Graft the mint output onto a spend that did not authorize it.
    {
        std::pair<CAmount, std::pair<Scalar, Scalar>> burn;
        CMutableTransaction plainTx(pwalletMain->SpendAndStoreSpark({{script, 1 * COIN, false}}, {}, {}, fee, burn));
        BOOST_REQUIRE(check(plainTx));

        CMutableTransaction tampered = plainTx;
        tampered.vout.push_back(mintTx.vout[mintIdx]);
        BOOST_CHECK(!check(tampered));
    }

    mempool.clear();
    sparkState->Reset();
}

BOOST_AUTO_TEST_CASE(spats_registry_is_consensus)
{
    GenerateBlocks(2000);
    BOOST_REQUIRE(IsSpatsStarted());

    pwalletMain->SetBroadcastTransactions(true);
    std::vector<CMutableTransaction> txs;
    GenerateMints({10 * COIN, 10 * COIN, 10 * COIN, 10 * COIN, 10 * COIN, 10 * COIN}, txs);
    mempool.clear();
    GenerateBlock(txs);
    GenerateBlocks(10);

    const CAssetState& registry = sparkState->GetAssetState();
    const std::string admin = SparkAdminAddress();
    std::string reason;

    // Two registrations of one symbol: only the first to confirm stays valid.
    spark::CSparkAssetTxData reg;
    reg.setOperationType(spark::CSparkAssetTxData::opRegister);
    reg.setSymbol("CAPPED");
    reg.setName("Capped");
    reg.setAdminPublicAddress(admin);
    reg.setMaxSupply(1000);
    CMutableTransaction regTx = CreateAssetTx(reg);
    CMutableTransaction dupTx = CreateAssetTx(reg);
    {
        const auto parsed = spark::GetSparkAssetTxData(CTransaction(regTx));
        BOOST_REQUIRE(parsed);
        BOOST_CHECK(!parsed->getOwnershipProof().empty());
        CMutableTransaction unsignedReg = regTx;
        CDataStream oldPayload(SER_NETWORK, PROTOCOL_VERSION);
        oldPayload << *parsed;
        BOOST_REQUIRE(unsignedReg.vExtraPayload.size() >= oldPayload.size());
        unsignedReg.vExtraPayload.resize(unsignedReg.vExtraPayload.size() - oldPayload.size());
        auto stripped = *parsed;
        stripped.setOwnershipProof(std::vector<unsigned char>{});
        CDataStream newPayload(SER_NETWORK, PROTOCOL_VERSION);
        newPayload << stripped;
        unsignedReg.vExtraPayload.insert(
            unsignedReg.vExtraPayload.end(), newPayload.begin(), newPayload.end());
        BOOST_CHECK(!CheckAssetTx(unsignedReg, &reason));
        BOOST_CHECK_EQUAL(reason, "spats-asset-ownership-invalid");
    }
    BOOST_CHECK(CheckAssetTx(regTx));
    BOOST_CHECK(CheckAssetTx(dupTx));
    BOOST_CHECK(CTransaction(regTx).IsSparkSpendV2());
    {
        Consensus::Params& params = const_cast<Consensus::Params&>(::Params().GetConsensus());
        const int savedSpats = params.nSpatsStartBlock;
        const int savedNames = params.nSparkNamesStartBlock;
        params.nSparkNamesStartBlock = 1;
        params.nSpatsStartBlock = chainActive.Height() + 10;
        BOOST_CHECK_THROW(ParseSparkSpend(CTransaction(regTx)), std::invalid_argument);
        BOOST_CHECK_THROW(ParseSparkSpend(CTransaction(regTx), false), std::invalid_argument);
        BOOST_CHECK_NO_THROW(ParseSparkSpend(CTransaction(regTx), true));
        CValidationState nameEarly;
        BOOST_CHECK(!CSparkNameManager::GetInstance()->CheckSparkNameTx(
            CTransaction(regTx), params.nSpatsStartBlock - 1, nameEarly));
        BOOST_CHECK_EQUAL(nameEarly.GetRejectReason(), "CheckSparkNameTx: failed to parse spark name tx");
        CValidationState nameActive;
        params.nSpatsStartBlock = savedSpats;
        BOOST_CHECK(CSparkNameManager::GetInstance()->CheckSparkNameTx(
            CTransaction(regTx), chainActive.Height() + 1, nameActive));
        params.nSparkNamesStartBlock = savedNames;
        CValidationState earlySpend;
        params.nSpatsStartBlock = chainActive.Height() + 10;
        CSparkTxInfo earlyInfo;
        BOOST_CHECK(!CheckSparkTransaction(
            regTx, earlySpend, regTx.GetHash(), false, chainActive.Height(),
            false, true, &earlyInfo));
        BOOST_CHECK_EQUAL(earlySpend.GetRejectReason(),
            "CheckSparkSpendTransaction: failed to deserialize spend");
        params.nSpatsStartBlock = savedSpats;
        params.nSparkNamesStartBlock = savedNames;
        BOOST_CHECK_NO_THROW(ParseSparkSpend(CTransaction(regTx)));
    }
    {
        CValidationState nameState;
        BOOST_CHECK(CSparkNameManager::GetInstance()->CheckSparkNameTx(
            CTransaction(regTx), chainActive.Height() + 1, nameState));
        CValidationState spendState;
        CSparkTxInfo info;
        BOOST_CHECK(CheckSparkTransaction(
            regTx, spendState, regTx.GetHash(), false, chainActive.Height(),
            false, true, &info));
    }

    mempool.clear();
    CBlockIndex* regIndex = GenerateBlock({regTx});
    BOOST_REQUIRE(regIndex);
    const int regHeight = regIndex->nHeight;
    const auto assetType = registry.GetAssetTypeBySymbol("CAPPED");
    BOOST_REQUIRE(assetType);
    {
        const auto entry = registry.Get(*assetType);
        BOOST_REQUIRE(entry);
        BOOST_CHECK_EQUAL(entry->adminPublicAddress, admin);
        BOOST_CHECK_EQUAL(entry->maxSupply, 1000u);
        const auto& ops = regIndex->privacyData().sparkAssetOps;
        BOOST_REQUIRE_EQUAL(ops.size(), 1u);
        BOOST_CHECK(ops[0].fRegister);
        BOOST_CHECK_EQUAL(ops[0].assetType, *assetType);
    }
    BOOST_CHECK(!CheckAssetTx(dupTx, &reason));
    BOOST_CHECK_EQUAL(reason, "spats-asset-symbol-taken");

    // Mints are capped by maxSupply, counting confirmed and pending supply.
    auto address = pwalletMain->sparkWallet->getDefaultAddress();
    const auto makeMint = [&](uint64_t v) {
        spark::MintedCoinData minted;
        minted.address = address;
        minted.v = v;
        minted.memo = "";
        minted.a = Scalar(*assetType);
        minted.iota = Scalar(uint64_t(0));
        CAmount fee;
        return CMutableTransaction(pwalletMain->sparkWallet->CreateSpatsMintTransaction({minted, address}, fee));
    };
    CMutableTransaction mint1 = makeMint(600);
    CMutableTransaction mint2 = makeMint(600);
    BOOST_CHECK(CheckAssetTx(mint1));
    BOOST_CHECK(CheckAssetTx(mint2));
    BOOST_CHECK(!CheckAssetTx(makeMint(1001), &reason));
    BOOST_CHECK_EQUAL(reason, "spats-mint-exceeds-max-supply");
    {
        LOCK(cs_main);
        CCoinsViewCache view(pcoinsTip);
        CValidationState state;
        CSparkAssetPending pending;
        CSparkAssetTxEffects effects;
        BOOST_REQUIRE(CheckSparkAssetTransaction(
            CTransaction(mint1), view, state, chainActive.Height() + 1, false, true, pending, effects));
        AddSparkAssetEffects(pending, effects);
        BOOST_CHECK(!CheckSparkAssetTransaction(
            CTransaction(mint2), view, state, chainActive.Height() + 1, false, true, pending, effects));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "spats-mint-exceeds-max-supply");
    }

    mempool.clear();
    BOOST_REQUIRE(GenerateBlock({mint1}));
    BOOST_CHECK_EQUAL(registry.GetCirculatingSupply(*assetType, 0), 600u);
    BOOST_CHECK(!CheckAssetTx(mint2, &reason));
    BOOST_CHECK_EQUAL(reason, "spats-mint-exceeds-max-supply");
    const int heightAfterMint = chainActive.Height();
    BOOST_CHECK(!GenerateBlock({mint2}));
    BOOST_CHECK_EQUAL(chainActive.Height(), heightAfterMint);

    // A modify signed by the old admin is invalid once the asset is transferred.
    const std::string newAdmin = pwalletMain->sparkWallet->generateNewAddress().encode(spark::GetNetworkType());
    spark::CSparkAssetTxData modify;
    modify.setOperationType(spark::CSparkAssetTxData::opModifyName);
    modify.setSymbol("CAPPED");
    modify.setName("Renamed");
    modify.setAdminPublicAddress(admin);
    CMutableTransaction modifyTx = CreateAssetTx(modify);
    {
        const auto parsed = spark::GetSparkAssetTxData(CTransaction(modifyTx));
        BOOST_REQUIRE(parsed);
        BOOST_CHECK(!parsed->getOwnershipProof().empty());
        CMutableTransaction unsignedModify = modifyTx;
        CDataStream oldPayload(SER_NETWORK, PROTOCOL_VERSION);
        oldPayload << *parsed;
        BOOST_REQUIRE(unsignedModify.vExtraPayload.size() >= oldPayload.size());
        unsignedModify.vExtraPayload.resize(unsignedModify.vExtraPayload.size() - oldPayload.size());
        auto stripped = *parsed;
        stripped.setOwnershipProof(std::vector<unsigned char>{});
        CDataStream newPayload(SER_NETWORK, PROTOCOL_VERSION);
        newPayload << stripped;
        unsignedModify.vExtraPayload.insert(
            unsignedModify.vExtraPayload.end(), newPayload.begin(), newPayload.end());
        BOOST_CHECK(!CheckAssetTx(unsignedModify, &reason));
        BOOST_CHECK_EQUAL(reason, "spats-asset-ownership-invalid");
    }
    BOOST_CHECK(CheckAssetTx(modifyTx));
    {
        const CScript payee = GetScriptForDestination(
            CBitcoinAddress(consensus.stage3CommunityFundAddress).Get());
        const CAmount regFee =
            static_cast<CAmount>(consensus.nSpatsRegFee[modify.getSymbol().size()]) * COIN;
        for (const CTxOut& out : modifyTx.vout) {
            BOOST_CHECK(!(out.scriptPubKey == payee && out.nValue >= regFee));
        }
    }

    spark::CSparkAssetTxData transfer;
    transfer.setOperationType(spark::CSparkAssetTxData::opTransfer);
    transfer.setSymbol("CAPPED");
    transfer.setAdminPublicAddress(admin);
    transfer.setTransferAddress(newAdmin);
    CAmount missingProofFee;
    BOOST_CHECK_THROW(
        pwalletMain->CreateOrModifyAsset(transfer, missingProofFee),
        std::runtime_error);
    const std::string receive = pwalletMain->sparkWallet->CreateSpatsAssetReceiveData("CAPPED", newAdmin);
    std::string receiveAddress;
    std::vector<unsigned char> receiveProof;
    BOOST_REQUIRE(spark::ParseSpatsAssetReceiveData(receive, receiveAddress, receiveProof));
    BOOST_CHECK_EQUAL(receiveAddress, newAdmin);
    BOOST_REQUIRE(spark::VerifySpatsAssetReceiverProof(
        *assetType, admin, receiveAddress, receiveProof));
    transfer.setTransferAddress(receiveAddress);
    transfer.setReceiverProof(std::move(receiveProof));
    CMutableTransaction transferTx = CreateAssetTx(transfer);
    BOOST_CHECK(CheckAssetTx(transferTx));

    {
        spark::SpendKey foreignSpend(spark::Params::get_default());
        spark::IncomingViewKey foreignView{spark::FullViewKey(foreignSpend)};
        spark::Address foreignAddress(foreignView, 1);
        const std::string foreignDest = foreignAddress.encode(spark::GetNetworkType());
        spark::CSparkAssetTxData foreignTransfer;
        foreignTransfer.setOperationType(spark::CSparkAssetTxData::opTransfer);
        foreignTransfer.setSymbol("CAPPED");
        foreignTransfer.setAdminPublicAddress(admin);
        foreignTransfer.setTransferAddress(foreignDest);
        CAmount foreignFee;
        BOOST_CHECK_THROW(
            pwalletMain->CreateOrModifyAsset(foreignTransfer, foreignFee),
            std::runtime_error);

        spark::OwnershipProof receiverProof;
        foreignAddress.prove_own(
            spark::GetSpatsAssetTransferReceiverM(*assetType, admin, foreignDest),
            foreignSpend,
            foreignView,
            receiverProof);
        foreignTransfer.setReceiverProof(receiverProof);
        BOOST_CHECK(CheckAssetTx(CreateAssetTx(foreignTransfer)));
    }

    mempool.clear();
    BOOST_REQUIRE(GenerateBlock({transferTx}));
    BOOST_CHECK_EQUAL(registry.Get(*assetType)->adminPublicAddress, newAdmin);
    BOOST_CHECK(!CheckAssetTx(modifyTx, &reason));
    BOOST_CHECK_EQUAL(reason, "spats-asset-not-admin");

    // Disconnecting the transfer restores the previous admin.
    BOOST_REQUIRE(DisconnectBlocks(1));
    BOOST_CHECK_EQUAL(registry.Get(*assetType)->adminPublicAddress, admin);
    BOOST_CHECK(CheckAssetTx(modifyTx));

    // The registry rebuilt from the block index matches the connected one.
    sparkState->Reset();
    BOOST_REQUIRE(BuildSparkStateFromIndex(&chainActive));
    {
        const auto entry = registry.Get(*assetType);
        BOOST_REQUIRE(entry);
        BOOST_CHECK_EQUAL(entry->adminPublicAddress, admin);
        BOOST_CHECK_EQUAL(entry->maxSupply, 1000u);
        BOOST_CHECK_EQUAL(registry.GetAssetTypeBySymbol("CAPPED").value_or(0), *assetType);
        BOOST_CHECK_EQUAL(registry.GetCirculatingSupply(*assetType, 0), 600u);
    }

    // Disconnecting the mint and the registration empties the registry.
    BOOST_REQUIRE(DisconnectBlocks(chainActive.Height() - regHeight + 1));
    BOOST_CHECK(!registry.GetAssetTypeBySymbol("CAPPED"));
    BOOST_CHECK(!registry.Get(*assetType));
    BOOST_CHECK_EQUAL(registry.GetCirculatingSupply(*assetType, 0), 0u);
    BOOST_CHECK(CheckAssetTx(regTx));

    mempool.clear();
    sparkState->Reset();
}

BOOST_AUTO_TEST_CASE(spark_coin_type_policy_and_consensus_activation)
{
    RestoreSparkActivationHeights restoreActivationHeights;

    const auto makeTransaction = [](opcodetype opcode, char coinType) {
        const auto* params = Params::get_default();
        const SpendKey spendKey(params);
        const FullViewKey fullViewKey(spendKey);
        const IncomingViewKey incomingViewKey(fullViewKey);
        const Address address(incomingViewKey, 12345);
        Scalar k;
        k.randomize();
        const uint64_t value = 1;
        const Coin coin(
            params,
            coinType,
            k,
            address,
            value,
            "coin-type-test",
            random_char_vector(),
            Scalar(uint64_t(0)),
            Scalar(uint64_t(0)));
        CDataStream serialized(SER_NETWORK, PROTOCOL_VERSION);
        serialized << coin;

        CScript outputScript;
        outputScript << opcode;
        outputScript.insert(
            outputScript.end(), serialized.begin(), serialized.end());

        CMutableTransaction tx;
        tx.vin.emplace_back(COutPoint(uint256S("0x1"), 0));
        tx.vout.emplace_back(0, outputScript);
        return tx;
    };

    const CMutableTransaction mismatchedMint =
        makeTransaction(OP_SPARKMINT, COIN_TYPE_SPEND);
    const CMutableTransaction mismatchedSMint =
        makeTransaction(OP_SPARKSMINT, COIN_TYPE_MINT);
    const CMutableTransaction mismatchedMintV2 =
        makeTransaction(OP_SPARKMINT, COIN_TYPE_SPEND_V2);
    const CMutableTransaction mismatchedSMintV2 =
        makeTransaction(OP_SPARKSMINT, COIN_TYPE_MINT_V2);
    const CMutableTransaction consistentSMintV2 =
        makeTransaction(OP_SPARKSMINT, COIN_TYPE_SPEND_V2);
    const CMutableTransaction consistentMintV2 =
        makeTransaction(OP_SPARKMINT, COIN_TYPE_MINT_V2);

    // Relay policy rejects both mismatches immediately, before Spark coin
    // deserialization, without assigning peer misbehavior points.
    CValidationState mintPolicyState;
    bool mintMissingInputs = true;
    {
        LOCK(cs_main);
        BOOST_CHECK(!AcceptToMemoryPool(
            mempool,
            mintPolicyState,
            MakeTransactionRef(mismatchedMint),
            false,
            &mintMissingInputs));
    }
    int mintPolicyDoS = -1;
    BOOST_REQUIRE(mintPolicyState.IsInvalid(mintPolicyDoS));
    BOOST_CHECK_EQUAL(mintPolicyDoS, 0);
    BOOST_CHECK_EQUAL(mintPolicyState.GetRejectCode(), REJECT_NONSTANDARD);
    BOOST_CHECK_EQUAL(mintPolicyState.GetRejectReason(), "bad-spark-coin-type");
    BOOST_CHECK(!mintMissingInputs);

    CValidationState smintPolicyState;
    bool smintMissingInputs = true;
    {
        LOCK(cs_main);
        BOOST_CHECK(!AcceptToMemoryPool(
            mempool,
            smintPolicyState,
            MakeTransactionRef(mismatchedSMint),
            false,
            &smintMissingInputs));
    }
    int smintPolicyDoS = -1;
    BOOST_REQUIRE(smintPolicyState.IsInvalid(smintPolicyDoS));
    BOOST_CHECK_EQUAL(smintPolicyDoS, 0);
    BOOST_CHECK_EQUAL(smintPolicyState.GetRejectCode(), REJECT_NONSTANDARD);
    BOOST_CHECK_EQUAL(smintPolicyState.GetRejectReason(), "bad-spark-coin-type");
    BOOST_CHECK(!smintMissingInputs);

    auto checkTypePolicyReject = [](const CMutableTransaction& tx) {
        CValidationState state;
        bool missingInputs = true;
        {
            LOCK(cs_main);
            BOOST_CHECK(!AcceptToMemoryPool(
                mempool,
                state,
                MakeTransactionRef(tx),
                false,
                &missingInputs));
        }
        int dos = -1;
        BOOST_REQUIRE(state.IsInvalid(dos));
        BOOST_CHECK_EQUAL(dos, 0);
        BOOST_CHECK_EQUAL(state.GetRejectCode(), REJECT_NONSTANDARD);
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-spark-coin-type");
        BOOST_CHECK(!missingInputs);
    };
    checkTypePolicyReject(mismatchedMintV2);
    checkTypePolicyReject(mismatchedSMintV2);
    // The regtest tip is still before Spats, so type 2 and 3 are the baseline
    // mismatch here too.
    checkTypePolicyReject(consistentSMintV2);
    checkTypePolicyReject(consistentMintV2);

    const int activationHeight = chainActive.Height() + 1;
    UpdateRegtestSparkActivationHeights(&activationHeight, &activationHeight);

    // INT_MAX is reserved for non-consensus callers. Keep that contract
    // distinct from the height-gated block rule even when the tip is active.
    const int tipHeight = chainActive.Height();
    UpdateRegtestSparkActivationHeights(&tipHeight, &tipHeight);
    CValidationState sentinelHeightState;
    BOOST_CHECK(CheckTransaction(
        CTransaction(mismatchedSMint),
        sentinelHeightState,
        true,
        mismatchedSMint.GetHash(),
        false,
        INT_MAX));
    UpdateRegtestSparkActivationHeights(&activationHeight, &activationHeight);

    struct BlockCheckResult : public CValidationInterface {
        BlockCheckResult()
        {
            RegisterValidationInterface(this);
        }

        ~BlockCheckResult()
        {
            UnregisterValidationInterface(this);
        }

        int calls = 0;
        int dos = -1;
        std::string reason;

    protected:
        void BlockChecked(const CBlock&, const CValidationState& state) override
        {
            ++calls;
            state.IsInvalid(dos);
            reason = state.GetRejectReason();
        }
    };

    const auto mineRegtestBlock = [this](CBlock& block) {
        block.nNonce = 0;
        block.cachedPoWHash.SetNull();
        block.fChecked = false;
        while (!CheckProofOfWork(block.GetHash(), block.nBits, consensus)) {
            ++block.nNonce;
        }
    };

    CScript truncatedMintScript;
    truncatedMintScript << OP_SPARKMINT;
    truncatedMintScript.push_back(
        static_cast<unsigned char>(COIN_TYPE_SPEND));
    CMutableTransaction truncatedMint;
    truncatedMint.vin.emplace_back(COutPoint(uint256S("0x3"), 0));
    truncatedMint.vout.emplace_back(0, truncatedMintScript);

    // Reject an uncontextualized block header before its transactions can
    // enter legacy Spark parsing with a fabricated height of zero.
    CBlock unknownParentBlock = CreateBlock({truncatedMint}, script);
    unknownParentBlock.hashPrevBlock = uint256S(
        "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef");
    mineRegtestBlock(unknownParentBlock);
    {
        LOCK(cs_main);
        BOOST_REQUIRE_EQUAL(
            mapBlockIndex.count(unknownParentBlock.hashPrevBlock), 0U);
    }
    {
        bool unknownParentNewBlock = false;
        BlockCheckResult unknownParentResult;
        BOOST_CHECK(!ProcessNewBlock(
            ::Params(),
            std::make_shared<const CBlock>(unknownParentBlock),
            false,
            &unknownParentNewBlock));
        BOOST_CHECK(!unknownParentNewBlock);
        BOOST_CHECK_EQUAL(unknownParentResult.calls, 1);
        BOOST_CHECK_EQUAL(unknownParentResult.dos, 10);
        BOOST_CHECK_EQUAL(unknownParentResult.reason, "bad-prevblk");
    }

    // Contextual header checks must also precede body validation when the
    // parent is known. The alternative target is valid in isolation but is
    // not the target required for this child.
    CBlock wrongDifficultyBlock = CreateBlock({truncatedMint}, script);
    wrongDifficultyBlock.nBits = 0x2070ffff;
    mineRegtestBlock(wrongDifficultyBlock);
    {
        bool wrongDifficultyNewBlock = false;
        BlockCheckResult wrongDifficultyResult;
        BOOST_CHECK(!ProcessNewBlock(
            ::Params(),
            std::make_shared<const CBlock>(wrongDifficultyBlock),
            false,
            &wrongDifficultyNewBlock));
        BOOST_CHECK(!wrongDifficultyNewBlock);
        BOOST_CHECK_EQUAL(wrongDifficultyResult.calls, 1);
        BOOST_CHECK_EQUAL(wrongDifficultyResult.dos, 100);
        BOOST_CHECK_EQUAL(wrongDifficultyResult.reason, "bad-diffbits");
    }

    // Once the header is contextualized at the activation height, the body
    // still receives the raw coin-type check and the index records the failure.
    CBlock activeMismatchBlock = CreateBlock({truncatedMint}, script);
    {
        bool activeMismatchNewBlock = false;
        BlockCheckResult activeMismatchResult;
        BOOST_CHECK(!ProcessNewBlock(
            ::Params(),
            std::make_shared<const CBlock>(activeMismatchBlock),
            false,
            &activeMismatchNewBlock));
        BOOST_CHECK(!activeMismatchNewBlock);
        BOOST_CHECK_EQUAL(activeMismatchResult.calls, 1);
        BOOST_CHECK_EQUAL(activeMismatchResult.dos, 100);
        BOOST_CHECK_EQUAL(
            activeMismatchResult.reason, "bad-spark-coin-type");

        LOCK(cs_main);
        const auto activeMismatchIndex =
            mapBlockIndex.find(activeMismatchBlock.GetHash());
        BOOST_REQUIRE(activeMismatchIndex != mapBlockIndex.end());
        BOOST_CHECK(
            activeMismatchIndex->second->nStatus & BLOCK_FAILED_VALID);
    }

    // A context-valid historical fork with no more work is ignored before
    // its preactivation body is checked. This preserves historical consensus
    // behavior without exposing the legacy parser to unsolicited stale data.
    CBlock staleBlock = CreateBlock({truncatedMint}, script);
    {
        LOCK(cs_main);
        staleBlock.hashPrevBlock =
            chainActive[chainActive.Height() - 1]->GetBlockHash();
    }
    mineRegtestBlock(staleBlock);
    {
        bool staleNewBlock = true;
        BlockCheckResult staleResult;
        BOOST_CHECK(ProcessNewBlock(
            ::Params(),
            std::make_shared<const CBlock>(staleBlock),
            false,
            &staleNewBlock));
        BOOST_CHECK(!staleNewBlock);
        BOOST_CHECK_EQUAL(staleResult.calls, 0);

        LOCK(cs_main);
        const auto staleIndex = mapBlockIndex.find(staleBlock.GetHash());
        BOOST_REQUIRE(staleIndex != mapBlockIndex.end());
        BOOST_CHECK_EQUAL(
            staleIndex->second->nStatus & BLOCK_HAVE_DATA, 0U);
        BOOST_CHECK_EQUAL(
            staleIndex->second->nStatus & BLOCK_FAILED_MASK, 0U);
    }

    // A mismatched SMint output in an otherwise ordinary transaction is safe
    // to use for the preactivation boundary because legacy validation does not
    // deserialize it as a Spark transaction.
    CValidationState historicalState;
    BOOST_REQUIRE(CheckTransaction(
        CTransaction(mismatchedSMint),
        historicalState,
        true,
        mismatchedSMint.GetHash(),
        false,
        activationHeight - 1));

    CValidationState activeState;
    BOOST_CHECK(!CheckTransaction(
        CTransaction(mismatchedSMint),
        activeState,
        true,
        mismatchedSMint.GetHash(),
        false,
        activationHeight));
    int activeDoS = -1;
    BOOST_REQUIRE(activeState.IsInvalid(activeDoS));
    BOOST_CHECK_EQUAL(activeDoS, 100);
    BOOST_CHECK_EQUAL(activeState.GetRejectCode(), REJECT_INVALID);
    BOOST_CHECK_EQUAL(activeState.GetRejectReason(), "bad-spark-coin-type");

    CValidationState postActivationState;
    BOOST_CHECK(!CheckTransaction(
        CTransaction(mismatchedSMint),
        postActivationState,
        true,
        mismatchedSMint.GetHash(),
        false,
        activationHeight + 1));
    BOOST_CHECK_EQUAL(postActivationState.GetRejectReason(), "bad-spark-coin-type");

    // The mint mismatch is tested only after activation. Running it through
    // legacy validation would deliberately execute the bug this change gates.
    CValidationState mintActiveState;
    BOOST_CHECK(!CheckTransaction(
        CTransaction(mismatchedMint),
        mintActiveState,
        true,
        mismatchedMint.GetHash(),
        false,
        activationHeight));
    BOOST_CHECK_EQUAL(mintActiveState.GetRejectReason(), "bad-spark-coin-type");

    CValidationState verifyDbState;
    BOOST_CHECK(!CheckTransaction(
        CTransaction(mismatchedSMint),
        verifyDbState,
        true,
        mismatchedSMint.GetHash(),
        true,
        activationHeight));
    BOOST_CHECK_EQUAL(verifyDbState.GetRejectReason(), "bad-spark-coin-type");

    const CMutableTransaction consistentSMint =
        makeTransaction(OP_SPARKSMINT, COIN_TYPE_SPEND);
    CValidationState consistentState;
    BOOST_CHECK(CheckTransaction(
        CTransaction(consistentSMint),
        consistentState,
        true,
        consistentSMint.GetHash(),
        false,
        activationHeight));

    CValidationState consistentSMintV2State;
    BOOST_CHECK(!CheckTransaction(
        CTransaction(consistentSMintV2),
        consistentSMintV2State,
        true,
        consistentSMintV2.GetHash(),
        false,
        activationHeight));
    BOOST_CHECK_EQUAL(consistentSMintV2State.GetRejectReason(), "bad-spark-coin-type");

    const int spatsHeight = ::Params().GetConsensus().nSpatsStartBlock;
    BOOST_REQUIRE(spatsHeight > activationHeight);
    CValidationState spatsSMintV2State;
    BOOST_CHECK(CheckTransaction(
        CTransaction(consistentSMintV2),
        spatsSMintV2State,
        true,
        consistentSMintV2.GetHash(),
        false,
        spatsHeight));

    // Before Spats this type byte is rejected. From Spats it is allowed, and
    // this output then fails parsing because it has no value proof.
    CValidationState consistentMintV2State;
    BOOST_CHECK(!CheckTransaction(
        CTransaction(consistentMintV2),
        consistentMintV2State,
        true,
        consistentMintV2.GetHash(),
        false,
        activationHeight));
    BOOST_CHECK_EQUAL(consistentMintV2State.GetRejectReason(), "bad-spark-coin-type");

    CValidationState spatsMintV2State;
    BOOST_CHECK(!CheckTransaction(
        CTransaction(consistentMintV2),
        spatsMintV2State,
        true,
        consistentMintV2.GetHash(),
        false,
        spatsHeight));
    BOOST_CHECK_NE(spatsMintV2State.GetRejectReason(), "bad-spark-coin-type");

    CValidationState mismatchedSMintV2State;
    BOOST_CHECK(!CheckTransaction(
        CTransaction(mismatchedSMintV2),
        mismatchedSMintV2State,
        true,
        mismatchedSMintV2.GetHash(),
        false,
        activationHeight));
    BOOST_CHECK_EQUAL(mismatchedSMintV2State.GetRejectReason(), "bad-spark-coin-type");

    CValidationState mismatchedMintV2State;
    BOOST_CHECK(!CheckTransaction(
        CTransaction(mismatchedMintV2),
        mismatchedMintV2State,
        true,
        mismatchedMintV2.GetHash(),
        false,
        activationHeight));
    BOOST_CHECK_EQUAL(mismatchedMintV2State.GetRejectReason(), "bad-spark-coin-type");

    const auto* params = Params::get_default();
    const SpendKey spendKey(params);
    const FullViewKey fullViewKey(spendKey);
    const IncomingViewKey incomingViewKey(fullViewKey);
    MintedCoinData validCoin;
    validCoin.address = Address(incomingViewKey, 54321);
    validCoin.v = 1;
    validCoin.memo = "valid-coin-type";
    MintTransaction validMint(
        params, {validCoin}, random_char_vector(), true, COIN_TYPE_MINT);
    const std::vector<CDataStream> serializedMints =
        validMint.getMintedCoinsSerialized();
    BOOST_REQUIRE_EQUAL(serializedMints.size(), 1U);
    CScript validMintScript;
    validMintScript << OP_SPARKMINT;
    validMintScript.insert(
        validMintScript.end(),
        serializedMints.front().begin(),
        serializedMints.front().end());
    CMutableTransaction validMintTransaction;
    validMintTransaction.vin.emplace_back(
        COutPoint(uint256S("0x2"), 0));
    validMintTransaction.vout.emplace_back(1, validMintScript);

    CValidationState validMintState;
    BOOST_CHECK(CheckTransaction(
        CTransaction(validMintTransaction),
        validMintState,
        true,
        validMintTransaction.GetHash(),
        false,
        activationHeight));

    const CBlock validMintBlock =
        CreateBlock({validMintTransaction}, script);
    CValidationState validMintBlockState;
    BOOST_CHECK(CheckBlock(
        validMintBlock,
        validMintBlockState,
        consensus,
        false,
        true,
        activationHeight,
        false));

    MintTransaction validMintV2(
        params, {validCoin}, random_char_vector(), true, COIN_TYPE_MINT_V2);
    const std::vector<CDataStream> serializedMintsV2 =
        validMintV2.getMintedCoinsSerialized();
    BOOST_REQUIRE_EQUAL(serializedMintsV2.size(), 1U);
    CScript validMintV2Script;
    validMintV2Script << OP_SPARKMINT;
    validMintV2Script.insert(
        validMintV2Script.end(),
        serializedMintsV2.front().begin(),
        serializedMintsV2.front().end());
    CMutableTransaction validMintV2Transaction;
    validMintV2Transaction.vin.emplace_back(
        COutPoint(uint256S("0x4"), 0));
    validMintV2Transaction.vout.emplace_back(1, validMintV2Script);

    CValidationState preSpatsMintV2State;
    BOOST_CHECK(!CheckTransaction(
        CTransaction(validMintV2Transaction),
        preSpatsMintV2State,
        true,
        validMintV2Transaction.GetHash(),
        false,
        activationHeight));
    BOOST_CHECK_EQUAL(preSpatsMintV2State.GetRejectReason(), "bad-spark-coin-type");

    CValidationState spatsValidMintV2State;
    BOOST_CHECK(CheckTransaction(
        CTransaction(validMintV2Transaction),
        spatsValidMintV2State,
        true,
        validMintV2Transaction.GetHash(),
        false,
        spatsHeight));

    const CBlock validMintV2Block =
        CreateBlock({validMintV2Transaction}, script);
    CValidationState preSpatsMintV2BlockState;
    BOOST_CHECK(!CheckBlock(
        validMintV2Block,
        preSpatsMintV2BlockState,
        consensus,
        false,
        true,
        activationHeight,
        false));
    BOOST_CHECK_EQUAL(preSpatsMintV2BlockState.GetRejectReason(), "bad-spark-coin-type");

    CValidationState spatsMintV2BlockState;
    BOOST_CHECK(CheckBlock(
        validMintV2Block,
        spatsMintV2BlockState,
        consensus,
        false,
        true,
        spatsHeight,
        false));

    const CBlock boundaryBlock = CreateBlock({mismatchedSMint}, script);
    CValidationState historicalBlockState;
    BOOST_REQUIRE(CheckBlock(
        boundaryBlock,
        historicalBlockState,
        consensus,
        false,
        true,
        activationHeight - 1,
        false));

    CValidationState activeBlockState;
    BOOST_CHECK(!CheckBlock(
        boundaryBlock,
        activeBlockState,
        consensus,
        false,
        true,
        activationHeight,
        false));
    int activeBlockDoS = -1;
    BOOST_REQUIRE(activeBlockState.IsInvalid(activeBlockDoS));
    BOOST_CHECK_EQUAL(activeBlockDoS, 100);
    BOOST_CHECK_EQUAL(activeBlockState.GetRejectReason(), "bad-spark-coin-type");

    mempool.clear();
    sparkState->Reset();
}

BOOST_AUTO_TEST_CASE(spark_duplicate_mint_policy_and_block_activation)
{
    RestoreSparkActivationHeights restoreActivationHeights;

    GenerateBlocks(500);

    std::vector<CMutableTransaction> mintTransactions;
    GenerateMints({5 * COIN, 5 * COIN}, mintTransactions);
    BOOST_REQUIRE_EQUAL(mintTransactions.size(), 2U);

    const auto firstMintOutput = std::find_if(
        mintTransactions[0].vout.cbegin(),
        mintTransactions[0].vout.cend(),
        [](const CTxOut& output) { return output.scriptPubKey.IsSparkMint(); });
    auto duplicateMintOutput = std::find_if(
        mintTransactions[1].vout.begin(),
        mintTransactions[1].vout.end(),
        [](const CTxOut& output) { return output.scriptPubKey.IsSparkMint(); });
    BOOST_REQUIRE(firstMintOutput != mintTransactions[0].vout.cend());
    BOOST_REQUIRE(duplicateMintOutput != mintTransactions[1].vout.end());
    *duplicateMintOutput = *firstMintOutput;

    // Re-sign the independently funded transaction after replacing its output.
    for (size_t input = 0; input < mintTransactions[1].vin.size(); ++input) {
        CTransactionRef previousTransaction;
        uint256 previousBlock;
        BOOST_REQUIRE(GetTransaction(
            mintTransactions[1].vin[input].prevout.hash,
            previousTransaction,
            ::Params().GetConsensus(),
            previousBlock,
            true));
        LOCK(pwalletMain->cs_wallet);
        BOOST_REQUIRE(SignSignature(
            *pwalletMain,
            *previousTransaction,
            mintTransactions[1],
            input,
            SIGHASH_ALL));
    }

    txpools.clear();

    const CTransactionRef mintTx = MakeTransactionRef(mintTransactions.front());
    const CTransactionRef crossTransactionDuplicate =
        MakeTransactionRef(mintTransactions.back());
    const std::vector<spark::Coin> mintCoins = GetSparkMintCoins(*mintTx);
    const std::vector<spark::Coin> duplicateMintCoins =
        GetSparkMintCoins(*crossTransactionDuplicate);
    BOOST_REQUIRE_EQUAL(mintCoins.size(), 1U);
    BOOST_REQUIRE_EQUAL(duplicateMintCoins.size(), 1U);
    BOOST_REQUIRE(mintTx->GetHash() != crossTransactionDuplicate->GetHash());
    BOOST_REQUIRE(
        mintCoins.front().getHash() == duplicateMintCoins.front().getHash());

    {
        LOCK(cs_main);
        CValidationState state;
        bool missingInputs = true;
        BOOST_REQUIRE(AcceptToMemoryPool(
            mempool, state, mintTx, false, &missingInputs));
        BOOST_CHECK(!missingInputs);
    }
    BOOST_CHECK_EQUAL(mempool.size(), 1U);
    {
        LOCK(mempool.cs);
        BOOST_CHECK(
            mempool.sparkState.GetMempoolConflictingMintTxHash(mintCoins.front()) ==
            mintTx->GetHash());
    }

    {
        LOCK(cs_main);
        CValidationState state;
        bool missingInputs = true;
        BOOST_CHECK(!AcceptToMemoryPool(
            mempool,
            state,
            crossTransactionDuplicate,
            false,
            &missingInputs));
        int dos = -1;
        BOOST_REQUIRE(state.IsInvalid(dos));
        BOOST_CHECK_EQUAL(dos, 0);
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "txn-mempool-conflict");
        BOOST_CHECK(!missingInputs);
    }

    {
        LOCK(cs_main);
        mempool.removeRecursive(*mintTx);
    }
    {
        LOCK(mempool.cs);
        BOOST_CHECK(!mempool.sparkState.HasMint(mintCoins.front()));
        BOOST_CHECK(
            mempool.sparkState.GetMempoolConflictingMintTxHash(mintCoins.front()).IsNull());
    }

    CMutableTransaction withinTransactionDuplicate(*mintTx);
    const auto mintOutput = std::find_if(
        withinTransactionDuplicate.vout.begin(),
        withinTransactionDuplicate.vout.end(),
        [](const CTxOut& output) { return output.scriptPubKey.IsSparkMint(); });
    BOOST_REQUIRE(mintOutput != withinTransactionDuplicate.vout.end());
    const CTxOut duplicateOutput = *mintOutput;
    withinTransactionDuplicate.vout.push_back(duplicateOutput);
    {
        LOCK(cs_main);
        CValidationState state;
        bool missingInputs = true;
        BOOST_CHECK(!AcceptToMemoryPool(
            mempool,
            state,
            MakeTransactionRef(withinTransactionDuplicate),
            false,
            &missingInputs));
        int dos = -1;
        BOOST_REQUIRE(state.IsInvalid(dos));
        BOOST_CHECK_EQUAL(dos, 0);
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "txn-mempool-conflict");
        BOOST_CHECK(!missingInputs);
    }

    // Removing the owner must release the mint identity for future admission.
    {
        LOCK(cs_main);
        CValidationState state;
        bool missingInputs = true;
        BOOST_REQUIRE(AcceptToMemoryPool(
            mempool, state, mintTx, false, &missingInputs));
        BOOST_CHECK(!missingInputs);
    }

    txpools.clear();

    // Exercise the full block path with valid transactions on both sides of
    // the activation boundary.
    const int candidateHeight = chainActive.Height() + 1;
    const CBlock duplicateBlock = CreateBlock(mintTransactions, script);
    UpdateRegtestSparkChaumV2Height(candidateHeight + 1);
    {
        LOCK(cs_main);
        CValidationState preActivationState;
        BOOST_REQUIRE(TestBlockValidity(
            preActivationState,
            ::Params(),
            duplicateBlock,
            chainActive.Tip()));
    }

    UpdateRegtestSparkChaumV2Height(candidateHeight);
    {
        LOCK(cs_main);
        CValidationState activationState;
        BOOST_CHECK(!TestBlockValidity(
            activationState,
            ::Params(),
            duplicateBlock,
            chainActive.Tip()));
        int dos = -1;
        BOOST_REQUIRE(activationState.IsInvalid(dos));
        BOOST_CHECK_EQUAL(dos, 100);
        BOOST_CHECK_EQUAL(
            activationState.GetRejectReason(),
            "bad-txns-spark-mint-duplicate");
    }

    txpools.clear();
    sparkState->Reset();
}

BOOST_AUTO_TEST_CASE(spark_single_input_mempool_policy)
{
    GenerateBlocks(200);

    std::vector<CMutableTransaction> mintTransactions;
    const auto createdMints =
        GenerateMints({5 * COIN, 5 * COIN, 10 * COIN}, mintTransactions);
    mempool.clear();
    GenerateBlock(mintTransactions);
    GenerateBlocks(10);

    std::vector<CSparkMintMeta> selectedMints;
    for (const auto& mint : createdMints) {
        if (mint.v == 5 * COIN) {
            selectedMints.push_back(
                pwalletMain->sparkWallet->getMintMeta(mint.k));
        }
    }
    BOOST_REQUIRE_EQUAL(selectedMints.size(), 2U);
    const CTransaction multiInputSpend(
        GenerateCustomSparkSpend(selectedMints, 9 * COIN));
    const SpendTransaction parsed = ParseSparkSpend(multiInputSpend);
    BOOST_REQUIRE_EQUAL(parsed.getUsedLTags().size(), 2U);
    mempool.clear();

    // Until consensus activation, historical/block validation retains the
    // deployed verifier so existing blocks remain reindexable.
    CValidationState blockState;
    CSparkTxInfo blockInfo;
    BOOST_REQUIRE(CheckSparkTransaction(
        multiInputSpend,
        blockState,
        multiInputSpend.GetHash(),
        false,
        chainActive.Height(),
        false,
        true,
        &blockInfo));

    GenerateBlocks(185);

    // Upgraded nodes stop relaying multi-input spends immediately,
    // without assigning peer misbehavior points.
    CValidationState mempoolState;
    BOOST_CHECK(!CheckSparkTransaction(
        multiInputSpend,
        mempoolState,
        multiInputSpend.GetHash(),
        false,
        INT_MAX,
        false,
        true,
        nullptr));
    int mempoolDoS = -1;
    BOOST_REQUIRE(mempoolState.IsInvalid(mempoolDoS));
    BOOST_CHECK_EQUAL(mempoolDoS, 0);

    mempool.clear();
    sparkState->Reset();
}

BOOST_AUTO_TEST_CASE(spark_single_input_consensus_activation)
{
    RestoreSparkActivationHeights resetActivationHeights;

    GenerateBlocks(500);

    std::vector<CMutableTransaction> mintTransactions;
    const auto createdMints =
        GenerateMints({5 * COIN, 5 * COIN, 10 * COIN}, mintTransactions);
    mempool.clear();
    GenerateBlock(mintTransactions);
    GenerateBlocks(10);

    std::vector<CSparkMintMeta> selectedMints;
    for (const auto& mint : createdMints) {
        if (mint.v == 5 * COIN) {
            selectedMints.push_back(
                pwalletMain->sparkWallet->getMintMeta(mint.k));
        }
    }
    BOOST_REQUIRE_EQUAL(selectedMints.size(), 2U);
    const CTransaction multiInputSpend(
        GenerateCustomSparkSpend(selectedMints, 9 * COIN));
    const SpendTransaction parsed = ParseSparkSpend(multiInputSpend);
    BOOST_REQUIRE_EQUAL(parsed.getUsedLTags().size(), 2U);
    mempool.clear();

    const int activationHeight = chainActive.Height() + 1;
    UpdateRegtestSparkSingleInputHeight(activationHeight);

    const CTransaction singleInputSpend(
        GenerateSparkSpend({4 * COIN}, {}, nullptr));
    BOOST_REQUIRE_EQUAL(
        ParseSparkSpend(singleInputSpend).getUsedLTags().size(), 1U);
    mempool.clear();

    CValidationState historicalState;
    CSparkTxInfo historicalInfo;
    BOOST_REQUIRE(CheckSparkTransaction(
        multiInputSpend,
        historicalState,
        multiInputSpend.GetHash(),
        false,
        activationHeight - 1,
        false,
        true,
        &historicalInfo));

    CValidationState activeState;
    CSparkTxInfo activeInfo;
    BOOST_CHECK(!CheckSparkTransaction(
        multiInputSpend,
        activeState,
        multiInputSpend.GetHash(),
        false,
        activationHeight,
        false,
        true,
        &activeInfo));
    int activeDoS = 0;
    BOOST_REQUIRE(activeState.IsInvalid(activeDoS));
    BOOST_CHECK_EQUAL(activeDoS, 100);

    // Consensus keeps the single-input rule effective if an in-memory test
    // configuration bypasses the startup ordering check.
    Consensus::Params& mutableConsensus =
        const_cast<Consensus::Params&>(::Params().GetConsensus());
    const int originalV2Height = mutableConsensus.nSparkChaumV2StartBlock;
    mutableConsensus.nSparkSingleInputStartBlock = activationHeight + 1;
    mutableConsensus.nSparkChaumV2StartBlock = activationHeight;
    CValidationState defensiveState;
    CSparkTxInfo defensiveInfo;
    BOOST_CHECK(!CheckSparkTransaction(
        multiInputSpend,
        defensiveState,
        multiInputSpend.GetHash(),
        false,
        activationHeight,
        false,
        true,
        &defensiveInfo));
    BOOST_REQUIRE(defensiveState.IsInvalid(activeDoS));
    BOOST_CHECK_EQUAL(activeDoS, 100);
    mutableConsensus.nSparkSingleInputStartBlock = activationHeight;
    mutableConsensus.nSparkChaumV2StartBlock = originalV2Height;

    CValidationState historicalSingleState;
    CSparkTxInfo historicalSingleInfo;
    BOOST_REQUIRE(CheckSparkTransaction(
        singleInputSpend,
        historicalSingleState,
        singleInputSpend.GetHash(),
        false,
        activationHeight - 1,
        false,
        true,
        &historicalSingleInfo));

    CValidationState activeSingleState;
    CSparkTxInfo activeSingleInfo;
    BOOST_CHECK(CheckSparkTransaction(
        singleInputSpend,
        activeSingleState,
        singleInputSpend.GetHash(),
        false,
        activationHeight,
        false,
        true,
        &activeSingleInfo));

    mempool.clear();
    sparkState->Reset();
}

BOOST_AUTO_TEST_CASE(spark_single_input_wallet_requires_one_coin_immediately)
{
    GenerateBlocks(500);

    std::vector<CMutableTransaction> mintTransactions;
    GenerateMints({5 * COIN, 5 * COIN}, mintTransactions);
    mempool.clear();
    GenerateBlock(mintTransactions);
    GenerateBlocks(10);

    const auto hasSingleCoinMessage = [](const InsufficientFunds& error) {
        return std::string(error.what()).find(
            "No single available Spark coin can fund this transaction") !=
            std::string::npos;
    };
    try {
        GenerateSparkSpend({9 * COIN}, {}, nullptr);
        BOOST_FAIL("Expected InsufficientFunds for multi-coin V1 spend");
    } catch (const InsufficientFunds& error) {
        BOOST_CHECK(hasSingleCoinMessage(error));
    }

    const CTransaction singleInputSpend(
        GenerateSparkSpend({4 * COIN}, {}, nullptr));
    BOOST_CHECK_EQUAL(
        ParseSparkSpend(singleInputSpend).getUsedLTags().size(), 1U);

    mempool.clear();
    sparkState->Reset();
}

BOOST_AUTO_TEST_CASE(spark_v2_activation_and_wallet_selection)
{
    Consensus::Params& mutableConsensus =
        const_cast<Consensus::Params&>(::Params().GetConsensus());
    const int originalSparkNamesStartBlock =
        mutableConsensus.nSparkNamesStartBlock;
    struct ResetActivationHeights {
        Consensus::Params& consensus;
        int sparkNamesStartBlock;
        RestoreSparkActivationHeights sparkHeights;
        ResetActivationHeights(Consensus::Params& consensusIn, int sparkNamesStartBlockIn)
            : consensus(consensusIn)
            , sparkNamesStartBlock(sparkNamesStartBlockIn)
        {
        }
        ~ResetActivationHeights()
        {
            BatchProofContainer::get_instance()->init();
            consensus.nSparkNamesStartBlock = sparkNamesStartBlock;
        }
    } resetActivationHeights{
        mutableConsensus, originalSparkNamesStartBlock};

    GenerateBlocks(500);
    std::vector<CMutableTransaction> mintTransactions;
    const auto createdMints =
        GenerateMints({5 * COIN, 5 * COIN}, mintTransactions);
    mempool.clear();
    GenerateBlock(mintTransactions);
    GenerateBlocks(10);

    std::vector<CSparkMintMeta> fiveCoinMints;
    for (const auto& mint : createdMints) {
        if (mint.v == 5 * COIN) {
            fiveCoinMints.push_back(
                pwalletMain->sparkWallet->getMintMeta(mint.k));
        }
    }
    BOOST_REQUIRE_EQUAL(fiveCoinMints.size(), 2U);

    // Construct both formats before changing activation so their acceptance
    // can be tested at the exact boundary.
    const CTransaction v1Single(GenerateCustomSparkSpend(
        {fiveCoinMints[0]}, 4 * COIN, 0, SpendTransactionVersion::V1));
    const CTransaction v2Multi(GenerateCustomSparkSpend(
        fiveCoinMints, 9 * COIN, 0, SpendTransactionVersion::V2));
    BOOST_REQUIRE(v1Single.IsSparkSpendV1());
    BOOST_REQUIRE(v2Multi.IsSparkSpendV2());
    BOOST_REQUIRE(
        ParseSparkSpend(v2Multi).getVersion() == SpendTransactionVersion::V2);

    CMutableTransaction v2PayloadAsV1(v2Multi);
    v2PayloadAsV1.nType = TRANSACTION_SPARK;
    const CTransaction retaggedV2(v2PayloadAsV1);
    BOOST_REQUIRE(retaggedV2.IsSparkSpendV1());
    CMutableTransaction v1PayloadAsV2(v1Single);
    v1PayloadAsV2.nType = TRANSACTION_SPARK_V2;
    BOOST_CHECK_THROW(ParseSparkSpend(v1PayloadAsV2), std::exception);
    CMutableTransaction trailingV2(v2Multi);
    trailingV2.vExtraPayload.push_back(0);
    BOOST_CHECK_THROW(ParseSparkSpend(trailingV2), std::exception);

    CMutableTransaction oversizedFee(v2Multi);
    CDataStream feePosition(
        oversizedFee.vExtraPayload, SER_NETWORK, PROTOCOL_VERSION);
    uint8_t wireVersion;
    feePosition >> wireVersion;
    const uint64_t feeInputCount = ReadCompactSize(feePosition);
    FIRO_UNUSED const uint64_t feeOutputCount =
        ReadCompactSize(feePosition);
    for (uint64_t i = 0; i < feeInputCount; ++i) {
        uint64_t coverSetId;
        feePosition >> coverSetId;
    }
    const uint64_t blockHashCount = ReadCompactSize(feePosition);
    for (uint64_t i = 0; i < blockHashCount; ++i) {
        uint64_t coverSetId;
        uint256 blockHash;
        feePosition >> coverSetId >> blockHash;
    }
    const std::size_t feeOffset =
        oversizedFee.vExtraPayload.size() - feePosition.size();
    BOOST_REQUIRE_LE(feeOffset + sizeof(uint64_t),
        oversizedFee.vExtraPayload.size());
    std::fill_n(
        oversizedFee.vExtraPayload.begin() + feeOffset,
        sizeof(uint64_t),
        0xff);
    BOOST_CHECK_THROW(GetSparkSpendFee(oversizedFee), std::invalid_argument);
    BOOST_CHECK_THROW(GetSparkFee(oversizedFee), std::invalid_argument);
    mempool.clear();

    const int preActivationHeight = chainActive.Height();
    const int activationHeight = preActivationHeight + 2;
    UpdateRegtestSparkActivationHeights(
        &activationHeight, &activationHeight);
    // Live networks activated Spark Names before the V2 spend format. Exercise
    // that ordering instead of regtest's otherwise later names height.
    mutableConsensus.nSparkNamesStartBlock = 1;

    CValidationState retaggedV2State;
    CSparkTxInfo retaggedV2Info;
    BOOST_CHECK(!CheckSparkTransaction(
        retaggedV2,
        retaggedV2State,
        retaggedV2.GetHash(),
        false,
        activationHeight,
        false,
        true,
        &retaggedV2Info));

    CValidationState prematureContextualState;
    BOOST_CHECK(!IsSparkSpendFormatAllowed(
        v2Multi, activationHeight - 1));
    BOOST_CHECK(!ContextualCheckTransaction(
        v2Multi,
        prematureContextualState,
        ::Params().GetConsensus(),
        chainActive.Tip()));

    CValidationState prematureState;
    CSparkTxInfo prematureInfo;
    BOOST_CHECK(!CheckSparkTransaction(
        v2Multi,
        prematureState,
        v2Multi.GetHash(),
        false,
        activationHeight - 1,
        false,
        true,
        &prematureInfo));

    CValidationState prematureMempoolState;
    BOOST_CHECK(!CheckSparkTransaction(
        v2Multi,
        prematureMempoolState,
        v2Multi.GetHash(),
        false,
        INT_MAX,
        false,
        true,
        nullptr));
    int prematureMempoolDoS = -1;
    BOOST_REQUIRE(prematureMempoolState.IsInvalid(
        prematureMempoolDoS));
    BOOST_CHECK_EQUAL(prematureMempoolDoS, 0);

    CMutableTransaction malformedPrematureV2(v2Multi);
    malformedPrematureV2.vExtraPayload.clear();
    CValidationState malformedPrematureMempoolState;
    BOOST_CHECK(!CheckSparkTransaction(
        malformedPrematureV2,
        malformedPrematureMempoolState,
        malformedPrematureV2.GetHash(),
        false,
        INT_MAX,
        false,
        true,
        nullptr));
    int malformedPrematureMempoolDoS = -1;
    BOOST_REQUIRE(malformedPrematureMempoolState.IsInvalid(
        malformedPrematureMempoolDoS));
    BOOST_CHECK_EQUAL(malformedPrematureMempoolDoS, 0);

    BOOST_CHECK(!GenerateBlock({CMutableTransaction(v2Multi)}));
    BOOST_CHECK_EQUAL(chainActive.Height(), preActivationHeight);

    BOOST_REQUIRE(GenerateBlock({}));
    BOOST_REQUIRE_EQUAL(chainActive.Height(), activationHeight - 1);

    const CTransaction v2MultiAtFork(GenerateCustomSparkSpend(
        fiveCoinMints, 9 * COIN, 0, SpendTransactionVersion::V2));
    const CTransaction v1SingleAtFork(GenerateCustomSparkSpend(
        {fiveCoinMints[0]}, 4 * COIN, 0, SpendTransactionVersion::V1));

    CValidationState activeContextualState;
    BOOST_CHECK(IsSparkSpendFormatAllowed(
        v2Multi, activationHeight));
    BOOST_CHECK(ContextualCheckTransaction(
        v2Multi,
        activeContextualState,
        ::Params().GetConsensus(),
        chainActive.Tip()));

    CValidationState activeV2State;
    CSparkTxInfo activeV2Info;
    BOOST_REQUIRE(CheckSparkTransaction(
        v2MultiAtFork,
        activeV2State,
        v2MultiAtFork.GetHash(),
        false,
        activationHeight,
        false,
        true,
        &activeV2Info));

    BatchProofContainer* batch = BatchProofContainer::get_instance();
    batch->init(BatchProofContainer::Mode::Deferred);
    CValidationState batchedV2State;
    CSparkTxInfo batchedV2Info;
    BOOST_REQUIRE(CheckSparkTransaction(
        v2MultiAtFork,
        batchedV2State,
        v2MultiAtFork.GetHash(),
        false,
        activationHeight,
        false,
        true,
        &batchedV2Info));
    batch->finalize();
    BOOST_CHECK(batch->verify_pending());

    CValidationState activeV1State;
    CSparkTxInfo activeV1Info;
    BOOST_CHECK(CheckSparkTransaction(
        v1SingleAtFork,
        activeV1State,
        v1SingleAtFork.GetHash(),
        false,
        activationHeight,
        false,
        true,
        &activeV1Info));

    // After activation the wallet may select multiple coins again and must
    // emit only the explicitly versioned transaction type and payload.
    const CTransaction walletV2(GenerateSparkSpend({9 * COIN}, {}, nullptr));
    BOOST_CHECK(walletV2.IsSparkSpendV2());
    const SpendTransaction parsedWalletV2 = ParseSparkSpend(walletV2);
    BOOST_CHECK(parsedWalletV2.getVersion() == SpendTransactionVersion::V2);
    BOOST_CHECK_EQUAL(parsedWalletV2.getUsedLTags().size(), 2U);

    CRecipient coherenceRecipient;
    coherenceRecipient.scriptPubKey = script;
    coherenceRecipient.nAmount = COIN;
    CAmount coherenceFee = 0;
    int mismatchedNextBlockHeight;
    {
        LOCK(cs_main);
        mismatchedNextBlockHeight = chainActive.Height() + 2;
    }
    BOOST_CHECK_THROW(
        pwalletMain->sparkWallet->CreateSparkSpendTransaction(
            {coherenceRecipient},
            {},
            coherenceFee,
            nullptr,
            0,
            uint256(),
            mismatchedNextBlockHeight),
        std::runtime_error);

    // Wallet selection must enforce the same input bound as the V2 parser so
    // an oversized selection fails before expensive proof construction.
    std::list<CSparkMintMeta> boundedSelection(MAX_CHAUM_V2_INPUTS);
    for (auto& coin : boundedSelection) {
        coin.v = COIN;
    }
    const auto boundedResult =
        pwalletMain->sparkWallet->SelectSparkCoins(
            static_cast<CAmount>(boundedSelection.size()) * COIN,
            true,
            boundedSelection,
            0,
            1,
            nullptr,
            true,
            0);
    BOOST_CHECK_EQUAL(
        boundedResult.second.size(), MAX_CHAUM_V2_INPUTS);
    BOOST_CHECK_THROW(
        pwalletMain->sparkWallet->SelectSparkCoins(
            COIN,
            true,
            boundedSelection,
            0,
            1,
            nullptr,
            true,
            std::numeric_limits<std::size_t>::max()),
        std::invalid_argument);

    std::list<CSparkMintMeta> oversizedSelection = boundedSelection;
    oversizedSelection.push_back(CSparkMintMeta());
    oversizedSelection.back().v = COIN;
    BOOST_CHECK_THROW(
        pwalletMain->sparkWallet->SelectSparkCoins(
            static_cast<CAmount>(oversizedSelection.size()) * COIN,
            true,
            oversizedSelection,
            0,
            1,
            nullptr,
            true,
            0),
        std::invalid_argument);

    CRecipient maximumRecipient;
    maximumRecipient.scriptPubKey = script;
    maximumRecipient.nAmount = MAX_MONEY;
    CAmount rejectedFee = 0;
    BOOST_CHECK_THROW(
        pwalletMain->sparkWallet->CreateSparkSpendTransaction(
            {maximumRecipient, maximumRecipient}, {}, rejectedFee),
        std::runtime_error);
    {
        struct RestorePayTxFee {
            CFeeRate original;
            ~RestorePayTxFee()
            {
                payTxFee = original;
            }
        } restorePayTxFee{payTxFee};
        payTxFee = CFeeRate(CAmount{1});
        std::list<CSparkMintMeta> maximumBalance(1);
        maximumBalance.front().v = MAX_MONEY;
        BOOST_CHECK_THROW(
            pwalletMain->sparkWallet->SelectSparkCoins(
                MAX_MONEY,
                false,
                maximumBalance,
                0,
                1,
                nullptr,
                true,
                0),
            std::invalid_argument);
    }

    // Amount that fits the selected coins still fails once the required fee is
    // added. Report that fee so callers can distinguish it from a bare
    // amount shortfall.
    std::list<CSparkMintMeta> exactBalance(1);
    exactBalance.front().v = COIN;
    try {
        pwalletMain->sparkWallet->SelectSparkCoins(
            COIN,
            false,
            exactBalance,
            0,
            1,
            nullptr,
            true,
            0);
        BOOST_FAIL("Expected InsufficientFunds when the fee does not fit");
    } catch (const InsufficientFunds& error) {
        BOOST_CHECK_GT(error.GetRequiredFee(), 0);
        BOOST_CHECK(MoneyRange(error.GetRequiredFee()));
    }
    try {
        pwalletMain->sparkWallet->SelectSparkCoins(
            2 * COIN,
            false,
            exactBalance,
            0,
            1,
            nullptr,
            true,
            0);
        BOOST_FAIL("Expected InsufficientFunds when the amount exceeds coins");
    } catch (const InsufficientFunds& error) {
        BOOST_CHECK_EQUAL(error.GetRequiredFee(), 0);
    }

    OutputCoinData oversizedPrivateRecipient;
    oversizedPrivateRecipient.v = std::numeric_limits<uint64_t>::max();
    BOOST_CHECK_THROW(
        pwalletMain->sparkWallet->CreateSparkSpendTransaction(
            {}, {{oversizedPrivateRecipient, false}}, rejectedFee),
        std::runtime_error);

    // V2 private output scripts and their placement are consensus-canonical.
    // Otherwise third parties can change the txid without changing any proof
    // statement, tag, output coin, fee, or transparent value.
    mempool.clear();
    CMutableTransaction tailedPrivateOutput(walletV2);
    auto privateOutput = std::find_if(
        tailedPrivateOutput.vout.begin(), tailedPrivateOutput.vout.end(),
        [](const CTxOut& output) { return output.scriptPubKey.IsSparkSMint(); });
    BOOST_REQUIRE(privateOutput != tailedPrivateOutput.vout.end());
    privateOutput->scriptPubKey.push_back(0);
    CValidationState tailedState;
    CSparkTxInfo tailedInfo;
    BOOST_CHECK(!CheckSparkTransaction(
        tailedPrivateOutput,
        tailedState,
        tailedPrivateOutput.GetHash(),
        false,
        activationHeight,
        false,
        true,
        &tailedInfo));

    CMutableTransaction reorderedOutputs(walletV2);
    const auto reorderedPrivate = std::find_if(
        reorderedOutputs.vout.begin(), reorderedOutputs.vout.end(),
        [](const CTxOut& output) { return output.scriptPubKey.IsSparkSMint(); });
    BOOST_REQUIRE(reorderedPrivate != reorderedOutputs.vout.end());
    BOOST_REQUIRE(reorderedPrivate != reorderedOutputs.vout.begin());
    std::rotate(
        reorderedOutputs.vout.begin(),
        reorderedPrivate,
        std::next(reorderedPrivate));
    CValidationState reorderedState;
    CSparkTxInfo reorderedInfo;
    BOOST_CHECK(!CheckSparkTransaction(
        reorderedOutputs,
        reorderedState,
        reorderedOutputs.GetHash(),
        false,
        activationHeight,
        false,
        true,
        &reorderedInfo));

    CBlockIndex* activationIndex =
        GenerateBlock({CMutableTransaction(v2MultiAtFork)});
    BOOST_REQUIRE(activationIndex);
    BOOST_REQUIRE_EQUAL(chainActive.Height(), activationHeight);
    const CBlock activationBlock = GetCBlock(activationIndex);

    BOOST_REQUIRE(DisconnectBlocks(2));
    BOOST_REQUIRE_EQUAL(chainActive.Height(), activationHeight - 2);
    BOOST_REQUIRE(mempool.exists(v2MultiAtFork.GetHash()));
    BOOST_REQUIRE(IsFinalTx(
        v2MultiAtFork, chainActive.Height() + 1, GetAdjustedTime()));

    // A stale V2 transaction must be excluded from both miner selection
    // paths before V2 activation. A large priority delta forces the legacy
    // priority path independently of the package-level activation check.
    mempool.PrioritiseTransaction(
        v2MultiAtFork.GetHash(), v2MultiAtFork.GetHash().ToString(), 1e15, 0);
    std::unique_ptr<CBlockTemplate> preActivationTemplate;
    BOOST_CHECK_NO_THROW(preActivationTemplate =
        BlockAssembler(::Params()).CreateNewBlock(script));
    BOOST_REQUIRE(preActivationTemplate);
    BOOST_CHECK(std::none_of(
        preActivationTemplate->block.vtx.begin(), preActivationTemplate->block.vtx.end(),
        [&v2MultiAtFork](const CTransactionRef& tx) {
            return tx->GetHash() == v2MultiAtFork.GetHash();
        }));
    mempool.ClearPrioritisation(v2MultiAtFork.GetHash());

    std::unique_ptr<CBlockTemplate> preActivationPackageTemplate;
    BOOST_CHECK_NO_THROW(preActivationPackageTemplate =
        BlockAssembler(::Params()).CreateNewBlock(script));
    BOOST_REQUIRE(preActivationPackageTemplate);
    BOOST_CHECK(std::none_of(
        preActivationPackageTemplate->block.vtx.begin(),
        preActivationPackageTemplate->block.vtx.end(),
        [&v2MultiAtFork](const CTransactionRef& tx) {
            return tx->GetHash() == v2MultiAtFork.GetHash();
        }));

    {
        LOCK(cs_main);
        mempool.removeForReorg(
            pcoinsTip,
            chainActive.Height() + 1,
            STANDARD_LOCKTIME_VERIFY_FLAGS);
    }
    BOOST_CHECK(!mempool.exists(v2MultiAtFork.GetHash()));
    {
        CValidationState reconnectState;
        BOOST_REQUIRE(ActivateBestChain(
            reconnectState,
            ::Params(),
            std::make_shared<const CBlock>(activationBlock)));
    }
    BOOST_CHECK_EQUAL(chainActive.Height(), activationHeight);

    mempool.clear();
    sparkState->Reset();
}

BOOST_AUTO_TEST_CASE(first_block_cover_set_hash_after_chaum_v2)
{
    RestoreSparkActivationHeights restoreHeights;

    GenerateBlocks(500);
    std::vector<CMutableTransaction> mintTransactions;
    GenerateMints({5 * COIN, 5 * COIN}, mintTransactions);
    mempool.clear();
    BOOST_REQUIRE(GenerateBlock(mintTransactions));
    GenerateBlocks(10);

    const int groupId = sparkState->GetLatestCoinID();
    CSparkState::SparkCoinGroupInfo group;
    BOOST_REQUIRE(sparkState->GetCoinGroupInfo(groupId, group));
    BOOST_REQUIRE(group.firstBlock);
    BOOST_REQUIRE_EQUAL(group.firstBlock, group.lastBlock);
    BOOST_REQUIRE(
        group.firstBlock->privacyData().sparkSetHash.count(groupId));
    const std::vector<unsigned char> firstBlockHash =
        group.firstBlock->privacyData().sparkSetHash.at(groupId);
    BOOST_REQUIRE_EQUAL(firstBlockHash.size(), 32U);

    uint256 blockHash;
    std::vector<Coin> coins;
    std::vector<unsigned char> setHash;
    const int maxHeight =
        chainActive.Height() - (ZC_MINT_CONFIRMATIONS - 1);

    BOOST_REQUIRE_GE(sparkState->GetCoinSetForSpend(
        &chainActive, maxHeight, groupId, blockHash, coins, setHash), 2);
    BOOST_CHECK(setHash.empty());

    const int activationHeight = chainActive.Height() + 1;
    UpdateRegtestSparkActivationHeights(
        &activationHeight, &activationHeight);

    BOOST_REQUIRE_GE(sparkState->GetCoinSetForSpend(
        &chainActive, maxHeight, groupId, blockHash, coins, setHash), 2);
    BOOST_CHECK(setHash == firstBlockHash);

    std::vector<CMutableTransaction> nextMintTransactions;
    GenerateMints({3 * COIN, 3 * COIN}, nextMintTransactions);
    mempool.clear();
    BOOST_REQUIRE(GenerateBlock(nextMintTransactions));

    BOOST_REQUIRE(sparkState->GetCoinGroupInfo(groupId, group));
    BOOST_REQUIRE(group.lastBlock != group.firstBlock);
    BOOST_CHECK(
        group.firstBlock->privacyData().sparkSetHash.at(groupId) ==
        firstBlockHash);

    CHash256 hasher;
    hasher.Write(firstBlockHash.data(), firstBlockHash.size());
    for (const auto& coin :
            group.lastBlock->privacyData().sparkMintedCoins.at(groupId)) {
        CDataStream serializedCoin(SER_NETWORK, 0);
        serializedCoin << coin;
        std::vector<unsigned char> data(serializedCoin.begin(), serializedCoin.end());
        hasher.Write(data.data(), data.size());
    }
    unsigned char expected[CSHA256::OUTPUT_SIZE];
    hasher.Finalize(expected);
    const std::vector<unsigned char> expectedHash(
        expected, expected + CSHA256::OUTPUT_SIZE);
    BOOST_CHECK(
        group.lastBlock->privacyData().sparkSetHash.at(groupId) ==
        expectedHash);

    BOOST_REQUIRE_GE(sparkState->GetCoinSetForSpend(
        &chainActive,
        chainActive.Height() - (ZC_MINT_CONFIRMATIONS - 1),
        groupId, blockHash, coins, setHash), 2);
    BOOST_CHECK(setHash == expectedHash);

    mempool.clear();
    sparkState->Reset();
}

BOOST_AUTO_TEST_CASE(unbound_cover_set_is_rejected_after_chaum_v2)
{
    RestoreSparkActivationHeights restoreHeights;
    RestoreBroadcastSetting restoreBroadcast;
    pwalletMain->SetBroadcastTransactions(true);

    GenerateBlocks(500);
    std::vector<CMutableTransaction> mintTransactions;
    GenerateMints({5 * COIN, 5 * COIN}, mintTransactions);
    mempool.clear();
    BOOST_REQUIRE(GenerateBlock(mintTransactions));
    GenerateBlocks(10);

    const int activationHeight = chainActive.Height() + 1;
    UpdateRegtestSparkActivationHeights(
        &activationHeight, &activationHeight);

    const CTransaction spend = GenerateSparkSpend({4 * COIN}, {}, nullptr);
    mempool.clear();
    SpendTransaction parsed = ParseSparkSpend(spend);
    const auto references = parsed.getBlockHashes();
    BOOST_REQUIRE_EQUAL(references.size(), 1U);

    const int groupId = static_cast<int>(references.begin()->first);
    const auto blockIt = mapBlockIndex.find(references.begin()->second);
    BOOST_REQUIRE(blockIt != mapBlockIndex.end());
    CBlockIndex* referencedBlock = blockIt->second;
    auto& referencedSetHashes =
        referencedBlock->ensurePrivacyData().sparkSetHash;
    BOOST_REQUIRE(referencedSetHashes.count(groupId));
    const std::vector<unsigned char> storedHash =
        referencedSetHashes.at(groupId);
    BOOST_REQUIRE_EQUAL(storedHash.size(), 32U);

    struct RestoreSetHash {
        CBlockIndex* block;
        int groupId;
        std::vector<unsigned char> hash;
        ~RestoreSetHash()
        {
            block->ensurePrivacyData().sparkSetHash[groupId] = hash;
        }
    } restoreSetHash{referencedBlock, groupId, storedHash};
    referencedSetHashes.erase(groupId);

    BatchProofContainer* batch = BatchProofContainer::get_instance();
    batch->init(BatchProofContainer::Mode::Deferred);
    struct RestoreBatchCollection {
        BatchProofContainer* batch;
        ~RestoreBatchCollection()
        {
            batch->init();
        }
    } restoreBatch{batch};

    CValidationState state;
    CSparkTxInfo info;
    BOOST_CHECK(!CheckSparkTransaction(
        spend,
        state,
        spend.GetHash(),
        false,
        activationHeight,
        false,
        true,
        &info));
    int consensusDoS = -1;
    BOOST_REQUIRE(state.IsInvalid(consensusDoS));
    BOOST_CHECK_EQUAL(consensusDoS, 100);
    BOOST_CHECK_EQUAL(state.GetRejectCode(), REJECT_INVALID);
    BOOST_CHECK_EQUAL(
        state.GetRejectReason(),
        "CheckSparkSpendTransaction: cover set is not bound to a canonical state hash");

    CValidationState mempoolHeightState;
    BOOST_CHECK(!CheckSparkTransaction(
        spend,
        mempoolHeightState,
        spend.GetHash(),
        false,
        INT_MAX,
        false,
        true,
        nullptr));
    int mempoolHeightDoS = -1;
    BOOST_REQUIRE(mempoolHeightState.IsInvalid(mempoolHeightDoS));
    BOOST_CHECK_EQUAL(mempoolHeightDoS, 0);
    BOOST_CHECK_EQUAL(mempoolHeightState.GetRejectCode(), REJECT_NONSTANDARD);
    BOOST_CHECK_EQUAL(
        mempoolHeightState.GetRejectReason(),
        "CheckSparkSpendTransaction: cover set is not bound to a canonical state hash");

    batch->finalize();
    BOOST_CHECK(batch->verify_pending());

    referencedSetHashes[groupId] = storedHash;
    referencedSetHashes[groupId].resize(8);
    CValidationState truncatedState;
    CSparkTxInfo truncatedInfo;
    BOOST_CHECK(!CheckSparkTransaction(
        spend,
        truncatedState,
        spend.GetHash(),
        false,
        activationHeight,
        false,
        true,
        &truncatedInfo));
    BOOST_CHECK_EQUAL(
        truncatedState.GetRejectReason(),
        "CheckSparkSpendTransaction: cover set is not bound to a canonical state hash");

    mempool.clear();
    sparkState->Reset();
}

BOOST_AUTO_TEST_CASE(spark_cover_set_hash_binding_activates_with_h2)
{
    RestoreSparkActivationHeights restoreActivationHeights;
    struct RestoreSparkGroupLimits {
        CSparkState* state;
        CSparkState original;

        explicit RestoreSparkGroupLimits(CSparkState* stateIn)
            : state(stateIn), original()
        {
            original.CopyFrom(*state);
            CSparkState limited(3, 2);
            state->CopyFrom(limited);
        }

        ~RestoreSparkGroupLimits()
        {
            mempool.clear();
            state->Reset();
            state->CopyFrom(original);
        }
    } restoreGroupLimits{sparkState};

    ClearSparkSpendProofCache();
    GenerateBlocks(500);
    const int constructionSingleInputHeight = chainActive.Height() + 1;
    const int deferredH2Height = chainActive.Height() + 1000;
    UpdateRegtestSparkActivationHeights(
        &constructionSingleInputHeight, &deferredH2Height);

    std::vector<CMutableTransaction> mintTransactions;
    const auto createdMints = GenerateMints(
        {5 * COIN, 1 * COIN, 1 * COIN, 1 * COIN}, mintTransactions);
    BOOST_REQUIRE_EQUAL(mintTransactions.size(), 4U);
    mempool.clear();

    CBlockIndex* firstBlock = GenerateBlock(
        {mintTransactions[0], mintTransactions[1]});
    BOOST_REQUIRE(firstBlock);
    pwalletMain->sparkWallet->FinishTasks();

    const auto firstMintIt = std::find_if(
        createdMints.begin(), createdMints.end(),
        [&mintTransactions](const CSparkMintMeta& mint) {
            return mint.txid == mintTransactions[0].GetHash();
        });
    BOOST_REQUIRE(firstMintIt != createdMints.end());
    const CSparkMintMeta firstMint =
        pwalletMain->sparkWallet->getMintMeta(firstMintIt->k);
    BOOST_REQUIRE_EQUAL(firstMint.nId, 1);
    const CTransaction legacyFirstBlockSpend = GenerateCustomSparkSpend(
        {firstMint},
        4 * COIN,
        0,
        SpendTransactionVersion::V1,
        0,
        firstBlock->nHeight,
        true);
    BOOST_REQUIRE_EQUAL(
        firstBlock->privacyData().sparkSetHash.count(1), 1U);

    CBlockIndex* rolloverReference = GenerateBlock({mintTransactions[2]});
    BOOST_REQUIRE(rolloverReference);
    BOOST_REQUIRE(GenerateBlock({mintTransactions[3]}));
    GenerateBlocks(10);
    pwalletMain->sparkWallet->FinishTasks();
    BOOST_REQUIRE_EQUAL(sparkState->GetLatestCoinID(), 2);

    const auto rolloverMintIt = std::find_if(
        createdMints.begin(), createdMints.end(),
        [&mintTransactions](const CSparkMintMeta& mint) {
            return mint.txid == mintTransactions[2].GetHash();
        });
    BOOST_REQUIRE(rolloverMintIt != createdMints.end());
    const CSparkMintMeta rolloverMint =
        pwalletMain->sparkWallet->getMintMeta(rolloverMintIt->k);
    BOOST_REQUIRE_EQUAL(rolloverMint.nId, 1);
    const CTransaction unboundRolloverSpend = GenerateCustomSparkSpend(
        {rolloverMint},
        COIN / 2,
        0,
        SpendTransactionVersion::V1,
        0,
        rolloverReference->nHeight,
        true);
    SpendTransaction parsedRolloverSpend =
        ParseSparkSpend(unboundRolloverSpend);
    const auto& references = parsedRolloverSpend.getBlockHashes();
    BOOST_REQUIRE_EQUAL(references.size(), 1U);
    BOOST_CHECK_EQUAL(references.begin()->first, 2U);
    BOOST_CHECK_EQUAL(
        rolloverReference->privacyData().sparkSetHash.count(2), 0U);

    const int nextHeight = chainActive.Height() + 1;
    const int initialH2Height = nextHeight + 11;
    UpdateRegtestSparkActivationHeights(
        &nextHeight, &initialH2Height);

    // Legacy first-block proof cached pre-H2 would skip H2 re-verification
    // unless the HF-1 connect clears the cache.
    CValidationState cachedLegacyState;
    BOOST_REQUIRE(CheckSparkTransaction(
        legacyFirstBlockSpend,
        cachedLegacyState,
        legacyFirstBlockSpend.GetHash(),
        false,
        INT_MAX,
        false,
        true,
        nullptr));
    BOOST_REQUIRE_EQUAL(GetSparkSpendProofCacheSize(), 1U);

    CValidationState wronglyCachedState;
    CSparkTxInfo wronglyCachedInfo;
    BOOST_CHECK(CheckSparkTransaction(
        legacyFirstBlockSpend,
        wronglyCachedState,
        legacyFirstBlockSpend.GetHash(),
        false,
        initialH2Height,
        false,
        true,
        &wronglyCachedInfo));

    // ConnectBlockSpark clears the proof cache when HF-1 connects.
    ClearSparkSpendProofCache();
    BOOST_CHECK_EQUAL(GetSparkSpendProofCacheSize(), 0U);

    CValidationState activeLegacyState;
    CSparkTxInfo activeLegacyInfo;
    BOOST_CHECK(!CheckSparkTransaction(
        legacyFirstBlockSpend,
        activeLegacyState,
        legacyFirstBlockSpend.GetHash(),
        false,
        initialH2Height,
        false,
        true,
        &activeLegacyInfo));
    int dos = -1;
    BOOST_REQUIRE(activeLegacyState.IsInvalid(dos));
    BOOST_CHECK_EQUAL(dos, 100);
    BOOST_CHECK_EQUAL(
        activeLegacyState.GetRejectReason(),
        "CheckSparkSpendTransaction: proof verification failed");
    EraseCheckedSparkSpendTransaction(legacyFirstBlockSpend.GetHash());

    const int h2Height = nextHeight + 10;
    UpdateRegtestSparkChaumV2Height(h2Height);

    CValidationState policyState;
    BOOST_CHECK(!CheckSparkTransaction(
        unboundRolloverSpend,
        policyState,
        unboundRolloverSpend.GetHash(),
        false,
        INT_MAX,
        false,
        true,
        nullptr));
    dos = -1;
    BOOST_REQUIRE(policyState.IsInvalid(dos));
    BOOST_CHECK_EQUAL(dos, 0);
    BOOST_CHECK_EQUAL(
        policyState.GetRejectReason(),
        "CheckSparkSpendTransaction: cover set is not bound to a canonical state hash");

    CValidationState preActivationState;
    CSparkTxInfo preActivationInfo;
    BOOST_REQUIRE(CheckSparkTransaction(
        unboundRolloverSpend,
        preActivationState,
        unboundRolloverSpend.GetHash(),
        false,
        h2Height - 1,
        false,
        true,
        &preActivationInfo));
    EraseCheckedSparkSpendTransaction(unboundRolloverSpend.GetHash());

    CValidationState activeState;
    CSparkTxInfo activeInfo;
    BOOST_CHECK(!CheckSparkTransaction(
        unboundRolloverSpend,
        activeState,
        unboundRolloverSpend.GetHash(),
        false,
        h2Height,
        false,
        true,
        &activeInfo));
    BOOST_REQUIRE(activeState.IsInvalid(dos));
    BOOST_CHECK_EQUAL(dos, 100);
    BOOST_CHECK_EQUAL(
        activeState.GetRejectReason(),
        "CheckSparkSpendTransaction: cover set is not bound to a canonical state hash");

    mempool.clear();
}

BOOST_AUTO_TEST_CASE(hf_minus_one_drops_mempool_spends_that_fail_h2_consensus)
{
    RestoreSparkActivationHeights restoreActivationHeights;
    struct RestoreSparkGroupLimits {
        CSparkState* state;
        CSparkState original;

        explicit RestoreSparkGroupLimits(CSparkState* stateIn)
            : state(stateIn), original()
        {
            original.CopyFrom(*state);
            CSparkState limited(3, 2);
            state->CopyFrom(limited);
        }

        ~RestoreSparkGroupLimits()
        {
            mempool.clear();
            state->Reset();
            state->CopyFrom(original);
        }
    } restoreGroupLimits{sparkState};

    GenerateBlocks(500);
    const int constructionSingleInputHeight = chainActive.Height() + 1;
    const int deferredH2Height = chainActive.Height() + 1000;
    UpdateRegtestSparkActivationHeights(
        &constructionSingleInputHeight, &deferredH2Height);

    std::vector<CMutableTransaction> mintTransactions;
    const auto createdMints = GenerateMints(
        {5 * COIN, 1 * COIN, 1 * COIN, 1 * COIN}, mintTransactions);
    BOOST_REQUIRE_EQUAL(mintTransactions.size(), 4U);
    mempool.clear();

    BOOST_REQUIRE(GenerateBlock(
        {mintTransactions[0], mintTransactions[1]}));
    CBlockIndex* rolloverReference = GenerateBlock({mintTransactions[2]});
    BOOST_REQUIRE(rolloverReference);
    BOOST_REQUIRE(GenerateBlock({mintTransactions[3]}));
    GenerateBlocks(10);
    pwalletMain->sparkWallet->FinishTasks();

    const auto firstMintIt = std::find_if(
        createdMints.begin(), createdMints.end(),
        [&mintTransactions](const CSparkMintMeta& mint) {
            return mint.txid == mintTransactions[0].GetHash();
        });
    BOOST_REQUIRE(firstMintIt != createdMints.end());
    const CSparkMintMeta firstMint =
        pwalletMain->sparkWallet->getMintMeta(firstMintIt->k);

    const auto rolloverMintIt = std::find_if(
        createdMints.begin(), createdMints.end(),
        [&mintTransactions](const CSparkMintMeta& mint) {
            return mint.txid == mintTransactions[2].GetHash();
        });
    BOOST_REQUIRE(rolloverMintIt != createdMints.end());
    const CSparkMintMeta rolloverMint =
        pwalletMain->sparkWallet->getMintMeta(rolloverMintIt->k);

    const CTransaction boundSpend = GenerateCustomSparkSpend(
        {firstMint}, 4 * COIN);
    const CTransaction unboundSpend = GenerateCustomSparkSpend(
        {rolloverMint},
        COIN / 2,
        0,
        SpendTransactionVersion::V1,
        0,
        rolloverReference->nHeight,
        true);
    BOOST_REQUIRE(!unboundSpend.vout.empty());

    bool missingInputs = true;
    {
        LOCK(cs_main);
        CValidationState boundState;
        BOOST_REQUIRE(AcceptToMemoryPool(
            mempool,
            boundState,
            MakeTransactionRef(boundSpend),
            false,
            &missingInputs));
        BOOST_CHECK(!missingInputs);
        CValidationState unboundState;
        missingInputs = true;
        BOOST_REQUIRE(AcceptToMemoryPool(
            mempool,
            unboundState,
            MakeTransactionRef(unboundSpend),
            false,
            &missingInputs));
        BOOST_CHECK(!missingInputs);
    }
    BOOST_REQUIRE(mempool.exists(boundSpend.GetHash()));
    BOOST_REQUIRE(mempool.exists(unboundSpend.GetHash()));

    CMutableTransaction descendant;
    descendant.vin.resize(1);
    descendant.vin[0].prevout = COutPoint(unboundSpend.GetHash(), 0);
    descendant.vin[0].scriptSig = CScript() << OP_11;
    descendant.vout.resize(1);
    descendant.vout[0].scriptPubKey = CScript() << OP_TRUE;
    descendant.vout[0].nValue = unboundSpend.vout[0].nValue - 1000;
    TestMemPoolEntryHelper mempoolEntry;
    mempool.addUnchecked(
        descendant.GetHash(),
        mempoolEntry.Height(chainActive.Height()).FromTx(descendant));
    BOOST_REQUIRE(mempool.exists(descendant.GetHash()));

    // Connecting any earlier block must leave both spends in place.
    mempool.removeForBlock({}, chainActive.Height());
    BOOST_CHECK(mempool.exists(boundSpend.GetHash()));
    BOOST_CHECK(mempool.exists(unboundSpend.GetHash()));
    BOOST_CHECK(mempool.exists(descendant.GetHash()));

    const int h2Height = chainActive.Height() + 1;
    UpdateRegtestSparkChaumV2Height(h2Height);

    // Connecting HF-1 (current tip when H2 is the next height) drops only
    // spends that fail H2 consensus, plus their descendants.
    mempool.removeForBlock({}, chainActive.Height());
    BOOST_CHECK(mempool.exists(boundSpend.GetHash()));
    BOOST_CHECK(!mempool.exists(unboundSpend.GetHash()));
    BOOST_CHECK(!mempool.exists(descendant.GetHash()));

    mempool.clear();
}

BOOST_AUTO_TEST_CASE(spark_stem_admission_records_linking_tags)
{
    GenerateBlocks(500);
    std::vector<CMutableTransaction> mintTransactions;
    GenerateMints({5 * COIN, 1 * COIN}, mintTransactions);
    mempool.clear();
    BOOST_REQUIRE(GenerateBlock(mintTransactions));
    GenerateBlocks(10);

    const CTransaction spend = GenerateSparkSpend({4 * COIN}, {}, nullptr);
    mempool.clear();
    txpools.getStemTxPool().clear();
    const std::vector<GroupElement> lTags = ParseSparkSpend(spend).getUsedLTags();
    BOOST_REQUIRE(!lTags.empty());

    {
        LOCK(cs_main);
        CValidationState state;
        bool missingInputs = true;
        BOOST_REQUIRE(AcceptToMemoryPool(
            txpools.getStemTxPool(),
            state,
            MakeTransactionRef(spend),
            false,
            &missingInputs,
            nullptr,
            false,
            0,
            false,
            false));
        BOOST_CHECK(!missingInputs);
    }
    BOOST_CHECK(!mempool.exists(spend.GetHash()));
    {
        CTxMemPool& stemPool = txpools.getStemTxPool();
        LOCK(stemPool.cs);
        for (const auto& lTag : lTags) {
            BOOST_CHECK(stemPool.sparkState.HasLTag(lTag));
            BOOST_CHECK(
                stemPool.sparkState.GetMempoolConflictingTxHash(lTag) ==
                spend.GetHash());
        }
    }
    {
        LOCK(mempool.cs);
        for (const auto& lTag : lTags)
            BOOST_CHECK(!mempool.sparkState.HasLTag(lTag));
    }

    txpools.clear();
}

BOOST_AUTO_TEST_CASE(spark_block_evicts_all_conflicting_spends_from_mempool_and_stem)
{
    RestoreSparkActivationHeights restoreActivationHeights;

    GenerateBlocks(500);
    std::vector<CMutableTransaction> mintTransactions;
    const auto createdMints =
        GenerateMints({5 * COIN, 5 * COIN}, mintTransactions);
    mempool.clear();
    BOOST_REQUIRE(GenerateBlock(mintTransactions));
    GenerateBlocks(10);

    std::vector<CSparkMintMeta> fiveCoinMints;
    for (const auto& mint : createdMints) {
        if (mint.v == 5 * COIN) {
            fiveCoinMints.push_back(
                pwalletMain->sparkWallet->getMintMeta(mint.k));
        }
    }
    BOOST_REQUIRE_EQUAL(fiveCoinMints.size(), 2U);

    const CTransaction spendA = GenerateCustomSparkSpend(
        {fiveCoinMints[0]}, 4 * COIN);
    const CTransaction spendB = GenerateCustomSparkSpend(
        {fiveCoinMints[1]}, 4 * COIN);
    const auto tagsA = ParseSparkSpend(spendA).getUsedLTags();
    const auto tagsB = ParseSparkSpend(spendB).getUsedLTags();
    BOOST_REQUIRE_EQUAL(tagsA.size(), 1U);
    BOOST_REQUIRE_EQUAL(tagsB.size(), 1U);
    BOOST_REQUIRE(tagsA.front() != tagsB.front());

    auto acceptTo = [](CTxMemPool& pool, const CTransaction& tx) {
        LOCK(cs_main);
        CValidationState state;
        bool missingInputs = true;
        BOOST_REQUIRE(AcceptToMemoryPool(
            pool, state, MakeTransactionRef(tx), false, &missingInputs));
        BOOST_CHECK(!missingInputs);
    };
    txpools.clear();
    acceptTo(mempool, spendA);
    acceptTo(mempool, spendB);
    acceptTo(txpools.getStemTxPool(), spendA);
    acceptTo(txpools.getStemTxPool(), spendB);
    BOOST_REQUIRE(mempool.exists(spendA.GetHash()));
    BOOST_REQUIRE(mempool.exists(spendB.GetHash()));
    BOOST_REQUIRE(txpools.getStemTxPool().exists(spendA.GetHash()));
    BOOST_REQUIRE(txpools.getStemTxPool().exists(spendB.GetHash()));
    {
        LOCK(mempool.cs);
        BOOST_REQUIRE(mempool.sparkState.HasLTag(tagsA.front()));
        BOOST_REQUIRE(mempool.sparkState.HasLTag(tagsB.front()));
    }
    {
        CTxMemPool& stemPool = txpools.getStemTxPool();
        LOCK(stemPool.cs);
        BOOST_REQUIRE(stemPool.sparkState.HasLTag(tagsA.front()));
        BOOST_REQUIRE(stemPool.sparkState.HasLTag(tagsB.front()));
    }

    const int h2Height = chainActive.Height() + 1;
    UpdateRegtestSparkActivationHeights(&h2Height, &h2Height);
    const CTransaction v2Both = GenerateCustomSparkSpend(
        fiveCoinMints, 9 * COIN, 0, SpendTransactionVersion::V2);
    BOOST_REQUIRE(v2Both.IsSparkSpendV2());
    BOOST_REQUIRE(GenerateBlock({CMutableTransaction(v2Both)}));

    BOOST_CHECK(!mempool.exists(spendA.GetHash()));
    BOOST_CHECK(!mempool.exists(spendB.GetHash()));
    BOOST_CHECK(!txpools.getStemTxPool().exists(spendA.GetHash()));
    BOOST_CHECK(!txpools.getStemTxPool().exists(spendB.GetHash()));
    {
        LOCK(mempool.cs);
        BOOST_CHECK(!mempool.sparkState.HasLTag(tagsA.front()));
        BOOST_CHECK(!mempool.sparkState.HasLTag(tagsB.front()));
    }
    {
        CTxMemPool& stemPool = txpools.getStemTxPool();
        LOCK(stemPool.cs);
        BOOST_CHECK(!stemPool.sparkState.HasLTag(tagsA.front()));
        BOOST_CHECK(!stemPool.sparkState.HasLTag(tagsB.front()));
    }

    txpools.clear();
}

BOOST_AUTO_TEST_CASE(spark_v2_private_fee_reporting_and_coin_control)
{
    RestoreBroadcastSetting restoreBroadcast;
    pwalletMain->SetBroadcastTransactions(true);

    struct ResetActivationHeights {
        RestoreSparkActivationHeights sparkHeights;
    } resetActivationHeights;

    GenerateBlocks(500);
    std::vector<CMutableTransaction> mintTransactions;
    GenerateMints({5 * COIN, 5 * COIN}, mintTransactions);
    mempool.clear();
    BOOST_REQUIRE(GenerateBlock(mintTransactions));
    GenerateBlocks(10);

    const int activationHeight = chainActive.Height() + 1;
    UpdateRegtestSparkActivationHeights(
        &activationHeight, &activationHeight);

    // Per-send fee controls must govern both selection and the final size
    // check. The wallet must also report the exact post-fee private recipient
    // amount; the private output cannot be recovered later from public output
    // values when the GUI builds its confirmation.
    CCoinControl minimumFeeControl;
    minimumFeeControl.nMinimumTotalFee = maxTxFee / 2;
    BOOST_CHECK_EQUAL(
        CWallet::GetMinimumFee(1000, &minimumFeeControl, mempool),
        minimumFeeControl.nMinimumTotalFee);

    CCoinControl overrideFeeControl;
    overrideFeeControl.nMinimumTotalFee = maxTxFee / 2;
    overrideFeeControl.fOverrideFeeRate = true;
    overrideFeeControl.nFeeRate = CFeeRate(100000);

    OutputCoinData privateRecipient;
    {
        LOCK(pwalletMain->cs_wallet);
        privateRecipient.address =
            pwalletMain->sparkWallet->generateNewAddress();
    }
    privateRecipient.v = 2 * COIN;
    privateRecipient.memo = "fee-reporting";
    CAmount privateFee = 0;
    std::vector<CAmount> reportedRecipientAmounts;
    CWalletTx privateSpend =
        pwalletMain->CreateSparkSpendTransaction(
            {},
            {{privateRecipient, true}},
            privateFee,
            &overrideFeeControl,
            activationHeight,
            &reportedRecipientAmounts);
    BOOST_REQUIRE(privateSpend.tx);
    BOOST_REQUIRE(privateSpend.tx->IsSparkSpendV2());
    // Fee is selected from SelectSparkCoins' estimate before the Spark payload
    // exists: 924 constant + 1803 one Grootle input + 322 recipient + 322 change
    // + 32 V2 extension commitment.
    const unsigned int estimatedV2SpendSize = 924 + 1803 + 322 + 322 + 32;
    BOOST_CHECK_EQUAL(
        privateFee,
        overrideFeeControl.nFeeRate.GetFee(estimatedV2SpendSize));
    BOOST_REQUIRE_EQUAL(reportedRecipientAmounts.size(), 1U);
    BOOST_CHECK_EQUAL(
        reportedRecipientAmounts.front(),
        static_cast<CAmount>(privateRecipient.v) - privateFee);

    const auto privateOutput = std::find_if(
        privateSpend.tx->vout.begin(),
        privateSpend.tx->vout.end(),
        [](const CTxOut& output) {
            return output.scriptPubKey.IsSparkSMint();
        });
    BOOST_REQUIRE(privateOutput != privateSpend.tx->vout.end());
    CSparkOutputTx uncommittedOutput;
    BOOST_CHECK(!pwalletMain->GetSparkOutputTx(
        privateOutput->scriptPubKey, uncommittedOutput));

    // A private-only transaction puts a Spark output at vout.begin(). This
    // also exercises metadata hashing without relying on invalidated vector
    // iterators.
    CValidationState privateSpendState;
    CSparkTxInfo privateSpendInfo;
    BOOST_CHECK(CheckSparkTransaction(
        *privateSpend.tx,
        privateSpendState,
        privateSpend.GetHash(),
        false,
        activationHeight,
        false,
        true,
        &privateSpendInfo));

    CValidationState commitState;
    CReserveKey reserveKey(pwalletMain);
    BOOST_REQUIRE(pwalletMain->CommitTransaction(
        privateSpend,
        reserveKey,
        g_connman.get(),
        commitState,
        true));
    CSparkOutputTx committedOutput;
    BOOST_REQUIRE(pwalletMain->GetSparkOutputTx(
        privateOutput->scriptPubKey, committedOutput));
    BOOST_CHECK_EQUAL(committedOutput.memo, privateRecipient.memo);
    BOOST_CHECK_EQUAL(
        committedOutput.amount,
        reportedRecipientAmounts.front());

    mempool.clear();
    sparkState->Reset();
}

BOOST_AUTO_TEST_CASE(spark_spend_commit_honors_rejection_and_broadcast_setting)
{
    RestoreBroadcastSetting restoreBroadcast;

    GenerateBlocks(500);
    std::vector<CMutableTransaction> mintTransactions;
    const auto mints =
        GenerateMints({5 * COIN, 5 * COIN}, mintTransactions);
    mempool.clear();
    BOOST_REQUIRE(GenerateBlock(mintTransactions));
    GenerateBlocks(10);

    COutPoint conflictingOutpoint;
    BOOST_REQUIRE(GetOutPoint(
        conflictingOutpoint,
        pwalletMain->sparkWallet->getCoinFromMeta(mints[0])));
    CCoinControl conflictingControl;
    conflictingControl.fAllowOtherInputs = false;
    conflictingControl.fRequireAllInputs = true;
    conflictingControl.Select(conflictingOutpoint);
    pwalletMain->SetBroadcastTransactions(true);
    CAmount fee = 0;
    const CWalletTx accepted = pwalletMain->SpendAndStoreSpark(
        {{script, COIN, false}}, {}, fee, &conflictingControl);
    BOOST_REQUIRE(mempool.exists(accepted.GetHash()));

    pwalletMain->sparkWallet->FinishTasks();
    BOOST_REQUIRE(
        pwalletMain->sparkWallet->getMintMeta(mints[0].k).isUsed);

    const std::vector<GroupElement> usedTags =
        ParseSparkSpend(*accepted.tx).getUsedLTags();
    BOOST_REQUIRE_EQUAL(usedTags.size(), 1U);
    pwalletMain->sparkWallet->setCoinUnused(usedTags.front());

    const std::size_t walletSizeBeforeRejection =
        pwalletMain->mapWallet.size();
    BOOST_CHECK_EXCEPTION(
        pwalletMain->SpendAndStoreSpark(
            {{script, COIN, false}}, {}, fee, &conflictingControl),
        SparkSpendCommitFailed,
        [](const SparkSpendCommitFailed& e) {
            const std::string message(e.what());
            return message.find("txn-mempool-conflict") != std::string::npos &&
                   message.find("Spark spend creation failed") == std::string::npos;
        });
    BOOST_CHECK_EQUAL(
        pwalletMain->mapWallet.size(), walletSizeBeforeRejection);
    BOOST_CHECK(mempool.exists(accepted.GetHash()));

    COutPoint offlineOutpoint;
    BOOST_REQUIRE(GetOutPoint(
        offlineOutpoint,
        pwalletMain->sparkWallet->getCoinFromMeta(mints[1])));
    CCoinControl offlineControl;
    offlineControl.fAllowOtherInputs = false;
    offlineControl.fRequireAllInputs = true;
    offlineControl.Select(offlineOutpoint);
    pwalletMain->SetBroadcastTransactions(false);
    const std::size_t walletSizeBeforeOfflineSpend =
        pwalletMain->mapWallet.size();
    const CWalletTx offlineSpend = pwalletMain->SpendAndStoreSpark(
        {{script, COIN, false}}, {}, fee, &offlineControl);
    BOOST_CHECK_EQUAL(
        pwalletMain->mapWallet.size(), walletSizeBeforeOfflineSpend + 1);
    BOOST_CHECK(pwalletMain->GetWalletTx(offlineSpend.GetHash()));
    // fCheckTransaction still accepts locally. RelayWalletTransaction is not
    // called, so -walletbroadcast=0 does not hit its debug assertion.
    BOOST_CHECK(mempool.exists(offlineSpend.GetHash()));

    mempool.clear();
    sparkState->Reset();
}

BOOST_AUTO_TEST_CASE(spark_spend_commit_persists_outputs_before_mempool)
{
    RestoreBroadcastSetting restoreBroadcast;

    struct RestoreWriteFailure {
        ~RestoreWriteFailure()
        {
            CWallet::SetSparkOutputWriteFailureForTesting(-1);
        }
    } restoreWriteFailure;

    pwalletMain->SetBroadcastTransactions(true);

    GenerateBlocks(500);
    std::vector<CMutableTransaction> mintTransactions;
    const auto mints =
        GenerateMints({5 * COIN, 5 * COIN}, mintTransactions);
    mempool.clear();
    BOOST_REQUIRE(GenerateBlock(mintTransactions));
    GenerateBlocks(10);

    COutPoint selectedOutpoint;
    BOOST_REQUIRE(GetOutPoint(
        selectedOutpoint,
        pwalletMain->sparkWallet->getCoinFromMeta(mints[0])));
    CCoinControl coinControl;
    coinControl.fAllowOtherInputs = false;
    coinControl.fRequireAllInputs = true;
    coinControl.Select(selectedOutpoint);

    OutputCoinData privateRecipient1;
    OutputCoinData privateRecipient2;
    {
        LOCK(pwalletMain->cs_wallet);
        privateRecipient1.address =
            pwalletMain->sparkWallet->generateNewAddress();
        privateRecipient2.address =
            pwalletMain->sparkWallet->generateNewAddress();
    }
    privateRecipient1.v = COIN;
    privateRecipient1.memo = "persist-1";
    privateRecipient2.v = COIN;
    privateRecipient2.memo = "persist-2";

    CAmount fee = 0;
    CWalletTx spend = pwalletMain->CreateSparkSpendTransaction(
        {},
        {{privateRecipient1, false}, {privateRecipient2, false}},
        fee,
        &coinControl);
    BOOST_REQUIRE(spend.tx);
    BOOST_REQUIRE(spend.pendingSparkOutputRecords.size() >= 2);
    const auto pendingRecords = spend.pendingSparkOutputRecords;
    const uint256 txid = spend.GetHash();
    const std::size_t walletSizeBefore = pwalletMain->mapWallet.size();

    CWallet::SetSparkOutputWriteFailureForTesting(1);
    BOOST_CHECK_EXCEPTION(
        pwalletMain->CommitWalletTransaction(spend),
        std::runtime_error,
        [](const std::runtime_error& e) {
            const std::string message(e.what());
            return message.find("Unable to save Spark transaction output") != std::string::npos &&
                   message.find("rejected") == std::string::npos;
        });
    {
        CValidationState state;
        CReserveKey reserveKey(pwalletMain);
        BOOST_CHECK(!pwalletMain->CommitTransaction(
            spend, reserveKey, g_connman.get(), state, true));
        BOOST_CHECK_EQUAL(
            state.GetRejectReason(),
            "Unable to save Spark transaction output");
    }
    BOOST_CHECK(!mempool.exists(txid));
    BOOST_CHECK(!txpools.getStemTxPool().exists(txid));
    BOOST_CHECK_EQUAL(pwalletMain->mapWallet.size(), walletSizeBefore);
    BOOST_CHECK(!pwalletMain->GetWalletTx(txid));
    BOOST_CHECK_EQUAL(
        spend.pendingSparkOutputRecords.size(), pendingRecords.size());
    for (const auto& record : pendingRecords) {
        CSparkOutputTx output;
        BOOST_CHECK(!pwalletMain->GetSparkOutputTx(record.first, output));
    }
    BOOST_CHECK(!pwalletMain->sparkWallet->getMintMeta(mints[0].k).isUsed);

    CWallet::SetSparkOutputWriteFailureForTesting(-1);
    {
        CValidationState state;
        CReserveKey reserveKey(pwalletMain);
        BOOST_REQUIRE(pwalletMain->CommitTransaction(
            spend, reserveKey, g_connman.get(), state, true));
    }
    BOOST_CHECK(mempool.exists(txid));
    BOOST_REQUIRE(pwalletMain->GetWalletTx(txid));
    BOOST_CHECK(spend.pendingSparkOutputRecords.empty());
    std::set<std::string> foundMemos;
    for (const auto& record : pendingRecords) {
        CSparkOutputTx output;
        BOOST_REQUIRE(pwalletMain->GetSparkOutputTx(record.first, output));
        foundMemos.insert(output.memo);
    }
    BOOST_CHECK(foundMemos.count(privateRecipient1.memo));
    BOOST_CHECK(foundMemos.count(privateRecipient2.memo));

    const std::vector<GroupElement> usedTags =
        ParseSparkSpend(*spend.tx).getUsedLTags();
    BOOST_REQUIRE(!usedTags.empty());
    pwalletMain->sparkWallet->FinishTasks();
    pwalletMain->sparkWallet->setCoinUnused(usedTags.front());

    CAmount conflictFee = 0;
    CWalletTx conflicting = pwalletMain->CreateSparkSpendTransaction(
        {{script, COIN, false}}, {}, conflictFee, &coinControl);
    BOOST_REQUIRE(!conflicting.pendingSparkOutputRecords.empty());
    const auto conflictingRecords = conflicting.pendingSparkOutputRecords;
    const uint256 conflictingTxid = conflicting.GetHash();
    {
        CValidationState state;
        CReserveKey reserveKey(pwalletMain);
        BOOST_CHECK(!pwalletMain->CommitTransaction(
            conflicting, reserveKey, g_connman.get(), state, true));
    }
    BOOST_CHECK(mempool.exists(txid));
    BOOST_CHECK(!mempool.exists(conflictingTxid));
    BOOST_CHECK(!pwalletMain->GetWalletTx(conflictingTxid));
    BOOST_CHECK_EQUAL(
        conflicting.pendingSparkOutputRecords.size(),
        conflictingRecords.size());
    for (const auto& record : conflictingRecords) {
        CSparkOutputTx output;
        BOOST_CHECK(!pwalletMain->GetSparkOutputTx(record.first, output));
    }

    mempool.clear();
    sparkState->Reset();
}

BOOST_AUTO_TEST_CASE(spark_single_input_historical_batch_verification)
{
    BatchProofContainer* batch = BatchProofContainer::get_instance();
    struct ResetBatchAndActivation {
        BatchProofContainer* batch;
        RestoreSparkActivationHeights heights;
        explicit ResetBatchAndActivation(BatchProofContainer* batchIn)
            : batch(batchIn)
        {
        }
        ~ResetBatchAndActivation()
        {
            batch->init();
        }
    } reset{batch};

    // Stay below regtest nSparkSingleInputStartBlock (500) so historical
    // multi-input spends remain consensus-valid for the first check.
    GenerateBlocks(200);

    std::vector<CMutableTransaction> mintTransactions;
    const auto createdMints =
        GenerateMints({5 * COIN, 5 * COIN}, mintTransactions);
    mempool.clear();
    GenerateBlock(mintTransactions);
    GenerateBlocks(10);

    std::vector<CSparkMintMeta> selectedMints;
    for (const auto& mint : createdMints) {
        selectedMints.push_back(
            pwalletMain->sparkWallet->getMintMeta(mint.k));
    }
    BOOST_REQUIRE_EQUAL(selectedMints.size(), 2U);
    const CTransaction multiInputSpend(
        GenerateCustomSparkSpend(selectedMints, 9 * COIN));
    SpendTransaction parsedMultiInput = ParseSparkSpend(multiInputSpend);
    constexpr uint64_t groupIdAliasOffset = uint64_t{1} << 32;
    const CTransaction aliasedSpend(GenerateCustomSparkSpend(
        {selectedMints.front()}, 4 * COIN, groupIdAliasOffset));
    SpendTransaction parsedAlias = ParseSparkSpend(aliasedSpend);
    BOOST_REQUIRE_EQUAL(parsedAlias.getCoinGroupIds().size(), 1U);
    BOOST_REQUIRE_EQUAL(parsedAlias.getBlockHashes().size(), 1U);
    BOOST_CHECK_EQUAL(
        parsedAlias.getBlockHashes().begin()->first,
        parsedAlias.getCoinGroupIds().front());
    BOOST_CHECK(
        parsedAlias.getCoinGroupIds().front() >
        static_cast<uint64_t>(std::numeric_limits<int32_t>::max()));

    batch->init(BatchProofContainer::Mode::Deferred);
    CValidationState historicalState;
    CSparkTxInfo historicalInfo;
    BOOST_REQUIRE(CheckSparkTransaction(
        multiInputSpend,
        historicalState,
        multiInputSpend.GetHash(),
        false,
        chainActive.Height(),
        false,
        true,
        &historicalInfo));
    batch->finalize();
    BOOST_CHECK(batch->verify_pending());
    batch->remove(parsedMultiInput);


    // Pre-activation blocks retain the deployed 32-bit group ID
    // interpretation, including when their proofs are collected in a batch.
    CValidationState legacyAliasState;
    CSparkTxInfo legacyAliasInfo;
    BOOST_REQUIRE(CheckSparkTransaction(
        aliasedSpend,
        legacyAliasState,
        aliasedSpend.GetHash(),
        false,
        chainActive.Height(),
        false,
        true,
        &legacyAliasInfo));

    batch->init(BatchProofContainer::Mode::Deferred);
    CValidationState legacyBatchState;
    CSparkTxInfo legacyBatchInfo;
    BOOST_REQUIRE(CheckSparkTransaction(
        aliasedSpend,
        legacyBatchState,
        aliasedSpend.GetHash(),
        false,
        chainActive.Height(),
        false,
        true,
        &legacyBatchInfo));
    batch->finalize();
    BOOST_CHECK(batch->verify_pending());
    batch->remove(parsedAlias);

    // Exercise the post-single-input batch as well; it has a separate
    // collection and verification path.
    UpdateRegtestSparkSingleInputHeight(chainActive.Height());
    batch->init(BatchProofContainer::Mode::Deferred);
    CValidationState currentBatchState;
    CSparkTxInfo currentBatchInfo;
    BOOST_REQUIRE(CheckSparkTransaction(
        aliasedSpend,
        currentBatchState,
        aliasedSpend.GetHash(),
        false,
        chainActive.Height(),
        false,
        true,
        &currentBatchInfo));
    batch->finalize();
    BOOST_CHECK(batch->verify_pending());
    batch->remove(parsedAlias);

    // Upgraded mempools reject aliases before consensus activation.
    CValidationState mempoolAliasState;
    BOOST_CHECK(!CheckSparkTransaction(
        aliasedSpend,
        mempoolAliasState,
        aliasedSpend.GetHash(),
        false,
        INT_MAX,
        false,
        true,
        nullptr));
    int mempoolAliasDoS = -1;
    BOOST_REQUIRE(mempoolAliasState.IsInvalid(mempoolAliasDoS));
    BOOST_CHECK_EQUAL(mempoolAliasDoS, 0);

    UpdateRegtestSparkChaumV2Height(chainActive.Height());
    CValidationState activeAliasState;
    CSparkTxInfo activeAliasInfo;
    BOOST_CHECK(!CheckSparkTransaction(
        aliasedSpend,
        activeAliasState,
        aliasedSpend.GetHash(),
        false,
        chainActive.Height(),
        false,
        true,
        &activeAliasInfo));
    int activeAliasDoS = 0;
    BOOST_REQUIRE(activeAliasState.IsInvalid(activeAliasDoS));
    BOOST_CHECK_EQUAL(activeAliasDoS, 100);

    batch->init(BatchProofContainer::Mode::Deferred);
    CValidationState activeBatchAliasState;
    CSparkTxInfo activeBatchAliasInfo;
    BOOST_CHECK(!CheckSparkTransaction(
        aliasedSpend,
        activeBatchAliasState,
        aliasedSpend.GetHash(),
        false,
        chainActive.Height(),
        false,
        true,
        &activeBatchAliasInfo));
    batch->finalize();
    BOOST_CHECK(batch->verify_pending());

    batch->init(BatchProofContainer::Mode::Deferred);
    CValidationState activeState;
    CSparkTxInfo activeInfo;
    BOOST_CHECK(!CheckSparkTransaction(
        multiInputSpend,
        activeState,
        multiInputSpend.GetHash(),
        false,
        chainActive.Height(),
        false,
        true,
        &activeInfo));
    int activeDoS = 0;
    BOOST_REQUIRE(activeState.IsInvalid(activeDoS));
    BOOST_CHECK_EQUAL(activeDoS, 100);
}

BOOST_AUTO_TEST_CASE(recent_spark_blocks_preserve_batch_and_cache_semantics)
{
    RestoreSparkActivationHeights resetActivationHeights;
    auto* batch = BatchProofContainer::get_instance();
    struct ResetBatch {
        BatchProofContainer* batch;
        ~ResetBatch() { batch->init(); }
    } reset{batch};
    GenerateBlocks(500);

    for (auto version : {SpendTransactionVersion::V1, SpendTransactionVersion::V2}) {
        if (version == SpendTransactionVersion::V2)
            UpdateRegtestSparkChaumV2Height(chainActive.Height() + 1);

        std::vector<CMutableTransaction> mintTransactions;
        const auto mints = GenerateMints({5 * COIN, 10 * COIN}, mintTransactions);
        mempool.clear();
        BOOST_REQUIRE(GenerateBlock(mintTransactions));
        BOOST_REQUIRE_EQUAL(mints.size(), 2U);

        // These valid proofs reference the latest block, outside the wallet's
        // confirmation window. Batching must use the same consensus cover set.
        const CTransaction first = GenerateCustomSparkSpend(
            {pwalletMain->sparkWallet->getMintMeta(mints[0].k)}, COIN,
            0, version, 0, chainActive.Height());
        const CTransaction second = GenerateCustomSparkSpend(
            {pwalletMain->sparkWallet->getMintMeta(mints[1].k)}, 2 * COIN,
            0, version, 0, chainActive.Height());
        ClearSparkSpendProofCache();
        int verifications = 0;
        // Count proof work independently of the deferred-only GUI progress label.
        const bool previousPrintToConsole = fPrintToConsole;
        auto observe = LogInstance().PushBackCallback(
            [&](const std::string& message) {
                if (message.find("Spark batch verification started.") != std::string::npos)
                    ++verifications;
            });
        BOOST_SCOPE_EXIT(observe, previousPrintToConsole) {
            LogInstance().DeleteCallback(observe);
            fPrintToConsole = previousPrintToConsole;
        } BOOST_SCOPE_EXIT_END
        fPrintToConsole = true;
        auto check = [&](const CTransaction& tx, CSparkTxInfo* info) {
            CValidationState state;
            return CheckSparkTransaction(tx, state, tx.GetHash(), false,
                info ? chainActive.Height() + 1 : INT_MAX, false, true, info);
        };

        {
            LOCK(cs_main);
            batch->init(BatchProofContainer::Mode::Deferred);
            CSparkTxInfo historicalInfo;
            BOOST_REQUIRE(check(first, &historicalInfo));
            batch->finalize();
            BOOST_CHECK_EQUAL(verifications, 0);

            // Verifying a recent block must neither consume nor clear the
            // recovery marker for a separate historical pending batch.
            batch->init(BatchProofContainer::Mode::Block);
            CSparkTxInfo blockInfo;
            BOOST_REQUIRE(check(second, &blockInfo));
            BOOST_CHECK(batch->verify_block_batch());
            BOOST_CHECK_EQUAL(verifications, 1);
            BOOST_CHECK(BatchProofContainer::HasRecoveryMarker());
        }
        BOOST_CHECK(batch->verify_pending());
        BOOST_CHECK_EQUAL(verifications, 2);
        BOOST_CHECK(!BatchProofContainer::HasRecoveryMarker());

        {
            LOCK(cs_main);
            // Populate the normal mempool proof cache, then check that a
            // cached spend requires no additional per-block batch work.
            BOOST_REQUIRE(check(first, nullptr));
            batch->init(BatchProofContainer::Mode::Block);
            CSparkTxInfo cachedInfo;
            BOOST_REQUIRE(check(first, &cachedInfo));
            BOOST_CHECK(batch->verify_block_batch());
            BOOST_CHECK_EQUAL(verifications, 2);
        }
        ClearSparkSpendProofCache();

        // Exercise the real ConnectBlock path with two uncached spends.
        BOOST_REQUIRE(GenerateBlock({CMutableTransaction(first), CMutableTransaction(second)}));
        BOOST_CHECK_EQUAL(verifications, 3);
        BOOST_CHECK(batch->verify_pending());
        BOOST_CHECK_EQUAL(verifications, 3);
        BOOST_CHECK(!BatchProofContainer::HasRecoveryMarker());
    }
}

BOOST_AUTO_TEST_CASE(batched_spark_proofs_are_verified_inside_connect_block)
{
    BatchProofContainer* batch = BatchProofContainer::get_instance();
    struct ResetBatch {
        BatchProofContainer* batch;
        ~ResetBatch()
        {
            batch->init();
        }
    } reset{batch};

    GenerateBlocks(500);
    std::vector<CMutableTransaction> mintTransactions;
    GenerateMints({5 * COIN, 1 * COIN}, mintTransactions);
    mempool.clear();
    BOOST_REQUIRE(GenerateBlock(mintTransactions));
    GenerateBlocks(10);

    CMutableTransaction invalidSpend(
        GenerateSparkSpend({4 * COIN}, {}, nullptr));
    BOOST_REQUIRE(!invalidSpend.vout.empty());
    ++invalidSpend.vout.front().nValue;
    mempool.clear();

    CBlock candidate = CreateBlock({invalidSpend}, script);
    uint256 candidateHash = candidate.GetHash();
    CBlockIndex candidateIndex(candidate);
    candidateIndex.phashBlock = &candidateHash;
    candidateIndex.pprev = chainActive.Tip();
    candidateIndex.nHeight = chainActive.Height() + 1;
    // Use a recent block time so ConnectBlock verifies this block's batch.
    candidateIndex.nTime = GetSystemTimeInSeconds();

    CValidationState state;
    CCoinsViewCache view(pcoinsTip);
    {
        LOCK(cs_main);
        BOOST_CHECK(!ConnectBlock(
            candidate, state, &candidateIndex, view, ::Params(), false));
    }
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-spark-batch-proof");

    CValidationState checkOnlyState;
    CCoinsViewCache checkOnlyView(pcoinsTip);
    {
        LOCK(cs_main);
        BOOST_CHECK(!ConnectBlock(
            candidate, checkOnlyState, &candidateIndex, checkOnlyView, ::Params(), true));
    }

    // VerifyDB must avoid tip-state mutation without skipping the proof.
    CValidationState verifyState;
    CCoinsViewCache verifyView(pcoinsTip);
    {
        LOCK(cs_main);
        BOOST_CHECK(!ConnectBlock(
            candidate,
            verifyState,
            &candidateIndex,
            verifyView,
            ::Params(),
            true,
            true));
    }

    mempool.clear();
    sparkState->Reset();
}

BOOST_AUTO_TEST_CASE(abandoned_connect_block_clears_batched_spark_proofs)
{
    BatchProofContainer* batch = BatchProofContainer::get_instance();
    struct ResetBatch {
        BatchProofContainer* batch;
        ~ResetBatch()
        {
            batch->init();
        }
    } reset{batch};

    GenerateBlocks(500);
    std::vector<CMutableTransaction> mintTransactions;
    GenerateMints({5 * COIN, 1 * COIN}, mintTransactions);
    mempool.clear();
    BOOST_REQUIRE(GenerateBlock(mintTransactions));
    GenerateBlocks(10);

    CMutableTransaction invalidSpend(
        GenerateSparkSpend({4 * COIN}, {}, nullptr));
    BOOST_REQUIRE(!invalidSpend.vout.empty());
    ++invalidSpend.vout.front().nValue;

    CMutableTransaction missingInput;
    missingInput.vin.emplace_back(COutPoint(uint256S("01"), 0));
    missingInput.vout.emplace_back(1, script);
    mempool.clear();

    CBlock candidate = CreateBlock({invalidSpend, missingInput}, script);
    uint256 candidateHash = candidate.GetHash();
    CBlockIndex candidateIndex(candidate);
    candidateIndex.phashBlock = &candidateHash;
    candidateIndex.pprev = chainActive.Tip();
    candidateIndex.nHeight = chainActive.Height() + 1;
    // Old enough to enable deferred batching while ConnectBlock still fails
    // on the missing transparent input before finalize.
    candidateIndex.nTime = GetSystemTimeInSeconds() - 86401;

    CValidationState state;
    CCoinsViewCache view(pcoinsTip);
    {
        LOCK(cs_main);
        BOOST_CHECK(!ConnectBlock(
            candidate, state, &candidateIndex, view, ::Params(), false));
    }

    // Even a later finalize cannot enqueue proofs from an abandoned block.
    batch->finalize();
    BOOST_CHECK(batch->verify_pending());

    mempool.clear();
    sparkState->Reset();
}

BOOST_AUTO_TEST_CASE(verifydb_level_four_reconnects_spark_spend_and_mints)
{
    BatchProofContainer::get_instance()->init();

    GenerateBlocks(500);
    std::vector<CMutableTransaction> mintTransactions;
    GenerateMints({5 * COIN, 1 * COIN}, mintTransactions);
    mempool.clear();
    BOOST_REQUIRE(GenerateBlock(mintTransactions));
    GenerateBlocks(10);

    CMutableTransaction spend(GenerateSparkSpend({4 * COIN}, {}, nullptr));
    mempool.clear();
    BOOST_REQUIRE(GenerateBlock({spend}));

    CVerifyDB verifier;
    BOOST_CHECK(verifier.VerifyDB(::Params(), pcoinsTip, 4, 12));

    mempool.clear();
    sparkState->Reset();
}

BOOST_AUTO_TEST_CASE(spats_burn_not_counted_as_spark_spend)
{
    GenerateBlocks(500);
    std::vector<CMutableTransaction> txs;
    GenerateMints({10 * COIN, 10 * COIN}, txs);
    mempool.clear();
    BOOST_REQUIRE(GenerateBlock(txs));
    GenerateBlocks(10);

    CMutableTransaction spend(GenerateSparkSpend({1 * COIN}, {}, nullptr));
    const bool spatsActive = chainActive.Height() >= ::Params().GetConsensus().nSpatsStartBlock;
    const CAmount transparent = GetSpendTransparentAmount(CTransaction(spend), spatsActive);
    BOOST_CHECK_EQUAL(transparent, 1 * COIN);

    spend.vout.emplace_back(0, MakeSpatsBurnScript(2, 0, 10000 * COIN));

    BOOST_CHECK_EQUAL(GetSpendTransparentAmount(CTransaction(spend), spatsActive), transparent);

    mempool.clear();
    sparkState->Reset();
}

BOOST_AUTO_TEST_CASE(spats_burn_failures_are_scored)
{
    GenerateBlocks(500);
    std::vector<CMutableTransaction> txs;
    GenerateMints({10 * COIN, 10 * COIN}, txs);
    mempool.clear();
    BOOST_REQUIRE(GenerateBlock(txs));
    GenerateBlocks(10);

    const auto burnScript = [](uint64_t assetType, uint64_t identifier, CAmount amount = COIN) {
        return MakeSpatsBurnScript(assetType, identifier, amount);
    };
    const auto reasonAt = [](const CMutableTransaction& tx, int height) {
        CValidationState state;
        CSparkTxInfo info;
        const bool ok = CheckSparkTransaction(
            CTransaction(tx), state, tx.GetHash(), false, height, false, true, &info);
        return std::make_pair(ok, state.GetRejectReason());
    };
    const auto rejected = [&](const CMutableTransaction& tx, const char* reason) {
        const int below = chainActive.Height();
        const auto early = reasonAt(tx, below);
        BOOST_CHECK(!early.first);
        BOOST_CHECK_NE(early.second, reason);
        const auto active = reasonAt(tx, ::Params().GetConsensus().nSpatsStartBlock);
        BOOST_CHECK(!active.first);
        BOOST_CHECK_EQUAL(active.second, reason);
    };

    // One spend is enough. Each call selects the confirmed coins, and the
    // private change is not confirmed yet, so a second call has no funds.
    CMutableTransaction spend(GenerateSparkSpend({1 * COIN}, {}, nullptr));

    CMutableTransaction duplicate = spend;
    duplicate.vout.emplace_back(0, burnScript(2, 0));
    duplicate.vout.emplace_back(0, burnScript(2, 0));
    rejected(duplicate, "CheckSparkSpendTransaction: multiple spats burn outputs");

    CMutableTransaction badIdentifier = spend;
    badIdentifier.vout.emplace_back(0, burnScript(2, 1));
    rejected(badIdentifier, "CheckSparkSpendTransaction: spats burn identifier is not zero");

    CMutableTransaction valued = spend;
    valued.vout.emplace_back(COIN, burnScript(2, 0));
    rejected(valued, "bad-spats-burn-nvalue");

    CMutableTransaction truncated = spend;
    CScript shortBurn;
    shortBurn << OP_SPATSBURN;
    truncated.vout.emplace_back(0, shortBurn);
    rejected(truncated, "CheckSparkSpendTransaction: invalid spats burn output");

    mempool.clear();
    sparkState->Reset();
}

BOOST_AUTO_TEST_CASE(verifydb_checks_spats_mint)
{
    GenerateBlocks(2000);
    BOOST_REQUIRE(IsSpatsStarted());

    pwalletMain->SetBroadcastTransactions(true);
    std::vector<CMutableTransaction> txs;
    GenerateMints({10 * COIN, 10 * COIN, 10 * COIN}, txs);
    mempool.clear();
    BOOST_REQUIRE(GenerateBlock(txs));
    GenerateBlocks(10);

    const uint64_t assetType = RegisterSparkAsset("VERIFYMINT");
    auto address = pwalletMain->sparkWallet->getDefaultAddress();
    spark::MintedCoinData minted;
    minted.address = address;
    minted.v = 100 * 10000;
    minted.memo = "";
    minted.a = Scalar(assetType);
    minted.iota = Scalar(uint64_t(0));
    CAmount fee;
    CMutableTransaction mintTx(
        pwalletMain->sparkWallet->CreateSpatsMintTransaction({minted, address}, fee));

    const auto findMint = [](CMutableTransaction& tx) {
        return std::find_if(tx.vout.begin(), tx.vout.end(), [](const CTxOut& output) {
            return output.scriptPubKey.IsSpatsMint();
        });
    };
    const auto containsAssetCoin = [&](const CSparkTxInfo& info) {
        for (const spark::Coin& coin : info.mints) {
            if (coin.a == minted.a && coin.v == minted.v)
                return true;
        }
        return false;
    };

    CValidationState state;
    CSparkTxInfo info;
    BOOST_CHECK(CheckSparkTransaction(
        CTransaction(mintTx),
        state,
        mintTx.GetHash(),
        true,
        chainActive.Height() + 1,
        false,
        true,
        &info));
    BOOST_CHECK(containsAssetCoin(info));

    CMutableTransaction tampered = mintTx;
    auto mintOutput = findMint(tampered);
    BOOST_REQUIRE(mintOutput != tampered.vout.end());
    const size_t proofSize = spark::OwnershipProof::memoryRequired();
    BOOST_REQUIRE(mintOutput->scriptPubKey.size() > 1 + proofSize);
    mintOutput->scriptPubKey[mintOutput->scriptPubKey.size() - proofSize - 1] ^= 1;
    CValidationState tamperedState;
    CSparkTxInfo tamperedInfo;
    BOOST_CHECK(!CheckSparkTransaction(
        CTransaction(tampered),
        tamperedState,
        tampered.GetHash(),
        true,
        chainActive.Height() + 1,
        false,
        true,
        &tamperedInfo));

    mempool.clear();
    BOOST_REQUIRE(GenerateBlock({mintTx}));
    {
        spark::MintTransaction parsed(spark::Params::get_default());
        spark::OwnershipProof parsedProof;
        const auto output = findMint(mintTx);
        BOOST_REQUIRE(output != mintTx.vout.end());
        ParseSpatsMintTransaction(output->scriptPubKey, parsed, parsedProof);
        std::vector<spark::Coin> coins;
        parsed.getCoins(coins);
        BOOST_REQUIRE_EQUAL(coins.size(), 1U);
        BOOST_CHECK(sparkState->HasCoin(coins.front()));
    }
    CVerifyDB verifier;
    BOOST_CHECK(verifier.VerifyDB(::Params(), pcoinsTip, 4, 20));
    BOOST_CHECK_EQUAL(
        sparkState->GetAssetState().GetCirculatingSupply(assetType, 0), minted.v);

    mempool.clear();
    sparkState->Reset();
}

BOOST_AUTO_TEST_CASE(verifydb_rejects_invalid_standalone_spark_mint)
{
    BatchProofContainer::get_instance()->init();

    GenerateBlocks(500);

    std::vector<CMutableTransaction> mintTransactions;
    GenerateMints({5 * COIN}, mintTransactions);
    BOOST_REQUIRE_EQUAL(mintTransactions.size(), 1U);
    mempool.clear();

    CMutableTransaction invalidMint(mintTransactions.front());
    auto mintOutput = std::find_if(
        invalidMint.vout.begin(),
        invalidMint.vout.end(),
        [](const CTxOut& output) {
            return output.scriptPubKey.IsSparkMint();
        });
    BOOST_REQUIRE(mintOutput != invalidMint.vout.end());
    BOOST_REQUIRE(mintOutput->scriptPubKey.size() > 1U);
    mintOutput->scriptPubKey.back() ^= 1;

    const CTransaction invalidTransaction(invalidMint);
    CValidationState state;
    CSparkTxInfo info;
    BOOST_CHECK(!CheckSparkTransaction(
        invalidTransaction,
        state,
        invalidTransaction.GetHash(),
        true,
        chainActive.Height() + 1,
        false,
        true,
        &info));
}

BOOST_AUTO_TEST_CASE(verifydb_rejects_same_block_spark_double_spend)
{
    BatchProofContainer::get_instance()->init();

    GenerateBlocks(500);
    std::vector<CMutableTransaction> mintTransactions;
    const auto mints = GenerateMints({5 * COIN, 1 * COIN}, mintTransactions);
    mempool.clear();
    BOOST_REQUIRE(GenerateBlock(mintTransactions));
    GenerateBlocks(10);

    CCoinControl coinControl;
    const auto mintOutput = std::find_if(
        mintTransactions[0].vout.begin(),
        mintTransactions[0].vout.end(),
        [](const CTxOut& output) { return output.scriptPubKey.IsSparkMint(); });
    BOOST_REQUIRE(mintOutput != mintTransactions[0].vout.end());
    coinControl.Select(COutPoint(
        mintTransactions[0].GetHash(),
        std::distance(mintTransactions[0].vout.begin(), mintOutput)));

    const CMutableTransaction firstSpend(
        GenerateSparkSpend({1 * COIN}, {}, &coinControl));
    pwalletMain->sparkWallet->FinishTasks();
    CSparkMintMeta mintMeta =
        pwalletMain->sparkWallet->getMintMeta(mints[0].k);
    BOOST_REQUIRE(mintMeta != CSparkMintMeta());
    mintMeta.isUsed = false;
    pwalletMain->sparkWallet->updateMintInMemory(mintMeta);
    // Construct a duplicate without committing it. SpendAndStoreSpark now
    // rejects the mempool conflict, while this test needs both transactions
    // to exercise block-level VerifyDB rejection.
    CAmount duplicateFee = 0;
    CWalletTx duplicateWalletTx = pwalletMain->CreateSparkSpendTransaction(
        {{script, COIN, false}}, {}, duplicateFee, &coinControl);
    BOOST_REQUIRE(duplicateWalletTx.tx);
    const CMutableTransaction duplicateSpend(*duplicateWalletTx.tx);
    mempool.clear();

    BOOST_REQUIRE(firstSpend.GetHash() != duplicateSpend.GetHash());
    BOOST_REQUIRE(
        ParseSparkSpend(firstSpend).getUsedLTags() ==
        ParseSparkSpend(duplicateSpend).getUsedLTags());

    CBlock candidate = CreateBlock({firstSpend, duplicateSpend}, script);
    uint256 candidateHash = candidate.GetHash();
    CBlockIndex candidateIndex(candidate);
    candidateIndex.phashBlock = &candidateHash;
    candidateIndex.pprev = chainActive.Tip();
    candidateIndex.nHeight = chainActive.Height() + 1;

    CValidationState state;
    CCoinsViewCache view(pcoinsTip);
    {
        LOCK(cs_main);
        BOOST_CHECK(!ConnectBlock(
            candidate,
            state,
            &candidateIndex,
            view,
            ::Params(),
            true,
            true));
    }

    mempool.clear();
    sparkState->Reset();
}

// A Spats mint used to record its txid before the spend-tag check. A block
// could then contain an ordinary Spark spend and a distinct Spats mint that
// spends the same coin; the duplicate tag was collapsed in the block map.
BOOST_AUTO_TEST_CASE(same_block_spats_mint_cannot_reuse_spark_tag)
{
    BatchProofContainer::get_instance()->init();
    RestoreBroadcastSetting restoreBroadcast;
    pwalletMain->SetBroadcastTransactions(true);

    GenerateBlocks(2000);
    BOOST_REQUIRE(IsSpatsStarted());

    std::vector<CMutableTransaction> fundingTxs;
    GenerateMints({10 * COIN, 10 * COIN}, fundingTxs);
    mempool.clear();
    BOOST_REQUIRE(GenerateBlock(fundingTxs));
    GenerateBlocks(10);

    const uint64_t assetType = RegisterSparkAsset("DUPTAG", 10000000);

    std::vector<CMutableTransaction> victimTxs;
    GenerateMints({10 * COIN}, victimTxs);
    mempool.clear();
    BOOST_REQUIRE(GenerateBlock(victimTxs));
    GenerateBlocks(10);

    const auto victimMint = std::find_if(
        victimTxs[0].vout.begin(),
        victimTxs[0].vout.end(),
        [](const CTxOut& output) { return output.scriptPubKey.IsSparkMint(); });
    BOOST_REQUIRE(victimMint != victimTxs[0].vout.end());
    CCoinControl coinControl;
    coinControl.Select(COutPoint(
        victimTxs[0].GetHash(),
        std::distance(victimTxs[0].vout.begin(), victimMint)));

    CAmount fee = 0;
    CWalletTx ordinaryWalletTx = pwalletMain->CreateSparkSpendTransaction(
        {{script, 1 * COIN, false}}, {}, fee, &coinControl);
    BOOST_REQUIRE(ordinaryWalletTx.tx);
    const CTransaction ordinary(*ordinaryWalletTx.tx);

    auto address = pwalletMain->sparkWallet->getDefaultAddress();
    spark::MintedCoinData minted;
    minted.address = address;
    minted.v = 100 * 10000;
    minted.memo = "";
    minted.a = Scalar(assetType);
    minted.iota = Scalar(uint64_t(0));
    CWalletTx spatsWalletTx = pwalletMain->sparkWallet->CreateSpatsMintTransaction(
        {minted, address}, fee, &coinControl);
    BOOST_REQUIRE(spatsWalletTx.tx);
    const CTransaction spats(*spatsWalletTx.tx);

    BOOST_REQUIRE(ordinary.GetHash() != spats.GetHash());
    BOOST_REQUIRE(!ordinary.IsSpatsMint());
    BOOST_REQUIRE(spats.IsSpatsMint());
    BOOST_REQUIRE(spats.IsSparkSpend());
    BOOST_REQUIRE(IsSpatsSpendTransaction(spats));
    const auto ordinaryTags = GetSparkUsedTags(ordinary);
    const auto spatsTags = GetSparkUsedTags(spats);
    BOOST_REQUIRE_EQUAL(ordinaryTags.size(), 1U);
    BOOST_REQUIRE(ordinaryTags == spatsTags);
    const int blockHeight = chainActive.Height() + 1;
    const auto checkAtTip = [&](const CTransaction& tx, CSparkTxInfo& info, CValidationState& state) {
        return CheckSparkTransaction(
            tx, state, tx.GetHash(), false, blockHeight, false, true, &info);
    };

    {
        CSparkTxInfo info;
        CValidationState state;
        BOOST_REQUIRE(checkAtTip(ordinary, info, state));
    }
    {
        CSparkTxInfo info;
        CValidationState state;
        BOOST_REQUIRE(checkAtTip(spats, info, state));
        BOOST_CHECK(CheckAssetTx(CMutableTransaction(spats)));
    }

    CSparkTxInfo blockInfo;
    CValidationState ordinaryState;
    BOOST_REQUIRE(checkAtTip(ordinary, blockInfo, ordinaryState));
    CValidationState spatsState;
    BOOST_CHECK(!checkAtTip(spats, blockInfo, spatsState));
    BOOST_CHECK_EQUAL(spatsState.GetRejectReason(), "bad-spark-linking-tag-duplicate");

    {
        CReserveKey reserveKey(pwalletMain);
        CValidationState commitState;
        BOOST_REQUIRE(pwalletMain->CommitTransaction(
            ordinaryWalletTx, reserveKey, g_connman.get(), commitState, true));
        LOCK(cs_main);
        CValidationState mempoolState;
        BOOST_CHECK(!AcceptToMemoryPool(
            mempool, mempoolState, spatsWalletTx.tx, false, nullptr));
        BOOST_CHECK_EQUAL(mempoolState.GetRejectReason(), "txn-mempool-conflict");
    }
    mempool.clear();

    const auto connectCandidate = [&](const CBlock& candidate, CValidationState& state) {
        uint256 hash = candidate.GetHash();
        CBlockIndex index(candidate);
        index.phashBlock = &hash;
        index.pprev = chainActive.Tip();
        index.nHeight = chainActive.Height() + 1;
        CCoinsViewCache view(pcoinsTip);
        LOCK(cs_main);
        return ConnectBlock(candidate, state, &index, view, ::Params(), true);
    };

    const CBlock attacked = CreateBlock(
        {CMutableTransaction(ordinary), CMutableTransaction(spats)}, script);
    CValidationState attackedState;
    BOOST_CHECK(!connectCandidate(attacked, attackedState));
    BOOST_CHECK_EQUAL(attackedState.GetRejectReason(), "bad-txns-zerocoin");
    BOOST_CHECK(!sparkState->IsUsedLTag(ordinaryTags.front()));
    BOOST_CHECK_EQUAL(sparkState->GetAssetState().GetCirculatingSupply(assetType, 0), 0);

    const CBlock mintOnly = CreateBlock({CMutableTransaction(spats)}, script);
    CValidationState mintState;
    BOOST_CHECK_MESSAGE(
        connectCandidate(mintOnly, mintState), mintState.GetRejectReason());
    BOOST_CHECK_EQUAL(sparkState->GetAssetState().GetCirculatingSupply(assetType, 0), 0);

    mempool.clear();
    sparkState->Reset();
}

BOOST_AUTO_TEST_CASE(verifydb_rejects_cross_block_spark_double_spend)
{
    BatchProofContainer::get_instance()->init();

    GenerateBlocks(500);
    std::vector<CMutableTransaction> mintTransactions;
    const auto mints = GenerateMints({5 * COIN, 1 * COIN}, mintTransactions);
    mempool.clear();
    BOOST_REQUIRE(GenerateBlock(mintTransactions));
    GenerateBlocks(10);

    CCoinControl coinControl;
    const auto mintOutput = std::find_if(
        mintTransactions[0].vout.begin(),
        mintTransactions[0].vout.end(),
        [](const CTxOut& output) { return output.scriptPubKey.IsSparkMint(); });
    BOOST_REQUIRE(mintOutput != mintTransactions[0].vout.end());
    coinControl.Select(COutPoint(
        mintTransactions[0].GetHash(),
        std::distance(mintTransactions[0].vout.begin(), mintOutput)));

    const CTransaction firstSpend(
        GenerateSparkSpend({1 * COIN}, {}, &coinControl));
    pwalletMain->sparkWallet->FinishTasks();
    CSparkMintMeta mintMeta =
        pwalletMain->sparkWallet->getMintMeta(mints[0].k);
    BOOST_REQUIRE(mintMeta != CSparkMintMeta());
    mintMeta.isUsed = false;
    pwalletMain->sparkWallet->updateMintInMemory(mintMeta);
    // Construct a duplicate without committing it. SpendAndStoreSpark now
    // rejects the mempool conflict, while this test needs both transactions
    // to exercise VerifyDB rejection.
    CAmount duplicateFee = 0;
    CWalletTx duplicateWalletTx = pwalletMain->CreateSparkSpendTransaction(
        {{script, COIN, false}}, {}, duplicateFee, &coinControl);
    BOOST_REQUIRE(duplicateWalletTx.tx);
    const CTransaction duplicateSpend(*duplicateWalletTx.tx);
    mempool.clear();

    BOOST_REQUIRE(
        ParseSparkSpend(firstSpend).getUsedLTags() ==
        ParseSparkSpend(duplicateSpend).getUsedLTags());

    CSparkVerifyDBContext verifyContext(chainActive.Tip());
    CSparkTxInfo firstInfo;
    CValidationState firstState;
    BOOST_REQUIRE(CheckSparkTransaction(
        firstSpend,
        firstState,
        firstSpend.GetHash(),
        true,
        chainActive.Height() + 1,
        false,
        true,
        &firstInfo));

    CBlockIndex firstSpendIndex;
    firstSpendIndex.pprev = chainActive.Tip();
    firstSpendIndex.nHeight = chainActive.Height() + 1;
    firstSpendIndex.ensurePrivacyData().spentLTags = firstInfo.spentLTags;
    verifyContext.AddBlock(&firstSpendIndex);

    CSparkTxInfo duplicateInfo;
    CValidationState duplicateState;
    BOOST_CHECK(!CheckSparkTransaction(
        duplicateSpend,
        duplicateState,
        duplicateSpend.GetHash(),
        true,
        chainActive.Height() + 2,
        false,
        true,
        &duplicateInfo));

    mempool.clear();
    sparkState->Reset();
}

BOOST_AUTO_TEST_CASE(spark_single_input_block_boundary_and_reorg)
{
    RestoreSparkActivationHeights resetActivationHeights;

    GenerateBlocks(500);
    std::vector<CMutableTransaction> mintTransactions;
    const auto createdMints = GenerateMints(
        {5 * COIN, 5 * COIN, 5 * COIN, 5 * COIN, 10 * COIN},
        mintTransactions);
    mempool.clear();
    GenerateBlock(mintTransactions);
    GenerateBlocks(10);

    std::vector<CSparkMintMeta> fiveCoinMints;
    for (const auto& mint : createdMints) {
        if (mint.v == 5 * COIN) {
            fiveCoinMints.push_back(
                pwalletMain->sparkWallet->getMintMeta(mint.k));
        }
    }
    BOOST_REQUIRE_EQUAL(fiveCoinMints.size(), 4U);

    const CTransaction historicalMultiInput =
        GenerateCustomSparkSpend(
            {fiveCoinMints[0], fiveCoinMints[1]}, 9 * COIN);
    const CTransaction activeMultiInput =
        GenerateCustomSparkSpend(
            {fiveCoinMints[2], fiveCoinMints[3]}, 9 * COIN);
    const CTransaction activeSingleInput(
        GenerateSparkSpend({4 * COIN}, {}, nullptr));
    mempool.clear();

    const int baseHeight = chainActive.Height();
    const int activationHeight = baseHeight + 2;
    UpdateRegtestSparkSingleInputHeight(activationHeight);

    BOOST_CHECK(IsSparkSpendFormatAllowed(
        historicalMultiInput, activationHeight - 1));
    BOOST_CHECK(!IsSparkSpendFormatAllowed(
        historicalMultiInput, activationHeight));
    BOOST_CHECK(IsSparkSpendFormatAllowed(
        activeSingleInput, activationHeight));

    TestMemPoolEntryHelper mempoolEntry;
    mempool.addUnchecked(
        historicalMultiInput.GetHash(),
        mempoolEntry.Height(baseHeight).FromTx(historicalMultiInput));
    BOOST_REQUIRE(mempool.exists(historicalMultiInput.GetHash()));
    {
        LOCK(cs_main);
        mempool.removeForReorg(
            pcoinsTip, activationHeight - 1, LOCKTIME_VERIFY_SEQUENCE);
    }
    BOOST_CHECK(mempool.exists(historicalMultiInput.GetHash()));
    {
        LOCK(cs_main);
        mempool.removeForReorg(
            pcoinsTip, activationHeight, LOCKTIME_VERIFY_SEQUENCE);
    }
    BOOST_CHECK(!mempool.exists(historicalMultiInput.GetHash()));

    CBlockIndex* historicalIndex =
        GenerateBlock({CMutableTransaction(historicalMultiInput)});
    BOOST_REQUIRE(historicalIndex);
    BOOST_REQUIRE_EQUAL(chainActive.Height(), activationHeight - 1);
    const CBlock historicalBlock = GetCBlock(historicalIndex);

    BOOST_CHECK(!GenerateBlock({CMutableTransaction(activeMultiInput)}));
    BOOST_CHECK_EQUAL(chainActive.Height(), activationHeight - 1);

    CBlockIndex* activationIndex =
        GenerateBlock({CMutableTransaction(activeSingleInput)});
    BOOST_REQUIRE(activationIndex);
    BOOST_REQUIRE_EQUAL(chainActive.Height(), activationHeight);
    const CBlock activationBlock = GetCBlock(activationIndex);

    BOOST_REQUIRE(DisconnectBlocks(2));
    BOOST_REQUIRE_EQUAL(chainActive.Height(), baseHeight);

    const auto reconnect = [](const CBlock& block) {
        CValidationState state;
        const auto shared = std::make_shared<const CBlock>(block);
        BOOST_REQUIRE(ActivateBestChain(state, ::Params(), shared));
    };

    // Supplying the first disconnected block lets ActivateBestChain reconnect
    // the known two-block branch across the boundary in one activation step.
    reconnect(historicalBlock);
    BOOST_CHECK_EQUAL(chainActive.Height(), activationHeight);
    BOOST_CHECK(chainActive.Tip()->GetBlockHash() == activationBlock.GetHash());
}

BOOST_AUTO_TEST_CASE(spark_proof_cache_is_invalidated_on_cover_set_reorg)
{
    RestoreBroadcastSetting restoreBroadcast;
    pwalletMain->SetBroadcastTransactions(true);

    ClearSparkSpendProofCache();
    GenerateBlocks(500);

    std::vector<CMutableTransaction> firstMintTransactions;
    GenerateMints({5 * COIN}, firstMintTransactions);
    mempool.clear();
    CBlockIndex* firstMintIndex = GenerateBlock(firstMintTransactions);
    BOOST_REQUIRE(firstMintIndex);
    GenerateBlocks(10);

    std::vector<CMutableTransaction> secondMintTransactions;
    GenerateMints({5 * COIN}, secondMintTransactions);
    mempool.clear();
    CBlockIndex* secondMintIndex = GenerateBlock(secondMintTransactions);
    BOOST_REQUIRE(secondMintIndex);
    GenerateBlocks(10);

    const CTransaction spend = GenerateSparkSpend({4 * COIN}, {}, nullptr);
    SpendTransaction parsed = ParseSparkSpend(spend);
    const auto references = parsed.getBlockHashes();
    BOOST_REQUIRE_EQUAL(references.size(), 1U);
    BOOST_REQUIRE(references.begin()->second == secondMintIndex->GetBlockHash());

    // Mempool validation populates the proof cache for the two-coin cover set.
    CValidationState mempoolState;
    BOOST_REQUIRE(CheckSparkTransaction(
        spend,
        mempoolState,
        spend.GetHash(),
        false,
        INT_MAX,
        false,
        true,
        nullptr));
    BOOST_CHECK_EQUAL(GetSparkSpendProofCacheSize(), 1U);

    CMutableTransaction invalidSpend(spend);
    BOOST_REQUIRE(!invalidSpend.vout.empty());
    ++invalidSpend.vout.front().nValue;
    CValidationState invalidState;
    BOOST_CHECK(!CheckSparkTransaction(
        CTransaction(invalidSpend),
        invalidState,
        invalidSpend.GetHash(),
        false,
        INT_MAX,
        false,
        true,
        nullptr));
    BOOST_CHECK_EQUAL(GetSparkSpendProofCacheSize(), 1U);

    BOOST_REQUIRE(mempool.exists(spend.GetHash()));
    mempool.removeRecursive(spend);
    BOOST_CHECK_EQUAL(GetSparkSpendProofCacheSize(), 0U);

    CValidationState recacheState;
    BOOST_REQUIRE(CheckSparkTransaction(
        spend,
        recacheState,
        spend.GetHash(),
        false,
        INT_MAX,
        false,
        true,
        nullptr));
    BOOST_CHECK_EQUAL(GetSparkSpendProofCacheSize(), 1U);

    // Remove the referenced cover-set block while leaving the first mint and
    // group active. Validation must recompute the result for the new context.
    const int disconnectCount =
        chainActive.Height() - secondMintIndex->nHeight + 1;
    BOOST_REQUIRE_GT(disconnectCount, 0);
    BOOST_REQUIRE(DisconnectBlocks(disconnectCount));
    BOOST_REQUIRE(chainActive.Height() >= firstMintIndex->nHeight);
    BOOST_CHECK_EQUAL(GetSparkSpendProofCacheSize(), 0U);

    CValidationState reorgState;
    CSparkTxInfo reorgInfo;
    BOOST_CHECK(!CheckSparkTransaction(
        spend,
        reorgState,
        spend.GetHash(),
        false,
        chainActive.Height() + 1,
        false,
        true,
        &reorgInfo));

    mempool.clear();
    sparkState->Reset();
}

BOOST_AUTO_TEST_CASE(spark_unknown_cover_set_reference_is_not_mempool_admissible)
{
    RestoreSparkActivationHeights resetActivationHeights;
    struct RestoreSparkGroupLimits {
        CSparkState* state;
        CSparkState original;

        explicit RestoreSparkGroupLimits(CSparkState* stateIn)
            : state(stateIn), original()
        {
            original.CopyFrom(*state);
            CSparkState limited(3, 1);
            state->CopyFrom(limited);
        }

        ~RestoreSparkGroupLimits()
        {
            state->Reset();
            state->CopyFrom(original);
        }
    } resetGroupLimits{sparkState};

    GenerateBlocks(500);

    std::vector<CMutableTransaction> mintTransactions;
    const auto createdMints =
        GenerateMints({5 * COIN, 1 * COIN, 1 * COIN, 1 * COIN}, mintTransactions);
    BOOST_REQUIRE_EQUAL(mintTransactions.size(), 4U);
    mempool.clear();
    BOOST_REQUIRE(GenerateBlock({mintTransactions[0], mintTransactions[1]}));
    GenerateBlocks(10);

    const auto fiveCoinMint = std::find_if(
        createdMints.begin(), createdMints.end(),
        [](const CSparkMintMeta& mint) { return mint.v == 5 * COIN; });
    BOOST_REQUIRE(fiveCoinMint != createdMints.end());
    const CSparkMintMeta confirmedFiveCoinMint =
        pwalletMain->sparkWallet->getMintMeta(fiveCoinMint->k);
    BOOST_REQUIRE_EQUAL(confirmedFiveCoinMint.nId, 1);

    const CTransaction spend = GenerateCustomSparkSpend(
        {confirmedFiveCoinMint}, 4 * COIN);
    SpendTransaction parsed = ParseSparkSpend(spend);
    auto references = parsed.getBlockHashes();
    BOOST_REQUIRE_EQUAL(references.size(), 1U);

    BOOST_REQUIRE(GenerateBlock({mintTransactions[2]}));
    BOOST_REQUIRE(GenerateBlock({mintTransactions[3]}));
    GenerateBlocks(10);
    BOOST_REQUIRE_EQUAL(sparkState->GetLatestCoinID(), 2);

    std::vector<CSparkMintMeta> confirmedMints;
    for (const auto& mint : createdMints) {
        confirmedMints.push_back(
            pwalletMain->sparkWallet->getMintMeta(mint.k));
    }
    const auto groupTwoMint = std::find_if(
        confirmedMints.begin(), confirmedMints.end(),
        [](const CSparkMintMeta& mint) { return mint.nId == 2; });
    BOOST_REQUIRE(groupTwoMint != confirmedMints.end());

    const CTransaction extraReference = GenerateCustomSparkSpend(
        {*groupTwoMint},
        COIN / 2,
        0,
        SpendTransactionVersion::V1,
        1);
    SpendTransaction extraReferenceParsed = ParseSparkSpend(extraReference);
    BOOST_REQUIRE_EQUAL(extraReferenceParsed.getCoinGroupIds().size(), 1U);
    BOOST_REQUIRE_EQUAL(extraReferenceParsed.getBlockHashes().size(), 2U);
    for (const auto& reference : extraReferenceParsed.getBlockHashes()) {
        CSparkState::SparkCoinGroupInfo group;
        BOOST_REQUIRE(sparkState->GetCoinGroupInfo(
            static_cast<int>(reference.first), group));
    }

    const std::size_t proofCacheSize = GetSparkSpendProofCacheSize();
    CValidationState extraReferenceMempoolState;
    BOOST_CHECK(!CheckSparkTransaction(
        extraReference,
        extraReferenceMempoolState,
        extraReference.GetHash(),
        false,
        INT_MAX,
        false,
        true,
        nullptr));
    int dos = -1;
    BOOST_REQUIRE(extraReferenceMempoolState.IsInvalid(dos));
    BOOST_CHECK_EQUAL(dos, 0);
    BOOST_CHECK_EQUAL(
        extraReferenceMempoolState.GetRejectCode(), REJECT_NONSTANDARD);
    BOOST_CHECK_EQUAL(
        extraReferenceMempoolState.GetRejectReason(),
        "CheckSparkSpendTransaction: invalid cover set references");
    BOOST_CHECK_EQUAL(GetSparkSpendProofCacheSize(), proofCacheSize);

    CDataStream decodedPayload(
        spend.vExtraPayload, SER_NETWORK, PROTOCOL_VERSION);
    std::vector<uint64_t> ids;
    std::map<uint64_t, uint256> matchingReferences;
    uint64_t fee;
    std::vector<GroupElement> S1, C1, tags;
    std::vector<GrootleProof> grootleProofs;
    ChaumProofV1 chaumProof;
    SchnorrProof balanceProof;
    BPPlusProof rangeProof;
    decodedPayload >> ids >> matchingReferences >> fee >> S1 >> C1 >> tags >>
        grootleProofs >> chaumProof >> balanceProof >> rangeProof;
    BOOST_REQUIRE(decodedPayload.empty());
    BOOST_REQUIRE_EQUAL(ids.size(), 1U);
    BOOST_REQUIRE_EQUAL(tags.size(), 1U);
    ids.push_back(ids.front());
    BOOST_REQUIRE_EQUAL(matchingReferences.size(), 1U);

    CDataStream mismatchedPayload(SER_NETWORK, PROTOCOL_VERSION);
    mismatchedPayload << ids << matchingReferences << fee << S1 << C1 << tags <<
        grootleProofs << chaumProof << balanceProof << rangeProof;
    CMutableTransaction mismatchedDimensions(spend);
    mismatchedDimensions.vExtraPayload.assign(
        mismatchedPayload.begin(), mismatchedPayload.end());

    CValidationState mismatchedDimensionsState;
    BOOST_CHECK(!CheckSparkTransaction(
        CTransaction(mismatchedDimensions),
        mismatchedDimensionsState,
        mismatchedDimensions.GetHash(),
        false,
        INT_MAX,
        false,
        true,
        nullptr));
    BOOST_REQUIRE(mismatchedDimensionsState.IsInvalid(dos));
    BOOST_CHECK_EQUAL(dos, 0);
    BOOST_CHECK_EQUAL(
        mismatchedDimensionsState.GetRejectReason(),
        "CheckSparkSpendTransaction: invalid cover set references");

    references.begin()->second = uint256S("01");
    parsed.setBlockHashes(references);

    CDataStream payload(SER_NETWORK, PROTOCOL_VERSION);
    payload << parsed;
    CMutableTransaction unknownReference(spend);
    unknownReference.vExtraPayload.assign(payload.begin(), payload.end());

    CValidationState state;
    BOOST_CHECK(!CheckSparkTransaction(
        CTransaction(unknownReference),
        state,
        unknownReference.GetHash(),
        false,
        INT_MAX,
        false,
        true,
        nullptr));
    BOOST_REQUIRE(state.IsInvalid(dos));
    BOOST_CHECK_EQUAL(dos, 0);

    auto unavailableReferences = parsed.getBlockHashes();
    BOOST_REQUIRE_EQUAL(unavailableReferences.size(), 1U);
    const uint256 referenceHash = unavailableReferences.begin()->second;
    unavailableReferences.clear();
    unavailableReferences.emplace(
        static_cast<uint64_t>(sparkState->GetLatestCoinID()) + 1,
        referenceHash);
    parsed.setBlockHashes(unavailableReferences);
    CDataStream unavailablePayload(SER_NETWORK, PROTOCOL_VERSION);
    unavailablePayload << parsed;
    CMutableTransaction unavailableGroup(spend);
    unavailableGroup.vExtraPayload.assign(
        unavailablePayload.begin(), unavailablePayload.end());

    CValidationState unavailableState;
    BOOST_CHECK(!CheckSparkTransaction(
        CTransaction(unavailableGroup),
        unavailableState,
        unavailableGroup.GetHash(),
        false,
        INT_MAX,
        false,
        true,
        nullptr));
    BOOST_REQUIRE(unavailableState.IsInvalid(dos));
    BOOST_CHECK_EQUAL(dos, 0);

    unavailableReferences.clear();
    unavailableReferences.emplace(
        static_cast<uint64_t>(std::numeric_limits<int>::max()) + 1,
        referenceHash);
    parsed.setBlockHashes(unavailableReferences);
    CDataStream outOfRangePayload(SER_NETWORK, PROTOCOL_VERSION);
    outOfRangePayload << parsed;
    CMutableTransaction outOfRangeGroup(spend);
    outOfRangeGroup.vExtraPayload.assign(
        outOfRangePayload.begin(), outOfRangePayload.end());

    CValidationState outOfRangeState;
    BOOST_CHECK(!CheckSparkTransaction(
        CTransaction(outOfRangeGroup),
        outOfRangeState,
        outOfRangeGroup.GetHash(),
        false,
        INT_MAX,
        false,
        true,
        nullptr));
    BOOST_REQUIRE(outOfRangeState.IsInvalid(dos));
    BOOST_CHECK_EQUAL(dos, 0);

    const int activationHeight = chainActive.Height() + 1;
    const int exactReferencesHeight = activationHeight + 1;
    UpdateRegtestSparkSingleInputHeight(activationHeight);
    UpdateRegtestSparkChaumV2Height(exactReferencesHeight);

    BatchProofContainer* batch = BatchProofContainer::get_instance();
    batch->init();
    CValidationState legacyExtraReferenceState;
    CSparkTxInfo legacyExtraReferenceInfo;
    BOOST_REQUIRE(CheckSparkTransaction(
        extraReference,
        legacyExtraReferenceState,
        extraReference.GetHash(),
        false,
        activationHeight,
        false,
        true,
        &legacyExtraReferenceInfo));

    batch->init(BatchProofContainer::Mode::Deferred);
    CValidationState legacyBatchedExtraReferenceState;
    CSparkTxInfo legacyBatchedExtraReferenceInfo;
    BOOST_REQUIRE(CheckSparkTransaction(
        extraReference,
        legacyBatchedExtraReferenceState,
        extraReference.GetHash(),
        false,
        activationHeight,
        false,
        true,
        &legacyBatchedExtraReferenceInfo));

    CValidationState batchedExtraReferenceState;
    CSparkTxInfo batchedExtraReferenceInfo;
    BOOST_CHECK(!CheckSparkTransaction(
        extraReference,
        batchedExtraReferenceState,
        extraReference.GetHash(),
        false,
        exactReferencesHeight,
        false,
        true,
        &batchedExtraReferenceInfo));
    BOOST_REQUIRE(batchedExtraReferenceState.IsInvalid(dos));
    BOOST_CHECK_EQUAL(dos, 100);
    BOOST_CHECK_EQUAL(
        batchedExtraReferenceState.GetRejectCode(), REJECT_INVALID);
    BOOST_CHECK_EQUAL(
        batchedExtraReferenceState.GetRejectReason(),
        "CheckSparkSpendTransaction: invalid cover set references");

    CValidationState batchedOutOfRangeState;
    CSparkTxInfo batchedOutOfRangeInfo;
    BOOST_CHECK(!CheckSparkTransaction(
        CTransaction(outOfRangeGroup),
        batchedOutOfRangeState,
        outOfRangeGroup.GetHash(),
        false,
        activationHeight,
        false,
        true,
        &batchedOutOfRangeInfo));
    BOOST_REQUIRE(batchedOutOfRangeState.IsInvalid(dos));
    BOOST_CHECK_EQUAL(dos, 100);
    batch->finalize();
    BOOST_CHECK(batch->verify_pending());

    CValidationState historicalState;
    CSparkTxInfo historicalInfo;
    BOOST_CHECK(CheckSparkTransaction(
        CTransaction(unknownReference),
        historicalState,
        unknownReference.GetHash(),
        false,
        activationHeight - 1,
        false,
        true,
        &historicalInfo));

    CValidationState activeState;
    CSparkTxInfo activeInfo;
    BOOST_CHECK(!CheckSparkTransaction(
        CTransaction(unknownReference),
        activeState,
        unknownReference.GetHash(),
        false,
        activationHeight,
        false,
        true,
        &activeInfo));
    BOOST_REQUIRE(activeState.IsInvalid(dos));
    BOOST_CHECK_EQUAL(dos, 100);

    mempool.clear();
    sparkState->Reset();
}

BOOST_AUTO_TEST_CASE(spark_activation_order_is_validated)
{
    RestoreSparkActivationHeights restore;
    Consensus::Params& consensus =
        const_cast<Consensus::Params&>(::Params().GetConsensus());

    BOOST_CHECK_THROW(
        UpdateRegtestSparkChaumV2Height(100), std::runtime_error);
    BOOST_CHECK_EQUAL(consensus.nSparkChaumV2StartBlock, restore.v2);

    UpdateRegtestSparkSingleInputHeight(100);
    UpdateRegtestSparkChaumV2Height(100);
    BOOST_CHECK_NO_THROW(ValidateSparkActivationHeights(consensus));

    // Raising both past the previous V2 height must succeed when applied
    // together (CLI parses both before validating the final pair).
    const int jointSingle = 800;
    const int jointV2 = 900;
    UpdateRegtestSparkActivationHeights(&jointSingle, &jointV2);
    BOOST_CHECK_EQUAL(consensus.nSparkSingleInputStartBlock, 800);
    BOOST_CHECK_EQUAL(consensus.nSparkChaumV2StartBlock, 900);

    // An invalid joint update leaves the previous pair unchanged.
    const int badSingle = 950;
    const int badV2 = 900;
    BOOST_CHECK_THROW(
        UpdateRegtestSparkActivationHeights(&badSingle, &badV2),
        std::runtime_error);
    BOOST_CHECK_EQUAL(consensus.nSparkSingleInputStartBlock, 800);
    BOOST_CHECK_EQUAL(consensus.nSparkChaumV2StartBlock, 900);

    // single-input must not follow V2 (901 > 900).
    consensus.nSparkSingleInputStartBlock = 901;
    BOOST_CHECK_THROW(
        ValidateSparkActivationHeights(consensus), std::runtime_error);
}

BOOST_AUTO_TEST_CASE(coingroup)
{
    GenerateBlocks(500);

    // util function
    auto reconnect = [](CBlock const &block) {
        std::shared_ptr<CBlock const> sharedBlock =
                std::make_shared<CBlock const>(block);

        CValidationState state;
        ActivateBestChain(state, ::Params(), sharedBlock);
    };

    struct {
        // expected state.
        std::vector<spark::Coin> coins;

        // first group
        CBlockIndex *first = nullptr;
        CBlockIndex *last = nullptr;

        int lastId = 0;
        size_t lastGroupCoins = 0;

        // real state
        CSparkState *state;

        void Verify(std::string stateName = "") const {
            auto const &mints = state->GetMints();
            BOOST_CHECK_EQUAL(coins.size(), mints.size());
            for (auto const &c : coins) {
                BOOST_CHECK_MESSAGE(mints.count(c), "Coin is not found on state : " + stateName);
            }

            auto retrievedId = state->GetLatestCoinID();

            CSparkState::SparkCoinGroupInfo group;
            state->GetCoinGroupInfo(retrievedId, group);

            BOOST_CHECK_EQUAL(lastId, retrievedId);
            BOOST_CHECK_EQUAL(first, group.firstBlock);
            BOOST_CHECK_EQUAL(last, group.lastBlock);
            BOOST_CHECK_EQUAL(lastGroupCoins, group.nCoins);
        }
    } checker;
    checker.state = sparkState;

    sparkState->~CSparkState();
    new (sparkState) CSparkState(65, 16);
    sparkState->Reset();

    pwalletMain->SetBroadcastTransactions(true);
    // logic
    std::vector<CMutableTransaction> txs;
    auto mints = GenerateMints(std::vector<CAmount>(10, 1), txs);

    auto txRange = [&](size_t start, size_t end) -> std::vector<CMutableTransaction> {
        std::vector<CMutableTransaction> rangeTxs;
        for (auto i = start; i < end && i < txs.size(); i++) {
            rangeTxs.push_back(txs[i]);
        }

        return rangeTxs;
    };

    auto emptyChecker = checker;
    emptyChecker.Verify();

    // add one block
    mempool.clear();
    auto idx1 = GenerateBlock(txRange(0, 1));
    auto block1 = GetCBlock(idx1);
    checker.coins.push_back(pwalletMain->sparkWallet->getCoinFromMeta(mints[0]));
    checker.lastId = 1;
    checker.first = idx1;
    checker.last = idx1;
    checker.lastGroupCoins = 1;
    checker.Verify();

    // add more
    auto idx2 = GenerateBlock(txRange(1, 10));
    auto block2 = GetCBlock(idx2);
    for (size_t i = 0; i < (mints.size() - 1); ++i)
        checker.coins.push_back(pwalletMain->sparkWallet->getCoinFromMeta(mints[i]));

    checker.last = idx2;
    checker.lastGroupCoins = 10;
    checker.Verify();

    auto cacheIdx2Checker = checker;


    // add more to fill group
    txs.clear();
    mints = GenerateMints(std::vector<CAmount>(55, 1), txs);
    mempool.clear();
    auto idx3 = GenerateBlock(txRange(0, 22));
    auto block3 = GetCBlock(idx3);
    auto idx4 = GenerateBlock(txRange(22, 55));
    auto block4 = GetCBlock(idx4);
    for (size_t i = 0; i < mints.size(); ++i)
        checker.coins.push_back(pwalletMain->sparkWallet->getCoinFromMeta(mints[i]));
     checker.last = idx4;
     checker.lastGroupCoins = 65;
     checker.Verify();

    auto cacheIdx3Checker = checker;
    txs.clear();
    mints = GenerateMints(std::vector<CAmount>(1, 1), txs);
    mempool.clear();

    // add one more to create new group
    auto idx5 = GenerateBlock(txRange(0, 1));
    auto block5 = GetCBlock(idx5);
    checker.coins.push_back(pwalletMain->sparkWallet->getCoinFromMeta(mints[mints.size()-1]));
    checker.lastId = 2;
    checker.lastGroupCoins = 34;
    checker.first = idx4;
    checker.last = idx5;
    checker.Verify();

    // remove last block check coingroup
    DisconnectBlocks(1);
    cacheIdx3Checker.Verify();

    // remove one more block
    DisconnectBlocks(2);
    cacheIdx2Checker.Verify();

    // reconnect them all and check state
    reconnect(block3);
    reconnect(block4);
    reconnect(block5);
    checker.Verify();

    mempool.clear();
    sparkState->Reset();
}

BOOST_AUTO_TEST_CASE(wallet_lookup_indexes)
{
    auto params = Params::get_default();
    CSparkWallet* wallet = pwalletMain->sparkWallet.get();
    CWalletDB walletdb(pwalletMain->strWalletFile);

    // Build a meta for a coin generated from foreign keys: trial decryption
    // with the wallet's view key can never identify it, so any positive
    // answer below must come from the lookup indexes, not the EC fallback.
    const SpendKey spendKey(params);
    const FullViewKey fullViewKey(spendKey);
    const IncomingViewKey incomingViewKey(fullViewKey);
    const Address address(incomingViewKey, 1);

    CSparkMintMeta meta;
    meta.nHeight = 1;
    meta.nId = 1;
    meta.isUsed = false;
    meta.txid = uint256();
    meta.i = 1;
    meta.d = address.get_d();
    meta.v = 7 * COIN;
    meta.k.randomize();
    meta.memo = "lookup test";
    meta.serial_context = random_char_vector();
    meta.type = COIN_TYPE_MINT;
    meta.coin = Coin(params, meta.type, meta.k, address, meta.v, meta.memo, meta.serial_context, Scalar(uint64_t(0)), Scalar(uint64_t(0)));

    const uint256 lTagHash = uint256S("0x1");

    // Unknown coin: both the coin index and identification miss
    BOOST_CHECK(!wallet->isMine(meta.coin));
    BOOST_CHECK(wallet->getMintMeta(meta.k) == CSparkMintMeta());
    BOOST_CHECK(wallet->validateLookupIndexes());

    wallet->addOrUpdateMint(meta, lTagHash, walletdb);
    BOOST_CHECK(wallet->validateLookupIndexes());

    // Coin index hits
    BOOST_CHECK(wallet->isMine(meta.coin));
    BOOST_CHECK_EQUAL(wallet->getMyCoinV(meta.coin), CAmount(meta.v));
    CAmount amount(0);
    BOOST_CHECK(wallet->getMintAmount(meta.coin, amount));
    BOOST_CHECK_EQUAL(amount, CAmount(meta.v));
    CSparkMintMeta byCoin;
    BOOST_CHECK(wallet->getMintMeta(meta.coin, byCoin));
    BOOST_CHECK(byCoin == meta);

    // Nonce index hits
    BOOST_CHECK(wallet->getMintMeta(meta.k) == meta);
    BOOST_CHECK_EQUAL(wallet->getMintMeta(meta.k).v, meta.v);
    BOOST_CHECK(wallet->getMintMeta(meta.k).serial_context == meta.serial_context);
    Scalar otherNonce;
    otherNonce.randomize();
    BOOST_CHECK(wallet->getMintMeta(otherNonce) == CSparkMintMeta());

    // Same coin under a different serial context must not hit: coin equality
    // does not cover the serial context, but identification depends on it
    Coin altered = meta.coin;
    altered.setSerialContext(random_char_vector());
    BOOST_CHECK(!wallet->isMine(altered));

    // Indexes follow an in-memory update
    CSparkMintMeta updated = meta;
    updated.isUsed = true;
    wallet->updateMintInMemory(updated);
    BOOST_CHECK(wallet->getMintMeta(meta.k).isUsed);
    BOOST_CHECK(wallet->isMine(meta.coin));
    BOOST_CHECK(wallet->validateLookupIndexes());

    // Indexes drop the entry on erase
    wallet->eraseMint(lTagHash, walletdb);
    BOOST_CHECK(!wallet->isMine(meta.coin));
    BOOST_CHECK(wallet->getMintMeta(meta.k) == CSparkMintMeta());
    BOOST_CHECK(!wallet->getMintAmount(meta.coin, amount));
    BOOST_CHECK(wallet->validateLookupIndexes());

    // Re-add, then clearAllMints empties the indexes
    wallet->addOrUpdateMint(meta, lTagHash, walletdb);
    BOOST_CHECK(wallet->isMine(meta.coin));

    CSparkMintMeta firoSpend = meta;
    firoSpend.k.randomize();
    firoSpend.v = 3 * COIN;
    firoSpend.coin = Coin(
        params, firoSpend.type, firoSpend.k, address, firoSpend.v, firoSpend.memo,
        firoSpend.serial_context, Scalar(uint64_t(0)), Scalar(uint64_t(0)));
    GroupElement firoTag;
    firoTag.randomize();
    wallet->addOrUpdateMint(firoSpend, primitives::GetLTagHash(firoTag), walletdb);

    CSparkMintMeta assetSpend = meta;
    assetSpend.k.randomize();
    assetSpend.v = static_cast<uint64_t>(MAX_MONEY) + 1;
    assetSpend.a = Scalar(uint64_t(4));
    assetSpend.type = COIN_TYPE_MINT_V2;
    assetSpend.coin = Coin(
        params, assetSpend.type, assetSpend.k, address, assetSpend.v, assetSpend.memo,
        assetSpend.serial_context, assetSpend.a, Scalar(uint64_t(0)));
    GroupElement assetTag;
    assetTag.randomize();
    wallet->addOrUpdateMint(assetSpend, primitives::GetLTagHash(assetTag), walletdb);
    BOOST_CHECK(assetSpend.IsSpats());
    BOOST_CHECK(wallet->isMine(assetSpend.coin));
    BOOST_CHECK_EQUAL(wallet->getMyCoinV(assetSpend.coin), 0);
    BOOST_CHECK_EQUAL(wallet->getMySpendAmount({firoTag, assetTag}), CAmount(firoSpend.v));

    wallet->clearAllMints(walletdb);
    BOOST_CHECK(!wallet->isMine(meta.coin));
    BOOST_CHECK(wallet->getMintMeta(meta.k) == CSparkMintMeta());
    BOOST_CHECK(wallet->validateLookupIndexes());
}

BOOST_AUTO_TEST_CASE(wallet_cache_verification)
{
    auto params = Params::get_default();
    CSparkWallet* wallet = pwalletMain->sparkWallet.get();
    CWalletDB walletdb(pwalletMain->strWalletFile);

    // A record whose coin was built from the wallet's own keys, so
    // identification confirms it
    const uint64_t goodI = 5;
    const Address goodAddress = wallet->getAddress(int32_t(goodI));
    CSparkMintMeta good;
    good.nHeight = 1;
    good.nId = 1;
    good.isUsed = false;
    good.txid = uint256();
    good.i = goodI;
    good.d = goodAddress.get_d();
    good.v = 3 * COIN;
    good.k.randomize();
    good.memo = "good";
    good.serial_context = random_char_vector();
    good.type = COIN_TYPE_MINT;
    good.coin = Coin(params, good.type, good.k, goodAddress, good.v, good.memo, good.serial_context, Scalar(uint64_t(0)), Scalar(uint64_t(0)));
    const uint256 goodTag = uint256S("0x10");

    // A record whose coin was built from foreign keys, standing in for a
    // corrupt or tampered wallet record that identification rejects
    const SpendKey foreignSpend(params);
    const FullViewKey foreignFull(foreignSpend);
    const IncomingViewKey foreignView(foreignFull);
    const Address foreignAddress(foreignView, 1);
    CSparkMintMeta bad;
    bad.nHeight = 1;
    bad.nId = 1;
    bad.isUsed = false;
    bad.txid = uint256();
    bad.i = 1;
    bad.d = foreignAddress.get_d();
    bad.v = 9 * COIN;
    bad.k.randomize();
    bad.memo = "bad";
    bad.serial_context = random_char_vector();
    bad.type = COIN_TYPE_MINT;
    bad.coin = Coin(params, bad.type, bad.k, foreignAddress, bad.v, bad.memo, bad.serial_context, Scalar(uint64_t(0)), Scalar(uint64_t(0)));
    const uint256 badTag = uint256S("0x20");

    wallet->addOrUpdateMint(good, goodTag, walletdb);
    wallet->addOrUpdateMint(bad, badTag, walletdb);
    BOOST_CHECK(wallet->isMine(good.coin));
    BOOST_CHECK(wallet->isMine(bad.coin));
    BOOST_CHECK(wallet->validateLookupIndexes());

    // The sweep confirms the good record and evicts only the bad one
    BOOST_CHECK_EQUAL(wallet->verifyCachedCoins(), 1u);
    BOOST_CHECK(wallet->isMine(good.coin));
    BOOST_CHECK(wallet->getMintMeta(good.k) == good);
    BOOST_CHECK(!wallet->isMine(bad.coin));
    BOOST_CHECK(wallet->getMintMeta(bad.k) == CSparkMintMeta());

    // Only the fast path was evicted; the record itself remains
    BOOST_CHECK(wallet->getMintMeta(badTag) == bad);

    // A second sweep has nothing left to evict
    BOOST_CHECK_EQUAL(wallet->verifyCachedCoins(), 0u);

    wallet->clearAllMints(walletdb);
    BOOST_CHECK(wallet->validateLookupIndexes());
}

} // end of namespace spark

BOOST_AUTO_TEST_SUITE_END()
