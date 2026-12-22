#include "../chainparams.h"
#include "../hash.h"
#include "../keystore.h"
#include "../script/sign.h"
#include "../spark/state.h"
#include "../validation.h"
#include "../wallet/wallet.h"
#include "fixtures.h"
#include "test_bitcoin.h"

#include <climits>
#include <cstring>
#include <map>

#include <boost/test/unit_test.hpp>

extern CCriticalSection cs_args;
extern std::map<std::string, std::string> mapArgs;

namespace std
{

template <typename Char, typename Traits, typename Item1, typename Item2>
basic_ostream<Char, Traits>& operator<<(basic_ostream<Char, Traits>& os, const pair<Item1, Item2>& p)
{
    return os << '(' << p.first << ", " << p.second << ')';
}

} // namespace std

// Generate a random char vector from a random scalar
static std::vector<unsigned char> random_char_vector() {
    Scalar temp;
    temp.randomize();
    std::vector<unsigned char> result;
    result.resize(spark::SCALAR_ENCODING);
    temp.serialize(result.data());

    return result;
}

class ScopedMobileMode
{
public:
    ScopedMobileMode()
    {
        LOCK(cs_args);
        const auto it = mapArgs.find("-mobile");
        if (it != mapArgs.end()) {
            wasSet = true;
            previous = it->second;
        }
        mapArgs["-mobile"] = "1";
    }

    ~ScopedMobileMode()
    {
        LOCK(cs_args);
        if (wasSet)
            mapArgs["-mobile"] = previous;
        else
            mapArgs.erase("-mobile");
    }

private:
    bool wasSet{false};
    std::string previous;
};

class SparkStateTests : public SparkTestingSetup
{
public:
    SparkStateTests() : SparkTestingSetup(),
                        sparkState(spark::CSparkState::GetState())
    {
    }

    ~SparkStateTests()
    {
        sparkState->Reset();
    }

public:
    CBlock GetCBlock(CBlockIndex const* blockIdx)
    {
        CBlock block;
        if (!ReadBlockFromDisk(block, blockIdx, ::Params().GetConsensus())) {
            throw std::invalid_argument("No block index data");
        }

        return block;
    }

    void PopulateSparkTxInfo(
        CBlock& block,
        std::vector<spark::Coin> const& mints,
        std::vector<std::pair<GroupElement, int> > const& lTags)
    {
        block.sparkTxInfo = std::make_shared<spark::CSparkTxInfo>();
        block.sparkTxInfo->mints.insert(block.sparkTxInfo->mints.end(), mints.begin(), mints.end());

        for (auto const& lTag : lTags) {
            block.sparkTxInfo->spentLTags.emplace(lTag);
        }
    }

    spark::Coin CreateCoin(char type, CAmount value)
    {
        spark::SpendKey spendKey(params);
        spark::FullViewKey fullViewKey(spendKey);
        spark::IncomingViewKey incomingViewKey(fullViewKey);
        spark::Address address(incomingViewKey, 1);
        spark::Scalar k;
        k.randomize();

        spark::Coin coin(
            params, type, k, address, value, "memo", random_char_vector());
        // Spend coins do not serialize v, but keep local copies initialized.
        coin.v = value;
        return coin;
    }
public:
    spark::CSparkState* sparkState;
};

BOOST_FIXTURE_TEST_SUITE(spark_state_tests, SparkStateTests)

BOOST_AUTO_TEST_CASE(add_mints_to_state)
{
    GenerateBlocks(500);

    std::vector<CMutableTransaction> txs;
    auto mints = GenerateMints({1 * COIN, 2 * COIN, 3 * COIN}, txs);

    sort(mints.begin(), mints.end(),
    [](const CSparkMintMeta& a, const CSparkMintMeta& b)->bool {
        return a.v < b.v;
    });

    mempool.clear();
    auto blockIdx1 = GenerateBlock({txs[0]});
    auto block1 = GetCBlock(blockIdx1);
    PopulateSparkTxInfo(block1, {pwalletMain->sparkWallet->getCoinFromMeta(mints[0])}, {});

    sparkState->AddMintsToStateAndBlockIndex(blockIdx1, &block1);

    auto blockIdx2 = GenerateBlock({txs[1]});
    auto block2 = GetCBlock(blockIdx2);
    PopulateSparkTxInfo(block2, {pwalletMain->sparkWallet->getCoinFromMeta(mints[1])}, {});

    sparkState->AddMintsToStateAndBlockIndex(blockIdx2, &block2);

    //verify heigh and id was assigned.
    BOOST_CHECK_EQUAL(std::make_pair(chainActive.Height() - 1, 1), sparkState->GetMintedCoinHeightAndId(pwalletMain->sparkWallet->getCoinFromMeta(mints[0])));
    BOOST_CHECK_EQUAL(std::make_pair(chainActive.Height(), 1), sparkState->GetMintedCoinHeightAndId(pwalletMain->sparkWallet->getCoinFromMeta(mints[1])));
    BOOST_CHECK_EQUAL(std::make_pair(-1, -1), sparkState->GetMintedCoinHeightAndId(pwalletMain->sparkWallet->getCoinFromMeta(mints[2])));

    // test has coin
    BOOST_CHECK(sparkState->HasCoin(pwalletMain->sparkWallet->getCoinFromMeta(mints[0])));
    BOOST_CHECK(sparkState->HasCoin(pwalletMain->sparkWallet->getCoinFromMeta(mints[1])));
    BOOST_CHECK(!sparkState->HasCoin(pwalletMain->sparkWallet->getCoinFromMeta(mints[2])));

    // test has coin hash
    auto cn0 = pwalletMain->sparkWallet->getCoinFromMeta(mints[0]);
    BOOST_CHECK(sparkState->HasCoinHash(cn0, cn0.getHash()));
    auto cn1 = pwalletMain->sparkWallet->getCoinFromMeta(mints[1]);
    BOOST_CHECK(sparkState->HasCoinHash(cn1, cn1.getHash()));
    auto cn2 = pwalletMain->sparkWallet->getCoinFromMeta(mints[2]);
    BOOST_CHECK(!sparkState->HasCoinHash(cn2, cn2.getHash()));

    BOOST_CHECK_EQUAL(2, sparkState->GetTotalCoins());

    // check group info
    spark::CSparkState::SparkCoinGroupInfo group, fakeGroup;
    BOOST_CHECK(sparkState->GetCoinGroupInfo(1, group));
    BOOST_CHECK(!sparkState->GetCoinGroupInfo(0, fakeGroup));
    BOOST_CHECK(!sparkState->GetCoinGroupInfo(2, fakeGroup));

    BOOST_CHECK(blockIdx1 == group.firstBlock);
    BOOST_CHECK(blockIdx2 == group.lastBlock);

    BOOST_CHECK_EQUAL(4, group.nCoins);

    BOOST_CHECK_EQUAL(1, sparkState->GetLatestCoinID());

    sparkState->Reset();
    mempool.clear();
}

BOOST_AUTO_TEST_CASE(mobile_missing_mint_context_is_ignored)
{
    GenerateBlocks(500);

    std::vector<CMutableTransaction> txs;
    const auto mintMetas = GenerateMints({1 * COIN}, txs);
    BOOST_REQUIRE_EQUAL(mintMetas.size(), 1U);
    const auto mintMeta = mintMetas.front();
    const auto mint = pwalletMain->sparkWallet->getCoinFromMeta(mintMeta);
    CBlockIndex *index = GenerateBlock({});
    BOOST_REQUIRE(index != nullptr);
    CBlock block = GetCBlock(index);
    PopulateSparkTxInfo(block, {mint}, {});

    ScopedMobileMode mobileMode;
    sparkState->AddMintsToStateAndBlockIndex(index, &block);

    BOOST_CHECK(sparkState->HasCoin(mint));
    BOOST_CHECK(index->privacyData().sparkTxHashContext.empty());
    mempool.clear();
}

BOOST_AUTO_TEST_CASE(reconnect_clears_derived_privacy_data)
{
    auto* sparkNameManager = CSparkNameManager::GetInstance();
    sparkNameManager->Reset();

    CBlockIndex *index = GenerateBlock({});
    BOOST_REQUIRE(index != nullptr);
    CBlock block = GetCBlock(index);
    PopulateSparkTxInfo(block, {}, {});

    {
        GroupElement group;
        group.randomize();
        auto& pd = index->ensurePrivacyData();
        pd.sparkMintedCoins[1] = {};
        pd.spentLTags[group] = 1;
        pd.sparkSetHash[1] = {1};
        pd.sparkTxHashContext[group] = {uint256S("01"), {1}};
        pd.ltagTxhash[uint256S("02")] = uint256S("03");
        pd.addedSparkNames["added"] =
            CSparkNameBlockIndexData("added", "address", 1, "");
        pd.removedSparkNames["removed"] =
            CSparkNameBlockIndexData("removed", "address", 1, "");
        pd.activeDisablingSporks.emplace(
            "feature", std::make_pair(10, 20));
    }

    CValidationState state;
    BOOST_REQUIRE(
        spark::ConnectBlockSpark(state, Params(), index, &block, true));
    {
        const auto& checked = index->privacyData();
        BOOST_CHECK_EQUAL(checked.sparkMintedCoins.size(), 1U);
        BOOST_CHECK_EQUAL(checked.spentLTags.size(), 1U);
        BOOST_CHECK_EQUAL(checked.sparkSetHash.size(), 1U);
        BOOST_CHECK_EQUAL(checked.sparkTxHashContext.size(), 1U);
        BOOST_CHECK_EQUAL(checked.ltagTxhash.size(), 1U);
        BOOST_CHECK_EQUAL(checked.addedSparkNames.size(), 1U);
        BOOST_CHECK_EQUAL(checked.removedSparkNames.size(), 1U);
    }

    BOOST_REQUIRE(
        spark::ConnectBlockSpark(state, Params(), index, &block, false));

    BOOST_REQUIRE(index->hasPrivacyData());
    const auto& rebuilt = index->privacyData();
    BOOST_CHECK(rebuilt.sparkMintedCoins.empty());
    BOOST_CHECK(rebuilt.spentLTags.empty());
    BOOST_CHECK(rebuilt.sparkSetHash.empty());
    BOOST_CHECK(rebuilt.sparkTxHashContext.empty());
    BOOST_CHECK(rebuilt.ltagTxhash.empty());
    BOOST_CHECK(rebuilt.addedSparkNames.empty());
    BOOST_CHECK_EQUAL(rebuilt.removedSparkNames.size(), 1U);
    BOOST_CHECK(
        rebuilt.removedSparkNames.find("removed") !=
        rebuilt.removedSparkNames.end());
    BOOST_CHECK_EQUAL(rebuilt.activeDisablingSporks.size(), 1U);

    // Removed names are undo data. A replay against already-applied name state
    // cannot rediscover an expiry entry, but a later disconnect must restore it.
    std::string restoredAddress;
    BOOST_CHECK(sparkNameManager->RemoveBlock(index));
    BOOST_CHECK(
        sparkNameManager->GetSparkAddress("removed", restoredAddress));
    BOOST_CHECK_EQUAL(restoredAddress, "address");
    sparkNameManager->Reset();
}

BOOST_AUTO_TEST_CASE(reconnect_preserves_spark_name_transfer_undo)
{
    auto* sparkNameManager = CSparkNameManager::GetInstance();
    struct ResetSparkNames {
        CSparkNameManager* manager;

        ~ResetSparkNames()
        {
            manager->Reset();
        }
    } resetSparkNames{sparkNameManager};
    sparkNameManager->Reset();

    const int height = Params().GetConsensus().nSparkNamesV21StartBlock;
    BOOST_REQUIRE(height != INT_MAX);

    const std::string name = "reconnect-transfer";
    const std::string nameKey = CSparkNameManager::ToUpper(name);
    const std::string oldAddress = "old-address";
    const std::string newAddress = "new-address";
    const uint32_t oldExpiration =
        static_cast<uint32_t>(height + 100);
    const uint64_t transferredExpiration = oldExpiration + 50;
    BOOST_REQUIRE(sparkNameManager->AddSparkName(
        name, oldAddress, oldExpiration, "original"));

    CSparkNameTxData transfer;
    transfer.nVersion = CSparkNameTxData::CURRENT_VERSION;
    transfer.operationType =
        static_cast<uint8_t>(CSparkNameTxData::opTransfer);
    transfer.name = name;
    transfer.oldSparkAddress = oldAddress;
    transfer.sparkAddress = newAddress;
    transfer.sparkNameValidityBlocks = 50;
    transfer.additionalInfo = "transferred";

    CBlock block;
    PopulateSparkTxInfo(block, {}, {});
    block.sparkTxInfo->sparkNames.emplace(nameKey, transfer);

    CBlockIndex index;
    index.nHeight = height;
    CValidationState connectState;
    BOOST_REQUIRE(
        spark::ConnectBlockSpark(
            connectState, Params(), &index, &block, false));

    std::string resolved;
    BOOST_REQUIRE(sparkNameManager->GetSparkAddress(name, resolved));
    BOOST_CHECK_EQUAL(resolved, newAddress);
    BOOST_CHECK_EQUAL(
        sparkNameManager->GetSparkNameBlockHeight(name),
        transferredExpiration);

    CValidationState reconnectState;
    BOOST_REQUIRE(
        spark::ConnectBlockSpark(
            reconnectState, Params(), &index, &block, false));

    const auto& data = index.privacyData();
    const auto removed = data.removedSparkNames.find(nameKey);
    const auto added = data.addedSparkNames.find(nameKey);
    BOOST_REQUIRE(removed != data.removedSparkNames.end());
    BOOST_REQUIRE(added != data.addedSparkNames.end());
    BOOST_CHECK_EQUAL(removed->second.sparkAddress, oldAddress);
    BOOST_CHECK_EQUAL(
        removed->second.sparkNameValidityHeight, oldExpiration);
    BOOST_CHECK_EQUAL(removed->second.additionalInfo, "original");
    BOOST_CHECK_EQUAL(added->second.sparkAddress, newAddress);
    BOOST_CHECK_EQUAL(
        added->second.sparkNameValidityHeight, transferredExpiration);
    BOOST_CHECK_EQUAL(added->second.additionalInfo, "transferred");

    BOOST_REQUIRE(sparkNameManager->GetSparkAddress(name, resolved));
    BOOST_CHECK_EQUAL(resolved, newAddress);
    BOOST_CHECK_EQUAL(
        sparkNameManager->GetSparkNameBlockHeight(name),
        transferredExpiration);
    BOOST_CHECK_EQUAL(
        sparkNameManager->GetSparkNameAdditionalData(name), "transferred");
    BOOST_CHECK(!sparkNameManager->GetSparkNameByAddress(oldAddress, resolved));
    BOOST_CHECK(sparkNameManager->GetSparkNameByAddress(newAddress, resolved));

    BOOST_REQUIRE(sparkNameManager->RemoveBlock(&index));
    BOOST_REQUIRE(sparkNameManager->GetSparkAddress(name, resolved));
    BOOST_CHECK_EQUAL(resolved, oldAddress);
    BOOST_CHECK_EQUAL(
        sparkNameManager->GetSparkNameBlockHeight(name), oldExpiration);
    BOOST_CHECK_EQUAL(
        sparkNameManager->GetSparkNameAdditionalData(name), "original");
    std::string reverseName;
    BOOST_REQUIRE(
        sparkNameManager->GetSparkNameByAddress(oldAddress, reverseName));
    BOOST_CHECK_EQUAL(reverseName, name);
    BOOST_CHECK(
        !sparkNameManager->GetSparkNameByAddress(newAddress, reverseName));
}

BOOST_AUTO_TEST_CASE(reconnect_does_not_create_registration_undo)
{
    auto* sparkNameManager = CSparkNameManager::GetInstance();
    struct ResetSparkNames {
        CSparkNameManager* manager;

        ~ResetSparkNames()
        {
            manager->Reset();
        }
    } resetSparkNames{sparkNameManager};
    sparkNameManager->Reset();

    const int height = Params().GetConsensus().nSparkNamesV21StartBlock;
    BOOST_REQUIRE(height != INT_MAX);

    const std::string name = "reconnect-registration";
    const std::string nameKey = CSparkNameManager::ToUpper(name);
    const std::string address = "registered-address";

    CSparkNameTxData registration;
    registration.nVersion = CSparkNameTxData::CURRENT_VERSION;
    registration.operationType =
        static_cast<uint8_t>(CSparkNameTxData::opRegister);
    registration.name = name;
    registration.sparkAddress = address;
    registration.sparkNameValidityBlocks = 50;
    registration.additionalInfo = "registered";

    CBlock block;
    PopulateSparkTxInfo(block, {}, {});
    block.sparkTxInfo->sparkNames.emplace(nameKey, registration);

    CBlockIndex index;
    index.nHeight = height;
    CValidationState connectState;
    BOOST_REQUIRE(spark::ConnectBlockSpark(
        connectState, Params(), &index, &block, false));
    CValidationState reconnectState;
    BOOST_REQUIRE(spark::ConnectBlockSpark(
        reconnectState, Params(), &index, &block, false));

    std::string resolved;
    BOOST_REQUIRE(sparkNameManager->GetSparkAddress(name, resolved));
    BOOST_CHECK_EQUAL(resolved, address);
    BOOST_CHECK_EQUAL(
        sparkNameManager->GetSparkNameBlockHeight(name), height + 50);
    BOOST_CHECK(index.privacyData().removedSparkNames.empty());

    BOOST_REQUIRE(sparkNameManager->RemoveBlock(&index));
    BOOST_CHECK(!sparkNameManager->GetSparkAddress(name, resolved));
    BOOST_CHECK(!sparkNameManager->GetSparkNameByAddress(address, resolved));
}

BOOST_AUTO_TEST_CASE(invalid_previous_set_hash_is_not_hashed)
{
    auto* sparkNameManager = CSparkNameManager::GetInstance();
    struct ResetState {
        spark::CSparkState* sparkState;
        CSparkNameManager* sparkNameManager;

        ~ResetState()
        {
            sparkState->Reset();
            sparkNameManager->Reset();
        }
    } resetState{sparkState, sparkNameManager};

    const int h2Height = Params().GetConsensus().nSparkChaumV2StartBlock;
    BOOST_REQUIRE(h2Height != INT_MAX);

    const std::vector<std::vector<unsigned char>> previousHashes{{}, {1}};
    for (const auto& previousHash : previousHashes) {
        sparkState->Reset();
        sparkNameManager->Reset();

        const spark::Coin seedMint =
            CreateCoin(spark::COIN_TYPE_MINT, COIN);
        CBlockIndex seedIndex;
        seedIndex.nHeight = h2Height - 1;
        {
            auto& seedData = seedIndex.ensurePrivacyData();
            seedData.sparkMintedCoins[2] = {seedMint};
            if (!previousHash.empty())
                seedData.sparkSetHash[2] = previousHash;
        }
        sparkState->AddBlock(&seedIndex);
        BOOST_REQUIRE_EQUAL(sparkState->GetLatestCoinID(), 2);

        const spark::Coin mint =
            CreateCoin(spark::COIN_TYPE_MINT, 2 * COIN);
        CBlock block;
        PopulateSparkTxInfo(block, {mint}, {});
        CBlockIndex index;
        index.pprev = &seedIndex;
        index.nHeight = h2Height;

        CValidationState state;
        BOOST_REQUIRE(
            spark::ConnectBlockSpark(
                state, Params(), &index, &block, false));

        CDataStream encoded(SER_NETWORK, 0);
        encoded << mint;
        const std::vector<unsigned char> bytes(
            encoded.begin(), encoded.end());
        CHash256 hasher;
        hasher.Write(bytes.data(), bytes.size());
        unsigned char expectedBytes[CSHA256::OUTPUT_SIZE];
        hasher.Finalize(expectedBytes);
        const std::vector<unsigned char> expected(
            expectedBytes, expectedBytes + CSHA256::OUTPUT_SIZE);

        const auto& setHashes = index.privacyData().sparkSetHash;
        const auto setHash = setHashes.find(2);
        BOOST_REQUIRE(setHash != setHashes.end());
        BOOST_CHECK(setHash->second == expected);

        sparkState->Reset();
        sparkNameManager->Reset();
    }
}

BOOST_AUTO_TEST_CASE(lTag_adding)
{
    GenerateBlocks(501);
    std::vector<CMutableTransaction> txs;
    auto mints = GenerateMints({1 * COIN, 2 * COIN, 1 * CENT}, txs);

    GenerateBlock(txs);

    auto blockIdx = chainActive.Tip();
    auto block = GetCBlock(blockIdx);
    PopulateSparkTxInfo(block, {{pwalletMain->sparkWallet->getCoinFromMeta(mints[0])}}, {});

    sparkState->AddMintsToStateAndBlockIndex(blockIdx, &block);

    GroupElement lTag1, lTag2;
    lTag1.randomize();
    lTag2.randomize();
    auto lTagHash1 = primitives::GetLTagHash(lTag1);
    auto lTagHash2 = primitives::GetLTagHash(lTag2);

    sparkState->AddSpend(lTag1, 1);

    GroupElement receivedLTag;
    BOOST_CHECK(sparkState->IsUsedLTag(lTag1));
    BOOST_CHECK(sparkState->IsUsedLTagHash(receivedLTag, lTagHash1));
    BOOST_CHECK(lTag1 == receivedLTag);

    BOOST_CHECK(!sparkState->IsUsedLTag(lTag2));
    BOOST_CHECK(!sparkState->IsUsedLTagHash(receivedLTag, lTagHash2));

    sparkState->Reset();
    mempool.clear();
}

BOOST_AUTO_TEST_CASE(mempool)
{
    GenerateBlocks(501);
    std::vector<CMutableTransaction> txs;
    auto mint = GenerateMints({1 * COIN}, txs)[0];

    GenerateBlock(txs);

    auto blockIdx = chainActive.Tip();
    auto block = GetCBlock(blockIdx);
    PopulateSparkTxInfo(block, {{pwalletMain->sparkWallet->getCoinFromMeta(mint)}}, {});

    sparkState->AddMintsToStateAndBlockIndex(blockIdx, &block);

    GroupElement spendLTag;
    spendLTag.randomize();
    sparkState->AddSpend(spendLTag, 1);

    // test mint mempool
    // - can not add on-chain coin
    BOOST_CHECK(!sparkState->CanAddMintToMempool(pwalletMain->sparkWallet->getCoinFromMeta(mint)));

    // Generate keys
    const spark::Params* params = spark::Params::get_default();
    spark::SpendKey spend_key(params);
    spark::FullViewKey full_view_key(spend_key);
    spark::IncomingViewKey incoming_view_key(full_view_key);

    // Generate address
    spark::Address address(incoming_view_key, 1);

    // Generate coin
    Scalar k;
    k.randomize();
    spark::Coin randMint = spark::Coin(
            params,
            spark::COIN_TYPE_MINT,
            k,
            address,
            100,
            "memo",
            random_char_vector()
            );

    BOOST_CHECK(sparkState->CanAddMintToMempool(randMint));
    const uint256 mintTxid = ArithToUint256(1);
    sparkState->AddMintsToMempool({randMint}, mintTxid);
    BOOST_CHECK(!sparkState->CanAddMintToMempool(randMint));
    {
        LOCK(::mempool.cs);
        BOOST_CHECK(
            ::mempool.sparkState.GetMempoolConflictingMintTxHash(randMint) ==
            mintTxid);
    }

    // - remove from mempool then can add again
    sparkState->RemoveMintFromMempool(randMint);
    BOOST_CHECK(sparkState->CanAddMintToMempool(randMint));
    {
        LOCK(::mempool.cs);
        BOOST_CHECK(
            ::mempool.sparkState.GetMempoolConflictingMintTxHash(randMint).IsNull());
    }

    // test spend mempool
    // - can not add on-chain spend
    BOOST_CHECK(!sparkState->CanAddSpendToMempool(spendLTag));

    // - can not add duplicated serial
    GroupElement anotherLTag;
    anotherLTag.randomize();

    auto txid = ArithToUint256(2);

    BOOST_CHECK(sparkState->CanAddSpendToMempool(anotherLTag));
    sparkState->AddSpendToMempool({anotherLTag}, txid);
    BOOST_CHECK(!sparkState->CanAddSpendToMempool(anotherLTag));

    BOOST_CHECK(txid == sparkState->GetMempoolConflictingTxHash(anotherLTag));

    GroupElement fakeLTag;
    fakeLTag.randomize();
    BOOST_CHECK(uint256() == sparkState->GetMempoolConflictingTxHash(fakeLTag));

    // - remove spend then can add again
    sparkState->RemoveSpendFromMempool({anotherLTag});
    BOOST_CHECK(sparkState->CanAddSpendToMempool(anotherLTag));
    sparkState->AddSpendToMempool({anotherLTag}, txid);
    BOOST_CHECK(!sparkState->CanAddSpendToMempool(anotherLTag));

    sparkState->Reset();
}

BOOST_AUTO_TEST_CASE(duplicate_mint_consensus_activation)
{
    struct RestoreActivationHeights {
        Consensus::Params& consensus;
        int singleInput;
        int v2;
        RestoreActivationHeights()
            : consensus(const_cast<Consensus::Params&>(::Params().GetConsensus()))
            , singleInput(consensus.nSparkSingleInputStartBlock)
            , v2(consensus.nSparkChaumV2StartBlock)
        {
        }
        ~RestoreActivationHeights()
        {
            consensus.nSparkSingleInputStartBlock = singleInput;
            consensus.nSparkChaumV2StartBlock = v2;
        }
    } restoreActivationHeights;

    const int activationHeight = chainActive.Height() + 2;
    UpdateRegtestSparkActivationHeights(
        &activationHeight, &activationHeight);

    const spark::Coin mint = CreateCoin(spark::COIN_TYPE_MINT, 1 * COIN);
    const spark::Coin spendMint = CreateCoin(spark::COIN_TYPE_SPEND, 2 * COIN);

    const auto check = [](
            const std::vector<spark::Coin>& mints,
            int height,
            CValidationState& state) {
        if (height < ::Params().GetConsensus().nSparkChaumV2StartBlock)
            return true;
        return spark::CheckSparkMintDuplicates(state, mints, height);
    };

    CValidationState preActivationState;
    BOOST_CHECK(check(
        {mint, mint}, activationHeight - 1, preActivationState));

    CValidationState mintDuplicateState;
    BOOST_CHECK(!check(
        {mint, mint}, activationHeight, mintDuplicateState));
    int mintDuplicateDoS = 0;
    BOOST_REQUIRE(mintDuplicateState.IsInvalid(mintDuplicateDoS));
    BOOST_CHECK_EQUAL(mintDuplicateDoS, 100);
    BOOST_CHECK_EQUAL(
        mintDuplicateState.GetRejectReason(), "bad-txns-spark-mint-duplicate");

    CValidationState spendMintDuplicateState;
    BOOST_CHECK(!check(
        {spendMint, spendMint},
        activationHeight,
        spendMintDuplicateState));
    BOOST_CHECK_EQUAL(
        spendMintDuplicateState.GetRejectReason(),
        "bad-txns-spark-mint-duplicate");

    CValidationState distinctState;
    BOOST_CHECK(check(
        {mint, spendMint}, activationHeight, distinctState));

    sparkState->AddMint(
        mint, spark::CMintedCoinInfo::make(1, activationHeight - 1));
    CValidationState activeChainState;
    BOOST_CHECK(!check(
        {mint}, activationHeight, activeChainState));
    BOOST_CHECK_EQUAL(
        activeChainState.GetRejectReason(), "bad-txns-spark-mint-duplicate");

    // VerifyDB may see the candidate block's own mint in global Spark state.
    // An occurrence at the candidate height is not an earlier duplicate.
    const spark::Coin replayMint =
        CreateCoin(spark::COIN_TYPE_MINT, 3 * COIN);
    sparkState->AddMint(
        replayMint, spark::CMintedCoinInfo::make(1, activationHeight));
    CValidationState historicalReplayState;
    BOOST_CHECK(check(
        {replayMint}, activationHeight, historicalReplayState));

    sparkState->Reset();
}

BOOST_AUTO_TEST_CASE(mint_lookup_independent_of_bucket_layout)
{
    // Coins whose S is the point at infinity under different encodings:
    // Coin::operator== says they are equal, their hashes differ.
    const spark::Coin mint = CreateCoin(spark::COIN_TYPE_MINT, 1 * COIN);
    const auto withInfinityS = [&](uint32_t x) {
        unsigned char encoding[34] = {};
        std::memcpy(encoding, &x, sizeof(x));
        encoding[33] = 1;
        spark::Coin coin = mint;
        coin.S.deserialize(encoding);
        return coin;
    };

    const spark::Coin coin1 = withInfinityS(1);
    BOOST_REQUIRE(coin1.S.isInfinity());
    sparkState->AddMint(coin1, spark::CMintedCoinInfo::make(1, 1));

    // Pick an alias that shares coin1's bucket, where the lookup used to
    // fall back to Coin::operator== and match it.
    const auto mints = sparkState->GetMints();
    spark::Coin coin2 = withInfinityS(2);
    for (uint32_t x = 3; mints.bucket(coin2) != mints.bucket(coin1); ++x)
        coin2 = withInfinityS(x);
    BOOST_REQUIRE(coin2 == coin1);
    BOOST_REQUIRE(coin2.getHash() != coin1.getHash());

    // A lookup can skip the key equality where the library compares full
    // hashes first, so check the map's predicate directly as well.
    BOOST_CHECK(!mints.key_eq()(coin1, coin2));
    // The copy is the map whose buckets were inspected, so this check does
    // not depend on the state's own map having the same layout.
    BOOST_CHECK(mints.find(coin2) == mints.end());
    BOOST_CHECK(!sparkState->HasCoin(coin2));
    CValidationState aliasState;
    BOOST_CHECK(spark::CheckSparkMintDuplicates(aliasState, {coin2}, 2));
    CValidationState copyState;
    BOOST_CHECK(!spark::CheckSparkMintDuplicates(copyState, {coin1}, 2));

    sparkState->Reset();
}

BOOST_AUTO_TEST_CASE(infinity_coin_rejected_from_activation)
{
    auto& consensus = const_cast<Consensus::Params&>(::Params().GetConsensus());
    struct RestoreHeight {
        int& height;
        const int saved;
        ~RestoreHeight() { height = saved; }
    } restoreHeight{consensus.nSparkRejectInfinityStartBlock, consensus.nSparkRejectInfinityStartBlock};

    // A mint's value proof covers only C, so an honest mint stays otherwise
    // valid with S replaced by the point at infinity.
    spark::SpendKey spendKey(params);
    spark::FullViewKey fullViewKey(spendKey);
    spark::IncomingViewKey incomingViewKey(fullViewKey);
    spark::MintTransaction mint(
        params,
        {spark::MintedCoinData{spark::Address(incomingViewKey, 1), static_cast<uint64_t>(COIN), ""}},
        random_char_vector());
    const std::vector<CDataStream> serialized = mint.getMintedCoinsSerialized();
    CScript mintScript;
    mintScript << OP_SPARKMINT;
    mintScript.insert(mintScript.end(), serialized[0].begin(), serialized[0].end());
    const size_t sOffset = 2; // opcode, coin type, then S
    std::fill(mintScript.begin() + sOffset, mintScript.begin() + sOffset + GroupElement::memoryRequired(), 0);
    mintScript[sOffset + GroupElement::memoryRequired() - 1] = 1; // infinity flag

    const CTransaction& funding = coinbaseTxns[0];
    CMutableTransaction tx;
    tx.vin.emplace_back(funding.GetHash(), 0);
    tx.vout.emplace_back(COIN, mintScript);
    tx.vout.emplace_back(funding.vout[0].nValue - COIN, funding.vout[0].scriptPubKey);
    CBasicKeyStore keystore;
    keystore.AddKey(coinbaseKey);
    BOOST_REQUIRE(SignSignature(keystore, funding, tx, 0, SIGHASH_ALL));

    const CBlock block = CreateBlock({tx}, script);
    const auto blockValid = [&](int activationHeight, CValidationState& state) {
        consensus.nSparkRejectInfinityStartBlock = activationHeight;
        LOCK(cs_main);
        return TestBlockValidity(state, ::Params(), block, chainActive.Tip(), false, false);
    };
    CValidationState beforeState;
    BOOST_CHECK(blockValid(chainActive.Height() + 2, beforeState));
    CValidationState atState;
    BOOST_CHECK(!blockValid(chainActive.Height() + 1, atState));
    BOOST_CHECK_EQUAL(atState.GetRejectReason(), "bad-txns-spark-coin-infinity");
}

BOOST_AUTO_TEST_CASE(copy_from_isolates_minted_coins)
{
    const spark::Coin mint = CreateCoin(spark::COIN_TYPE_MINT, 1 * COIN);
    CBlock block;
    PopulateSparkTxInfo(block, {mint}, {});
    CBlockIndex index;
    index.pprev = chainActive.Tip();
    index.nHeight = chainActive.Height() + 1;
    sparkState->AddMintsToStateAndBlockIndex(&index, &block);
    BOOST_REQUIRE(sparkState->HasCoin(mint));

    spark::CSparkState snapshot;
    snapshot.CopyFrom(*sparkState);
    BOOST_CHECK(snapshot.HasCoin(mint));
    BOOST_CHECK_EQUAL(snapshot.GetTotalCoins(), sparkState->GetTotalCoins());
    BOOST_CHECK(
        snapshot.GetMintedCoinHeightAndId(mint) ==
        sparkState->GetMintedCoinHeightAndId(mint));

    const spark::Coin extra = CreateCoin(spark::COIN_TYPE_MINT, 2 * COIN);
    BOOST_REQUIRE(
        snapshot.AddMint(extra, spark::CMintedCoinInfo::make(1, index.nHeight + 1)));
    BOOST_CHECK(snapshot.HasCoin(extra));
    BOOST_CHECK(!sparkState->HasCoin(extra));
}

BOOST_AUTO_TEST_CASE(duplicate_mint_legacy_disconnect)
{
    const spark::Coin mint = CreateCoin(spark::COIN_TYPE_MINT, 1 * COIN);

    CBlock firstBlock;
    PopulateSparkTxInfo(firstBlock, {mint}, {});
    CBlockIndex firstIndex;
    firstIndex.pprev = chainActive.Tip();
    firstIndex.nHeight = chainActive.Height() + 1;
    sparkState->AddMintsToStateAndBlockIndex(&firstIndex, &firstBlock);

    CBlock duplicateBlock;
    PopulateSparkTxInfo(duplicateBlock, {mint, mint}, {});
    CBlockIndex duplicateIndex;
    duplicateIndex.pprev = &firstIndex;
    duplicateIndex.nHeight = firstIndex.nHeight + 1;
    sparkState->AddMintsToStateAndBlockIndex(&duplicateIndex, &duplicateBlock);

    BOOST_REQUIRE_EQUAL(sparkState->GetTotalCoins(), 1U);
    BOOST_REQUIRE_EQUAL(
        duplicateIndex.privacyData().sparkMintedCoins.at(1).size(), 2U);

    sparkState->RemoveBlock(&duplicateIndex);

    BOOST_CHECK(sparkState->HasCoin(mint));
    BOOST_CHECK(
        sparkState->GetMintedCoinHeightAndId(mint) ==
        std::make_pair(firstIndex.nHeight, 1));
    spark::CSparkState::SparkCoinGroupInfo group;
    BOOST_REQUIRE(sparkState->GetCoinGroupInfo(1, group));
    BOOST_CHECK_EQUAL(group.nCoins, 1);
    BOOST_CHECK(group.lastBlock == &firstIndex);

    sparkState->RemoveBlock(&firstIndex);
    BOOST_CHECK(!sparkState->HasCoin(mint));
    BOOST_CHECK(!sparkState->GetCoinGroupInfo(1, group));

    // Rebuilding from persisted block-index entries must preserve the same
    // occurrence and remain safe to disconnect.
    sparkState->AddBlock(&firstIndex);
    sparkState->AddBlock(&duplicateIndex);
    BOOST_REQUIRE_EQUAL(sparkState->GetTotalCoins(), 1U);
    sparkState->RemoveBlock(&duplicateIndex);
    BOOST_CHECK(
        sparkState->GetMintedCoinHeightAndId(mint) ==
        std::make_pair(firstIndex.nHeight, 1));
    sparkState->RemoveBlock(&firstIndex);
    BOOST_CHECK_EQUAL(sparkState->GetTotalCoins(), 0U);

    // A later duplicate can also be indexed in a different anonymity-set
    // group. Disconnecting that group must still preserve the earlier mint.
    auto& firstMints = firstIndex.ensurePrivacyData().sparkMintedCoins;
    auto& duplicateMints =
        duplicateIndex.ensurePrivacyData().sparkMintedCoins;
    firstMints.clear();
    duplicateMints.clear();
    firstMints[1].push_back(mint);
    duplicateMints[2].push_back(mint);
    sparkState->AddBlock(&firstIndex);
    sparkState->AddBlock(&duplicateIndex);
    BOOST_REQUIRE_EQUAL(sparkState->GetLatestCoinID(), 2);

    sparkState->RemoveBlock(&duplicateIndex);
    BOOST_CHECK(
        sparkState->GetMintedCoinHeightAndId(mint) ==
        std::make_pair(firstIndex.nHeight, 1));
    BOOST_CHECK_EQUAL(sparkState->GetLatestCoinID(), 1);
    BOOST_CHECK(!sparkState->GetCoinGroupInfo(2, group));
    sparkState->RemoveBlock(&firstIndex);
    BOOST_CHECK_EQUAL(sparkState->GetTotalCoins(), 0U);

    const spark::Coin sameBlockMint =
        CreateCoin(spark::COIN_TYPE_MINT, 2 * COIN);
    CBlock sameBlock;
    PopulateSparkTxInfo(sameBlock, {sameBlockMint, sameBlockMint}, {});
    CBlockIndex sameBlockIndex;
    sameBlockIndex.pprev = chainActive.Tip();
    sameBlockIndex.nHeight = chainActive.Height() + 1;
    sparkState->AddMintsToStateAndBlockIndex(&sameBlockIndex, &sameBlock);

    BOOST_REQUIRE_EQUAL(sparkState->GetTotalCoins(), 1U);
    sparkState->RemoveBlock(&sameBlockIndex);
    BOOST_CHECK_EQUAL(sparkState->GetTotalCoins(), 0U);
}

BOOST_AUTO_TEST_CASE(add_remove_block)
{
    GenerateBlocks(501);

    auto index1 = GenerateBlock({});
    auto block1 = GetCBlock(index1);
    PopulateSparkTxInfo(block1, {}, {});

    sparkState->AddBlock(index1);

    BOOST_CHECK_EQUAL(0, sparkState->GetMints().size());
    BOOST_CHECK_EQUAL(0, sparkState->GetSpends().size());

    // some mints
    std::vector<CMutableTransaction> txs;
    auto mint1 = GenerateMints({1 * COIN}, txs)[0];
    auto mint2 = GenerateMints({2 * COIN}, txs)[0];

    auto index2 = GenerateBlock({});
    auto block2 = GetCBlock(index2);
    PopulateSparkTxInfo(block2, {pwalletMain->sparkWallet->getCoinFromMeta(mint1), pwalletMain->sparkWallet->getCoinFromMeta(mint2)}, {});

    sparkState->AddMintsToStateAndBlockIndex(index2, &block2);
    sparkState->AddBlock(index2);

    BOOST_CHECK_EQUAL(2, sparkState->GetMints().size());
    BOOST_CHECK_EQUAL(0, sparkState->GetSpends().size());

    // some serials
    GroupElement lTag1, lTag2;
    lTag1.randomize();
    lTag2.randomize();

    auto index3 = GenerateBlock({});
    auto block3 = GetCBlock(index3);
    PopulateSparkTxInfo(block3, {}, {{lTag1, 1}, {lTag2, 1}});
    index3->ensurePrivacyData().spentLTags = block3.sparkTxInfo->spentLTags;

    sparkState->AddBlock(index3);

    BOOST_CHECK_EQUAL(2, sparkState->GetMints().size());
    BOOST_CHECK_EQUAL(2, sparkState->GetSpends().size());

    // both mint and lTag
    auto mint3 = GenerateMints({3 * COIN}, txs)[0];

    GroupElement lTag3;
    lTag3.randomize();

    auto index4 = GenerateBlock({});
    auto block4 = GetCBlock(index4);
    PopulateSparkTxInfo(block4, {pwalletMain->sparkWallet->getCoinFromMeta(mint3)}, {{lTag3, 1}});
    sparkState->AddMintsToStateAndBlockIndex(index4, &block4);
    index4->ensurePrivacyData().spentLTags = block4.sparkTxInfo->spentLTags;

    sparkState->AddBlock(index4);

    BOOST_CHECK_EQUAL(3, sparkState->GetMints().size());
    BOOST_CHECK_EQUAL(3, sparkState->GetSpends().size());

    // remove last block
    sparkState->RemoveBlock(index4);

    BOOST_CHECK_EQUAL(2, sparkState->GetMints().size());
    BOOST_CHECK_EQUAL(2, sparkState->GetSpends().size());

    // verify mints and spends on blocks
    BOOST_CHECK(sparkState->HasCoin(pwalletMain->sparkWallet->getCoinFromMeta(mint1)));
    BOOST_CHECK(sparkState->HasCoin(pwalletMain->sparkWallet->getCoinFromMeta(mint2)));
    BOOST_CHECK(!sparkState->HasCoin(pwalletMain->sparkWallet->getCoinFromMeta(mint3)));

    BOOST_CHECK(sparkState->IsUsedLTag(lTag1));
    BOOST_CHECK(sparkState->IsUsedLTag(lTag2));
    BOOST_CHECK(!sparkState->IsUsedLTag(lTag3));

    sparkState->Reset();
}

BOOST_AUTO_TEST_CASE(remove_block_preserves_legacy_duplicate_mint)
{
    GenerateBlocks(500);

    std::vector<CMutableTransaction> txs;
    const auto mint = GenerateMints({1 * COIN}, txs)[0];
    const auto coin = pwalletMain->sparkWallet->getCoinFromMeta(mint);

    const auto checkDuplicate = [&](size_t maxCoinInGroup, int duplicateGroupId) {
        spark::CSparkState state(maxCoinInGroup, 1);

        CBlock firstBlock;
        PopulateSparkTxInfo(firstBlock, {coin}, {});
        CBlockIndex firstIndex;
        firstIndex.pprev = chainActive.Tip();
        firstIndex.nHeight = chainActive.Height() + 1;
        state.AddMintsToStateAndBlockIndex(&firstIndex, &firstBlock);

        CBlock duplicateBlock;
        PopulateSparkTxInfo(duplicateBlock, {coin}, {});
        CBlockIndex duplicateIndex;
        duplicateIndex.pprev = &firstIndex;
        duplicateIndex.nHeight = firstIndex.nHeight + 1;
        state.AddMintsToStateAndBlockIndex(&duplicateIndex, &duplicateBlock);

        BOOST_REQUIRE_EQUAL(state.GetTotalCoins(), 1U);
        BOOST_REQUIRE_EQUAL(
            duplicateIndex.privacyData().sparkMintedCoins
                .at(duplicateGroupId).size(),
            1U);

        state.RemoveBlock(&duplicateIndex);
        BOOST_CHECK(
            state.GetMintedCoinHeightAndId(coin) ==
            std::make_pair(firstIndex.nHeight, 1));

        state.RemoveBlock(&firstIndex);
        BOOST_CHECK_EQUAL(state.GetTotalCoins(), 0U);
    };

    // Exercise duplicates in both the same group and a later group.
    checkDuplicate(10, 1);
    checkDuplicate(1, 2);
}

BOOST_AUTO_TEST_CASE(get_coin_group)
{
    GenerateBlocks(500);

    std::vector<CAmount> amounts(12, COIN);
    std::vector<CMutableTransaction> txs;

    auto mints = GenerateMints(amounts, txs);
    std::vector<spark::Coin> coins;
    std::vector<CBlockIndex*> indexes;
    std::vector<CBlock> blocks;

    for (size_t i = 0; i != mints.size(); i += 2) {
        auto index = GenerateBlock({txs[i], txs[i + 1]});

        auto block = GetCBlock(index);
        coins.push_back(pwalletMain->sparkWallet->getCoinFromMeta(mints[i + 1]));
        coins.push_back(pwalletMain->sparkWallet->getCoinFromMeta(mints[i]));

        PopulateSparkTxInfo(
             block,
             {
                pwalletMain->sparkWallet->getCoinFromMeta(mints[i]),
                pwalletMain->sparkWallet->getCoinFromMeta(mints[i + 1])
             },
             {});

        indexes.push_back(index);
        blocks.push_back(block);

        GenerateBlock({});
    }

    size_t maxSize = 6;
    size_t startCoin = 2;
    auto sparkState = new spark::CSparkState(maxSize, startCoin);

    auto addMintsToState = [&](CBlockIndex* index, CBlock const& block) {
        if (index->hasPrivacyData()) index->ensurePrivacyData().sparkMintedCoins.clear();
        sparkState->AddMintsToStateAndBlockIndex(index, &block);
    };

    auto verifyMints = [&](size_t i, size_t j, std::vector<spark::Coin> const& coinSet) {
        std::vector<spark::Coin> expected(coins.begin() + i, coins.begin() + j);
        std::reverse(expected.begin(), expected.end());

        BOOST_CHECK(expected == coinSet);
    };

    auto verifyGroup = [&](int expectedId, size_t expectedCoins, CBlockIndex* expectedFirst, CBlockIndex* expectedLast, int testId = 0) -> void {
        if (!testId) {
            testId = sparkState->GetLatestCoinID();
        }

        spark::CSparkState::SparkCoinGroupInfo group;

        BOOST_CHECK(sparkState->GetCoinGroupInfo(testId, group));
        if (expectedId > 0) { // verify last Id
            BOOST_CHECK_EQUAL(expectedId, testId);
        }

        BOOST_CHECK_EQUAL(expectedCoins, group.nCoins);
        BOOST_CHECK_EQUAL(expectedFirst, group.firstBlock);
        BOOST_CHECK_EQUAL(expectedLast, group.lastBlock);
    };


    addMintsToState(indexes[0], blocks[0]);
    addMintsToState(indexes[1], blocks[1]);
    addMintsToState(indexes[2], blocks[2]);

    verifyGroup(1, 6, indexes[0], indexes[2]);

    uint256 blockHashOut1;
    std::vector<spark::Coin> coinOut1;
    std::vector<unsigned char> setHash;

    BOOST_CHECK_EQUAL(6, sparkState->GetCoinSetForSpend(
        &chainActive,
        indexes[2]->nHeight,
        1,
        blockHashOut1,
        coinOut1,
        setHash));

    verifyMints(0, 6, coinOut1);
    BOOST_CHECK(indexes[2]->GetBlockHash() == blockHashOut1);

    // 8 coins, 1(6), 2(4)
    addMintsToState(indexes[3], blocks[3]);
    verifyGroup(2, 4, indexes[2], indexes[3]);
    verifyGroup(1, 6, indexes[0], indexes[2], 1);

    uint256 blockHashOut2;
    std::vector<spark::Coin> coinOut2;
    BOOST_CHECK_EQUAL(4, sparkState->GetCoinSetForSpend(
        &chainActive,
        indexes[3]->nHeight + 1,
        2,
        blockHashOut2,
        coinOut2,
        setHash));

    verifyMints(4, 8, coinOut2);
    BOOST_CHECK(indexes[3]->GetBlockHash() == blockHashOut2);

    // 10 coins, 1(6), 2(6)
    addMintsToState(indexes[4], blocks[4]);

    verifyGroup(2, 6, indexes[2], indexes[4]);
    verifyGroup(1, 6, indexes[0], indexes[2], 1);

    uint256 blockHashOut3;
    std::vector<spark::Coin> coinOut3;
    BOOST_CHECK_EQUAL(6, sparkState->GetCoinSetForSpend(
        &chainActive,
        indexes[4]->nHeight,
        2,
        blockHashOut3,
        coinOut3,
        setHash));

    verifyMints(4, 10, coinOut3);
    BOOST_CHECK(indexes[4]->GetBlockHash() == blockHashOut3);

    // 12 coins, 1(6), 2(6), 3(4)
    addMintsToState(indexes[5], blocks[5]);

    verifyGroup(3, 4, indexes[4], indexes[5]);
    verifyGroup(2, 6, indexes[2], indexes[4], 2);
    verifyGroup(1, 6, indexes[0], indexes[2], 1);

    uint256 blockHashOut4;
    std::vector<spark::Coin> coinOut4;
    BOOST_CHECK_EQUAL(4, sparkState->GetCoinSetForSpend(
        &chainActive,
        indexes[5]->nHeight,
        3,
        blockHashOut4,
        coinOut4,
        setHash));
        verifyMints(8, 12, coinOut4);

    // Get first group
    uint256 blockHashOut5;
    std::vector<spark::Coin> coinOut5;
    BOOST_CHECK_EQUAL(6, sparkState->GetCoinSetForSpend(
        &chainActive,
        indexes[5]->nHeight,
        1,
        blockHashOut5,
        coinOut5,
        setHash));

    verifyMints(0, 6, coinOut5);
    BOOST_CHECK(indexes[2]->GetBlockHash() == blockHashOut5);

    // Get first group with low max height
    uint256 blockHashOut6;
    std::vector<spark::Coin>  coinOut6;
    BOOST_CHECK_EQUAL(2, sparkState->GetCoinSetForSpend(
        &chainActive,
        indexes[0]->nHeight,
        1,
        blockHashOut6,
        coinOut6,
        setHash));

    verifyMints(0, 2, coinOut6);
    BOOST_CHECK(indexes[0]->GetBlockHash() == blockHashOut6);

    sparkState->RemoveBlock(indexes[5]);
    verifyGroup(2, 6, indexes[2], indexes[4]);
    verifyGroup(1, 6, indexes[0], indexes[2], 1);

    sparkState->Reset();
}

// Blocks carrying no privacy transactions must not allocate CBlockIndexPrivacyData.
// The block index keeps every entry alive for the lifetime of the process, so a
// stray unconditional ensurePrivacyData() on the connect path costs hundreds of
// megabytes over a full chain.
//
// The chain is generated past nSparkStartBlock and into the evo spork range so
// that the spark and spork connect paths are actually exercised; below those
// heights only the sigma/lelantus paths run and the check is nearly vacuous.
// nSparkNamesStartBlock is far too high to reach in a unit test, so the spark
// name path is not covered here.
BOOST_AUTO_TEST_CASE(no_privacy_data_for_empty_blocks)
{
    const Consensus::Params &consensus = ::Params().GetConsensus();

    // one block past the start of the evo spork range, which is the last of the
    // protocol activations this test can reach
    const int targetHeight = consensus.nEvoSporkStartBlock + 1;
    BOOST_REQUIRE(targetHeight > consensus.nSparkStartBlock);
    BOOST_REQUIRE(targetHeight < consensus.nEvoSporkStopBlock);

    std::vector<int> allocatedAt;
    while (chainActive.Height() < targetHeight) {
        CBlockIndex *index = GenerateBlock({});
        BOOST_REQUIRE(index != nullptr);
        if (index->hasPrivacyData())
            allocatedAt.push_back(index->nHeight);
    }

    // report the offending heights rather than just a count, so a regression
    // points straight at the activation that started allocating
    BOOST_CHECK_MESSAGE(allocatedAt.empty(),
        "privacy data allocated for " << allocatedAt.size() << " empty block(s), first at height "
        << (allocatedAt.empty() ? 0 : allocatedAt.front()));

    sparkState->Reset();
}

BOOST_AUTO_TEST_SUITE_END()
