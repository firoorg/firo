#include "txdb.h"
#include "uint256.h"
#include "random.h"
#include "pow.h"
#include "test/test_bitcoin.h"
#include "base58.h"

#include <map>
#include <memory>

#include <boost/assert.hpp>
#include <boost/test/unit_test.hpp>

extern CCriticalSection cs_args;
extern std::map<std::string, std::string> mapArgs;

struct TxdbTestingSetup : public TestingSetup
{
    CCoinsView view;
    CCoinsViewCache viewCache;

    TxdbTestingSetup()
    :TestingSetup(CBaseChainParams::TESTNET), viewCache(&view)
    {}
};

BOOST_FIXTURE_TEST_SUITE(txdb_tests, TxdbTestingSetup)

namespace
{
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

CTransaction TxFromStr(std::string const & str)
{
    CDataStream stream(ParseHex(str), SER_NETWORK, PROTOCOL_VERSION);
    CMutableTransaction tx;
    stream >> tx;
    return tx;
}

void AddTxToView(CTransaction const & tx, int height, CCoinsViewCache & viewCache)
{
    for (size_t i=0; i<tx.vout.size(); i++)
        viewCache.AddCoin(COutPoint(tx.GetHash(), i), Coin(tx.vout[i], height, tx.IsCoinBase()), false);
}
}

BOOST_AUTO_TEST_CASE(block_index_copy_deep_copies_privacy_data)
{
    CBlockIndex original;
    original.nHeight = 42;
    original.SetMTPReserved({uint256S("01"), uint256()});
    original.ensurePrivacyData().sparkSetHash[1] = {1, 2, 3};

    CBlockIndex copy(original);
    original.nHeight = 43;
    original.SetMTPReserved({uint256S("02"), uint256()});
    original.ensurePrivacyData().sparkSetHash[1][0] = 9;

    BOOST_CHECK_EQUAL(copy.nHeight, 42);
    BOOST_CHECK(copy.GetMTPReserved()[0] == uint256S("01"));
    BOOST_REQUIRE_EQUAL(copy.privacyData().sparkSetHash.at(1).size(), 3U);
    BOOST_CHECK_EQUAL(copy.privacyData().sparkSetHash.at(1)[0], 1);
}

BOOST_AUTO_TEST_CASE(active_sporks_preserve_lazy_privacy_ownership)
{
    ActiveSporkMap activeSporks;
    activeSporks.emplace("feature", std::make_pair(10, 20));

    CBlockIndex index;
    index.SetActiveDisablingSporks(activeSporks);
    BOOST_REQUIRE(index.hasPrivacyData());

    index.SetActiveDisablingSporks({});
    BOOST_CHECK(!index.hasPrivacyData());

    index.ensurePrivacyData().sparkSetHash[1] = {1};
    index.SetActiveDisablingSporks(activeSporks);
    index.SetActiveDisablingSporks({});

    BOOST_REQUIRE(index.hasPrivacyData());
    BOOST_CHECK(index.privacyData().activeDisablingSporks.empty());
    BOOST_CHECK_EQUAL(index.privacyData().sparkSetHash.at(1).size(), 1U);
}

BOOST_AUTO_TEST_CASE(disk_only_privacy_data_roundtrip_without_live_allocation)
{
    const auto& consensus = Params().GetConsensus();
    // At the stop height, the evo-spork payload is no longer serialized.
    const int legacyHeight = consensus.nEvoSporkStopBlock;
    BOOST_REQUIRE(legacyHeight >= consensus.nLelantusFixesStartBlock);
    BOOST_REQUIRE(legacyHeight < consensus.nSparkStartBlock);
    BOOST_REQUIRE(legacyHeight < consensus.nSparkNamesStartBlock);

    CBlockHeader header;
    header.nVersion = 1;
    header.nTime = 1;
    header.nBits = UintToArith256(consensus.powLimit).GetCompact();
    while (!CheckProofOfWork(header.GetHash(), header.nBits, consensus))
        ++header.nNonce;

    const uint256 blockHash = header.GetHash();
    CBlockIndex liveIndex(header);
    liveIndex.phashBlock = &blockHash;
    liveIndex.nHeight = legacyHeight;

    CDiskBlockIndex original(&liveIndex);
    original.mintedPubCoins[{1, 2}].push_back(CBigNum(11));
    original.sigmaMintedPubCoins[{sigma::CoinDenomination::SIGMA_DENOM_1, 3}] = {};
    original.lelantusMintedPubCoins[4] = {};
    original.anonymitySetHash[5] = {6, 7, 8};

    CDataStream encoded(SER_DISK, CLIENT_VERSION);
    encoded << original;

    CDiskBlockIndex decoded;
    encoded >> decoded;

    BOOST_CHECK(!decoded.hasPrivacyData());
    BOOST_CHECK_EQUAL(decoded.mintedPubCoins.size(), 1U);
    BOOST_CHECK_EQUAL(decoded.sigmaMintedPubCoins.size(), 1U);
    BOOST_CHECK_EQUAL(decoded.lelantusMintedPubCoins.size(), 1U);
    BOOST_CHECK(decoded.anonymitySetHash.at(5) == std::vector<unsigned char>({6, 7, 8}));

    CBlockTreeDB db(1 << 20, true, true);
    BOOST_REQUIRE(db.Write(std::make_pair('b', blockHash), decoded));

    std::map<uint256, std::unique_ptr<CBlockIndex>> loadedIndexes;
    auto insertBlockIndex = [&loadedIndexes](const uint256& hash) -> CBlockIndex* {
        if (hash.IsNull())
            return nullptr;

        auto& index = loadedIndexes[hash];
        if (!index) {
            index = std::make_unique<CBlockIndex>();
            index->phashBlock = &loadedIndexes.find(hash)->first;
        }
        return index.get();
    };

    BOOST_REQUIRE(db.LoadBlockIndexGuts(insertBlockIndex));
    BOOST_REQUIRE_EQUAL(loadedIndexes.size(), 1U);
    BOOST_CHECK(!loadedIndexes.at(blockHash)->hasPrivacyData());
}

BOOST_AUTO_TEST_CASE(block_index_rewrite_preserves_disk_only_privacy_data)
{
    ScopedMobileMode mobileMode;

    const auto& consensus = Params().GetConsensus();
    const int legacyHeight = consensus.nEvoSporkStopBlock;
    BOOST_REQUIRE(legacyHeight >= consensus.nLelantusFixesStartBlock);
    BOOST_REQUIRE(legacyHeight < consensus.nLelantusGracefulPeriod);

    CBlockHeader header;
    header.nVersion = 1;
    header.nTime = 1;
    header.nBits = 1;
    header.nNonce = 1;
    const uint256 blockHash = header.GetHash();

    CBlockIndex liveIndex(header);
    liveIndex.phashBlock = &blockHash;
    liveIndex.nHeight = legacyHeight;
    liveIndex.nTx = 1;

    const auto mintKey = std::make_pair(1, 2);
    const auto accumulatorKey = std::make_pair(2, 3);
    const auto sigmaMintKey =
        std::make_pair(sigma::CoinDenomination::SIGMA_DENOM_1, 4);
    const Scalar sigmaSerial{uint64_t{14}};
    const Scalar lelantusSerial{uint64_t{15}};
    GroupElement lelantusMintKey;
    lelantusMintKey.set_base_g();

    lelantus::MintValueData mintData;
    mintData.isJMint = true;
    mintData.amount = 16;
    mintData.encryptedValue = {17, 18};
    mintData.txHash = uint256S("19");

    CDiskBlockIndex storedIndex(&liveIndex);
    storedIndex.mintedPubCoins[mintKey].push_back(CBigNum(11));
    storedIndex.accumulatorChanges[accumulatorKey] =
        std::make_pair(CBigNum(12), 13);
    storedIndex.spentSerials.insert(CBigNum(14));
    storedIndex.sigmaMintedPubCoins[sigmaMintKey] = {};
    storedIndex.sigmaSpentSerials.emplace(
        sigmaSerial,
        sigma::CSpendCoinInfo{
            sigma::CoinDenomination::SIGMA_DENOM_10, 15});
    storedIndex.lelantusMintedPubCoins[4] = {};
    storedIndex.lelantusMintData.emplace(lelantusMintKey, mintData);
    storedIndex.anonymitySetHash[5] = {6, 7, 8};
    storedIndex.lelantusSpentSerials.emplace(lelantusSerial, 20);
    BOOST_REQUIRE(storedIndex.GetBlockHash() == blockHash);

    CBlockTreeDB db(1 << 20, true, true);
    const auto key = std::make_pair('b', blockHash);
    BOOST_REQUIRE(db.Write(key, storedIndex));

    liveIndex.nTx = 2;
    BOOST_REQUIRE(db.WriteBatchSync({}, 0, {&liveIndex}));

    CDiskBlockIndex rewrittenIndex;
    BOOST_REQUIRE(db.Read(key, rewrittenIndex));
    BOOST_CHECK_EQUAL(rewrittenIndex.nTx, 2U);

    BOOST_REQUIRE_EQUAL(rewrittenIndex.mintedPubCoins.size(), 1U);
    BOOST_REQUIRE_EQUAL(
        rewrittenIndex.mintedPubCoins.at(mintKey).size(), 1U);
    BOOST_CHECK(
        rewrittenIndex.mintedPubCoins.at(mintKey).front() == CBigNum(11));

    BOOST_REQUIRE_EQUAL(rewrittenIndex.accumulatorChanges.size(), 1U);
    BOOST_CHECK(
        rewrittenIndex.accumulatorChanges.at(accumulatorKey).first ==
        CBigNum(12));
    BOOST_CHECK_EQUAL(
        rewrittenIndex.accumulatorChanges.at(accumulatorKey).second, 13);

    BOOST_CHECK_EQUAL(rewrittenIndex.spentSerials.count(CBigNum(14)), 1U);

    BOOST_REQUIRE_EQUAL(rewrittenIndex.sigmaMintedPubCoins.size(), 1U);
    BOOST_CHECK(rewrittenIndex.sigmaMintedPubCoins.at(sigmaMintKey).empty());

    BOOST_REQUIRE_EQUAL(
        rewrittenIndex.sigmaSpentSerials.count(sigmaSerial), 1U);
    BOOST_CHECK(
        rewrittenIndex.sigmaSpentSerials.at(sigmaSerial).denomination ==
        sigma::CoinDenomination::SIGMA_DENOM_10);
    BOOST_CHECK_EQUAL(
        rewrittenIndex.sigmaSpentSerials.at(sigmaSerial).coinGroupId, 15);

    BOOST_REQUIRE_EQUAL(rewrittenIndex.lelantusMintedPubCoins.size(), 1U);
    BOOST_CHECK(rewrittenIndex.lelantusMintedPubCoins.at(4).empty());

    BOOST_REQUIRE_EQUAL(
        rewrittenIndex.lelantusMintData.count(lelantusMintKey), 1U);
    const auto& rewrittenMintData =
        rewrittenIndex.lelantusMintData.at(lelantusMintKey);
    BOOST_CHECK(rewrittenMintData.isJMint);
    BOOST_CHECK_EQUAL(rewrittenMintData.amount, 16U);
    BOOST_CHECK(
        rewrittenMintData.encryptedValue ==
        std::vector<unsigned char>({17, 18}));
    BOOST_CHECK(rewrittenMintData.txHash == uint256S("19"));

    BOOST_CHECK(
        rewrittenIndex.anonymitySetHash.at(5) ==
        std::vector<unsigned char>({6, 7, 8}));

    BOOST_REQUIRE_EQUAL(
        rewrittenIndex.lelantusSpentSerials.count(lelantusSerial), 1U);
    BOOST_CHECK_EQUAL(
        rewrittenIndex.lelantusSpentSerials.at(lelantusSerial), 20);
}

BOOST_AUTO_TEST_CASE(dbindexhelper_coinbase)
{
    //MTP Testnet: height: 7980, txid: 02fdd0c09e5e84c4fb2207f9a5b9bbdb181c71436660865ee0ce36e37fff3492
    CTransaction tx = TxFromStr("01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff05022c1f0104ffffffff062059925300000000232102a9ba61c5b6d3b6bbff24f8f972745bb9922448251ded2fddc5fdbc21d15b0ae0ac80f0fa02000000001976a914296134d2415bf1f2b518b3f673816d7e603b160088ac80f0fa02000000001976a914e1e1dc06a889c1b6d3eb00eef7a96f6a7cfb884888ac80f0fa02000000001976a914ab03ecfddee6330497be894d16c29ae341c123aa88ac80d1f008000000001976a9144281a58a1d5b2d3285e00cb45a8492debbdad4c588ac80f0fa02000000001976a9141fd264c0bb53bd9fef18e2248ddf1383d6e811ae88ac00000000");

    std::vector<CBitcoinAddress> const addresses {"TLNchzdLPyfdXp1eH4VSrUMx6wMjitzLbF", "TDk19wPKYq91i18qmY6U9FeTdTxwPeSveo", "TWZZcDGkNixTAMtRBqzZkkMHbq1G6vUTk5"
        , "TRZTFdNCKCKbLMQV8cZDkQN9Vwuuq4gDzT", "TG2ruj59E5b1u9G3F7HQVs6pCcVDBxrQve", "TCsTzQZKVn4fao8jDmB9zQBk9YQNEZ3XfS"};
    std::vector<CAmount> const amounts {14021, 500, 500, 500, 1500, 500};
    size_t const outNum = 6;

    {
        CDbIndexHelper dbIndexHelper(true, true);
        dbIndexHelper.ConnectTransaction(tx, 7980, 1, viewCache);

        BOOST_CHECK(dbIndexHelper.getAddressIndex().size() == outNum);
        BOOST_CHECK(dbIndexHelper.getAddressUnspentIndex().size() == outNum);
        BOOST_CHECK(dbIndexHelper.getSpentIndex().size() == 0);

        for(size_t i = 0; i < outNum; ++i) {
            uint160 key;
            AddressType type;
            addresses[i].GetIndexKey(key, type);

            BOOST_CHECK(dbIndexHelper.getAddressIndex()[i].first.hashBytes == key);
            BOOST_CHECK(dbIndexHelper.getAddressIndex()[i].first.type == type);
            BOOST_CHECK(dbIndexHelper.getAddressIndex()[i].first.spending == false);
            BOOST_CHECK(dbIndexHelper.getAddressIndex()[i].second == amounts[i]*100000);

            BOOST_CHECK(dbIndexHelper.getAddressUnspentIndex()[i].first.hashBytes == key);
            BOOST_CHECK(dbIndexHelper.getAddressUnspentIndex()[i].first.type == type);
            BOOST_CHECK(dbIndexHelper.getAddressUnspentIndex()[i].first.txhash == tx.GetHash());
            BOOST_CHECK(dbIndexHelper.getAddressUnspentIndex()[i].first.index == i);

            BOOST_CHECK(dbIndexHelper.getAddressUnspentIndex()[i].second.blockHeight == 7980);
            BOOST_CHECK(dbIndexHelper.getAddressUnspentIndex()[i].second.satoshis == amounts[i]*100000);
            BOOST_CHECK(dbIndexHelper.getAddressUnspentIndex()[i].second.script == tx.vout[i].scriptPubKey);
        }
    }
    {
        CDbIndexHelper dbIndexHelper(true, true);
        dbIndexHelper.DisconnectTransactionOutputs(tx, 7980, 1, viewCache);
        dbIndexHelper.DisconnectTransactionInputs(tx, 7980, 1, viewCache);

        BOOST_CHECK(dbIndexHelper.getAddressIndex().size() == outNum);
        BOOST_CHECK(dbIndexHelper.getAddressUnspentIndex().size() == outNum);

        for(size_t i = 0; i < outNum; ++i) {
            uint160 key;
            AddressType type;
            addresses[outNum-1-i].GetIndexKey(key, type);

            BOOST_CHECK(dbIndexHelper.getAddressIndex()[i].first.hashBytes == key);
            BOOST_CHECK(dbIndexHelper.getAddressIndex()[i].first.type == type);
            BOOST_CHECK(dbIndexHelper.getAddressIndex()[i].first.spending == false);
            BOOST_CHECK(dbIndexHelper.getAddressIndex()[i].second == amounts[outNum-1-i]*100000);

            BOOST_CHECK(dbIndexHelper.getAddressUnspentIndex()[i].first.hashBytes == key);
            BOOST_CHECK(dbIndexHelper.getAddressUnspentIndex()[i].first.type == type);
            BOOST_CHECK(dbIndexHelper.getAddressUnspentIndex()[i].first.txhash == tx.GetHash());
            BOOST_CHECK(dbIndexHelper.getAddressUnspentIndex()[i].first.index == outNum-1-i);

            BOOST_CHECK(dbIndexHelper.getAddressUnspentIndex()[i].second.blockHeight == 0);
            BOOST_CHECK(dbIndexHelper.getAddressUnspentIndex()[i].second.satoshis == -1);
            BOOST_CHECK(dbIndexHelper.getAddressUnspentIndex()[i].second.script.empty());
        }
    }
}

BOOST_AUTO_TEST_CASE(dbindexhelper_payToPubKey)
{
    //MTP Testnet: height: 7980, txid: 9c397b5f3cdee10e180c0ee3573a6756d6225689a88e0f04ef52a9c16ddee143
    CTransaction tx = TxFromStr("0100000002a34acae61b1982d305cad81c39c08e12dafe1210bc5d2827383c9084677466f3060000006a47304402205e2b24d71821b531dae6d43b4f71e95805cce91de3f6475c730f3e443bbbec18022040b7b0b35d3e8256e5964d80916bd6c5863c0c67f5f52f531a0ec88b7cbe633c012103e47e185a3c2b1f8841c93506d2754c23305a3fe1b30bd2b238f8a822dbe8c817fefffffff2061a55df2b3edf0b877b22a2dff3445cbb84c1291ad76ab1a23564bdb1c1bf010000006b483045022100f0384213872dc8bccdfbef57b5615d879715a8331ed3d1f792317cf6eed4ee0b022047ecb200adbb262b316c7f60d4162e0e76f92ed8c6d4ad54ba40e673085a4b7b01210218a0464189d0cf204f72c8ab23a44349ab2ee3cea1f17a2e46769d4459d4eed1feffffff0200ca9a3b000000001976a914bea51b29ede88488e486d7e0c29f1c50372292b688ace0f6a302000000001976a914fdd0796decc99e18a27ed5645983e41a940a063888ac5d1b0000");

    CTransaction in0prevtx = TxFromStr("0100000003b67ef417403bf15597be9084a4ae7d4eda26a46cfc2927479aff61e6f8069ca30000000049483045022100e56cac4ae2a86852eaf163b3c606d904d88547eb808c4e51e48f7c3acd41586302203a4d7720357f916f8b6f63602d91b56f6f356eb20d7ede23e1cd71d05b0645dc01feffffffb1cef81afdb88e2323fa79f61deab067eb8966e8caab984ce68e9a3920e85b280000000048473044022036b860d98b925cea1b29c3d3683f78f975d1dc7791299edd85026deb275ea60102204128be1157d5cbc8ede3614735aea9a10801dea73a94483204643ee1f374323a01feffffff03bea9c455cf7ba1bdd52ac1e3c0ccc5bcc28e228b79570c9b3c25f076b80d0a0000000048473044022021c5b14244bccae8b0d731679431430f25eae78252a8b151b92aafdbfbda06fd02206d9de88f2b049a02e3d5b04ee0f98d9865f4f068a688c1ca4b5ed81e12ffa85901feffffff0900e1f5050000000086c10280004c80f34801d6c3f2e519b8c126fb0236901c3453c9f85c93510905bb4cf472335ee6b7576ada433575071848b96ab77029bd268b37441916c45985583a79002978cf37c940bf60b245cb8b26bfdb1719fe7efec70f701554a7d923dfa37dc9438a9325987fd9d142fc4f4cb553faf774735dac1741f1ea3744e17aae9c583cb8ef7700e1f5050000000087c10281004c81e9fdf9bbb7dd7fccdf8339290c09004eb69f17d95a69a95d56afd0995c3d36f5cc01cedd68e2b4ed3576408a32ac26b3355b30941267a66db9306de76e132f70e34f1bc5e34b1e4c19e9386c36567b4b4b614b8d19de5b9e96ea17cbb9738912e264cdd6acbc3c69d83dc0f7792ff6fc3e3d62a7bdcd233bdf46c04b33e48eb20000e1f5050000000086c10280004c80c5cbfbb0d4b74b0ef9e9e6795f884b0689ed2fe5ce40e12ae52b0f4a9caef61b19d3a182f3423da48eb8ad3dd1c0ee5e99a0120132bf15d2b85b12b50a7aef80a23f4b3d7939aa39a8186ada78281047c6709df2b798edabfdbcb0fe14c41b52da5518897deaeee8700e81629fb72c1160c870296c1d5d7471db3697219e6e6a00e1f5050000000087c10281004c81e5b156fcd8023417284ee6c33f9c08ddd8ee537f6e9d0a174159db82559ad15048d39dceeade18effaa88062027257677a34e32c5ebcd3d454ac1c1a03b9366046c8c6c1b8a8c12e0e65dda9b19718b3e726784468065a4048b2f190c212677d0dc528b7a65481c9f2635ac0fb74ad7395086e44e0a8d6135b8ba0389e5670b50000e1f5050000000086c10280004c803b14504284b4d7bf5f04769e4868f32e0ec280b73b2b884baf7d8453513fbbd999bb95ec49a041cbdf9ca34c8dae7a947de5b19de7a39fef211daa690ade6ccd8b547f4351e8d285c1f761e5909524147eeeaecca2454b3952e91192544de32205fad742068888ac6c2a600012e03e2d19d0a591b153e7ce4975f6a65790686300e1f5050000000086c10280004c80398a5c04f253ef596dea3fc4638fd17b4711b38854ba874a12ec60ce80bf54407d570c4378890566bc3e6f8a58b4e1f8d991b9fc0d84eeeb8a21656cad92af52a7339d8fb9f355cde77569b6e3834ceb8bccfe0ae73a9adcdfad5526189789034988a2999b8ce543b85a946eecf5e600a0f5972a960e1caad737eb044c6ed25380457c3b000000001976a9145abba717dd8070680c7879705544ee7097168a6288ac00e1f5050000000087c10281004c81471c2755c0730fdcece567f2063c0af8521a51d317d75bdd04041b64d3e44d82deb3a1f35f2cfa1f2279e336cdfee3f269b4d93a075f4a1bafa339f6a88eadf7370992ac559b735b6e1ecd40f9a8a35fae74466174c7eb5fd4baf81ade81a71cc0d036729f2bac1ec72248295e259f9544e5b0ec7b846ec91400ddc8df877eac0000f902950000000086c10280004c8041757742e289f8417c16cc70f8ca37d266496b183f28027f2e1e819b9d0eeefe4aa12856006b8ae0040238c8d0a95f07cb697c3a33e1eb49270c65ca93a6f2e502604aad9e92b468511cd5670b36ca79aa70fed92dbb00a2c73a668245fab413c54175298317b68c076bf1a21331ffdd3594cbd6ff6d56f20e7932079997637aaf130000");
    CTransaction in1prevtx = TxFromStr("0100000003981b1f29641d81d1ad93d0f2df19d8f61e03d8cf75b3b9b0b2f973da0d4281a5000000006a473044022077bf3d4c5db1efdec98f0bcfd1cff3c6214ec190021d6036a271e569b746951502204e8ccb1a20d20691fd193780f0f09cbbfb741c72e0188462021424a2b0871ec701210393ccc691ea6e264f9662f7046f54f5f19a71e326e6e6fc6472c36e3f85262652feffffff981b1f29641d81d1ad93d0f2df19d8f61e03d8cf75b3b9b0b2f973da0d4281a5010000006a47304402202917190e404d69e9f3c13719d9eba429c6405eaffae3add789fb8367d2c5ece90220349dca001c710aa38f3e18a66b8253e159f63276a4ac90f751ada713ef7874810121021c402f5fb63a9febf3469c8c1a87c53b70558c9afa8a12a5e5b00e0dbbd18b23feffffffe012840b13c7d2b6c05355a0e6bacb23e7bb9aa5642f10b43ffcff13975f8cf8010000006b483045022100db8aba66c68be1a2ebc035e91740526374b3fb0651a671d46b0a2e535cb674d4022076524131d0aafc44f8c24386150fdaef521b8530b15bb1ee012fa4abdbc4134f01210243154d9062048cb56cd4e76b10ca7ecda812b650e5e4bab8bdfc4eb8d26bd44efeffffff0200ca9a3b000000001976a91449bacea37615b3e96a2167aab5940c32de1a0b6088ac0002c402000000001976a914126b4b949e8d973c02bbd0599e84130f33ea641288acbc120000");

    AddTxToView(in0prevtx, 7980, viewCache);
    AddTxToView(in1prevtx, 7980, viewCache);

    size_t const inNum = 2;
    std::vector<size_t> const prevout_idx {6, 1};
    std::vector<std::string> const prevout_txids {"f366746784903c3827285dbc1012feda128ec0391cd8ca05d382191be6ca4aa3", "bfc1b1bd6435a2b16ad71a29c184bb5c44f3dfa2227b870bdf3e2bdf551a06f2"};
    std::vector<CBitcoinAddress> const in_addrs {"TJExcfNmX7mAcFiaoDV6NvYAVZKS6hujwa", "TBebhWryrf6csNh4RhP4vbJWPgpQGjS1Pw"};
    std::vector<CAmount> const in_amounts {-in0prevtx.vout[6].nValue, -in1prevtx.vout[1].nValue};

    size_t const outNum = 2;
    std::vector<CBitcoinAddress> const out_addrs {"TTMFBHDELHAgevutxsNDGLeq15N8G29mjY", "TZ7FheEQQjfougHqtBqoNknMmzrMESyKJZ"};
    std::vector<CAmount> const out_amounts {10000, 443};

    {
        CDbIndexHelper dbIndexHelper(true, true);
        dbIndexHelper.ConnectTransaction(tx, 7980, 1, viewCache);

        BOOST_CHECK(dbIndexHelper.getAddressIndex().size() == inNum + outNum);
        BOOST_CHECK(dbIndexHelper.getAddressUnspentIndex().size() == inNum + outNum);
        BOOST_CHECK(dbIndexHelper.getSpentIndex().size() == inNum);

        for(size_t i = 0; i < inNum; ++i) {
            uint160 key;
            AddressType type;
            in_addrs[i].GetIndexKey(key, type);

            BOOST_CHECK(dbIndexHelper.getAddressIndex()[i].first.hashBytes == key);
            BOOST_CHECK(dbIndexHelper.getAddressIndex()[i].first.type == type);
            BOOST_CHECK(dbIndexHelper.getAddressIndex()[i].first.spending == true);
            BOOST_CHECK(dbIndexHelper.getAddressIndex()[i].second == in_amounts[i]);

            BOOST_CHECK(dbIndexHelper.getSpentIndex()[i].first.txid == uint256S(prevout_txids[i].c_str()));
            BOOST_CHECK(dbIndexHelper.getSpentIndex()[i].first.outputIndex == prevout_idx[i]);
        }
    }

    {
        CDbIndexHelper dbIndexHelper(true, true);
        dbIndexHelper.DisconnectTransactionOutputs(tx, 7980, 1, viewCache);
        dbIndexHelper.DisconnectTransactionInputs(tx, 7980, 1, viewCache);

        BOOST_CHECK(dbIndexHelper.getAddressIndex().size() == inNum + outNum);
        BOOST_CHECK(dbIndexHelper.getAddressUnspentIndex().size() == inNum + outNum);
        BOOST_CHECK(dbIndexHelper.getSpentIndex().size() == inNum);

        for(size_t i = 0; i < inNum; ++i) {
            uint160 key;
            AddressType type;
            in_addrs[inNum-1-i].GetIndexKey(key, type);

            BOOST_CHECK(dbIndexHelper.getAddressIndex()[outNum + i].first.hashBytes == key);
            BOOST_CHECK(dbIndexHelper.getAddressIndex()[outNum + i].first.type == type);
            BOOST_CHECK(dbIndexHelper.getAddressIndex()[outNum + i].first.spending == true);
            BOOST_CHECK(dbIndexHelper.getAddressIndex()[outNum + i].second == in_amounts[inNum-1-i]);

            BOOST_CHECK(dbIndexHelper.getSpentIndex()[i].first.txid == uint256S(prevout_txids[inNum-1-i].c_str()));
            BOOST_CHECK(dbIndexHelper.getSpentIndex()[i].first.outputIndex == prevout_idx[inNum-1-i]);
        }
    }
}


BOOST_AUTO_TEST_CASE(dbindexhelper_zeromint)
{
    //MTP Testnet: height: 6728, txid: 0aa9ab385d8c2cefbeba345969bfb41b5ed3cfcb81eaa35b27ebcbff4596958e
    CTransaction tx = TxFromStr("010000000132db799f90445abb08cc0e76640ef5f981b5f66ee1438bb262292d0aff2251a10000000048473044022068da3f6e83b9f20fb38fe18c701bb7f0ac47a6b414fa06d077b5a18b0a436a1502207284a097865cfb57e132ba4e7fdd391ce40e876e2646c10e524423bea9ab6feb01feffffff0200e1f5050000000086c10280004c80631b386a06b44b19161e7ffa21e5a27d27d62584f087c3790227f3098b2211dad2bcf9064b8f151c9747fc89073a53b418fa0f1673b69e907f863585f0a7f12a3ea7d0c5a3e9010555d0063ce5720ad213726f0fa42934b1fa456800ebbbc7bd48b4ba20c229787727e9385fa1d10a4f05f764fab1647e23c8b6ac20d92b3f02c02a6d4d000000001976a914dc3314391a63245899a67996a0e6e0d2b876e9f288acf7160000");
    int txHeight = 6728;

    CTransaction in0prevtx = TxFromStr("01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff0502c7120101ffffffff07004e725300000000232103b2445f3eed00d7c787610c2bce8991018bf9c8480bf7f7135f67172c88dc74e1ac80f0fa02000000001976a914296134d2415bf1f2b518b3f673816d7e603b160088ac80f0fa02000000001976a914e1e1dc06a889c1b6d3eb00eef7a96f6a7cfb884888ac80f0fa02000000001976a914ab03ecfddee6330497be894d16c29ae341c123aa88ac80d1f008000000001976a9144281a58a1d5b2d3285e00cb45a8492debbdad4c588ac80f0fa02000000001976a9141fd264c0bb53bd9fef18e2248ddf1383d6e811ae88ac8017b42c000000001976a9146253812bc17c954e732acee6954d0ed036f7d95988ac00000000");

    AddTxToView(in0prevtx, txHeight, viewCache);

    size_t const inNum = 1;
    std::vector<size_t> const prevout_idx {0};
    std::vector<std::string> const prevout_txids {"a15122ff0a2d2962b28b43e16ef6b581f9f50e64760ecc08bb5a44909f79db32"};
    std::vector<CBitcoinAddress> const in_addrs {"TUMBV6mfYExRrFPf4iFHnH9uXZCAR2QGCL"};
    std::vector<CAmount> const in_amounts {-in0prevtx.vout[0].nValue};

    size_t const outNum = 2;
    std::vector<CBitcoinAddress> const out_addrs {"", "TW3WrHvUYvUncZiYrGZ1kKrkGG9XxSGv8g"};
    std::vector<CAmount> const out_amounts {1000, 12990};

    {
        CDbIndexHelper dbIndexHelper(true, true);
        dbIndexHelper.ConnectTransaction(tx, txHeight, 1, viewCache);

        BOOST_CHECK(dbIndexHelper.getAddressIndex().size() == inNum + outNum);
        BOOST_CHECK(dbIndexHelper.getAddressUnspentIndex().size() == 2);
        BOOST_CHECK(dbIndexHelper.getSpentIndex().size() == 1);

        for(size_t i = 0; i < inNum; ++i) {
            uint160 key;
            AddressType type;
            in_addrs[i].GetIndexKey(key, type);

            BOOST_CHECK(dbIndexHelper.getAddressIndex()[i].first.hashBytes == key);
            BOOST_CHECK(dbIndexHelper.getAddressIndex()[i].first.type == type);
            BOOST_CHECK(dbIndexHelper.getAddressIndex()[i].first.spending == true);
            BOOST_CHECK(dbIndexHelper.getAddressIndex()[i].second == in_amounts[i]);

            BOOST_CHECK(dbIndexHelper.getAddressUnspentIndex()[i].first.hashBytes == key);
            BOOST_CHECK(dbIndexHelper.getAddressUnspentIndex()[i].first.type == type);
            BOOST_CHECK(dbIndexHelper.getAddressUnspentIndex()[i].first.txhash == in0prevtx.GetHash());
            BOOST_CHECK(dbIndexHelper.getAddressUnspentIndex()[i].first.index == 0);

            BOOST_CHECK(dbIndexHelper.getAddressUnspentIndex()[i].second.blockHeight == 0);
            BOOST_CHECK(dbIndexHelper.getAddressUnspentIndex()[i].second.satoshis == -1);
            BOOST_CHECK(dbIndexHelper.getAddressUnspentIndex()[i].second.script.empty());


            BOOST_CHECK(dbIndexHelper.getSpentIndex()[i].first.txid == uint256S(prevout_txids[i].c_str()));
            BOOST_CHECK(dbIndexHelper.getSpentIndex()[i].first.outputIndex == prevout_idx[i]);
        }

        //The zerocoin mint output
        uint160 key;
        AddressType type = AddressType::zerocoinMint;
        BOOST_CHECK(dbIndexHelper.getAddressIndex()[1].first.hashBytes == key);
        BOOST_CHECK(dbIndexHelper.getAddressIndex()[1].first.type == type);
        BOOST_CHECK(dbIndexHelper.getAddressIndex()[1].first.spending == false);
        BOOST_CHECK(dbIndexHelper.getAddressIndex()[1].second == out_amounts[0] * 1e+5);

        //The change output
        out_addrs[1].GetIndexKey(key, type);
        BOOST_CHECK(dbIndexHelper.getAddressIndex()[2].first.hashBytes == key);
        BOOST_CHECK(dbIndexHelper.getAddressIndex()[2].first.type == type);
        BOOST_CHECK(dbIndexHelper.getAddressIndex()[2].first.spending == false);
        BOOST_CHECK(dbIndexHelper.getAddressIndex()[2].second == out_amounts[1] * 1e+5);

        BOOST_CHECK(dbIndexHelper.getAddressUnspentIndex()[1].first.hashBytes == key);
        BOOST_CHECK(dbIndexHelper.getAddressUnspentIndex()[1].first.type == type);
        BOOST_CHECK(dbIndexHelper.getAddressUnspentIndex()[1].first.txhash == tx.GetHash());
        BOOST_CHECK(dbIndexHelper.getAddressUnspentIndex()[1].first.index == 1);

        BOOST_CHECK(dbIndexHelper.getAddressUnspentIndex()[1].second.blockHeight == txHeight);
        BOOST_CHECK(dbIndexHelper.getAddressUnspentIndex()[1].second.satoshis == out_amounts[1] * 1e+5);
        BOOST_CHECK(dbIndexHelper.getAddressUnspentIndex()[1].second.script == tx.vout[1].scriptPubKey);
    }
}


BOOST_AUTO_TEST_CASE(dbindexhelper_zerospend)
{
    //MTP Testnet: height: 6950, txid: 714282ee1f890c0137e111b233c7870d2978077c353da870c12502338d7158e2
    CTransaction tx = TxFromStr("01000000010000000000000000000000000000000000000000000000000000000000000000fffffffffd535fc2024f5f0100000046b8dfca04384770d740b93d9a1c94089a0f529ac527927b69e1b391b930d44084e94cb2f25c9650882e07d46edf19781dd03d1415a5402590edbbe686d604b536a097e80bcf02812db086848847b2203aa51e763bb87e65f586714c0a413455739e57d79894080f7b54acf66becbca73af5dad514b2b7db8ac67b26fd9e438bafdcd850e11b3e7aa9c6015e995db22fcb92112df47748ce7aaa90737628c54b1ea2130c69b89e7fa86fa5e89cf445ff8864573de00d7e7ebd0182fde77a564f0fd7d345601f58fb361580d09dd5647b6889724c2c160c015012c6c4a0b000fd6802a60d8f8874c8e326e055c76ee80ceadb85d8257220d6fccad9d32f56c5b67b4f533f18c9dbbf5e4a9fc4239582a95be1e5bcb11ab01a12a51fc918028d3d113ada87c62b373917bef8c37c228503d0b0a82a8267d2a29f8acb079f816ba2820b4f044e73e55687c1501a60b7d159108345693210d8f9cedc01a9dc1d79ece8caf80e7618949cd2b1637e88c6d139bb455d55e7d12787777a40ef03f013a4f4ec26c7b34fe7be15165cd22ead54358df7ec555ad3c28da34307f7de2578b71407a8de63e970e19551186a240705992b17ad447f5a30c487916ce59ca33ce582ac17fa1cf5e083ddc2d49f89418f428bedcbbb4947b9fd55e3b9029c627333b2e2b29c2739fdd5dcc56e61adec57b570449b9bdb52e34f9cfa837c8605aa51ce043b490d04d9075ff8d8e84f9ebf63ba5386cf1d05f69b37358dff1384570d24609cbe239b6b356db22bfa58b78041493ac72fc3c4e4baab5e9242ae2c1b0def3af2f3269d0d3264b262c8a83bc379d4d5a8068da96b0b3445146f2cb974d069a07c5955fd33904123c1a8c5e35aabc5ed9f03167d6717dde6afe875e9925cda429f11419a2855d5406d9bbe343060b7990f0f1f1e6dc7eb69906f7d1559b5d6967736242f4df257818040a788085fb1a841ba6822d4c97f693e665013b96a2dbe3925eeb8b4f4c06f9d8d459cdd7c8e2e695fc8dbc601544071b647924d0dfd4d0296be59759cdafa078490b7ca751ed9989b663401b15f99ba12edf6bfd7c61c4aec43fbe11b1d57f6772d4f54c6b699b669720b3163bc9e961ee8de3fc37941e43a1d3f6b4baa4db15dcc20efc2806461b8abff304dc98607b666914f96668362144dd76ebcc34bfd6902604eec23aa3884ad42ac565d4e0634144ccf195a7481f573756a24856f2e1fa7519ec8d09eb07411b96ace6fc6846ffff95fdfa6885ec6ebac86cd169e24bad6abe6e903d2b135b24caf81ac78820b7be520990343e317f59d61ec3954db93a2f2fae82c099addd8bd83f307fc49df1486b16e5be07d40220371f20ba7ff66eb87a710a1c9e0ccccf0e038400cd4a45564691310c1638ecf330a651a9fc88019cc2f24074796c18c6f325d90d362983271204a9c90653f241c5e38c9f5250be2af01f9042f784cd2f83098b2c6ef28a1a6fadc4b8315126437143e5803f82356f63bf341cf44ef0d6526b9365e82983a050c168caee1d4ccb46d3968068736b9c7347d6e78e6d2fb3c8794ac3b0c0fddf7ab41223dd53896e691b2c8d64b222b961c41033eba71df43865f64522107de8b32755504fc352fdbed9290ad7b410732ac63c4b51e0af6120a9bd86d2b134b6236a9f95ddd7544d313d4a4335abb4ab1f0aa4745ad77dc18800780a7db45e54d86387b120ba5bed04d1933c10bfa60bdac4e38a6ca8bac642069e418da43ccc7f201520964b1b3aa5b771f4eaf906fb54fe23bfcfc24b7392637c61d23e9556fc0ec7f6e6c15c889f5021c81c6676ff7c3e073cfe7108ddf8325730e7cbfcfe17ec8512220f3f59563227e275b05cd24f400c5203110c7ae18ad6c42df66733766d0ada13fbc80927e1392057c785313dfc4f4ba4b92231cbb9ecd9078c5ce7f212b268944e6ec2930ecfa242d10761cac0def2bb8f615420c549723b84de43b11e738ee883564a7d49dd32cdedeabecdaa3361b52d3b8dd4614c095adf04153f92576d2788bac094f5f171aa43cdeed9e99ed306b1da603fd6902b4ccfc0c374fd5582865d104bb6fabfced1be3f6c2738cee483f38219343d280023aae93e741839202c4ff8cd1b59adc011731b93103dbebdd980b4fd924b92c7f137080a828b00d7b0532038769b2f91b88673b9ff2bb24e9ac7e91e1f6b0644ff76fdb71a9f551d308606cbc10fc3a98a320261a34b7131242657f3912c9a9b8ea2a30ba0c358144093b36a14c4f4e10531279764d9ca89a015fefba80c918d9a204c1ce8e15e39d860d5d051a9a317349264ce8ee1e9032c9671194c09f15c0a935c5d2b2830c3de7fe337d3bb7c5d6cd03f84e2c5315a0915c0ff25458b64897241321fd7583830246b9fcff3b94ff38fa950cf75730094ced159fe8c0e37e160dd51377103c03b37ffb69634c1fd0642f9a782083059ae3ffada9710e96763707ac45418b48429a0143f4ee7e43846d0b224e4920a30b46b730c3c41dad901412bf6e7064d072c99e1fbd0c091d4cd5e954c39c4a5fd36604f323f0ea93df7151768ae23e71edebd1f3ce9a64e5e085c12f90279078cb01c417c1786ad141bbbe5921a991f4b034123a3dcf98e27c7ab599792abb9adfd1c447bd81959798584e11b49533bb2872d4ac3d9fb0ea2bcb66cedd6800545e608b81b86e832f12073a6dfb7140a17eb53deccf121c012dda4f255565f0799bf2759355f2d32ef763fcee468b7dad0ee2e8991cb6eb68cf89f2771f7305698bee29ccd6c1649d79c9e6f0e5567f7f9c9ed604935d10e808cbe4f13abfd51206e9ba7daab35e884a2357b104dd8309aec3f642beed5b817b4be189e3512d9939f7fe1a2b4485e5e2d0b844a4f43a66bef526b4c0433829eac8e42fb22114c113f35b0f0a8edf296eb613c22f7071c900466f0f9ff118791733876f47fbd31da01efae3759366fd668242d1035c23ac0ded201310e4fe21e7a493caac4fbd4c4f6704ed598429bc336d23d8c6991e03d3fc9f1207ec310846f5c8886bceb46b93d818fa67bc2672a7646ddd1274642a959557d9dc6cb81220fc6243dde1245291e68d83a74e34c389840f272f75684c40ec03c3c34f0f20afdb657344470446c4b87a9c8546fd41f3c7a6dde1761122d89e20d866ae0639ab10f4969401e5c4b30b94da2a37f97d01af1bae6ea23bdfd0672ed968056bf38a45b256c1b6e90ad34581bc5f07fd350190ee5ed86d67b1984b3a4872c10b02915a081c947f21f79b5de946c6ff57112bd100d641a6f084168501b5e75e59acb49ed63b74fad734fa54c2e35521a66afc07a40ce2898c2df6b2d6bc7dc49b89a6e0797aa86dfcad5567e7e2c26aae9fa3983fd8f5bd20b566a2155337e9c7545c9d10197e704d4f76058b0856f174d2ac15d1224273c5c11525a2b6702f3d06089501df2fcc16033abac0d59f6346c48059a0c1293199ecc53fb54ddbeaf55a8caa9d056cbb53bc434f5d22c64ff91a433ebe77acdf761a62b6f36b317262d436f845418fdf9e119f14d8248e5fbfb5d8ef1e232e4122b69384510f206a2b2efcaa235f139b2fd483344f64917af2262b13192c3f606206c784bfcf8c4780aff608a5b26a64c38e210c70c5c3bca44b51a7d5c7f816e124009753b6d8f939b0c285d44eaa00fd35014bcd608384b106d1e33c71c9c352f2b8e32eb3d27b80e8f1171c8076ee04bbe1bc24131bcc7abb3f720047233db67163429325678d9e7bb8918193ab975137c13d5896230f8e41e78d46e4c5bc9374f5ba8a10a3ea094c8ac0519959b3d7911bf88c43ae7b8ec969b9c76411e9b0ee19a52e25191da343472c120f21eff873afbaa84808b86ae55e9f589eb8b25eabace3932b656b257478c9df6c106b9ecf337f30ab453c30af3687beffc24232d7fef520d7ff164f46d469209627b07ad57d30a06cc5107ec60b9d84d2c43fd60976205db1076dbc67433cec5f5bf51b410885bc528c2519edfc08d45791b1634b9be5c24beeb2cd910952e812e1d725f0dbb38c84aa00ac52c4b66c9b227bd8113328adab4382ff63f17e2db00819de1917579d6607fa659fd599e3094a269f5a668e4b96f601fd3501019b0155496f83e7f3f817576d5356ad47090dd8682a465cfe5c9c804aba9d2f09846c1476e87a7e42355ecda2b7c7dc359baa714e26849917b7fe6666b84965ed8867fb716b47adb08452b67fdf91de373045fb3e306ea429b80a570214f7985e5e47395fb8b2a928de075a60db8485831c052636d268c1725c2f63b86bd75432b92d470a093231381ca9282324bc5a69296fcaef4efa652376f49bb4739da3dbd8401810e65d451091b7c44b16f13e032e58e9ce0fb601bdf0730ef81bb1cab5614422d9a0d2d1d49b07ef2bc15e97ce78ef719d5e39e26905b913461bb11c9cb3e9ff65b528a1b0d0bedb12ed2e805d945cb7cb33804577756183acf8244ea8dde9f0fb7f5ad55f04b90108c3ad254c743ef17fd5420ca6a51dffb8b1f632941c99065bab8f137696e75736fd5783ce12dcb400fd3501c09dc3947bef095ae48dde6d13adcb8bee6311b854be0ae056e6bacda57fdeddb36239a6d0333cdffa2d83f49f6690154e0ad69ad2eba1f133a381c043b55b0db297554dda528841ed925447ec0e74108c48992fdcbfa311ee75b86f1461148dcd89a40e03caf2d7e2e069dca825ff57ab2ce42d837bde482230e9b36d0e560948dba31091607c75dfeb72ffffc5e2fbec31848ba875f8e91690247c9b727b3eb64f200c8ff69200a673a4b5b9034289793d1e1049202733c0de01088c9afbaa8174d55e11199eb2a0748c3bc010a3fae261f89040c7965efdc01bad31ae61e049839520d1cf30616c9c994f708ff32c96538d63ba73a47ac69efeb23c0982ecdd4d81f7522f84d5feac44ee89035fe7cd2bc1c17a5d8165853b8712936f56eaa4077c0a8fdf5be262574f9a81fbfdf6d67e8c4402a432726d5d6b335839be425dcb9fe241977a91f28ff05ed4f403c8be78beff8621b36793ff94fd3c43ffce7d3c27d1e2051a56276941f5b1f3d4f435ff8ef28230b9e1c50c6dc0e71b90d29ae93a867372ab9e9f6569dd49cb77f97184e9a7a23296cb2c1b265be2f76a6835c62f23d2ff5a13db4ef001879ac10f52fb82827b7a5fdf48a3b2aa1be03f3200effbaa6cee29fbc282b26533cbddc7291eecd6f8e820650b1bfdd4019288a46af66ca5096b7f39f7a6b8832611be74a8a5bf31b3fb224d31d0ba6d5c638986fbe3107e4950e6bd2e493fb87f0b1d09e533283479030b9b5c948033b5bab3c630306daac911e8d6fce37bd841bde551e19e031c11f65e995c05b1b740002225522ab65cef66b60f1f9fda5e1774ea824b01dc38000bee21fa21affabffc68eb05bdba9d1d0a71440dc5de84c8908c564bef7a0475aaf605e90928312e3af51993ef5cf3afa43631728361a3e77c8df6200bb9b02249c00726c202057f06039a477bb60a95361de07cccb963019e8b62849e0b3233f84fe605b9e22da2aea11fc46b68e753b82422e873212240dad6ac0d4df2d31076c8297933cec644261d3b7a07ffff1956f90f0381a5a61aafd0317093bbed7964d9396482d7eac84dac8349a6704a050d5a8b7b765be617c90426a332297fe969ec7e4a553375985e625862de4ab50e23b52cff299179d3e2991b1bdd6bfb03c6eeaea7540e3838c7016cd11dedc42d6fbbe3ac9d6feaff4538e06000deb1b06c8e063671e75b1a1910b587c2e5e4bb78870eabf87c57fb7c5bad40f1f84ba157b2a0c70fdf4fe7febdbdc5785532c85f71c8a2529fe06f0156b76399df358ad9d7289440e28ccaf8c33195669e4a9bdfc1875916089e813ad25481fd5801898c80ea57950f04f8027821af4c181d5e0c743944e076f350124c559fa145e3f8d0cc2d4a547570f9f02854de463267472ebec2f3ebc424bae91bf00caa3849e23f7c14c2953afacabcd17d6f8e1319f5e046b4f93d57fded2815164134d7e0e7f10086afdeb22f387e1d417d5a2dbb095d090eb73e2cf6bda296b1ad5409ef3fa6f9464efa1b0ed69dc10960c794c9eaea983efe8b955b5c050831902939fdd4bc2c1f02da9dbfaa4b64c6f5627232f74f23d177385cc66b7d08123468888d2419d8dc0cd4d8c3d4d46c3584ae8c4d705ea7859097b0d1295f3cf3c95b664c91b07d9bc12cde6c831cd384b72da47ef75ef7878c6d4e01c7601d927ba47b1d67098a828ee8c9cffae5ac0e9cf2bf92513f5c5d3c3c407683fb89e1f3ffebb4581a401813f04aa73c1a4016847d8a4a98518cf5bf417a93cbb5e28e296fe66db34314ba69978becde27bc6674ad9623afe0f9ccece5b52c46069d26d1d4c7e9a0d5a92400a03955e2def0dbbe7f689b21fe15c80876a6907334422ef5f1c46082f8527182592d23b3c3c6fa6efbf04a6237e65410631bb370e5cce53d7503fd58018b98c7e98b99c8e2036ceb762db32042beda5796e2a62bca2ad4c4a390a540b1929f90b6d29d2c33375540f61bc0380218d121227d2bff194dfaf5d412c059f778eaf5f315da3acb5bc3186b95b33b2a3f641d6c9a5bb267638cc5c726fe6654eefd163f8e4264b6f3a234d221f5eb0edc57c1861c14cbde4efb6728c3609527ad5b8b4b109b56d4cc253bfc5093d68ef660c9c4123d15de2be173074e9c9779695a15c9d4dcfd13ce64f51356db07870ce3b93a823de0adf9265242dcd1debcfeb84634bc5971728dc4b961b390fc92cd5f2c0c2bf7fa6c2990361806f184e45b7f6b54ae1cefe1a5c6fbdafddd3d01572eaa2d3c92d689a4f1309c21c992f90aa4035f9b7020d3cf3b1ef9f07cdc9747f5e941201ce3c82af7f1946f35d9bb098473615f0b5b90527db0dc43b29652f89405843a1d77b081c4e6198e38dea68cc32228980be88731acf942616fac957b13487687fa8baefd58010691b8b11d45d0282c01ce5c6a5d2c855b02f352f945bbf3b48ccebb07f7eafebbc1c5e0fb841ea94b9fcf7b5634a67a5510c9a13761aa13fa57877beea9a7e34aa8c5c1ae22cbe56acf28e2e635f72f2b10b8c8e9e0f165e9e3fdb281b2ab7a83e229bf265e893d4d828ad776870405f59525db521fcb720c8230fc0c66ddaed04d5c4ea6ab278c4f790ae233a0b0c0e5f4a6fc0ff5b9c6646c726c2f55811085201988ad29765af7c070d9af6c1a16c2159d562acfbeb139376a2aee90be4cc3920b0778132dff4e5bbfd3212ccf3f4bd0509542a82263581ea25961fc07d9f7d31341017f97aff9956f526d5415db9174e01c6bb340173317b6bd59fe27542fd5526a8504d32599ed79cd52c96107e4373abab61a872a0f5d09f560cc4176f6ba739e2052f387e3f0013f0cb1d4079bd80f738bb208c8bcff5d5a44ae2a3689ad4ccb7b5c9a55ef1235127282ccf942db779eeea3375afdd401ecaa16485d2810d2fb84356519950ec1e2637f408665cfe07a9e3ea8b644ba639a593bb6843d9316d5bc11f4ad769c446408b320d1bc34ba35d8aac5abb6b5136fb8b48bb34586d6b7a74ad9b48d3d9beabcde28203f1be3f40e249652521e928fd7757594495ba23a91fdcf85a29fd2e9f0b4d8806586e04323df831b92f72b386a70957a84fb80ea2e170e71f4d8b076578c22749e6b0a1ee5884fe27c1d989da63d64ba9dc3f0472fc209bd3a28760bc329889e2b560f8e735d7576b98da8c2dc7f9543fb241ba11765030112cec9de3b42fbc8cbce576a4fb8c1b0e35b9d9a726720960d990e5bd7297f38d40536c872ded8bdac8cd723586d87df2c0a875cedef9b97774d4d1faea7fd720ea13db927c01db7a744fb63927db7dd5489c948526745b1897cfcd53a675de676ca2e28cc12af11abe247d2746c2fd6ff33ccab0e4f79610f374586363f712d87842db566d12fc5e3692e635e676c5223497c3d8bf5250933cc2c151486af28dc9f7199fe9bb5301f9452e63f516949e22af50f688b1fa41f92f5f2db8bed92f5b4cd38dc015dd084da2a96d2679d5ee6af417255e93478c40c44bc3928b3eacc56e68770a9144ca6d810b2795bbb577987721636a8dc984ddf8bb7836f61c2151c2585c7248960688e489efea69af67ac7ba53875f91b6779382fe057bb0789b263ab16f54d9192d95dbb7aadd2cb7edc2a739031c5e650f72ba3152a750fcd935d317e483ce92b6c0602ceb2d52583f99ef458e160b0269a3cb738e30fa234df5d36a36c63a3b2044e0d01e844f19ba8cce00d36bd31a98bc16ac84fb94e9363520d7a5c6183a4b46f9451d04699238eaa543c020db97b88c35da762a89e1a38d1f250aced129597999238fe72ebf5d6436e9c6e71a9dfb6b86de316d2dbee713c4b546919a038257efed8ba9f10760824165fec3243296170cbc3de3168906f1879b4d1a3235245edba4cbff9ec8ca3ce651a4d6361ad5b34fd8d47022fda666564ad7fbc3bcc659d0717fb8ac8157dc8fc963623778f9d28e2cceb91303037d77df987ad9cdcd69b07de86fe380145020818e113211c33031f1f76cf06ca83ddea53814667fdd654cce9c6800b9238d3e201b48ccc869109fe885bb78a537ae531d8051c3dc2a9e90e51a3fe91781609a13215a1d48755da41f416a5fda0a167a1ebe36a75cbc1416bd5a2643546aba46fbb00021eac201c02c8918b71bb40a3e452c3443dc349c13851134342e2b8998337232b10021a4a6c3cbb5e9e9bc7c411cc518fcb329bcd9bffe3763ff86a56e49a10c48449c00215f824b239836bdd22bb2fd446b2c3e70398d1643467ce9d2b0213b07b2ba5980002007c4bb8466d4ae999ea6cf34992c494280f6f7c813914ad11b21863a96ba3b0421428ba6ea538b08f12f3b4754d0c4c5bb2e976ceed5575956cc34a5323156ce9e0020f3b1c9c503fbbef8a3c3576fb1486506485bb805a012c9ea5d1d7ad6864e730120153bb287a8fdf754d9c4f46ea1c80a99ce28123e7e6d1335fbfbd32d6e201e4521a70d997e239690c147d53343e4f906fa8edcf645f9651c98b952e678585535a8002130a4b753307dfa4faad1603f85bcc74ce234d259266fcd230723a4adb9e9d49d0021f5b93e09d989c05d58cc80e61ff41f926a6eca53e2e397e0f435b43d15bacaca002094d3cda0a2f6884a690637b396371a0d210adf6279f6533591de675e1fc68c6520b463aa97c12c262f2455ec29cb641b52723d25c4ee4cc534878f0f50f7d24b3d20e16ab2111c3bd21ff9287b6ee3ee9aae8c74447c02eda1b3f42034734b8a505f219981223a52cbad577f1eae0c922b19c0845cbaae3c2ec34c05d45d4c8c0647ac00209273f710a6bc986b027806b5ceeee0fbfe719d64fd263a996c8542648a48b7272099eca0d2352d7751147e579b7e475a74b7dac5c081b113936c1d7460b183336e2113bab68a1867bc7d38316060952949b7d431b3f388bd17e25fff013ca5b8e4c70020b0be3e38316f76321e938619ec90c25eabcec670a1d692dee71be8fb4159e44820f59617446caee8ee3753795fcba801e69eb26879941ce075260b16e50188bf7721ed737d6fd0afd97fb500d856e97b659c16bc1126b0e9cc9861ebc4885e1d01ad0020ccb78e0abf8b99af88973fa6dbb44b3ce1b36bb83f1baeca611e6821b34fb57c203ec9a4acba84eb86f8f722ceb234d655cd79cb556bf62f6fe9c199f1539b935c20f4e7113e5433d0969364901193e99637cb555acf9c64ad071221b3b5d4fda5212005be3ea8a97e529a4c3688cfd34216b8a54ecee54158772267d0100a6fe6df4e20ec54cb3667438ac1737dc824019b1c9c40d13f04a7f6ef989e04c762a8ece81120237e11960740b25e0fdddb8ea265b8a385618eef77c98eeb527a93b49c96946020184de25f82dfd55023fe693e9d30490a6a2b7fbe35be5481b451aa31650e3d6f20957879c7972ae4bf6e81aea7cc0e0b2673bdaf165ea7d1f38e554bb81aab6a4220191e32dccc5c03a163426b05646f789c0d42079c57f3eaa248320bc9d650ef3620ba5945d4efe2e298e9c216fad59ac979877a4b7fc221009813032ec2429a713a20322b9c50b1872d3fc043eb6ad061af744cae2fd070bb9ae645600ad6065f0d6120e445199ccd62d293347ce7f3969a7072e68780447cd324801ec4d6d7d2017d682088f546aa99a2af304e6bafc4e96bd12d3667894bb54c3212277d2ae5032b5f5c20a44aed80abc4d3ee1cd881d747b59f4592104b0ce05608fbe55b8c1e55360b7120b91faf6810d382113df64fd3f845803567f8ebaafb5f533a9b00db2cc95a446c202eae2d9892110227d33156276ceea5797fd1a7381febe0929bed68c82b750b3521b50b6db209cf043bccb2caa59580035547f33f7e55f175490fb97cf6193b828f00213764aa46b058e864df53c3908800cbcef380aad009562b1e706a49c1eec797a70021186f3307e7673ad60fd3504fd249d41dcdbe6c72e63a3aefa549f7d2a89226a300200322949acbb985cf66ae48dda0690d27d40b0934ad83ae56d79bd6ffc983e5772045c0845f2e7da36d8a7c239ca70fdbbb632602af11c089c9b11067ab6d82234f20dda01c6f8c64fb2fde97f67b18036c5e826670991e5eadd602361ee34e155a1720dd68a5aef354dc4aec7161ea8907e84c997328e84cc28a78a89dd8008b4591422010764b670d9f6604562871c4c3f3497f5f978a486df6b70100043f87e922563a20dd39f4cda8990bf26389937d757981b10857bbd5ad10fdbbf58a4ea055e6d23b204bd8416a2d8024113c189d8a2b3d3e78376ccc41dd33363b051f9afb8fdc5c4b21a9acb0da3f265a00079d2ebdad23ed8fe5ec02947e19ff930891b7b379282482002088b7ce529ec58cec593585e7baef370c5ebd23d858f13b683b142b135b0add47218b4d353faee7b4fdc7791fd58105cd776eb035de4a829b8b1701fa9d448751a60020d5a42dff2e8ff848e0a87881aac4f15ab1e609417016fa1ea14491187f84185c20abd6900226cdd14b0deae29db0c7eb9ee5bf50d3e771f18c1ffdf1bdd9a3fe5420014f0ef4a7294efdf3ea175266704e25ac6c93b40231c34a5ff52894611192152004f96625b232ca3b5db34b3a7186677afeeb62f8c87825a129736072a89b243120b188e06afee26fcadb441e911205ffe51d8d4d2c32a747a88b80f8ad9063386920ed4928c4ace5b82f74a9b69bc4e0cc8978c9eea96194d04e6b2df09c7355210f215f2856c81befe5f9b79915fe40d720e03d3b5697e213240336f02c5ea726428c002022ab605ddbf77d1be780fb616ab41b7b33ae426eb9d63f814599ee3283d6572f20832b8c3579efdb793d97121b53fa05ca02416054bbd2283fc501c9633b03ca0120aa0e068cef82e93d8657e028c49870ac1119cccba29100489989bde0126f024820c169b28baaaefd2c6d04ca2d5275972a9b7a828ebe01bb536eba966645d9a540212608fe9bc7ccb9d4c05897d806422a605db652716b8001431253653fce250ebd002042a73f494fbdabf4a44e7611cf0072613009278731c09eda2f609b1113b90724211ca2aa36a0ae5c2ea3b8ea4aff8259cb7e7653caaf86b263a3b2fe99e78197cb0020a1a6298d2d3a295a6b398718078ec61a3afafa4c080de0a002bb04673c52ea6721705981e08ef34b0e4c3371c61262bad71dfa25e0cc8b3c449aa1331f2b45d5a500214e15565876d2982ef0840fa20bbcf88932b4edf2aa8b6272f7c0ec4dae1ac1bb002059184571cc068296a3818369edad6f11b48a23660618d9a528e286f4cfe0d688219773f2ea817ab0d5f177ee87bc5c0383dbda01a9ab5f020128810eee07acc99c00206ff27eb91e36ca9be092d5c7d4843bae8f7691cbd44f869ab0a36d4c7432465d21150adaea54d56619fc026060d6f9209d325b1d7745717b0e750cdd7b419e04aa00209b32cdc6681d12a6f597af5b341b47de12edbc80971a91d72122444140196d1120faf1946830a695ada7102c3ecb52c69f7e97ccc5ba0ca53491badd20a68f011921a4817e3544fe442037c20eaa15d19cb288a4a762ae33aad16babc60939d5f3c1002163ff54d31fcfbf9159f86d8fe6806abb50e5ccc55c5cc4dcf87b17ab7409359a0020d52dc0da28511a9f48d38eb25df0e92530e7e6946f98d95d7055e3aca7937e062168e75151b1a1452b8a02b4f7668ac3152982ba6570c3a9e545dbd71928dcbd9b0021ad701a3f4799421981806433e6b882028ce771e89e6d139a86e20379c9331ca50050fd0001848073174eac4d4ea0eb6ead52c804b7ef954fe5e0257b2db08515850c49144d0ecc9bedacbc7ff6ce98e879f3cf9339a2fef0f9e9d56a11101a9841ca090d7e525a6164270224c06b890c819390b44a70baa870a61e277f49a592c06e7f5803f3879d0348fd27a0a56c72877922c00cbf9aca80e0b956b2cf0c965723f3347adc0db3cf6085868035093559388de4a98797fb14e3a7651459e8e2848b4451d2decdc12fad8e9415b12a5121ca9be6131cf73ad2fe9350ffbab3e5cd5d9cbbffc3fef37fa7f36cee5394edb322520dd9bccefcc72b271a3db4c61cadc44b8300e394b1b1d8575d8754e6bbed13a26202815cd5daf55a53e12ed550609be70da280dd2df7795039925e25b10f8f0b52a307e51318fecce382a554609e8bd708d95892952960e4a32ba60f837620a4d2f163a30b3cd9de96e2fd611a924a7218a7f23a2935223a3a45a2ec634c4be981dc976fcbffafd465fca284b8b42bbc98d83124b87192f918eea2ebc03aa68089db30c8ac270fca2e0e5a790ede181602440e8021baaa5f8e49f0e78a33e61279a637ea570919f6f65c0540ce7b0a16b4044407642e980e264fd6dd82af40a6ec85779fd719d23aebf111a1c8ac827e597d982c1b9dcc51b86e8e1f59f56cf0ba4d51c0eecb718390ddd4f2d7d5027c014b7a6328d8e03cc8f1f24f2712fa26214e565ed612a96d436a334f8ded40bc32653c49807896eb38374d156bd2fc5b9bf291acfe473e259c946e9bc0e59a0d19d510ebdf70262299d353a60f946e36836ee681ebc96bd757489ac20fa2e26e9c8bdcc5bb9e11f3fff49d5dc27eeec1eef9037ee629e481fc131e39b82350a678e65696e25d837a6d2c115aac0f5e02ff457d7d2c0de3c5e0b5ddfe75b0c76a87b3943c468174a5f6f7bba52e507693b419f43a1c0f7ba5007d3ca0ac3d5c9f12e87fe317b99b55f9b29818bc71e414dc5aa06fdf097a3e57d4e3b37ada37054bdaa71de2928814ffd1e716a819c4d7261824be370508dd9751d84e5f1e0c49fa07d77a846212455b772b234bb3169df5ddd9ae7f6ceca5c15f01124f85f93f29989e5c6bcd00fd0001cc7c486af874f8e7e9ecb4e3563a1090253417474564ca9e27cc86f6f25d9646cba53fbf5fb3b3e772b8a57cdf3192f2527f8e1278f9ae03ed43567945cea1e63fb6d03ffd6b56fe5a07efd198ab460436391f5536495f6baf21a33ee9a69431971e17ad1380ef0d6332d15ea3777f8c44aff4ba4771c22a9a83d80f7aa5d354b9b8a894d9afd243388f4f002daad61e719a0b72ae23edb9ba5f8e64921415f9359e73f37baa02708bb53ea88aff6f6e2d7db4e8f30d1a1110eff76943467df555ae8ff87963dde970474a037f726a6991a3c7d462ea61b10fc6416d5c8daf6cf888e7c4960591d378e332868b3db1fa3ece83c616ba25d3887983843bb4fb9981de1647261fd6a6f95ad061928a24b40464d1003599f62f85428c0bbf4ed730ec668f9a71e94c04ea318d2a517e407091064787128ec72200c820baaebfb4478c0140e9b59a475f4e9ca26c2807acae72975a6199ee28c5b946a5e166aaa0364eac8d0a3c4f44f30e7f485f71c2729ef53b659aa4ec2e35d2790f5fb55baa45d000fd0001fd3183a0159990e6f62f2651dfb2183f62c3368a2f8a8e9ba5b6fc09039340513384d6ece045d242d1d58407bd8598190e0e4749d06b1d27771b39700cb38eb843d4bf855aef9d301e771ea6dda69fc25d6107775006e29ef22d51ac4b870b958395dde7fc230a19c6b30ed752796d7dbee1a34cf4b33a27d51b958c88989619932c5b1ca6d3d1cbf86a25fe18ea6fcdb7b9e33b062f7a6bc45567cbeedd08750e658275a6bfe2d9113684221d4d9b2689e8c5da6b4f0cacb86fa5cc40dc987fb708409fc6faa0e233a91f227040bf615e49960172f74a7651dc3e038a4bab0300bd3f857dbb3703a7897518fd18963bed18b342ea57317c06c1043d8a2c2aa2fd00013be4f8329a14b7e2b476d4aa9a976a0aeb11f480ee31a7c88f52942f8f77df4dc80bad00e5e831d356ec79e6bc7f52691c58420f943482fb8b2ab879c07541602e42940c8fec14b6d7299bfd900f7ee7862af37319afebb0bc0a4f3e58057074d1619e3f8882f06979b5036640fa6beba427b03ddf2a15ab84f8821f9acb3c6062e2d0332e81904d76215fc60f612f8113ffc469dc004ca2a0e45f1749883bdd6170cef2edf381a853aedf4db14afe73bd2d10a65602682a80eb2775e3977567bb8a9dc7901f5aa36c8631a33539d59afb6030e053319efcaa5e546d3da0f5ac1ee35503726bb6ec7b3c6a62180b86da0700f1319d50016f3b197f78c9ac2b8dfd000123eb77bcc77085d57cf97bb99075a2863e30bef4da3cf987a57129a3063dbedd789a4669cbf5e477df83b9ce038f4d2f9d19e45fce08e9960865e6192a94411acd561689c112a60b52b963b03b5ec5c972d2f6e712d6458e09e1ef53ec92c72e1f28d10f8a989eaed86ac117bc6b79ebeeb2ae76112bf577c35d7d981db1ca8c4aa1e4ca3b82eb4018d3694039c481d69cc6fc4f4e9bfefd1ec33b18c0268f991a871010992acf9b7c64cf0e66b25a2914420486485c29533b3d51552293f41fe1ff303121122072536d4dbadce5cbcf1bef8ef990e7289a4367ae6dcd32e3a9bf1cf3fdaace8a58b92b05661389010d1e7ea8ed02e8b7d2fef24654bd9f2a92fd00011823f42bfec94deea7112829980510e0afac6ee5ec5f7eeb85338d2f35f60f729576ba3942b39804115940611942dc95ee10b60b60404a45104fcb03186d23624e6ebc9c430588dfebd4143389ab3521e9d1a0f447f2612cf164dec4241774aeff84f4aa699665c6d8c3c6c75da49dc6faaa2e37f9a641f80c3eaec045acc41866560aafe2cc2cbda9f13bf8e0c8d811bc30d88834562e977b9b837414e76263e5e0cee5f07bc1ffa6ffd8eaf6189005090f941ec80e00ea2bddca5f8d8f77ec06efdcefde25027b76db46f807be9b4c23eec7670427958dc435e60531fb233322118380c7effe7482bbb63b8e808b46a404fae86a08d13ad499fa5e04fe0583fd000196e1576b2635f070254cf6c62e8759f6c723f8d078a3b094c21d99d47deb7d187a3f38c3508030828f9af3df82a2c1fa9bc8f2970ea3bdba7edc185f0fcf3d06ecdad49b716fc24c783d309a9520b4e9d6aa6e2bf01f131a147d04765878be72ced81586ddc39a4e0564a86a829020ea5da77ee150284d5db8ed360a65210cd12498d0f457438831269eaf0b360ca15ea1307ea3409836c900ea9534371ff692bf579b2262edead92c7718635702c1c8c19d0e0120aeb6ba111adaa40b67ebeb4d57eb105ed609ff4e548899680cfc16fb58c5ebd20e8dda5289139ba627bb7fc909664b4038720dac114fb5279bafb164dad8007302522355d8201a151df2a3819b32476391ab97293d74a05aba797689cb27fedb9662a0d97c99eac5034a2fdd904f099dd71d6e3ea8619f5cb089da6555361bc9ef54a2cc326cd2d78e326b099c29c9c31f88a463a112ccb7b61f156b22a2d924e5f1381d7e550cc3d734382c1503036d0c6f61c72f1b52ef3693fa327393428f6ca2d3a34d88b69cbd522cad0080c083bd3c18c8e3aa59b95c89475a22a2696db7bc211e5bd673bfefedd5dda78de9b7852bd2d4cf2b6f6bbe09ee4677b32ac0702f0ad359686a6f01cf6b7146efe2112e1d8237635283790a5f5bf48e112d8e3e8353d0ff55d4e66226fd16b6eeefa8b7b723ff364e4ac2d7be8f51cf4ca5eb6a19d7fb7473e0b05013a8c7e87180d2afc30f675cefda35a692003f4bcc614d603765b9be0e153ad14d4c1fcadc22d99539401ced111a7535931a97d892b9c5e33e5c700a0d87fd8f2e94cff73f681c7685e0667fd20bcbb2cab98eb44061ebcda94506c53b401923c02063009b7d10bb987618567a909a82dc7e01cb15bde99f2ff1f1f290605329c552c05b311bfd000150fd3dda5d4888e2d631fb595a7a22a1786c8ec99c173bd0fac666854ffff4a3f038e0e7e1f276a77ba1f538bbc1616f50376aaff4a3a5dcdecb486776439755a640cfa1e287e68cdac4e07d461518b7eb53b3efff0836aa19c96140510e9e0ab0dba0405182645ea892a74a41784d0148e9b76ffcf27fc019e23aa80628146b922604bd1431f464eebd753efce9ea99dceabd513db3b656371a989dd8660ac6ff8744d7614e563abb0f52cf9725fdcbabdc5a1708124565e6604c251f744f1e4128f7c899d7c8013c17ee9ae225920b93273b4bcf90694b0b4d1a2a323ced3dd5c77baee0a62578c5a6bd4807f8628edac6171a5d627b116d989c60c3b89588fd0001237eabbecac3ef35ebce179e77a3d7467b7c2e54aeee8c624eab02db02d260626ee1c1ae2b0e0a71c1c1cf1c6d1a8d682fc58f7f39283471381fef349848a2e35665ecafb085f2ea94ec986079ce1a996fb900cdc4df3a1c2db61faa71a4e5b0bfb0a790ad20ba80e16cfc04633aae9cdbfffd579b5fbf0841ec1f7a0dbbda6ac5c30c687af7201c7a5b18be57ddbb44aff3d5f5e19bdca03fd6e758581498ff8f113b900846623071967ebb52862d9abfffce5cd65d6b60d78a0a328f7e0ead9f166e08e85ba063d1dcea35e258336836780c5869cdde4ebf26d77f39facaef1fd80d7c7a2fca4ac4ce514c5328f57925d7dae7006f2dcbe50ee77a137337888027cb39851e9e4aefa8064e6ce504970a211e3ac6f47785f09cea5b5f7d1c6cd660299c788549a1489f0ef80f3a4cc267b38a082108834c292da0cd9741d7dcb99e0660e671bc498ad327b689a066e241c83d01895d80c2d391e9c0747f81d9078d01399b9dbd503d76b79b8ed05821337480daa926cad271afe413a3d3939b0680b9c151758d721449256ffcf54ab7b33a2c7a832e1f4ba1d968603ff03613023176e18e3d97e85f28e335578691de5f4a49a6bec15160fb6403fcc3b36fcdfbfdb540ab753dd3648a4883be192fb24051fcd74fec7e5debc6eb403767974f98d1708e8fe9abe2d67e31c61d62fa0f335f77564093f17b1ba5437082e0a3cd125f8088fe917d48b202fde05d94f9a21ff08f1140ae1d22ee22188ba4bd32e33cc46cca1b3edc3f8a69f5bda7a9d124345454c7dde3f818ddbb07489ffd1c2239fb0ec03d0eb4a138e220c2730301dcb7f7c5912c4c7c61d3966e051e1094ab547295f631bfb8f4f8b37c4d05956634d0f087b538f267a854490917c60cb9c8fbcd7481ce5847437e09ec9fbaf2e8fdd30ca4c078948d9b1e670184fff151e5c0cc6860cd26d65d4a48537687d41fe0e0cd3092d8dd7483629e0ba76c787944fcf5aea31b86cd67f6bfde307e043983b731ef6adcdbc45fbb1f92ec6934ab4b6d012045df1cabc6b6213f7fc9709a52777c3cf64565c654b793009fccf92c46a8cfb49300fd00019f956078fd95edc92f71e03b3ccf7cd0e9d53072512bd7091e0a0d9064baa48a6b322a5a68e3019afb345c3a4d72c5ed5eaf86458097b273184168b284104d423facf119e3a372aff7e29a33ac4e41beb1ec62a44d0438c650187f380897a646dab84cacaf90d3cd821d1919957322edfae7fa202dd59267075a773022fe77f5a30b82669e8015e1119f163049e919d88d4d57fd124d54ab7dd5ca7b5e2934050f622fc84dcc246bb4cbb26ff00b3e449bd469d8207aec8f8093017847ec6beb30e7c09035e0f6974146408530e3d39a06b12f0ca2601a420c5fdf31abbd478cc7742407716cd0ccf53feab06e9b04d3d385d93753d9990a79af86010f4c8e83fd00011150ae0a5f27a228557f77ad8dc9aa21053712e104f5b12b0858651b15a2a5d76fa358af082c9394b925562f30b012cab9a4dcf9575a3f2482a67dec927f82509eed0f3c41262e6ad0d1261c0ad383d1a5cb1663feb59e8e016b10a954e976245be4cbd2e9cccf984a6051d7ba133534d0334216e85d7a0fbb9e61acf190aac8d078c0e9ed9b65442699ffb6a6444cee40b3d3423c04151dff5c635b6f89ed84c130e78f5f2ffaf6c35a1e9324a7669cff8b0c32bebc618f26279ff85a803fdbef1100d95d6c8147b21354c644c4e1925e1055ab376d9674dafea5e59e47caebc0d76f35e426d4ba24cbb2c6811351438cd78c71b42fcf1e1bc4df67bcd412a380fdb9a8d1c376e483a5fd58922b28bd8a467efe4b4b2811d643dd5f56380d60bfd43f91081458168d89a894478a133c5755496ea32d5441f3694d3b0c3c0ae26aa452e239b5ac8b5af2b4a4e3f723d36a31cdbf96b143c651fa7e14880ee8f8c4bd3ee6df774ea0962be8f918929769bb45cdcb125a0763e8b5a15f32e5d4ed3d7f56fda769e2e324f287a471479ff019f521c99a34ed0f92b2aab862e0fceca7f208b833d4ee60e3c2ddc3b084d8b915be8777415bd2749c8ace258dce1ee7d479c56e4486f39a235edc8c704795b0c72335ec426f59ab2ce8372c2ca3c7a8871877acc2bcbd53a111400765b91650d0e2e4dace309ed9d324bf1224fceb513680724785c3f7bb0c59efbf8542912ffb787babbbf4e5f0fe5effe46cfa4e523345f871a3e00abd1f7579e4330a106141dd54963b638deb6f3d161fc3ff8e77dab84ef83bc7f4578582f616b1599a1e0d01274a7f9156d59b47f103b0f2653b77fea397e4d53ef16caec339410d80c9524f79564e2050e3d612666db942103c1d5a802ccf43ec9dbc56b0fa323f25ffba9f43e9ca26b636d52d624e5d58c9a0219dce6cba9aca173c4c3dc437442a06a7c5f8c6b1247329910cc5057447a23dea6ba1b09b8885801c0f2717b4327eb199f938b920d164b502f2469b7f6b8c353910562344567d3e08bbf367b75a2d507dd1ed436fcb4455706e5fdaf9b5fbb2da8049fd0001ac42385b5e25a764e40bffe4596b45818793eef425ca27a63631b58243cfa18aa9ef3b9bf7314c3dd79c47dd35223106da7485b064fd15c3c91d96e43368c9bed70ff36ddbc337d90e6c1186bcc999eae7ff62cda2667735776f331746aac9621315b221b96be61d7f84c03a0f0b8d6dbc913aa6bccf9a6f4e739c695abd813ef98cdf681707b451e7e510a82b246feef117e9f6ed5194120a3154b5372a1f7383cda7b44265a9ebcad7d3917ea093f762fa397595f3e32168d53b3017ef4e1ce14afdb24694dd1e828debb855b57e2c533b1d5ad12a462972cbca6da9e6a8f9a11293e64fceab470be8b83e8ef01df49bfdc0c22e919dfc93a6b908c92b659880e3be065a5815d9a25225ed4d6bb1fc06064cc1f871cb9807cc16897ebd291be9b6c99ff983370b110f1491ba31dbf41de9efe0f01a5c3e3a1bf3200a4c65245d3d764d1389ab0a2c55cc834bfa763f63c6fc84d39a69fe2293d2378ffc5307c9e68f0079e6bc2b7d8d629f4108ba089903b4a866125161920ec2424a687a185a8139a5f637b0dd3cac8ad5416795bad6ce0bb7a73b95b9d96a4c96000b04085f7732c832cf7a7bdcd05bb81875bcc38afc6ad69e19e9ba4c9fce780f70a73703364d3cc5f62bba0062ec90c2938408ba2614b007531df0003898541e11c45f41bb6a1724b5a37e191f0ede8296bef792bca39bd13b41441cca5fe76bb83963fdbd0081aab03475f336cbebc62757d6fa27031c96d1efc7dc5e103d1a3104514b7eaec021c18b4c220dd73b9cf696f6868239032f160d722cb7316345b3b6c203f5e3a8e1b92dd6fa208b37a3f7f75cb70c4a21413632d13e7c1e4b41ad32e3ecc84803f50b020ca35d6a1cbeed276561eae540e5663a81631dadfd784fa4f7e5971ac000fd0001658da0996791493b284b0acfb02d006f71b314146802cec34a381bbf780d9ee6e43b12d04b1144676b729ca0b60b0ecae6e1007cc52762f2624b6d86583f28d2e5016f360a487755d7fa2d9ac2c1dfe9863068cd0c0ded0606143d9871c3536682d8d074b067bc80cd563766731164844b69b432b4c18aeae6b264d94d00cc726485eebc6b50b1cf9befab0be1c381485c8b6d61732c91a951a58d534883622795c39a68143e8543ccf3c82e37b7a54fceed0862ed6fed74696b6e7f2ac35472a0e9306adb5c19f94ab791f9439a6241c5c0971a655742c773a9d68e7bf94f50281b7072629caca75a5078f93030fadbbadc6914f7b97f4b2fc4b0c2a620d0a1813b5eead04fba75e86aa2dc86dad7d842375baa657754b2f6a982eee7e28b1570b1602476ad2ce04249e91873f867a7571079145ee40e8870265460ccc55100bff63b5b965288c25db8341d2b93a342ebf4cd1383e84e8f05379bd44a1a1171b8e2f37afccc14f4305c6d0b25274fb1df383dc5be45ff9eca6d23770cef0fad9e0081248eb1c62f6427d53be8d427b3a834267f0cb7a83945048af01215989f1fa817400538959fc8e9a231195b64cc15c11646c135ab5bdc08cd9ee2dd9eaa7cf17c2168166b579e6378b530a514ff84663ba364e080206921445a2230830e2705098402b8d45b3fa906a4144602fbfb423e99dfddec000437147f22418342cb7dad0080a9bab54c036ed02fcbb5c692233db0de51ef915baa8388f759e451f0b1802899c66088e545dee76dc21142d8732b2992a61921f902080f9630abe6a177bfadde8a071f576be4b334b27447f8e5f10518aee67caf15a490ff74776f351e410de8c631969bd3e39e7fb32973f6c118d5af46324a15aa53fe2d5e98259869d66d4cfd0001fd128df1ac3d92f1a5cb1e4a6509677210803310cc9583231d0cfd6c0ff66c550598ff73392647343214ed8504d8d84218185834681f99658f504fcabbb0267c3a8f6a15fbf4c74f48733f58ed9596c29f7f2195568daa55dc433033f2dcef62e1e015cbba3da3e4b603f009b6b5dc36204aba98f9c0d975633b99703a553ac0b44ae27d4c44aa7c96bd432125d9572320447a2cb722b8ffe2c6998978048621634fd1a16bd30c7f222973242ca37ce620402cbd85f8f4d1ee6cf0d9d3722d7e34dbe43eda4ff43240af87354c41f8e194525796dde7887b9780e4bbc74bd1b9c6d072582fdf3ba9f84d7f4325600a5e14000d28b398602cd041773504cfaf9a80eaeee88fb276548572588188c9b82a87197d33e8a9af2a5e579f845c5d2e7a2c927d6c47f4e95ee6189c11dcf14275db43da9cf70d204eec3f8114cc51447083f33b649ab9e988a748a0eccc31ec4b5bb8762fe83d425b88238dd938ba605721136c3e8311f3c51a59464ef257ee1208bba0915bf1e3b8ee4b86c05178b3c149fd000153c831b2a53af1083afca87410e0144420ea845cbbbdb3dfa8336255a5487acc22b3e227fd566be9eb1afa1ece78367896271d82a127442ddb320e8bc5d5f6fad2517d4142537cf07ed4ce5b25f6176cbbe18c799959cd0cecd1544a4bf109fb66bee24cac5d9d0a05905e709990bffa6c786e7dfd14ab81df6db54c0a580fc9f54c2cd215d39840f5eef3345bbe08d61dcc1177316874049692605a89efadfef883f6d3cc304b6b98eb7caa3fc64b95def05d6a26b0c45998131e87979f8953389a746cb15dd9f3009a689677c0369a8ad81f0d5918db8b1fdbf1b893626e81d65ce6f6ace10c524b6872aee81ecb51badfbee1c610248a5765d197f852569b8097bbed3596ff1099a3bc1fac667d9360f4525e0183a018180d87443c26031622f5b8922e214a15dcdf7f3ab4bcccea64a9e2bbbe18acf7ee75a80344480cdd0e1fcff7be7bec714647b46462c3e4c6df042bdc356482fc6107335c91783ce6540154affc3b235ccfa02206ebf526103a5f786741cd28153ed00dfa97dd33b22ffd00011ed6df769abd5a0689e8c7bc727a46bc9978bcd7993b06c8d51a928acee48c619495ec408fa778edeb9905242046c8ea4980b660541aae0264e32b94512fe223fe547d2d255638e57c9467089450186346b2eddfaa6da86b708920cbb05cea6e1b4cb23b6a8caf6b0d274e8c24f9fb6da372c6d0fe77478db40693abee37c2f3e7fcda6493c06373db0485f9e3c1ed5707500860878a94d51cd754486ba85065a672eb6313eb6d6048e88f01be36f3f79c0aad189f50b8e7fa26c3ab44cc8b54c0533bddbb28c22f2412a8d02c064a9164c4e161a0058a6e5cdf2789ea8503d75af2986b196179ba90a9df1e6c2510567a62bcdd2959a1d0e4866a13636b278d81869819def12a39a662c720c4ef2a54dcd7e7ac1210784f5149f1a433b11c08c10523e4163a9d560835516c0f05f203b95a8474530ca8b4458f1beb14bdb890a15a83f41b488fa81d1bbefcfd6d6551f377282f09db0fa07ca59beb01a9106a8c6c00a271b1ff06ff5095880f125f0b8005f0a2ec7dda265da6427ea20263db9900fd00017872989a6fe4c0e7ae4b2b7e294adf7e20217824ff44d70baad15605599218dac0804ae9d4280acea356522fc96d8711c146ef30e77154d9d9613ad49765e30e81ab0b3c08d385d98ea4a2541aad41ba647454ed5dc3e5c00ada1fce38b357c5beb820ec4005474f4b0390fe4c8899469880fe79919e966141bbfe1079990a8bf267d9507ab7a76c63b1f2fa345887545e73ba102aeae61f1cfc1abd0303261bac35cc98f1289e4a8cc711d40b7c491805263a91e91188530349ee5c1a06445afe2f5bca2a4e6ba5c9f00f647f52c1f142ec4638ca2dc4d4660b19cb0ca4616371e1cb52279e442ac187c55312e123f83394b3877103a463d57839692d5bd59d81a7f6615ce53c85a277bc401dd1d5db4f9fea62a0dfaf0db7cea207eca4c2c5d5c25e139a4f2eb5ba18a852da1390c15475229f615a7b482fa77f5b1dd3f47d242619a57469e36634c96714453ab37e92196543161566ed1b70b71f78524f846d81241e81238c7589c0a9d7ae7a4f11ca2effd0d104f37ea16994d9855d80afb300fd0001f16aff0b93865c8cdc90928f636e2f667a0e93efbd681b5193494dc25a802a92a704f84e8f81280db3a2f6738f435a37579f9679b7b874456371bc26a87c9e1b875ecbca3771f7c97c45867a3617ab5ce35cf5353c79bd6865134642314b7fe5463ea8ed85e31ab647e9b79f4f2c407f068299a36472b2e009d0f8b0a0c784b376b1a6026f7bd36162bdc75f17485ce7d654feb69544093c5f4b06853be6ac6eed04a56d3ab5683df49ffd47e5f4c9af335e7a36ac04bdf037d6c9ee1b1e1b5437bb18e602a0900e0157e10960752e6f4e3be44dddff8c94793e5c9701e0a14c15d192935b0e10cecf7d4c663deb7e8bce46d0918f7e540fb524949fa7bbf98cfd0001d98a9d5ad89f67bfd08f88081703a5783494bbdd2018604dd1c853be6a381b55d7b577294cec33b5db3d7ed29a3868f0f5868785dcb15868edf1086422e2b1a55e7164dc6fcb01e2015ad2a40fe5b7a290bc420cb777ad9593b8d3063a89c33bdd4d9652d08383576dc87efcf724c6b942fecd354cb78fd404fd6fbf13d8fa61bb3f7c0d195768ddaf955a4fb9f1379d5001b382e4ae50c1f5c64fd004866d484ec65ff7626f32b621ce20b4f9a232c48acc10a0cbd06b797db3347cd99681c19128d2931a633aa5c29b8b1fb266ad2c2e55428b79ac372bdfdf9b9cc5a7e90874449850093196e5d8ba87c8aec6eba705bb342066a852bbdcd990ba1f8276928129f94f831332bb8e82f3091c85dcd8430f0658e68d48554a36b73f18b142044f15895e6b2d7cb2e4b4d4bb13b82ed41b49c5836653f664b19f7b3447c62ba288827fea0f37d529db93a7c9ed97e9ee2ed1aadfbb7f62473e8efdde794fc578d33f12eaf155f97490a284105a76228a4458d8f70d7df322ce59913eff52ddaa80008066b50d444e348934bf03f8ecc92dbb1239ac98a752a3c315447272b7bf2337469eae234965f5e8dcd0e082069dcbdc09cc1314ed150d99a6534f9a38d3ce95423060e25e8a63bb6d633ec62a9b631a671bf827d35830c697dfee1d028a1a721b3117f357fd6b61ea39632c78e98fafab5b6fc1524c048fa29a16938d9d53cc6d80bd855e5f5ef2b6c042a784232c7d2a07b9588307a18a7e577a740cb0781c50c1784412f48f656242bb9f3d0f3c1b3fd5e696386b5fdb7c8483cdfaea4bc51e3e6d7df521fd854eeed385fa4e7e57d51fe23833de3357a9f0eaf98e00f836c031a1021d4c4927de65eb9ad0a97f6531264072debcae8cf127ebee5e892279662bfd0001071f877afecc7c01365816ec76c510226871dc0c34e37721ac9d807b6a5ad391b866d1187a7825d5c42b83d73100ff0f07790b825cfb757d46a28de1200c11648a7498c70fce0e0c35e07f54176273f05f8fbf26f7ba792e29fce4d7c85e21e08b84e9b160d62199b543db2c0c525f4b9bc209a73d1fd890df6f0bfb6f1f26e0f4bd738a3da45a21ea77e8c244e2eac8f1ca5bea6bf45237d33a12fb67b0cd8cdf123fb9bf1db6abf3a4e66937e1a307f6e3d9d9ece9eecf058ec088912af4959e25ff16c3f9e9bf932dbdb14ac974f10bffc975741c349d8d1882c9d97aa1437cea23e59578e3db395c6148e4f2ec2297dd6d4271b7768c1efc5b64a4f75492fd0001a0d4b0d2233d9894399abee08d005ccdd180c3d2fa4fca0649b2c6f5215db2cb28f8f66889e95cf11e148039e90ffc01aca2296f02101b89664e7698dbf5425644985727927111297fa5e2cf948b1584b2579058787098ace55ceab1ddb0c48dc046878ff5f21bc8a81391f3722da1f09e067e5a05b4dbab50ade0c13b0c0c94f43eed74963422216be12d6b551d9201428a0f6aabb73d1cb841b66bc4de9e426104c1e0e9f342fc458bf0ad08edc95f9e6ebdc2c9494f4b9017befe170bb52cdc6e9a30440e53bd066a1c553ab984115512970a4f03a6cc129d7a8876977a462cff0c774678126896332d574f36097029a8925e33aebbef22d191ff17dd3f8ffd00018a93e2145e8bd0156f88bdacfb7c77bd9fce9cbd3b86b1b44bc4bd4ffc1fb404f6f3cb1a267932c7ad497c4ad4403a24ff00bbefab71aeced00e05597fc030a0a399a2e6c647943fddcaaf8f141b0942ba8f823645268e65c6475b25b4e005cea40d260149cee3f799a8f8e9629b662b976336a989e3fd74d12430c07e8ecccdce0485ecf786937f9ea63b1c34c1156235950fa7663e7dc2a3f150f9d677cb87a3068e70649389b3ab6a28cb40b51107d6250213d1487f989c792bbb516fd5b6e464126ac8f725f38f852b6a3d08cd11876e37b696fb5fadd57a93bc4aeab857c0efacd736d71ebcd0fd22bcb4464601dfa351b10f56a47b1a19ef89ba788c92fd000124b0ad921167333c944b5342100a7217bf90712d06a1d0d6f992022d621021e4cd15c5d6fb0807f2731a06b01637f75305c3de89e64e73f7a74e537bd8da830ed43a201fe7f35bc2df07dfc998cd3a6146590be80fe77a49422e596543da838b46dfed757f8644ac455df15f7c65abe5ddb283ecc80a422cf9d681328865a00c7f166c77a20b1a801832fb25da0eb0b46f51bdc8eaaa337fc634c570a6f46338886280bf20eba6eae1705d519adf24c1276c722cada4e7c2f2fdc55dd067cbd0239c7b5f1fece8d59f581613d38856812bd249506088b674604292a1559678f746501d674e3414b43edf056639cf73b6ec6af89112b2bf991e83c52c003d049580f8948be04a3befe001c0a5d0ff9d27a0366ec06c44ceff379a309bffdd8d741d16d42d5084f5759e87b98439d872aa9834f326d90a6bc86b6ba68c1e200df41157133b6e4d3e7860e78e64c5348a8925375f21a903d2e677dd5127612374327764f79e2a9cd907b050beadb939549e79b8edad4fcc3d69aa11f8d42b8b28e15a81a4d6e8599605fe72a5a0cd7d6f07c8022207c5ab34bfc76f40c82f25a953ddc3127b4b1f5a844c746013a5703cf4da1fb7f199173eba1cd9c5798ebdf6255a03e6936a73f7b4e3bb538701aad20cb0db83f1a93a7c1b7ff81dd74892ae252a6adf02e7d1d066b5b76336e11f4085ec4efe11694e8e7cf9a15ecae48911643fa000803f8ee0aca26c43b62a547daac966900ce3b35045ede2c775f1d5718c40dcc744b070b1d942e018e8d183c8444157fb41c2fcbd5a8b7b2199fb19571eadc90f5cecc1db4ac3dc3b2eb8cd6a1016f6e45a784ffcf52a077e72a41b4557eb5e09e203ef81a5fc36e849ea1b1d19bbe7a64e7bcce674a6eeec07379670df77e534298122f5c2100236bf0210751aa9c9e753d8466a21bfd6b128ac05694d81b27c206dd18591397fff9060e39b7ec4d2349ddb66499e7fb65083672d49e62b65f80632fec33c77b0596c2484cd38b6203382edd73b26b7af0fa132bf0dfdc09aea6a2cea3d3db0c5d59ae8a4bdfc4ec605a10dbc51bb8ea1190456112defb9a5af6ab4008103545a137c9aca65354bce6423e54430bcf815b2e498fe1aba4f4ccda5ddd687ccc8246b993032eded3e43d2a46c806eed17ba0636c862e850d6830998a6c3c07ae3a67081013a81a9e5f217251612f6e6263c4843e62d33747f372098a612263abc2bdcf6e3473b39248c4d7be22c550600716c647746f3c93c0fd6aa91859200fd00016d279c10358f35a64a4dd72d43a0d6732fa5e77eed8f36d578189973adbaa40f6a3651e18e525f7a7a5975b3d0fe0b9e0ad537c8dfbbfdc1f9b31e81cabef9b6de30c7feddafcd85cabb7c9ef45f39289769867c53fece47b7c0bb865d4c73e49a099d16020cd91fafa114a33b13f511435b1079e4350ed1cf4f5da3cc59b62c44016aa773c7ab527e851c56b2e7839e468efd5e6636d6abf14d520bdb99f268ce0a18c9f2ab30da6af5b45ee32d964dfe7d07b93beaee712c7d11a883edf5910757cd793f254d8fcdedf36acdf41d5e7016952e16cd750c54ad1985c1600b70e6e760758c9ce227cd1ae1d1c3b889f01dfe0dfcfdeb31c4560493863418ca9c8096c97f5fce6e5af0e45fd8dc6bbe06479ae18d7e4bd1b069fec5b2122231a0aefa7290d44a514841e90e1cd480f42984fb37f8b97323463c4aa66d866b9547e7699f3c1393f7342bcf86a8c7a3e40396023213db1e388022979ecce4487827993e21d4708050bd909ae505c20e23f1d0214fa2e5c653b58a3d6620bacded1d3ffd00015abb60b6e2b4d3ba66d79c51f22c260f0c39fbea47019661c35c1d386b5f606dfae7fee7c136d796d7e4349dc9a396e4965dfbcb980ab800fcfbeed5d5b6fa75239cc69ce23c8253a2432be7fadaddd5068b030bc36dd18449f51db1635de130fdb57040c75537fb3e5a817ddecdb2788130612b9483ed80623780011d925c1378af5fec464f957a0ddbe741f571e72d8aa481d27db9dc66daa6d9ac5da7d1a72cb2afca8fd2d7469e4cc06aa185962652ce4504ecc8675ca5522bb03a770e2e15802d222c4eacd6b026e0a3aa7c927edd5dd9f0d4b0fa28626ec33789ec0b62002ec4b808a4f1087f97bfb5ca42cb764222b144eb689cc97e1281f566cae086fd00011c72e77ec6ef94888ac9991e093aec2dcc4fcf1e2937284300d4fd4ba4fba24b4b3f23ae6696a03030a8cff261c30d7e604209e07133b378429e8d9e354468c6d1076d99bee01216f20f007c6b5f29e6cd4f9484b829430a50fb2704d0e9dce64d44ccced88c6e9b38e8e8b1cea3a895dc8a968f6e085aa460aa079fea7795afebeefc8e0454279a8528729506b01e237b6cbd0bfd39eaa72c7916dd4586701de645b0a8acda8aaba056201971db640f8728a0e83910fd571c566edd2d13f0d385c3a8609cabc1286018628842944789591454c3e13c215cab3dbe0ec0565cc11275991393fc665d5e1013fc77495366d341c1ffc8368ebe23f053a5b06e1d9afd000146ee8fc4b8082a653a451b9b985d9ed8144ec5639df16609eb172285db6e0afdbe5229e25746e8fdd98ef16779101444135c26bd3e94507431908c3dcc8ac3e929a75e59d651bb22969b71ee59ece93d5138018bde2a0086373295396c5b07b1acb62a9546c822a7e41546800c3f2b413bfd254d8e5dc2d57cdefe4fc470f77d7688a5e825db68e7f64586739887905b0f50d1306a5fac8db57e1a138461ebbd9a188b2ed15fd5420ea9c7f4dbbf9e40e4525d5e9b61fa122babf650cf4f46e6faf0d6069f7ea1a0a8d1b791c1adfa8958a1ba6a0e6a1ad45d5b34cde5c9ddc906461e7fd10d5c5d37af12fa6394f84bad3c86e26d3080b4df09f669627f6298fd000199b4885cedeb647cb2ac7533f37c4149b76e61da11057b535f655f554062d4913fc164d08f950258e25a20c2ef8d7133781f70aba794c4aa0f81c6cab8fd411baa0935f5ac21833b9b0212f8b1757e29ab7ed1a9d7afeadc961739a73d40357477da576bd1577a5fe02ce373516606e8ea0c185bbcb4c700854e3b97a0c5348450efbcf930223a6e7c977a20b24fb4a584009d5543ded7a7ad78b59424f9b9eadebc93685efd0b28b7d0d3957179440f33d6cde08764dac23fd08e6a99ddac331dc89932a6c49a1d66d1bcc50ac084603e3ec6065bec0df290de3a0701ea5db59a09aaefb758b3b8120d040fdb13def1aab39b41daabe06322994543f709779d80428e2cb9827558bd564d96803c1c3e9665617b1e30ba13658abc26f24ed423df637dd8f7f3060e9339acf3e8cfa4a203b531cc67476f60409a24d9aae3a01ab0fc6a771b77ff99243e7c0e135bc525fd03177921c3de07d0e5dbd6c921e4b47aab7467a5762d1301bc1c41454122d98279f80b1c94791d6c8ab3ea140861482d800a1dbe7bb10981e5f17403b36153fd24886b09d84a0b7dcbf3b17ea82f3e4e5ebfa03f687d5e64aa13c34abb4ad1f13eb35e7226a6797be9d15ccee0d6f033cf3ac9d0becef98983fadfafaf78368b5c410031b69f77df239d9dc20670d4e5c46fbc94ab62ab116849c39ddefaa7261a9436e0a26c7c5383099dc5738ee3de4781c9c6e8a4af027cf81ee5f706e0f90850de897552c4d27fb5741970dfe6882b9ee6c67ee80f94a353009bbe518c386e4c9bfa3bb4396719b2d80f8a38001fa4286a4c5327462b313c2e9446eff72ba6f21259cba299b17a2df3b4477ecb5b4563cc4e74b074c25bfb2482b009535cc7ffe1a9bf23e5a8b0543eb40442330da09a0081b740b71cb2814498030c6b8b3e78cf8142a8cf7c8e8de33004242f61fc7fa9a997fc1aad34efb63811d31cb83a8e61229394e61509088af6cad3d95b2037accd45abca60c8c7dc99875ea0ad9bc208dea9d49320b8e736fdb7e2147544f5522fe18eb940fb4717361d6d4b3325d91229e898e2f266c854093b611e73aa63958000fd00019a12f45f4caa9c15e358c6a7b7ca9cecb8110b3e03ffefe6f75c3a3c68d5184dbb552c5b7feb56a219d7a9e9372a9ced5b151fd5fdafc8fa71855a5e794cebd382866fc67a773d68e41e894435017c57ac48af8c8d4b5db40c6427f02d8d7a080cb0461bf75a44d948e406d5356f04a160ad1ae9c62dd9be644ac5f89b509f16f626f2e30d57af1b5055853a920b7fe06b3c2c462fd7063418e397369efe8044070b7e370c982aab840f4db4ae96867cc8d49f61d211f420ce8debe2aa305ee6a4791ce89583596081d0baf4f099a3acbfcee7912df14700277d717c6858904444fb926df6590bf926e41d0cad1d0b54e43fe4a36917ed16709fdcccefab119b8013b49635defe052c98342d98a93cf805f2120724006ef6e054e63f0c6c05920f3553d58fd409bd6e68be3d19dcd7baa5ac85becae03bbb3ab9318568b4424e17face4b443206b7c18cd03251cc1021769bb510289842747b07955e48acdcdd23c732a6aa3687d0094e420c70710882337ae278ac8628e431cc8b6d8176f94556fd000161bfef0c0bbaf3df476e41c0dd4c3a6878d8499af3392f1c614df73ec46b272749debce8eb94c9cae44f8e518fa0828e00dfa58a6ab670ad281f77b6a9b80e111b2472ef64791f040427341a9f7339e9e54e3b963eb03b6ad3a3f4e939348cc7a2eea8e335850da046d328f9f543294c9aa2c18356b3178e88ec353c233974b93a0deab9515237ed4d238e713802d41f9fa60cd9c5baba47ab397f6f70546d78a23fc598bbcaecc8bc7b469d672bb407360c7a31f1abc8bc74527bc6741dfbcb55fca605ddf05a7ae8da96c6e2f273a84cc2ffb249a87a45f684b5b599dd608ba0b22e7d9513662843a9a3c8fa21e11669a764cad30f0b89706fe75b94e7c18bfd000131ad948e25784e97522a90cdd56b8edd65a1afd572acbd5b0574adbbd422d1bb477ee3d59dc3edb4ddf25963e49fb0dc2347f3f489056546ac4cf5d41da6ad701f4b343acd514c6fac6decfeaafed8dd1b937fad03778e22fd099302ff5fe476c78fd0a923f668f947e7798193eab609a86603b4b6e6f69cadc0ef145e106387efa80d93a089f0b82d59c87b1c6363cbf362906c84c6b626b3d3c574711286a654fd6f0687631a535f41ddecbbd850f2c9e3b1a66e712b47d3ccb80694c24ea11bfbe833aae3ddc773aa49eda1fea87f87f60599fd62c22d0f239478062e1dc07ed45057b0a8c06aa2fcb78b4e04e7e333691b19b3afea7e6a3033cf351e55a280a09f376f968f3ba6177ef04838ec6f4a669f77b169efe1b1d1cd568aea917d777fa341d77eda4cc20581a2ebb72516c994c99b657fbbf415411f63986590e0e1c1df0ecb3c748cea7b9f6aa9bd5e67f7b4ce14e121a3895f9e97dc7c6d9c6f832f867ac4529ef127bcfa58d7e147eb1dba49ffc382dcd94f8c5aed45fb9cff5b802577062017120e1ceaaf745236d4c206626a73454f02b1f214a44f66e56d535511c3e030d450772f188df3290dfe1c2c39c212bb8c07915f69d5c5f2035db285ac3289906b5941747e72fad67defed99022840d2a6026f2988aff76befd554fc60a571ebedeb574560f980d10fe36a1259d5f312c1dad5258a14405da2c0232680d5c8ea225ba3c3344f2290440fad67f9cb2fc3f281edb02376f08770cfeda617b9aa3b3bdfcb4ec32f7e60fb45d9358a212ec4e0c59bf6a7646bc4f9c979cb355772254caeadea77839b0386a47f566a70aa38409ccbba78d2f5a18ff7f03a3400a34531349ae12f8862c662eb9e9db523a9815be3551e5831eeb8beed3cfb388185a7e18ecd834d0e1ae1e3c2c9099e1163e3255f4173ca54399beb8af163d9c9717326003369518466871204a8dd1b7b107d9f075a3867a815450499742f5b2c2bd7b90f7f076bca5e889f940772e5aa5750583dfec7fca7199fc8eb2aa95ac4f22f33d5e362aa45f678c4e138ed67c044468959f82a721b33e4060e6dac20ce00fd000189441c13cfd68e05f45619f12bd445103a58bca48fc0f8784607d7194c8acdc2484abe2b0c5276fe6ae08351c1e6aac5f4ef95ae5ce1c9e0d7ba20cbd4862bb2bff4ae501a39bf5748a1c732711a25b81b4b7c39f76d1f63f19adb31b3167084bc6acbeeddd9b2e765b1248a9204b096ed42a672034f658480e255cfd6f54d424077ec48fdbd7c0edf4fee9e5cd585ed0bf988e8dabe2ca1ca8c4b016477e888cd7fbf003946e9b7c6455887fcd140026057614842ce641779ee421428938dac3ebdbeea2d7a150bfc5190f3fd71ce17b7c07cb4cf7390611b4c92ec360b51c34aa3c01cac92f6b1460265e7c89ccb7eeec2a8bee83b91ca5e6867682c187f9afd00015c8bc566e12c802cf5e67e70d3bb7778f78720fb8ed08f3442cf876ea0a5291fed932af11272867d50b26eb5fe623b6cb2772dedb0bff7a6df336b9067e2f2de1161b04a7129f632019e143d2940ff863890fc08cfa9f3aa07147154c596cebcdb86fa1ccc4fd2d1be6fa2b22adb07efc7a50c06d2cfecc0865a026b40d46434faa9fa5a31d93e5699a44118b0349a00b3e977fc58ec87e6f52ae7fea8b577a5e6f93d659b83a092fddb0851b2afb1ec94e849c67c0ea2785fb846fbdb8aaddd73cec51759a64ab15790b14b4acd18186c2946a6844be256d7f40ba0b5413d22c12a633e74bf607ab7b94c0cd4b0aa7b1f1f516aec4b43f293933043fb0b1a9ffd0001370e023298d0b4ad61870e69e5fd6f77aa026b22eb5fd937c121ec6015383470aeab69f24b23cb10c586d192ba500abcf3515580ae53033e597fa71372d05ba34ef2eb963ce4a14ef13fabaca04e6f498004556b9581deffc1ea8b69b5c7567df484babddd91b04cf38f1670215672836f7dc161172d01b0052cb5ab5266cd7e4470033a7f243badf928c5c61a9364bdb8793dd7591ebfa233b3faaeddd91274fc0e0007a1aa7be145c0df49f83e527d9b957da7d4416219da2ef43bee546eef80ec000d439101ec3d8acce6896b0ae2300f46adceb8c32359c24dced0d490cd0ec44e21681239ab9abd9ee29bcd93d23b2d6dd3a969650cffaeff726491618e80ef71362bade06aff0aea417869402e4cc82b54f3547ddcf24f77defe87f53505f3f72d22a136d2ce16eb4ab195a24086b07868d2685429ce2ca155cb0bd05b801e3499018f371b88da2a4b5d5fb1769bcecf1d3227306f3acd3d68e57f966523477f7736f8124d022f16c85bfe656ba2a44d843316acf5397b8841c479c9fc44fd0001cce5f98bf7bf123dec05c27ef724f24596b4df668109960c91817b0e636f94f1f7fda346260afe1799b5b4c4fc87daaddb3b5d38770185cf6e25dca1b81d1d617cc3440e038059e9977bcd377dba274038e6a1344b84bc430c7755274fcf56bc313e4dd44e9c313da991c3f2704beb3344ab200e21137a7367a130b6ea6a6754e033427b9cdf3055208620465560e0aff992415a4e82d6b352c6546dd4ac1b6fafc19e981928e362555347dadba82e436d65881832d515f397c5060b8a0dbf946057f7d5d17d559c6027187435c5358e22c2853855bba7e3222c4804fc844dbba7ddf845438278ccea2b0f40b87c014b5a6b4a8da2d1e6621e00f413fa37708f5e709e7757e5f0859747fc0df9b06ecd5b4a08483c93629fec6109ab0d64291ce1d0c723f5edb3bbb7506e25db934b6d22c05ac910ae7295796ee6eec1b7660263956b0da5ed1075e288942117d89d6454712bc1628954205995eb03fd5b7989e7a9b40946e90a4b2b0d6ae65522d971d37c44db5bca06db0215b9786ca1026eb113745b9e33756f8a148bc8f3fc17678b7c8c2952a1738a02c41ede142d524223a80958e802567deb009d5da65f198deb0873adf93198baeeaaaf32ea1a3d28d53011559814c51a63747012e10dbca2a243b0eb81ef9f7060841895621794526ceac541f904ac0e6a8ffd7657be04595b91b24a296c5d68a6e14a67fe4140978f40e1d1e1bcc28e5e0b80e27b70dd0207da66add7cba69083f137893564b9349980012549e5867b415b22f8c1a35ad28127ae4805d05b395599ae934dd05ed5261be9375fa8b6ef8e77a45ccac3431a747703f0827288c0799d9ae502f5cac5edeb5939ee451a692d8209d01c981aead53f1680d219841b4bfd260ff7718ea8ff6809f09ec72e5de820df2059b9c17749e3b170a9808ddeaf818ed86e1e051fb046b3badbcd49762469f7df76b9442160b51385e78fef22bb346b7938bf008bd3572e1671eadb5a47548de34efbe22b1d98868f5e1b8e956928f507fa71546b9bce806ce121ef5dcea037750fc43ed0cb2190df910797a81310e0ac388f10ac070acd6a670ecbef8078b8567495c9bab4c402bcbcba8b328a4992b3d22225fe1c5cb74e5ed6c2e1b1cdfd7dba9a7689160cf5179a2852aee6213f0da7f74e590758cc246df9679e12fb1a97bf7a57592b978ea362d65077c475c95a6b3fc640bf49eeb9aeeec83e962ffed449f1843a1c2f75434ee164cee0f885722c35b048a6343c53d32b1c5ab5f895312863e03664c99e796e879aa3a42254ffeb37c4508dfa1d3f9a30dd98b8a00fcfb15bfbefdcacbd8980a35d06de8e4ebdf6e9a8b3b57ff38c6c73210c276db77c4704fa7f6049391758447908f256c6ded043903f6f7e90be57a8f1000f000000329bb097cdd54a517ccc40d9056cab748fcacd4e34b612609f5f8c3c88279da7060000000100e1f505000000001976a91479b7292c3a56673d57a0a53d55a057b913367bb788ac00000000");
    int txHeight = 6950;

    size_t const inNum = 1;
    size_t const outNum = 1;
    std::vector<CBitcoinAddress> const out_addrs {"TM4nBWRcHuBuoZ2wQqrEqkgjQMFq19e3yw"};
    std::vector<CAmount> const out_amounts {1000};

    {
        CDbIndexHelper dbIndexHelper(true, true);
        dbIndexHelper.ConnectTransaction(tx, txHeight, 1, viewCache);

        BOOST_CHECK(dbIndexHelper.getAddressIndex().size() == inNum + outNum);
        BOOST_CHECK(dbIndexHelper.getAddressUnspentIndex().size() == outNum);
        BOOST_CHECK(dbIndexHelper.getSpentIndex().size() == 0);

        //The zerocoin spend input
        uint160 key;
        AddressType type = AddressType::zerocoinSpend;

        BOOST_CHECK(dbIndexHelper.getAddressIndex()[0].first.hashBytes == key);
        BOOST_CHECK(dbIndexHelper.getAddressIndex()[0].first.type == type);
        BOOST_CHECK(dbIndexHelper.getAddressIndex()[0].first.spending == true);
        BOOST_CHECK(dbIndexHelper.getAddressIndex()[0].second == -out_amounts[0] * 1e+5);

        //The change output
        out_addrs[0].GetIndexKey(key, type);
        BOOST_CHECK(dbIndexHelper.getAddressIndex()[1].first.hashBytes == key);
        BOOST_CHECK(dbIndexHelper.getAddressIndex()[1].first.type == type);
        BOOST_CHECK(dbIndexHelper.getAddressIndex()[1].first.spending == false);
        BOOST_CHECK(dbIndexHelper.getAddressIndex()[1].second == out_amounts[0] * 1e+5);

        BOOST_CHECK(dbIndexHelper.getAddressUnspentIndex()[0].first.hashBytes == key);
        BOOST_CHECK(dbIndexHelper.getAddressUnspentIndex()[0].first.type == type);
        BOOST_CHECK(dbIndexHelper.getAddressUnspentIndex()[0].first.txhash == tx.GetHash());
        BOOST_CHECK(dbIndexHelper.getAddressUnspentIndex()[0].first.index == 0);

        BOOST_CHECK(dbIndexHelper.getAddressUnspentIndex()[0].second.blockHeight == txHeight);
        BOOST_CHECK(dbIndexHelper.getAddressUnspentIndex()[0].second.satoshis == out_amounts[0] * 1e+5);
        BOOST_CHECK(dbIndexHelper.getAddressUnspentIndex()[0].second.script == tx.vout[0].scriptPubKey);
    }

    {
        CDbIndexHelper dbIndexHelper(true, true);
        dbIndexHelper.DisconnectTransactionOutputs(tx, txHeight, 1, viewCache);
        dbIndexHelper.DisconnectTransactionInputs(tx, txHeight, 1, viewCache);

        BOOST_CHECK(dbIndexHelper.getAddressIndex().size() == inNum + outNum);
        BOOST_CHECK(dbIndexHelper.getAddressUnspentIndex().size() == outNum);
        BOOST_CHECK(dbIndexHelper.getSpentIndex().size() == 0);

        uint160 key;
        AddressType type = AddressType::zerocoinSpend;

        //The change output
        out_addrs[0].GetIndexKey(key, type);
        BOOST_CHECK(dbIndexHelper.getAddressIndex()[0].first.hashBytes == key);
        BOOST_CHECK(dbIndexHelper.getAddressIndex()[0].first.type == type);
        BOOST_CHECK(dbIndexHelper.getAddressIndex()[0].first.spending == false);
        BOOST_CHECK(dbIndexHelper.getAddressIndex()[0].second == out_amounts[0] * 1e+5);

        BOOST_CHECK(dbIndexHelper.getAddressUnspentIndex()[0].first.hashBytes == key);
        BOOST_CHECK(dbIndexHelper.getAddressUnspentIndex()[0].first.type == type);
        BOOST_CHECK(dbIndexHelper.getAddressUnspentIndex()[0].first.txhash == tx.GetHash());
        BOOST_CHECK(dbIndexHelper.getAddressUnspentIndex()[0].first.index == 0);

        BOOST_CHECK(dbIndexHelper.getAddressUnspentIndex()[0].second.blockHeight == 0);
        BOOST_CHECK(dbIndexHelper.getAddressUnspentIndex()[0].second.satoshis == -1);
        BOOST_CHECK(dbIndexHelper.getAddressUnspentIndex()[0].second.script.empty());

        //The zerocoin spend input
        key = uint160();
        type = AddressType::zerocoinSpend;

        BOOST_CHECK(dbIndexHelper.getAddressIndex()[1].first.hashBytes == key);
        BOOST_CHECK(dbIndexHelper.getAddressIndex()[1].first.type == type);
        BOOST_CHECK(dbIndexHelper.getAddressIndex()[1].first.spending == true);
        BOOST_CHECK(dbIndexHelper.getAddressIndex()[1].second == -out_amounts[0] * 1e+5);
    }
}

BOOST_AUTO_TEST_SUITE_END()
