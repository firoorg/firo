// Copyright (c) 2026 The Firo Core Developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "spark/assetstate.h"
#include "spark/primitives.h"
#include "spark/sparkasset.h"
#include "spark/state.h"
#include "base58.h"
#include "chainparams.h"
#include "coins.h"
#include "consensus/validation.h"
#include "txmempool.h"
#include "key.h"
#include "libspark/keys.h"
#include "libspark/mint_transaction.h"
#include "primitives/transaction.h"
#include "policy/policy.h"
#include "script/standard.h"
#include "streams.h"
#include "test/test_bitcoin.h"

#include <limits>
#include "version.h"

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <limits>
#include <string>
#include <vector>

namespace {

using secp_primitives::Scalar;

std::vector<unsigned char> SerializeAsset(const spark::CSparkAssetTxData& asset)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << asset;
    return std::vector<unsigned char>(ss.begin(), ss.end());
}

spark::CSparkAssetTxData RoundTrip(const spark::CSparkAssetTxData& asset)
{
    const std::vector<unsigned char> raw = SerializeAsset(asset);
    CDataStream ss(raw, SER_NETWORK, PROTOCOL_VERSION);
    spark::CSparkAssetTxData out;
    ss >> out;
    BOOST_CHECK(ss.empty());
    const std::vector<unsigned char> again = SerializeAsset(out);
    BOOST_CHECK_EQUAL_COLLECTIONS(raw.begin(), raw.end(), again.begin(), again.end());
    return out;
}

const std::string kTransparentAdmin = "aFA2TbqG9cnhhzX5Yny2pBJRK5EaEqLCH7";

} // namespace

BOOST_FIXTURE_TEST_SUITE(sparkasset_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(register_roundtrip)
{
    spark::CSparkAssetTxData asset;
    asset.setOperationType(spark::CSparkAssetTxData::opRegister);
    asset.setSymbol("FIRO");
    asset.setName("Firo");
    asset.setDescription("desc");
    asset.setMetadata("meta");
    asset.setAdminPublicAddress(kTransparentAdmin);
    asset.setIdentifier(0);
    asset.setPrecision(8);
    asset.setMaxSupply(1000);

    const spark::CSparkAssetTxData out = RoundTrip(asset);
    BOOST_CHECK(out.isRegister());
    BOOST_CHECK_EQUAL(out.getSymbol(), "FIRO");
    BOOST_CHECK_EQUAL(out.getAdminPublicAddress(), kTransparentAdmin);

    const std::vector<unsigned char> raw = SerializeAsset(asset);
    BOOST_CHECK_EQUAL(raw[0], 1);
    BOOST_REQUIRE(!raw.empty());
    const std::vector<unsigned char> trimmed(raw.begin(), raw.end() - 1);
    CDataStream truncated(trimmed, SER_NETWORK, PROTOCOL_VERSION);
    spark::CSparkAssetTxData decoded;
    BOOST_CHECK_THROW(truncated >> decoded, std::ios_base::failure);
}

BOOST_AUTO_TEST_CASE(fields_follow_operation)
{
    spark::CSparkAssetTxData nameModify;
    nameModify.setOperationType(spark::CSparkAssetTxData::opModifyName);
    nameModify.setSymbol("FIRO");
    nameModify.setName("New");
    nameModify.setDescription("short");
    nameModify.setAdminPublicAddress(kTransparentAdmin);

    spark::CSparkAssetTxData nameModifyLongDesc = nameModify;
    nameModifyLongDesc.setDescription(std::string(300, 'x'));
    BOOST_CHECK_EQUAL(SerializeAsset(nameModify).size(), SerializeAsset(nameModifyLongDesc).size());

    spark::CSparkAssetTxData nameModifyLongName = nameModify;
    nameModifyLongName.setName(std::string(40, 'N'));
    BOOST_CHECK(SerializeAsset(nameModifyLongName).size() > SerializeAsset(nameModify).size());

    const spark::CSparkAssetTxData nameOut = RoundTrip(nameModify);
    BOOST_CHECK(nameOut.isNameModify());
    BOOST_CHECK_EQUAL(nameOut.getAdminPublicAddress(), kTransparentAdmin);

    spark::CSparkAssetTxData descriptionModify;
    descriptionModify.setOperationType(spark::CSparkAssetTxData::opModifyDescription);
    descriptionModify.setSymbol("FIRO");
    descriptionModify.setDescription("updated");
    descriptionModify.setName("ignored");
    descriptionModify.setAdminPublicAddress(kTransparentAdmin);
    spark::CSparkAssetTxData descriptionModifyLongName = descriptionModify;
    descriptionModifyLongName.setName(std::string(40, 'N'));
    BOOST_CHECK_EQUAL(SerializeAsset(descriptionModify).size(), SerializeAsset(descriptionModifyLongName).size());
    BOOST_CHECK(RoundTrip(descriptionModify).isDescriptionModify());

    spark::CSparkAssetTxData metadataModify;
    metadataModify.setOperationType(spark::CSparkAssetTxData::opModifyMetadata);
    metadataModify.setSymbol("FIRO");
    metadataModify.setMetadata("{ok}");
    metadataModify.setDescription("ignored");
    metadataModify.setAdminPublicAddress(kTransparentAdmin);
    BOOST_CHECK(RoundTrip(metadataModify).isMetadataModify());
    BOOST_CHECK_EQUAL(RoundTrip(metadataModify).getAdminPublicAddress(), kTransparentAdmin);

    spark::CSparkAssetTxData transfer;
    transfer.setOperationType(spark::CSparkAssetTxData::opTransfer);
    transfer.setSymbol("FIRO");
    transfer.setName("ignored");
    transfer.setAdminPublicAddress(kTransparentAdmin);
    transfer.setTransferAddress("aDifferentAdminAddress111111111111");
    const std::vector<unsigned char> receiverProof{0x01, 0x02, 0x03};
    transfer.setReceiverProof(receiverProof);
    const spark::CSparkAssetTxData transferOut = RoundTrip(transfer);
    BOOST_CHECK(transferOut.isTransfer());
    BOOST_CHECK_EQUAL(transferOut.getAdminPublicAddress(), kTransparentAdmin);
    BOOST_CHECK_EQUAL(transferOut.getTransferAddress(), "aDifferentAdminAddress111111111111");
    BOOST_CHECK_EQUAL_COLLECTIONS(
        transferOut.getReceiverOwnershipProof().begin(),
        transferOut.getReceiverOwnershipProof().end(),
        receiverProof.begin(),
        receiverProof.end());

    spark::CSparkAssetTxData transferLongName = transfer;
    transferLongName.setName(std::string(40, 'N'));
    BOOST_CHECK_EQUAL(SerializeAsset(transfer).size(), SerializeAsset(transferLongName).size());
}

BOOST_AUTO_TEST_CASE(transfer_receiver_proof_is_checked)
{
    const auto* params = spark::Params::get_default();
    spark::SpendKey currentKey(params);
    spark::Address currentAddr(spark::IncomingViewKey(spark::FullViewKey(currentKey)), 1);
    spark::SpendKey receiverKey(params);
    spark::IncomingViewKey receiverView{spark::FullViewKey(receiverKey)};
    spark::Address receiverAddr(receiverView, 1);

    const std::uint64_t assetType = 7;
    const std::string currentAdmin = currentAddr.encode(spark::GetNetworkType());
    const std::string dest = receiverAddr.encode(spark::GetNetworkType());

    spark::CSparkAssetTxData transfer;
    transfer.setOperationType(spark::CSparkAssetTxData::opTransfer);
    transfer.setSymbol("FIRO");
    transfer.setAdminPublicAddress(currentAdmin);
    transfer.setTransferAddress(dest);
    std::string error;
    BOOST_CHECK(!transfer.Verify(error));
    BOOST_CHECK_EQUAL(error, "Missing receiver ownership proof");
    BOOST_CHECK(!spark::VerifySpatsAssetReceiverProof(assetType, currentAdmin, dest, {}));

    spark::OwnershipProof proof;
    receiverAddr.prove_own(
        spark::GetSpatsAssetTransferReceiverM(assetType, currentAdmin, dest),
        receiverKey,
        receiverView,
        proof);
    spark::CSparkAssetTxData signedProof;
    signedProof.setReceiverProof(proof);
    const std::vector<unsigned char>& proofBytes = signedProof.getReceiverOwnershipProof();
    BOOST_CHECK(spark::VerifySpatsAssetReceiverProof(assetType, currentAdmin, dest, proofBytes));
    transfer.setReceiverProof(proofBytes);
    BOOST_CHECK(transfer.Verify());

    // The proof is bound to registry fields, not to a constructed transfer payload.
    BOOST_CHECK(!spark::VerifySpatsAssetReceiverProof(assetType + 1, currentAdmin, dest, proofBytes));
    spark::SpendKey otherAdminKey(params);
    spark::Address otherAdminAddr(spark::IncomingViewKey(spark::FullViewKey(otherAdminKey)), 1);
    BOOST_CHECK(!spark::VerifySpatsAssetReceiverProof(
        assetType, otherAdminAddr.encode(spark::GetNetworkType()), dest, proofBytes));

    spark::SpendKey otherKey(params);
    spark::Address otherAddr(spark::IncomingViewKey(spark::FullViewKey(otherKey)), 1);
    BOOST_CHECK(!spark::VerifySpatsAssetReceiverProof(
        assetType, currentAdmin, otherAddr.encode(spark::GetNetworkType()), proofBytes));

    // A Spark destination with a broken proof must not fall through to ECDSA.
    const std::vector<unsigned char> garbage(8, 0xff);
    BOOST_CHECK(!spark::VerifySpatsAssetReceiverProof(assetType, currentAdmin, dest, garbage));

    CKey transparentKey;
    transparentKey.MakeNewKey(true);
    const CBitcoinAddress transparentAddr(transparentKey.GetPubKey().GetID());
    BOOST_REQUIRE(transparentAddr.IsValid());
    const std::string transparentDest = transparentAddr.ToString();
    std::vector<unsigned char> transparentProof;
    BOOST_REQUIRE(transparentKey.SignCompact(
        spark::GetSpatsAssetTransferReceiverHash(assetType, currentAdmin, transparentDest),
        transparentProof));
    BOOST_CHECK(spark::VerifySpatsAssetReceiverProof(
        assetType, currentAdmin, transparentDest, transparentProof));
    BOOST_CHECK(!spark::VerifySpatsAssetReceiverProof(
        assetType + 1, currentAdmin, transparentDest, transparentProof));
    BOOST_CHECK(!spark::VerifySpatsAssetReceiverProof(
        assetType, currentAdmin, dest, transparentProof));

    const std::string encoded = spark::EncodeSpatsAssetReceiveData(dest, proofBytes);
    std::string parsedAddress = "sentinel";
    std::vector<unsigned char> parsedProof{0x01};
    BOOST_REQUIRE(spark::ParseSpatsAssetReceiveData(encoded, parsedAddress, parsedProof));
    BOOST_CHECK_EQUAL(parsedAddress, dest);
    BOOST_CHECK_EQUAL_COLLECTIONS(
        parsedProof.begin(), parsedProof.end(), proofBytes.begin(), proofBytes.end());
    BOOST_CHECK(spark::VerifySpatsAssetReceiverProof(assetType, currentAdmin, parsedAddress, parsedProof));

    const std::string transparentEncoded = spark::EncodeSpatsAssetReceiveData(
        transparentDest, transparentProof);
    BOOST_REQUIRE(spark::ParseSpatsAssetReceiveData(transparentEncoded, parsedAddress, parsedProof));
    BOOST_CHECK_EQUAL(parsedAddress, transparentDest);
    BOOST_CHECK(spark::VerifySpatsAssetReceiverProof(
        assetType, currentAdmin, parsedAddress, parsedProof));

    parsedAddress = "sentinel";
    parsedProof = {0x01};
    BOOST_CHECK(!spark::ParseSpatsAssetReceiveData(dest, parsedAddress, parsedProof));
    BOOST_CHECK_EQUAL(parsedAddress, "sentinel");
    BOOST_CHECK_EQUAL(parsedProof.size(), 1u);
    BOOST_CHECK(!spark::ParseSpatsAssetReceiveData(dest + ":", parsedAddress, parsedProof));
    BOOST_CHECK_EQUAL(parsedAddress, "sentinel");
    BOOST_CHECK(!spark::ParseSpatsAssetReceiveData("not-an-address:ab", parsedAddress, parsedProof));
    BOOST_CHECK_EQUAL(parsedAddress, "sentinel");
    BOOST_CHECK_EQUAL(parsedProof.size(), 1u);
}

BOOST_AUTO_TEST_CASE(admin_proof_is_checked)
{
    const auto* params = spark::Params::get_default();
    spark::SpendKey adminKey(params);
    spark::IncomingViewKey adminView{spark::FullViewKey(adminKey)};
    spark::Address adminAddr(adminView, 1);
    const std::string admin = adminAddr.encode(spark::GetNetworkType());
    const secp_primitives::Scalar m(uint64_t(42));
    const uint256 dummy;

    BOOST_CHECK(!spark::VerifySpatsAssetAdminProof(admin, m, dummy, {}));

    spark::OwnershipProof proof;
    adminAddr.prove_own(m, adminKey, adminView, proof);
    spark::CSparkAssetTxData signedProof;
    signedProof.setOwnershipProof(proof);
    BOOST_CHECK(spark::VerifySpatsAssetAdminProof(
        admin, m, dummy, signedProof.getOwnershipProof()));
    BOOST_CHECK(!spark::VerifySpatsAssetAdminProof(
        admin, secp_primitives::Scalar(uint64_t(43)), dummy, signedProof.getOwnershipProof()));

    spark::OwnershipProof identity;
    CDataStream identityStream(SER_NETWORK, PROTOCOL_VERSION);
    identityStream << identity;
    const std::vector<unsigned char> identityBytes(identityStream.begin(), identityStream.end());
    BOOST_CHECK(identity.A.isInfinity());
    BOOST_CHECK(!spark::VerifySparkAddressOwnership(adminAddr, m, identity));
    BOOST_CHECK(!spark::VerifySpatsAssetAdminProof(admin, m, dummy, identityBytes));

    CKey transparentKey;
    transparentKey.MakeNewKey(true);
    const CBitcoinAddress transparentAddr(transparentKey.GetPubKey().GetID());
    BOOST_REQUIRE(transparentAddr.IsValid());
    const std::string transparentAdmin = transparentAddr.ToString();
    const uint256 hash = uint256S("11");
    std::vector<unsigned char> signature;
    BOOST_REQUIRE(transparentKey.SignCompact(hash, signature));
    BOOST_CHECK(spark::VerifySpatsAssetAdminProof(transparentAdmin, m, hash, signature));
    BOOST_CHECK(!spark::VerifySpatsAssetAdminProof(transparentAdmin, m, uint256S("22"), signature));
    BOOST_CHECK(!spark::VerifySpatsAssetAdminProof(admin, m, hash, signature));
}

BOOST_AUTO_TEST_CASE(transparent_admin_must_be_p2pkh)
{
    CKey key;
    key.MakeNewKey(true);
    const CBitcoinAddress p2pkh(key.GetPubKey().GetID());
    BOOST_REQUIRE(p2pkh.IsValid());
    BOOST_CHECK(spark::IsValidAssetAdminAddress(p2pkh.ToString()));

    const CScript redeem = GetScriptForDestination(key.GetPubKey().GetID());
    const CBitcoinAddress p2sh{CScriptID(redeem)};
    BOOST_REQUIRE(p2sh.IsValid());
    BOOST_CHECK(p2sh.IsScript());
    BOOST_CHECK(!spark::IsValidAssetAdminAddress(p2sh.ToString()));

    spark::CSparkAssetTxData asset;
    asset.setOperationType(spark::CSparkAssetTxData::opRegister);
    asset.setSymbol("FIRO");
    asset.setName("Firo");
    asset.setAdminPublicAddress(p2sh.ToString());
    std::string error;
    BOOST_CHECK(!asset.Verify(error));
}

BOOST_AUTO_TEST_CASE(unknown_asset_kind_is_rejected)
{
    spark::CSparkAssetTxData asset;
    asset.setOperationType(spark::CSparkAssetTxData::opRegister);
    asset.setSymbol("KIND");
    asset.setName("Kind");
    asset.setAdminPublicAddress(kTransparentAdmin);
    asset.setAssetKind(static_cast<spark::AssetKind>(2));
    asset.setIdentifier(0);
    std::string error;
    BOOST_CHECK(!asset.Verify(error));
    BOOST_CHECK_EQUAL(error, "Unknown asset kind");

    asset.setIdentifier(1);
    BOOST_CHECK(!asset.Verify(error));
    BOOST_CHECK_EQUAL(error, "Unknown asset kind");
}

BOOST_AUTO_TEST_CASE(ownership_proof_is_stored_and_excluded_from_message)
{
    spark::CSparkAssetTxData asset;
    asset.setOperationType(spark::CSparkAssetTxData::opRegister);
    asset.setSymbol("FIRO");
    asset.setName("Firo");
    asset.setAdminPublicAddress(kTransparentAdmin);

    const std::vector<unsigned char> rawBefore = SerializeAsset(asset);
    const uint256 bindBefore = spark::GetSpatsAssetBindHash(asset);

    spark::OwnershipProof proof;
    proof.t1 = secp_primitives::Scalar(uint64_t(7));
    asset.setOwnershipProof(proof);

    const std::vector<unsigned char> rawAfter = SerializeAsset(asset);
    BOOST_CHECK(rawBefore != rawAfter);
    BOOST_CHECK(spark::GetSpatsAssetBindHash(asset) == bindBefore);

    CMutableTransaction tx;
    tx.nVersion = 3;
    tx.nType = TRANSACTION_SPARK_V2;
    CDataStream payload(SER_NETWORK, PROTOCOL_VERSION);
    payload << asset;
    tx.vExtraPayload.assign(payload.begin(), payload.end());
    const secp_primitives::Scalar message = spark::GetSpatsAssetOwnershipM(CTransaction(tx), asset);

    spark::CSparkAssetTxData cleared = asset;
    cleared.setOwnershipProof(std::vector<unsigned char>{});
    CMutableTransaction clearedTx = tx;
    CDataStream clearedPayload(SER_NETWORK, PROTOCOL_VERSION);
    clearedPayload << cleared;
    clearedTx.vExtraPayload.assign(clearedPayload.begin(), clearedPayload.end());
    BOOST_CHECK(spark::GetSpatsAssetOwnershipM(CTransaction(clearedTx), cleared) == message);

    asset.setName("Other");
    BOOST_CHECK(spark::GetSpatsAssetBindHash(asset) != bindBefore);
    asset.setName("Firo");

    const spark::CSparkAssetTxData out = RoundTrip(asset);
    BOOST_CHECK(SerializeAsset(out) == rawAfter);
    CMutableTransaction roundTx = tx;
    CDataStream roundPayload(SER_NETWORK, PROTOCOL_VERSION);
    roundPayload << out;
    roundTx.vExtraPayload.assign(roundPayload.begin(), roundPayload.end());
    BOOST_CHECK(spark::GetSpatsAssetOwnershipM(CTransaction(roundTx), out) == message);
}

BOOST_AUTO_TEST_CASE(unsupported_version_and_operation_fail)
{
    CDataStream badVersion(SER_NETWORK, PROTOCOL_VERSION);
    const std::uint32_t version = 99;
    badVersion << version;
    spark::CSparkAssetTxData decoded;
    BOOST_CHECK_THROW(badVersion >> decoded, std::ios_base::failure);

    spark::CSparkAssetTxData asset;
    asset.setOperationType(spark::CSparkAssetTxData::opRegister);
    asset.setSymbol("FIRO");
    asset.setAdminPublicAddress(kTransparentAdmin);
    std::vector<unsigned char> raw = SerializeAsset(asset);
    BOOST_REQUIRE(raw.size() > 4);
    raw[4] = 0xff;
    CDataStream badOp(raw, SER_NETWORK, PROTOCOL_VERSION);
    BOOST_CHECK_THROW(badOp >> decoded, std::ios_base::failure);
}

BOOST_AUTO_TEST_CASE(asset_supply_rejects_underflow_and_overflow)
{
    spark::CAssetState state;
    BOOST_CHECK(state.AddCirculatingSupply(1, 0, 5));
    BOOST_CHECK(!state.SubCirculatingSupply(1, 0, 6));
    BOOST_CHECK_EQUAL(state.GetCirculatingSupply(1, 0), 5u);
    BOOST_CHECK(!state.SubCirculatingSupply(2, 0, 1));
    BOOST_CHECK_EQUAL(state.GetCirculatingSupply(2, 0), 0u);
    BOOST_CHECK(state.SubCirculatingSupply(1, 0, 5));
    BOOST_CHECK_EQUAL(state.GetCirculatingSupply(1, 0), 0u);

    BOOST_CHECK(state.AddCirculatingSupply(1, 0, 1));
    BOOST_CHECK(!state.AddCirculatingSupply(1, 0, std::numeric_limits<std::uint64_t>::max()));
    BOOST_CHECK_EQUAL(state.GetCirculatingSupply(1, 0), 1u);
}

BOOST_AUTO_TEST_CASE(asset_registry_tracks_symbol_admin_and_nft_ids)
{
    spark::CAssetState state;

    spark::CSparkAssetTxData registered;
    registered.setOperationType(spark::CSparkAssetTxData::opRegister);
    registered.setSymbol("Firox");
    registered.setName("Example");
    registered.setAdminPublicAddress("admin1");
    registered.setMaxSupply(100);

    BOOST_CHECK(state.CanRegister(registered));
    spark::CSparkAssetDBEntry entry(registered);
    entry.registeringTxid.SetHex("11");
    entry.nHeight = 10;
    state.SetEntry(1, entry);
    BOOST_CHECK(state.Contains(1));
    BOOST_CHECK_EQUAL(state.GetNextAssetTypeCounter(), 2u);
    BOOST_CHECK(state.IsSymbolTaken("firox"));
    BOOST_CHECK(!state.CanRegister(registered));

    spark::CSparkAssetTxData duplicate = registered;
    duplicate.setSymbol("FIROX");
    BOOST_CHECK(!state.CanRegister(duplicate));

    spark::CSparkAssetTxData rename;
    rename.setOperationType(spark::CSparkAssetTxData::opModifyName);
    rename.setSymbol("firox");
    rename.setName("Renamed");
    rename.setAdminPublicAddress("someone-else");
    BOOST_CHECK(!state.CanModify(rename));

    rename.setAdminPublicAddress("admin1");
    BOOST_CHECK(state.CanModify(rename));
    entry = *state.Get(1);
    entry.name = rename.getName();
    state.SetEntry(1, entry);
    const auto afterRename = state.Get(1);
    BOOST_REQUIRE(afterRename);
    BOOST_CHECK_EQUAL(afterRename->name, "Renamed");
    BOOST_CHECK_EQUAL(afterRename->adminPublicAddress, "admin1");

    spark::CSparkAssetTxData transfer;
    transfer.setOperationType(spark::CSparkAssetTxData::opTransfer);
    transfer.setSymbol("FIROX");
    transfer.setAdminPublicAddress("admin1");
    BOOST_CHECK(!state.CanTransfer(transfer));
    transfer.setTransferAddress("admin2");
    BOOST_CHECK(state.CanTransfer(transfer));
    entry = *state.Get(1);
    entry.adminPublicAddress = transfer.getTransferAddress();
    state.SetEntry(1, entry);
    const auto afterTransfer = state.Get(1);
    BOOST_REQUIRE(afterTransfer);
    BOOST_CHECK_EQUAL(afterTransfer->adminPublicAddress, "admin2");
    BOOST_CHECK(!state.CanModify(rename));

    spark::CAssetState nfts;
    BOOST_CHECK_EQUAL(nfts.NextNFTIdentifier("Art"), 1);
    BOOST_CHECK(!nfts.HasNFTIdentifier("Art", 1));

    spark::CSparkAssetTxData nft;
    nft.setOperationType(spark::CSparkAssetTxData::opRegister);
    nft.setSymbol("Art");
    nft.setName("Art");
    nft.setAssetKind(spark::AssetKind::NonFungible);
    nft.setIdentifier(4);
    nft.setAdminPublicAddress("admin1");
    spark::CSparkAssetDBEntry nftEntry(nft);
    nftEntry.nHeight = 1;
    nfts.SetEntry(1, nftEntry);
    BOOST_CHECK(nfts.HasNFTIdentifier("art", 4));
    BOOST_CHECK(!nfts.HasNFTIdentifier("art", 1));
    BOOST_CHECK_EQUAL(nfts.NextNFTIdentifier("ART"), 5);
}

BOOST_AUTO_TEST_CASE(registry_ops_require_spark_spend)
{
    spark::CSparkAssetTxData asset;
    asset.setOperationType(spark::CSparkAssetTxData::opRegister);
    asset.setSymbol("SIGH");
    asset.setName("Sighash");
    asset.setAdminPublicAddress(kTransparentAdmin);

    const auto& consensus = Params().GetConsensus();
    CMutableTransaction tx;
    tx.nVersion = 3;
    tx.nType = TRANSACTION_SPARK_V2;
    tx.vin.emplace_back(COutPoint(uint256S("21"), 0));
    tx.vin[0].scriptSig << OP_1;
    tx.vout.emplace_back(
        static_cast<CAmount>(consensus.nSpatsRegFee[asset.getSymbol().size()]) * COIN,
        GetScriptForDestination(CBitcoinAddress(consensus.stage3CommunityFundAddress).Get()));
    CDataStream payload(SER_NETWORK, PROTOCOL_VERSION);
    payload << asset;
    tx.vExtraPayload.assign(payload.begin(), payload.end());

    CCoinsView viewDummy;
    CCoinsViewCache view(&viewDummy);
    CValidationState state;
    spark::CSparkAssetPending pending;
    spark::CSparkAssetTxEffects effects;
    BOOST_CHECK(!spark::CheckSparkAssetTransaction(
        CTransaction(tx), view, state, consensus.nSpatsStartBlock + 1,
        false, true, pending, effects));
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-spats-asset-admin-tx");
}

BOOST_AUTO_TEST_CASE(spats_mint_rejects_nft_value_other_than_one)
{
    const auto* params = spark::Params::get_default();
    const spark::SpendKey spendKey(params);
    const spark::FullViewKey fullViewKey(spendKey);
    const spark::IncomingViewKey incomingViewKey(fullViewKey);
    const spark::Address address(incomingViewKey, 1);
    std::vector<unsigned char> serialContext(spark::SCALAR_ENCODING, 0);
    const int height = Params().GetConsensus().nSpatsStartBlock + 1;

    spark::MintedCoinData minted;
    minted.address = address;
    minted.v = 2;
    minted.memo = "nft";
    minted.a = Scalar(uint64_t(3));
    minted.iota = Scalar(uint64_t(4));
    spark::MintTransaction mint(params, {minted}, serialContext);
    const std::vector<CDataStream> serialized = mint.getMintedCoinsSerialized();
    BOOST_REQUIRE_EQUAL(serialized.size(), 1U);
    CScript script;
    script << OP_SPATSMINT;
    script.insert(script.end(), serialized[0].begin(), serialized[0].end());
    CMutableTransaction tx;
    tx.nVersion = 3;
    tx.nType = TRANSACTION_SPARK;
    tx.vin.emplace_back(COutPoint(uint256S("01"), 0));
    tx.vout.emplace_back(0, script);

    CValidationState state;
    spark::CSparkTxInfo info;
    BOOST_CHECK(!spark::CheckSparkTransaction(
        CTransaction(tx), state, tx.GetHash(),
        false, height, false, true, &info));
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "CheckSpatsMintTransaction : nft value must be 1");
    BOOST_CHECK(info.mints.empty());
}

BOOST_AUTO_TEST_CASE(spark_mint_rejects_asset_type)
{
    const auto* params = spark::Params::get_default();
    const spark::SpendKey spendKey(params);
    const spark::FullViewKey fullViewKey(spendKey);
    const spark::IncomingViewKey incomingViewKey(fullViewKey);
    const spark::Address address(incomingViewKey, 1);
    std::vector<unsigned char> serialContext(spark::SCALAR_ENCODING, 0);
    const auto& consensus = Params().GetConsensus();
    const int height = consensus.nSpatsStartBlock + 1;

    const auto makeMint = [&](const Scalar& a, const Scalar& iota) {
        spark::MintedCoinData minted;
        minted.address = address;
        minted.v = 1;
        minted.memo = "spark-mint";
        minted.a = a;
        minted.iota = iota;
        spark::MintTransaction mint(params, {minted}, serialContext);
        const std::vector<CDataStream> serialized = mint.getMintedCoinsSerialized();
        BOOST_REQUIRE_EQUAL(serialized.size(), 1U);
        CScript script;
        script << OP_SPARKMINT;
        script.insert(script.end(), serialized[0].begin(), serialized[0].end());
        CMutableTransaction tx;
        tx.vin.emplace_back(COutPoint(uint256S("01"), 0));
        tx.vout.emplace_back(1, script);
        return tx;
    };

    const CMutableTransaction firoMint = makeMint(Scalar(uint64_t(0)), Scalar(uint64_t(0)));
    CValidationState firoState;
    spark::CSparkTxInfo firoInfo;
    BOOST_CHECK(spark::CheckSparkTransaction(
        CTransaction(firoMint), firoState, firoMint.GetHash(),
        false, height, false, true, &firoInfo));
    BOOST_CHECK_EQUAL(firoInfo.mints.size(), 1U);

    const CMutableTransaction assetMint = makeMint(Scalar(uint64_t(2)), Scalar(uint64_t(0)));
    CCoinsView viewDummy;
    CCoinsViewCache view(&viewDummy);
    CValidationState assetState;
    spark::CSparkAssetPending pending;
    spark::CSparkAssetTxEffects effects;
    BOOST_CHECK(spark::CheckSparkAssetTransaction(
        CTransaction(assetMint), view, assetState, height,
        false, true, pending, effects));
    BOOST_CHECK(effects.minted.empty());

    spark::CSparkTxInfo mintInfo;
    BOOST_CHECK(!spark::CheckSparkTransaction(
        CTransaction(assetMint), assetState, assetMint.GetHash(),
        false, height, false, true, &mintInfo));
    int dos = 0;
    BOOST_CHECK(assetState.IsInvalid(dos));
    BOOST_CHECK_EQUAL(dos, 100);
    BOOST_CHECK_EQUAL(
        assetState.GetRejectReason(),
        "CheckSparkMintTransaction : spark mint with asset type");
    BOOST_CHECK(mintInfo.mints.empty());

    CValidationState iotaState;
    spark::CSparkTxInfo iotaInfo;
    const CMutableTransaction iotaMint = makeMint(Scalar(uint64_t(0)), Scalar(uint64_t(1)));
    BOOST_CHECK(!spark::CheckSparkTransaction(
        CTransaction(iotaMint), iotaState, iotaMint.GetHash(),
        false, height, false, true, &iotaInfo));
    BOOST_CHECK_EQUAL(
        iotaState.GetRejectReason(),
        "CheckSparkMintTransaction : spark mint with asset type");
    BOOST_CHECK(iotaInfo.mints.empty());
}

BOOST_AUTO_TEST_CASE(two_spats_mints_are_rejected)
{
    const int height = Params().GetConsensus().nSpatsStartBlock + 1;
    CScript mint;
    mint << OP_SPATSMINT;
    CMutableTransaction tx;
    tx.vin.emplace_back(COutPoint(uint256S("01"), 0));
    tx.vout.emplace_back(0, mint);
    tx.vout.emplace_back(0, mint);

    CValidationState state;
    spark::CSparkTxInfo info;
    BOOST_CHECK(!spark::CheckSparkTransaction(
        CTransaction(tx), state, tx.GetHash(), false, height, false, true, &info));
    int dos = 0;
    BOOST_CHECK(state.IsInvalid(dos));
    BOOST_CHECK_EQUAL(dos, 100);
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-txns-mint-invalid");
    BOOST_CHECK(info.mints.empty());
}

BOOST_AUTO_TEST_CASE(spats_spend_payload_must_be_canonical)
{
    const auto* params = spark::Params::get_default();
    spats::SpendTransaction spend(params);
    CDataStream serialized(SER_NETWORK, PROTOCOL_VERSION);
    serialized << spend;
    std::vector<unsigned char> raw(serialized.begin(), serialized.end());

    secp_primitives::GroupElement infinity;
    secp_primitives::GroupElement generator;
    generator.set_base_g();
    CDataStream infinityBytes(SER_NETWORK, PROTOCOL_VERSION);
    infinityBytes << infinity;
    CDataStream generatorBytes(SER_NETWORK, PROTOCOL_VERSION);
    generatorBytes << generator;
    const std::vector<unsigned char> infinityEncoding(infinityBytes.begin(), infinityBytes.end());
    const std::vector<unsigned char> generatorEncoding(generatorBytes.begin(), generatorBytes.end());
    BOOST_REQUIRE_EQUAL(infinityEncoding.size(), 34u);
    BOOST_REQUIRE_EQUAL(generatorEncoding.size(), 34u);

    int replaced = 0;
    for (std::size_t i = 0; i + infinityEncoding.size() <= raw.size(); ) {
        if (std::equal(infinityEncoding.begin(), infinityEncoding.end(), raw.begin() + i)) {
            std::copy(generatorEncoding.begin(), generatorEncoding.end(), raw.begin() + i);
            ++replaced;
            i += infinityEncoding.size();
        } else {
            ++i;
        }
    }
    BOOST_REQUIRE(replaced > 0);

    const auto makeTx = [](const std::vector<unsigned char>& payload) {
        CMutableTransaction tx;
        tx.nVersion = 3;
        tx.nType = TRANSACTION_SPARK_V2;
        tx.vin.resize(1);
        tx.vin[0].scriptSig << OP_SPATSSPEND;
        tx.vExtraPayload = payload;
        return tx;
    };

    BOOST_CHECK_NO_THROW(spark::ParseSpatsSpend(makeTx(raw)));

    const auto generatorAt = std::search(
        raw.begin(), raw.end(), generatorEncoding.begin(), generatorEncoding.end());
    BOOST_REQUIRE(generatorAt != raw.end());
    std::vector<unsigned char> mutated = raw;
    mutated[static_cast<std::size_t>(generatorAt - raw.begin()) + 33] = 2;
    bool rejected = false;
    try {
        spark::ParseSpatsSpend(makeTx(mutated));
    } catch (const std::invalid_argument& error) {
        rejected = std::string(error.what()).find("Non-canonical Spats spend payload") != std::string::npos;
    }
    BOOST_CHECK(rejected);
}

BOOST_AUTO_TEST_CASE(spats_mint_and_burn_are_pruned_from_utxo_set)
{
    CScript mint;
    mint << OP_SPATSMINT;
    BOOST_CHECK(mint.IsSpatsMint());
    BOOST_CHECK(mint.IsUnspendable());

    CScript burn;
    burn << OP_SPATSBURN;
    CDataStream payload(SER_NETWORK, PROTOCOL_VERSION);
    payload << std::make_pair(Scalar(uint64_t(2)), Scalar(uint64_t(0)));
    payload << CAmount(COIN);
    burn.insert(burn.end(), payload.begin(), payload.end());
    BOOST_CHECK(burn.IsSpatsBurn());
    BOOST_CHECK(burn.IsUnspendable());

    std::pair<Scalar, Scalar> assetId;
    CAmount amount = 0;
    BOOST_REQUIRE(spark::ParseSpatsBurn(burn, assetId, amount));
    BOOST_CHECK_EQUAL(amount, COIN);
    BOOST_CHECK(assetId.first == Scalar(uint64_t(2)));
    BOOST_CHECK(assetId.second.isZero());

    CScript leftover = burn;
    leftover << OP_TRUE;
    BOOST_CHECK(!spark::ParseSpatsBurn(leftover, assetId, amount));

    CScript noAmount;
    noAmount << OP_SPATSBURN;
    CDataStream idOnly(SER_NETWORK, PROTOCOL_VERSION);
    idOnly << std::make_pair(Scalar(uint64_t(2)), Scalar(uint64_t(0)));
    noAmount.insert(noAmount.end(), idOnly.begin(), idOnly.end());
    BOOST_CHECK(!spark::ParseSpatsBurn(noAmount, assetId, amount));

    CCoinsView viewDummy;
    CCoinsViewCache view(&viewDummy);
    const int belowActivation = 1;
    const int atActivation = Params().GetConsensus().nSpatsStartBlock;
    const COutPoint earlyMint(uint256S("a1"), 0);
    const COutPoint earlyBurn(uint256S("b1"), 1);
    view.AddCoin(earlyMint, Coin(CTxOut(0, mint), belowActivation, false), false);
    view.AddCoin(earlyBurn, Coin(CTxOut(0, burn), belowActivation, false), false);
    BOOST_CHECK(!view.AccessCoin(earlyMint).IsSpent());
    BOOST_CHECK(!view.AccessCoin(earlyBurn).IsSpent());
    const COutPoint mintOut(uint256S("aa"), 0);
    const COutPoint burnOut(uint256S("bb"), 1);
    view.AddCoin(mintOut, Coin(CTxOut(0, mint), atActivation, false), false);
    view.AddCoin(burnOut, Coin(CTxOut(0, burn), atActivation, false), false);
    BOOST_CHECK(view.AccessCoin(mintOut).IsSpent());
    BOOST_CHECK(view.AccessCoin(burnOut).IsSpent());
    // The sentinel itself is not a block height. The mempool view decides
    // whether the next block prunes the output, and HaveCoin matches GetCoin.
    BOOST_CHECK(!IsOutputPruned(mint, MEMPOOL_HEIGHT));
    BOOST_CHECK(IsOutputPruned(mint, static_cast<uint32_t>(atActivation)));
    CMutableTransaction parent;
    parent.vin.resize(1);
    parent.vin[0].scriptSig = CScript() << OP_1;
    parent.vout.emplace_back(0, mint);
    CTxMemPool pool(CFeeRate(0));
    TestMemPoolEntryHelper entry;
    pool.addUnchecked(parent.GetHash(), entry.FromTx(parent));
    const COutPoint parentOut(parent.GetHash(), 0);
    CCoinsViewMemPool visible(&viewDummy, pool, false);
    CCoinsViewMemPool hidden(&viewDummy, pool, true);
    Coin mempoolCoin;
    BOOST_CHECK(visible.HaveCoin(parentOut));
    BOOST_CHECK(visible.GetCoin(parentOut, mempoolCoin));
    BOOST_CHECK(!hidden.HaveCoin(parentOut));
    BOOST_CHECK(!hidden.GetCoin(parentOut, mempoolCoin));

    txnouttype whichType;
    BOOST_CHECK(IsStandard(burn, whichType));
    BOOST_CHECK_EQUAL(whichType, TX_SPATSBURN);
    BOOST_CHECK(!IsStandard(leftover, whichType));
    BOOST_CHECK(!IsStandard(noAmount, whichType));
    CScript shortBurn;
    shortBurn << OP_SPATSBURN;
    BOOST_CHECK(!IsStandard(shortBurn, whichType));
}

BOOST_AUTO_TEST_CASE(asset_type_from_scalar_fails_closed)
{
    BOOST_CHECK_EQUAL(*spark::GetSpatsScalarAsUint64(Scalar(uint64_t(0))), 0u);
    BOOST_CHECK_EQUAL(*spark::GetSpatsScalarAsUint64(Scalar(uint64_t(10))), 10u);
    BOOST_CHECK_EQUAL(
        *spark::GetSpatsScalarAsUint64(Scalar(std::numeric_limits<std::uint64_t>::max())),
        std::numeric_limits<std::uint64_t>::max());

    unsigned char oversized[32] = {};
    oversized[0] = 1;
    BOOST_CHECK(!spark::GetSpatsScalarAsUint64(Scalar(oversized)));

    CSparkMintMeta meta;
    meta.a = Scalar(uint64_t(7));
    meta.iota = Scalar(uint64_t(0));
    BOOST_REQUIRE(meta.GetAssetType());
    BOOST_CHECK_EQUAL(*meta.GetAssetType(), 7u);
    BOOST_REQUIRE(meta.GetIdentifier());
    BOOST_CHECK_EQUAL(*meta.GetIdentifier(), 0u);

    meta.a = Scalar(oversized);
    BOOST_CHECK(!meta.GetAssetType());
}

BOOST_AUTO_TEST_CASE(mint_list_uses_asset_id_stored_on_the_coin)
{
    const Scalar firo(uint64_t(0));
    const Scalar asset(uint64_t(1));

    CSparkMintMeta plain;
    plain.type = spark::COIN_TYPE_MINT_V2;
    plain.a = firo;
    plain.iota = firo;
    plain.coin.a = firo;
    plain.coin.iota = firo;
    BOOST_CHECK(plain.MatchesMintList(firo, firo));
    BOOST_CHECK(!plain.MatchesMintList(asset, firo));

    CSparkMintMeta tagged = plain;
    tagged.a = asset;
    BOOST_CHECK(!tagged.MatchesMintList(firo, firo));
    BOOST_CHECK(tagged.MatchesMintList(asset, firo));

    CSparkMintMeta onCoin = plain;
    onCoin.coin.a = asset;
    onCoin.nHeight = 2;
    onCoin.v = 5;
    BOOST_CHECK(onCoin.IsSpats());
    BOOST_CHECK(!onCoin.MatchesMintList(firo, firo));
    BOOST_CHECK(onCoin.MatchesMintList(asset, firo));
    BOOST_CHECK(onCoin.MatchesAvailableCoins(asset, firo));
    BOOST_CHECK(!onCoin.MatchesAvailableCoins(firo, firo));

    CSparkMintMeta unconfirmed = onCoin;
    unconfirmed.nHeight = 0;
    BOOST_CHECK(!unconfirmed.MatchesAvailableCoins(asset, firo));

    CSparkMintMeta zeroValue = onCoin;
    zeroValue.v = 0;
    BOOST_CHECK(!zeroValue.MatchesAvailableCoins(asset, firo));

    tagged.nHeight = 2;
    tagged.v = 5;
    BOOST_CHECK(tagged.MatchesAvailableCoins(asset, firo));
    BOOST_CHECK(plain.EffectiveAssetType() == firo);
    BOOST_CHECK(plain.EffectiveIdentifier() == firo);
    BOOST_CHECK(tagged.EffectiveAssetType() == asset);
    BOOST_CHECK(tagged.EffectiveIdentifier() == firo);
    BOOST_CHECK(onCoin.EffectiveAssetType() == asset);
    BOOST_CHECK(onCoin.EffectiveIdentifier() == firo);

    const Scalar nft(uint64_t(7));
    CSparkMintMeta onCoinNft = onCoin;
    onCoinNft.coin.iota = nft;
    BOOST_CHECK(onCoinNft.MatchesMintList(asset, nft));
    BOOST_CHECK(!onCoinNft.MatchesMintList(asset, firo));
    BOOST_CHECK(onCoinNft.EffectiveAssetType() == asset);
    BOOST_CHECK(onCoinNft.EffectiveIdentifier() == nft);
}

BOOST_AUTO_TEST_CASE(parse_asset_amount_accepts_consensus_maximum)
{
    CAmount amount = -1;
    BOOST_CHECK(spark::ParseAssetAmount("90000000000", 8, amount));
    BOOST_CHECK_EQUAL(amount, spark::MAX_ASSET_MONEY);
    BOOST_CHECK(spark::ParseAssetAmount("90000000000.00000000", 8, amount));
    BOOST_CHECK_EQUAL(amount, spark::MAX_ASSET_MONEY);
    BOOST_CHECK(spark::ParseAssetAmount("9000000000000000000", 0, amount));
    BOOST_CHECK_EQUAL(amount, spark::MAX_ASSET_MONEY);
    BOOST_CHECK(spark::ParseAssetAmount("10000000000.00000000", 8, amount));
    BOOST_CHECK_EQUAL(amount, 10000000000LL * COIN);

    BOOST_CHECK(spark::ParseAssetAmount("1.50", 2, amount));
    BOOST_CHECK_EQUAL(amount, 150);
    BOOST_CHECK(spark::ParseAssetAmount("0.10", 2, amount));
    BOOST_CHECK_EQUAL(amount, 10);
    BOOST_CHECK(spark::ParseAssetAmount("1.1000", 2, amount));
    BOOST_CHECK_EQUAL(amount, 110);
    BOOST_CHECK(spark::ParseAssetAmount("0", 8, amount));
    BOOST_CHECK_EQUAL(amount, 0);
    BOOST_CHECK(spark::ParseAssetAmount("1E-8", 8, amount));
    BOOST_CHECK_EQUAL(amount, 1);
    BOOST_CHECK(spark::ParseAssetAmount("1e2", 0, amount));
    BOOST_CHECK_EQUAL(amount, 100);
    BOOST_CHECK(spark::ParseAssetAmount("1.5e1", 2, amount));
    BOOST_CHECK_EQUAL(amount, 1500);

    BOOST_CHECK(spark::ParseAssetAmount("1844674407370955161", 0, amount));
    BOOST_CHECK_EQUAL(amount, 1844674407370955161LL);
    BOOST_CHECK(!spark::ParseAssetAmount("18446744073709551616", 0, amount));
    BOOST_CHECK(!spark::ParseAssetAmount("18446744073709551617", 0, amount));
    BOOST_CHECK(!spark::ParseAssetAmount("18446744073709551617", 8, amount));
    BOOST_CHECK(!spark::ParseAssetAmount("18446744073709551619", 0, amount));
    BOOST_CHECK(!spark::ParseAssetAmount("90000000000.00000001", 8, amount));
    BOOST_CHECK(!spark::ParseAssetAmount("9000000000000000001", 0, amount));
    BOOST_CHECK(!spark::ParseAssetAmount("1.555", 2, amount));
    BOOST_CHECK(!spark::ParseAssetAmount("1.555e0", 2, amount));
    BOOST_CHECK(!spark::ParseAssetAmount("12.5", 0, amount));
    BOOST_CHECK(!spark::ParseAssetAmount("0.000000001", 8, amount));
    BOOST_CHECK(!spark::ParseAssetAmount("", 8, amount));
    BOOST_CHECK(!spark::ParseAssetAmount("-1", 0, amount));
    BOOST_CHECK(!spark::ParseAssetAmount("01", 0, amount));
    amount = 7;
    BOOST_CHECK(!spark::ParseAssetAmount("1.", 0, amount));
    BOOST_CHECK_EQUAL(amount, 7);
}

BOOST_AUTO_TEST_SUITE_END()
