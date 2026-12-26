// Copyright (c) 2026 The Firo Core Developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "chain.h"
#include "chainparams.h"
#include "clientversion.h"
#include "streams.h"

#include "test/test_bitcoin.h"

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(blockindex_tests, TestingSetup)

namespace {

CBlockHeader MakeHeader(uint32_t nTime)
{
    CBlockHeader header;
    header.nVersion = 0x20001000;
    header.hashPrevBlock = uint256S("01");
    header.hashMerkleRoot = uint256S("02");
    header.nTime = nTime;
    header.nBits = 0x1b0ffff0;
    return header;
}

// Neither the block index nor its disk format may lose anything of what the hash of the header consists of
CBlockIndex CheckHeader(const CBlockHeader& header)
{
    CBlockIndex index(header);
    CBlockIndex indexPrev;
    indexPrev.phashBlock = &header.hashPrevBlock;
    index.pprev = &indexPrev;
    index.nHeight = header.nHeight;
    BOOST_CHECK(index.GetBlockHeader().GetHash() == header.GetHash());

    const CBlockIndex copy(index);
    BOOST_CHECK(copy.GetBlockHeader().GetHash() == header.GetHash());

    CDataStream stream(SER_DISK, CLIENT_VERSION);
    stream << CDiskBlockIndex(&index);
    CDiskBlockIndex diskIndex;
    stream >> diskIndex;
    BOOST_CHECK(stream.empty());
    BOOST_CHECK(diskIndex.GetBlockHash() == header.GetHash());

    index.pprev = nullptr;
    return index;
}

} // namespace

// Every block of the chain has an entry which is kept in memory, so its size matters
BOOST_AUTO_TEST_CASE(size_of_entry)
{
    if (sizeof(void*) == 8)
        BOOST_CHECK_LE(sizeof(CBlockIndex), 192U);
}

BOOST_AUTO_TEST_CASE(header_fields)
{
    const Consensus::Params& params = Params().GetConsensus();

    CBlockHeader header = MakeHeader(params.nMTPSwitchTime - 1);
    BOOST_REQUIRE(!header.IsMTP() && !header.IsProgPow());
    header.nNonce = 0x12345678;
    const CBlockIndex index = CheckHeader(header);
    BOOST_CHECK_EQUAL(index.nNonce, header.nNonce);
    BOOST_CHECK(!index.hasPrivacyData());

    CBlockHeader mtpHeader = MakeHeader(params.nMTPSwitchTime);
    BOOST_REQUIRE(mtpHeader.IsMTP() && !mtpHeader.IsProgPow());
    mtpHeader.nNonce = 0x12345678;
    mtpHeader.nVersionMTP = 0x1000;
    mtpHeader.mtpHashValue = uint256S("03");
    const CBlockIndex mtpIndex = CheckHeader(mtpHeader);
    BOOST_CHECK_EQUAL(mtpIndex.nVersionMTP, 0x1000);
    BOOST_CHECK(mtpIndex.mtpHashValue == mtpHeader.mtpHashValue);
    // the reserved fields don't take memory as long as they are not used
    BOOST_CHECK(!mtpIndex.hasPrivacyData());

    for (int i = 0; i < 2; ++i) {
        CBlockHeader reservedHeader = mtpHeader;
        reservedHeader.reserved[i] = uint256S("04");
        BOOST_REQUIRE(reservedHeader.GetHash() != mtpHeader.GetHash());
        CBlockIndex reservedIndex = CheckHeader(reservedHeader);
        BOOST_CHECK(reservedIndex.GetMTPReserved()[i] == reservedHeader.reserved[i]);
        BOOST_CHECK(reservedIndex.GetMTPReserved()[1 - i].IsNull());

        // they must not get lost with the data which is stored next to them
        reservedIndex.SetActiveDisablingSporks({{"feature", {100, 0}}});
        reservedIndex.SetActiveDisablingSporks({});
        BOOST_CHECK(reservedIndex.GetBlockHeader().reserved[i] == reservedHeader.reserved[i]);
    }

    CBlockHeader progPowHeader = MakeHeader(params.nPPSwitchTime);
    BOOST_REQUIRE(progPowHeader.IsProgPow());
    progPowHeader.nHeight = 123;
    progPowHeader.nNonce64 = 0x123456789abcdef0;
    progPowHeader.mix_hash = uint256S("05");
    const CBlockIndex progPowIndex = CheckHeader(progPowHeader);
    BOOST_CHECK_EQUAL(progPowIndex.nNonce64, progPowHeader.nNonce64);
    BOOST_CHECK(progPowIndex.mix_hash == progPowHeader.mix_hash);
    BOOST_CHECK(!progPowIndex.hasPrivacyData());
}

BOOST_AUTO_TEST_SUITE_END()
