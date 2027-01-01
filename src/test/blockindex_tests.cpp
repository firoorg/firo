// Copyright (c) 2026 The Firo Core Developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "chain.h"
#include "chainparams.h"
#include "clientversion.h"
#include "consensus/validation.h"
#include "evo/deterministicmns.h"
#include "streams.h"
#include "validation.h"

#include "test/test_bitcoin.h"

#include <boost/test/unit_test.hpp>

#include <map>
#include <set>
#include <vector>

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

// Compares GetBlockChildren() with the parents of all known blocks
void CheckBlockChildren()
{
    LOCK(cs_main);

    std::map<const CBlockIndex*, std::multiset<const CBlockIndex*>> expected;
    for (const auto& entry : mapBlockIndex) {
        if (entry.second->pprev)
            expected[entry.second->pprev].insert(entry.second);
    }

    for (const auto& entry : mapBlockIndex) {
        const std::vector<CBlockIndex*> children = GetBlockChildren(entry.second);
        const std::multiset<const CBlockIndex*> actual(children.begin(), children.end());
        BOOST_CHECK(actual == expected[entry.second]);
    }
}

std::size_t CountBlockChildren(const CBlockIndex* index)
{
    LOCK(cs_main);
    return GetBlockChildren(index).size();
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

BOOST_FIXTURE_TEST_CASE(block_children, TestChain100Setup)
{
    const CScript script = CScript() << OP_TRUE;
    CValidationState state;

    CheckBlockChildren();

    // Disconnect three blocks
    CBlockIndex* oldTip = chainActive.Tip();
    CBlockIndex* fork = chainActive[chainActive.Height() - 3];
    {
        LOCK(cs_main);
        BOOST_REQUIRE(InvalidateBlock(state, Params(), chainActive.Next(fork)));
    }
    BOOST_REQUIRE_EQUAL(chainActive.Tip(), fork);
    CheckBlockChildren();

    // Another branch, which has a different coinbase
    CreateAndProcessBlock({}, script);
    CreateAndProcessBlock({}, script);
    CBlockIndex* newTip = chainActive.Tip();
    BOOST_REQUIRE_EQUAL(newTip->nHeight, fork->nHeight + 2);
    CheckBlockChildren();
    BOOST_CHECK_EQUAL(CountBlockChildren(fork), 2U);

    // The original one still has more work
    {
        LOCK(cs_main);
        ResetBlockFailureFlags(oldTip);
    }
    BOOST_REQUIRE(ActivateBestChain(state, Params()));
    BOOST_REQUIRE_EQUAL(chainActive.Tip(), oldTip);
    CheckBlockChildren();
    BOOST_CHECK_EQUAL(CountBlockChildren(fork), 2U);
    BOOST_CHECK_EQUAL(CountBlockChildren(oldTip), 0U);

    // All of it is the same after a restart
    const uint256 oldTipHash = oldTip->GetBlockHash();
    const uint256 forkHash = fork->GetBlockHash();
    FlushStateToDisk();
    UnloadBlockIndex();
    BOOST_REQUIRE(LoadBlockIndex(Params()));
    deterministicMNManager->UpdatedBlockTip(chainActive.Tip());
    BOOST_REQUIRE(chainActive.Tip()->GetBlockHash() == oldTipHash);
    CheckBlockChildren();
    BOOST_CHECK_EQUAL(CountBlockChildren(mapBlockIndex.at(forkHash)), 2U);
}

BOOST_AUTO_TEST_SUITE_END()
