// Copyright (c) 2026 The Firo developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "chainparams.h"
#include "evo/evodb.h"
#include "llmq/quorums_debug.h"
#include "llmq/quorums_dkgsessionmgr.h"
#include "net.h"
#include "test/test_bitcoin.h"

#include <array>

#include <boost/test/unit_test.hpp>

namespace llmq
{

template<typename Message>
std::set<NodeId> BatchVerifyMessageSigs(CDKGSession& session,
    const std::vector<std::pair<NodeId, std::shared_ptr<Message>>>& messages);

namespace {
std::vector<CDeterministicMNCPtr> MakeTestMembers(std::vector<CBLSSecretKey>& keys)
{
    keys.resize(3);
    std::vector<CDeterministicMNCPtr> members;
    for (size_t i = 0; i < keys.size(); ++i) {
        keys[i].MakeNewKey();
        auto state = std::make_shared<CDeterministicMNState>();
        state->pubKeyOperator.Set(keys[i].GetPublicKey());
        auto member = std::make_shared<CDeterministicMN>();
        member->proTxHash = uint256S(strprintf("%064x", i + 1));
        member->pdmnState = state;
        members.emplace_back(member);
    }
    return members;
}
}

struct DKGSessionHandlerTestingSetup : BasicTestingSetup
{
    CBLSWorker blsWorker;
    CDKGSessionManager dkgManager;

    DKGSessionHandlerTestingSetup() :
        BasicTestingSetup(CBaseChainParams::REGTEST),
        dkgManager(evoDb->GetRawDB(), blsWorker)
    {
        quorumDKGDebugManager = new CDKGDebugManager();
        g_connman = std::unique_ptr<CConnman>(new CConnman(0x1337, 0x1337));
    }

    ~DKGSessionHandlerTestingSetup()
    {
        delete quorumDKGDebugManager;
        quorumDKGDebugManager = nullptr;
    }
};

BOOST_FIXTURE_TEST_SUITE(llmq_dkgsessionhandler_tests, DKGSessionHandlerTestingSetup)

BOOST_AUTO_TEST_CASE(mixed_peers_fall_back_to_individual_verification)
{
    const auto& params = Params().GetConsensus().llmqs.at(Consensus::LLMQ_5_60);
    std::vector<CBLSSecretKey> keys;
    auto members = MakeTestMembers(keys);

    const uint256 quorumHash = uint256S("01");
    CBlockIndex quorumBlock;
    quorumBlock.phashBlock = &quorumHash;
    CDKGSession session(params, blsWorker, dkgManager);
    BOOST_REQUIRE(session.Init(&quorumBlock, members, uint256()));

    const std::array<NodeId, 3> nodeIds{101, 202, 101};
    std::vector<std::pair<NodeId, std::shared_ptr<CDKGComplaint>>> messages;
    for (size_t i = 0; i < members.size(); ++i) {
        auto message = std::make_shared<CDKGComplaint>(params);
        message->llmqType = params.type;
        message->quorumHash = quorumHash;
        message->proTxHash = members[i]->proTxHash;
        message->sig = keys[i].Sign(message->GetSignHash());
        messages.emplace_back(nodeIds[i], std::move(message));
    }

    CBLSSecretKey wrongKey;
    wrongKey.MakeNewKey();
    messages[1].second->sig = wrongKey.Sign(messages[1].second->GetSignHash());

    const auto badNodes = BatchVerifyMessageSigs(session, messages);
    BOOST_REQUIRE_EQUAL(badNodes.size(), 1U);
    BOOST_CHECK_EQUAL(*badNodes.begin(), 202);
}

BOOST_AUTO_TEST_CASE(self_complaint_is_rejected_without_penalty)
{
    const auto& params = Params().GetConsensus().llmqs.at(Consensus::LLMQ_5_60);
    std::vector<CBLSSecretKey> keys;
    auto members = MakeTestMembers(keys);

    const uint256 quorumHash = uint256S("01");
    CBlockIndex quorumBlock;
    quorumBlock.phashBlock = &quorumHash;
    CDKGSession session(params, blsWorker, dkgManager);
    BOOST_REQUIRE(session.Init(&quorumBlock, members, uint256()));

    CDKGComplaint complaint(params);
    complaint.llmqType = params.type;
    complaint.quorumHash = quorumHash;
    complaint.proTxHash = members[0]->proTxHash;
    complaint.complainForMembers[0] = true;
    complaint.sig = keys[0].Sign(complaint.GetSignHash());

    bool retBan = true;
    BOOST_CHECK(!session.PreVerifyMessage(uint256S("02"), complaint, retBan));
    BOOST_CHECK(!retBan);
}

BOOST_AUTO_TEST_CASE(justification_without_vector_marks_member_bad)
{
    const auto& params = Params().GetConsensus().llmqs.at(Consensus::LLMQ_5_60);
    std::vector<CBLSSecretKey> keys;
    auto members = MakeTestMembers(keys);

    const uint256 quorumHash = uint256S("01");
    CBlockIndex quorumBlock;
    quorumBlock.phashBlock = &quorumHash;
    CDKGSession session(params, blsWorker, dkgManager);
    BOOST_REQUIRE(session.Init(&quorumBlock, members, uint256()));

    CDKGComplaint complaint(params);
    complaint.llmqType = params.type;
    complaint.quorumHash = quorumHash;
    complaint.proTxHash = members[1]->proTxHash;
    complaint.complainForMembers[0] = true;
    bool retBan = false;
    session.ReceiveMessage(uint256S("02"), complaint, retBan);

    auto* member = session.GetMember(members[0]->proTxHash);
    BOOST_REQUIRE(member != nullptr);
    BOOST_REQUIRE_EQUAL(member->complaintsFromOthers.count(members[1]->proTxHash), 1U);

    CDKGJustification justification;
    justification.llmqType = params.type;
    justification.quorumHash = quorumHash;
    justification.proTxHash = members[0]->proTxHash;
    CBLSSecretKey share;
    share.MakeNewKey();
    justification.contributions.emplace_back(1, share);
    session.ReceiveMessage(uint256S("03"), justification, retBan);

    BOOST_CHECK(member->bad);
    BOOST_CHECK_EQUAL(member->justifications.size(), 1U);
}

BOOST_AUTO_TEST_SUITE_END()

}
