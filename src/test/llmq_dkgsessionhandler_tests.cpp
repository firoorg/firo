// Copyright (c) 2026 The Firo developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "chainparams.h"
#include "evo/evodb.h"
#include "llmq/quorums_dkgsessionmgr.h"
#include "net_processing.h"
#include "test/test_bitcoin.h"
#include "validation.h"

#include <array>
#include <numeric>

#include <boost/test/unit_test.hpp>

namespace llmq
{

template<typename Message>
std::set<NodeId> BatchVerifyMessageSigs(CDKGSession& session,
    const std::vector<std::pair<NodeId, std::shared_ptr<Message>>>& messages);

struct DKGSessionHandlerTestingSetup : BasicTestingSetup
{
    CBLSWorker blsWorker;
    CDKGSessionManager dkgManager;

    DKGSessionHandlerTestingSetup() :
        BasicTestingSetup(CBaseChainParams::REGTEST),
        dkgManager(evoDb->GetRawDB(), blsWorker)
    {}
};

// A masternode whose fake tip is in the contribution phase, connected to an authenticated relay.
struct DKGIntakeTestingSetup : TestingSetup
{
    const Consensus::LLMQParams& params;
    std::vector<uint256> hashes;
    std::vector<CBlockIndex> blocks;
    CBlockIndex* oldTip;
    CNode relay{5000, NODE_NETWORK, 0, INVALID_SOCKET, CAddress(), 0, 0, "", true};

    static void SetTip(CBlockIndex* tip)
    {
        LOCK(cs_main);
        chainActive.SetTip(tip);
        deterministicMNManager->UpdatedBlockTip(tip);
    }

    DKGIntakeTestingSetup() :
        TestingSetup(CBaseChainParams::REGTEST),
        params(Params().GetConsensus().llmqs.at(Consensus::LLMQ_5_60)),
        hashes(params.dkgPhaseBlocks + 1),
        blocks(hashes.size()),
        oldTip(chainActive.Tip())
    {
        // Use a height where all quorum types start a round together.
        const auto& consensus = Params().GetConsensus();
        int interval = 1;
        for (const auto& llmq : consensus.llmqs) interval = std::lcm(interval, llmq.second.dkgInterval);
        const int base = interval * (consensus.DIP0003EnforcementHeight / interval + 1);
        for (size_t i = 0; i < blocks.size(); ++i) {
            hashes[i] = uint256S(strprintf("%x", i + 1));
            blocks[i].phashBlock = &hashes[i];
            blocks[i].nHeight = base + i;
            blocks[i].nTime = GetTime();
            blocks[i].pprev = i ? &blocks[i - 1] : nullptr;
        }
        SetTip(&blocks.back());
        fMasternodeMode = true;
        quorumDKGSessionManager->StartMessageHandlerPool();
        quorumDKGSessionManager->UpdatedBlockTip(&blocks.back(), false);
        GetNodeSignals().InitializeNode(&relay, *connman);
        relay.verifiedProRegTxHash = uint256S("a");
    }

    ~DKGIntakeTestingSetup()
    {
        bool update = false;
        GetNodeSignals().FinalizeNode(relay.GetId(), update);
        quorumDKGSessionManager->StopMessageHandlerPool();
        fMasternodeMode = false;
        SetTip(oldTip);
    }

    template<typename Message>
    CInv Deliver(int type, const char* command, Message message, bool requested = true)
    {
        message.llmqType = params.type;
        message.quorumHash = hashes.front();
        CDataStream msg(SER_NETWORK, PROTOCOL_VERSION, message);
        const CInv inv(type, ::Hash(msg.begin(), msg.end()));
        if (requested) relay.requestedDKG.insert({inv, 0});
        mapAlreadyAskedFor.insert({inv.hash, 0});
        quorumDKGSessionManager->ProcessMessage(&relay, command, msg, *connman);
        return inv;
    }

    CInv DeliverComplaint(int proTxHash)
    {
        CDKGComplaint complaint(params);
        complaint.proTxHash = uint256S(strprintf("%x", proTxHash));
        return Deliver(MSG_QUORUM_COMPLAINT, NetMsgType::QCOMPLAINT, complaint);
    }
};

BOOST_FIXTURE_TEST_SUITE(llmq_dkgsessionhandler_tests, DKGSessionHandlerTestingSetup)

BOOST_AUTO_TEST_CASE(dkg_quota_is_per_identity)
{
    CDKGPendingMessages queue(2);
    int value = 0;
    auto push = [&](NodeId id, const char* identity) {
        CDataStream msg(SER_NETWORK, PROTOCOL_VERSION, ++value);
        const uint256 hash = ::Hash(msg.begin(), msg.end());
        queue.PushPendingMessage(id, uint256S(identity), hash, msg);
        return queue.HasSeen(hash);
    };
    // Four senders fill their quotas. A new connection doesn't renew one.
    for (const char* identity : {"a", "b", "c", "d"}) {
        BOOST_CHECK(push(1, identity));
        BOOST_CHECK(push(1, identity));
        BOOST_CHECK(!push(2, identity));
    }
    // They must not block another sender.
    BOOST_CHECK(push(3, "e"));
}

BOOST_FIXTURE_TEST_CASE(dkg_message_survives_relay_ban, DKGIntakeTestingSetup)
{
    const CInv inv = DeliverComplaint(1);
    BOOST_CHECK(quorumDKGSessionManager->AlreadyHave(inv));
    {
        LOCK(cs_main);
        Misbehaving(relay.GetId(), 100);
    }
    bool update = false;
    GetNodeSignals().FinalizeNode(relay.GetId(), update);
    BOOST_CHECK(quorumDKGSessionManager->AlreadyHave(inv));
    GetNodeSignals().InitializeNode(&relay, *connman); // for the teardown
}

BOOST_FIXTURE_TEST_CASE(dkg_unauthenticated_sender_is_scored, DKGIntakeTestingSetup)
{
    // Both on masternodes and on ordinary nodes.
    relay.verifiedProRegTxHash.SetNull();
    for (const int score : {10, 20}) {
        BOOST_CHECK(!quorumDKGSessionManager->AlreadyHave(DeliverComplaint(score)));
        CNodeStateStats stats;
        BOOST_REQUIRE(GetNodeStateStats(relay.GetId(), stats));
        BOOST_CHECK_EQUAL(stats.nMisbehavior, score);
        fMasternodeMode = false;
    }
}

BOOST_FIXTURE_TEST_CASE(dkg_dropped_message_can_be_requested_elsewhere, DKGIntakeTestingSetup)
{
    // A queued message cancels the requests to other peers. One dropped over the quota must not.
    CInv inv;
    for (int i = 0; i < params.size * 2; ++i) inv = DeliverComplaint(i);
    BOOST_CHECK(quorumDKGSessionManager->AlreadyHave(inv));
    BOOST_CHECK(!mapAlreadyAskedFor.count(inv.hash));
    inv = DeliverComplaint(params.size * 2);
    BOOST_CHECK(!quorumDKGSessionManager->AlreadyHave(inv));
    BOOST_CHECK(mapAlreadyAskedFor.count(inv.hash));
}

BOOST_FIXTURE_TEST_CASE(dkg_malformed_message_only_bans_unrequested, DKGIntakeTestingSetup)
{
    // One secret share is a byte too long. Older nodes accept and relay this.
    CDKGContribution contribution;
    contribution.vvec = std::make_shared<BLSVerificationVector>(params.threshold);
    contribution.contributions = std::make_shared<CBLSIESMultiRecipientObjects<CBLSSecretKey>>();
    contribution.contributions->blobs.assign(params.size, std::vector<unsigned char>(BLS_CURVE_SECKEY_SIZE));
    contribution.contributions->blobs.back().push_back(0);

    const CInv inv = Deliver(MSG_QUORUM_CONTRIB, NetMsgType::QCONTRIB, contribution);
    BOOST_CHECK(!quorumDKGSessionManager->AlreadyHave(inv));
    CNodeStateStats stats;
    BOOST_REQUIRE(GetNodeStateStats(relay.GetId(), stats));
    BOOST_CHECK_EQUAL(stats.nMisbehavior, 0);

    Deliver(MSG_QUORUM_CONTRIB, NetMsgType::QCONTRIB, contribution, false);
    BOOST_REQUIRE(GetNodeStateStats(relay.GetId(), stats));
    BOOST_CHECK_EQUAL(stats.nMisbehavior, 100);
}

BOOST_AUTO_TEST_CASE(mixed_peers_fall_back_to_individual_verification)
{
    const auto& params = Params().GetConsensus().llmqs.at(Consensus::LLMQ_5_60);
    std::vector<CBLSSecretKey> keys(3);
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

BOOST_AUTO_TEST_SUITE_END()

}
