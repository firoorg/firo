// Copyright (c) 2018-2019 The Dash Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "quorums_dkgsessionmgr.h"
#include "quorums_blockprocessor.h"
#include "quorums_debug.h"
#include "quorums_init.h"
#include "quorums_utils.h"

#include "chainparams.h"
#include "net_processing.h"
#include "validation.h"

namespace llmq
{

CDKGSessionManager* quorumDKGSessionManager;

static const std::string DB_VVEC = "qdkg_V";
static const std::string DB_SKCONTRIB = "qdkg_S";

CDKGSessionManager::CDKGSessionManager(CDBWrapper& _llmqDb, CBLSWorker& _blsWorker) :
    llmqDb(_llmqDb),
    blsWorker(_blsWorker)
{
}

CDKGSessionManager::~CDKGSessionManager()
{
}

void CDKGSessionManager::StartMessageHandlerPool()
{
    for (const auto& qt : Params().GetConsensus().llmqs) {
        dkgSessionHandlers.emplace(std::piecewise_construct,
                std::forward_as_tuple(qt.first),
                std::forward_as_tuple(qt.second, messageHandlerPool, blsWorker, *this));
    }

    messageHandlerPool.resize(2);
    RenameThreadPool(messageHandlerPool, "firo-q-msg");
}

void CDKGSessionManager::StopMessageHandlerPool()
{
    messageHandlerPool.stop(true);
}

void CDKGSessionManager::UpdatedBlockTip(const CBlockIndex* pindexNew, bool fInitialDownload)
{
    FIRO_UNUSED const auto& consensus = Params().GetConsensus();

    CleanupCache();

    if (fInitialDownload)
        return;
    if (!deterministicMNManager->IsDIP3Enforced(pindexNew->nHeight))
        return;

    for (auto& qt : dkgSessionHandlers) {
        qt.second.UpdatedBlockTip(pindexNew);
    }
}

// Check the wire lengths before deserialization can allocate vectors. Leave BLS parsing to the worker.
static bool CheckDKGMessage(CDataStream& msg, int type, const Consensus::LLMQParams& params, uint256& quorumHash)
{
    const size_t size = msg.size();
    const size_t members = params.size;
    try {
        msg.ignore(1); // llmqType
        msg >> quorumHash;
        msg.ignore(32); // proTxHash
        if (type == MSG_QUORUM_CONTRIB) {
            if (ReadCompactSize(msg) != size_t(params.threshold)) return false;
            msg.ignore((params.threshold + 1) * BLS_CURVE_PUBKEY_SIZE + 32); // vector, ephemeral key, IV seed
            const auto count = ReadCompactSize(msg);
            if (count < size_t(params.minSize) || count > members) return false;
            for (size_t i = 0; i < count; ++i) {
                if (ReadCompactSize(msg) != BLS_CURVE_SECKEY_SIZE) return false;
                msg.ignore(BLS_CURVE_SECKEY_SIZE);
            }
        } else if (type == MSG_QUORUM_JUSTIFICATION) {
            const auto count = ReadCompactSize(msg);
            if (count > members) return false;
            msg.ignore(count * (sizeof(uint32_t) + BLS_CURVE_SECKEY_SIZE));
        } else {
            if (ReadCompactSize(msg) != members) return false;
            msg.ignore((members + 7) / 8);
            if (type == MSG_QUORUM_COMPLAINT) {
                if (ReadCompactSize(msg) != members) return false;
                msg.ignore((members + 7) / 8);
            } else {
                msg.ignore(BLS_CURVE_PUBKEY_SIZE + 32 + BLS_CURVE_SIG_SIZE);
            }
        }
        return msg.size() == BLS_CURVE_SIG_SIZE && msg.Rewind(size - msg.size());
    } catch (const std::ios_base::failure&) {
        return false;
    }
}

void CDKGSessionManager::ProcessMessage(CNode* pfrom, const std::string& strCommand, CDataStream& vRecv, CConnman& connman)
{
    int type;
    if (strCommand == NetMsgType::QCONTRIB) type = MSG_QUORUM_CONTRIB;
    else if (strCommand == NetMsgType::QCOMPLAINT) type = MSG_QUORUM_COMPLAINT;
    else if (strCommand == NetMsgType::QJUSTIFICATION) type = MSG_QUORUM_JUSTIFICATION;
    else if (strCommand == NetMsgType::QPCOMMITMENT) type = MSG_QUORUM_PREMATURE_COMMITMENT;
    else if (strCommand == NetMsgType::QWATCH) type = 0;
    else return;

    if (!fMasternodeMode && !GetBoolArg("-watchquorums", DEFAULT_WATCH_QUORUMS)) return;
    const auto identity = pfrom->GetVerifiedProRegTxHash();
    if (identity.IsNull() || pfrom->fDisconnect) return;
    if (strCommand == NetMsgType::QWATCH) {
        pfrom->qwatch = true;
        return;
    }
    if (IsInitialBlockDownload() || !deterministicMNManager->IsDIP3Enforced()) return;

    auto it = vRecv.empty() ? dkgSessionHandlers.end() :
              dkgSessionHandlers.find(static_cast<Consensus::LLMQType>(*vRecv.begin()));
    uint256 quorumHash;
    if (it == dkgSessionHandlers.end() || !CheckDKGMessage(vRecv, type, it->second.params, quorumHash)) {
        LOCK(cs_main);
        Misbehaving(pfrom->id, 100);
        return;
    }

    auto& handler = it->second;
    const CInv inv(type, ::Hash(vRecv.begin(), vRecv.end()));
    LOCK(cs_main);
    if (IsBanned(pfrom->id) || pfrom->fDisconnect) return;
    if (!pfrom->requestedDKG.count(inv)) {
        Misbehaving(pfrom->id, 10);
        return;
    }
    pfrom->requestedDKG.erase(inv);
    connman.RemoveAskFor(inv.hash);

    const auto [phase, currentHash] = handler.GetPhaseAndQuorumHash();
    if (currentHash != quorumHash) return;
    CDKGPendingMessages* queue = nullptr;
    if (type == MSG_QUORUM_CONTRIB && phase >= QuorumPhase_Initialized && phase <= QuorumPhase_Contribute)
        queue = &handler.pendingContributions;
    if (type == MSG_QUORUM_COMPLAINT && phase >= QuorumPhase_Contribute && phase <= QuorumPhase_Complain)
        queue = &handler.pendingComplaints;
    if (type == MSG_QUORUM_JUSTIFICATION && phase >= QuorumPhase_Complain && phase <= QuorumPhase_Justify)
        queue = &handler.pendingJustifications;
    if (type == MSG_QUORUM_PREMATURE_COMMITMENT && phase >= QuorumPhase_Justify && phase <= QuorumPhase_Commit)
        queue = &handler.pendingPrematureCommitments;
    if (queue) queue->PushPendingMessage(pfrom->id, identity, inv.hash, vRecv);
}

void CDKGSessionManager::RemovePeer(NodeId id)
{
    for (auto& [type, handler] : dkgSessionHandlers) {
        handler.pendingContributions.RemovePeer(id);
        handler.pendingComplaints.RemovePeer(id);
        handler.pendingJustifications.RemovePeer(id);
        handler.pendingPrematureCommitments.RemovePeer(id);
    }
}

bool CDKGSessionManager::AlreadyHave(const CInv& inv) const
{
    for (const auto& p : dkgSessionHandlers) {
        auto& dkgType = p.second;
        if (dkgType.pendingContributions.HasSeen(inv.hash)
            || dkgType.pendingComplaints.HasSeen(inv.hash)
            || dkgType.pendingJustifications.HasSeen(inv.hash)
            || dkgType.pendingPrematureCommitments.HasSeen(inv.hash)) {
            return true;
        }
    }
    return false;
}

bool CDKGSessionManager::GetContribution(const uint256& hash, CDKGContribution& ret) const
{
    for (const auto& p : dkgSessionHandlers) {
        auto& dkgType = p.second;
        LOCK2(dkgType.cs, dkgType.curSession->invCs);
        if (dkgType.phase < QuorumPhase_Initialized || dkgType.phase > QuorumPhase_Contribute) {
            continue;
        }
        auto it = dkgType.curSession->contributions.find(hash);
        if (it != dkgType.curSession->contributions.end()) {
            ret = it->second;
            return true;
        }
    }
    return false;
}

bool CDKGSessionManager::GetComplaint(const uint256& hash, CDKGComplaint& ret) const
{
    for (const auto& p : dkgSessionHandlers) {
        auto& dkgType = p.second;
        LOCK2(dkgType.cs, dkgType.curSession->invCs);
        if (dkgType.phase < QuorumPhase_Contribute || dkgType.phase > QuorumPhase_Complain) {
            continue;
        }
        auto it = dkgType.curSession->complaints.find(hash);
        if (it != dkgType.curSession->complaints.end()) {
            ret = it->second;
            return true;
        }
    }
    return false;
}

bool CDKGSessionManager::GetJustification(const uint256& hash, CDKGJustification& ret) const
{
    for (const auto& p : dkgSessionHandlers) {
        auto& dkgType = p.second;
        LOCK2(dkgType.cs, dkgType.curSession->invCs);
        if (dkgType.phase < QuorumPhase_Complain || dkgType.phase > QuorumPhase_Justify) {
            continue;
        }
        auto it = dkgType.curSession->justifications.find(hash);
        if (it != dkgType.curSession->justifications.end()) {
            ret = it->second;
            return true;
        }
    }
    return false;
}

bool CDKGSessionManager::GetPrematureCommitment(const uint256& hash, CDKGPrematureCommitment& ret) const
{
    for (const auto& p : dkgSessionHandlers) {
        auto& dkgType = p.second;
        LOCK2(dkgType.cs, dkgType.curSession->invCs);
        if (dkgType.phase < QuorumPhase_Justify || dkgType.phase > QuorumPhase_Commit) {
            continue;
        }
        auto it = dkgType.curSession->prematureCommitments.find(hash);
        if (it != dkgType.curSession->prematureCommitments.end() && dkgType.curSession->validCommitments.count(hash)) {
            ret = it->second;
            return true;
        }
    }
    return false;
}

void CDKGSessionManager::WriteVerifiedVvecContribution(Consensus::LLMQType llmqType, const CBlockIndex* pindexQuorum, const uint256& proTxHash, const BLSVerificationVectorPtr& vvec)
{
    llmqDb.Write(std::make_tuple(DB_VVEC, (uint8_t) llmqType, pindexQuorum->GetBlockHash(), proTxHash), *vvec);
}

void CDKGSessionManager::WriteVerifiedSkContribution(Consensus::LLMQType llmqType, const CBlockIndex* pindexQuorum, const uint256& proTxHash, const CBLSSecretKey& skContribution)
{
    llmqDb.Write(std::make_tuple(DB_SKCONTRIB, (uint8_t) llmqType, pindexQuorum->GetBlockHash(), proTxHash), skContribution);
}

bool CDKGSessionManager::GetVerifiedContributions(Consensus::LLMQType llmqType, const CBlockIndex* pindexQuorum, const std::vector<bool>& validMembers, std::vector<uint16_t>& memberIndexesRet, std::vector<BLSVerificationVectorPtr>& vvecsRet, BLSSecretKeyVector& skContributionsRet)
{
    auto members = CLLMQUtils::GetAllQuorumMembers(llmqType, pindexQuorum);

    memberIndexesRet.clear();
    vvecsRet.clear();
    skContributionsRet.clear();
    memberIndexesRet.reserve(members.size());
    vvecsRet.reserve(members.size());
    skContributionsRet.reserve(members.size());
    for (size_t i = 0; i < members.size(); i++) {
        if (validMembers[i]) {
            BLSVerificationVectorPtr vvec;
            CBLSSecretKey skContribution;
            if (!GetVerifiedContribution(llmqType, pindexQuorum, members[i]->proTxHash, vvec, skContribution)) {
                return false;
            }

            memberIndexesRet.emplace_back(i);
            vvecsRet.emplace_back(vvec);
            skContributionsRet.emplace_back(skContribution);
        }
    }
    return true;
}

bool CDKGSessionManager::GetVerifiedContribution(Consensus::LLMQType llmqType, const CBlockIndex* pindexQuorum, const uint256& proTxHash, BLSVerificationVectorPtr& vvecRet, CBLSSecretKey& skContributionRet)
{
    LOCK(contributionsCacheCs);
    ContributionsCacheKey cacheKey = {llmqType, pindexQuorum->GetBlockHash(), proTxHash};
    auto it = contributionsCache.find(cacheKey);
    if (it != contributionsCache.end()) {
        vvecRet = it->second.vvec;
        skContributionRet = it->second.skContribution;
        return true;
    }

    BLSVerificationVector vvec;
    BLSVerificationVectorPtr vvecPtr;
    CBLSSecretKey skContribution;
    if (llmqDb.Read(std::make_tuple(DB_VVEC, (uint8_t) llmqType, pindexQuorum->GetBlockHash(), proTxHash), vvec)) {
        vvecPtr = std::make_shared<BLSVerificationVector>(std::move(vvec));
    }
    llmqDb.Read(std::make_tuple(DB_SKCONTRIB, (uint8_t) llmqType, pindexQuorum->GetBlockHash(), proTxHash), skContribution);

    it = contributionsCache.emplace(cacheKey, ContributionsCacheEntry{GetTimeMillis(), vvecPtr, skContribution}).first;

    vvecRet = it->second.vvec;
    skContributionRet = it->second.skContribution;

    return true;
}

void CDKGSessionManager::CleanupCache()
{
    LOCK(contributionsCacheCs);
    auto curTime = GetTimeMillis();
    for (auto it = contributionsCache.begin(); it != contributionsCache.end(); ) {
        if (curTime - it->second.entryTime > MAX_CONTRIBUTION_CACHE_TIME) {
            it = contributionsCache.erase(it);
        } else {
            ++it;
        }
    }
}

}
