// Copyright (c) 2019 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef DASH_QUORUMS_INSTANTSEND_H
#define DASH_QUORUMS_INSTANTSEND_H

#include "quorums_signing.h"

#include "coins.h"
#include "unordered_lru_cache.h"
#include "primitives/transaction.h"

#include <unordered_map>
#include <unordered_set>

namespace llmq
{

/**
 * An InstantSend lock. Legacy locks ("islock") carry no version and do not say which quorum signed them, so they can
 * only be verified while that quorum is still selected for signing. Deterministic locks ("isdlock", DIP22) add a
 * version and a cycleHash. Firo's InstantSend quorums do not rotate, so the cycleHash is the hash of the first block
 * of the DKG cycle that created the signing quorum, which is that quorum's quorumHash. This is what Dash does for
 * quorums without rotation. It differs from the text of DIP22, where the cycleHash selects a set of quorums and the
 * request id selects the quorum within that set. The quorum signature covers the quorumHash, so exactly one cycleHash
 * is valid for a given signature.
 *
 * To verify a deterministic lock:
 *   1. The cycleHash must be a block of the active chain at a height that is a multiple of the dkgInterval, and a
 *      quorum of the InstantSend type must have been mined for it.
 *   2. sig must be a valid signature of that quorum for SignHash(llmqType, cycleHash, requestId, txid).
 *   3. The quorum must be allowed to sign the request, see CInstantSendManager::IsQuorumResponsible().
 *
 * A deterministic lock expires nInstantSendLockLifetime blocks after its cycleHash block. Legacy locks expire as if
 * they were created at nInstantSendDeterministicStartHeight. See Consensus::Params::IsInstantSendLockExpired().
 */
class CInstantSendLock
{
public:
    static constexpr uint8_t LEGACY_VERSION = 0;
    static constexpr uint8_t DETERMINISTIC_VERSION = 1;

    uint8_t nVersion{LEGACY_VERSION}; // only serialized for deterministic locks
    std::vector<COutPoint> inputs;
    uint256 txid;
    uint256 cycleHash; // only serialized for deterministic locks
    CBLSLazySignature sig;

public:
    CInstantSendLock() = default;
    explicit CInstantSendLock(uint8_t nVersionIn) : nVersion(nVersionIn) {}

    ADD_SERIALIZE_METHODS

    template<typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        // The format is chosen by the caller, not by the stream: a reader must construct the lock with the version of
        // the format it expects and check nVersion afterwards.
        const bool fDeterministic = IsDeterministic();
        if (fDeterministic) {
            READWRITE(nVersion);
        }
        READWRITE(inputs);
        READWRITE(txid);
        if (fDeterministic) {
            READWRITE(cycleHash);
        }
        READWRITE(sig);
    }

    bool IsDeterministic() const { return nVersion != LEGACY_VERSION; }
    uint256 GetRequestId() const;
};

typedef std::shared_ptr<CInstantSendLock> CInstantSendLockPtr;

class CInstantSendDb
{
private:
    CDBWrapper& db;

    unordered_lru_cache<uint256, CInstantSendLockPtr, StaticSaltedHasher, 10000> islockCache;
    unordered_lru_cache<uint256, uint256, StaticSaltedHasher, 10000> txidCache;
    unordered_lru_cache<COutPoint, uint256, SaltedOutpointHasher, 10000> outpointCache;

    void WriteInstantSendLockHeight(CDBBatch& batch, const uint256& hash, int nLockHeight);

public:
    CInstantSendDb(CDBWrapper& _db) : db(_db) {}

    /** Store islock, recording nLockHeight as the height its lifetime is counted from. */
    void WriteNewInstantSendLock(const uint256& hash, const CInstantSendLock& islock, int nLockHeight);
    void RemoveInstantSendLock(CDBBatch& batch, const uint256& hash, CInstantSendLockPtr islock);

    /** Record nLockHeight for stored locks that have no lock height yet (written by older versions). */
    void WriteMissingLockHeights(int nLockHeight);
    bool GetInstantSendLockHeight(const uint256& hash, int& nLockHeightRet);
    /** Remove (and archive at nArchiveHeight) all locks whose lock height is at most nUntilLockHeight. */
    std::unordered_map<uint256, CInstantSendLockPtr> RemoveExpiredInstantSendLocks(int nUntilLockHeight, int nArchiveHeight);

    void WriteInstantSendLockMined(const uint256& hash, int nHeight);
    void RemoveInstantSendLockMined(const uint256& hash, int nHeight);
    void WriteInstantSendLockArchived(CDBBatch& batch, const uint256& hash, int nHeight);
    std::unordered_map<uint256, CInstantSendLockPtr> RemoveConfirmedInstantSendLocks(int nUntilHeight);
    void RemoveArchivedInstantSendLocks(int nUntilHeight);
    bool HasArchivedInstantSendLock(const uint256& islockHash);
    size_t GetInstantSendLockCount();

    CInstantSendLockPtr GetInstantSendLockByHash(const uint256& hash);
    uint256 GetInstantSendLockHashByTxid(const uint256& txid);
    CInstantSendLockPtr GetInstantSendLockByTxid(const uint256& txid);
    CInstantSendLockPtr GetInstantSendLockByInput(const COutPoint& outpoint);

    std::vector<uint256> GetInstantSendLocksByParent(const uint256& parent);
    std::vector<uint256> RemoveChainedInstantSendLocks(const uint256& islockHash, const uint256& txid, int nHeight);
};

class CInstantSendManager : public CRecoveredSigsListener
{
    friend struct CInstantSendManagerTestAccess;

private:
    CCriticalSection cs;
    CInstantSendDb db;

    std::thread workThread;
    CThreadInterrupt workInterrupt;

    /**
     * Request ids of inputs that we signed. Used to determine if a recovered signature belongs to an
     * in-progress input lock.
     */
    std::unordered_set<uint256, StaticSaltedHasher> inputRequestIds;

    /**
     * These are the islocks that are currently in the middle of being created. Entries are created when we observed
     * recovered signatures for all inputs of a TX. At the same time, we initiate signing of our sigshare for the islock.
     * When the recovered sig for the islock later arrives, we can finish the islock and propagate it.
     */
    std::unordered_map<uint256, CInstantSendLock, StaticSaltedHasher> creatingInstantSendLocks;
    // maps from txid to the in-progress islock
    std::unordered_map<uint256, CInstantSendLock*, StaticSaltedHasher> txToCreatingInstantSendLocks;

    // Incoming and not verified yet
    std::unordered_map<uint256, std::pair<NodeId, CInstantSendLock>, StaticSaltedHasher> pendingInstantSendLocks;

    // TXs which are neither IS locked nor ChainLocked. We use this to determine for which TXs we need to retry IS locking
    // of child TXs
    struct NonLockedTxInfo {
        const CBlockIndex* pindexMined{nullptr};
        CTransactionRef tx;
        std::unordered_set<uint256, StaticSaltedHasher> children;
    };
    std::unordered_map<uint256, NonLockedTxInfo, StaticSaltedHasher> nonLockedTxs;
    std::unordered_multimap<uint256, std::pair<uint32_t, uint256>> nonLockedTxsByInputs;

    std::unordered_set<uint256, StaticSaltedHasher> pendingRetryTxs;
    std::atomic_bool isNewInstantSendEnabled{false};

public:
    CInstantSendManager(CDBWrapper& _llmqDb);
    ~CInstantSendManager();

    void Start();
    void Stop();
    void InterruptWorkerThread();

    /**
     * Called through CDSNotificationInterface for every validation SyncTransaction signal. The arguments say why:
     * pindex set and posInBlock >= 0: tx was mined in that block;
     * pindex set and posInBlock == CMainSignals::SYNC_TRANSACTION_NOT_IN_BLOCK: its block was disconnected, pindex is
     * the new tip, and tx is back in the pools unless it could not be re-accepted;
     * pindex null: tx was accepted into a pool, or evicted from the mempool by a conflicting mined TX. The two are told
     * apart by whether tx is still in a pool.
     */
    void SyncTransaction(const CTransaction& tx, const CBlockIndex *pindex, int posInBlock);

    bool IsLocked(const uint256& txHash);
    bool GetInstantSendLockByHash(const uint256& hash, CInstantSendLock& ret);

    /**
     * Returns a lock on any input of tx that is held by a different TX.
     * @param[in] nHeight  if not negative, locks that are expired for a block at this height are ignored
     */
    CInstantSendLockPtr GetConflictingLock(const CTransaction& tx, int nHeight = -1);
    void RemoveChainLockConflictingLock(const uint256& islockHash, const CInstantSendLock& islock);
    bool RemoveISLockByTxId(const uint256& txid);

    void UpdatedBlockTip(const CBlockIndex* pindexNew);

    void NotifyChainLock(const CBlockIndex* pindexChainLock);
    void ProcessMessage(CNode* pfrom, const std::string& strCommand, CDataStream& vRecv, CConnman& connman);
    size_t GetInstantSendLockCount();
    bool AlreadyHave(const CInv& inv);

    bool IsNewInstantSendEnabled() const;

private:
    bool ProcessTx(const CTransaction& tx, bool allowReSigning, const Consensus::Params& params);
    bool CheckCanLock(const CTransaction& tx, bool printDebug, const Consensus::Params& params);
    bool CheckCanLock(const COutPoint& outpoint, bool printDebug, const uint256& txHash, CAmount* retValue, const Consensus::Params& params);
    bool IsConflicted(const CTransaction& tx);
    
    virtual void HandleNewRecoveredSig(const CRecoveredSig& recoveredSig) override;
    void HandleNewInputLockRecoveredSig(const CRecoveredSig& recoveredSig, const uint256& txid);
    void HandleNewInstantSendLockRecoveredSig(const CRecoveredSig& recoveredSig);

    void TrySignInstantSendLock(const CTransaction& tx);

    void ProcessMessageInstantSendLock(CNode* pfrom, const CInstantSendLock& islock, CConnman& connman);
    bool PreVerifyInstantSendLock(NodeId nodeId, const CInstantSendLock& islock, bool& retBan);
    /**
     * Determine the height the lock's lifetime is counted from: the height of cycleHash for deterministic locks, the
     * deterministic lock activation height for legacy locks. Fails if the cycle block is unknown or if the lock is
     * already expired for the next block.
     */
    bool GetLockHeight(const CInstantSendLock& islock, int& nLockHeightRet);
    bool ProcessPendingInstantSendLocks();
    void ProcessPendingDeterministicInstantSendLocks(const std::unordered_map<uint256, std::pair<NodeId, CInstantSendLock>, StaticSaltedHasher>& pend);
    bool IsQuorumResponsible(Consensus::LLMQType llmqType, const CQuorumCPtr& quorum, const uint256& id);
    std::unordered_set<uint256> ProcessPendingInstantSendLocks(int signHeight, const std::unordered_map<uint256, std::pair<NodeId, CInstantSendLock>, StaticSaltedHasher>& pend, bool ban);
    void ProcessInstantSendLock(NodeId from, const uint256& hash, const CInstantSendLock& islock);
    void UpdateWalletTransaction(const uint256& txid, const CTransactionRef& tx);

    void AddNonLockedTx(const CTransactionRef& tx);
    void RemoveNonLockedTx(const uint256& txid, bool retryChildren);
    void RemoveConflictedTx(const CTransaction& tx);

    void HandleFullyConfirmedBlock(const CBlockIndex* pindex);
    void HandleExpiredLocks(const CBlockIndex* pindexNew);
    void ForgetRemovedLock(const CInstantSendLock& islock);

    void RemoveMempoolConflictsForLock(const uint256& hash, const CInstantSendLock& islock);
    void ResolveBlockConflicts(const uint256& islockHash, const CInstantSendLock& islock);
    void AskNodesForLockedTx(const uint256& txid);
    bool ProcessPendingRetryLockTxs();

    void WorkThreadMain();
};

extern CInstantSendManager* quorumInstantSendManager;

}

bool IsNewInstantSendEnabled();

#endif//DASH_QUORUMS_INSTANTSEND_H
