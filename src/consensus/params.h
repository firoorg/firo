// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_PARAMS_H
#define BITCOIN_CONSENSUS_PARAMS_H

#include "uint256.h"
#include <array>
#include <map>
#include <string>
#include <set>
#include <unordered_set>

namespace Consensus {

enum DeploymentPos
{
    DEPLOYMENT_TESTDUMMY,
    DEPLOYMENT_CSV, // Deployment of BIP68, BIP112, and BIP113.
    DEPLOYMENT_SEGWIT, // Deployment of BIP141, BIP143, and BIP147.

    DEPLOYMENT_MTP, // Deployment of MTP

    // NOTE: Also add new deployments to VersionBitsDeploymentInfo in versionbits.cpp
    MAX_VERSION_BITS_DEPLOYMENTS
};

/**
 * Struct for each individual consensus rule change using BIP9.
 */
struct BIP9Deployment {
    /** Bit position to select the particular bit in nVersion. */
    int bit;
    /** Start MedianTime for version bits miner confirmation. Can be a date in the past */
    int64_t nStartTime;
    /** Timeout/expiry MedianTime for the deployment attempt. */
    int64_t nTimeout;
};

enum LLMQType : uint8_t
{
    LLMQ_NONE = 0xff,

    LLMQ_50_60 = 1, // 50 members, 30 (60%) threshold, one per hour
    LLMQ_400_60 = 2, // 400 members, 240 (60%) threshold, one every 12 hours
    LLMQ_400_85 = 3, // 400 members, 340 (85%) threshold, one every 24 hours

    // for testing only
    LLMQ_10_70 = 4,  // 10 members, 7 (70%) threshold, one per hour
    LLMQ_5_60 = 100, // 5 members, 3 (60%) threshold, one per hour
};

// Configures a LLMQ and its DKG
// See https://github.com/dashpay/dips/blob/master/dip-0006.md for more details
struct LLMQParams {
    LLMQType type;

    // not consensus critical, only used in logging, RPC and UI
    std::string name;

    // the size of the quorum, e.g. 50 or 400
    int size;

    // The minimum number of valid members after the DKK. If less members are determined valid, no commitment can be
    // created. Should be higher then the threshold to allow some room for failing nodes, otherwise quorum might end up
    // not being able to ever created a recovered signature if more nodes fail after the DKG
    int minSize;

    // The threshold required to recover a final signature. Should be at least 50%+1 of the quorum size. This value
    // also controls the size of the public key verification vector and has a large influence on the performance of
    // recovery. It also influences the amount of minimum messages that need to be exchanged for a single signing session.
    // This value has the most influence on the security of the quorum. The number of total malicious masternodes
    // required to negatively influence signing sessions highly correlates to the threshold percentage.
    int threshold;

    // The interval in number blocks for DKGs and the creation of LLMQs. If set to 24 for example, a DKG will start
    // every 24 blocks, which is approximately once every hour.
    int dkgInterval;

    // The number of blocks per phase in a DKG session. There are 6 phases plus the mining phase that need to be processed
    // per DKG. Set this value to a number of blocks so that each phase has enough time to propagate all required
    // messages to all members before the next phase starts. If blocks are produced too fast, whole DKG sessions will
    // fail.
    int dkgPhaseBlocks;

    // The starting block inside the DKG interval for when mining of commitments starts. The value is inclusive.
    // Starting from this block, the inclusion of (possibly null) commitments is enforced until the first non-null
    // commitment is mined. The chosen value should be at least 5 * dkgPhaseBlocks so that it starts right after the
    // finalization phase.
    int dkgMiningWindowStart;

    // The ending block inside the DKG interval for when mining of commitments ends. The value is inclusive.
    // Choose a value so that miners have enough time to receive the commitment and mine it. Also take into consideration
    // that miners might omit real commitments and revert to always including null commitments. The mining window should
    // be large enough so that other miners have a chance to produce a block containing a non-null commitment. The window
    // should at the same time not be too large so that not too much space is wasted with null commitments in case a DKG
    // session failed.
    int dkgMiningWindowEnd;

    // In the complaint phase, members will vote on other members being bad (missing valid contribution). If at least
    // dkgBadVotesThreshold have voted for another member to be bad, it will considered to be bad by all other members
    // as well. This serves as a protection against late-comers who send their contribution on the bring of
    // phase-transition, which would otherwise result in inconsistent views of the valid members set
    int dkgBadVotesThreshold;

    // Number of quorums to consider "active" for signing sessions
    int signingActiveQuorumCount;

    // Used for inter-quorum communication. This is the number of quorums for which we should keep old connections. This
    // should be at least one more then the active quorums set.
    int keepOldConnections;
};

/**
 * Type of chain
 */
enum ChainType {
    chainMain,
    chainTestnet,
    chainDevnet,
    chainRegtest
};

/**
 * Parameters that influence chain consensus.
 */
struct Params {
    ChainType chainType;

    uint256 hashGenesisBlock;
    /** Block subsidy before the tail emission */
    int64_t nBlockSubsidy;
    /** First block of the tail emission */
    int nTailEmissionStartBlock;

    /** P2PKH or P2SH address for developer funds */
    std::string developmentFundAddress;
    /** P2PKH or P2SH address for community funds, also receives spark name fees */
    std::string communityFundAddress;
    /** percentage of block subsidy going to developer fund */
    int developmentFundShare;
    /** percentage of block subsidy going to community fund */
    int communityFundShare;
    /** percentage of block subsidy going to masternode */
    int masternodeShare;

    /** start time of the 2.5 minute block spacing */
    int stage3StartTime;
    /** first block of the 2.5 minute block spacing (zero if unknown) */
    int stage3StartBlock;

    /** Block subsidy of the tail emission */
    int64_t tailEmissionBlockSubsidy;

    /** Block height and hash at which BIP34 becomes active */
    int BIP34Height;
    uint256 BIP34Hash;
    /** Block height at which BIP65 becomes active */
    int BIP65Height;
    /** Block height at which BIP66 becomes active */
    int BIP66Height;
    /**
     * Minimum blocks including miner confirmation of the total of 2016 blocks in a retargeting period,
     * (nPowTargetTimespan / nPowTargetSpacing) which is also used for BIP9 deployments.
     * Examples: 1916 for 95%, 1512 for testchains.
     */
    uint32_t nRuleChangeActivationThreshold;
    uint32_t nMinerConfirmationWindow;
    BIP9Deployment vDeployments[MAX_VERSION_BITS_DEPLOYMENTS];
    /** Proof of work parameters */
    uint256 powLimit;
    bool fPowAllowMinDifficultyBlocks;
    bool fPowNoRetargeting;
    int64_t nPowTargetSpacing;
    int64_t nPowTargetTimespan;
    int64_t nChainStartTime;
    unsigned char nMinNFactor;
    unsigned char nMaxNFactor;

    int nInstantSendConfirmationsRequired; // in blocks
    int nInstantSendKeepLock; // in blocks

    // Values for dandelion.

    // The minimum amount of time a Dandelion transaction is embargoed (seconds).
    uint32_t nDandelionEmbargoMinimum;

    // The average additional embargo time beyond the minimum amount (seconds).
    uint32_t nDandelionEmbargoAvgAdd;

    // Maximum number of outbound peers designated as Dandelion destinations.
    uint32_t nDandelionMaxDestinations;

    // Expected time between Dandelion routing shuffles (in seconds).
    uint32_t nDandelionShuffleInterval;

    // Probability (percentage) that a Dandelion transaction enters fluff phase.
    uint32_t nDandelionFluff;

    /**
     * Last block accepted without validation. Blocks up to this height only
     * update the chain state. They are authenticated by being ancestors of
     * hashTrustedBlock, see IsOnTrustedChain(). If the hash is null then every
     * block except genesis is validated.
     */
    int nTrustedBlockHeight{0};
    uint256 hashTrustedBlock;

    bool IsTrustedHeight(int nHeight) const { return nHeight <= nTrustedBlockHeight; }

    // Start blocks of retired protocols and of the current ones. The rules they
    // switched on are either gone or unconditional, the heights are only used to
    // rebuild state from the trusted blocks and to read the block index.
    int nSigmaStartBlock;
    int nLelantusStartBlock;
    int nLelantusFixesStartBlock;
    int nLelantusGracefulPeriod;
    int nSparkStartBlock;
    int nSparkNamesStartBlock;

    // Since this block renewals and transfers keep the remaining validity of the name
    int nSparkNamesV21StartBlock;

    // Since this block the cumulative hash of the Spark coin set includes the first block of the group
    int nSparkChaumV2StartBlock;

    std::array<int,21> nSparkNamesFee;

    // The block number introducing evo sporks
    int nEvoSporkStartBlock;

    // The block number to stop using evo sporks
    int nEvoSporkStopBlock;

    // Workaround for a late rollout of version 0.14.9.3
    // If non-zero allow special behavior for reading index when block index version < nEvoSporkStopBlockExtensionVersion
    int nEvoSporkStopBlockExtensionVersion;

    // Previous value of stop block
    int nEvoSporkStopBlockPrevious;

    // Graceful period (number of blocks) to allow this workaround
    int nEvoSporkStopBlockExtensionGracefulPeriod;

    // The block number when Bip39 was implemented in Zcoin
    int nMnemonicBlock;

    // Value of maximum spark spend per transaction
    int64_t nMaxValueSparkSpendPerTransaction;
    // Value of maximum spark spend per block.
    int64_t nMaxValueSparkSpendPerBlock;

    unsigned nMaxSparkOutLimitPerTx;

    /** switch to MTP time */
    uint32_t nMTPSwitchTime;
    /** number of block when MTP switch occurs or 0 if not clear yet */
    int nMTPStartBlock;
    /** block number to reduce distance between blocks */
    int nMTPFiveMinutesStartBlock;

    /** switch to ProgPoW (PP) time */
    uint32_t nPPSwitchTime;
    /** initial difficulty for ProgPOW */
    int nInitialPPDifficulty;
    /** block height at the moment of PP transition (0 if unknown) */
    int nPPBlockNumber;

    /** Clamp memory usage of ProgPOW (if epoch > nMaxPPEpoch it's set to nTerminalPPEpoch) */
    int nMaxPPEpoch;
    int nTerminalPPEpoch;

    /** don't adjust difficulty until some block number */
    int nDifficultyAdjustStartBlock;
    /** fixed diffuculty to use before adjustment takes place */
    int nFixedDifficulty;

    /** pow target spacing after switch to MTP */
    int64_t nPowTargetSpacingMTP;

    /** initial MTP difficulty */
    int nInitialMTPDifficulty;

    /** after this time MTP data is stripped from all the outgoing blocks */
    uint32_t nMTPStripDataTime;

    /** block to start accepting pro reg txs for evo znodes */
    int DIP0003Height;

    /** block to switch to evo znode payments */
    int DIP0003EnforcementHeight;
    uint256 DIP0003EnforcementHash;

    /** block to start using chainlocks */
    int DIP0008Height;

    int nEvoZnodeMinimumConfirmations;

    std::map<LLMQType, LLMQParams> llmqs;
    LLMQType llmqChainLocks;
    LLMQType llmqForInstantSend{LLMQ_NONE};

    /** Time between blocks for LLMQ random time purposes. Can be less than actual average distance between blocks */
    int nLLMQPowTargetSpacing;

    int64_t DifficultyAdjustmentInterval(bool fMTP = false) const { return nPowTargetTimespan / (fMTP ? nPowTargetSpacingMTP : nPowTargetSpacing); }
    uint256 nMinimumChainWork;
    uint256 defaultAssumeValid;
    
    bool IsMain() const { return chainType == chainMain; }
    bool IsTestnet() const { return chainType == chainTestnet; }
    bool IsDevnet() const { return chainType == chainDevnet; }
    bool IsRegtest() const { return chainType == chainRegtest; }
};
} // namespace Consensus

#endif // BITCOIN_CONSENSUS_PARAMS_H
