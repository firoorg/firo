#ifndef FIRO_PARAMS_H
#define FIRO_PARAMS_H

/** Dust Soft Limit, allowed with additional fee per output */
//static const int64_t DUST_SOFT_LIMIT = 100000; // 0.001 FIRO
/** Dust Hard Limit, ignored as wallet inputs (mininput default) */
static const int64_t DUST_HARD_LIMIT = 1000;   // 0.00001 FIRO mininput

// Block after which sigma mints are activated.
#define ZC_SIGMA_STARTING_BLOCK         184200 //Approx July 30th, 2019, 8:00 AM UTC

// Block after which lelantus mints are activated.
#define ZC_LELANTUS_STARTING_BLOCK         336888
#define ZC_LELANTUS_FIXES_START_BLOCK      365544 //Approx April 22, 20211, 2:00 PM UTC
#define ZC_LELANTUS_TESTNET_STARTING_BLOCK 15700
#define ZC_LELANTUS_TESTNET_FIXES_START_BLOCK   27600

// limit of coins number per id in Spark
#define ZC_SPARK_MAX_MINT_NUM    32000
#define ZC_SPARK_SET_START_SIZE  8000

// Version of index that introduced storing accumulators and coin serials
#define ZC_ADVANCED_INDEX_VERSION           130500
// Version of the block index entry that introduces Lelantus protocol
#define LELANTUS_PROTOCOL_ENABLEMENT_VERSION	140100
// Version of the block index enty that introduces evo sporks
#define EVOSPORK_MIN_VERSION                140200

// number of mint confirmations needed to spend coin
#define ZC_MINT_CONFIRMATIONS               1

// Genesis block timestamp
#define ZC_GENESIS_BLOCK_TIME               1414776286

#define SWITCH_TO_MTP_BLOCK_HEADER 1544443200 // 2018 December 10th 12:00 UTC
#define SWITCH_TO_MTP_5MIN_BLOCK            118600

// Bumner of shielded spark outputs pet tx
#define SPARK_OUT_LIMIT_PER_TX         16

// Number of zerocoin mints allowed per transaction
#define ZC_MINT_LIMIT         100

/** Maximum number of outbound peers designated as Dandelion destinations */
#define DANDELION_MAX_DESTINATIONS 2

/** Expected time between Dandelion routing shuffles (in seconds). */
#define DANDELION_SHUFFLE_INTERVAL 600

/** The minimum amount of time a Dandelion transaction is embargoed (seconds) */
#define DANDELION_EMBARGO_MINIMUM 10
#define DANDELION_TESTNET_EMBARGO_MINIMUM 1

/** The average additional embargo time beyond the minimum amount (seconds) */
#define DANDELION_EMBARGO_AVG_ADD 20
#define DANDELION_TESTNET_EMBARGO_AVG_ADD 1

/** Probability (percentage) that a Dandelion transaction enters fluff phase */
#define DANDELION_FLUFF 10

// Spark
#define SPARK_START_BLOCK 819300 // Approx Jan 18 2024 8:00 AM UTC
#define SPARK_TESTNET_START_BLOCK 107000
#define LELANTUS_GRACEFUL_PERIOD 1223500 // Approx Jan 30 2026
#define LELANTUS_TESTNET_GRACEFUL_PERIOD 140000

// Hard fork block numbers for spark name transfer and related features
#define SPARK_NAME_TRANSFER_MAINNET_START_BLOCK     1205100     // Approx Nov 19 2025
#define SPARK_NAME_TRANSFER_TESTNET_START_BLOCK     189800
#define SPARK_NAME_TRANSFER_DEVNET_START_BLOCK      3900

#define SPARK_NAME_V21_MAINNET_START_BLOCK          1329000     // Approx June 22 2026

#endif
