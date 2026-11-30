#ifndef FIRO_SPATS_SPEND_TRANSACTION_H
#define FIRO_SPATS_SPEND_TRANSACTION_H
#include "balance.h"
#include "base_asset.h"
#include "bpplus.h"
#include "../chaum.h"
#include "../grootle.h"
#include "../keys.h"
#include "../schnorr.h"
#include "../coin.h"
#include "../spend_transaction.h"
#include "type.h"
#include "../mint_transaction.h"
#include "util.h"
#include <algorithm>
#include <optional>


namespace spats
{

struct SpatsCoverSetTestAccess;

using namespace secp_primitives;

// Note that cover sets are treated as monotonic, meaning they grow over time (up to some implementation-defined limit)
// To support efficient batching, we track which set each spend references
// If spends share a `cover_set_id`, we assume the corresponding `cover_set` vectors have a subset relationship
// This relationship _must_ be checked elsewhere, as we simply use the largest `cover_set` for each `cover_set_id`!
class SpendTransaction : public spark::BaseSpendTransaction
{
public:
    SpendTransaction(
        const spark::Params* params);

    SpendTransaction(
        const spark::Params* params,
        const spark::FullViewKey& full_view_key,
        const spark::SpendKey& spend_key,
        const std::vector<spark::InputCoinData>& inputs,//should be sorted, base coins at the beginning, otherwise you will get a failure
        const std::unordered_map<uint64_t, spark::CoverSetData>& cover_set_data,
        const std::unordered_map<uint64_t, std::vector<spark::Coin>>& cover_sets,
        uint64_t f,
        uint64_t vout,
        uint64_t burn,
        const std::vector<spark::OutputCoinData>& outputs,
        const uint256& extraDataHash = uint256(),
        const std::map<uint64_t, uint256>& blockHashes = {});

    ~SpendTransaction();

    uint64_t getFee() override;
    const std::vector<GroupElement>& getUsedLTags() const override;
    const std::vector<spark::Coin>& getOutCoins();
    const std::vector<uint64_t>& getCoinGroupIds() override;

    /**
     * Committed cover-set size for one group id.
     * @throws std::invalid_argument when the spend does not commit to that id.
     */
    std::size_t getCoverSetSize(uint64_t cover_set_id) const;

    using CoverSetProvider = spark::SpendTransaction::CoverSetProvider;

    static bool verify(
        const spark::Params* params,
        const std::vector<SpendTransaction>& transactions,
        const std::unordered_map<uint64_t, std::vector<spark::Coin> >& cover_sets);
    static bool verify(
        const spark::Params* params,
        const std::vector<SpendTransaction>& transactions,
        const CoverSetProvider& cover_set_provider);
    static bool verify(
        const SpendTransaction& transaction,
        const std::unordered_map<uint64_t, std::vector<spark::Coin> >& cover_sets);
    static bool verify(
        const SpendTransaction& transaction,
        const CoverSetProvider& cover_set_provider);

    static std::vector<unsigned char> hash_bind_inner(
        const std::map<uint64_t, std::vector<unsigned char> >& cover_set_representations,
        const std::vector<GroupElement>& S1,
        const std::vector<GroupElement>& C1,
        const std::vector<GroupElement>& T,
        const std::vector<spark::GrootleProof>& grootle_proofs,
        const spark::SchnorrProof& rep_proof,
        const BPPlusProof& range_proof,
        const BaseAssetProof& base_proof,
        const TypeProof& type_proof,
        const BalanceProof& balance_proof,
        bool include_asset_proofs = true
    );
    static Scalar hash_bind(
        const std::vector<unsigned char>& hash_bind_inner,
        const std::vector<spark::Coin>& out_coins,
        uint64_t f_,
        uint64_t burn,
        const uint256& extraDataHash
        );

    ADD_SERIALIZE_METHODS;
    template <typename Stream, typename Operation>
    void SerializationOp(Stream& s, Operation ser_action)
    {
        if (ser_action.ForRead()) {
            ReadVector(s, ser_action, cover_set_ids, spark::MAX_CHAUM_V2_INPUTS);
            const std::size_t input_count = cover_set_ids.size();

            const uint64_t hash_count = ReadCompactSize(s);
            if (hash_count > input_count) {
                throw std::ios_base::failure("bad SPATS dimensions");
            }
            set_id_blockHash.clear();
            auto hint = set_id_blockHash.begin();
            for (uint64_t i = 0; i < hash_count; ++i) {
                std::pair<uint64_t, uint256> item;
                READWRITE(item);
                hint = set_id_blockHash.insert(hint, item);
            }

            READWRITE(f);
            ReadVector(s, ser_action, S1, input_count);
            ReadVector(s, ser_action, C1, input_count);
            ReadVector(s, ser_action, T, input_count);

            const uint64_t proof_count = ReadCompactSize(s);
            if (proof_count > input_count) {
                throw std::ios_base::failure("bad SPATS dimensions");
            }
            const std::size_t m = params->get_m_grootle();
            const std::size_t f_size = m * (params->get_n_grootle() - 1);
            grootle_proofs.clear();
            grootle_proofs.resize(static_cast<std::size_t>(proof_count));
            for (auto& proof : grootle_proofs) {
                READWRITE(proof.A);
                READWRITE(proof.B);
                ReadVector(s, ser_action, proof.X, m);
                ReadVector(s, ser_action, proof.X1, m);
                ReadVector(s, ser_action, proof.f, f_size);
                READWRITE(proof.z);
                READWRITE(proof.zS);
                READWRITE(proof.zV);
            }

            ReadVector(s, ser_action, chaum_proof_v2.A1, input_count);
            ReadVector(s, ser_action, chaum_proof_v2.A2, input_count);
            ReadVector(s, ser_action, chaum_proof_v2.t1, input_count);
            ReadVector(s, ser_action, chaum_proof_v2.t2, input_count);
            ReadVector(s, ser_action, chaum_proof_v2.t3, input_count);

            READWRITE(range_proof.A);
            READWRITE(range_proof.A1);
            READWRITE(range_proof.B);
            READWRITE(range_proof.r1);
            READWRITE(range_proof.s1);
            READWRITE(range_proof.d1);
            READWRITE(range_proof.d2);
            READWRITE(range_proof.d3);
            std::size_t padded_outputs = 1;
            while (padded_outputs < params->get_max_M_range()) {
                padded_outputs <<= 1;
            }
            std::size_t max_rounds = 0;
            for (std::size_t inner = 64 * padded_outputs; inner > 1; inner >>= 1) {
                ++max_rounds;
            }
            ReadVector(s, ser_action, range_proof.L, max_rounds);
            ReadVector(s, ser_action, range_proof.R, max_rounds);

            READWRITE(rep_proof);
            READWRITE(inputBase);
            READWRITE(outBase);
            READWRITE(base_proof);
            const bool has_asset_inputs = (inputBase < C1.size());
            if (has_asset_inputs) {
                READWRITE(type_proof);
                READWRITE(balance_proof);
            }
            return;
        }

        READWRITE(cover_set_ids);
        READWRITE(set_id_blockHash);
        READWRITE(f);
        READWRITE(S1);
        READWRITE(C1);
        READWRITE(T);
        READWRITE(grootle_proofs);
        READWRITE(chaum_proof_v2);
        READWRITE(range_proof);
        READWRITE(rep_proof);
        READWRITE(inputBase);
        READWRITE(outBase);
        READWRITE(base_proof);
        // Only serialize type_proof and balance_proof if there are asset (non-base) inputs
        bool has_asset_inputs = (inputBase < C1.size());
        if (has_asset_inputs) {
            READWRITE(type_proof);
            READWRITE(balance_proof);
        }
    }

    void setOutCoins(const std::vector<spark::Coin>& out_coins_) override {
        this->out_coins = out_coins_;
    }

    void setCoverSets(const std::unordered_map<uint64_t, spark::CoverSetData>& cover_set_data)override {
        for (const auto& data : cover_set_data) {
            this->cover_set_sizes[data.first] = data.second.cover_set_size;
            this->cover_set_representations[data.first] = data.second.cover_set_representation;
        }
    }

    void setVout(const uint64_t& vout_) override {
        this->vout = vout_;
    }

    void setBurn(const uint64_t& burn_) override {
        this->burn = burn_;
    }

    void setBurnAssetId(const Scalar& asset_type_, const Scalar& identifier_) {
        this->burn_asset_type = asset_type_;
        this->burn_identifier = identifier_;
        this->burn_asset_id_set = true;
    }

    bool isSpats() const override {
        return true;
    }

    friend struct SpatsCoverSetTestAccess;

    friend void SetSpendBaseCountsForTest(
        SpendTransaction& tx,
        uint32_t inputBaseCount,
        uint32_t outBaseCount);

    void setBlockHashes(const std::map<uint64_t, uint256>& idAndHashes);

    const std::map<uint64_t, uint256>& getBlockHashes() override;

    void setExtraDataHash(const uint256& extraDataHash_) override;

private:
    template <typename Stream, typename Operation, typename T>
    void ReadVector(
        Stream& s,
        Operation ser_action,
        std::vector<T>& values,
        std::size_t limit)
    {
        const uint64_t count = ReadCompactSize(s);
        if (count > limit) {
            throw std::ios_base::failure("bad SPATS dimensions");
        }
        values.clear();
        values.resize(static_cast<std::size_t>(count));
        for (auto& value : values) {
            READWRITE(value);
        }
    }

    const spark::Params* params;
    // We need to construct and pass this data before running verification
    std::unordered_map<uint64_t, std::size_t> cover_set_sizes;
    std::map<uint64_t, std::vector<unsigned char> > cover_set_representations;
    std::vector<spark::Coin> out_coins;
    uint64_t vout = 0;
    uint64_t burn = 0;
    Scalar burn_asset_type = Scalar((uint64_t)0);
    Scalar burn_identifier = Scalar((uint64_t)0);
    bool burn_asset_id_set = false;
    uint256 extraDataHash = uint256();

    // All this data we need to serialize
    std::map<uint64_t, uint256> set_id_blockHash;
    uint32_t inputBase;
    uint32_t outBase;
    std::vector<uint64_t> cover_set_ids;
    uint64_t f;
    std::vector<GroupElement> S1, C1, T;
    std::vector<spark::GrootleProof> grootle_proofs;
    spark::ChaumProofV2 chaum_proof_v2;
    spark::SchnorrProof rep_proof;
    BPPlusProof range_proof;
    BaseAssetProof base_proof;
    TypeProof type_proof;
    BalanceProof balance_proof;
};

void SetSpendBaseCountsForTest(
    SpendTransaction& tx,
    uint32_t inputBaseCount,
    uint32_t outBaseCount);

} // namespace spats

#endif
