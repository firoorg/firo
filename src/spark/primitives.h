#ifndef FIRO_PRIMITIVES_H
#define FIRO_PRIMITIVES_H

#include "libspark/coin.h"
#include "serialize.h"
#include "../uint256.h"

#include <optional>

namespace spark {
/** The uint64 an asset type or identifier scalar encodes, or nullopt if it is larger. */
inline std::optional<std::uint64_t> GetSpatsScalarAsUint64(const secp_primitives::Scalar& value)
{
    unsigned char buffer[32];
    value.serialize(buffer);
    for (int i = 0; i < 24; ++i) {
        if (buffer[i] != 0)
            return std::nullopt;
    }
    std::uint64_t result = 0;
    for (int i = 24; i < 32; ++i)
        result = (result << 8) | buffer[i];
    return result;
}
}

struct CSparkMintMeta
{
    int nHeight;
    int nId;
    bool isUsed;
    uint256 txid;
    uint64_t i; // diversifier
    std::vector<unsigned char> d; // encrypted diversifier
    uint64_t v; // value
    Scalar k; // nonce
    std::string memo; // memo
    std::vector<unsigned char> serial_context;
    char type;
    spark::Coin coin;
    mutable boost::optional<uint256> nonceHash;
    Scalar a;
    Scalar iota;

    uint256 GetNonceHash() const;

    std::uint64_t GetValue() const noexcept { return v; }

    bool IsUsed() const noexcept { return isUsed; }

    // A confirmed mint is in a block. Height 0 and -1 are not.
    bool IsConfirmed() const noexcept { return nHeight >= 1; }
    bool IsUnconfirmed() const noexcept { return nHeight < 1; }

    // V2 is the asset encoding. A zero asset id is still a FIRO coin.
    bool IsSpats() const noexcept
    {
        return (type == spark::COIN_TYPE_MINT_V2 || type == spark::COIN_TYPE_SPEND_V2) &&
               !(a.isZero() && coin.a.isZero());
    }

    /**
     * Asset type bound into a spend. FIRO is zero.
     * A non-zero metadata value wins; otherwise the value stored on the coin is used.
     */
    const Scalar& EffectiveAssetType() const
    {
        if (!IsSpats() || !a.isZero())
            return a;
        return coin.a;
    }
    /** Identifier bound into a spend. Same precedence as EffectiveAssetType(). */
    const Scalar& EffectiveIdentifier() const
    {
        if (!IsSpats() || !iota.isZero())
            return iota;
        return coin.iota;
    }

    std::optional<std::uint64_t> GetAssetType() const
    {
        return spark::GetSpatsScalarAsUint64(EffectiveAssetType());
    }
    std::optional<std::uint64_t> GetIdentifier() const
    {
        return spark::GetSpatsScalarAsUint64(EffectiveIdentifier());
    }

    /**
     * Whether this coin belongs in a mint list for \p assetType and \p identifier.
     * Both zero selects FIRO coins. An asset id stored only on the coin still counts.
     */
    bool MatchesMintList(const Scalar& assetType, const Scalar& identifier) const
    {
        if (assetType.isZero() && identifier.isZero())
            return !IsSpats();
        if (!IsSpats())
            return false;
        const auto type = GetAssetType();
        const auto id = GetIdentifier();
        const auto wantType = spark::GetSpatsScalarAsUint64(assetType);
        const auto wantId = spark::GetSpatsScalarAsUint64(identifier);
        return type && id && wantType && wantId && *type == *wantType && *id == *wantId;
    }

    /**
     * Confirmed non-zero coin for GetAvailableSparkCoins, before chain and lock checks.
     * Both zero selects FIRO. An asset id stored only on the coin still counts.
     */
    bool MatchesAvailableCoins(const Scalar& assetType, const Scalar& identifier) const
    {
        return IsConfirmed() && v != 0 && MatchesMintList(assetType, identifier);
    }

    bool operator==(const CSparkMintMeta& other) const
    {
        return this->k == other.k;
    }

    bool operator!=(const CSparkMintMeta& other) const
    {
        return this->k != other.k;
    }

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(nHeight);
        READWRITE(nId);
        READWRITE(isUsed);
        READWRITE(txid);
        READWRITE(i);
        READWRITE(d);
        READWRITE(v);
        READWRITE(k);
        READWRITE(memo);
        READWRITE(serial_context);
        READWRITE(type);
        READWRITE(coin);
        if (type > spark::COIN_TYPE_SPEND) {
            READWRITE(a);
            READWRITE(iota);
        }
    };
};

class CSparkSpendEntry
{
public:
    GroupElement lTag;
    uint256 lTagHash;
    uint256 hashTx;
    int64_t amount;

    CSparkSpendEntry()
    {
        SetNull();
    }

    void SetNull()
    {
        lTag = GroupElement();
        lTagHash = uint256();
        amount = 0;
    }

    ADD_SERIALIZE_METHODS;
    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(lTag);
        READWRITE(lTagHash);
        READWRITE(hashTx);
        READWRITE(amount);
    }
};

class CSparkOutputTx
{
public:
    std::string address;
    std::string memo;
    int64_t amount;
    std::uint64_t assetType;
    std::uint64_t identifier;

    CSparkOutputTx()
    {
        SetNull();
    }

    void SetNull()
    {
        address = "";
        memo = "";
        amount = 0;
        assetType = 0;
        identifier = 0;
    }

    ADD_SERIALIZE_METHODS;
    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(address);
        READWRITE(amount);
        if (ser_action.ForRead()) {
            memo = "";
            assetType = 0;
            identifier = 0;
            if (!s.empty())
                READWRITE(memo);
            // Older records end after the memo. New records also store the denomination.
            if (!s.empty()) {
                READWRITE(assetType);
                READWRITE(identifier);
            }
        } else {
            READWRITE(memo);
            READWRITE(assetType);
            READWRITE(identifier);
        }
    }
};

namespace primitives {
    uint256 GetNonceHash(const secp_primitives::Scalar& nonce);
    uint256 GetLTagHash(const secp_primitives::GroupElement& tag);
    uint256 GetSparkCoinHash(const spark::Coin& coin);
}

namespace spark {
// Custom hash for the spark coin. norte. THIS IS NOT SECURE HASH FUNCTION
struct CoinHash {
    std::size_t operator()(const spark::Coin& coin) const noexcept;
};

// Custom hash for the linking tag. THIS IS NOT SECURE HASH FUNCTION
struct CLTagHash {
    std::size_t operator()(const secp_primitives::GroupElement& tag) const noexcept;
};

struct CMintedCoinInfo {
    int coinGroupId;
    int nHeight;

    static CMintedCoinInfo make(int coinGroupId, int nHeight);
};

}


#endif //FIRO_PRIMITIVES_H
