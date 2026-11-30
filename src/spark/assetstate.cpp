// Copyright (c) 2022 The Firo Core Developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "assetstate.h"

#include "../util.h"

#include <limits>

namespace spark {
/** Uppercase ASCII for symbol uniqueness (tickers are case-insensitive). */
std::string NormalizeSymbol(const std::string& symbol)
{
    std::string out;
    out.reserve(symbol.size());
    for (unsigned char c : symbol) {
        if (c >= 'a' && c <= 'z')
            out += static_cast<char>(c - 'a' + 'A');
        else
            out += static_cast<char>(c);
    }
    return out;
}

namespace {

bool AdminMatches(const CSparkAssetDBEntry& entry, const CSparkAssetTxData& assetData)
{
    return entry.adminPublicAddress == assetData.getAdminPublicAddress();
}

} // namespace

bool CAssetState::Erase(std::uint64_t assetType)
{
    const auto it = entries_.find(assetType);
    if (it == entries_.end() || it->second.empty())
        return false;
    const std::string norm = NormalizeSymbol(it->second.front().symbol);
    const auto sit = symbolToAssetType_.find(norm);
    if (sit != symbolToAssetType_.end() && sit->second == assetType)
        symbolToAssetType_.erase(sit);
    entries_.erase(it);
    nftIdentifiers_.erase(assetType);
    for (auto supply = circulating_supply_.lower_bound({assetType, 0});
         supply != circulating_supply_.end() && supply->first.first == assetType; ) {
        supply = circulating_supply_.erase(supply);
    }
    return true;
}

void CAssetState::SetEntry(std::uint64_t assetType, const CSparkAssetDBEntry& entry)
{
    entries_[assetType] = {entry};
    symbolToAssetType_[NormalizeSymbol(entry.symbol)] = assetType;
    if (entry.assetKind == static_cast<uint8_t>(AssetKind::NonFungible) && entry.identifier != 0)
        nftIdentifiers_[assetType] = {entry.identifier};
    else
        nftIdentifiers_.erase(assetType);
    if (nextAssetType_ <= assetType)
        nextAssetType_ = assetType + 1;
}

void CAssetState::UndoRegister(std::uint64_t assetType)
{
    Erase(assetType);
    nextAssetType_ = assetType == 0 ? 1 : assetType;
}

bool CAssetState::Contains(std::uint64_t assetType) const
{
    return entries_.find(assetType) != entries_.end();
}

std::optional<CSparkAssetDBEntry> CAssetState::Get(std::uint64_t assetType) const
{
    const auto it = entries_.find(assetType);
    if (it == entries_.end() || it->second.empty())
        return std::nullopt;
    return it->second.front();
}

std::optional<std::uint64_t> CAssetState::GetAssetTypeBySymbol(const std::string& symbol) const
{
    const std::string norm = NormalizeSymbol(symbol);
    const auto it = symbolToAssetType_.find(norm);
    if (it == symbolToAssetType_.end())
        return std::nullopt;
    return it->second;
}

bool CAssetState::IsSymbolTaken(const std::string& symbol) const
{
    return GetAssetTypeBySymbol(symbol).has_value();
}

std::uint64_t CAssetState::GetCirculatingSupply(std::uint64_t assetType, std::uint64_t identifier) const
{
    const auto it = circulating_supply_.find(CirculatingSupplyKey{assetType, identifier});
    if (it == circulating_supply_.end())
        return 0;
    return it->second;
}

std::uint64_t CAssetState::GetCirculatingSupplyAggregated(std::uint64_t assetType) const
{
    std::uint64_t sum = 0;
    for (auto it = circulating_supply_.lower_bound({assetType, 0});
         it != circulating_supply_.end() && it->first.first == assetType;
         ++it) {
        if (it->second > std::numeric_limits<std::uint64_t>::max() - sum) {
            return std::numeric_limits<std::uint64_t>::max();
        }
        sum += it->second;
    }
    return sum;
}

bool CAssetState::AddCirculatingSupply(std::uint64_t assetType, std::uint64_t identifier, std::uint64_t amount)
{
    if (amount == 0)
        return true;
    const CirculatingSupplyKey key{assetType, identifier};
    const auto it = circulating_supply_.find(key);
    const std::uint64_t current = it == circulating_supply_.end() ? 0 : it->second;
    if (amount > std::numeric_limits<std::uint64_t>::max() - current) {
        LogPrintf("CAssetState::AddCirculatingSupply: overflow for asset %llu id %llu\n",
            static_cast<unsigned long long>(assetType),
            static_cast<unsigned long long>(identifier));
        return false;
    }
    circulating_supply_[key] = current + amount;
    return true;
}

bool CAssetState::SubCirculatingSupply(std::uint64_t assetType, std::uint64_t identifier, std::uint64_t amount)
{
    if (amount == 0)
        return true;
    const CirculatingSupplyKey key{assetType, identifier};
    auto it = circulating_supply_.find(key);
    if (it == circulating_supply_.end() || it->second < amount) {
        LogPrintf("CAssetState::SubCirculatingSupply: underflow for asset %llu id %llu\n",
            static_cast<unsigned long long>(assetType),
            static_cast<unsigned long long>(identifier));
        return false;
    }
    it->second -= amount;
    if (it->second == 0)
        circulating_supply_.erase(it);
    return true;
}

bool CAssetState::CanRegister(const CSparkAssetTxData& assetData) const
{
    return assetData.isRegister() && !IsSymbolTaken(assetData.getSymbol());
}

bool CAssetState::CanModify(const CSparkAssetTxData& assetData) const
{
    if (!assetData.isModify())
        return false;
    const auto assetType = GetAssetTypeBySymbol(assetData.getSymbol());
    if (!assetType)
        return false;
    const auto entry = Get(*assetType);
    return entry && AdminMatches(*entry, assetData);
}

bool CAssetState::CanTransfer(const CSparkAssetTxData& assetData) const
{
    if (!assetData.isTransfer() || assetData.getTransferAddress().empty())
        return false;
    const auto assetType = GetAssetTypeBySymbol(assetData.getSymbol());
    if (!assetType)
        return false;
    const auto entry = Get(*assetType);
    return entry && AdminMatches(*entry, assetData);
}

std::uint64_t CAssetState::NextNFTIdentifier(const std::string& symbol) const
{
    const auto assetType = GetAssetTypeBySymbol(symbol);
    if (!assetType)
        return 1;
    const auto it = nftIdentifiers_.find(*assetType);
    if (it == nftIdentifiers_.end() || it->second.empty())
        return 1;
    const std::uint64_t highest = *it->second.rbegin();
    if (highest == std::numeric_limits<std::uint64_t>::max())
        return highest;
    return highest + 1;
}

bool CAssetState::HasNFTIdentifier(const std::string& symbol, std::uint64_t identifier) const
{
    if (identifier == 0)
        return false;
    const auto assetType = GetAssetTypeBySymbol(symbol);
    if (!assetType)
        return false;
    const auto it = nftIdentifiers_.find(*assetType);
    return it != nftIdentifiers_.end() && it->second.count(identifier) != 0;
}

} //namespace spark
