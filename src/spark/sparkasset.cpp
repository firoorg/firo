// Copyright (c) 2022 The Firo Core Developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "sparkasset.h"

#include "../amount.h"
#include "../base58.h"
#include "state.h"
#include "../libspark/keys.h"
#include "../libspark/ownership_proof.h"
#include "../libspark/util.h"
#include "../hash.h"
#include "../messagesigner.h"
#include "../streams.h"
#include "../utilstrencodings.h"

#include <algorithm>
#include <limits>
#include <stdexcept>

namespace {

// Field size limits (bytes). Chosen for consistency with common asset protocols:
// - Name: 256 (Counterparty subasset up to 250 chars; Solana 32; we allow longer display names).
// - Symbol: 16 (Solana/Metaplex 10; Counterparty 4-12; ERC-20 typically 3-5; 16 covers tickers).
// - Description: 4096 (4K common for on-chain; many protocols use URI to off-chain for longer text).
// - Metadata: 4096 (same as description; JSON or opaque blob).
// - Admin address: max Spark address encoded size (regular base58 addresses are shorter).
constexpr size_t MAX_NAME_BYTES = 256;
constexpr size_t MAX_SYMBOL_BYTES = 16;
constexpr size_t MAX_DESCRIPTION_BYTES = 4096;
constexpr size_t MAX_METADATA_BYTES = 4096;
constexpr size_t MAX_ADMIN_PUBLIC_ADDRESS_BYTES = spark::SPARK_ADDRESS_ENCODED_BYTES;

/** Ticker: non-empty, ASCII Latin letters only (A–Z, a–z). */
bool SymbolIsAsciiLatinLettersOnly(const std::string& s)
{
    if (s.empty())
        return false;
    for (unsigned char c : s) {
        const bool upper = c >= 'A' && c <= 'Z';
        const bool lower = c >= 'a' && c <= 'z';
        if (!upper && !lower)
            return false;
    }
    return true;
}

} // namespace

namespace spark {

bool ParseAssetAmount(const std::string& value, int precision, CAmount& amount)
{
    if (precision < 0 || precision > 8 || value.empty())
        return false;

    std::string::size_type pos = 0;
    if (value[pos] == '0') {
        ++pos;
    } else if (value[pos] >= '1' && value[pos] <= '9') {
        while (pos < value.size() && value[pos] >= '0' && value[pos] <= '9')
            ++pos;
    } else {
        return false;
    }

    const std::string::size_type wholeEnd = pos;
    std::string::size_type fracBegin = pos;
    std::string::size_type fracEnd = pos;
    if (pos < value.size() && value[pos] == '.') {
        ++pos;
        fracBegin = pos;
        if (pos >= value.size() || value[pos] < '0' || value[pos] > '9')
            return false;
        while (pos < value.size() && value[pos] >= '0' && value[pos] <= '9')
            ++pos;
        fracEnd = pos;
    }

    int exponent = 0;
    if (pos < value.size() && (value[pos] == 'e' || value[pos] == 'E')) {
        ++pos;
        bool negative = false;
        if (pos < value.size() && (value[pos] == '+' || value[pos] == '-')) {
            negative = value[pos] == '-';
            ++pos;
        }
        if (pos >= value.size() || value[pos] < '0' || value[pos] > '9')
            return false;
        while (pos < value.size() && value[pos] >= '0' && value[pos] <= '9') {
            if (exponent > 18)
                return false;
            exponent = exponent * 10 + (value[pos] - '0');
            ++pos;
        }
        if (exponent > 18)
            return false;
        if (negative)
            exponent = -exponent;
    }
    if (pos != value.size())
        return false;

    const std::string::size_type fracLen = fracEnd - fracBegin;
    const std::uint64_t limit = static_cast<std::uint64_t>(MAX_ASSET_MONEY);
    std::uint64_t raw = 0;
    const auto addDigit = [&](unsigned digit) {
        const std::uint64_t ceiling = std::numeric_limits<std::uint64_t>::max();
        if (raw > ceiling / 10 || (raw == ceiling / 10 && digit > ceiling % 10))
            return false;
        raw = raw * 10 + digit;
        return true;
    };
    for (std::string::size_type i = 0; i < wholeEnd; ++i) {
        if (!addDigit(static_cast<unsigned>(value[i] - '0')))
            return false;
    }
    for (std::string::size_type i = fracBegin; i < fracEnd; ++i) {
        if (!addDigit(static_cast<unsigned>(value[i] - '0')))
            return false;
    }

    const int shift = exponent - static_cast<int>(fracLen) + precision;
    if (shift > 0) {
        for (int i = 0; i < shift; ++i) {
            if (raw > limit / 10)
                return false;
            raw *= 10;
        }
    } else if (shift < 0) {
        for (int i = 0; i < -shift; ++i) {
            if (raw % 10 != 0)
                return false;
            raw /= 10;
        }
    }
    if (raw > limit)
        return false;

    amount = static_cast<CAmount>(raw);
    return true;
}

namespace {

bool IsCanonicalOwnershipProof(
        const std::vector<unsigned char>& encoded,
        const OwnershipProof& proof)
{
    CDataStream canonical(SER_NETWORK, PROTOCOL_VERSION);
    canonical.reserve(OwnershipProof::memoryRequired());
    canonical << proof;
    return canonical.size() == encoded.size() &&
        std::equal(
            canonical.begin(), canonical.end(), encoded.begin(),
            [](char left, unsigned char right) {
                return static_cast<unsigned char>(left) == right;
            });
}

} // namespace

uint256 GetSpatsAssetBindHash(const CSparkAssetTxData& assetData)
{
    CSparkAssetTxData unsigned_data = assetData;
    unsigned_data.setOwnershipProof(std::vector<unsigned char>{});
    CHashWriter hashStream(SER_GETHASH, PROTOCOL_VERSION);
    hashStream << LABEL_SPATS_ASSET_BIND;
    hashStream << unsigned_data;
    return hashStream.GetHash();
}

uint256 GetSpatsAssetTransferReceiverHash(
    std::uint64_t assetType,
    const std::string& currentAdmin,
    const std::string& receiverAddress)
{
    CHashWriter hashStream(SER_GETHASH, PROTOCOL_VERSION);
    hashStream << LABEL_SPATS_ASSET_TRANSFER_RECEIVER;
    hashStream << assetType;
    hashStream << currentAdmin;
    hashStream << receiverAddress;
    return hashStream.GetHash();
}

Scalar GetSpatsAssetTransferReceiverM(
    std::uint64_t assetType,
    const std::string& currentAdmin,
    const std::string& receiverAddress)
{
    Scalar m;
    m.SetHex(GetSpatsAssetTransferReceiverHash(assetType, currentAdmin, receiverAddress).GetHex());
    return m;
}

std::string EncodeSpatsAssetReceiveData(
    const std::string& address,
    const std::vector<unsigned char>& proof)
{
    return address + ":" + HexStr(proof);
}

bool ParseSpatsAssetReceiveData(
    const std::string& data,
    std::string& address,
    std::vector<unsigned char>& proof)
{
    const auto pos = data.rfind(':');
    if (pos == std::string::npos || pos == 0 || pos + 1 == data.size())
        return false;
    std::string parsedAddress = data.substr(0, pos);
    const std::string hex = data.substr(pos + 1);
    if (!IsValidAssetAdminAddress(parsedAddress) || !IsHex(hex))
        return false;
    std::vector<unsigned char> parsedProof = ParseHex(hex);
    if (parsedProof.empty())
        return false;
    address = std::move(parsedAddress);
    proof = std::move(parsedProof);
    return true;
}

bool VerifySparkAddressOwnership(
    const Address& address,
    const Scalar& message,
    OwnershipProof& proof)
{
    try {
        return address.verify_own(message, proof);
    } catch (const std::bad_alloc&) {
        throw;
    } catch (const std::exception&) {
        return false;
    }
}

bool VerifySpatsAssetReceiverProof(
    std::uint64_t assetType,
    const std::string& currentAdmin,
    const std::string& dest,
    const std::vector<unsigned char>& proofBytes)
{
    if (!IsValidAssetAdminAddress(dest) || proofBytes.empty())
        return false;

    Address sparkAddr(Params::get_default());
    bool isSpark = false;
    try {
        isSpark = sparkAddr.decode(dest) == GetNetworkType();
    } catch (const std::bad_alloc&) {
        throw;
    } catch (const std::exception&) {
    }
    if (isSpark) {
        try {
            CDataStream stream(proofBytes, SER_NETWORK, PROTOCOL_VERSION);
            OwnershipProof proof;
            stream >> proof;
            if (!stream.empty() || !IsCanonicalOwnershipProof(proofBytes, proof))
                return false;
            return VerifySparkAddressOwnership(
                sparkAddr,
                GetSpatsAssetTransferReceiverM(assetType, currentAdmin, dest),
                proof);
        } catch (const std::bad_alloc&) {
            throw;
        } catch (const std::exception&) {
            return false;
        }
    }

    const CBitcoinAddress address(dest);
    CKeyID keyID;
    if (!address.IsValid() || !address.GetKeyID(keyID))
        return false;
    std::string error;
    return CHashSigner::VerifyHash(
        GetSpatsAssetTransferReceiverHash(assetType, currentAdmin, dest),
        keyID,
        proofBytes,
        error);
}

bool IsValidAssetAdminAddress(const std::string& address)
{
    if (address.empty())
        return false;
    spark::Address addr(spark::Params::get_default());
    try {
        if (addr.decode(address) == spark::GetNetworkType())
            return true;
    } catch (const std::exception&) {
    }
    CBitcoinAddress bitcoin(address);
    CKeyID keyID;
    return bitcoin.IsValid() && bitcoin.GetKeyID(keyID);
}

CSparkAssetDBEntry::CSparkAssetDBEntry(const CSparkAssetTxData& assetTxData_)
    : assetKind(static_cast<uint8_t>(assetTxData_.getAssetKind())),
      identifier(assetTxData_.getIdentifier()),
      name(assetTxData_.getName()),
      symbol(assetTxData_.getSymbol()),
      description(assetTxData_.getDescription()),
      metadata(assetTxData_.getMetadata()),
      adminPublicAddress(assetTxData_.getAdminPublicAddress()),
      precision(assetTxData_.getPrecision()),
      maxSupply(assetTxData_.getMaxSupply())
{
}

CSparkAssetTxData::CSparkAssetTxData(std::uint32_t version_,
                                     AssetKind assetKind_,
                                     std::uint64_t identifier_,
                                     std::string name_,
                                     std::string symbol_,
                                     std::string description_,
                                     std::string metadata_,
                                     std::string adminPublicAddress_,
                                     uint8_t precision_,
                                     std::uint64_t maxSupply_)
    : version(version_),
      assetKind(assetKind_),
      identifier(identifier_),
      name(std::move(name_)),
      symbol(std::move(symbol_)),
      description(std::move(description_)),
      metadata(std::move(metadata_)),
      adminPublicAddress(std::move(adminPublicAddress_)),
      precision(precision_),
      maxSupply(maxSupply_)
{
    if (!Verify())
        throw std::invalid_argument("CSparkAssetTxData: asset internals verification failed");
}

void CSparkAssetTxData::setDataFromDBentry(const CSparkAssetDBEntry& dbEntry) {
      assetKind = (AssetKind)dbEntry.assetKind;
      identifier = dbEntry.identifier;

      if (!isNameModify())
          name = dbEntry.name;
      symbol = dbEntry.symbol;
      if (!isDescriptionModify())
          description = dbEntry.description;
      if (!isMetadataModify())
          metadata = dbEntry.metadata;
      adminPublicAddress = dbEntry.adminPublicAddress;
      precision = dbEntry.precision;
      maxSupply = dbEntry.maxSupply;
}


spark::Address CSparkAssetTxData::getAdminSparkAddress() const
{
    if (!isValidSparkAddress())
        throw std::invalid_argument("CSparkAssetTxData: adminPublicAddress is not a valid Spark address");
    spark::Address addr(spark::Params::get_default());
    addr.decode(adminPublicAddress);
    return addr;
}

CBitcoinAddress CSparkAssetTxData::getAdminBitcoinAddress() const
{
    if (!isValidRegularAddress())
        throw std::invalid_argument("CSparkAssetTxData: adminPublicAddress is not a valid regular address");
    return CBitcoinAddress(adminPublicAddress);
}

bool CSparkAssetTxData::isValidSparkAddress() const
{
    return isValidSparkAddress(adminPublicAddress);
}

bool CSparkAssetTxData::isValidSparkAddress(const std::string& address) const
{
    const spark::Params* params = spark::Params::get_default();
    unsigned char network = spark::GetNetworkType();
    spark::Address addr(params);
    try {
        unsigned char coinNetwork = addr.decode(address);
        return network == coinNetwork;
    } catch (const std::exception&) {
        return false;
    }
}

bool CSparkAssetTxData::isValidRegularAddress() const
{
    CBitcoinAddress addr(adminPublicAddress);
    CKeyID keyID;
    return addr.IsValid() && addr.GetKeyID(keyID);
}

void CSparkAssetTxData::validateAdminPublicAddress() const
{
    if (adminPublicAddress.empty())
        throw std::invalid_argument("CSparkAssetTxData: adminPublicAddress cannot be empty");
    if (isValidSparkAddress())
        return;
    if (isValidRegularAddress())
        return;
    throw std::invalid_argument("CSparkAssetTxData: adminPublicAddress is not a valid Spark or regular address");
}

bool CSparkAssetTxData::Verify() const
{
    std::string error;
    return Verify(error);
}

bool CSparkAssetTxData::Verify(std::string& error) const
{
    if (name.size() > MAX_NAME_BYTES) {
    	error = "Name too long";
        return false;
    }
    if (symbol.size() > MAX_SYMBOL_BYTES) {
        error = "Symbol too long";
        return false;
    }
    if (!SymbolIsAsciiLatinLettersOnly(symbol)) {
        error = "Symbol contains unsupported characters.";
        return false;
    }
    if (description.size() > MAX_DESCRIPTION_BYTES) {
        error = "Description too long";
        return false;
    }
    if (metadata.size() > MAX_METADATA_BYTES) {
     	error = "Metadata too long";
        return false;
    }
    if (adminPublicAddress.size() > MAX_ADMIN_PUBLIC_ADDRESS_BYTES) {
     	error = "Private address too long";
        return false;
    }
    if (maxSupply > static_cast<std::uint64_t>(MAX_ASSET_MONEY)) {
     	error = "Maximum money too high";
        return false;
    }
    if (assetKind != AssetKind::Fungible && assetKind != AssetKind::NonFungible) {
        error = "Unknown asset kind";
        return false;
    }
    if (assetKind == AssetKind::Fungible && identifier != 0) {
     	error = "Identifier should be 0 for fungible asset";
        return false;
    }

    if (assetKind == AssetKind::NonFungible && identifier == 0) {
     	error = "Identifier should be non-zero for non-fungible asset";
        return false;
    }


    if (precision > 8) {
     	error = "Precision too large for fungible asset";
        return false;
    }

    try {
        validateAdminPublicAddress();
    } catch (const std::invalid_argument&) {
        error = "Invalid address!";
        return false;
    }
    if (isTransfer() && !IsValidAssetAdminAddress(transferPublicAddress)) {
        error = "Invalid transfer address!";
        return false;
    }
    if (isTransfer() && receiverOwnershipProof.empty()) {
        error = "Missing receiver ownership proof";
        return false;
    }
    return true;
}

void CSparkAssetTxData::setReceiverProof(std::vector<unsigned char> receiverOwnershipProof_)
{
    receiverOwnershipProof = std::move(receiverOwnershipProof_);
}

void CSparkAssetTxData::setReceiverProof(const spark::OwnershipProof& proof)
{
    CDataStream serialized(SER_NETWORK, PROTOCOL_VERSION);
    serialized << proof;
    receiverOwnershipProof.assign(serialized.begin(), serialized.end());
}

void CSparkAssetTxData::setOwnershipProof(std::vector<unsigned char> ownershipProof_)
{
    ownershipProof = std::move(ownershipProof_);
}

void CSparkAssetTxData::setOwnershipProof(const spark::OwnershipProof& proof)
{
    CDataStream serialized(SER_NETWORK, PROTOCOL_VERSION);
    serialized << proof;
    ownershipProof.assign(serialized.begin(), serialized.end());
}

bool VerifySpatsAssetAdminProof(
    const std::string& admin,
    const Scalar& sparkMessage,
    const uint256& transparentHash,
    const std::vector<unsigned char>& proofBytes)
{
    if (!IsValidAssetAdminAddress(admin) || proofBytes.empty())
        return false;

    Address sparkAddr(Params::get_default());
    bool isSpark = false;
    try {
        isSpark = sparkAddr.decode(admin) == GetNetworkType();
    } catch (const std::bad_alloc&) {
        throw;
    } catch (const std::exception&) {
    }
    if (isSpark) {
        try {
            CDataStream stream(proofBytes, SER_NETWORK, PROTOCOL_VERSION);
            OwnershipProof proof;
            stream >> proof;
            if (!stream.empty() || !IsCanonicalOwnershipProof(proofBytes, proof))
                return false;
            return VerifySparkAddressOwnership(sparkAddr, sparkMessage, proof);
        } catch (const std::bad_alloc&) {
            throw;
        } catch (const std::exception&) {
            return false;
        }
    }

    const CBitcoinAddress address(admin);
    CKeyID keyID;
    if (!address.IsValid() || !address.GetKeyID(keyID))
        return false;
    std::string error;
    return CHashSigner::VerifyHash(transparentHash, keyID, proofBytes, error);
}

void CSparkAssetTxData::setOperationType(OperationType operationType_)
{
    this->operationType = (uint8_t)operationType_;
}
}
