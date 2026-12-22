// Copyright (c) 2018-2026 The Dash Core developers
// Copyright (c) 2026 The Firo Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bls/bls.h>

#include <bls/legacy.h>
#include <crypto/common.h>
#include <crypto/sha256.h>
#include <random.h>
#include <support/cleanse.h>
#include <tinyformat.h>

#include <blst_aux.h>

#include <algorithm>
#include <assert.h>
#include <set>
#include <string.h>

namespace {

const std::string BASIC_SCHEME_DST{"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_"};

blst_p2 HashToG2(const uint256& hash, const bool fLegacy)
{
    blst_p2 point;
    if (fLegacy) {
        bls_legacy::HashToG2(point, hash.begin());
    } else {
        blst_hash_to_g2(&point, hash.begin(), hash.size(), (const uint8_t*)BASIC_SCHEME_DST.data(), BASIC_SCHEME_DST.size(), nullptr, 0);
    }
    return point;
}

const blst_scalar ZERO_SCALAR{};

//! The number of a secret key, which is zero for a key that was never set
const blst_scalar& Scalar(const CBLSSecretScalar& secret)
{
    return secret.empty() ? ZERO_SCALAR : secret.front();
}

//! A 32-byte big-endian number modulo the group order
blst_scalar ScalarFromBytes(const uint8_t* bytes)
{
    blst_scalar scalar;
    blst_scalar_from_be_bytes(&scalar, bytes, 32);
    return scalar;
}

bool OnCurve(const blst_p1& point)
{
    return blst_p1_is_inf(&point) || blst_p1_on_curve(&point);
}

bool InG1(const blst_p1& point)
{
    return blst_p1_is_inf(&point) || (blst_p1_on_curve(&point) && blst_p1_in_g1(&point));
}

/**
 * Anyone can register a masternode with a public key that is not in G1, and the old library's
 * results for such keys decide whether a quorum commitment is valid. For points on the curve its
 * sum is the group law; its multiple is that only for points of the subgroup.
 */
void Add(blst_p1& sum, const blst_p1& point)
{
    if (OnCurve(sum) && OnCurve(point)) {
        blst_p1_add_or_double(&sum, &sum, &point);
    } else {
        bls_legacy::Add(sum, point);
    }
}

void Add(blst_p2& sum, const blst_p2& point)
{
    blst_p2_add_or_double(&sum, &sum, &point);
}

// Multiplication by a number that is no secret, below the group order
blst_p1 Multiply(const blst_p1& point, const blst_scalar& scalar)
{
    if (!InG1(point)) {
        return bls_legacy::Multiply(point, scalar);
    }
    blst_p1 ret;
    blst_p1_mult(&ret, &point, scalar.b, 256);
    return ret;
}

// Signatures are only multiplied to make new ones, so the old library's results for points
// outside of G2 do not matter.
blst_p2 Multiply(const blst_p2& point, const blst_scalar& scalar)
{
    blst_p2 ret;
    blst_p2_unchecked_mult(&ret, &point, scalar.b, 256);
    return ret;
}

/**
 * Checks e(g1, sig) == e(pk_1, H(m_1)) * e(pk_2, H(m_2)) * ...
 *
 * Whether the points are on the curve and in the subgroup is not checked, as it never was: with an
 * infinite signature an infinite public key verifies, and so does one with a zero y coordinate.
 * A stricter check changes which blocks are valid.
 */
class SignatureCheck
{
    std::vector<blst_p1_affine> vecG1;
    std::vector<blst_p2_affine> vecG2;

    void AddPair(const blst_p1_affine& g1, const blst_p2& g2)
    {
        // a pairing with infinity is one
        if (blst_p1_affine_is_inf(&g1) || blst_p2_is_inf(&g2)) {
            return;
        }
        vecG1.push_back(g1);
        blst_p2_to_affine(&vecG2.emplace_back(), &g2);
    }

public:
    explicit SignatureCheck(const blst_p2& sig)
    {
        AddPair(BLS12_381_NEG_G1, sig);
    }

    void Add(const blst_p1& pubKey, const uint256& hash, const bool fLegacy)
    {
        blst_p1_affine g1;
        blst_p1_to_affine(&g1, &pubKey);
        AddPair(g1, HashToG2(hash, fLegacy));
    }

    bool Verify() const
    {
        if (vecG1.empty()) {
            return true;
        }
        // a null pointer after the first one means that the points are contiguous
        const blst_p1_affine* const g1[]{vecG1.data(), nullptr};
        const blst_p2_affine* const g2[]{vecG2.data(), nullptr};
        blst_fp12 product;
        blst_miller_loop_n(&product, g2, g1, vecG1.size());
        blst_final_exp(&product, &product);
        return blst_fp12_is_one(&product);
    }
};

//! An encoded public key and the point that belongs to it: its own or the one of a signature
template <typename Point>
using SecureTerms = std::vector<std::pair<std::array<uint8_t, BLS_CURVE_PUBKEY_SIZE>, const Point*>>;

/**
 * The sum of the points, each multiplied by a factor that depends on all of the public keys, so
 * that a signer gains nothing from choosing its key after it saw the others.
 */
template <typename Point>
Point SecureAggregate(SecureTerms<Point> sorted)
{
    std::sort(sorted.begin(), sorted.end(), [](const auto& a, const auto& b) { return a.first < b.first; });

    CSHA256 hasher;
    for (const auto& p : sorted) {
        hasher.Write(p.first.data(), p.first.size());
    }
    uint8_t preimage[4 + CSHA256::OUTPUT_SIZE];
    hasher.Finalize(preimage + 4);

    Point sum{};
    for (size_t i = 0; i < sorted.size(); ++i) {
        uint8_t factor[CSHA256::OUTPUT_SIZE];
        WriteBE32(preimage, i);
        CSHA256().Write(preimage, sizeof(preimage)).Finalize(factor);
        Add(sum, Multiply(*sorted[i].second, ScalarFromBytes(factor)));
    }
    return sum;
}
} // namespace

bool BLSDecode(uint256& out, const uint8_t* bytes, const bool fLegacy)
{
    memcpy(out.begin(), bytes, out.size());
    return true;
}

bool BLSDecode(CBLSSecretScalar& out, const uint8_t* bytes, const bool fLegacy)
{
    out.resize(1);
    if (fLegacy) {
        // reduced modulo the group order
        blst_scalar_from_be_bytes(&out.front(), bytes, BLS_CURVE_SECKEY_SIZE);
        return true;
    }
    // The group order itself is accepted
    static const uint8_t order[BLS_CURVE_SECKEY_SIZE] = {
        0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48, 0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1, 0xd8, 0x05,
        0x53, 0xbd, 0xa4, 0x02, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01};
    if (memcmp(bytes, order, sizeof(order)) > 0) {
        return false;
    }
    blst_scalar_from_bendian(&out.front(), bytes);
    return true;
}

bool BLSDecode(blst_p1& out, const uint8_t* bytes, const bool fLegacy)
{
    if (fLegacy) {
        return bls_legacy::Decode(out, bytes);
    }
    blst_p1_affine point;
    if (blst_p1_uncompress(&point, bytes) != BLST_SUCCESS || !blst_p1_affine_in_g1(&point)) {
        return false;
    }
    blst_p1_from_affine(&out, &point);
    return true;
}

bool BLSDecode(blst_p2& out, const uint8_t* bytes, const bool fLegacy)
{
    if (fLegacy) {
        return bls_legacy::Decode(out, bytes);
    }
    blst_p2_affine point;
    if (blst_p2_uncompress(&point, bytes) != BLST_SUCCESS || !blst_p2_affine_in_g2(&point)) {
        return false;
    }
    blst_p2_from_affine(&out, &point);
    return true;
}

void BLSEncode(uint8_t* bytes, const uint256& in, const bool fLegacy)
{
    memcpy(bytes, in.begin(), in.size());
}

void BLSEncode(uint8_t* bytes, const CBLSSecretScalar& in, const bool fLegacy)
{
    blst_bendian_from_scalar(bytes, &Scalar(in));
}

void BLSEncode(uint8_t* bytes, const blst_p1& in, const bool fLegacy)
{
    if (fLegacy) {
        bls_legacy::Encode(bytes, in);
    } else {
        blst_p1_compress(bytes, &in);
    }
}

void BLSEncode(uint8_t* bytes, const blst_p2& in, const bool fLegacy)
{
    if (fLegacy) {
        bls_legacy::Encode(bytes, in);
    } else {
        blst_p2_compress(bytes, &in);
    }
}

CBLSId::CBLSId(const uint256& nHash) : CBLSWrapper<uint256, BLS_CURVE_ID_SIZE, CBLSId>()
{
    impl = nHash;
    fValid = true;
    cachedHash.SetNull();
}

void CBLSSecretKey::AggregateInsecure(const CBLSSecretKey& o)
{
    assert(IsValid() && o.IsValid());
    impl = AggregateInsecure({*this, o}).impl;
    cachedHash.SetNull();
}

CBLSSecretKey CBLSSecretKey::AggregateInsecure(const std::vector<CBLSSecretKey>& sks)
{
    if (sks.empty()) {
        return CBLSSecretKey();
    }

    CBLSSecretKey ret;
    ret.impl.resize(1);
    for (auto& sk : sks) {
        blst_sk_add_n_check(&ret.impl.front(), &ret.impl.front(), &Scalar(sk.impl));
    }
    ret.fValid = true;
    ret.cachedHash.SetNull();
    return ret;
}

#ifndef BUILD_BITCOIN_INTERNAL
void CBLSSecretKey::MakeNewKey()
{
    unsigned char buf[32];
    do {
        GetStrongRandBytes(buf, sizeof(buf));
    } while (!BLSDecode(impl, buf, false)); // not reduced, to be uniform
    memory_cleanse(buf, sizeof(buf));
    fValid = true;
    cachedHash.SetNull();
}
#endif

bool CBLSSecretKey::SecretKeyShare(const std::vector<CBLSSecretKey>& msk, const CBLSId& _id)
{
    fValid = false;
    cachedHash.SetNull();

    if (!_id.IsValid() || msk.size() < 2) {
        return false;
    }

    for (const CBLSSecretKey& sk : msk) {
        if (!sk.IsValid()) {
            return false;
        }
    }

    // The polynomial with these coefficients, evaluated at the id
    const blst_scalar x{ScalarFromBytes(_id.impl.begin())};
    CBLSSecretScalar y(msk.back().impl);
    for (size_t i = msk.size() - 1; i-- > 0;) {
        blst_sk_mul_n_check(&y.front(), &y.front(), &x);
        blst_sk_add_n_check(&y.front(), &y.front(), &Scalar(msk[i].impl));
    }
    impl = std::move(y);

    fValid = true;
    cachedHash.SetNull();
    return true;
}

CBLSPublicKey CBLSSecretKey::GetPublicKey() const
{
    if (!IsValid()) {
        return CBLSPublicKey();
    }

    CBLSPublicKey pubKey;
    blst_sk_to_pk_in_g1(&pubKey.impl, &Scalar(impl));
    pubKey.fValid = true;
    pubKey.cachedHash.SetNull();
    return pubKey;
}

CBLSSignature CBLSSecretKey::Sign(const uint256& hash) const
{
    if (!IsValid()) {
        return CBLSSignature();
    }

    CBLSSignature sigRet;
    const blst_p2 point{HashToG2(hash, fLegacy)};
    blst_sign_pk_in_g1(&sigRet.impl, &point, &Scalar(impl));

    sigRet.fValid = true;
    sigRet.cachedHash.SetNull();

    return sigRet;
}

void CBLSPublicKey::AggregateInsecure(const CBLSPublicKey& o)
{
    assert(IsValid() && o.IsValid());
    Add(impl, o.impl);
    cachedHash.SetNull();
}

CBLSPublicKey CBLSPublicKey::AggregateInsecure(const std::vector<CBLSPublicKey>& pks, const bool fLegacy)
{
    if (pks.empty()) {
        return CBLSPublicKey();
    }

    CBLSPublicKey ret;
    for (auto& pk : pks) {
        Add(ret.impl, pk.impl);
    }
    ret.fValid = true;
    ret.cachedHash.SetNull();
    return ret;
}

bool CBLSPublicKey::PublicKeyShare(const std::vector<CBLSPublicKey>& mpk, const CBLSId& _id)
{
    fValid = false;
    cachedHash.SetNull();

    if (!_id.IsValid() || mpk.size() < 2) {
        return false;
    }

    for (const CBLSPublicKey& pk : mpk) {
        if (!pk.IsValid()) {
            return false;
        }
    }

    // The polynomial with these coefficients, evaluated at the id
    const blst_scalar x{ScalarFromBytes(_id.impl.begin())};
    blst_p1 y{mpk.back().impl};
    for (size_t i = mpk.size() - 1; i-- > 0;) {
        y = Multiply(y, x);
        Add(y, mpk[i].impl);
    }
    impl = y;

    fValid = true;
    cachedHash.SetNull();
    return true;
}

bool CBLSPublicKey::DHKeyExchange(const CBLSSecretKey& sk, const CBLSPublicKey& pk)
{
    fValid = false;
    cachedHash.SetNull();

    if (!sk.IsValid() || !pk.IsValid()) {
        return false;
    }
    if (InG1(pk.impl)) {
        blst_p1_mult(&impl, &pk.impl, Scalar(sk.impl).b, 256);
    } else if (!OnCurve(pk.impl)) {
        // The old library accepted such a key, so a DKG with its owner goes on. Its product would
        // tell something about the secret key.
        impl = {};
    } else {
        // the old library threw
        return false;
    }
    fValid = true;
    cachedHash.SetNull();
    return true;
}

void CBLSSignature::AggregateInsecure(const CBLSSignature& o)
{
    assert(IsValid() && o.IsValid());
    Add(impl, o.impl);
    cachedHash.SetNull();
}

CBLSSignature CBLSSignature::AggregateInsecure(const std::vector<CBLSSignature>& sigs, const bool fLegacy)
{
    if (sigs.empty()) {
        return CBLSSignature();
    }

    CBLSSignature ret;
    for (auto& sig : sigs) {
        Add(ret.impl, sig.impl);
    }
    ret.fValid = true;
    ret.cachedHash.SetNull();
    return ret;
}

CBLSSignature CBLSSignature::AggregateSecure(const std::vector<CBLSSignature>& sigs,
                                             const std::vector<CBLSPublicKey>& pks,
                                             const uint256& hash,
                                             const bool fLegacy)
{
    if (sigs.size() != pks.size() || sigs.empty()) {
        return CBLSSignature();
    }

    SecureTerms<blst_p2> terms(pks.size());
    for (size_t i = 0; i < pks.size(); ++i) {
        BLSEncode(terms[i].first.data(), pks[i].impl, fLegacy);
        terms[i].second = &sigs[i].impl;
    }

    CBLSSignature ret;
    ret.impl = SecureAggregate(std::move(terms));
    ret.fValid = true;
    ret.cachedHash.SetNull();
    return ret;
}

void CBLSSignature::SubInsecure(const CBLSSignature& o)
{
    assert(IsValid() && o.IsValid());
    blst_p2 negated{o.impl};
    blst_p2_cneg(&negated, true);
    Add(impl, negated);
    cachedHash.SetNull();
}

bool CBLSSignature::VerifyInsecure(const CBLSPublicKey& pubKey, const uint256& hash) const
{
    if (!IsValid() || !pubKey.IsValid()) {
        return false;
    }

    SignatureCheck check{impl};
    check.Add(pubKey.impl, hash, fLegacy);
    return check.Verify();
}

bool CBLSSignature::VerifyInsecureAggregated(const std::vector<CBLSPublicKey>& pubKeys, const std::vector<uint256>& hashes) const
{
    if (!IsValid()) {
        return false;
    }
    assert(!pubKeys.empty() && !hashes.empty() && pubKeys.size() == hashes.size());

    // The basic scheme is only secure for an aggregate over distinct messages
    if (!fLegacy && std::set<uint256>(hashes.begin(), hashes.end()).size() != hashes.size()) {
        return false;
    }

    SignatureCheck check{impl};
    for (size_t i = 0; i < pubKeys.size(); i++) {
        if (!pubKeys[i].IsValid()) {
            return false;
        }
        check.Add(pubKeys[i].impl, hashes[i], fLegacy);
    }
    return check.Verify();
}

bool CBLSSignature::VerifySecureAggregated(const std::vector<CBLSPublicKey>& pks, const uint256& hash) const
{
    if (pks.empty()) {
        return false;
    }

    SecureTerms<blst_p1> terms(pks.size());
    for (size_t i = 0; i < pks.size(); ++i) {
        BLSEncode(terms[i].first.data(), pks[i].impl, fLegacy);
        terms[i].second = &pks[i].impl;
    }

    SignatureCheck check{impl};
    check.Add(SecureAggregate(std::move(terms)), hash, fLegacy);
    return check.Verify();
}

bool CBLSSignature::Recover(const std::vector<CBLSSignature>& sigs, const std::vector<CBLSId>& ids)
{
    fValid = false;
    cachedHash.SetNull();

    if (sigs.size() < 2 || sigs.size() != ids.size()) {
        return false;
    }

    std::vector<blst_scalar> x;
    x.reserve(ids.size());
    for (size_t i = 0; i < sigs.size(); i++) {
        if (!sigs[i].IsValid() || !ids[i].IsValid()) {
            return false;
        }
        x.push_back(ScalarFromBytes(ids[i].impl.begin()));
    }

    // Lagrange interpolation at zero: the share of x[i] is multiplied by the product of all
    // x[j] / (x[j] - x[i]) with j != i, which is a / b for
    // a = the product of all x[j], b = x[i] * the product of all (x[j] - x[i]) with j != i
    blst_scalar a{x[0]};
    for (size_t i = 1; i < x.size(); i++) {
        blst_sk_mul_n_check(&a, &a, &x[i]);
    }
    if (a == ZERO_SCALAR) {
        return false;
    }

    blst_p2 sum{};
    for (size_t i = 0; i < x.size(); i++) {
        blst_scalar b{x[i]};
        for (size_t j = 0; j < x.size(); j++) {
            if (j == i) continue;
            blst_scalar v;
            blst_sk_sub_n_check(&v, &x[j], &x[i]);
            if (v == ZERO_SCALAR) {
                // two shares of the same id
                return false;
            }
            blst_sk_mul_n_check(&b, &b, &v);
        }
        blst_sk_inverse(&b, &b);
        blst_sk_mul_n_check(&b, &a, &b);
        Add(sum, Multiply(sigs[i].impl, b));
    }
    impl = sum;

    fValid = true;
    cachedHash.SetNull();
    return true;
}
