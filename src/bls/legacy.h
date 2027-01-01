// Copyright (c) 2021-2026 The Dash Core developers
// Copyright (c) 2026 The Firo Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef DASH_CRYPTO_BLS_LEGACY_H
#define DASH_CRYPTO_BLS_LEGACY_H

#include <blst.h>

#include <cstdint>

/**
 * The legacy BLS scheme, which is the one the Firo chain uses: its encoding of points and its
 * mapping of messages to the curve, both older than the IETF drafts.
 *
 * Blocks were validated with bls-signatures 1.1.0, so consensus depends on this code giving the
 * results of that library for every input, malformed ones included. src/test/bls_legacy_tests.cpp
 * has answers recorded from it.
 */
namespace bls_legacy {

/** The point that a 32-byte message hash is signed as. */
void HashToG2(blst_p2& out, const uint8_t* hash);

/**
 * Decode 48 bytes of a public key or 96 bytes of a signature. False only for a malformed infinity:
 * infinity itself, points outside of the prime order subgroup and x coordinates of no point at all
 * decode, and it is up to the pairing to reject them.
 */
bool Decode(blst_p1& out, const uint8_t* bytes);
bool Decode(blst_p2& out, const uint8_t* bytes);

void Encode(uint8_t* bytes, const blst_p1& in);
void Encode(uint8_t* bytes, const blst_p2& in);

/**
 * The sum and the multiple that bls-signatures 1.1.0 computed. Only needed where they are not the
 * group law: a sum with a point that is not on the curve, and a multiple of a point that is not in
 * the prime order subgroup. The scalar is below the group order.
 */
void Add(blst_p1& sum, const blst_p1& point);
blst_p1 Multiply(const blst_p1& point, const blst_scalar& scalar);

} // namespace bls_legacy

#endif // DASH_CRYPTO_BLS_LEGACY_H
