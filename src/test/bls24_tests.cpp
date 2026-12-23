// Copyright (c) 2026 The Firo Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bls24/bls24.h>

#include "bls/bls.h"
#include "test/test_bitcoin.h"
#include "utilstrencodings.h"

#include <boost/test/unit_test.hpp>

#include <array>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(bls24_tests, BasicTestingSetup)

// Case signatures/sign/00 of the library's published vectors. The library is
// built in depends without its own tests, so this checks that build. bls-dash
// holds another version of RELIC: using both here checks that they stay apart.
BOOST_AUTO_TEST_CASE(bls24_known_answer)
{
    CBLSSecretKey oldKey;
    oldKey.MakeNewKey();
    const uint256 oldHash = uint256S("01");
    const CBLSSignature oldSig = oldKey.Sign(oldHash);

    std::array<uint8_t, bls24::SCALAR_SIZE> secret{};
    secret.back() = 1;
    const std::vector<unsigned char> message = ParseHex("9f648f5d813a2e9a7b6dc583745e9f3807abda5c244fb5d08f2bc3f01265a62a");
    BOOST_REQUIRE_EQUAL(message.size(), bls24::Bytes32::SIZE);
    const bls24::Bytes32 hash(message.data());

    const bls24::G1 sig = bls24::Sign(secret.data(), hash);
    std::array<uint8_t, bls24::G1_SIZE> encoded;
    sig.Encode(encoded.data());
    BOOST_CHECK_EQUAL(HexStr(encoded.begin(), encoded.end()),
        "a466dc06147861fa3535d1c2282376d7c46185b1163265f784defaee54baa537"
        "24ae2c99073ce81e0ecd97357a242708d0e4aa79a091290619e4854d9130fa82");

    const bls24::G2 pubkey = bls24::PublicKeyOf(secret.data());
    BOOST_CHECK(bls24::Verify(pubkey, hash, sig));
    BOOST_CHECK(!bls24::Verify(pubkey, bls24::Bytes32(oldHash.begin()), sig));

    BOOST_CHECK(oldSig.VerifyInsecure(oldKey.GetPublicKey(), oldHash));
}

BOOST_AUTO_TEST_SUITE_END()
