// Copyright (c) 2026 The Firo Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <secp384r1.h>

#include "data/secp384r1_ecdh.json.h"
#include "data/secp384r1_ecdsa.json.h"
#include "test/test_bitcoin.h"
#include "utilstrencodings.h"

#include <univalue.h>

#include <openssl/sha.h>

#include <string>
#include <vector>

#include <boost/test/unit_test.hpp>

extern UniValue read_json(const std::string& jsondata);

namespace {

const std::string N_HEX = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973";
const std::string P_HEX = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff";

std::vector<unsigned char> Sha384(const std::vector<unsigned char>& data)
{
    std::vector<unsigned char> hash(SHA384_DIGEST_LENGTH);
    SHA384(data.data(), data.size(), hash.data());
    return hash;
}

std::vector<unsigned char> Sha384(const std::string& str)
{
    return Sha384(std::vector<unsigned char>(str.begin(), str.end()));
}

// a - b for 48-byte big-endian integers, a >= b.
std::vector<unsigned char> Sub48(const std::vector<unsigned char>& a, const std::vector<unsigned char>& b)
{
    std::vector<unsigned char> out(48);
    int borrow = 0;
    for (int i = 47; i >= 0; --i) {
        int diff = a[i] - b[i] - borrow;
        borrow = diff < 0;
        out[i] = diff + 256 * borrow;
    }
    return out;
}

std::vector<unsigned char> SerializePubkey(const secp384r1_pubkey& pubkey, bool compressed)
{
    std::vector<unsigned char> out(97);
    size_t len = out.size();
    BOOST_REQUIRE(secp384r1_ec_pubkey_serialize(out.data(), &len, &pubkey, compressed));
    out.resize(len);
    return out;
}

bool Verify(const std::vector<unsigned char>& sig96, const std::vector<unsigned char>& hash, const secp384r1_pubkey& pubkey)
{
    secp384r1_ecdsa_signature sig;
    return sig96.size() == 96 && secp384r1_ecdsa_signature_parse_compact(&sig, sig96.data()) && secp384r1_ecdsa_verify(&sig, hash.data(), &pubkey);
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(secp384r1_tests, BasicTestingSetup)

// RFC 6979 appendix A.2.6: P-384 with SHA-384.
BOOST_AUTO_TEST_CASE(rfc6979_vectors)
{
    const std::vector<unsigned char> seckey = ParseHex("6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d896d5724e4c70a825f872c9ea60d2edf5");
    const std::vector<unsigned char> expected_pub = ParseHex("04"
        "ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c64def8f0ea9055866064a254515480bc13"
        "8015d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9f54ca84b3f1c9db1288b231c3ae0d4fe7344fd2533264720");
    const std::vector<unsigned char> n = ParseHex(N_HEX);
    const struct {
        std::string msg;
        std::string r;
        std::string s;
    } vectors[] = {
        {"sample",
         "94edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa73d64c4ea95ad133c81a648152e44acf96e36dd1e80fabe46",
         "99ef4aeb15f178cea1fe40db2603138f130e740a19624526203b6351d0a3a94fa329c145786e679e7b82c71a38628ac8"},
        {"test",
         "8203b63d3c853e8d77227fb377bcf7b7b772e97892a80f36ab775d509d7a5feb0542a7f0812998da8f1dd3ca3cf023db",
         "ddd0760448d42d8a43af45af836fce4de8be06b485e9b61b827c2f13173923e06a739f040649a667bf3b828246baa5a5"},
    };

    secp384r1_pubkey pubkey;
    BOOST_REQUIRE(secp384r1_ec_pubkey_create(&pubkey, seckey.data()));
    BOOST_CHECK(SerializePubkey(pubkey, false) == expected_pub);

    for (const auto& v : vectors) {
        std::vector<unsigned char> hash = Sha384(v.msg);
        const std::vector<unsigned char> expected_sig = ParseHex(v.r + v.s);
        secp384r1_ecdsa_signature sig;
        std::vector<unsigned char> sig96(96);
        BOOST_REQUIRE(secp384r1_ecdsa_sign(&sig, hash.data(), seckey.data()));
        secp384r1_ecdsa_signature_serialize_compact(sig96.data(), &sig);
        BOOST_CHECK(sig96 == expected_sig);
        BOOST_CHECK(secp384r1_ecdsa_verify(&sig, hash.data(), &pubkey));

        // n - s is valid too.
        const std::vector<unsigned char> s(expected_sig.begin() + 48, expected_sig.end());
        const std::vector<unsigned char> neg_s = Sub48(n, s);
        std::copy(neg_s.begin(), neg_s.end(), sig96.begin() + 48);
        BOOST_CHECK(Verify(sig96, hash, pubkey));

        // Another hash, or another r, is not.
        hash[47] ^= 1;
        BOOST_CHECK(!Verify(sig96, hash, pubkey));
        hash[47] ^= 1;
        sig96[47] ^= 1;
        BOOST_CHECK(!Verify(sig96, hash, pubkey));
    }
}

BOOST_AUTO_TEST_CASE(wycheproof_ecdsa)
{
    UniValue tests = read_json(std::string(json_tests::secp384r1_ecdsa, json_tests::secp384r1_ecdsa + sizeof(json_tests::secp384r1_ecdsa)));
    size_t count = 0;
    for (size_t i = 0; i < tests.size(); ++i) {
        const UniValue& test = tests[i];
        if (test.size() == 1) {
            continue; // comment
        }
        const std::vector<unsigned char> pub = ParseHex(test[0].get_str());
        const std::string result = test[3].get_str();
        secp384r1_pubkey pubkey;
        BOOST_REQUIRE(secp384r1_ec_pubkey_parse(&pubkey, pub.data(), pub.size()));
        const bool valid = Verify(ParseHex(test[2].get_str()), Sha384(ParseHex(test[1].get_str())), pubkey);
        if (result != "acceptable") {
            BOOST_CHECK_MESSAGE(valid == (result == "valid"), "test " << i << ": " << test.write());
        }
        ++count;
    }
    BOOST_CHECK_EQUAL(count, 280U);
}

BOOST_AUTO_TEST_CASE(wycheproof_ecdh)
{
    UniValue tests = read_json(std::string(json_tests::secp384r1_ecdh, json_tests::secp384r1_ecdh + sizeof(json_tests::secp384r1_ecdh)));
    size_t count = 0;
    for (size_t i = 0; i < tests.size(); ++i) {
        const UniValue& test = tests[i];
        if (test.size() == 1) {
            continue; // comment
        }
        const std::vector<unsigned char> pub = ParseHex(test[0].get_str());
        // Wycheproof writes private keys as signed integers of any length.
        std::vector<unsigned char> priv = ParseHex(test[1].get_str());
        while (priv.size() > 48 && priv[0] == 0) {
            priv.erase(priv.begin());
        }
        BOOST_REQUIRE(priv.size() <= 48);
        priv.insert(priv.begin(), 48 - priv.size(), 0);
        const std::string result = test[3].get_str();

        secp384r1_pubkey pubkey;
        std::vector<unsigned char> shared(48);
        const bool ok = secp384r1_ec_pubkey_parse(&pubkey, pub.data(), pub.size()) && secp384r1_ecdh(shared.data(), &pubkey, priv.data());
        if (result == "invalid") {
            BOOST_CHECK_MESSAGE(!ok, "test " << i << ": " << test.write());
        } else if (result == "valid" || ok) {
            BOOST_CHECK_MESSAGE(ok && HexStr(shared) == test[2].get_str(), "test " << i << ": " << test.write());
        }
        ++count;
    }
    BOOST_CHECK_EQUAL(count, 125U);
}

BOOST_AUTO_TEST_CASE(seckey_range)
{
    const std::vector<unsigned char> n = ParseHex(N_HEX);
    std::vector<unsigned char> one(48, 0);
    one[47] = 1;

    BOOST_CHECK(!secp384r1_ec_seckey_verify(std::vector<unsigned char>(48, 0).data()));
    BOOST_CHECK(secp384r1_ec_seckey_verify(one.data()));
    BOOST_CHECK(secp384r1_ec_seckey_verify(Sub48(n, one).data()));
    BOOST_CHECK(!secp384r1_ec_seckey_verify(n.data()));
    BOOST_CHECK(!secp384r1_ec_seckey_verify(std::vector<unsigned char>(48, 0xff).data()));

    // Functions taking a secret key refuse an invalid one.
    secp384r1_pubkey pubkey;
    secp384r1_ecdsa_signature sig;
    std::vector<unsigned char> out(48);
    BOOST_REQUIRE(secp384r1_ec_pubkey_create(&pubkey, one.data()));
    BOOST_CHECK(!secp384r1_ec_pubkey_create(&pubkey, n.data()));
    BOOST_CHECK(!secp384r1_ecdsa_sign(&sig, one.data(), n.data()));
    BOOST_REQUIRE(secp384r1_ec_pubkey_create(&pubkey, one.data()));
    BOOST_CHECK(!secp384r1_ecdh(out.data(), &pubkey, n.data()));
}

BOOST_AUTO_TEST_CASE(pubkey_encoding)
{
    std::vector<unsigned char> seckey(48, 0);
    seckey[47] = 7;
    secp384r1_pubkey pubkey, parsed;
    BOOST_REQUIRE(secp384r1_ec_pubkey_create(&pubkey, seckey.data()));
    const std::vector<unsigned char> uncompressed = SerializePubkey(pubkey, false);
    const std::vector<unsigned char> compressed = SerializePubkey(pubkey, true);
    BOOST_REQUIRE_EQUAL(uncompressed.size(), 97U);
    BOOST_REQUIRE_EQUAL(compressed.size(), 49U);
    BOOST_CHECK_EQUAL(compressed[0], 0x02 | (uncompressed[96] & 1));
    BOOST_CHECK(std::equal(compressed.begin() + 1, compressed.end(), uncompressed.begin() + 1));

    // Both encodings parse to the same key.
    BOOST_CHECK(secp384r1_ec_pubkey_parse(&parsed, compressed.data(), compressed.size()));
    BOOST_CHECK(SerializePubkey(parsed, false) == uncompressed);
    BOOST_CHECK(secp384r1_ec_pubkey_parse(&parsed, uncompressed.data(), uncompressed.size()));
    BOOST_CHECK(SerializePubkey(parsed, false) == uncompressed);

    // The other prefix gives the negated point: same x, other y.
    std::vector<unsigned char> bad = compressed;
    bad[0] ^= 1;
    BOOST_REQUIRE(secp384r1_ec_pubkey_parse(&parsed, bad.data(), bad.size()));
    const std::vector<unsigned char> negated = SerializePubkey(parsed, false);
    BOOST_CHECK(std::equal(negated.begin(), negated.begin() + 49, uncompressed.begin()));
    BOOST_CHECK(!std::equal(negated.begin() + 49, negated.end(), uncompressed.begin() + 49));

    // Wrong lengths, prefixes and hybrid encodings.
    BOOST_CHECK(!secp384r1_ec_pubkey_parse(&parsed, uncompressed.data(), 96));
    BOOST_CHECK(!secp384r1_ec_pubkey_parse(&parsed, compressed.data(), 48));
    BOOST_CHECK(!secp384r1_ec_pubkey_parse(&parsed, uncompressed.data(), 49));
    bad = uncompressed;
    bad[0] = 0x06 | (uncompressed[96] & 1);
    BOOST_CHECK(!secp384r1_ec_pubkey_parse(&parsed, bad.data(), bad.size()));
    bad[0] = 0x05;
    BOOST_CHECK(!secp384r1_ec_pubkey_parse(&parsed, bad.data(), bad.size()));

    // A point off the curve; a failed parse leaves no usable key.
    bad = uncompressed;
    bad[96] ^= 1;
    BOOST_CHECK(!secp384r1_ec_pubkey_parse(&parsed, bad.data(), bad.size()));
    std::vector<unsigned char> out(97);
    size_t len = out.size();
    BOOST_CHECK(!secp384r1_ec_pubkey_serialize(out.data(), &len, &parsed, 0));

    // x = p, and x = 1, which has no y on the curve.
    bad = ParseHex("02" + P_HEX);
    BOOST_CHECK(!secp384r1_ec_pubkey_parse(&parsed, bad.data(), bad.size()));
    bad = std::vector<unsigned char>(49, 0);
    bad[0] = 0x02;
    bad[48] = 1;
    BOOST_CHECK(!secp384r1_ec_pubkey_parse(&parsed, bad.data(), bad.size()));

    // An output buffer that is too small.
    len = 48;
    BOOST_CHECK(!secp384r1_ec_pubkey_serialize(out.data(), &len, &pubkey, 1));
    len = 96;
    BOOST_CHECK(!secp384r1_ec_pubkey_serialize(out.data(), &len, &pubkey, 0));

    // A zeroed key is refused everywhere.
    secp384r1_pubkey zero;
    memset(&zero, 0, sizeof(zero));
    len = out.size();
    BOOST_CHECK(!secp384r1_ec_pubkey_serialize(out.data(), &len, &zero, 0));
    BOOST_CHECK(!secp384r1_ecdh(out.data(), &zero, seckey.data()));
    BOOST_CHECK(!Verify(std::vector<unsigned char>(96, 1), seckey, zero));
}

BOOST_AUTO_TEST_CASE(signature_range)
{
    const std::vector<unsigned char> n = ParseHex(N_HEX);
    std::vector<unsigned char> one(48, 0);
    one[47] = 1;
    const std::vector<unsigned char> zero(48, 0);
    const std::vector<unsigned char> n_minus_1 = Sub48(n, one);
    secp384r1_ecdsa_signature sig;

    auto parse = [&](const std::vector<unsigned char>& r, const std::vector<unsigned char>& s) {
        std::vector<unsigned char> sig96(r);
        sig96.insert(sig96.end(), s.begin(), s.end());
        return secp384r1_ecdsa_signature_parse_compact(&sig, sig96.data());
    };
    BOOST_CHECK(parse(n_minus_1, one));
    BOOST_CHECK(parse(one, n_minus_1));
    BOOST_CHECK(!parse(n, one));
    BOOST_CHECK(!parse(zero, one));
    BOOST_CHECK(!parse(one, n));
    BOOST_CHECK(!parse(one, zero));

    // A zeroed signature never verifies.
    secp384r1_pubkey pubkey;
    BOOST_REQUIRE(secp384r1_ec_pubkey_create(&pubkey, one.data()));
    memset(&sig, 0, sizeof(sig));
    BOOST_CHECK(!secp384r1_ecdsa_verify(&sig, zero.data(), &pubkey));
}

BOOST_AUTO_TEST_CASE(sign_verify_ecdh_roundtrip)
{
    for (int i = 0; i < 64; ++i) {
        const std::string seed = std::to_string(i);
        const std::vector<unsigned char> key_a = Sha384("a" + seed);
        const std::vector<unsigned char> key_b = Sha384("b" + seed);
        const std::vector<unsigned char> hash = Sha384("msg" + seed);
        secp384r1_pubkey pub_a, pub_b;
        BOOST_REQUIRE(secp384r1_ec_pubkey_create(&pub_a, key_a.data()));
        BOOST_REQUIRE(secp384r1_ec_pubkey_create(&pub_b, key_b.data()));

        secp384r1_ecdsa_signature sig, again;
        BOOST_REQUIRE(secp384r1_ecdsa_sign(&sig, hash.data(), key_a.data()));
        BOOST_CHECK(secp384r1_ecdsa_verify(&sig, hash.data(), &pub_a));
        BOOST_CHECK(!secp384r1_ecdsa_verify(&sig, hash.data(), &pub_b));
        // Deterministic: the same key and hash give the same signature.
        BOOST_REQUIRE(secp384r1_ecdsa_sign(&again, hash.data(), key_a.data()));
        BOOST_CHECK(memcmp(&sig, &again, sizeof(sig)) == 0);

        std::vector<unsigned char> shared_ab(48), shared_ba(48);
        BOOST_REQUIRE(secp384r1_ecdh(shared_ab.data(), &pub_b, key_a.data()));
        BOOST_REQUIRE(secp384r1_ecdh(shared_ba.data(), &pub_a, key_b.data()));
        BOOST_CHECK(shared_ab == shared_ba);
    }
}

BOOST_AUTO_TEST_SUITE_END()
