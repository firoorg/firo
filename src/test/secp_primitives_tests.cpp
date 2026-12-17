// Copyright (c) 2026 The Firo Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <GroupElement.h>
#include <MultiExponent.h>
#include <Scalar.h>
#include <secp384r1_arith.h>

#include "streams.h"
#include "test/test_bitcoin.h"
#include "utilstrencodings.h"
#include "version.h"

#include <string>
#include <type_traits>
#include <unordered_set>
#include <vector>

#include <boost/mpl/list.hpp>
#include <boost/test/unit_test.hpp>

using namespace secp_primitives;

namespace {

// The checks below run on both curves: secp256k1 and secp384r1.
using Curves = boost::mpl::list<std::integral_constant<unsigned, 256>, std::integral_constant<unsigned, 384>>;

template<unsigned Bits>
ScalarT<Bits> RandomScalar()
{
    ScalarT<Bits> s;
    s.randomize();
    return s;
}

template<unsigned Bits>
GroupElementT<Bits> Generator()
{
    GroupElementT<Bits> g;
    g.set_base_g();
    return g;
}

// Splits "(x,y)" into its two numbers.
std::pair<std::string, std::string> SplitCoordinates(const std::string& s)
{
    const size_t comma = s.find(',');
    return {s.substr(1, comma - 1), s.substr(comma + 1, s.size() - comma - 2)};
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(secp_primitives_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE_TEMPLATE(scalar_arithmetic, Curve, Curves)
{
    using S = ScalarT<Curve::value>;
    for (int i = 0; i < 20; ++i) {
        const S a = RandomScalar<Curve::value>();
        const S b = RandomScalar<Curve::value>();
        const S c = RandomScalar<Curve::value>();
        BOOST_CHECK((a + b) * c == a * c + b * c);
        BOOST_CHECK((a - b) + b == a);
        BOOST_CHECK((a + a.negate()).isZero());
        BOOST_CHECK(a * a.inverse() == S(1));
        BOOST_CHECK(a.square() == a * a);
        BOOST_CHECK(a.exponent(3) == a * a * a);
        BOOST_CHECK(a.exponent(b) * a == a.exponent(b + S(1)));
        BOOST_CHECK(a.isMember());
        BOOST_CHECK(a != b);

        S d = a;
        d += b;
        d -= c;
        d *= c;
        BOOST_CHECK(d == (a + b - c) * c);
    }
    BOOST_CHECK(S().isZero());
    BOOST_CHECK(S(1).negate() + S(1) == S());
}

BOOST_AUTO_TEST_CASE_TEMPLATE(scalar_encoding, Curve, Curves)
{
    using S = ScalarT<Curve::value>;
    constexpr size_t size = S::memoryRequired();
    BOOST_CHECK_EQUAL(size, Curve::value / 8);

    const S a = RandomScalar<Curve::value>();
    std::vector<unsigned char> bytes(size);
    BOOST_CHECK(a.serialize(bytes.data()) == bytes.data() + size);
    S b;
    BOOST_CHECK(b.deserialize(bytes.data()) == bytes.data() + size);
    BOOST_CHECK(a == b);
    BOOST_CHECK(S(bytes.data()) == a);

    CDataStream stream(SER_NETWORK, PROTOCOL_VERSION);
    stream << a;
    BOOST_CHECK_EQUAL(stream.size(), size);
    S c;
    stream >> c;
    BOOST_CHECK(a == c);

    BOOST_CHECK_EQUAL(a.GetHex().size(), 2 * size);
    S d;
    d.SetHex(a.GetHex());
    BOOST_CHECK(a == d);
    BOOST_CHECK_THROW(d.SetHex(a.GetHex() + "00"), std::runtime_error);

    std::vector<bool> bits;
    a.get_bits(bits);
    BOOST_CHECK_EQUAL(bits.size(), Curve::value);
    S e;
    for (bool bit : bits) {
        e = e + e;
        if (bit) {
            e += S(1);
        }
    }
    BOOST_CHECK(e == a);

    // All ones is not below the group order.
    const std::vector<unsigned char> ones(size, 0xff);
    BOOST_CHECK_THROW(e.deserialize(ones.data()), std::runtime_error);

    BOOST_CHECK(S().hash(bytes.data(), size) == S().hash(bytes.data(), size));
    BOOST_CHECK(S().hash(bytes.data(), size) != S().hash(bytes.data(), size - 1));

    std::unordered_set<S> set{a, b, c};
    BOOST_CHECK_EQUAL(set.size(), 1U);
}

BOOST_AUTO_TEST_CASE_TEMPLATE(group_arithmetic, Curve, Curves)
{
    using S = ScalarT<Curve::value>;
    using G = GroupElementT<Curve::value>;
    const G g = Generator<Curve::value>();
    const G infinity;
    BOOST_CHECK(infinity.isInfinity());
    BOOST_CHECK(infinity.isMember());
    BOOST_CHECK(g.isMember());
    BOOST_CHECK(!g.isInfinity());
    BOOST_CHECK(g * S(1).negate() == g.inverse());

    for (int i = 0; i < 10; ++i) {
        const S a = RandomScalar<Curve::value>();
        const S b = RandomScalar<Curve::value>();
        const G pa = g * a;
        const G pb = g * b;
        BOOST_CHECK(pa.isMember());
        BOOST_CHECK(pa + pb == g * (a + b));
        BOOST_CHECK(pa * b == g * (a * b));
        BOOST_CHECK(pa + infinity == pa);
        BOOST_CHECK(infinity + pa == pa);
        BOOST_CHECK((pa + pa.inverse()).isInfinity());
        BOOST_CHECK(pa != pb);

        G doubled = pa;
        doubled.square();
        BOOST_CHECK(doubled == pa + pa);
        BOOST_CHECK(doubled == pa * S(2));

        G sum = pa;
        sum += pb;
        BOOST_CHECK(sum == pa + pb);
        G product = pa;
        product *= b;
        BOOST_CHECK(product == pa * b);
    }
}

BOOST_AUTO_TEST_CASE_TEMPLATE(group_encoding, Curve, Curves)
{
    using G = GroupElementT<Curve::value>;
    const G point = Generator<Curve::value>() * RandomScalar<Curve::value>();

    for (const G& element : {point, G()}) {
        const std::vector<unsigned char> bytes = element.getvch();
        BOOST_CHECK_EQUAL(bytes.size(), G::serialize_size);
        G parsed;
        BOOST_CHECK(parsed.deserialize(bytes.data()) == bytes.data() + G::serialize_size);
        BOOST_CHECK(parsed == element);

        CDataStream stream(SER_NETWORK, PROTOCOL_VERSION);
        stream << element;
        BOOST_CHECK_EQUAL(stream.size(), G::serialize_size);
        G streamed;
        stream >> streamed;
        BOOST_CHECK(streamed == element);
    }

    // The string forms parse back to the same point.
    BOOST_CHECK_EQUAL(G().tostring(), "O");
    BOOST_CHECK_EQUAL(G().GetHex(), "O");
    const auto dec = SplitCoordinates(point.tostring());
    BOOST_CHECK(G(dec.first.c_str(), dec.second.c_str(), 10) == point);
    const auto hex = SplitCoordinates(point.GetHex());
    BOOST_CHECK(G(hex.first.c_str(), hex.second.c_str(), 16) == point);

    std::unordered_set<G> set{point, point + G()};
    BOOST_CHECK_EQUAL(set.size(), 1U);
}

BOOST_AUTO_TEST_CASE_TEMPLATE(group_generate, Curve, Curves)
{
    using G = GroupElementT<Curve::value>;
    std::vector<unsigned char> seed(ScalarT<Curve::value>::memoryRequired(), 7);
    G a, b, c;
    a.generate(seed.data());
    b.generate(seed.data());
    seed[0] ^= 1;
    c.generate(seed.data());
    BOOST_CHECK(a.isMember());
    BOOST_CHECK(!a.isInfinity());
    BOOST_CHECK(a == b);
    BOOST_CHECK(a != c);

    G r;
    r.randomize();
    BOOST_CHECK(r.isMember());

    unsigned char h1[32], h2[32];
    a.sha256(h1);
    b.sha256(h2);
    BOOST_CHECK(memcmp(h1, h2, 32) == 0);
    c.sha256(h2);
    BOOST_CHECK(memcmp(h1, h2, 32) != 0);
}

BOOST_AUTO_TEST_CASE_TEMPLATE(multi_exponent, Curve, Curves)
{
    using S = ScalarT<Curve::value>;
    using G = GroupElementT<Curve::value>;
    const G g = Generator<Curve::value>();
    for (size_t n : {1, 2, 5, 40, 200}) {
        std::vector<G> generators;
        std::vector<S> powers;
        G expected;
        for (size_t i = 0; i < n; ++i) {
            // A repeated point exercises the doubling case of the additions.
            generators.push_back(i == 1 ? generators[0] : g * RandomScalar<Curve::value>());
            powers.push_back(RandomScalar<Curve::value>());
            expected += generators[i] * powers[i];
        }
        MultiExponentT<Curve::value> multi(generators, powers);
        BOOST_CHECK(multi.get_multiple() == expected);
        MultiExponentT<Curve::value> copy(multi);
        BOOST_CHECK(copy.get_multiple() == expected);
    }
}

BOOST_AUTO_TEST_CASE(p384_known_values)
{
    using S = ScalarT<384>;
    using G = GroupElementT<384>;
    const std::string gx = "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7";
    const std::string gy = "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f";
    const G g = Generator<384>();
    BOOST_CHECK_EQUAL(g.GetHex(), "(" + gx + "," + gy + ")");
    BOOST_CHECK_EQUAL((g * S(2)).GetHex(),
        "(8d999057ba3d2d969260045c55b97f089025959a6f434d651d207d19fb96e9e4fe0e86ebe0e64f85b96a9c75295df61,"
        "8e80f1fa5b1b3cedb7bfe8dffd6dba74b275d875bc6cc43e904e505f256ab4255ffd43e94d39e22d61501e700a940e80)");

    // x, the parity of y (odd), and no infinity flag.
    std::vector<unsigned char> bytes = g.getvch();
    BOOST_CHECK_EQUAL(HexStr(bytes), gx + "0100");

    // Only the canonical encodings parse.
    G parsed;
    std::vector<unsigned char> bad = bytes;
    bad[48] = 2;
    BOOST_CHECK_THROW(parsed.deserialize(bad.data()), std::invalid_argument);
    bad = bytes;
    bad[49] = 1;
    BOOST_CHECK_THROW(parsed.deserialize(bad.data()), std::invalid_argument);
    bad = G().getvch();
    bad[0] = 1;
    BOOST_CHECK_THROW(parsed.deserialize(bad.data()), std::invalid_argument);
    bad = ParseHex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff0000");
    BOOST_CHECK_THROW(parsed.deserialize(bad.data()), std::invalid_argument);
    bad = bytes;
    bad[47] ^= 1; // an x with no point, found by trying
    bool rejected = false;
    for (int i = 0; i < 16 && !rejected; ++i, ++bad[46]) {
        try {
            parsed.deserialize(bad.data());
        } catch (const std::invalid_argument&) {
            rejected = true;
        }
    }
    BOOST_CHECK(rejected);

    // A point built off the curve is not a member.
    BOOST_CHECK(!G(gx.c_str(), "1", 16).isMember());

    // The scalar n - 1 is the largest; n itself does not parse.
    const std::vector<unsigned char> n = ParseHex("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973");
    S s;
    BOOST_CHECK_THROW(s.deserialize(n.data()), std::runtime_error);
    BOOST_CHECK(S(n.data()).isZero());
    BOOST_CHECK(S().inverse().isZero());
    BOOST_CHECK(MultiExponentT<384>({}, {}).get_multiple().isInfinity());
}

// RFC 9380 appendix J.2.1: P384_XMD:SHA-384_SSWU_RO_.
BOOST_AUTO_TEST_CASE(p384_hash_to_curve)
{
    const std::string dst = "QUUX-V01-CS02-with-P384_XMD:SHA-384_SSWU_RO_";
    const struct {
        std::string msg;
        std::string x;
        std::string y;
    } vectors[] = {
        {"",
         "eb9fe1b4f4e14e7140803c1d99d0a93cd823d2b024040f9c067a8eca1f5a2eeac9ad604973527a356f3fa3aeff0e4d83",
         "0c21708cff382b7f4643c07b105c2eaec2cead93a917d825601e63c8f21f6abd9abc22c93c2bed6f235954b25048bb1a"},
        {"abc",
         "e02fc1a5f44a7519419dd314e29863f30df55a514da2d655775a81d413003c4d4e7fd59af0826dfaad4200ac6f60abe1",
         "01f638d04d98677d65bef99aef1a12a70a4cbb9270ec55248c04530d8bc1f8f90f8a6a859a7c1f1ddccedf8f96d675f6"},
        {"abcdef0123456789",
         "bdecc1c1d870624965f19505be50459d363c71a699a496ab672f9a5d6b78676400926fbceee6fcd1780fe86e62b2aa89",
         "57cf1f99b5ee00f3c201139b3bfe4dd30a653193778d89a0accc5e0f47e46e4e4b85a0595da29c9494c1814acafe183c"},
        {"q128_" + std::string(128, 'q'),
         "03c3a9f401b78c6c36a52f07eeee0ec1289f178adf78448f43a3850e0456f5dd7f7633dd31676d990eda32882ab486c0",
         "cc183d0d7bdfd0a3af05f50e16a3f2de4abbc523215bf57c848d5ea662482b8c1f43dc453a93b94a8026db58f3f5d878"},
        {"a512_" + std::string(512, 'a'),
         "7b18d210b1f090ac701f65f606f6ca18fb8d081e3bc6cbd937c5604325f1cdea4c15c10a54ef303aabf2ea58bd9947a4",
         "ea857285a33abb516732915c353c75c576bf82ccc96adb63c094dde580021eddeafd91f8c0bfee6f636528f3d0c47fd2"},
    };
    for (const auto& v : vectors) {
        uint64_t point[18];
        unsigned char x[48], y[48];
        BOOST_REQUIRE(secp384r1_hash_to_curve(point, reinterpret_cast<const unsigned char*>(v.msg.data()), v.msg.size(),
                                              reinterpret_cast<const unsigned char*>(dst.data()), dst.size()));
        BOOST_REQUIRE(secp384r1_point_get_xy(x, y, point));
        BOOST_CHECK_EQUAL(HexStr(x, x + 48), v.x);
        BOOST_CHECK_EQUAL(HexStr(y, y + 48), v.y);
    }
}

BOOST_AUTO_TEST_SUITE_END()
