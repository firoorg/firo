#include "../mint_transaction.h"
#include "../spend_transaction.h"

#include "../../test/test_bitcoin.h"
#include <boost/mpl/list.hpp>
#include <boost/test/unit_test.hpp>

#include <set>

// Runs libspark on both curves: secp256k1, which is deployed, and secp384r1.
namespace spark {

namespace {

using Curves = boost::mpl::list<std::integral_constant<unsigned, 256>, std::integral_constant<unsigned, 384>>;

template <unsigned Bits>
std::vector<unsigned char> RandomBytes()
{
    ScalarT<Bits> s;
    s.randomize();
    std::vector<unsigned char> result(ScalarT<Bits>::memoryRequired());
    s.serialize(result.data());
    return result;
}

template <unsigned Bits>
ScalarT<Bits> RandomScalar()
{
    ScalarT<Bits> s;
    s.randomize();
    return s;
}

template <unsigned Bits>
struct Wallet {
    const ParamsT<Bits>* params = ParamsT<Bits>::get_test();
    SpendKeyT<Bits> spend_key{params};
    FullViewKeyT<Bits> full_view_key{spend_key};
    IncomingViewKeyT<Bits> incoming_view_key{full_view_key};
    AddressT<Bits> address{incoming_view_key, 12345};
};

template <unsigned Bits>
std::vector<unsigned char> Encode(const GroupElementT<Bits>& g)
{
    std::vector<unsigned char> result(GroupElementT<Bits>::serialize_size);
    g.serialize(result.data());
    return result;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(spark_curve_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE_TEMPLATE(generators, T, Curves)
{
    constexpr unsigned Bits = T::value;
    const ParamsT<Bits>* params = ParamsT<Bits>::get_test();

    GroupElementT<Bits> base;
    base.set_base_g();
    BOOST_CHECK(params->get_G() == base);

    // All generators are valid and distinct
    std::vector<GroupElementT<Bits>> generators{params->get_F(), params->get_G(), params->get_H(), params->get_U()};
    for (const auto* list : {&params->get_G_range(), &params->get_H_range(), &params->get_G_grootle(), &params->get_H_grootle()}) {
        generators.insert(generators.end(), list->begin(), list->end());
    }
    std::set<std::vector<unsigned char>> encodings;
    for (const auto& g : generators) {
        BOOST_CHECK(g.isMember() && !g.isInfinity());
        encodings.insert(Encode<Bits>(g));
    }
    BOOST_CHECK_EQUAL(encodings.size(), generators.size());

    BOOST_CHECK(SparkUtilsT<Bits>::hash_generator("label") == SparkUtilsT<Bits>::hash_generator("label"));
    BOOST_CHECK(SparkUtilsT<Bits>::hash_div(RandomBytes<Bits>()).isMember());
}

BOOST_AUTO_TEST_CASE_TEMPLATE(transcript, T, Curves)
{
    constexpr unsigned Bits = T::value;
    const ScalarT<Bits> s = RandomScalar<Bits>();
    const GroupElementT<Bits> g = ParamsT<Bits>::get_test()->get_F() * s;

    TranscriptT<Bits> a("domain"), b("domain");
    a.add("s", s);
    b.add("s", s);
    a.add("g", g);
    b.add("g", g + g);
    BOOST_CHECK(a.challenge("c") != b.challenge("c"));

    TranscriptT<Bits> c("domain"), d("domain");
    c.add("v", std::vector<ScalarT<Bits>>{s, s});
    d.add("v", std::vector<ScalarT<Bits>>{s, s});
    BOOST_CHECK(c.challenge("c") == d.challenge("c"));
}

BOOST_AUTO_TEST_CASE_TEMPLATE(keys_and_addresses, T, Curves)
{
    constexpr unsigned Bits = T::value;
    constexpr unsigned OtherBits = Bits == 256 ? 384 : 256;
    Wallet<Bits> w;

    for (const unsigned char network : {ADDRESS_NETWORK_MAINNET, ADDRESS_NETWORK_TESTNET}) {
        AddressT<Bits> decoded(w.params);
        BOOST_CHECK_EQUAL(decoded.decode(w.address.encode(network)), network);
        BOOST_CHECK(decoded.get_d() == w.address.get_d());
        BOOST_CHECK(decoded.get_Q1() == w.address.get_Q1());
        BOOST_CHECK(decoded.get_Q2() == w.address.get_Q2());
    }
    BOOST_CHECK_EQUAL(w.incoming_view_key.get_diversifier(w.address.get_d()), 12345U);

    // An address of the other curve has another length
    Wallet<OtherBits> other;
    AddressT<Bits> decoded(w.params);
    BOOST_CHECK_THROW(decoded.decode(other.address.encode(ADDRESS_NETWORK_TESTNET)), std::invalid_argument);

    // Spend keys derived from r are deterministic. On secp256k1 s2 is the same
    // for every r, which address_test pins; secp384r1 hashes r into it.
    const ScalarT<Bits> r1 = RandomScalar<Bits>(), r2 = RandomScalar<Bits>();
    const SpendKeyT<Bits> key1(w.params, r1), key1_again(w.params, r1), key2(w.params, r2);
    BOOST_CHECK(key1 == key1_again);
    BOOST_CHECK(key1.get_s1() != key2.get_s1());
    BOOST_CHECK_EQUAL(key1.get_s2() != key2.get_s2(), Bits == 384);

    // Ownership proofs
    const ScalarT<Bits> m = RandomScalar<Bits>();
    OwnershipProofT<Bits> proof;
    w.address.prove_own(m, w.spend_key, w.incoming_view_key, proof);
    BOOST_CHECK(w.address.verify_own(m, proof));
    BOOST_CHECK(!w.address.verify_own(RandomScalar<Bits>(), proof));
    CDataStream stream(SER_NETWORK, PROTOCOL_VERSION);
    stream << proof;
    BOOST_CHECK_EQUAL(stream.size(), OwnershipProofT<Bits>::memoryRequired());
}

BOOST_AUTO_TEST_CASE_TEMPLATE(aead, T, Curves)
{
    constexpr unsigned Bits = T::value;
    GroupElementT<Bits> prekey, wrong;
    prekey.randomize();
    wrong.randomize();

    CDataStream plaintext(SER_NETWORK, PROTOCOL_VERSION);
    plaintext << std::string("secret");
    AEADEncryptedData encrypted = AEAD::encrypt(prekey, "data", plaintext);

    std::string result;
    AEAD::decrypt_and_verify(prekey, "data", encrypted) >> result;
    BOOST_CHECK_EQUAL(result, "secret");
    BOOST_CHECK_THROW(AEAD::decrypt_and_verify(wrong, "data", encrypted), std::runtime_error);
    BOOST_CHECK_THROW(AEAD::decrypt_and_verify(prekey, "other", encrypted), std::runtime_error);
}

BOOST_AUTO_TEST_CASE_TEMPLATE(coins, T, Curves)
{
    constexpr unsigned Bits = T::value;
    Wallet<Bits> w, other;

    for (const char type : {COIN_TYPE_MINT, COIN_TYPE_SPEND}) {
        const ScalarT<Bits> k = RandomScalar<Bits>();
        const std::vector<unsigned char> context = RandomBytes<Bits>();
        const CoinT<Bits> coin(w.params, type, k, w.address, 1234, "memo", context);

        CDataStream stream(SER_NETWORK, PROTOCOL_VERSION);
        stream << coin;
        CoinT<Bits> read(w.params);
        stream >> read;
        read.setSerialContext(context);
        BOOST_CHECK(read == coin);

        const IdentifiedCoinDataT<Bits> data = read.identify(w.incoming_view_key);
        BOOST_CHECK_EQUAL(data.i, 12345U);
        BOOST_CHECK_EQUAL(data.v, 1234U);
        BOOST_CHECK_EQUAL(data.memo, "memo");
        BOOST_CHECK(data.k == k);

        // The tag satisfies the relation the spend's Chaum proof shows
        const RecoveredCoinDataT<Bits> recovered = read.recover(w.full_view_key, data);
        BOOST_CHECK(recovered.T * recovered.s + w.full_view_key.get_D() == w.params->get_U());

        BOOST_CHECK_THROW(read.identify(other.incoming_view_key), std::runtime_error);
    }
}

BOOST_AUTO_TEST_CASE_TEMPLATE(schnorr_and_chaum, T, Curves)
{
    constexpr unsigned Bits = T::value;
    using Scalar = ScalarT<Bits>;
    using GroupElement = GroupElementT<Bits>;
    const ParamsT<Bits>* params = ParamsT<Bits>::get_test();
    const GroupElement& F = params->get_F();
    const GroupElement& G = params->get_G();
    const GroupElement& H = params->get_H();
    const GroupElement& U = params->get_U();

    SchnorrT<Bits> schnorr(G);
    std::vector<Scalar> y{RandomScalar<Bits>(), RandomScalar<Bits>()};
    std::vector<GroupElement> Y{G * y[0], G * y[1]};
    SchnorrProofT<Bits> schnorr_proof;
    schnorr.prove(y, Y, schnorr_proof);
    BOOST_CHECK(schnorr.verify(Y, schnorr_proof));
    Y[1] += G;
    BOOST_CHECK(!schnorr.verify(Y, schnorr_proof));

    // Statements S = F*x + G*y + H*z and T*x + G*y = U
    const std::size_t n = 3;
    std::vector<Scalar> x(n), yc(n), z(n);
    std::vector<GroupElement> S(n), Tags(n);
    for (std::size_t i = 0; i < n; ++i) {
        x[i] = RandomScalar<Bits>();
        yc[i] = RandomScalar<Bits>();
        z[i] = RandomScalar<Bits>();
        S[i] = F * x[i] + G * yc[i] + H * z[i];
        Tags[i] = (U + (G * yc[i]).inverse()) * x[i].inverse();
    }
    ChaumT<Bits> chaum(F, G, H, U);
    const Scalar mu = RandomScalar<Bits>();

    ChaumProofV1T<Bits> proof_v1;
    chaum.prove_v1(mu, x, yc, z, S, Tags, proof_v1);
    BOOST_CHECK(chaum.verify_v1(mu, S, Tags, proof_v1));
    BOOST_CHECK(!chaum.verify_v1(RandomScalar<Bits>(), S, Tags, proof_v1));

    ChaumV2Context context;
    context.fee = 1;
    ChaumProofV2T<Bits> proof_v2;
    chaum.prove_v2(mu, context, x, yc, z, S, Tags, proof_v2);
    BOOST_CHECK(chaum.verify_v2(mu, context, S, Tags, proof_v2));
    context.fee = 2;
    BOOST_CHECK(!chaum.verify_v2(mu, context, S, Tags, proof_v2));
}

BOOST_AUTO_TEST_CASE_TEMPLATE(range_proofs, T, Curves)
{
    constexpr unsigned Bits = T::value;
    using Scalar = ScalarT<Bits>;
    const ParamsT<Bits>* params = ParamsT<Bits>::get_test();
    BPPlusT<Bits> bpplus(params->get_G(), params->get_H(), params->get_G_range(), params->get_H_range(), 64);

    std::vector<Scalar> v{Scalar(uint64_t(0)), Scalar(std::numeric_limits<uint64_t>::max()), Scalar(uint64_t(12345))};
    std::vector<Scalar> r;
    std::vector<GroupElementT<Bits>> C;
    for (const Scalar& value : v) {
        r.emplace_back(RandomScalar<Bits>());
        C.emplace_back(params->get_G() * value + params->get_H() * r.back());
    }
    BPPlusProofT<Bits> proof;
    bpplus.prove(v, r, C, proof);
    BOOST_CHECK(bpplus.verify(C, proof));

    // 2^64 is out of range; a proof made for it does not verify
    v[1] = Scalar(std::numeric_limits<uint64_t>::max()) + Scalar(uint64_t(1));
    C[1] = params->get_G() * v[1] + params->get_H() * r[1];
    BPPlusProofT<Bits> bad;
    bpplus.prove(v, r, C, bad);
    BOOST_CHECK(!bpplus.verify(C, bad));
}

BOOST_AUTO_TEST_CASE_TEMPLATE(mint_transaction, T, Curves)
{
    constexpr unsigned Bits = T::value;
    Wallet<Bits> w;

    std::vector<MintedCoinDataT<Bits>> outputs(2);
    for (std::size_t j = 0; j < outputs.size(); ++j) {
        outputs[j].address = AddressT<Bits>(w.incoming_view_key, 100 + j);
        outputs[j].v = 678 + j;
        outputs[j].memo = "memo";
    }
    MintTransactionT<Bits> mint(w.params, outputs, RandomBytes<Bits>());
    BOOST_CHECK(mint.verify());

    std::vector<CDataStream> serialized = mint.getMintedCoinsSerialized();
    MintTransactionT<Bits> read(w.params);
    read.setMintTransaction(serialized);
    BOOST_CHECK(read.verify());
}

BOOST_AUTO_TEST_CASE_TEMPLATE(spend_transaction, T, Curves)
{
    constexpr unsigned Bits = T::value;
    using Coin = CoinT<Bits>;
    using SpendTransaction = SpendTransactionT<Bits>;
    Wallet<Bits> w;
    const auto* params = w.params;

    // A cover set of minted coins
    const std::size_t N = (std::size_t) std::pow(params->get_n_grootle(), params->get_m_grootle());
    std::vector<Coin> in_coins;
    for (std::size_t i = 0; i < N; ++i) {
        in_coins.emplace_back(params, COIN_TYPE_MINT, RandomScalar<Bits>(), w.address, 100 + i, "memo", RandomBytes<Bits>());
    }
    const uint64_t set_id = 7;
    std::unordered_map<uint64_t, std::vector<Coin>> cover_sets{{set_id, in_coins}};
    CoverSetData set_data;
    set_data.cover_set_size = N;
    set_data.cover_set_representation = RandomBytes<Bits>();
    std::unordered_map<uint64_t, CoverSetData> cover_set_data{{set_id, set_data}};

    for (const std::vector<std::size_t>& indices : {std::vector<std::size_t>{3}, std::vector<std::size_t>{1, 4}}) {
        const SpendTransactionVersion version = indices.size() == 1 ? SpendTransactionVersion::V1 : SpendTransactionVersion::V2;
        std::vector<InputCoinDataT<Bits>> inputs;
        uint64_t f = 0;
        for (const std::size_t index : indices) {
            const IdentifiedCoinDataT<Bits> data = in_coins[index].identify(w.incoming_view_key);
            const RecoveredCoinDataT<Bits> recovered = in_coins[index].recover(w.full_view_key, data);
            inputs.emplace_back();
            inputs.back().cover_set_id = set_id;
            inputs.back().index = index;
            inputs.back().s = recovered.s;
            inputs.back().T = recovered.T;
            inputs.back().v = data.v;
            inputs.back().k = data.k;
            f += data.v;
        }
        std::vector<OutputCoinDataT<Bits>> outputs(2);
        for (auto& output : outputs) {
            output.address = w.address;
            output.v = 10;
            output.memo = "out";
            f -= output.v;
        }
        const std::map<uint64_t, uint256> block_hashes{{set_id, uint256S("01")}};

        SpendTransaction tx(params, w.full_view_key, w.spend_key, inputs, cover_set_data, cover_sets, f, 0, outputs,
                            version, uint256(), version == SpendTransactionVersion::V2 ? block_hashes : std::map<uint64_t, uint256>());
        tx.setCoverSets(cover_set_data);
        BOOST_CHECK(SpendTransaction::verify(tx, cover_sets));

        // Serialization round trip
        CDataStream stream(SER_NETWORK, PROTOCOL_VERSION);
        stream << tx;
        SpendTransaction read(params, version, outputs.size());
        stream >> read;
        BOOST_CHECK(stream.empty());
        read.setOutCoins(tx.getOutCoins());
        read.setVout(0);
        read.setCoverSets(cover_set_data);
        BOOST_CHECK(SpendTransaction::verify(read, cover_sets));

        // Moving value from the fee to the transparent output breaks the binding
        SpendTransaction changed(read);
        changed.setVout(1);
        BOOST_CHECK(!SpendTransaction::verify(changed, cover_sets));
    }
}

BOOST_AUTO_TEST_SUITE_END()

} // namespace spark
