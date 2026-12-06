#include "../spats/nft_holding.h"
#include "../coin.h"
#include "../keys.h"
#include "../util.h"
#include "../../test/test_bitcoin.h"

#include <boost/test/unit_test.hpp>

namespace spark {

BOOST_FIXTURE_TEST_SUITE(spark_nft_holding_tests, BasicTestingSetup)

static NftHoldingProof Hold(const Params* params, const std::vector<unsigned char>& message, uint64_t value)
{
    const SpendKey spend_key(params);
    const FullViewKey full_view_key(spend_key);
    const IncomingViewKey incoming_view_key(full_view_key);
    const uint64_t diversifier = 7;
    const Address address(incoming_view_key, diversifier);
    Scalar k;
    k.randomize();
    const std::vector<unsigned char> serial_context(SCALAR_ENCODING, 9);
    const Scalar asset(uint64_t(3));
    const Scalar identifier(uint64_t(4));
    const Coin coin(params, COIN_TYPE_MINT_V2, k, address, value, "nft", serial_context, asset, identifier);
    const Scalar serial = SparkUtils::hash_ser(k, serial_context) +
        SparkUtils::hash_Q2(spend_key.get_s1(), Scalar(diversifier)) +
        spend_key.get_s2();
    const GroupElement tag = (params->get_U() + full_view_key.get_D().inverse()) * serial.inverse();
    return ProveNftHolding(
        params,
        coin.S,
        coin.C,
        tag,
        asset,
        identifier,
        serial,
        spend_key.get_r(),
        SparkUtils::hash_val(k),
        message);
}

BOOST_AUTO_TEST_CASE(holding_proof_accepts_the_message_it_was_bound_to)
{
    const Params* params = Params::get_test();
    const std::vector<unsigned char> message = {'h', 'o', 'l', 'd'};
    const NftHoldingProof proof = Hold(params, message, 1);
    BOOST_CHECK(VerifyNftHolding(params, proof, message, [](const GroupElement&, const GroupElement&) { return true; }));
}

BOOST_AUTO_TEST_CASE(holding_proof_rejects_a_different_message_or_identifier)
{
    const Params* params = Params::get_test();
    const std::vector<unsigned char> message = {'h', 'o', 'l', 'd'};
    NftHoldingProof proof = Hold(params, message, 1);
    BOOST_CHECK(!VerifyNftHolding(params, proof, {'o', 't', 'h', 'e', 'r'}, [](const GroupElement&, const GroupElement&) { return true; }));

    proof.iota = Scalar(uint64_t(5));
    BOOST_CHECK(!VerifyNftHolding(params, proof, message, [](const GroupElement&, const GroupElement&) { return true; }));
}

BOOST_AUTO_TEST_CASE(holding_proof_rejects_a_serial_and_commitment_from_different_coins)
{
    const Params* params = Params::get_test();
    const std::vector<unsigned char> message = {'h', 'o', 'l', 'd'};
    const std::vector<unsigned char> serial_context(SCALAR_ENCODING, 9);

    const SpendKey spend_a(params);
    const FullViewKey full_a(spend_a);
    const Address address_a(IncomingViewKey(full_a), 7);
    Scalar k_a;
    k_a.randomize();
    const Coin coin_a(params, COIN_TYPE_MINT_V2, k_a, address_a, 1, "nft", serial_context, Scalar(uint64_t(3)), Scalar(uint64_t(4)));
    const Scalar serial_a = SparkUtils::hash_ser(k_a, serial_context) +
        SparkUtils::hash_Q2(spend_a.get_s1(), Scalar(uint64_t(7))) +
        spend_a.get_s2();
    const GroupElement tag_a = (params->get_U() + full_a.get_D().inverse()) * serial_a.inverse();

    const SpendKey spend_b(params);
    const FullViewKey full_b(spend_b);
    const Address address_b(IncomingViewKey(full_b), 8);
    Scalar k_b;
    k_b.randomize();
    const Scalar asset_b(uint64_t(9));
    const Scalar identifier_b(uint64_t(10));
    const Coin coin_b(params, COIN_TYPE_MINT_V2, k_b, address_b, 1, "other", serial_context, asset_b, identifier_b);

    const NftHoldingProof mixed = ProveNftHolding(
        params,
        coin_a.S,
        coin_b.C,
        tag_a,
        asset_b,
        identifier_b,
        serial_a,
        spend_a.get_r(),
        SparkUtils::hash_val(k_b),
        message);
    const GroupElement serial_a_point = coin_a.S;
    const GroupElement commitment_a = coin_a.C;
    const GroupElement serial_b_point = coin_b.S;
    const GroupElement commitment_b = coin_b.C;
    auto real_pair = [&](const GroupElement& serial, const GroupElement& commitment) {
        return (serial == serial_a_point && commitment == commitment_a) ||
            (serial == serial_b_point && commitment == commitment_b);
    };
    BOOST_CHECK(VerifyNftHolding(params, mixed, message, [](const GroupElement&, const GroupElement&) { return true; }));
    BOOST_CHECK(!VerifyNftHolding(params, mixed, message, real_pair));
}

BOOST_AUTO_TEST_CASE(holding_proof_rejects_a_coin_whose_value_is_not_one)
{
    const Params* params = Params::get_test();
    BOOST_CHECK_THROW(Hold(params, {'h'}, 2), std::invalid_argument);
}

BOOST_AUTO_TEST_SUITE_END()

}
