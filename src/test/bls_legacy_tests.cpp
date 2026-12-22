// Copyright (c) 2026 The Firo Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "bls/bls.h"
#include "test/test_bitcoin.h"
#include "utilstrencodings.h"

#include <boost/test/unit_test.hpp>

/**
 * Answers recorded from bls-signatures 1.1.0, which validated the chain so far, for what anyone
 * can put on the chain: a masternode's public key can be a point outside of the prime order
 * subgroup, a point that is not on the curve or an encoding of a coordinate that is not below the
 * prime, and the quorum commitments that such a member signs are checked with these results.
 */

namespace {

const uint256 MSG{uint256S("9a284cec6fd22ce73e5631ce3d2919a9c1733a22e1a918ff34c7c7854915733f")};
const uint256 MSG2{uint256S("2b7c5e2b6b0d2ce3e0b0e56c06d0f7a8e0d1f2a6c4b3b9a8f7e6d5c4b3a29180")};
const uint256 ID{uint256S("85fca9e57d0fd3ef0a6a6ae7dc2e0094467be7640c3203ebdd1175e4c8c51f2d")};
const std::string SK1{"1fe3ad3dce7df1716ff6531df79f7b26b5cada61cfbc1ea948882545df9deb87"};
const std::string SK2{"09d3b7631e4e532e8968eac2a7267acd2f90e4343d6ff036902b90570b4ade96"};
const std::string G1_INFINITY{"c0" + std::string(94, '0')};
const std::string G2_INFINITY{"c0" + std::string(190, '0')};

template <typename T>
T FromHex(const std::string& hex)
{
    T ret;
    ret.SetHexStr(hex);
    return ret;
}

//! What the encoding decodes and encodes again to, empty if it does not decode
template <typename T>
std::string Decoded(const std::string& hex)
{
    T t;
    return t.SetHexStr(hex) ? t.ToString() : "";
}

std::string Bits(std::initializer_list<bool> bits)
{
    std::string ret;
    for (const bool b : bits) {
        ret += b ? '1' : '0';
    }
    return ret;
}

bool VerifySecure(const std::vector<CBLSSignature>& sigs, const std::vector<CBLSPublicKey>& pks)
{
    return CBLSSignature::AggregateSecure(sigs, pks, MSG).VerifySecureAggregated(pks, MSG);
}

struct Results {
    std::string multiple, doubled, sum, share, verify;
};

/**
 * multiple: key * ID, as the share of {infinity, key}
 * doubled, sum: key + key, key + the public key of SK1
 * share: the share of {the public key of SK1, key, key}, a multiple of a sum
 * verify: with the infinite signature, with a signature of SK1, an insecure aggregate of the
 * signature of SK1 and none of the key, and secure aggregates of the key with an infinite
 * signature and of SK1 and SK2 with their signatures
 */
Results Compute(const CBLSPublicKey& key)
{
    const CBLSSecretKey sk1{FromHex<CBLSSecretKey>(SK1)}, sk2{FromHex<CBLSSecretKey>(SK2)};
    const CBLSPublicKey pk1{sk1.GetPublicKey()}, pk2{sk2.GetPublicKey()};
    const CBLSSignature sig1{sk1.Sign(MSG)}, sig2{sk2.Sign(MSG)}, inf{FromHex<CBLSSignature>(G2_INFINITY)};
    const CBLSPublicKey pkInf{FromHex<CBLSPublicKey>(G1_INFINITY)};

    Results ret;
    CBLSPublicKey share;
    ret.multiple = share.PublicKeyShare({pkInf, key}, CBLSId(ID)) ? share.ToString() : "";
    ret.doubled = CBLSPublicKey::AggregateInsecure({key, key}).ToString();
    ret.sum = CBLSPublicKey::AggregateInsecure({key, pk1}).ToString();
    ret.share = share.PublicKeyShare({pk1, key, key}, CBLSId(ID)) ? share.ToString() : "";
    ret.verify = Bits({inf.VerifyInsecure(key, MSG),
                      sig1.VerifyInsecure(key, MSG),
                      sig1.VerifyInsecureAggregated({pk1, key}, {MSG, MSG2}),
                      VerifySecure({inf}, {key}),
                      VerifySecure({sig1, inf}, {pk1, key}),
                      VerifySecure({sig1, sig2, inf}, {pk1, pk2, key}),
                      VerifySecure({sig1, inf, inf}, {pk1, key, key})});
    return ret;
}

/**
 * with the infinite public key, with the public key of SK1, the sum with the signature of SK1
 * with that key, and as a secure aggregate of the public key of SK1
 */
std::string Verify(const CBLSSignature& sig)
{
    const CBLSSecretKey sk1{FromHex<CBLSSecretKey>(SK1)};
    const CBLSPublicKey pk1{sk1.GetPublicKey()}, pkInf{FromHex<CBLSPublicKey>(G1_INFINITY)};
    CBLSSignature sum{sk1.Sign(MSG)};
    sum.AggregateInsecure(sig);
    return Bits({sig.VerifyInsecure(pkInf, MSG),
                 sig.VerifyInsecure(pk1, MSG),
                 sum.VerifyInsecure(pk1, MSG),
                 sig.VerifySecureAggregated({pk1}, MSG)});
}

struct PublicKeyCase {
    const char* name;
    const char* encoding;
    const char* decoded;
    Results results;
};

struct SignatureCase {
    const char* name;
    const char* encoding;
    const char* decoded;
    const char* verify;
};

//! The public key that a secret key gives in either scheme, empty if it is rejected
struct SecretKeyCase {
    const char* encoding;
    const char* legacy;
    const char* basic;
};

// Recorded with bls-signatures 1.1.0
const PublicKeyCase PUBLIC_KEYS[] = {
    {"sub", "14a2c27817ef28a1daf7365f94712bddce1a144024389d862131dbe3c8ab6e8c519974acd58e3c98694c574c9c6adb9f",
     "14a2c27817ef28a1daf7365f94712bddce1a144024389d862131dbe3c8ab6e8c519974acd58e3c98694c574c9c6adb9f",
     {"10c856aee0325de0cb5bbe44d6ef757615c8d65b39bd8b49f8cb3e7ecef57eeb666028c1173eb69cf7a0c4aae1db8648",
      "8c6aa91c6f41b89ba39b21a054f5add17414e5f2eca8b68de058551ff535c772c374bf1c3624a79352daa8cbd803bbdf",
      "94326d23443b7c5d77fe63929e1112b8b4be11f465339473035cde0d60414bc92736424072cb891b3715c0d8fb2e3059",
      "882d46cd44febedfad240b2a994b34c2699bfe5703640a00f3f651215240d3e7b92b0feda4fae63906758d4326da174f",
      "0000000"}},
    {"inf", "c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
     "c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
     {"c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
      "c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
      "92b253c054cb05d47a9ffa7708e6918c25f1e5a364b00ab52b3d2eddd537f53dc761aaa77bfb51401863d78f6d6b589e",
      "92b253c054cb05d47a9ffa7708e6918c25f1e5a364b00ab52b3d2eddd537f53dc761aaa77bfb51401863d78f6d6b589e",
      "1011111"}},
    {"badinf", "c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001",
     "", {}},
    {"zero", "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
     "", {}},
    {"nonsub0", "83d55be1914bccd81c13008d80e29f31f8f92a9c02e8f216091c2e1b0102b0a9c4b0d85490d5f94607a77f33a16aef2a",
     "83d55be1914bccd81c13008d80e29f31f8f92a9c02e8f216091c2e1b0102b0a9c4b0d85490d5f94607a77f33a16aef2a",
     {"17bd1dc958f02da8bb4f6736d686c1cf791a0d1200f0b4da32a2a0fc5191c789495585e936c0f1646a10e18c12eacd10",
      "8b211165967983f1055d1c1cbb7e808c7f527c4e2ad93c3079bd70593c3c3659600055a85fb08f980cb26a22c00c4769",
      "80845cd84ae08731f9f19ba5ee60e2af48b8bf9d6adedd2814b648e723ec70721f962bc4ec11531d474ef118b27577f5",
      "980414bb3db71665064f6622adc65ad002238da4694031668b79631d56abfcc0d14f371cbc7552d85099471f8008ccdd",
      "0000000"}},
    {"order3", "800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
     "800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
     {"800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
      "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
      "8742d1a3b8616b5f7525e2fba32f5e0d989dc547a6ae67e767c98b78475efded77c045c007c3e4459611ace60a79ba81",
      "807391ec2dbf9e80d02a16ae207f0fae32c44f935703e4dfebe59298573d4b055259000bd46c17e88d0d8f5300afa0ba",
      "1011111"}},
    {"order11", "1494bcab2527546aba307599495ea7be2556bd83b99d60f1284222ef4243fdc54f72df0c6b5e65a041539d8a436ed91a",
     "1494bcab2527546aba307599495ea7be2556bd83b99d60f1284222ef4243fdc54f72df0c6b5e65a041539d8a436ed91a",
     {"80d1d1ffc09ffab044764f30fc9a110ca90d1d61505636cedbd76e024f03b4e562dd6beaa4b5b5435f020bcad67a1c12",
      "803bfb347b7affefbc4f9bceffcd2c47593b6e2acd17322ac7bbe135b425b0aacc7767738152bb59c18ed0b87d1d999a",
      "15abb7a93d5c9220233ba740baa5f3fd56a5f15ab98577d941f3d838a901bf5f32bf369d64c213dc2c4c99b671835145",
      "90e2130a8eebe4c094382b20984dffbe66c5cca84751e7ed4d2e7976fe8465ee0e6aa3d0af5260d3505a1cc4752fa35b",
      "1011111"}},
    {"torsion", "99cd951b3e4ccd5293e32c2652db64253fae717c4ef60d5cb69ee6f1ce53bb3ed3aa9cc6bda074609b62ae25e24730da",
     "99cd951b3e4ccd5293e32c2652db64253fae717c4ef60d5cb69ee6f1ce53bb3ed3aa9cc6bda074609b62ae25e24730da",
     {"08fd842cc3496923f43dac252baa569e8db64dcbfe7490b5e345d84f342bca459efe504c9132ee39299810b0d5efd904",
      "177e12c93419c17cd4b0b2d34ed267f560befc57eb49c737fbc05e1ba1c558a994f30630ecfe665db24a8e63dac6a18e",
      "8a504265e836d01b39048c40928e1d0e2e1582f3215f73a80dc61c08056179d86192364cbfec8b0ddf5336b281be8538",
      "13e7574eb348a2b663a1fa94e96545ce48041539e693d8b5e5c91e34663b5a0181485d53be69e0128d5593ead974c821",
      "1011111"}},
    {"off0y0", "170081faddc217fb7bed114468c9a901e4245e9af1987fbf6a27efa5d0e9b24c154171a22a0140aadf17f221cce885e3",
     "170081faddc217fb7bed114468c9a901e4245e9af1987fbf6a27efa5d0e9b24c154171a22a0140aadf17f221cce885e3",
     {"170081faddc217fb7bed114468c9a901e4245e9af1987fbf6a27efa5d0e9b24c154171a22a0140aadf17f221cce885e3",
      "c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
      "0c9a62319da6715998fb6f7a51603ff31ff3ca4b7836d7fa41d941b526a14375124ffae61cab814f8dc2e0045dad2fe0",
      "92b253c054cb05d47a9ffa7708e6918c25f1e5a364b00ab52b3d2eddd537f53dc761aaa77bfb51401863d78f6d6b589e",
      "1011000"}},
    {"off0y1", "970081faddc217fb7bed114468c9a901e4245e9af1987fbf6a27efa5d0e9b24c154171a22a0140aadf17f221cce885e3",
     "970081faddc217fb7bed114468c9a901e4245e9af1987fbf6a27efa5d0e9b24c154171a22a0140aadf17f221cce885e3",
     {"0c14151d23c0dcb0dc6c5896d6256646ad8677e2240a5f4a4e37d02ad1e862b34e981b2f13afd5856fe83a96e765cf56",
      "0912b4c677985e8fecf55398d35d2a7748320b63b3c33cdc2d2593decf5bb18ee2a7aa2f7e0f64b777d6c67f0d2a328b",
      "1348bfc5a55564c4ded0c3e873a0b6932dd60360494c859070521acf316b34cc786d3fc5ad10cf066083df62c17126d7",
      "887739b2a4e9ccbae4b7e7227ec45c44275d51104594336d8a2218cf8ac40b9c021a171046f33afb4e26a035c2ba12dc",
      "0000000"}},
    {"x2s", "800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002",
     "800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002",
     {"97dfb5d3a3dca2d2f57160a2d4314a6169d45998660a16d3c0ece917beb1d2767f902789fd2e59b527776bd5a5a8a087",
      "05baa0607b474936a48dd7abdb14c86107541c92aa4355d8368a98184b51916f22cdf8681e3e30a2bac71ea730099bf9",
      "1516670c28acc0478a71b095460707149c6ddc93ac3559fc1a2fceec5617ae33c493bd03cbbe8833b37f262b648b0373",
      "1458d5071e3ea9622e93185f2f3dbb35c1caeaed999903a25a5885fd76610788dfc95a4458ce94febe95555306ceccdd",
      "0000000"}},
    {"mod1", "1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab",
     "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
     {"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
      "800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
      "807391ec2dbf9e80d02a16ae207f0fae32c44f935703e4dfebe59298573d4b055259000bd46c17e88d0d8f5300afa0ba",
      "8742d1a3b8616b5f7525e2fba32f5e0d989dc547a6ae67e767c98b78475efded77c045c007c3e4459611ace60a79ba81",
      "1011111"}},
    {"flag20", "200000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
     "05feee15c6801965b4e45849bcb453289b88b47b0c7aed4098cf2d5f094f09dbe15400014eac00004601000000005555",
     {"05feee15c6801965b4e45849bcb453289b88b47b0c7aed4098cf2d5f094f09dbe15400014eac00004601000000005555",
      "c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
      "81e999d3be1bcb6588bd21725626baa91210c3057ceb40341e694501f0f5b6aafffb5b2bf8db2461b787e7f9dd93208a",
      "92b253c054cb05d47a9ffa7708e6918c25f1e5a364b00ab52b3d2eddd537f53dc761aaa77bfb51401863d78f6d6b589e",
      "1011111"}},
};

const SignatureCase SIGNATURES[] = {
    {"sub", "978d3aaaf0eeb238242fde50f4e17226034217956c4772212240050a9375c18eabc144e512ecdc38d0b00dd737dbb3ac0bd7e5b85782bbb4f06efcd9e65b03a6a75d80fedca4e47be1f61c524101eb0d705b9b84e8dd98c7aca8894171c7d309",
     "978d3aaaf0eeb238242fde50f4e17226034217956c4772212240050a9375c18eabc144e512ecdc38d0b00dd737dbb3ac0bd7e5b85782bbb4f06efcd9e65b03a6a75d80fedca4e47be1f61c524101eb0d705b9b84e8dd98c7aca8894171c7d309", "0000"},
    {"inf", "c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
     "c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", "1010"},
    {"badinf", "c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001",
     "", ""},
    {"nonsub0", "857e6560998d018cb0e6f99ed629fe9e4ee0570c61007c8feec4b37d183cefb3ba6672eb0e5d0690d39371f745b742c307044d0d61e1e373a23873dc1124662c335b2c6368e5041ab607d1b24a635c3a99fdf740760318a837c3b4786f60c254",
     "857e6560998d018cb0e6f99ed629fe9e4ee0570c61007c8feec4b37d183cefb3ba6672eb0e5d0690d39371f745b742c307044d0d61e1e373a23873dc1124662c335b2c6368e5041ab607d1b24a635c3a99fdf740760318a837c3b4786f60c254", "0000"},
    {"order13", "13b7f48eb7ac95d1c7490321f40cfb2dbccb990058baf729d901f5d92520d5034a57a9abfacb90de20743480448404e40c4887b4f6b2fb87c7848aec92b676a145f4c4933b576de480084813d9310f630bf06f7ec2cbe9f3cc593c0e21afd963",
     "13b7f48eb7ac95d1c7490321f40cfb2dbccb990058baf729d901f5d92520d5034a57a9abfacb90de20743480448404e40c4887b4f6b2fb87c7848aec92b676a145f4c4933b576de480084813d9310f630bf06f7ec2cbe9f3cc593c0e21afd963", "0000"},
    {"off0y0", "133ca14b6b41f61cc0c0e31de1df06cb76c68c10628d3775aa393d614151ccece4c4de2364df60ec2994614ea1caeb68154f98a209a7372b0b76695ca355c684b0b3a53d707a7099d1e683c43e33d90c0756c04dd744bc25a76941a591715e28",
     "133ca14b6b41f61cc0c0e31de1df06cb76c68c10628d3775aa393d614151ccece4c4de2364df60ec2994614ea1caeb68154f98a209a7372b0b76695ca355c684b0b3a53d707a7099d1e683c43e33d90c0756c04dd744bc25a76941a591715e28", "0000"},
    {"off0y1", "933ca14b6b41f61cc0c0e31de1df06cb76c68c10628d3775aa393d614151ccece4c4de2364df60ec2994614ea1caeb68154f98a209a7372b0b76695ca355c684b0b3a53d707a7099d1e683c43e33d90c0756c04dd744bc25a76941a591715e28",
     "133ca14b6b41f61cc0c0e31de1df06cb76c68c10628d3775aa393d614151ccece4c4de2364df60ec2994614ea1caeb68154f98a209a7372b0b76695ca355c684b0b3a53d707a7099d1e683c43e33d90c0756c04dd744bc25a76941a591715e28", "0000"},
    {"x1s", "800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
     "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", "0000"},
    {"mod1", "1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
     "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", "0000"},
    {"tie0s", "89f1477ff0430ca4808b4b98f3ce959fcb5be667df6ef1073e182a4f887fa0f0b7fdd6105d99e027bba24c6b4e9320320c2b2b8487f8e8d648e4f7905c0943b14474f62dd4726f98e902923c7fa2518eab1519d0cd9eef39aad762206d086ced",
     "09f1477ff0430ca4808b4b98f3ce959fcb5be667df6ef1073e182a4f887fa0f0b7fdd6105d99e027bba24c6b4e9320320c2b2b8487f8e8d648e4f7905c0943b14474f62dd4726f98e902923c7fa2518eab1519d0cd9eef39aad762206d086ced", "0000"},
};

const SecretKeyCase SECRET_KEYS[] = {
    {"0000000000000000000000000000000000000000000000000000000000000000",
     "",
     ""},
    {"73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000000",
     "97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb",
     "97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb"},
    {"73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001",
     "c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
     "c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"},
    {"73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000002",
     "17f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb",
     ""},
    {"8000000000000000000000000000000000000000000000000000000000000000",
     "81b89c058519bb1cbb500cd1d4c8dc20706a7475f1b89e838cd5e27c4d1160a377d60fd310b8944aa3880504dfb2c9ed",
     ""},
    {"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
     "16ea601ca88f7d3489479129b258960b4c1df37194d30803627c30c34252679a0ada1a51bc7a4006a4f0564050d31746",
     ""},
};

// SK1 and its signature of MSG, in either scheme, and its key exchange with SK2
const char* const PUBLIC_KEY_1{"92b253c054cb05d47a9ffa7708e6918c25f1e5a364b00ab52b3d2eddd537f53dc761aaa77bfb51401863d78f6d6b589e"};
const char* const SIGNATURE_1{"89fdfc48da5cea10ce3058cef05e58df47088f1a9e6eb58680287f08f821c9fa42805ce17f97c732974b3c4c13803281005058f0e21aeb5ae36f846e2e4234b757ffaec95e645f357c2d7e133e56bd9d765aa8b88f68fa8335062f021f1161ec"};
const char* const BASIC_SIGNATURE_1{"04d87adbe31e826a6b5a4ae3fe7b03793af7914b5733dd6f7a386baf4e712e4958663b157c58a6bb82533a4dff2748db0b30b8e378792f1f466a9294cb67f63f12b17b1612542d69476dc5ecff1fd3e0a70308c7a42f0f76bf0d33e80254cef4"};
const char* const DH_1_2{"87f7194236d452ab0a271a03d520b4ec24532cd3a7fdedfe508d4c5d48b02ac434cba140cd390e4938ba789470023958"};
} // namespace

BOOST_FIXTURE_TEST_SUITE(bls_legacy_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(bls_legacy_public_keys)
{
    for (const auto& c : PUBLIC_KEYS) {
        BOOST_TEST_CONTEXT(c.name)
        {
            BOOST_CHECK_EQUAL(Decoded<CBLSPublicKey>(c.encoding), c.decoded);
            if (*c.decoded == 0) continue;
            const Results r{Compute(FromHex<CBLSPublicKey>(c.encoding))};
            BOOST_CHECK_EQUAL(r.multiple, c.results.multiple);
            BOOST_CHECK_EQUAL(r.doubled, c.results.doubled);
            BOOST_CHECK_EQUAL(r.sum, c.results.sum);
            BOOST_CHECK_EQUAL(r.share, c.results.share);
            BOOST_CHECK_EQUAL(r.verify, c.results.verify);
        }
    }
}

BOOST_AUTO_TEST_CASE(bls_legacy_signatures)
{
    for (const auto& c : SIGNATURES) {
        BOOST_TEST_CONTEXT(c.name)
        {
            BOOST_CHECK_EQUAL(Decoded<CBLSSignature>(c.encoding), c.decoded);
            if (*c.decoded == 0) continue;
            BOOST_CHECK_EQUAL(Verify(FromHex<CBLSSignature>(c.encoding)), c.verify);
        }
    }
}

BOOST_AUTO_TEST_CASE(bls_legacy_secret_keys)
{
    // A legacy secret key is reduced modulo the group order, a basic one above it is rejected
    for (const auto& c : SECRET_KEYS) {
        BOOST_TEST_CONTEXT(c.encoding)
        {
            const CBLSSecretKey legacy{ParseHex(c.encoding), true}, basic{ParseHex(c.encoding), false};
            BOOST_CHECK_EQUAL(legacy.IsValid() ? HexStr(legacy.GetPublicKey().ToByteVector()) : "", c.legacy);
            BOOST_CHECK_EQUAL(basic.IsValid() ? HexStr(basic.GetPublicKey().ToByteVector()) : "", c.basic);
        }
    }
}

BOOST_AUTO_TEST_CASE(bls_legacy_signing)
{
    const CBLSSecretKey sk1{FromHex<CBLSSecretKey>(SK1)}, sk2{FromHex<CBLSSecretKey>(SK2)};
    BOOST_CHECK_EQUAL(sk1.GetPublicKey().ToString(), PUBLIC_KEY_1);
    BOOST_CHECK_EQUAL(sk1.Sign(MSG).ToString(), SIGNATURE_1);

    const CBLSSecretKey basic{ParseHex(SK1), false};
    BOOST_CHECK_EQUAL(HexStr(basic.Sign(MSG).ToByteVector()), BASIC_SIGNATURE_1);

    CBLSPublicKey dh1, dh2;
    BOOST_CHECK(dh1.DHKeyExchange(sk1, sk2.GetPublicKey()));
    BOOST_CHECK(dh2.DHKeyExchange(sk2, sk1.GetPublicKey()));
    BOOST_CHECK_EQUAL(dh1.ToString(), DH_1_2);
    BOOST_CHECK(dh1 == dh2);
}

BOOST_AUTO_TEST_CASE(bls_legacy_key_exchange)
{
    // bls-signatures 1.1.0 threw for a key outside of G1, except for one with a zero y coordinate.
    // The product with such a key would tell something about the secret key.
    const CBLSSecretKey sk1{FromHex<CBLSSecretKey>(SK1)};
    for (const auto& c : PUBLIC_KEYS) {
        BOOST_TEST_CONTEXT(c.name)
        {
            const std::string name{c.name};
            if (*c.decoded == 0 || name == "sub") continue;
            const bool onCurve{name == "inf" || name == "nonsub0" || name == "order3" || name == "order11" || name == "torsion" || name == "mod1"};
            CBLSPublicKey dh;
            BOOST_CHECK_EQUAL(dh.DHKeyExchange(sk1, FromHex<CBLSPublicKey>(c.encoding)), !onCurve || name == "inf");
            BOOST_CHECK(!dh.IsValid() || dh.ToString() == G1_INFINITY);
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()
