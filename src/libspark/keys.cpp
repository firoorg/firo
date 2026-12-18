#include "keys.h"
#include "../hash.h"
#include "../crypto/sha512.h"
#include "../support/cleanse.h"
#include "transcript.h"

namespace spark {

using namespace secp_primitives;

template <unsigned Bits>
SpendKeyT<Bits>::SpendKeyT(const Params* params) {
	this->params = params;
	this->s1.randomize();
	this->s2.randomize();
	this->r.randomize();
}

template <>
SpendKeyT<256>::SpendKeyT(const Params* params, const Scalar& r_) {
    this->params = params;
    this->r = r_;
    std::vector<unsigned char> data(32);
    r.serialize(data.data());
    std::vector<unsigned char> result(CSHA256::OUTPUT_SIZE);

    CHash256 hash256;
    std::string prefix1 = "s1_generation";
    hash256.Write(reinterpret_cast<const unsigned char*>(prefix1.c_str()), prefix1.size());
    hash256.Write(data.data(), data.size());
    hash256.Finalize(result.data());
    this->s1.memberFromSeed(result.data());

    hash256.Reset();

    // Consensus-critical: the s2 seed commits only to the prefix below. The
    // historical code cleared `data` before this point, so its Write()
    // contributed zero bytes; every deployed wallet derives s2 that way.
    // Hashing anything else here (e.g. s1) changes all existing view keys
    // and addresses. See spend_key_derivation in test/address_test.cpp.
    std::string prefix2 = "s2_generation";
    hash256.Write(reinterpret_cast<const unsigned char*>(prefix2.c_str()), prefix2.size());
    hash256.Finalize(result.data());
    this->s2.memberFromSeed(result.data());

    memory_cleanse(data.data(), data.size());
    memory_cleanse(result.data(), result.size());
}

#ifdef HAVE_SECP384R1
// secp384r1 has no deployed wallets, so unlike on secp256k1 both seeds commit
// to r. SHA-512 gives enough bytes for its 48-byte scalars.
template <>
SpendKeyT<384>::SpendKeyT(const Params* params, const Scalar& r_) {
    this->params = params;
    this->r = r_;
    std::vector<unsigned char> data(Scalar::memoryRequired());
    r.serialize(data.data());
    std::vector<unsigned char> result(CSHA512::OUTPUT_SIZE);

    const std::string prefix1 = "s1_generation";
    CSHA512().Write(reinterpret_cast<const unsigned char*>(prefix1.data()), prefix1.size()).Write(data.data(), data.size()).Finalize(result.data());
    this->s1.memberFromSeed(result.data());

    const std::string prefix2 = "s2_generation";
    CSHA512().Write(reinterpret_cast<const unsigned char*>(prefix2.data()), prefix2.size()).Write(data.data(), data.size()).Finalize(result.data());
    this->s2.memberFromSeed(result.data());

    memory_cleanse(data.data(), data.size());
    memory_cleanse(result.data(), result.size());
}
#endif

template <unsigned Bits>
const ParamsT<Bits>* SpendKeyT<Bits>::get_params() const {
	return this->params;
}

template <unsigned Bits>
const ScalarT<Bits>& SpendKeyT<Bits>::get_s1() const {
	return this->s1;
}

template <unsigned Bits>
const ScalarT<Bits>& SpendKeyT<Bits>::get_s2() const {
	return this->s2;
}

template <unsigned Bits>
const ScalarT<Bits>& SpendKeyT<Bits>::get_r() const {
	return this->r;
}

template <unsigned Bits>
SpendKeyT<Bits>& SpendKeyT<Bits>::operator=(const SpendKeyT& other) {
    this->s1 = other.s1;
    this->s2 = other.s2;
    this->r = other.r;
    return *this;
}

template <unsigned Bits>
bool SpendKeyT<Bits>::operator==(const SpendKeyT& other) const {
    if (this->s1 != other.s1 ||
    this->s2 != other.s2 ||
    this->r != other.r)
        return false;
    return true;
}

template <unsigned Bits>
FullViewKeyT<Bits>::FullViewKeyT() {}
template <unsigned Bits>
FullViewKeyT<Bits>::FullViewKeyT(const Params* params) {
    this->params = params;
}
template <unsigned Bits>
FullViewKeyT<Bits>::FullViewKeyT(const SpendKey& spend_key) {
	this->params = spend_key.get_params();
	this->s1 = spend_key.get_s1();
	this->s2 = spend_key.get_s2();
	this->D = this->params->get_G()*spend_key.get_r();
	this->P2 = this->params->get_F()*this->s2 + this->D;
}

template <unsigned Bits>
const ParamsT<Bits>* FullViewKeyT<Bits>::get_params() const {
	return this->params;
}

template <unsigned Bits>
const ScalarT<Bits>& FullViewKeyT<Bits>::get_s1() const {
	return this->s1;
}

template <unsigned Bits>
const ScalarT<Bits>& FullViewKeyT<Bits>::get_s2() const {
	return this->s2;
}

template <unsigned Bits>
const GroupElementT<Bits>& FullViewKeyT<Bits>::get_D() const {
	return this->D;
}

template <unsigned Bits>
const GroupElementT<Bits>& FullViewKeyT<Bits>::get_P2() const {
	return this->P2;
}

template <unsigned Bits>
IncomingViewKeyT<Bits>::IncomingViewKeyT() {}

template <unsigned Bits>
IncomingViewKeyT<Bits>::IncomingViewKeyT(const Params* params) {
    this->params = params;
}

template <unsigned Bits>
IncomingViewKeyT<Bits>::IncomingViewKeyT(const FullViewKey& full_view_key) {
	this->params = full_view_key.get_params();
	this->s1 = full_view_key.get_s1();
	this->P2 = full_view_key.get_P2();
}

template <unsigned Bits>
const ParamsT<Bits>* IncomingViewKeyT<Bits>::get_params() const {
	return this->params;
}

template <unsigned Bits>
const ScalarT<Bits>& IncomingViewKeyT<Bits>::get_s1() const {
	return this->s1;
}

template <unsigned Bits>
const GroupElementT<Bits>& IncomingViewKeyT<Bits>::get_P2() const {
	return this->P2;
}

template <unsigned Bits>
uint64_t IncomingViewKeyT<Bits>::get_diversifier(const std::vector<unsigned char>& d) const {
	// Assert proper size
	if (d.size() != AES_BLOCKSIZE) {
		throw std::invalid_argument("Bad encrypted diversifier");
	}

	// Decrypt the diversifier; this is NOT AUTHENTICATED and MUST be externally checked for validity against a claimed address
	std::vector<unsigned char> key = SparkUtils::kdf_diversifier(this->s1);
	uint64_t i = SparkUtils::diversifier_decrypt(key, d);

	return i;
}

template <unsigned Bits>
AddressT<Bits>::AddressT() {}

template <unsigned Bits>
AddressT<Bits>::AddressT(const Params* params) {
    this->params = params;
}

template <unsigned Bits>
AddressT<Bits>::AddressT(const IncomingViewKey& incoming_view_key, const uint64_t i) {
	// Encrypt the diversifier
	std::vector<unsigned char> key = SparkUtils::kdf_diversifier(incoming_view_key.get_s1());
	this->params = incoming_view_key.get_params();
	this->d = SparkUtils::diversifier_encrypt(key, i);
	this->Q1 = SparkUtils::hash_div(this->d)*incoming_view_key.get_s1();
	this->Q2 = this->params->get_F()*SparkUtils::hash_Q2(incoming_view_key.get_s1(), i) + incoming_view_key.get_P2();
}

template <unsigned Bits>
const ParamsT<Bits>* AddressT<Bits>::get_params() const {
	return this->params;
}

template <unsigned Bits>
const std::vector<unsigned char>& AddressT<Bits>::get_d() const {
	return this->d;
}

template <unsigned Bits>
const GroupElementT<Bits>& AddressT<Bits>::get_Q1() const {
	return this->Q1;
}

template <unsigned Bits>
const GroupElementT<Bits>& AddressT<Bits>::get_Q2() const {
	return this->Q2;
}

// Encode the address to string, given a network identifier
template <unsigned Bits>
std::string AddressT<Bits>::encode(const unsigned char network) const {
	// Serialize the address components
	std::vector<unsigned char> raw;
	raw.reserve(2 * GroupElement::serialize_size + AES_BLOCKSIZE);

	raw.insert(raw.end(), this->d.begin(), this->d.end());

	std::vector<unsigned char> component;
	component.resize(GroupElement::serialize_size);

	this->get_Q1().serialize(component.data());
	raw.insert(raw.end(), component.begin(), component.end());

	this->get_Q2().serialize(component.data());
	raw.insert(raw.end(), component.begin(), component.end());

	// Apply the scramble encoding and prepend the network byte
	std::vector<unsigned char> scrambled = F4Grumble(network, raw.size()).encode(raw);

	// Encode using `bech32m`
	std::string hrp;
	hrp.push_back(ADDRESS_ENCODING_PREFIX);
	hrp.push_back(network);

	std::vector<uint8_t> bit_converted;
	bech32::convertbits(bit_converted, scrambled, 8, 5, true);
	
	return bech32::encode(hrp, bit_converted, bech32::Encoding::BECH32M);
}

// Decode an address (if possible) from a string, returning the network identifier
template <unsigned Bits>
unsigned char AddressT<Bits>::decode(const std::string& str) {
	// Decode using `bech32m`
	bech32::DecodeResult decoded = bech32::decode(str);

	// Check the encoding
	if (decoded.encoding != bech32::Encoding::BECH32M) {
		throw std::invalid_argument("Bad address encoding");
	}

	// Check the hrp length and encoding prefix
	if (decoded.hrp.size() < 2) {
		throw std::invalid_argument("Bad address format");
	}
	if (decoded.hrp[0] != ADDRESS_ENCODING_PREFIX) {
		throw std::invalid_argument("Bad address prefix");
	}

	// Get the network identifier
	unsigned char network = decoded.hrp[1];

	// Convert the address components to bytes
	std::vector<uint8_t> scrambled;
	bech32::convertbits(scrambled, decoded.data, 5, 8, false);

	// Assert the proper address size
	if (scrambled.size() != 2 * GroupElement::serialize_size + AES_BLOCKSIZE) {
		throw std::invalid_argument("Bad address size");
	}

	// Apply the scramble decoding
	std::vector<unsigned char> raw = F4Grumble(network, scrambled.size()).decode(scrambled);

	// Deserialize the adddress components
	this->d = std::vector<unsigned char>(raw.begin(), raw.begin() + AES_BLOCKSIZE);

	std::vector<unsigned char> component(raw.begin() + AES_BLOCKSIZE, raw.begin() + AES_BLOCKSIZE + GroupElement::serialize_size);
	this->Q1.deserialize(component.data());
	
	component = std::vector<unsigned char>(raw.begin() + AES_BLOCKSIZE + GroupElement::serialize_size, raw.end());
	this->Q2.deserialize(component.data());

	return network;
}

template <unsigned Bits>
ScalarT<Bits> AddressT<Bits>::challenge(const Scalar& m, const GroupElement& A, const GroupElement& H) const {
    Transcript transcript(LABEL_TRANSCRIPT_OWNERSHIP);
    transcript.add("G", this->params->get_G());
    transcript.add("F", this->params->get_F());
    transcript.add("H", H);
    transcript.add("A", A);
    transcript.add("m", m);
    transcript.add("d", this->d);
    transcript.add("Q1", this->Q1);
    transcript.add("Q2", this->Q2);

    return transcript.challenge("c");
}


template <unsigned Bits>
void AddressT<Bits>::prove_own(const Scalar& m,
                        const SpendKey& spend_key,
                        const IncomingViewKey& incomingViewKey,
                        OwnershipProof& proof) const {
    Scalar a, b, c;
    a.randomize();
    b.randomize();
    c.randomize();

    GroupElement H = SparkUtils::hash_div(this->d);
    proof.A = H * a + this->params->get_G() * b + this->params->get_F() * c;

    if (proof.A.isInfinity()) {
        throw std::invalid_argument("Bad Proof construction!");
    }

    Scalar x = challenge(m, proof.A, H);

    if (x.isZero()) {
        throw std::invalid_argument("Unexpected challenge!");
    }

    Scalar x_sqr = x.square();

    uint64_t i = incomingViewKey.get_diversifier(this->d);
    proof.t1 = a + x * spend_key.get_s1();
    proof.t2 = b + x_sqr * spend_key.get_r();
    proof.t3 = c + x_sqr * (SparkUtils::hash_Q2(spend_key.get_s1(), i) + spend_key.get_s2());
}

template <unsigned Bits>
bool AddressT<Bits>::verify_own(const Scalar& m,
                        OwnershipProof& proof) const {
    if (proof.A.isInfinity()) {
        throw std::invalid_argument("Bad Ownership Proof!");
    }

    GroupElement H = SparkUtils::hash_div(this->d);
    Scalar x = challenge(m, proof.A, H);
    if (x.isZero()) {
        throw std::invalid_argument("Unexpected challenge!");
    }

    Scalar x_sqr = x.square();

    GroupElement left = proof.A + this->Q1 * x + this->Q2 * x_sqr;
    GroupElement right = H * proof.t1 + this->params->get_G() * proof.t2 + this->params->get_F() * proof.t3;

    return left == right;
}

template class SpendKeyT<256>;
template class FullViewKeyT<256>;
template class IncomingViewKeyT<256>;
template class AddressT<256>;
#ifdef HAVE_SECP384R1
template class SpendKeyT<384>;
template class FullViewKeyT<384>;
template class IncomingViewKeyT<384>;
template class AddressT<384>;
#endif

}
