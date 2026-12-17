#include "include/Scalar.h"

#include <secp384r1_arith.h>

#include <openssl/rand.h>
#include <openssl/sha.h>

#include <array>
#include <cstring>
#include <sstream>
#include <stdexcept>

namespace secp_primitives {

ScalarT<384>::ScalarT() {
    secp384r1_scalar_set_u64(value_, 0);
}

ScalarT<384>::ScalarT(uint64_t value) {
    secp384r1_scalar_set_u64(value_, value);
}

ScalarT<384>::ScalarT(const unsigned char* str) {
    secp384r1_scalar_set_b48(value_, str);
}

ScalarT<384>::ScalarT(const ScalarT& other) {
    memcpy(value_, other.value_, sizeof(value_));
}

ScalarT<384>::~ScalarT() {
}

ScalarT<384>& ScalarT<384>::operator=(const ScalarT& other) {
    return set(other);
}

ScalarT<384>& ScalarT<384>::operator=(unsigned int i) {
    secp384r1_scalar_set_u64(value_, i);
    return *this;
}

ScalarT<384>& ScalarT<384>::operator=(const unsigned char *bin) {
    secp384r1_scalar_set_b48(value_, bin);
    return *this;
}

ScalarT<384>& ScalarT<384>::set(const ScalarT& other) {
    memcpy(value_, other.value_, sizeof(value_));
    return *this;
}

ScalarT<384> ScalarT<384>::operator*(const ScalarT& other) const {
    ScalarT result;
    secp384r1_scalar_mul(result.value_, value_, other.value_);
    return result;
}

ScalarT<384>& ScalarT<384>::operator*=(const ScalarT& other) {
    secp384r1_scalar_mul(value_, value_, other.value_);
    return *this;
}

ScalarT<384> ScalarT<384>::operator+(const ScalarT& other) const {
    ScalarT result;
    secp384r1_scalar_add(result.value_, value_, other.value_);
    return result;
}

ScalarT<384>& ScalarT<384>::operator+=(const ScalarT& other) {
    secp384r1_scalar_add(value_, value_, other.value_);
    return *this;
}

ScalarT<384> ScalarT<384>::operator-(const ScalarT& other) const {
    return *this + other.negate();
}

ScalarT<384>& ScalarT<384>::operator-=(const ScalarT& other) {
    return *this += other.negate();
}

bool ScalarT<384>::operator==(const ScalarT& other) const {
    return secp384r1_scalar_eq(value_, other.value_);
}

bool ScalarT<384>::operator!=(const ScalarT& other) const {
    return !(*this == other);
}

const uint64_t * ScalarT<384>::get_value() const {
    return value_;
}

ScalarT<384> ScalarT<384>::inverse() const {
    ScalarT result;
    secp384r1_scalar_inverse(result.value_, value_);
    return result;
}

ScalarT<384> ScalarT<384>::negate() const {
    ScalarT result;
    secp384r1_scalar_negate(result.value_, value_);
    return result;
}

ScalarT<384> ScalarT<384>::square() const {
    return *this * *this;
}

ScalarT<384> ScalarT<384>::exponent(const ScalarT& exp) const {
    std::vector<bool> bits;
    exp.get_bits(bits);
    ScalarT result(1);
    for (bool bit : bits) {
        result = result.square();
        if (bit) {
            result *= *this;
        }
    }
    return result;
}

ScalarT<384> ScalarT<384>::exponent(uint64_t exp) const {
    return exponent(ScalarT(exp));
}

bool ScalarT<384>::isMember() const {
    // The limbs are always reduced; check that nothing broke that.
    unsigned char bytes[48];
    uint64_t check[6];
    serialize(bytes);
    return !secp384r1_scalar_set_b48(check, bytes);
}

bool ScalarT<384>::isZero() const {
    return secp384r1_scalar_is_zero(value_);
}

ScalarT<384>& ScalarT<384>::memberFromSeed(unsigned char* seed) {
    // buffer -> object
    deserialize(seed);
    do {
        // object -> buffer
        serialize(seed);
        // Hash from buffer, stores result in object
        *this = hash(seed, 48);
    } while (!(this->isMember()));

    return *this;
}

ScalarT<384>& ScalarT<384>::randomize() {
    unsigned char temp[48] = { 0 };

    do {
        if (RAND_bytes(temp, 48) != 1) {
            throw std::runtime_error("Unable to generate random Scalar");
        }
        generate(temp);
    } while (!this->isMember());

    return *this;
}

ScalarT<384>& ScalarT<384>::generate(unsigned char* buff) {
    secp384r1_scalar_set_b48(value_, buff);
    return *this;
}

ScalarT<384>& ScalarT<384>::mod_p() {
    // Already reduced.
    return *this;
}

ScalarT<384> ScalarT<384>::hash(const unsigned char* data, size_t len) {
    unsigned char digest[SHA384_DIGEST_LENGTH];
    SHA384(data, len, digest);

    ScalarT result;
    if (secp384r1_scalar_set_b48(result.value_, digest)) {
        throw std::runtime_error("Scalar: hashing overflowed");
    }
    return result;
}

std::size_t ScalarT<384>::get_hash() const {
    return value_[0] ^ (value_[1] << 8);
}

std::string ScalarT<384>::tostring() const {
    unsigned char buffer[48];
    std::stringstream ss;

    serialize(buffer);
    for (int i = 0; i < 48; ++i) {
        ss << (int)buffer[i];
    }

    return ss.str();
}

unsigned char* ScalarT<384>::serialize(unsigned char* buffer) const {
    secp384r1_scalar_get_b48(buffer, value_);
    return buffer + 48;
}

unsigned const char* ScalarT<384>::deserialize(unsigned const char* buffer) {
    if (secp384r1_scalar_set_b48(value_, buffer)) {
        throw std::runtime_error("Scalar: decoding overflowed");
    }
    return buffer + 48;
}

std::string ScalarT<384>::GetHex() const {
    std::array<unsigned char, 48> buffer;
    serialize(buffer.data());

    std::stringstream ss;
    ss << std::hex;
    for (const auto b : buffer) {
        ss << (b >> 4);
        ss << (b & 0xF);
    }

    return ss.str();
}

void ScalarT<384>::SetHex(const std::string& str) {
    if (str.size() != 96) {
        throw std::runtime_error("Scalar: decoding invalid length");
    }

    std::array<unsigned char, 48> buffer;

    for (std::size_t i = 0; i < buffer.size(); i++) {
        auto hexs = str.substr(2 * i, 2);

        if (::isxdigit(hexs[0]) && ::isxdigit(hexs[1])) {
            buffer[i] = strtol(hexs.c_str(), NULL, 16);
        } else {
            throw std::runtime_error("Scalar: decoding invalid hex");
        }
    }

    deserialize(buffer.data());
}

void ScalarT<384>::get_bits(std::vector<bool>& bits) const {
    unsigned char bin[48];
    serialize(bin);

    for (int i = 0; i < 48; ++i) {
        int32_t val = bin[i];
        for (int j = 7; j >= 0; j--) {
            bits.push_back((val >> j) & 1);
        }
    }
}

} // namespace secp_primitives
