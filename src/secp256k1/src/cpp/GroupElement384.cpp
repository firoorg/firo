#include "include/GroupElement.h"
#include "convert.h"

#include <secp384r1_arith.h>

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <stdexcept>
#include <string>

namespace secp_primitives {

// The domain separation tag of generate(), in the form RFC 9380 section 3.1 suggests.
static const char GENERATE_DST[] = "FIRO-V01-CS01-with-P384_XMD:SHA-384_SSWU_RO_";

// Affine x and y, or zeros for the point at infinity.
static void affine_bytes(unsigned char* x, unsigned char* y, const uint64_t* g) {
    if (!secp384r1_point_get_xy(x, y, g)) {
        memset(x, 0, 48);
        memset(y, 0, 48);
    }
}

static void hmac_sha256(unsigned char* out, const unsigned char* key, const unsigned char* data, std::size_t len) {
    unsigned char mac[32];
    unsigned int maclen = 0;
    if (HMAC(EVP_sha256(), key, 32, data, len, mac, &maclen) == NULL || maclen != 32) {
        throw std::runtime_error("GroupElement: HMAC failed");
    }
    memcpy(out, mac, 32);
}

GroupElementT<384>::GroupElementT() {
    secp384r1_point_set_infinity(g_);
}

GroupElementT<384>::GroupElementT(const GroupElementT& other) {
    memcpy(g_, other.g_, sizeof(g_));
}

GroupElementT<384>::GroupElementT(const char* x, const char* y, int base) {
    uint8_t bx[48], by[48];
    _convertToBytes(bx, x, base);
    _convertToBytes(by, y, base);
    secp384r1_point_set_xy(g_, bx, by);
}

GroupElementT<384>::~GroupElementT() {
}

GroupElementT<384>& GroupElementT<384>::operator=(const GroupElementT& other) {
    return set(other);
}

GroupElementT<384>& GroupElementT<384>::set(const GroupElementT& other) {
    memcpy(g_, other.g_, sizeof(g_));
    return *this;
}

GroupElementT<384> GroupElementT<384>::operator*(const ScalarT<384>& multiplier) const {
    GroupElementT result;
    secp384r1_point_mul(result.g_, g_, multiplier.get_value());
    return result;
}

GroupElementT<384>& GroupElementT<384>::operator*=(const ScalarT<384>& multiplier) {
    secp384r1_point_mul(g_, g_, multiplier.get_value());
    return *this;
}

GroupElementT<384> GroupElementT<384>::operator+(const GroupElementT& other) const {
    GroupElementT result;
    secp384r1_point_add(result.g_, g_, other.g_);
    return result;
}

GroupElementT<384>& GroupElementT<384>::operator+=(const GroupElementT& other) {
    secp384r1_point_add(g_, g_, other.g_);
    return *this;
}

GroupElementT<384> GroupElementT<384>::inverse() const {
    GroupElementT result;
    secp384r1_point_negate(result.g_, g_);
    return result;
}

void GroupElementT<384>::square() {
    secp384r1_point_double(g_, g_);
}

bool GroupElementT<384>::operator==(const GroupElementT& other) const {
    return secp384r1_point_eq(g_, other.g_);
}

bool GroupElementT<384>::operator!=(const GroupElementT& other) const {
    return !(*this == other);
}

bool GroupElementT<384>::isMember() const {
    return secp384r1_point_is_valid(g_);
}

bool GroupElementT<384>::isInfinity() const {
    return secp384r1_point_is_infinity(g_);
}

void GroupElementT<384>::randomize() {
    unsigned char temp[48] = { 0 };

    do {
        if (RAND_bytes(temp, 48) != 1) {
            throw std::runtime_error("Unable to generate random GroupElement");
        }
        generate(temp);
    } while (!(this->isMember()));
}

GroupElementT<384>& GroupElementT<384>::generate(unsigned char* seed) {
    if (!secp384r1_hash_to_curve(g_, seed, 48, reinterpret_cast<const unsigned char*>(GENERATE_DST), sizeof(GENERATE_DST) - 1)) {
        throw std::runtime_error("GroupElement: hashing to the curve failed");
    }
    return *this;
}

void GroupElementT<384>::normalSha256(unsigned char* result) const {
    sha256(result);
}

// 32 bytes from the RFC 6979 HMAC-SHA256 generator keyed with the affine x
// and y, as GroupElementT<256> does.
void GroupElementT<384>::sha256(unsigned char* result) const {
    unsigned char key[96];
    unsigned char k[32], v[32], buf[32 + 1 + 96];
    affine_bytes(key, key + 48, g_);

    memset(v, 0x01, sizeof(v));
    memset(k, 0x00, sizeof(k));
    for (unsigned char round = 0; round < 2; ++round) {
        memcpy(buf, v, 32);
        buf[32] = round;
        memcpy(buf + 33, key, sizeof(key));
        hmac_sha256(k, k, buf, sizeof(buf));
        hmac_sha256(v, k, v, 32);
    }
    hmac_sha256(result, k, v, 32);
}

std::string GroupElementT<384>::tostring() const {
    if (isInfinity()) {
        return std::string("O");
    }

    unsigned char x[48], y[48];
    affine_bytes(x, y, g_);
    return "(" + _convertToString(x, 10) + "," + _convertToString(y, 10) + ")";
}

std::string GroupElementT<384>::GetHex() const {
    if (isInfinity()) {
        return std::string("O");
    }

    unsigned char x[48], y[48];
    affine_bytes(x, y, g_);
    return "(" + _convertToString(x, 16) + "," + _convertToString(y, 16) + ")";
}

unsigned char* GroupElementT<384>::serialize() const {
    unsigned char x[48], y[48];
    affine_bytes(x, y, g_);
    unsigned char* data = new unsigned char[96];
    memcpy(data, x, 48);
    memcpy(data + 48, y, 48);
    return data;
}

unsigned char* GroupElementT<384>::serialize(unsigned char* buffer) const {
    unsigned char y[48];
    affine_bytes(buffer, y, g_);
    buffer[48] = y[47] & 1;
    buffer[49] = isInfinity();
    return buffer + memoryRequired();
}

const unsigned char* GroupElementT<384>::deserialize(const unsigned char* buffer) {
    const unsigned char odd = buffer[48];
    const unsigned char infinity = buffer[49];
    if (infinity == 1 && odd == 0 && std::all_of(buffer, buffer + 48, [](unsigned char b) { return b == 0; })) {
        secp384r1_point_set_infinity(g_);
    } else if (infinity != 0 || odd > 1 || !secp384r1_point_set_xo(g_, buffer, odd)) {
        throw std::invalid_argument("GroupElement: deserialize failed");
    }
    return buffer + memoryRequired();
}

std::vector<unsigned char> GroupElementT<384>::getvch() const {
    unsigned char buffer[memoryRequired()];
    serialize(buffer);
    return std::vector<unsigned char>(buffer, buffer + memoryRequired());
}

std::size_t GroupElementT<384>::hash() const {
    unsigned char coord[96];
    affine_bytes(coord, coord + 48, g_);
    return std::hash<std::string>()(std::string(coord, coord + sizeof(coord)));
}

std::size_t GroupElementT<384>::get_hash() const {
    unsigned char x[48], y[48];
    affine_bytes(x, y, g_);
    uint64_t lo = 0, next = 0;
    for (int i = 0; i < 8; ++i) {
        lo = (lo << 8) | x[40 + i];
        next = (next << 8) | x[32 + i];
    }
    return lo ^ (next << 16);
}

GroupElementT<384>& GroupElementT<384>::set_base_g() {
    secp384r1_point_set_generator(g_);
    return *this;
}

} // namespace secp_primitives
