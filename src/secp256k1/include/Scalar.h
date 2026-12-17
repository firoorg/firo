#ifndef SCALAR_H
#define SCALAR_H

#include <array>
#include <cstdint>
#include <functional>
#include <ostream>
#include <string>
#include <vector>

#include <inttypes.h>
#include <stddef.h>

namespace secp_primitives {

// A scalar of the group of an elliptic curve: Bits is 256 for secp256k1 and
// 384 for secp384r1 (NIST P-384). Both versions have the same interface.
template<unsigned Bits>
class ScalarT;

// A wrapper over scalar value of Secp library.
template<>
class ScalarT<256> final {
public:

    ScalarT();
    // Constructor from integer.
    ScalarT(uint64_t value);

    // Copy constructor
    ScalarT(const ScalarT& other);

    ScalarT(const unsigned char* str);

    ~ScalarT();

    ScalarT& set(const ScalarT& other);

    ScalarT& operator=(const ScalarT& other);

    ScalarT& operator=(unsigned int i);

    ScalarT& operator=(const unsigned char *bin);

    ScalarT operator*(const ScalarT& other) const;

    ScalarT& operator*=(const ScalarT& other);

    ScalarT operator+(const ScalarT& other) const;

    ScalarT& operator+=(const ScalarT& other);

    ScalarT operator-(const ScalarT& other) const;

    ScalarT& operator-=(const ScalarT& other);

    bool operator==(const ScalarT& other) const;
    bool operator!=(const ScalarT& other) const;

    ScalarT inverse() const;

    ScalarT negate() const;

    ScalarT square() const;

    ScalarT exponent(const ScalarT& exp) const;
    ScalarT exponent(uint64_t exponent) const;

    ScalarT& randomize();

    ScalarT& memberFromSeed(unsigned char* seed);

    ScalarT& generate(unsigned char* buff);

    ScalarT& mod_p();

    ScalarT hash(const unsigned char* data,size_t len);

    std::size_t get_hash() const;

    bool isMember() const;

    bool isZero() const;

    // Returns the secp object inside it.
    const void * get_value() const;

    friend std::ostream& operator<< ( std::ostream& os, const ScalarT& c) {
        os << c.tostring();
    return os;
    }

    std::string tostring() const;

    static constexpr size_t memoryRequired() { return 32; }

    unsigned char* serialize(unsigned char* buffer) const;
    unsigned const char* deserialize(unsigned const char* buffer);

    std::string GetHex() const;
    void SetHex(const std::string& str);

    // These functions are for READWRITE() in serialize.h

    template<typename Stream>
    inline void Serialize(Stream& s) const {
        constexpr int size = memoryRequired();
        unsigned char buffer[size];
        serialize(buffer);
        char* b = (char*)buffer;
        s.write(b, size);
    }

    template<typename Stream>
    inline void Unserialize(Stream& s) {
        constexpr int size = memoryRequired();
        unsigned char buffer[size];
        char* b = (char*)buffer;
        s.read(b, size);
        deserialize(buffer);
    }

    void get_bits(std::vector<bool>& bits) const;

private:
    // Constructor from secp object.
    ScalarT(const void *value);

private:
    void *value_; // secp256k1_scalar

};

// A scalar modulo the order of secp384r1 (NIST P-384), computed by the
// secp384r1 library. Its byte forms are 48 bytes long.
template<>
class ScalarT<384> final {
public:

    ScalarT();
    // Constructor from integer.
    ScalarT(uint64_t value);

    ScalarT(const ScalarT& other);

    ScalarT(const unsigned char* str);

    ~ScalarT();

    ScalarT& set(const ScalarT& other);

    ScalarT& operator=(const ScalarT& other);

    ScalarT& operator=(unsigned int i);

    ScalarT& operator=(const unsigned char *bin);

    ScalarT operator*(const ScalarT& other) const;

    ScalarT& operator*=(const ScalarT& other);

    ScalarT operator+(const ScalarT& other) const;

    ScalarT& operator+=(const ScalarT& other);

    ScalarT operator-(const ScalarT& other) const;

    ScalarT& operator-=(const ScalarT& other);

    bool operator==(const ScalarT& other) const;
    bool operator!=(const ScalarT& other) const;

    ScalarT inverse() const;

    ScalarT negate() const;

    ScalarT square() const;

    ScalarT exponent(const ScalarT& exp) const;
    ScalarT exponent(uint64_t exponent) const;

    ScalarT& randomize();

    ScalarT& memberFromSeed(unsigned char* seed);

    ScalarT& generate(unsigned char* buff);

    ScalarT& mod_p();

    ScalarT hash(const unsigned char* data,size_t len);

    std::size_t get_hash() const;

    bool isMember() const;

    bool isZero() const;

    // Returns the limbs inside it, for the secp384r1 library.
    const uint64_t * get_value() const;

    friend std::ostream& operator<< ( std::ostream& os, const ScalarT& c) {
        os << c.tostring();
    return os;
    }

    std::string tostring() const;

    static constexpr size_t memoryRequired() { return 48; }

    unsigned char* serialize(unsigned char* buffer) const;
    unsigned const char* deserialize(unsigned const char* buffer);

    std::string GetHex() const;
    void SetHex(const std::string& str);

    // These functions are for READWRITE() in serialize.h

    template<typename Stream>
    inline void Serialize(Stream& s) const {
        constexpr int size = memoryRequired();
        unsigned char buffer[size];
        serialize(buffer);
        char* b = (char*)buffer;
        s.write(b, size);
    }

    template<typename Stream>
    inline void Unserialize(Stream& s) {
        constexpr int size = memoryRequired();
        unsigned char buffer[size];
        char* b = (char*)buffer;
        s.read(b, size);
        deserialize(buffer);
    }

    void get_bits(std::vector<bool>& bits) const;

private:
    uint64_t value_[6]; // little-endian limbs, reduced modulo the group order

};

using Scalar = ScalarT<256>;

} // namespace secp_primitives

namespace std {

using namespace secp_primitives;

template<unsigned Bits>
struct hash<ScalarT<Bits>> {
    size_t operator()(const ScalarT<Bits>& s) const {
        return s.get_hash();
    }
};

} // namespace std

#endif // SCALAR_H
