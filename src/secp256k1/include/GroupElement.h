#ifndef SECP_GROUP_ELEMENT_H
#define SECP_GROUP_ELEMENT_H

#include "Scalar.h"

#include <cstddef>
#include <cstdint>
#include <ostream>
#include <string>
#include <vector>

#include <stddef.h>


namespace secp_primitives {

// A point of an elliptic curve: Bits is 256 for secp256k1 and 384 for
// secp384r1 (NIST P-384). Both versions have the same interface.
template<unsigned Bits>
class GroupElementT;

template<unsigned Bits>
class MultiExponentT;

template<>
class GroupElementT<256> final {
public:
    static constexpr std::size_t serialize_size = 34;

public:

  GroupElementT();

  ~GroupElementT();

  GroupElementT(const GroupElementT& other);

  GroupElementT(const char* x,const char* y,  int base = 10);

  GroupElementT& set(const GroupElementT& other);

  GroupElementT& operator=(const GroupElementT& other);

  // Operator for multiplying with a scalar number.
  GroupElementT operator*(const ScalarT<256>& multiplier) const;

  // Operator for multiplying with a scalar number.
  GroupElementT& operator*=(const ScalarT<256>& multiplier);

  // Operator for adding to another element.
  GroupElementT operator+(const GroupElementT& other) const;

  // Operator for adding to another element.
  GroupElementT& operator+=(const GroupElementT& other);

  GroupElementT inverse() const;

  void square();


  bool isMember() const;

  bool isInfinity() const;


  bool operator==(const GroupElementT&other) const;

  bool operator!=(const GroupElementT&other) const;

  GroupElementT& generate(unsigned char* seed);

  void normalSha256(unsigned char* result) const;

  void sha256(unsigned char* result) const;

  void randomize();

  std::string tostring() const;

  std::string GetHex() const;

  friend std::ostream& operator<< ( std::ostream& os, const GroupElementT& s ) {
        os << s.tostring() ;
        return os;
  }

  static constexpr size_t memoryRequired() { return serialize_size; }
  unsigned char* serialize() const;
  unsigned char* serialize(unsigned char* buffer) const;
  // The function deserializes the GroupElementT and checks the validity,
  // it accepts infinity point, handle it based on your use case
  unsigned const char* deserialize(unsigned const char* buffer);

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

  //function name like in CBignum
  std::vector<unsigned char> getvch() const;

  std::size_t hash() const;

  std::size_t get_hash() const;

  GroupElementT& set_base_g();

  friend class MultiExponentT<256>;
private:
    // Returns the secp object inside it.
    const void * get_value() const;

    GroupElementT(const void *g);

private:
    void *g_; // secp256k1_gej

};

// A point of secp384r1 (NIST P-384), computed by the secp384r1 library.
// Its serialized form is x (48 bytes), the parity of y, and an infinity flag;
// the point at infinity is all zeros but the flag.
template<>
class GroupElementT<384> final {
public:
    static constexpr std::size_t serialize_size = 50;

public:

  GroupElementT();

  ~GroupElementT();

  GroupElementT(const GroupElementT& other);

  GroupElementT(const char* x,const char* y,  int base = 10);

  GroupElementT& set(const GroupElementT& other);

  GroupElementT& operator=(const GroupElementT& other);

  // Operator for multiplying with a scalar number, in constant time.
  GroupElementT operator*(const ScalarT<384>& multiplier) const;

  // Operator for multiplying with a scalar number, in constant time.
  GroupElementT& operator*=(const ScalarT<384>& multiplier);

  // Operator for adding to another element.
  GroupElementT operator+(const GroupElementT& other) const;

  // Operator for adding to another element.
  GroupElementT& operator+=(const GroupElementT& other);

  GroupElementT inverse() const;

  void square();


  bool isMember() const;

  bool isInfinity() const;


  bool operator==(const GroupElementT&other) const;

  bool operator!=(const GroupElementT&other) const;

  // Hashes a 48-byte seed to the curve, with the hash_to_curve of RFC 9380.
  GroupElementT& generate(unsigned char* seed);

  void normalSha256(unsigned char* result) const;

  void sha256(unsigned char* result) const;

  void randomize();

  std::string tostring() const;

  std::string GetHex() const;

  friend std::ostream& operator<< ( std::ostream& os, const GroupElementT& s ) {
        os << s.tostring() ;
        return os;
  }

  static constexpr size_t memoryRequired() { return serialize_size; }
  unsigned char* serialize() const;
  unsigned char* serialize(unsigned char* buffer) const;
  // The function deserializes the GroupElementT and checks the validity,
  // it accepts infinity point, handle it based on your use case
  unsigned const char* deserialize(unsigned const char* buffer);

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

  //function name like in CBignum
  std::vector<unsigned char> getvch() const;

  std::size_t hash() const;

  std::size_t get_hash() const;

  GroupElementT& set_base_g();

  friend class MultiExponentT<384>;
private:
    uint64_t g_[18]; // Jacobian X, Y, Z in s2n-bignum's Montgomery domain

};

using GroupElement = GroupElementT<256>;

} // namespace secp_primitives

namespace std {
    template<unsigned Bits>
    struct hash<secp_primitives::GroupElementT<Bits>>
    {
        size_t operator()(const secp_primitives::GroupElementT<Bits>& g) const
        {
            return g.get_hash();
        }
    };
} // namespace std

#endif // SECP_GROUP_ELEMENT_H
