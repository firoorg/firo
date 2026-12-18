#ifndef FIRO_SPARK_HASH_H
#define FIRO_SPARK_HASH_H
#include <openssl/evp.h>
#include "util.h"

namespace spark {

using namespace secp_primitives;

// Builds a candidate group element encoding from hash output: the x coordinate,
// its parity and a zero infinity flag
template <unsigned Bits>
inline void group_encoding_from_hash(const unsigned char* hash, unsigned char* encoding)
{
	constexpr std::size_t x_size = GroupElementT<Bits>::serialize_size - 2;
	memcpy(encoding, hash, x_size);
	// secp256k1 reads any nonzero parity byte as odd; secp384r1 accepts only 0 or 1
	encoding[x_size] = Bits == 256 ? hash[x_size] : hash[x_size] & 1;
	encoding[x_size + 1] = 0;
}

class Hash {
public:
	Hash(const std::string label);
	~Hash();
	void include(CDataStream& data);
	std::vector<unsigned char> finalize();
	template <unsigned Bits = 256>
	ScalarT<Bits> finalize_scalar();
	template <unsigned Bits = 256>
	GroupElementT<Bits> finalize_group();

private:
	void include_size(std::size_t size);
	EVP_MD_CTX* ctx;
};

}

#endif
