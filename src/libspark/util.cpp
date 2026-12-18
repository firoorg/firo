#include "util.h"

namespace spark {

using namespace secp_primitives;

// Encrypt a diversifier using AES-256
template <unsigned Bits>
std::vector<unsigned char> SparkUtilsT<Bits>::diversifier_encrypt(const std::vector<unsigned char>& key, const uint64_t i) {
    // Serialize the diversifier
    CDataStream i_stream(SER_NETWORK, PROTOCOL_VERSION);
    i_stream << i;

    // Assert proper sizes
    if (key.size() != AES256_KEYSIZE) {
        throw std::invalid_argument("Bad diversifier encryption key size");
    }

    // Encrypt using padded AES-256 (CBC) using a zero IV
    std::vector<unsigned char> ciphertext;
    ciphertext.resize(AES_BLOCKSIZE);
    std::vector<unsigned char> iv;
    iv.resize(AES_BLOCKSIZE);

    AES256CBCEncrypt aes(key.data(), iv.data(), true);
    std::vector<unsigned char> plaintext;
    plaintext.insert(plaintext.begin(), i_stream.begin(), i_stream.end());
    plaintext.resize(AES_BLOCKSIZE);
    aes.Encrypt(plaintext.data(), i_stream.size(), ciphertext.data());

    return ciphertext;
}

// Decrypt a diversifier using AES-256
template <unsigned Bits>
uint64_t SparkUtilsT<Bits>::diversifier_decrypt(const std::vector<unsigned char>& key, const std::vector<unsigned char>& d) {
    // Assert proper sizes
    if (key.size() != AES256_KEYSIZE) {
        throw std::invalid_argument("Bad diversifier decryption key size");
    }
    if (d.size() != AES_BLOCKSIZE) {
        throw std::invalid_argument("Bad diversifier ciphertext size");
    }

    std::vector<unsigned char> iv;
    iv.resize(AES_BLOCKSIZE);

    // Decrypt using padded AES-256 (CBC) using a zero IV, ensuring that the decrypted data is the expected length
    AES256CBCDecrypt aes(key.data(), iv.data(), true);
    std::vector<unsigned char> plaintext;
    plaintext.resize(AES_BLOCKSIZE);
    int length = aes.Decrypt(d.data(), d.size(), plaintext.data());
    if (length != sizeof(uint64_t)) {
        throw std::runtime_error("Invalid diversifier length");
    }

    // Deserialize the diversifier
    CDataStream i_stream(SER_NETWORK, PROTOCOL_VERSION);
    i_stream.write((const char *)plaintext.data(), sizeof(uint64_t));
    uint64_t i;
    i_stream >> i;

    return i;
}

// Produce a uniformly-sampled group element from a label
template <unsigned Bits>
GroupElementT<Bits> SparkUtilsT<Bits>::hash_generator(const std::string label) {
	const int GROUP_ENCODING = GroupElement::serialize_size;

    // Ensure we can properly populate a group element encoding
    if (EVP_MD_size(EVP_sha512()) < GROUP_ENCODING) {
        throw std::runtime_error("Bad hash size!");
    }

    EVP_MD_CTX* ctx;
    ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_sha512(), NULL);

    // Write the protocol and mode
    std::vector<unsigned char> protocol(LABEL_PROTOCOL.begin(), LABEL_PROTOCOL.end());
    EVP_DigestUpdate(ctx, protocol.data(), protocol.size());
    EVP_DigestUpdate(ctx, &HASH_MODE_GROUP_GENERATOR, sizeof(HASH_MODE_GROUP_GENERATOR));

    // Write the label
    std::vector<unsigned char> bytes(label.begin(), label.end());
    EVP_DigestUpdate(ctx, bytes.data(), bytes.size());

    std::vector<unsigned char> hash;
    hash.resize(EVP_MD_size(EVP_sha512()));
    unsigned char counter = 0;

    EVP_MD_CTX* state_counter;
    state_counter = EVP_MD_CTX_new();
    EVP_DigestInit_ex(state_counter, EVP_sha512(), NULL);

    EVP_MD_CTX* state_finalize;
    state_finalize = EVP_MD_CTX_new();
    EVP_DigestInit_ex(state_finalize, EVP_sha512(), NULL);

    // Finalize the hash
    while (1) {
        // Prepare temporary state for counter testing
        EVP_MD_CTX_copy_ex(state_counter, ctx);

        // Embed the counter
        EVP_DigestUpdate(state_counter, &counter, sizeof(counter));

        // Finalize the hash with a temporary state
        EVP_MD_CTX_copy_ex(state_finalize, state_counter);
        unsigned int TEMP; // We already know the digest length!
        EVP_DigestFinal_ex(state_finalize, hash.data(), &TEMP);

        // Assemble the serialized input
		unsigned char candidate_bytes[GROUP_ENCODING];
		group_encoding_from_hash<Bits>(hash.data(), candidate_bytes);
        GroupElement candidate;
        try {
            candidate.deserialize(candidate_bytes);

            // Deserialization can succeed even with an invalid result
            if (!candidate.isMember()) {
                counter++;
                continue;
            }

            EVP_MD_CTX_free(ctx);
            EVP_MD_CTX_free(state_counter);
            EVP_MD_CTX_free(state_finalize);

            return candidate;
        } catch (const std::exception &) {
            counter++;
        }
    }
}

// Derive an AES key for diversifier encryption/decryption
template <unsigned Bits>
std::vector<unsigned char> SparkUtilsT<Bits>::kdf_diversifier(const Scalar& s1) {
    KDF kdf(LABEL_KDF_DIVERSIFIER, AES256_KEYSIZE);
    
    CDataStream stream(SER_NETWORK, PROTOCOL_VERSION);
    stream << s1;
    kdf.include(stream);

    return kdf.finalize();
}

// Derive a ChaCha20 key for AEAD operations
template <unsigned Bits>
std::vector<unsigned char> SparkUtilsT<Bits>::kdf_aead(const GroupElement& K_der) {
    KDF kdf(LABEL_KDF_AEAD, AEAD_KEY_SIZE);

    CDataStream stream(SER_NETWORK, PROTOCOL_VERSION);
    stream << K_der;
    kdf.include(stream);

    return kdf.finalize();
}

// Derive a ChaCha20 key commitment for AEAD operations
template <unsigned Bits>
std::vector<unsigned char> SparkUtilsT<Bits>::commit_aead(const GroupElement& K_der) {
    // We use a KDF here because of the output size
    KDF kdf(LABEL_COMMIT_AEAD, AEAD_COMMIT_SIZE);

    CDataStream stream(SER_NETWORK, PROTOCOL_VERSION);
    stream << K_der;
    kdf.include(stream);

    return kdf.finalize();
}

// Hash-to-group function H_div
template <unsigned Bits>
GroupElementT<Bits> SparkUtilsT<Bits>::hash_div(const std::vector<unsigned char>& d) {
    Hash hash(LABEL_HASH_DIV);

    CDataStream stream(SER_NETWORK, PROTOCOL_VERSION);
    stream << d;
    hash.include(stream);

    return hash.finalize_group<Bits>();
}

// Hash-to-scalar function H_Q2
template <unsigned Bits>
ScalarT<Bits> SparkUtilsT<Bits>::hash_Q2(const Scalar& s1, const Scalar& i) {
    Hash hash(LABEL_HASH_Q2);

    CDataStream stream(SER_NETWORK, PROTOCOL_VERSION);
    stream << s1;
    stream << i;
    hash.include(stream);

    return hash.finalize_scalar<Bits>();
}

// Hash-to-scalar function H_k
template <unsigned Bits>
ScalarT<Bits> SparkUtilsT<Bits>::hash_k(const Scalar& k) {
    Hash hash(LABEL_HASH_K);

    CDataStream stream(SER_NETWORK, PROTOCOL_VERSION);
    stream << k;
    hash.include(stream);

    return hash.finalize_scalar<Bits>();
}

// Hash-to-scalar function H_ser
template <unsigned Bits>
ScalarT<Bits> SparkUtilsT<Bits>::hash_ser(const Scalar& k, const std::vector<unsigned char>& serial_context) {
    Hash hash(LABEL_HASH_SER);

    CDataStream stream(SER_NETWORK, PROTOCOL_VERSION);
    stream << k;
    stream << serial_context;
    hash.include(stream);

    return hash.finalize_scalar<Bits>();
}

// Hash-to-scalar function H_val
template <unsigned Bits>
ScalarT<Bits> SparkUtilsT<Bits>::hash_val(const Scalar& k) {
    Hash hash(LABEL_HASH_VAL);

    CDataStream stream(SER_NETWORK, PROTOCOL_VERSION);
    stream << k;
    hash.include(stream);

    return hash.finalize_scalar<Bits>();
}

// Hash-to-scalar function H_ser1
template <unsigned Bits>
ScalarT<Bits> SparkUtilsT<Bits>::hash_ser1(const Scalar& s, const GroupElement& D) {
    Hash hash(LABEL_HASH_SER1);

    CDataStream stream(SER_NETWORK, PROTOCOL_VERSION);
    stream << s;
    stream << D;
    hash.include(stream);

    return hash.finalize_scalar<Bits>();
}

// Hash-to-scalar function H_val1
template <unsigned Bits>
ScalarT<Bits> SparkUtilsT<Bits>::hash_val1(const Scalar& s, const GroupElement& D) {
    Hash hash(LABEL_HASH_VAL1);

    CDataStream stream(SER_NETWORK, PROTOCOL_VERSION);
    stream << s;
    stream << D;
    hash.include(stream);

    return hash.finalize_scalar<Bits>();
}

template class SparkUtilsT<256>;
#ifdef HAVE_SECP384R1
template class SparkUtilsT<384>;
#endif

}
