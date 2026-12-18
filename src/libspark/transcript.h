#ifndef FIRO_SPARK_TRANSCRIPT_H
#define FIRO_SPARK_TRANSCRIPT_H
#include <openssl/evp.h>
#include "util.h"

namespace spark {

using namespace secp_primitives;

template <unsigned Bits>
class TranscriptT {
public:
    using Scalar = ScalarT<Bits>;
    using GroupElement = GroupElementT<Bits>;

    TranscriptT(const std::string);
    TranscriptT& operator=(const TranscriptT&);
    ~TranscriptT();
    void add(const std::string, const Scalar&);
    void add(const std::string, const std::vector<Scalar>&);
    void add(const std::string, const GroupElement&);
    void add(const std::string, const std::vector<GroupElement>&);
    void add(const std::string, const std::vector<unsigned char>&);
    void add(const std::string label, const std::vector<std::vector<unsigned char>>& data);
    Scalar challenge(const std::string);

private:
    void size(const std::size_t size_);
    void include_flag(const unsigned char);
    void include_label(const std::string);
    void include_data(const std::vector<unsigned char>&);
    EVP_MD_CTX* ctx;
};

using Transcript = TranscriptT<256>;

}

#endif
