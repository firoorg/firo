#ifndef FIRO_LIBSPARK_PARAMS_H
#define FIRO_LIBSPARK_PARAMS_H

#include <secp256k1/include/Scalar.h>
#include <secp256k1/include/GroupElement.h>
#include <serialize.h>
#include <sync.h>

using namespace secp_primitives;

namespace spark {

template <unsigned Bits>
class ParamsT {
public:
    using GroupElement = GroupElementT<Bits>;

    static ParamsT const* get_default();
    static ParamsT const* get_test();

    const GroupElement& get_F() const;
    const GroupElement& get_G() const;
    const GroupElement& get_H() const;
    const GroupElement& get_U() const;

    std::size_t get_memo_bytes() const;

    std::size_t get_max_M_range() const;
    const std::vector<GroupElement>& get_G_range() const;
    const std::vector<GroupElement>& get_H_range() const;

    std::size_t get_n_grootle() const;
    std::size_t get_m_grootle() const;
    const std::vector<GroupElement>& get_G_grootle() const;
    const std::vector<GroupElement>& get_H_grootle() const;

private:
    ParamsT(
        const std::size_t memo_bytes,
        const std::size_t max_M_range,
        const std::size_t n_grootle,
        const std::size_t m_grootle
    );

private:
    static CCriticalSection cs_instance;
    static std::unique_ptr<ParamsT> instance;

    // Global generators
    GroupElement F;
    GroupElement G;
    GroupElement H;
    GroupElement U;

    // Coin parameters
    std::size_t memo_bytes; // This MUST NOT exceed 256, since the length is encoded to 8 bits

    // Range proof parameters
    std::size_t max_M_range;
    std::vector<GroupElement> G_range, H_range;

    // One-of-many parameters
    std::size_t n_grootle, m_grootle;
    std::vector<GroupElement> G_grootle;
    std::vector<GroupElement> H_grootle;
};

using Params = ParamsT<256>;

}

#endif
