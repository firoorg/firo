#ifndef SECP_MULTIEXPONENT_H
#define SECP_MULTIEXPONENT_H

#include <cstdint>
#include <vector>
#include "../include/GroupElement.h"
#include "../include/Scalar.h"

namespace secp_primitives {

template<>
class MultiExponentT<256> {
public:
    MultiExponentT(const MultiExponentT& other);
    MultiExponentT(const std::vector<GroupElementT<256>>& generators, const std::vector<ScalarT<256>>& powers);
    ~MultiExponentT();

    GroupElementT<256> get_multiple();

private:
    void  *sc_; // secp256k1_scalar[]
    void  *pt_; // secp256k1_gej[]
    int n_points;
};

// The sum of powers[i] * generators[i], by Pippenger's method in variable time.
template<>
class MultiExponentT<384> {
public:
    MultiExponentT(const MultiExponentT& other);
    MultiExponentT(const std::vector<GroupElementT<384>>& generators, const std::vector<ScalarT<384>>& powers);
    ~MultiExponentT();

    GroupElementT<384> get_multiple();

private:
    std::vector<uint64_t> points_;  // 18 limbs each
    std::vector<uint64_t> scalars_; // 6 limbs each
};

using MultiExponent = MultiExponentT<256>;

}// namespace secp_primitives

#endif //SECP_MULTIEXPONENT_H
