#include "../include/MultiExponent.h"

#include <secp384r1_arith.h>

#include <cstring>
#include <new>
#include <stdexcept>

namespace secp_primitives {

MultiExponentT<384>::MultiExponentT(const MultiExponentT& other)
        : points_(other.points_)
        , scalars_(other.scalars_)
{
}

MultiExponentT<384>::MultiExponentT(const std::vector<GroupElementT<384>>& generators, const std::vector<ScalarT<384>>& powers) {
    if (generators.size() != powers.size()) {
        throw std::invalid_argument("MultiExponent: generators and powers differ in number");
    }
    points_.resize(18 * generators.size());
    scalars_.resize(6 * powers.size());
    for (std::size_t i = 0; i < generators.size(); ++i) {
        memcpy(&points_[18 * i], generators[i].g_, 18 * sizeof(uint64_t));
        memcpy(&scalars_[6 * i], powers[i].get_value(), 6 * sizeof(uint64_t));
    }
}

MultiExponentT<384>::~MultiExponentT() {
}

GroupElementT<384> MultiExponentT<384>::get_multiple() {
    GroupElementT<384> result;
    if (!secp384r1_point_multi_mul(result.g_, points_.data(), scalars_.data(), points_.size() / 18)) {
        throw std::bad_alloc();
    }
    return result;
}

} // namespace secp_primitives
