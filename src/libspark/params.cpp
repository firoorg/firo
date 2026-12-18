#include "params.h"
#include "chainparams.h"
#include "util.h"

namespace spark {

template <unsigned Bits>
CCriticalSection ParamsT<Bits>::cs_instance;
template <unsigned Bits>
std::unique_ptr<ParamsT<Bits>> ParamsT<Bits>::instance;

// Protocol parameters for deployment
template <unsigned Bits>
ParamsT<Bits> const* ParamsT<Bits>::get_default() {
    if (instance) {
        return instance.get();
    } else {
        LOCK(cs_instance);
        if (instance) {
            return instance.get();
        }

        std::size_t memo_bytes = 31; // 32 bytes after length prepending!
        std::size_t max_M_range = 16;
        std::size_t n_grootle = 8;
        std::size_t m_grootle = 5;

        instance.reset(new ParamsT(memo_bytes, max_M_range, n_grootle, m_grootle));
        return instance.get();
    }
}

// Protocol parameters for testing
template <unsigned Bits>
ParamsT<Bits> const* ParamsT<Bits>::get_test() {
    if (instance) {
        return instance.get();
    } else {
        LOCK(cs_instance);
        if (instance) {
            return instance.get();
        }

        std::size_t memo_bytes = 31; // 32 bytes after length prepending!
        std::size_t max_M_range = 16;
        std::size_t n_grootle = 2;
        std::size_t m_grootle = 4;

        instance.reset(new ParamsT(memo_bytes, max_M_range, n_grootle, m_grootle));
        return instance.get();
    }
}

template <unsigned Bits>
ParamsT<Bits>::ParamsT(
    const std::size_t memo_bytes,
    const std::size_t max_M_range,
    const std::size_t n_grootle,
    const std::size_t m_grootle
)
{
    // Global generators
    this->F = SparkUtilsT<Bits>::hash_generator(LABEL_GENERATOR_F);
    this->G.set_base_g();
    this->H = SparkUtilsT<Bits>::hash_generator(LABEL_GENERATOR_H);
    this->U = SparkUtilsT<Bits>::hash_generator(LABEL_GENERATOR_U);

    // Coin parameters
    this->memo_bytes = memo_bytes;

    // Range proof parameters
    this->max_M_range = max_M_range;
    this->G_range.resize(64*max_M_range);
    this->H_range.resize(64*max_M_range);
    for (std::size_t i = 0; i < 64*max_M_range; i++) {
        this->G_range[i] = SparkUtilsT<Bits>::hash_generator(LABEL_GENERATOR_G_RANGE + " " + std::to_string(i));
        this->H_range[i] = SparkUtilsT<Bits>::hash_generator(LABEL_GENERATOR_H_RANGE + " " + std::to_string(i));
    }

    // One-of-many parameters
    if (n_grootle < 2 || m_grootle < 3) {
        throw std::invalid_argument("Bad Grootle parameteres");
    }
    this->n_grootle = n_grootle;
    this->m_grootle = m_grootle;
    this->G_grootle.resize(n_grootle * m_grootle);
    this->H_grootle.resize(n_grootle * m_grootle);
    for (std::size_t i = 0; i < n_grootle * m_grootle; i++) {
        this->G_grootle[i] = SparkUtilsT<Bits>::hash_generator(LABEL_GENERATOR_G_GROOTLE + " " + std::to_string(i));
        this->H_grootle[i] = SparkUtilsT<Bits>::hash_generator(LABEL_GENERATOR_H_GROOTLE + " " + std::to_string(i));
    }
}

template <unsigned Bits>
const GroupElementT<Bits>& ParamsT<Bits>::get_F() const {
    return this->F;
}

template <unsigned Bits>
const GroupElementT<Bits>& ParamsT<Bits>::get_G() const {
    return this->G;
}

template <unsigned Bits>
const GroupElementT<Bits>& ParamsT<Bits>::get_H() const {
    return this->H;
}

template <unsigned Bits>
const GroupElementT<Bits>& ParamsT<Bits>::get_U() const {
    return this->U;
}

template <unsigned Bits>
std::size_t ParamsT<Bits>::get_memo_bytes() const {
    return this->memo_bytes;
}

template <unsigned Bits>
const std::vector<GroupElementT<Bits>>& ParamsT<Bits>::get_G_range() const {
    return this->G_range;
}

template <unsigned Bits>
const std::vector<GroupElementT<Bits>>& ParamsT<Bits>::get_H_range() const {
    return this->H_range;
}

template <unsigned Bits>
const std::vector<GroupElementT<Bits>>& ParamsT<Bits>::get_G_grootle() const {
    return this->G_grootle;
}

template <unsigned Bits>
const std::vector<GroupElementT<Bits>>& ParamsT<Bits>::get_H_grootle() const {
    return this->H_grootle;
}

template <unsigned Bits>
std::size_t ParamsT<Bits>::get_max_M_range() const {
    return this->max_M_range;
}

template <unsigned Bits>
std::size_t ParamsT<Bits>::get_n_grootle() const {
    return this->n_grootle;
}

template <unsigned Bits>
std::size_t ParamsT<Bits>::get_m_grootle() const {
    return this->m_grootle;
}

template class ParamsT<256>;
#ifdef HAVE_SECP384R1
template class ParamsT<384>;
#endif

}
