#include "../include/MultiExponent.h"

#include "../include/secp256k1.h"
#include "../field.h"
#include "../field_impl.h"
#include "../group.h"
#include "../group_impl.h"
#include "../scalar.h"
#include "../scalar_impl.h"
#include "../ecmult.h"
#include "../ecmult_impl.h"
#include "../src/scratch_impl.h"
#include "../src/ecmult_impl.h"

#include <openssl/crypto.h>


typedef struct {
    secp256k1_scalar *sc;
    secp256k1_gej *pt;
} ecmult_multi_data;

int ecmult_multi_callback(secp256k1_scalar *sc, secp256k1_gej *pt, size_t idx, void *cbdata) {
    ecmult_multi_data *data = (ecmult_multi_data*) cbdata;
    *sc = data->sc[idx];
    *pt = data->pt[idx];
    return 1;
}

namespace secp_primitives {

MultiExponent::MultiExponent(const MultiExponent& other)
        : sc_(new secp256k1_scalar[other.n_points])
        , pt_(new secp256k1_gej[other.n_points])
        , n_points(other.n_points)
{
    for(int i = 0; i < n_points; ++i)
    {
        (reinterpret_cast<secp256k1_scalar *>(sc_))[i] = (reinterpret_cast<secp256k1_scalar *>(other.sc_))[i];
        (reinterpret_cast<secp256k1_gej *>(pt_))[i] = (reinterpret_cast<secp256k1_gej *>(other.pt_))[i];
    }
}

MultiExponent::MultiExponent(const std::vector<GroupElement>& generators, const std::vector<Scalar>& powers){
    sc_ = new secp256k1_scalar[powers.size()];
    pt_ = new secp256k1_gej[generators.size()];
    n_points = generators.size();
    for(int i = 0; i < n_points; ++i)
    {
        (reinterpret_cast<secp256k1_scalar *>(sc_))[i] = *reinterpret_cast<const secp256k1_scalar *>(powers[i].get_value());
        (reinterpret_cast<secp256k1_gej *>(pt_))[i] = *reinterpret_cast<const secp256k1_gej *>(generators[i].get_value());
    }
}

MultiExponent::~MultiExponent(){
    delete []reinterpret_cast<secp256k1_scalar *>(sc_);
    delete []reinterpret_cast<secp256k1_gej *>(pt_);
}

GroupElement MultiExponent::get_multiple() {
#ifndef USE_ENDOMORPHISM
    // The callback path converts one Jacobian point at a time. For a single
    // Pippenger batch we can share the inversion and call the same kernel.
    // Leave small inputs, batch splitting and endomorphism scalar splitting
    // to the dispatcher below. Both paths are variable-time.
    if (n_points >= ECMULT_PIPPENGER_THRESHOLD && n_points <= ECMULT_MAX_POINTS_PER_BATCH) {
        const auto count = static_cast<std::size_t>(n_points);
        const auto* points = static_cast<const secp256k1_gej*>(pt_);
        const auto* scalars = static_cast<const secp256k1_scalar*>(sc_);
        std::vector<secp256k1_ge> affine(count);
        {
            // Affine coordinates are (X/Z^2, Y/Z^3). Skip points at infinity
            // when inverting Z, since their Z may be zero. Keep their slots
            // in affine so each point stays paired with its original scalar.
            std::vector<secp256k1_fe> z;
            z.reserve(count);
            for (std::size_t i = 0; i < count; ++i) {
                if (!points[i].infinity)
                    z.push_back(points[i].z);
            }
            std::vector<secp256k1_fe> inverse(z.size());
            secp256k1_fe_inv_all_var(inverse.data(), z.data(), z.size());
            std::size_t j = 0;
            for (std::size_t i = 0; i < count; ++i) {
                if (points[i].infinity)
                    secp256k1_ge_set_infinity(&affine[i]);
                else
                    secp256k1_ge_set_gej_zinv(&affine[i], &points[i], &inverse[j++]);
            }
        }

        // Match secp256k1_ecmult_pippenger_wnaf's workspace. There is no
        // extra generator term, so we need one state and digit array per
        // input. The odd magnitudes below 2^(window + 1) use 2^window buckets.
        const int window = secp256k1_pippenger_bucket_window(count);
        std::vector<secp256k1_gej> buckets(std::size_t{1} << window);
        std::vector<secp256k1_pippenger_point_state> states(count);
        std::vector<int> digits(count * WNAF_SIZE(window + 1));
        secp256k1_pippenger_state state{digits.data(), states.data()};
        secp256k1_gej result;
        secp256k1_ecmult_pippenger_wnaf(buckets.data(), window, &state, &result, scalars, affine.data(), count);

        // Provers also use this path. Match secp256k1_ecmult_pippenger_batch's
        // cleanup of scalar digits, skew corrections and bucket sums.
        OPENSSL_cleanse(digits.data(), digits.size() * sizeof(digits[0]));
        OPENSSL_cleanse(states.data(), states.size() * sizeof(states[0]));
        OPENSSL_cleanse(buckets.data(), buckets.size() * sizeof(buckets[0]));
        return GroupElement(&result);
    }
#endif

    secp256k1_gej r;

    ecmult_multi_data data;
    data.sc = reinterpret_cast<secp256k1_scalar *>(sc_);
    data.pt = reinterpret_cast<secp256k1_gej *>(pt_);

    secp256k1_scratch *scratch;
    if (n_points > ECMULT_PIPPENGER_THRESHOLD) {
        int bucket_window = secp256k1_pippenger_bucket_window(n_points);
        size_t scratch_size = secp256k1_pippenger_scratch_size(n_points, bucket_window);
        scratch = secp256k1_scratch_create(NULL, scratch_size + PIPPENGER_SCRATCH_OBJECTS*ALIGNMENT);
    } else {
        size_t scratch_size = secp256k1_strauss_scratch_size(n_points);
        scratch = secp256k1_scratch_create(NULL, scratch_size + STRAUSS_SCRATCH_OBJECTS*ALIGNMENT);
    }

    secp256k1_ecmult_context ctx;

    secp256k1_ecmult_multi_var(&ctx, scratch, &r, NULL, ecmult_multi_callback, &data, n_points);

    secp256k1_scratch_destroy(scratch);

    return  reinterpret_cast<secp256k1_scalar *>(&r);
}

}// namespace secp_primitives
