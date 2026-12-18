#include "../secp256k1/include/MultiExponent.h"

#include <boost/filesystem.hpp>
#include <boost/test/unit_test.hpp>
#include <boost/thread.hpp>

BOOST_AUTO_TEST_SUITE(multiexponentation_tests)

BOOST_AUTO_TEST_CASE(multiexponentation_test)
{
    std::vector<int> sizes = {1, 4, 20, 57, 136, 159, 160, 161, 235, 1260, 4420, 7880, 16050, 10, 100, 1000, 5000};

    for(unsigned int j = 0; j < sizes.size(); ++j){
        int size = sizes[j];
        std::vector<secp_primitives::GroupElement> gens;
        std::vector<secp_primitives::Scalar> scalars;

        secp_primitives::GroupElement r;
        gens.resize(size);
        scalars.resize(size);
        for (int i = 0; i < size; ++i) {
            gens[i].randomize();
            // Mix affine points with distinct projective Z coordinates.
            if (i % 2 == 0)
                gens[i] += gens[i];
            scalars[i].randomize();

            r += gens[i] * scalars[i];
        }

        secp_primitives::MultiExponent multiexponent(gens, scalars);
        secp_primitives::GroupElement result = multiexponent.get_multiple();

        BOOST_CHECK_EQUAL(r,result);
        BOOST_CHECK_EQUAL(r, multiexponent.get_multiple_public());
    }
}

BOOST_AUTO_TEST_CASE(multiexponentation_public_identities)
{
    using secp_primitives::GroupElement;
    using secp_primitives::MultiExponent;
    using secp_primitives::Scalar;

    std::vector<GroupElement> points(256);
    std::vector<Scalar> scalars(points.size(), Scalar(1));
    BOOST_CHECK(MultiExponent(points, scalars).get_multiple_public().isInfinity());

    GroupElement point;
    point.randomize();
    points[1] = point + point;
    points[19] = point;
    scalars[19] = Scalar();
    points.back() = points[1].inverse();
    BOOST_CHECK(MultiExponent(points, scalars).get_multiple_public().isInfinity());

    scalars[1] = Scalar(2);
    BOOST_CHECK_EQUAL(MultiExponent(points, scalars).get_multiple_public(), points[1]);
}

BOOST_AUTO_TEST_SUITE_END()
