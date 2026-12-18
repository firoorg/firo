#include "include/GroupElement.h"
#include "convert.h"
#include "include/secp256k1.h"

#include "../field.h"
#include "../field_impl.h"
#include "../num.h"
#include "../num_impl.h"
#include "../group.h"
#include "../group_impl.h"
#include "../hash.h"
#include "../hash_impl.h"
#include "../scalar.h"
#include "../scalar_impl.h"
#include "../ecmult.h"
#include "../ecmult_impl.h"

#include <openssl/rand.h>

#include <array>
#include <sstream>
#include <stdexcept>
#include <string>

#include <stdlib.h>

static secp256k1_ecmult_context ctx;

// Converts the value from secp256k1_gej to secp256k1_ge and returns.
static secp256k1_ge gej_to_ge(const secp256k1_gej &gej)
{
    secp256k1_ge ge;
    secp256k1_gej j(gej);
    secp256k1_ge_set_gej(&ge, &j);
    return ge;
}

//	Implements the algorithm from:
//   Indifferentiable Hashing to Barreto-Naehrig Curves
//    Pierre-Alain Fouque and Mehdi Tibouchi
//    Latincrypt 2012
//
static void indifferent_hash(secp256k1_ge* ge, const secp256k1_fe* t)
{
    static const secp256k1_fe c = SECP256K1_FE_CONST(0x0a2d2ba9, 0x3507f1df, 0x233770c2, 0xa797962c, 0xc61f6d15, 0xda14ecd4, 0x7d8d27ae, 0x1cd5f852);
    static const secp256k1_fe d = SECP256K1_FE_CONST(0x851695d4, 0x9a83f8ef, 0x919bb861, 0x53cbcb16, 0x630fb68a, 0xed0a766a, 0x3ec693d6, 0x8e6afa40);
    static const secp256k1_fe b = SECP256K1_FE_CONST(0, 0, 0, 0, 0, 0, 0, 7);
    static const secp256k1_fe b_plus_one = SECP256K1_FE_CONST(0, 0, 0, 0, 0, 0, 0, 8);

    secp256k1_fe wn, wd, x1n, x2n, x3n, x3d, jinv, tmp, x1, x2, x3, alphain, betain, gammain, y1, y2, y3;
    int alphaquad, betaquad;

    secp256k1_fe_mul(&wn, &c, t); /* mag 1 */
    secp256k1_fe_sqr(&wd, t); /* mag 1 */
    secp256k1_fe_add(&wd, &b_plus_one); /* mag 2 */
    secp256k1_fe_mul(&tmp, t, &wn); /* mag 1 */
    secp256k1_fe_negate(&tmp, &tmp, 1); /* mag 2 */
    secp256k1_fe_mul(&x1n, &d, &wd); /* mag 1 */
    secp256k1_fe_add(&x1n, &tmp); /* mag 3 */
    x2n = x1n; /* mag 3 */
    secp256k1_fe_add(&x2n, &wd); /* mag 5 */
    secp256k1_fe_negate(&x2n, &x2n, 5); /* mag 6 */
    secp256k1_fe_mul(&x3d, &c, t); /* mag 1 */
    secp256k1_fe_sqr(&x3d, &x3d); /* mag 1 */
    secp256k1_fe_sqr(&x3n, &wd); /* mag 1 */
    secp256k1_fe_add(&x3n, &x3d); /* mag 2 */
    secp256k1_fe_mul(&jinv, &x3d, &wd); /* mag 1 */
    secp256k1_fe_inv(&jinv, &jinv); /* mag 1 */
    secp256k1_fe_mul(&x1, &x1n, &x3d); /* mag 1 */
    secp256k1_fe_mul(&x1, &x1, &jinv); /* mag 1 */
    secp256k1_fe_mul(&x2, &x2n, &x3d); /* mag 1 */
    secp256k1_fe_mul(&x2, &x2, &jinv); /* mag 1 */
    secp256k1_fe_mul(&x3, &x3n, &wd); /* mag 1 */
    secp256k1_fe_mul(&x3, &x3, &jinv); /* mag 1 */

    secp256k1_fe_sqr(&alphain, &x1); /* mag 1 */
    secp256k1_fe_mul(&alphain, &alphain, &x1); /* mag 1 */
    secp256k1_fe_add(&alphain, &b); /* mag 2 */
    secp256k1_fe_sqr(&betain, &x2); /* mag 1 */
    secp256k1_fe_mul(&betain, &betain, &x2); /* mag 1 */
    secp256k1_fe_add(&betain, &b); /* mag 2 */
    secp256k1_fe_sqr(&gammain, &x3); /* mag 1 */
    secp256k1_fe_mul(&gammain, &gammain, &x3); /* mag 1 */
    secp256k1_fe_add(&gammain, &b); /* mag 2 */

    alphaquad = secp256k1_fe_sqrt(&y1, &alphain);
    betaquad = secp256k1_fe_sqrt(&y2, &betain);
    secp256k1_fe_sqrt(&y3, &gammain);

    secp256k1_fe_cmov(&x1, &x2, (!alphaquad) & betaquad);
    secp256k1_fe_cmov(&y1, &y2, (!alphaquad) & betaquad);
    secp256k1_fe_cmov(&x1, &x3, (!alphaquad) & !betaquad);
    secp256k1_fe_cmov(&y1, &y3, (!alphaquad) & !betaquad);

    secp256k1_ge_set_xy(ge, &x1, &y1);

    /* The linked algorithm from the paper uses the Jacobi symbol of t to
     * determine the Jacobi symbol of the produced y coordinate. Since the
     * rest of the algorithm only uses t^2, we can safely use another criterion
     * as long as negation of t results in negation of the y coordinate. Here
     * we choose to use t's oddness, as it is faster to determine. */
    secp256k1_fe_negate(&tmp, &ge->y, 1);
    secp256k1_fe_cmov(&ge->y, &tmp, secp256k1_fe_is_odd(t));
}

namespace secp_primitives {

GroupElementT<256>::GroupElementT()
        : g_(new secp256k1_gej())
{
    auto g = reinterpret_cast<secp256k1_gej *>(g_);
    secp256k1_gej_clear(g);
    g->infinity = 1;
}

GroupElementT<256>::GroupElementT(const GroupElement& other)
        : g_(new secp256k1_gej(*reinterpret_cast<secp256k1_gej *>(other.g_)))
{
}

GroupElementT<256>::GroupElementT(const void *g)
        : g_(new secp256k1_gej(*reinterpret_cast<const secp256k1_gej *>(g)))
{
}

static void _convertToFieldElement(secp256k1_fe *r, const char* str, int base) {
    uint8_t buffer[32];
    _convertToBytes(buffer, str, base);
    secp256k1_fe_set_b32(r, buffer);
}

GroupElementT<256>::GroupElementT(const char* x,const char* y, int base)
        : g_(new secp256k1_gej())
{
    auto g = reinterpret_cast<secp256k1_gej *>(g_);

    secp256k1_gej_clear(g);
    secp256k1_ge element;
    _convertToFieldElement(&element.x,x,base);
    _convertToFieldElement(&element.y,y,base);
    element.infinity = 0;
    secp256k1_gej_set_ge(g,&element);
}

GroupElementT<256>::~GroupElementT()
{
    delete reinterpret_cast<secp256k1_gej *>(g_);
}

GroupElement& GroupElementT<256>::operator=(const GroupElement &other)
{
    return set(other);
}

GroupElement& GroupElementT<256>::set(const GroupElement &other)
{
    *reinterpret_cast<secp256k1_gej *>(g_) = *reinterpret_cast<secp256k1_gej *>(other.g_);
    return *this;
}

GroupElement GroupElementT<256>::operator*(const Scalar& multiplier) const
{
    secp256k1_gej result;
    secp256k1_scalar ng;
    secp256k1_scalar_set_int(&ng,0);
    secp256k1_ecmult(&ctx,&result,reinterpret_cast<secp256k1_gej *>(g_), reinterpret_cast<const secp256k1_scalar *>(multiplier.get_value()),&ng);
    return &result;
}

GroupElement& GroupElementT<256>::operator*=(const Scalar& multiplier)
{
    auto g = reinterpret_cast<secp256k1_gej *>(g_);
    secp256k1_scalar ng;
    secp256k1_scalar_set_int(&ng,0);
    secp256k1_ecmult(&ctx,g,g, reinterpret_cast<const secp256k1_scalar *>(multiplier.get_value()),&ng);
    return *this;
}

GroupElement GroupElementT<256>::operator+(const GroupElement &other) const
{
    secp256k1_gej result_gej;
    secp256k1_gej_add_var(&result_gej, reinterpret_cast<secp256k1_gej *>(g_), reinterpret_cast<secp256k1_gej *>(other.g_), NULL);
    return &result_gej;
}

GroupElement& GroupElementT<256>::operator+=(const GroupElement& other)
{
    auto g = reinterpret_cast<secp256k1_gej *>(g_);
    secp256k1_gej_add_var(g, g, reinterpret_cast<secp256k1_gej *>(other.g_), NULL);
    return *this;
}

GroupElement GroupElementT<256>::inverse() const
{
    secp256k1_gej result_gej;
    secp256k1_gej_neg(&result_gej,reinterpret_cast<secp256k1_gej *>(g_));
    return &result_gej;
}

void GroupElementT<256>::square()
{
    auto g = reinterpret_cast<secp256k1_gej *>(g_);
    secp256k1_gej_double_var(g, g, NULL);
}

bool GroupElementT<256>::operator==(const  GroupElement& other) const
{
    auto g = reinterpret_cast<secp256k1_gej *>(g_);
    auto og = reinterpret_cast<secp256k1_gej *>(other.g_);

    if(g->infinity && og->infinity)
        return true;
    if(g->infinity != og->infinity)
        return false;
    secp256k1_ge this_ge = gej_to_ge(*g);
    secp256k1_ge other_ge = gej_to_ge(*og);
    if(!secp256k1_fe_equal(&this_ge.x, &other_ge.x))
        return false;
    if(!secp256k1_fe_equal(&this_ge.y, &other_ge.y))
        return false;

    return true;
}

bool GroupElementT<256>::operator!=(const  GroupElement& other) const
{
    return !(*this == other);
}

bool GroupElementT<256>::isMember() const
{
    secp256k1_ge v1 = gej_to_ge(*reinterpret_cast<secp256k1_gej *>(g_));
    if (secp256k1_ge_is_infinity(&v1)) {
        return true;
    }
    return secp256k1_ge_is_valid_var(&v1);
}

bool GroupElementT<256>::isInfinity() const
{
    return secp256k1_gej_is_infinity(reinterpret_cast<const secp256k1_gej *>(g_));
}

void GroupElementT<256>::randomize() {
    unsigned char temp[32] = { 0 };

    do {
        if (RAND_bytes(temp, 32) != 1) {
            throw "Unable to generate random GroupElement";
        }
        generate(temp);
    } while (!(this->isMember()));
}

GroupElement& GroupElementT<256>::generate(unsigned char* seed){
    static const unsigned char prefix1[16] = "1st generationn";
    static const unsigned char prefix2[16] = "2nd generationn";
    secp256k1_fe t = SECP256K1_FE_CONST(0, 0, 0, 0, 0, 0, 0, 4);
    secp256k1_ge add;
    secp256k1_gej accum;
    secp256k1_sha256_t sha256;
    unsigned char b32[32];
    secp256k1_sha256_initialize(&sha256);
    secp256k1_sha256_write(&sha256, prefix1, 16);
    secp256k1_sha256_write(&sha256, seed, 32);
    secp256k1_sha256_finalize(&sha256, b32);
    secp256k1_fe_set_b32(&t, b32);
    indifferent_hash(&add, &t);
    secp256k1_gej_set_ge(&accum, &add);
    secp256k1_sha256_initialize(&sha256);
    secp256k1_sha256_write(&sha256, prefix2, 16);
    secp256k1_sha256_write(&sha256, seed, 32);
    secp256k1_sha256_finalize(&sha256, b32);
    secp256k1_fe_set_b32(&t, b32);
    indifferent_hash(&add, &t);
    secp256k1_gej_add_ge(&accum, &accum, &add);
    secp256k1_ge_set_gej(&add, &accum);
    // Store the summed point. set_xquad would force a quadratic-residue y, and the
    // old sign bit only existed to undo that.
    secp256k1_fe_normalize(&add.x);
    secp256k1_fe_normalize(&add.y);
    secp256k1_gej_set_ge(reinterpret_cast<secp256k1_gej *>(g_), &add);
    return *this;
}

void GroupElementT<256>::normalSha256(unsigned char* result) const {
    GroupElement tmp = *this;
    auto g = reinterpret_cast<secp256k1_gej *>(tmp.g_);
    secp256k1_fe_normalize(&g->x);
    secp256k1_fe_normalize(&g->y);
    tmp.sha256(result);
}

void GroupElementT<256>::sha256(unsigned char* result) const {
    auto g = reinterpret_cast<secp256k1_gej *>(g_);
    unsigned char buff[64];
    secp256k1_fe_get_b32(&buff[0], &g->x);
    secp256k1_fe_get_b32(&buff[32], &g->y);
    secp256k1_rfc6979_hmac_sha256_t sha256;
    secp256k1_rfc6979_hmac_sha256_initialize(&sha256, buff, 64);
    secp256k1_rfc6979_hmac_sha256_generate(&sha256,  result, 32);
}

std::string GroupElementT<256>::tostring() const {
    int base = 10;
    secp256k1_ge ge = gej_to_ge(*reinterpret_cast<secp256k1_gej *>(g_));

    if (ge.infinity) {
    return std::string("O");
    }

    std::stringstream str;
    unsigned char buffer[32];

    str << '(';
    secp256k1_fe_get_b32(buffer,&ge.x);
    str << _convertToString(buffer, base);
    str << ',';
    secp256k1_fe_get_b32(buffer,&ge.y);
    str << _convertToString(buffer, base);
    str << ')';

    return str.str();
}

std::string GroupElementT<256>::GetHex() const {
    int base = 16;
    secp256k1_ge ge = gej_to_ge(*reinterpret_cast<secp256k1_gej *>(g_));

    if (ge.infinity) {
        return std::string("O");
    }

    std::stringstream str;
    unsigned char buffer[32];

    str << '(';
    secp256k1_fe_get_b32(buffer,&ge.x);
    str << _convertToString(buffer, base);
    str << ',';
    secp256k1_fe_get_b32(buffer,&ge.y);
    str << _convertToString(buffer, base);
    str << ')';

    return str.str();
}

unsigned char* GroupElementT<256>::serialize() const {
    auto g = reinterpret_cast<secp256k1_gej *>(g_);
    unsigned char* data = new unsigned char[ 2 * sizeof(secp256k1_fe)];
    memcpy(&data[0], &g->x.n[0], sizeof(secp256k1_fe));
    memcpy(&data[0] + sizeof(secp256k1_fe), &g->y.n[0], sizeof(secp256k1_fe));
    return data;
}

unsigned char* GroupElementT<256>::serialize(unsigned char* buffer) const {
    secp256k1_ge value = gej_to_ge(*reinterpret_cast<secp256k1_gej *>(g_));
    secp256k1_fe x = value.x;
    secp256k1_fe y = value.y;
    secp256k1_fe_normalize(&x);
    secp256k1_fe_normalize(&y);
    unsigned char oddness = secp256k1_fe_is_odd(&y);
    unsigned char infinity = value.infinity;
    secp256k1_fe_get_b32(buffer, &x);
    buffer[32] = oddness;
    buffer[33] = infinity;
    return buffer + memoryRequired();
}

const unsigned char* GroupElementT<256>::deserialize(const unsigned char* buffer) {
    secp256k1_fe x;
    secp256k1_fe_set_b32(&x, buffer);
    unsigned char oddness = buffer[32];
    unsigned char infinity = buffer[33];
    secp256k1_ge result;
    secp256k1_ge_set_xo_var(&result, &x, (int)oddness);
    result.infinity = (int)infinity;

    secp256k1_gej_set_ge(reinterpret_cast<secp256k1_gej *>(g_), &result);

    if (!secp256k1_ge_is_valid_var(&result) && !result.infinity) {
        throw std::invalid_argument("GroupElement: deserialize failed");
    }
    return buffer + memoryRequired();
}

std::vector<unsigned char> GroupElementT<256>::getvch() const {
    unsigned char buffer[memoryRequired()];
    serialize(buffer);
    std::vector<unsigned char> result;
    result.insert(result.begin(), buffer, buffer + memoryRequired());
    return result;
}

std::size_t GroupElementT<256>::hash() const
{
    auto ge = gej_to_ge(*reinterpret_cast<secp256k1_gej *>(g_));
    std::array<unsigned char, 32 * 2> coord;

    if (ge.infinity) {
        coord.fill(0);
    } else {
        secp256k1_fe_get_b32(&coord[0], &ge.x);
        secp256k1_fe_get_b32(&coord[32], &ge.y);
    }

    return std::hash<std::string>()(std::string(coord.begin(), coord.end()));
}

std::size_t GroupElementT<256>::get_hash() const {
    secp256k1_fe x = reinterpret_cast<secp256k1_gej *>(g_)->x;
    secp256k1_fe_normalize(&x);
    return x.n[0] ^ (x.n[1] << 16);
}

const void* GroupElementT<256>::get_value() const {
    return g_;
}

GroupElement& GroupElementT<256>::set_base_g() {
    secp256k1_gej_set_ge(reinterpret_cast<secp256k1_gej *>(g_), &secp256k1_ge_const_g);
    return *this;
}

} // namespace secp_primitives
