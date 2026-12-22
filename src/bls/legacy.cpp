// Copyright (c) 2021-2026 The Dash Core developers
// Copyright (c) 2026 The Firo Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bls/legacy.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <cstdlib>
#include <cstring>
#include <vector>

namespace {

constexpr size_t FP_SIZE{48};

// (p - 1) / 2, big-endian
const uint8_t HALF_P[FP_SIZE] = {
    0x0d, 0x00, 0x88, 0xf5, 0x1c, 0xbf, 0xf3, 0x4d, 0x25, 0x8d, 0xd3, 0xdb,
    0x21, 0xa5, 0xd6, 0x6b, 0xb2, 0x3b, 0xa5, 0xc2, 0x79, 0xc2, 0x89, 0x5f,
    0xb3, 0x98, 0x69, 0x50, 0x7b, 0x58, 0x7b, 0x12, 0x0f, 0x55, 0xff, 0xff,
    0x58, 0xa9, 0xff, 0xff, 0xdc, 0xff, 0x7f, 0xff, 0xff, 0xff, 0xd5, 0x55};

// 2^-384 mod p, big-endian. See DecodeY().
const uint8_t MONT_R_INV[FP_SIZE] = {
    0x14, 0xfe, 0xc7, 0x01, 0xe8, 0xfb, 0x0c, 0xe9, 0xed, 0x5e, 0x64, 0x27,
    0x3c, 0x4f, 0x53, 0x8b, 0x17, 0x97, 0xab, 0x14, 0x58, 0xa8, 0x8d, 0xe9,
    0x34, 0x3e, 0xa9, 0x79, 0x14, 0x95, 0x6d, 0xc8, 0x7f, 0xe1, 0x12, 0x74,
    0xd8, 0x98, 0xfa, 0xfb, 0xf4, 0xd3, 0x82, 0x59, 0x38, 0x0b, 0x48, 0x20};

// sqrt(-3) mod p, big-endian
const uint8_t SQRT_M3[FP_SIZE] = {
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xbe, 0x32, 0xce, 0x5f,
    0xbe, 0xed, 0x9c, 0xa3, 0x74, 0xd3, 0x8c, 0x0e, 0xd4, 0x1e, 0xef, 0xd5,
    0xbb, 0x67, 0x52, 0x77, 0xcd, 0xf1, 0x2d, 0x11, 0xbc, 0x2f, 0xb0, 0x26,
    0xc4, 0x14, 0x00, 0x04, 0x5c, 0x03, 0xff, 0xff, 0xff, 0xfd, 0xff, 0xfd};

// (sqrt(-3) - 1) / 2 mod p, big-endian
const uint8_t SQRT_M3_M1_O2[FP_SIZE] = {
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x5f, 0x19, 0x67, 0x2f,
    0xdf, 0x76, 0xce, 0x51, 0xba, 0x69, 0xc6, 0x07, 0x6a, 0x0f, 0x77, 0xea,
    0xdd, 0xb3, 0xa9, 0x3b, 0xe6, 0xf8, 0x96, 0x88, 0xde, 0x17, 0xd8, 0x13,
    0x62, 0x0a, 0x00, 0x02, 0x2e, 0x01, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xfe};

// The cofactor h_eff of G2 (RFC 9380, section 8.8.2), little-endian, 636 bits
const uint8_t H_EFF[80] = {
    0x51, 0x55, 0xa9, 0xaa, 0x05, 0x00, 0x02, 0xe8, 0xb4, 0xf6, 0xbb, 0xde,
    0x0a, 0x4c, 0x89, 0x59, 0xa3, 0xf6, 0x89, 0x66, 0xc0, 0xcb, 0x54, 0xe9,
    0x1a, 0x7c, 0x47, 0xd7, 0x69, 0xec, 0xc0, 0x2e, 0xb0, 0x12, 0x12, 0x5d,
    0x01, 0xbf, 0x82, 0x6d, 0x95, 0xdb, 0x31, 0x87, 0x17, 0x2f, 0x9c, 0x32,
    0xe1, 0xff, 0x08, 0x15, 0x03, 0xff, 0x86, 0x99, 0x68, 0xd7, 0x5a, 0x14,
    0xe9, 0xa8, 0xe2, 0x88, 0x28, 0x35, 0x1b, 0xa9, 0x0e, 0x6a, 0x4c, 0x58,
    0xb3, 0x75, 0xee, 0xf2, 0x08, 0x9f, 0xc6, 0x0b};

blst_fp SmallFp(const uint32_t n)
{
    const uint32_t words[12] = {n};
    blst_fp ret;
    blst_fp_from_uint32(&ret, words);
    return ret;
}

bool IsZero(const blst_fp& a)
{
    static const blst_fp zero{};
    return memcmp(&a, &zero, sizeof(a)) == 0;
}

bool IsZero(const blst_fp2& a) { return IsZero(a.fp[0]) && IsZero(a.fp[1]); }

//! Whether a is the larger one of a and -a
bool IsLarger(const blst_fp& a)
{
    uint8_t bytes[FP_SIZE];
    blst_bendian_from_fp(bytes, &a);
    return memcmp(bytes, HALF_P, FP_SIZE) > 0;
}

//! x^3 + 4
blst_fp CurveRhs(const blst_fp& x)
{
    const blst_fp four{SmallFp(4)};
    blst_fp ret;
    blst_fp_sqr(&ret, &x);
    blst_fp_mul(&ret, &ret, &x);
    blst_fp_add(&ret, &ret, &four);
    return ret;
}

//! x^3 + 4 * (i + 1)
blst_fp2 CurveRhs(const blst_fp2& x)
{
    const blst_fp2 b{{SmallFp(4), SmallFp(4)}};
    blst_fp2 ret;
    blst_fp2_sqr(&ret, &x);
    blst_fp2_mul(&ret, &ret, &x);
    blst_fp2_add(&ret, &ret, &b);
    return ret;
}

/**
 * The y coordinate that belongs to x and the sign flag. relic set y to a raw limb of the sign flag
 * and then left it alone if x was the coordinate of no point, without an error. So y is 0 or, as
 * relic keeps numbers in Montgomery form, 2^-384. Such objects are written as the bytes they were
 * read from, and so they pass for valid in transactions.
 */
void DecodeY(blst_p1& point, const bool sign)
{
    const blst_fp rhs{CurveRhs(point.x)};
    if (blst_fp_sqrt(&point.y, &rhs)) {
        blst_fp_cneg(&point.y, &point.y, IsLarger(point.y) != sign);
    } else {
        point.y = {};
        if (sign) blst_fp_from_bendian(&point.y, MONT_R_INV);
    }
}

void DecodeY(blst_p2& point, const bool sign)
{
    const blst_fp2 rhs{CurveRhs(point.x)};
    if (blst_fp2_sqrt(&point.y, &rhs)) {
        // Encode() does not have this rule for a zero second coordinate
        const bool larger{IsLarger(point.y.fp[IsZero(point.y.fp[1]) ? 0 : 1])};
        blst_fp2_cneg(&point.y, &point.y, larger != sign);
    } else {
        point.y = {};
        if (sign) blst_fp_from_bendian(&point.y.fp[0], MONT_R_INV);
    }
}

//! True if the bytes have the infinity flags. ok is whether they are the encoding of infinity.
bool IsInfinity(const uint8_t* bytes, const size_t size, bool& ok)
{
    if ((bytes[0] & 0xc0) != 0xc0) return false;
    ok = bytes[0] == 0xc0 && std::all_of(bytes + 1, bytes + size, [](uint8_t c) { return c == 0; });
    return true;
}

/**
 * The Shallue-van de Woestijne encoding of section 3 of "Indifferentiable Hashing to
 * Barreto-Naehrig Curves" by Fouque and Tibouchi, <https://www.di.ens.fr/~fouque/pub/latincrypt12.pdf>.
 * False for t = 0, which is encoded as infinity.
 */
bool SwEncode(blst_p2_affine& point, const blst_fp2& t)
{
    if (IsZero(t)) return false;

    const blst_fp one{SmallFp(1)};
    const bool parity{IsLarger(t.fp[1])};

    // w = t^2 + b + 1
    const blst_fp2 b1{{SmallFp(5), SmallFp(4)}};
    blst_fp2 w;
    blst_fp2_sqr(&w, &t);
    blst_fp2_add(&w, &w, &b1);
    if (IsZero(w)) {
        point = *blst_p2_affine_generator();
        blst_fp2_cneg(&point.y, &point.y, parity);
        return true;
    }

    // w = sqrt(-3) * t / (t^2 + b + 1)
    blst_fp2 s3{}, s32{};
    blst_fp_from_bendian(&s3.fp[0], SQRT_M3);
    blst_fp_from_bendian(&s32.fp[0], SQRT_M3_M1_O2);
    blst_fp2_inverse(&w, &w);
    blst_fp2_mul(&w, &w, &s3);
    blst_fp2_mul(&w, &w, &t);

    // The first one of these that is the x coordinate of a point:
    // x1 = (sqrt(-3) - 1) / 2 - w * t, x2 = -x1 - 1, x3 = 1 / w^2 + 1
    blst_fp2 x1, x2, x3;
    blst_fp2_mul(&x1, &w, &t);
    blst_fp2_sub(&x1, &s32, &x1);
    blst_fp2_cneg(&x2, &x1, true);
    blst_fp_sub(&x2.fp[0], &x2.fp[0], &one);
    blst_fp2_sqr(&x3, &w);
    blst_fp2_inverse(&x3, &x3);
    blst_fp_add(&x3.fp[0], &x3.fp[0], &one);

    bool found{false};
    for (const blst_fp2* x : {&x1, &x2, &x3}) {
        const blst_fp2 rhs{CurveRhs(*x)};
        point.x = *x;
        found = blst_fp2_sqrt(&point.y, &rhs);
        if (found) break;
    }
    assert(found);
    blst_fp2_cneg(&point.y, &point.y, IsLarger(point.y.fp[1]) != parity);
    return true;
}

//! SHA256(hash || tag || 0) || SHA256(hash || tag || 1) modulo p, for the tag "G2_<i>_c<j>"
blst_fp HashToFp(const uint8_t* hash, const char i, const char j)
{
    uint8_t preimage[40];
    memcpy(preimage, hash, 32);
    const char tag[8]{'G', '2', '_', i, '_', 'c', j, 0};
    memcpy(preimage + 32, tag, sizeof(tag));

    // Each half has 256 bits: high * 2^256 + low
    uint8_t high[FP_SIZE]{}, low[FP_SIZE]{};
    blst_sha256(high + 16, preimage, sizeof(preimage));
    preimage[39] = 1;
    blst_sha256(low + 16, preimage, sizeof(preimage));

    const uint32_t shift[12] = {0, 0, 0, 0, 0, 0, 0, 0, 1};
    blst_fp ret, factor, addend;
    blst_fp_from_uint32(&factor, shift);
    blst_fp_from_bendian(&ret, high);
    blst_fp_from_bendian(&addend, low);
    blst_fp_mul(&ret, &ret, &factor);
    blst_fp_add(&ret, &ret, &addend);
    return ret;
}
/**
 * Sums and multiples of points of G1 the way relic 3a23142b computed them, ported operation by
 * operation, for the points where that is not the group law: points that are not on the curve,
 * and multiples of points that are not in the prime order subgroup.
 *
 * A point is kept in projective coordinates (x/z, y/z) with relic's flag that z is one, which some
 * of its steps rely on.
 */
struct RelicPoint {
    blst_fp x, y, z;
    bool basic;
};

void Add(blst_fp& r, const blst_fp& a, const blst_fp& b) { blst_fp_add(&r, &a, &b); }
void Sub(blst_fp& r, const blst_fp& a, const blst_fp& b) { blst_fp_sub(&r, &a, &b); }
void Mul(blst_fp& r, const blst_fp& a, const blst_fp& b) { blst_fp_mul(&r, &a, &b); }
void Dbl(blst_fp& r, const blst_fp& a) { blst_fp_add(&r, &a, &a); }

//! Field inverse, and zero for zero as in relic's GMP backend
blst_fp Inverse(const blst_fp& a)
{
    blst_fp ret{};
    if (!IsZero(a)) blst_fp_inverse(&ret, &a);
    return ret;
}

const blst_fp& B3()
{
    static const blst_fp b3{SmallFp(12)};
    return b3;
}

bool IsInf(const RelicPoint& p) { return IsZero(p.z); }

RelicPoint Infinity() { return RelicPoint{{}, {}, {}, true}; }

RelicPoint Neg(const RelicPoint& p)
{
    if (IsInf(p)) return Infinity();
    RelicPoint r{p};
    blst_fp_cneg(&r.y, &p.y, true);
    return r;
}

// ep_psi(): (x, y) -> (beta * x, y)
RelicPoint Psi(const RelicPoint& p)
{
    // (-1 - sqrt(-3)) / 2 mod p, big-endian
    static const uint8_t BETA[FP_SIZE] = {
        0x1a, 0x01, 0x11, 0xea, 0x39, 0x7f, 0xe6, 0x99, 0xec, 0x02, 0x40, 0x86,
        0x63, 0xd4, 0xde, 0x85, 0xaa, 0x0d, 0x85, 0x7d, 0x89, 0x75, 0x9a, 0xd4,
        0x89, 0x7d, 0x29, 0x65, 0x0f, 0xb8, 0x5f, 0x9b, 0x40, 0x94, 0x27, 0xeb,
        0x4f, 0x49, 0xff, 0xfd, 0x8b, 0xfd, 0x00, 0x00, 0x00, 0x00, 0xaa, 0xac};
    static const blst_fp beta{[] { blst_fp b; blst_fp_from_bendian(&b, BETA); return b; }()};
    if (IsInf(p)) return Infinity();
    RelicPoint r{p};
    Mul(r.x, p.x, beta);
    return r;
}

// ep_dbl_projc(): Renes, Costello and Batina, algorithm 9, and infinity for a zero x
RelicPoint Double(const RelicPoint& p)
{
    if (IsInf(p) || IsZero(p.x)) return Infinity();
    blst_fp t0, t1, t2, t3;
    RelicPoint r;
    blst_fp_sqr(&t0, &p.y);
    Mul(t3, p.x, p.y);
    if (p.basic) {
        t1 = p.y;
        t2 = B3();
    } else {
        Mul(t1, p.y, p.z);
        blst_fp_sqr(&t2, &p.z);
        Mul(t2, t2, B3());
    }
    Dbl(r.z, t0);
    Dbl(r.z, r.z);
    Dbl(r.z, r.z);
    Mul(r.x, t2, r.z);
    Add(r.y, t0, t2);
    Mul(r.z, t1, r.z);
    Dbl(t1, t2);
    Add(t2, t1, t2);
    Sub(t0, t0, t2);
    Mul(r.y, t0, r.y);
    Add(r.y, r.x, r.y);
    Mul(r.x, t0, t3);
    Dbl(r.x, r.x);
    r.basic = false;
    return r;
}

// ep_add_projc(): Renes, Costello and Batina, algorithms 7 and 8
RelicPoint Add(const RelicPoint& p, const RelicPoint& q)
{
    if (IsInf(p)) return q;
    if (IsInf(q)) return p;
    blst_fp t0, t1, t2, t3, t4, t5;
    RelicPoint r;
    Mul(t0, p.x, q.x);
    Mul(t1, p.y, q.y);
    if (q.basic) {
        Add(t3, q.x, q.y);
        Add(t4, p.x, p.y);
        Mul(t3, t3, t4);
        Add(t4, t0, t1);
        Sub(t3, t3, t4);
        if (p.basic) {
            Add(t4, q.y, p.y);
            Add(r.y, q.x, p.x);
            Add(r.z, t1, B3());
            Sub(t1, t1, B3());
        } else {
            Mul(t4, q.y, p.z);
            Add(t4, t4, p.y);
            Mul(r.y, q.x, p.z);
            Add(r.y, r.y, p.x);
            Mul(t2, p.z, B3());
            Add(r.z, t1, t2);
            Sub(t1, t1, t2);
        }
    } else {
        Mul(t2, p.z, q.z);
        Add(t3, p.x, p.y);
        Add(t4, q.x, q.y);
        Mul(t3, t3, t4);
        Add(t4, t0, t1);
        Sub(t3, t3, t4);
        Add(t4, p.y, p.z);
        Add(t5, q.y, q.z);
        Mul(t4, t4, t5);
        Add(t5, t1, t2);
        Sub(t4, t4, t5);
        Add(r.y, q.x, q.z);
        Add(r.x, p.x, p.z);
        Mul(r.x, r.x, r.y);
        Add(r.y, t0, t2);
        Sub(r.y, r.x, r.y);
        Mul(t2, t2, B3());
        Add(r.z, t1, t2);
        Sub(t1, t1, t2);
    }
    Dbl(r.x, t0);
    Add(t0, t0, r.x);
    Mul(r.y, r.y, B3());
    Mul(r.x, t4, r.y);
    Mul(t2, t3, t1);
    Sub(r.x, t2, r.x);
    Mul(r.y, t0, r.y);
    Mul(t1, t1, r.z);
    Add(r.y, t1, r.y);
    Mul(t0, t0, t3);
    Mul(r.z, r.z, t4);
    Add(r.z, r.z, t0);
    r.basic = false;
    return r;
}

// ep_norm_imp(), given the inverse of z
void Normalize(RelicPoint& p, const blst_fp& zInv)
{
    if (!p.basic) {
        Mul(p.x, p.x, zInv);
        Mul(p.y, p.y, zInv);
        p.z = SmallFp(1);
    }
    p.basic = true;
}

// ep_norm()
RelicPoint Normalize(const RelicPoint& p)
{
    if (IsInf(p)) return Infinity();
    RelicPoint r{p};
    Normalize(r, Inverse(p.z));
    return r;
}

/**
 * ep_norm_sim() with fp_inv_sim(). One z of zero makes all of the inverses zero, and the z of a
 * point that is flagged as normalized is overwritten all the same.
 */
template <size_t N>
void NormalizeAll(RelicPoint (&t)[N])
{
    blst_fp c[N];
    c[0] = t[0].z;
    for (size_t i = 1; i < N; ++i) {
        Mul(c[i], c[i - 1], t[i].z);
    }
    blst_fp u{Inverse(c[N - 1])};
    for (size_t i = N - 1; i > 0; --i) {
        Mul(c[i], u, c[i - 1]);
        Mul(u, u, t[i].z);
    }
    c[0] = u;
    for (size_t i = 0; i < N; ++i) {
        const bool inf{IsInf(t[i])};
        if (!inf) t[i].z = c[i];
        Normalize(t[i], t[i].z);
    }
}

//! A number of up to 512 bits in 32-bit limbs, least significant first
using Limbs = std::array<uint32_t, 16>;

Limbs MulLimbs(const Limbs& a, const Limbs& b)
{
    Limbs r{};
    for (size_t i = 0; i < r.size(); ++i) {
        uint64_t carry{0};
        for (size_t j = 0; i + j < r.size(); ++j) {
            carry += r[i + j] + uint64_t{a[i]} * b[j];
            r[i + j] = uint32_t(carry);
            carry >>= 32;
        }
    }
    return r;
}

bool Bit(const Limbs& a, const size_t i) { return (a[i / 32] >> (i % 32)) & 1; }

//! a >> 256 plus bit 255 of a: the rounded quotient of bn_rec_glv() for an order of 255 bits
Limbs RoundedShift(const Limbs& a)
{
    Limbs r{};
    std::copy(a.begin() + 8, a.end(), r.begin());
    if (Bit(a, 255)) {
        for (size_t i = 0; i < r.size() && ++r[i] == 0; ++i) {}
    }
    return r;
}

int Compare(const Limbs& a, const Limbs& b)
{
    for (size_t i = a.size(); i-- > 0;) {
        if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
    }
    return 0;
}

//! a - b for a >= b
Limbs SubLimbs(const Limbs& a, const Limbs& b)
{
    Limbs r;
    int64_t borrow{0};
    for (size_t i = 0; i < r.size(); ++i) {
        const int64_t d{int64_t{a[i]} - b[i] - borrow};
        r[i] = uint32_t(d);
        borrow = d < 0;
    }
    return r;
}

Limbs AddSmall(Limbs a, uint32_t d)
{
    for (size_t i = 0; i < a.size() && d; ++i) {
        a[i] += d;
        d = a[i] < d;
    }
    return a;
}

bool IsZero(const Limbs& a) { return std::all_of(a.begin(), a.end(), [](uint32_t l) { return l == 0; }); }

//! bn_rec_naf() of width 4: odd digits from -7 to 7, least significant first
std::vector<int8_t> Naf(Limbs t)
{
    std::vector<int8_t> naf;
    while (!IsZero(t)) {
        int8_t u{0};
        if (t[0] & 1) {
            u = int8_t(t[0] & 15);
            if (u > 8) u -= 16;
            t = u < 0 ? AddSmall(t, uint32_t(-u)) : SubLimbs(t, Limbs{uint32_t(u)});
        }
        naf.push_back(u);
        for (size_t i = 0; i < t.size(); ++i) {
            t[i] = (t[i] >> 1) | (i + 1 < t.size() ? t[i + 1] << 31 : 0);
        }
    }
    return naf;
}

// ep_tab() of width 4: p, 3p, 5p, 7p
void Table(RelicPoint (&t)[4], const RelicPoint& p)
{
    t[0] = Normalize(Double(p));
    t[1] = Add(t[0], p);
    for (size_t i = 2; i < 4; ++i) {
        t[i] = Add(t[i - 1], t[0]);
    }
    RelicPoint odd[3]{t[1], t[2], t[3]};
    NormalizeAll(odd);
    std::copy(odd, odd + 3, t + 1);
    t[0] = p;
}

// ep_mul_lwnaf(), which is ep_mul_glv_imp() for this curve, for a scalar below the group order
RelicPoint Multiply(const RelicPoint& p, const blst_scalar& scalar)
{
    Limbs k{};
    for (size_t i = 0; i < 32; ++i) {
        k[i / 4] |= uint32_t{scalar.b[i]} << (8 * (i % 4));
    }
    if (IsZero(k) || IsInf(p)) return Infinity();

    // bn_rec_glv() with relic's v1 = (1, 1, z^2) and v2 = (V2_0, z^2 - 1, -1). The rounded quotient
    // for v1 is bit 255 of k, which is zero, so k0 = k - b2 * (z^2 - 1) and k1 = b2.
    static const Limbs V2_0{0xf6cfee2f, 0x63f6e522, 0xe01faadd, 0x7c6becf1, 0x1};
    static const Limbs V2_1{0xffffffff, 0x00000000, 0x0001a402, 0xac45a401};
    const Limbs b2{RoundedShift(MulLimbs(k, V2_0))};
    const Limbs prod{MulLimbs(b2, V2_1)};
    const bool k0Neg{Compare(k, prod) < 0};
    const Limbs k0{k0Neg ? SubLimbs(prod, k) : SubLimbs(k, prod)};

    RelicPoint t[4];
    Table(t, k0Neg ? Neg(p) : p);
    std::vector<int8_t> naf0{Naf(k0)}, naf1{Naf(b2)};
    const size_t len{std::max(naf0.size(), naf1.size())};
    naf0.resize(len);
    naf1.resize(len);

    RelicPoint r{Infinity()};
    for (size_t i = len; i-- > 0;) {
        r = Double(r);
        if (naf0[i] > 0) r = Add(r, t[naf0[i] / 2]);
        if (naf0[i] < 0) r = Add(r, Neg(t[-naf0[i] / 2]));
        if (naf1[i] != 0) {
            // the table is of -p if k0 is negative, and k1 is not
            RelicPoint q{Psi(t[std::abs(naf1[i]) / 2])};
            if (k0Neg) q = Neg(q);
            r = Add(r, naf1[i] > 0 ? q : Neg(q));
        }
    }
    return Normalize(r);
}

RelicPoint FromBlst(const blst_p1& p)
{
    if (blst_p1_is_inf(&p)) return Infinity();
    blst_p1_affine a;
    blst_p1_to_affine(&a, &p);
    return RelicPoint{a.x, a.y, SmallFp(1), true};
}

blst_p1 ToBlst(const RelicPoint& p)
{
    if (IsInf(p)) return {};
    const RelicPoint n{Normalize(p)};
    return blst_p1{n.x, n.y, SmallFp(1)};
}
} // namespace

namespace bls_legacy {

void HashToG2(blst_p2& out, const uint8_t* hash)
{
    blst_p2 sum{};
    for (const char i : {'0', '1'}) {
        const blst_fp2 t{{HashToFp(hash, i, '0'), HashToFp(hash, i, '1')}};
        blst_p2_affine point;
        if (SwEncode(point, t)) blst_p2_add_or_double_affine(&sum, &sum, &point);
    }
    blst_p2_mult(&out, &sum, H_EFF, 636);
}

bool Decode(blst_p1& out, const uint8_t* bytes)
{
    out = {};
    bool ok;
    if (IsInfinity(bytes, FP_SIZE, ok)) return ok;

    uint8_t x[FP_SIZE];
    memcpy(x, bytes, FP_SIZE);
    x[0] &= 0x7f;
    // blst reduces a coordinate that is not below p, as relic did
    blst_fp_from_bendian(&out.x, x);
    out.z = SmallFp(1);
    DecodeY(out, bytes[0] & 0x80);
    return true;
}

bool Decode(blst_p2& out, const uint8_t* bytes)
{
    out = {};
    bool ok;
    if (IsInfinity(bytes, 2 * FP_SIZE, ok)) return ok;

    uint8_t x0[FP_SIZE];
    memcpy(x0, bytes, FP_SIZE);
    x0[0] &= 0x7f;
    blst_fp_from_bendian(&out.x.fp[0], x0);
    blst_fp_from_bendian(&out.x.fp[1], bytes + FP_SIZE);
    out.z.fp[0] = SmallFp(1);
    DecodeY(out, bytes[0] & 0x80);
    return true;
}

void Encode(uint8_t* bytes, const blst_p1& in)
{
    if (blst_p1_is_inf(&in)) {
        memset(bytes, 0, FP_SIZE);
        bytes[0] = 0xc0;
        return;
    }
    blst_p1_affine point;
    blst_p1_to_affine(&point, &in);
    blst_bendian_from_fp(bytes, &point.x);
    if (IsLarger(point.y)) bytes[0] |= 0x80;
}

void Encode(uint8_t* bytes, const blst_p2& in)
{
    if (blst_p2_is_inf(&in)) {
        memset(bytes, 0, 2 * FP_SIZE);
        bytes[0] = 0xc0;
        return;
    }
    blst_p2_affine point;
    blst_p2_to_affine(&point, &in);
    blst_bendian_from_fp(bytes, &point.x.fp[0]);
    blst_bendian_from_fp(bytes + FP_SIZE, &point.x.fp[1]);
    if (IsLarger(point.y.fp[1])) bytes[0] |= 0x80;
}

void Add(blst_p1& sum, const blst_p1& point)
{
    sum = ToBlst(Add(FromBlst(sum), FromBlst(point)));
}

blst_p1 Multiply(const blst_p1& point, const blst_scalar& scalar)
{
    return ToBlst(Multiply(FromBlst(point), scalar));
}

} // namespace bls_legacy
