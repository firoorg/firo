#ifndef SECP384R1_ARITH_H
#define SECP384R1_ARITH_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Low-level NIST P-384 arithmetic, for protocols built on the curve.
 *
 * A scalar is an integer modulo the group order n, as 6 little-endian 64-bit
 * limbs; the functions here expect it reduced and return it reduced. A point
 * is a Jacobian triple (X, Y, Z) of 18 limbs, each coordinate in s2n-bignum's
 * Montgomery domain; Z = 0 is the point at infinity. Byte forms of scalars and
 * coordinates are 48-byte big-endian. Outputs may be the same as inputs.
 *
 * Point multiplication by a scalar runs in constant time. Addition,
 * comparison, multi-multiplication and hashing to the curve do not. */

/* Set r from 48 bytes reduced modulo n. Returns 1 if the input was >= n. */
int secp384r1_scalar_set_b48(uint64_t r[6], const unsigned char *in48);
void secp384r1_scalar_get_b48(unsigned char *out48, const uint64_t a[6]);
void secp384r1_scalar_set_u64(uint64_t r[6], uint64_t v);
void secp384r1_scalar_add(uint64_t r[6], const uint64_t a[6], const uint64_t b[6]);
void secp384r1_scalar_negate(uint64_t r[6], const uint64_t a[6]);
void secp384r1_scalar_mul(uint64_t r[6], const uint64_t a[6], const uint64_t b[6]);
/* The inverse modulo n, or 0 for 0. */
void secp384r1_scalar_inverse(uint64_t r[6], const uint64_t a[6]);
int secp384r1_scalar_is_zero(const uint64_t a[6]);
int secp384r1_scalar_eq(const uint64_t a[6], const uint64_t b[6]);

void secp384r1_point_set_infinity(uint64_t r[18]);
void secp384r1_point_set_generator(uint64_t r[18]);
int secp384r1_point_is_infinity(const uint64_t a[18]);
/* 1 if a is the point at infinity or on the curve. */
int secp384r1_point_is_valid(const uint64_t a[18]);
/* Set r to (x, y) without checking it is on the curve. */
void secp384r1_point_set_xy(uint64_t r[18], const unsigned char *x48, const unsigned char *y48);
/* Set r to the point with this x whose y has the given parity. Returns 0 if
 * x >= p or no point has this x. */
int secp384r1_point_set_xo(uint64_t r[18], const unsigned char *x48, int odd);
/* Write the affine coordinates of a. Returns 0 for the point at infinity. */
int secp384r1_point_get_xy(unsigned char *x48, unsigned char *y48, const uint64_t a[18]);
void secp384r1_point_add(uint64_t r[18], const uint64_t a[18], const uint64_t b[18]);
void secp384r1_point_double(uint64_t r[18], const uint64_t a[18]);
void secp384r1_point_negate(uint64_t r[18], const uint64_t a[18]);
void secp384r1_point_mul(uint64_t r[18], const uint64_t a[18], const uint64_t k[6]);
int secp384r1_point_eq(const uint64_t a[18], const uint64_t b[18]);
/* r = sum of scalars[i] * points[i] for i < n, where points holds n points of
 * 18 limbs and scalars n scalars of 6 limbs. Returns 0 if out of memory. */
int secp384r1_point_multi_mul(uint64_t r[18], const uint64_t *points, const uint64_t *scalars, size_t n);
/* hash_to_curve with the P384_XMD:SHA-384_SSWU_RO_ suite of RFC 9380, under
 * the domain separation tag dst of at most 255 bytes. Returns 0 on failure. */
int secp384r1_hash_to_curve(uint64_t r[18], const unsigned char *msg, size_t msglen, const unsigned char *dst, size_t dstlen);

#ifdef __cplusplus
}
#endif

#endif /* SECP384R1_ARITH_H */
