/**********************************************************************
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

#ifndef SECP256K1_FIELD_REPR_IMPL_H_
#define SECP256K1_FIELD_REPR_IMPL_H_

#if defined HAVE_CONFIG_H
#include "libsecp256k1-config.h"
#endif

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif
#include <s2n-bignum.h>
#ifdef __cplusplus
}
#endif

#include "util.h"
#include "num.h"
#include "field.h"

/** Implements arithmetic modulo FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFE FFFFFC2F
 *  with the formally verified s2n-bignum routines, represented as 4 uint64_t's in base 2^64 that are
 *  always fully reduced. The s2n-bignum routines are constant time.
 */

#define SECP256K1_FE_P0 0xFFFFFFFEFFFFFC2FULL

#if defined(__x86_64__)
#include <cpuid.h>

/* The default s2n-bignum multiplication routines use the BMI2 and ADX instructions. Their _alt
 * versions compute the same results without them, and are used until the CPU is known to have both.
 * This is set before main() runs, so callers that run earlier just take the _alt path. */
static int secp256k1_fe_s2n_have_bmi2_adx = 0;

__attribute__((constructor)) static void secp256k1_fe_s2n_detect_cpu(void) {
    unsigned int eax, ebx, ecx, edx;
    if (__get_cpuid_count(7, 0, &eax, &ebx, &ecx, &edx)) {
        secp256k1_fe_s2n_have_bmi2_adx = ((ebx >> 8) & 1) & ((ebx >> 19) & 1);
    }
}

SECP256K1_INLINE static void secp256k1_fe_s2n_mul(uint64_t *r, const uint64_t *a, const uint64_t *b) {
    if (secp256k1_fe_s2n_have_bmi2_adx) {
        bignum_mul_p256k1(r, a, b);
    } else {
        bignum_mul_p256k1_alt(r, a, b);
    }
}

SECP256K1_INLINE static void secp256k1_fe_s2n_sqr(uint64_t *r, const uint64_t *a) {
    if (secp256k1_fe_s2n_have_bmi2_adx) {
        bignum_sqr_p256k1(r, a);
    } else {
        bignum_sqr_p256k1_alt(r, a);
    }
}

SECP256K1_INLINE static void secp256k1_fe_s2n_cmul(uint64_t *r, uint64_t c, const uint64_t *a) {
    if (secp256k1_fe_s2n_have_bmi2_adx) {
        bignum_cmul_p256k1(r, c, a);
    } else {
        bignum_cmul_p256k1_alt(r, c, a);
    }
}
#elif defined(__aarch64__)
#define secp256k1_fe_s2n_mul bignum_mul_p256k1
#define secp256k1_fe_s2n_sqr bignum_sqr_p256k1
#define secp256k1_fe_s2n_cmul bignum_cmul_p256k1
#else
#error "USE_FIELD_4X64 requires an x86_64 or aarch64 target"
#endif

#ifdef VERIFY
static void secp256k1_fe_verify(const secp256k1_fe *a) {
    const uint64_t *d = a->n;
    int r = 1;
    r &= !((d[3] & d[2] & d[1]) == 0xFFFFFFFFFFFFFFFFULL && d[0] >= SECP256K1_FE_P0);
    r &= (a->magnitude >= 0);
    r &= (a->magnitude <= 2048);
    if (a->normalized) {
        r &= (a->magnitude <= 1);
    }
    VERIFY_CHECK(r == 1);
}
#else
static void secp256k1_fe_verify(const secp256k1_fe *a) {
    (void)a;
}
#endif

static void secp256k1_fe_normalize(secp256k1_fe *r) {
#ifdef VERIFY
    r->magnitude = 1;
    r->normalized = 1;
    secp256k1_fe_verify(r);
#endif
    (void)r;
}

static void secp256k1_fe_normalize_weak(secp256k1_fe *r) {
#ifdef VERIFY
    r->magnitude = 1;
    secp256k1_fe_verify(r);
#endif
    (void)r;
}

static void secp256k1_fe_normalize_var(secp256k1_fe *r) {
    secp256k1_fe_normalize(r);
}

static int secp256k1_fe_normalizes_to_zero(secp256k1_fe *r) {
    secp256k1_fe_verify(r);
    return (r->n[0] | r->n[1] | r->n[2] | r->n[3]) == 0;
}

static int secp256k1_fe_normalizes_to_zero_var(secp256k1_fe *r) {
    return secp256k1_fe_normalizes_to_zero(r);
}

SECP256K1_INLINE static void secp256k1_fe_set_int(secp256k1_fe *r, int a) {
    r->n[0] = a;
    r->n[1] = r->n[2] = r->n[3] = 0;
#ifdef VERIFY
    r->magnitude = 1;
    r->normalized = 1;
    secp256k1_fe_verify(r);
#endif
}

SECP256K1_INLINE static int secp256k1_fe_is_zero(const secp256k1_fe *a) {
#ifdef VERIFY
    VERIFY_CHECK(a->normalized);
    secp256k1_fe_verify(a);
#endif
    return (a->n[0] | a->n[1] | a->n[2] | a->n[3]) == 0;
}

SECP256K1_INLINE static int secp256k1_fe_is_odd(const secp256k1_fe *a) {
#ifdef VERIFY
    VERIFY_CHECK(a->normalized);
    secp256k1_fe_verify(a);
#endif
    return a->n[0] & 1;
}

SECP256K1_INLINE static void secp256k1_fe_clear(secp256k1_fe *a) {
    int i;
#ifdef VERIFY
    a->magnitude = 0;
    a->normalized = 1;
#endif
    for (i=0; i<4; i++) {
        a->n[i] = 0;
    }
}

static int secp256k1_fe_cmp_var(const secp256k1_fe *a, const secp256k1_fe *b) {
    int i;
#ifdef VERIFY
    VERIFY_CHECK(a->normalized);
    VERIFY_CHECK(b->normalized);
    secp256k1_fe_verify(a);
    secp256k1_fe_verify(b);
#endif
    for (i = 3; i >= 0; i--) {
        if (a->n[i] > b->n[i]) {
            return 1;
        }
        if (a->n[i] < b->n[i]) {
            return -1;
        }
    }
    return 0;
}

static int secp256k1_fe_set_b32(secp256k1_fe *r, const unsigned char *a) {
    int i, overflow;
    for (i=0; i<4; i++) {
        const unsigned char *p = a + 24 - 8*i;
        r->n[i] = (uint64_t)p[0] << 56 | (uint64_t)p[1] << 48 | (uint64_t)p[2] << 40 | (uint64_t)p[3] << 32 |
                  (uint64_t)p[4] << 24 | (uint64_t)p[5] << 16 | (uint64_t)p[6] << 8 | (uint64_t)p[7];
    }
    overflow = (r->n[3] & r->n[2] & r->n[1]) == 0xFFFFFFFFFFFFFFFFULL && r->n[0] >= SECP256K1_FE_P0;
    /* The other implementations leave a value >= p unreduced, which their arithmetic still treats as
     * the same value mod p. Some callers use r after a failure, so keep that value. */
    bignum_mod_p256k1_4(r->n, r->n);
#ifdef VERIFY
    r->magnitude = 1;
    r->normalized = !overflow;
    secp256k1_fe_verify(r);
#endif
    return !overflow;
}

/** Convert a field element to a 32-byte big endian value. Requires the input to be normalized */
static void secp256k1_fe_get_b32(unsigned char *r, const secp256k1_fe *a) {
    int i, j;
#ifdef VERIFY
    VERIFY_CHECK(a->normalized);
    secp256k1_fe_verify(a);
#endif
    for (i=0; i<4; i++) {
        for (j=0; j<8; j++) {
            r[31 - 8*i - j] = (unsigned char)(a->n[i] >> (8*j));
        }
    }
}

SECP256K1_INLINE static void secp256k1_fe_negate(secp256k1_fe *r, const secp256k1_fe *a, int m) {
#ifdef VERIFY
    VERIFY_CHECK(a->magnitude <= m);
    secp256k1_fe_verify(a);
#endif
    (void)m;
    bignum_neg_p256k1(r->n, a->n);
#ifdef VERIFY
    r->magnitude = m + 1;
    r->normalized = 0;
    secp256k1_fe_verify(r);
#endif
}

SECP256K1_INLINE static void secp256k1_fe_mul_int(secp256k1_fe *r, int a) {
    secp256k1_fe_s2n_cmul(r->n, (uint64_t)a, r->n);
#ifdef VERIFY
    r->magnitude *= a;
    r->normalized = 0;
    secp256k1_fe_verify(r);
#endif
}

SECP256K1_INLINE static void secp256k1_fe_add(secp256k1_fe *r, const secp256k1_fe *a) {
#ifdef VERIFY
    secp256k1_fe_verify(a);
#endif
    bignum_add_p256k1(r->n, r->n, a->n);
#ifdef VERIFY
    r->magnitude += a->magnitude;
    r->normalized = 0;
    secp256k1_fe_verify(r);
#endif
}

static void secp256k1_fe_mul(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {
#ifdef VERIFY
    VERIFY_CHECK(a->magnitude <= 8);
    VERIFY_CHECK(b->magnitude <= 8);
    secp256k1_fe_verify(a);
    secp256k1_fe_verify(b);
    VERIFY_CHECK(r != b);
#endif
    secp256k1_fe_s2n_mul(r->n, a->n, b->n);
#ifdef VERIFY
    r->magnitude = 1;
    r->normalized = 0;
    secp256k1_fe_verify(r);
#endif
}

static void secp256k1_fe_sqr(secp256k1_fe *r, const secp256k1_fe *a) {
#ifdef VERIFY
    VERIFY_CHECK(a->magnitude <= 8);
    secp256k1_fe_verify(a);
#endif
    secp256k1_fe_s2n_sqr(r->n, a->n);
#ifdef VERIFY
    r->magnitude = 1;
    r->normalized = 0;
    secp256k1_fe_verify(r);
#endif
}

static SECP256K1_INLINE void secp256k1_fe_cmov(secp256k1_fe *r, const secp256k1_fe *a, int flag) {
    uint64_t mask0, mask1;
    mask0 = flag + ~((uint64_t)0);
    mask1 = ~mask0;
    r->n[0] = (r->n[0] & mask0) | (a->n[0] & mask1);
    r->n[1] = (r->n[1] & mask0) | (a->n[1] & mask1);
    r->n[2] = (r->n[2] & mask0) | (a->n[2] & mask1);
    r->n[3] = (r->n[3] & mask0) | (a->n[3] & mask1);
#ifdef VERIFY
    if (a->magnitude > r->magnitude) {
        r->magnitude = a->magnitude;
    }
    r->normalized &= a->normalized;
#endif
}

static SECP256K1_INLINE void secp256k1_fe_storage_cmov(secp256k1_fe_storage *r, const secp256k1_fe_storage *a, int flag) {
    uint64_t mask0, mask1;
    mask0 = flag + ~((uint64_t)0);
    mask1 = ~mask0;
    r->n[0] = (r->n[0] & mask0) | (a->n[0] & mask1);
    r->n[1] = (r->n[1] & mask0) | (a->n[1] & mask1);
    r->n[2] = (r->n[2] & mask0) | (a->n[2] & mask1);
    r->n[3] = (r->n[3] & mask0) | (a->n[3] & mask1);
}

static void secp256k1_fe_to_storage(secp256k1_fe_storage *r, const secp256k1_fe *a) {
#ifdef VERIFY
    VERIFY_CHECK(a->normalized);
#endif
    r->n[0] = a->n[0];
    r->n[1] = a->n[1];
    r->n[2] = a->n[2];
    r->n[3] = a->n[3];
}

static SECP256K1_INLINE void secp256k1_fe_from_storage(secp256k1_fe *r, const secp256k1_fe_storage *a) {
    r->n[0] = a->n[0];
    r->n[1] = a->n[1];
    r->n[2] = a->n[2];
    r->n[3] = a->n[3];
#ifdef VERIFY
    r->magnitude = 1;
    r->normalized = 1;
#endif
}

#endif
