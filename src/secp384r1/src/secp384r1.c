/* NIST P-384 keys, ECDSA, ECDH and low-level arithmetic. All arithmetic
 * modulo p and n is done by s2n-bignum; OpenSSL provides only SHA-384 and
 * HMAC-SHA384, for the RFC 6979 nonces and for hashing to the curve. */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <s2n-bignum.h>

#include "../include/secp384r1.h"
#include "../include/secp384r1_arith.h"

#if defined(__x86_64__)
#include <cpuid.h>

/* The default s2n-bignum routines for x86_64 use the BMI2 and ADX instructions.
 * Their _alt versions compute the same results without them, and are used until
 * the CPU is known to have both. */
static int secp384r1_have_bmi2_adx = 0;

__attribute__((constructor)) static void secp384r1_detect_cpu(void)
{
    unsigned int eax, ebx, ecx, edx;
    if (__get_cpuid_count(7, 0, &eax, &ebx, &ecx, &edx)) {
        secp384r1_have_bmi2_adx = ((ebx >> 8) & 1) & ((ebx >> 19) & 1);
    }
}

#define S2N(f) (secp384r1_have_bmi2_adx ? f : f##_alt)
#elif defined(__aarch64__)
#define S2N(f) f
#else
#error "s2n-bignum supports only x86_64 and aarch64"
#endif

static const uint64_t secp384r1_p[6] = {
    0x00000000ffffffffULL, 0xffffffff00000000ULL, 0xfffffffffffffffeULL,
    0xffffffffffffffffULL, 0xffffffffffffffffULL, 0xffffffffffffffffULL};

static const uint64_t secp384r1_n[6] = {
    0xecec196accc52973ULL, 0x581a0db248b0a77aULL, 0xc7634d81f4372ddfULL,
    0xffffffffffffffffULL, 0xffffffffffffffffULL, 0xffffffffffffffffULL};

static const uint64_t secp384r1_b[6] = {
    0x2a85c8edd3ec2aefULL, 0xc656398d8a2ed19dULL, 0x0314088f5013875aULL,
    0x181d9c6efe814112ULL, 0x988e056be3f82d19ULL, 0xb3312fa7e23ee7e4ULL};

/* (p + 1) / 4: as p = 3 mod 4, a^((p + 1) / 4) is a square root of a if a has one. */
static const uint64_t secp384r1_sqrt_exp[6] = {
    0x0000000040000000ULL, 0xbfffffffc0000000ULL, 0xffffffffffffffffULL,
    0xffffffffffffffffULL, 0xffffffffffffffffULL, 0x3fffffffffffffffULL};

/* 1 if 0 < x < m, in constant time. */
static int secp384r1_in_range(const uint64_t x[6], const uint64_t m[6])
{
    return (int)(bignum_nonzero_6(x) & bignum_lt(6, x, 6, m));
}

/* r = x^3 - 3x + b mod p, for x < p. */
static void secp384r1_curve_rhs(uint64_t r[6], const uint64_t x[6])
{
    uint64_t x2[6], x3[6], x3b[6], tx[6];
    S2N(bignum_sqr_p384)(x2, x);
    S2N(bignum_mul_p384)(x3, x2, x);
    bignum_add_p384(x3b, x3, secp384r1_b);
    S2N(bignum_triple_p384)(tx, x);
    bignum_sub_p384(r, x3b, tx);
}

/* 1 if (x, y), both below p, is on the curve. */
static int secp384r1_on_curve(const uint64_t x[6], const uint64_t y[6])
{
    uint64_t lhs[6], rhs[6];
    S2N(bignum_sqr_p384)(lhs, y);
    secp384r1_curve_rhs(rhs, x);
    return (int)bignum_eq(6, lhs, 6, rhs);
}

/* Set r to a square root of a < p and return 1, or return 0 if there is none.
 * Runs in variable time: used only on public keys. */
static int secp384r1_sqrt(uint64_t r[6], const uint64_t a[6])
{
    static const uint64_t one[6] = {1, 0, 0, 0, 0, 0};
    uint64_t am[6], acc[6], sq[6], check[6];
    int i;
    S2N(bignum_tomont_p384)(am, a);
    S2N(bignum_tomont_p384)(acc, one);
    for (i = 383; i >= 0; --i) {
        S2N(bignum_montsqr_p384)(sq, acc);
        if ((secp384r1_sqrt_exp[i / 64] >> (i % 64)) & 1) {
            S2N(bignum_montmul_p384)(acc, sq, am);
        } else {
            memcpy(acc, sq, sizeof(acc));
        }
    }
    S2N(bignum_demont_p384)(r, acc);
    S2N(bignum_sqr_p384)(check, r);
    return (int)bignum_eq(6, check, 6, a);
}

/* The affine point (x, y) as a Jacobian triple in the Montgomery domain. */
static void secp384r1_to_jacobian(uint64_t p[18], const uint64_t x[6], const uint64_t y[6])
{
    static const uint64_t one[6] = {1, 0, 0, 0, 0, 0};
    S2N(bignum_tomont_p384)(p, x);
    S2N(bignum_tomont_p384)(p + 6, y);
    S2N(bignum_tomont_p384)(p + 12, one);
}

/* The affine coordinates of a Montgomery-domain Jacobian triple; returns 0,
 * in constant time, if it is the point at infinity. */
static int secp384r1_to_affine(uint64_t x[6], uint64_t y[6], const uint64_t p[18])
{
    uint64_t zinv[6], zinv2[6], zinv3[6], xm[6], ym[6];
    int ret;
    bignum_montinv_p384(zinv, p + 12);
    S2N(bignum_montsqr_p384)(zinv2, zinv);
    S2N(bignum_montmul_p384)(zinv3, zinv2, zinv);
    S2N(bignum_montmul_p384)(xm, p, zinv2);
    S2N(bignum_montmul_p384)(ym, p + 6, zinv3);
    S2N(bignum_demont_p384)(x, xm);
    S2N(bignum_demont_p384)(y, ym);
    ret = (int)bignum_nonzero_6(zinv);
    OPENSSL_cleanse(zinv, sizeof(zinv));
    OPENSSL_cleanse(zinv2, sizeof(zinv2));
    OPENSSL_cleanse(zinv3, sizeof(zinv3));
    OPENSSL_cleanse(xm, sizeof(xm));
    OPENSSL_cleanse(ym, sizeof(ym));
    return ret;
}

/* Read the point in a pubkey; 0 if it is not a point on the curve, as in a
 * zeroed struct. */
static int secp384r1_pubkey_load(uint64_t x[6], uint64_t y[6], const secp384r1_pubkey *pubkey)
{
    bignum_frombebytes_6(x, pubkey->data);
    bignum_frombebytes_6(y, pubkey->data + 48);
    return bignum_lt(6, x, 6, secp384r1_p) && bignum_lt(6, y, 6, secp384r1_p) && secp384r1_on_curve(x, y);
}

static void secp384r1_pubkey_save(secp384r1_pubkey *pubkey, const uint64_t x[6], const uint64_t y[6])
{
    bignum_tobebytes_6(pubkey->data, x);
    bignum_tobebytes_6(pubkey->data + 48, y);
}

void secp384r1_scalar_mul(uint64_t r[6], const uint64_t a[6], const uint64_t b[6])
{
    uint64_t t[12];
    S2N(bignum_mul_6_12)(t, a, b);
    S2N(bignum_mod_n384)(r, 12, t);
    OPENSSL_cleanse(t, sizeof(t));
}

void secp384r1_scalar_inverse(uint64_t r[6], const uint64_t a[6])
{
    uint64_t t[18], z[6];
    if (!bignum_nonzero_6(a)) {
        memset(r, 0, 6 * sizeof(uint64_t));
        return;
    }
    bignum_modinv(6, z, a, secp384r1_n, t);
    memcpy(r, z, sizeof(z));
    OPENSSL_cleanse(t, sizeof(t));
    OPENSSL_cleanse(z, sizeof(z));
}

/* Set x and y to the point whose x coordinate is in x48 and whose y has the
 * given parity; 0 if x >= p or there is no such point. Variable time. */
static int secp384r1_decompress(uint64_t x[6], uint64_t y[6], const unsigned char *x48, int odd)
{
    uint64_t rhs[6], root[6];
    bignum_frombebytes_6(x, x48);
    if (!bignum_lt(6, x, 6, secp384r1_p)) {
        return 0;
    }
    secp384r1_curve_rhs(rhs, x);
    if (!secp384r1_sqrt(root, rhs)) {
        return 0;
    }
    bignum_optneg_p384(y, (root[0] ^ (uint64_t)odd) & 1, root);
    return 1;
}

/* The RFC 6979 nonce generator for qlen = hlen = 384 bits. */
typedef struct {
    unsigned char k[48];
    unsigned char v[48];
} secp384r1_rfc6979;

static int secp384r1_hmac(unsigned char out[48], const unsigned char key[48], const unsigned char *data, size_t len)
{
    unsigned char mac[48];
    unsigned int maclen = 0;
    if (HMAC(EVP_sha384(), key, 48, data, len, mac, &maclen) == NULL || maclen != 48) {
        return 0;
    }
    memcpy(out, mac, 48);
    OPENSSL_cleanse(mac, sizeof(mac));
    return 1;
}

/* Steps b to g of RFC 6979 section 3.2. */
static int secp384r1_rfc6979_init(secp384r1_rfc6979 *rng, const unsigned char *seckey48, const unsigned char *hash48)
{
    unsigned char buf[48 + 1 + 48 + 48];
    int ret = 1;
    int i;
    memset(rng->v, 0x01, 48);
    memset(rng->k, 0x00, 48);
    for (i = 0; i < 2; ++i) {
        memcpy(buf, rng->v, 48);
        buf[48] = (unsigned char)i;
        memcpy(buf + 49, seckey48, 48);
        memcpy(buf + 97, hash48, 48);
        ret = ret && secp384r1_hmac(rng->k, rng->k, buf, sizeof(buf));
        ret = ret && secp384r1_hmac(rng->v, rng->k, rng->v, 48);
    }
    OPENSSL_cleanse(buf, sizeof(buf));
    return ret;
}

/* Step h: the next candidate. */
static int secp384r1_rfc6979_generate(secp384r1_rfc6979 *rng, unsigned char *out48)
{
    if (!secp384r1_hmac(rng->v, rng->k, rng->v, 48)) {
        return 0;
    }
    memcpy(out48, rng->v, 48);
    return 1;
}

/* Step h.3, after a candidate was rejected. */
static int secp384r1_rfc6979_retry(secp384r1_rfc6979 *rng)
{
    unsigned char buf[49];
    int ret;
    memcpy(buf, rng->v, 48);
    buf[48] = 0x00;
    ret = secp384r1_hmac(rng->k, rng->k, buf, sizeof(buf)) && secp384r1_hmac(rng->v, rng->k, rng->v, 48);
    OPENSSL_cleanse(buf, sizeof(buf));
    return ret;
}

int secp384r1_ec_seckey_verify(const unsigned char *seckey48)
{
    uint64_t d[6];
    int ret;
    bignum_frombebytes_6(d, seckey48);
    ret = secp384r1_in_range(d, secp384r1_n);
    OPENSSL_cleanse(d, sizeof(d));
    return ret;
}

int secp384r1_ec_pubkey_create(secp384r1_pubkey *pubkey, const unsigned char *seckey48)
{
    uint64_t d[6], r[18], x[6], y[6];
    int ret = 0;
    memset(pubkey, 0, sizeof(*pubkey));
    bignum_frombebytes_6(d, seckey48);
    if (secp384r1_in_range(d, secp384r1_n)) {
        S2N(p384_montjscalarmulbase)(r, d);
        if (secp384r1_to_affine(x, y, r)) {
            secp384r1_pubkey_save(pubkey, x, y);
            ret = 1;
        }
    }
    OPENSSL_cleanse(d, sizeof(d));
    OPENSSL_cleanse(r, sizeof(r));
    return ret;
}

int secp384r1_ec_pubkey_parse(secp384r1_pubkey *pubkey, const unsigned char *input, size_t inputlen)
{
    uint64_t x[6], y[6];
    memset(pubkey, 0, sizeof(*pubkey));
    if (inputlen == 97 && input[0] == 0x04) {
        bignum_frombebytes_6(x, input + 1);
        bignum_frombebytes_6(y, input + 49);
        if (!bignum_lt(6, x, 6, secp384r1_p) || !bignum_lt(6, y, 6, secp384r1_p) || !secp384r1_on_curve(x, y)) {
            return 0;
        }
    } else if (inputlen == 49 && (input[0] == 0x02 || input[0] == 0x03)) {
        /* The prefix gives the parity of y. */
        if (!secp384r1_decompress(x, y, input + 1, input[0] & 1)) {
            return 0;
        }
    } else {
        return 0;
    }
    secp384r1_pubkey_save(pubkey, x, y);
    return 1;
}

int secp384r1_ec_pubkey_serialize(unsigned char *output, size_t *outputlen, const secp384r1_pubkey *pubkey, int compressed)
{
    uint64_t x[6], y[6];
    size_t len = compressed ? 49 : 97;
    if (*outputlen < len || !secp384r1_pubkey_load(x, y, pubkey)) {
        return 0;
    }
    if (compressed) {
        output[0] = (unsigned char)(0x02 | (y[0] & 1));
        memcpy(output + 1, pubkey->data, 48);
    } else {
        output[0] = 0x04;
        memcpy(output + 1, pubkey->data, 96);
    }
    *outputlen = len;
    return 1;
}

int secp384r1_ecdsa_signature_parse_compact(secp384r1_ecdsa_signature *sig, const unsigned char *input96)
{
    uint64_t r[6], s[6];
    memset(sig, 0, sizeof(*sig));
    bignum_frombebytes_6(r, input96);
    bignum_frombebytes_6(s, input96 + 48);
    if (!secp384r1_in_range(r, secp384r1_n) || !secp384r1_in_range(s, secp384r1_n)) {
        return 0;
    }
    memcpy(sig->data, input96, 96);
    return 1;
}

void secp384r1_ecdsa_signature_serialize_compact(unsigned char *output96, const secp384r1_ecdsa_signature *sig)
{
    memcpy(output96, sig->data, 96);
}

int secp384r1_ecdsa_sign(secp384r1_ecdsa_signature *sig, const unsigned char *msghash48, const unsigned char *seckey48)
{
    uint64_t d[6], h[6], e[6], k[6], kinv[6], rd[12], z[6], r[6], s[6], point[18], x[6], y[6];
    unsigned char ebytes[48], kbytes[48];
    secp384r1_rfc6979 rng;
    int ret = 0;

    memset(sig, 0, sizeof(*sig));
    bignum_frombebytes_6(d, seckey48);
    if (!secp384r1_in_range(d, secp384r1_n)) {
        OPENSSL_cleanse(d, sizeof(d));
        return 0;
    }
    /* e = bits2int(hash) mod n; RFC 6979 hashes its bits2octets form. */
    bignum_frombebytes_6(h, msghash48);
    bignum_mod_n384_6(e, h);
    bignum_tobebytes_6(ebytes, e);

    if (secp384r1_rfc6979_init(&rng, seckey48, ebytes)) {
        while (secp384r1_rfc6979_generate(&rng, kbytes)) {
            bignum_frombebytes_6(k, kbytes);
            if (secp384r1_in_range(k, secp384r1_n)) {
                /* r = x(k * G) mod n */
                S2N(p384_montjscalarmulbase)(point, k);
                secp384r1_to_affine(x, y, point);
                bignum_mod_n384_6(r, x);
                /* s = (e + r * d) / k mod n */
                S2N(bignum_mul_6_12)(rd, r, d);
                bignum_add(12, rd, 12, rd, 6, e);
                S2N(bignum_mod_n384)(z, 12, rd);
                secp384r1_scalar_inverse(kinv, k);
                secp384r1_scalar_mul(s, z, kinv);
                if (bignum_nonzero_6(r) && bignum_nonzero_6(s)) {
                    bignum_tobebytes_6(sig->data, r);
                    bignum_tobebytes_6(sig->data + 48, s);
                    ret = 1;
                    break;
                }
            }
            if (!secp384r1_rfc6979_retry(&rng)) {
                break;
            }
        }
    }

    OPENSSL_cleanse(d, sizeof(d));
    OPENSSL_cleanse(k, sizeof(k));
    OPENSSL_cleanse(kinv, sizeof(kinv));
    OPENSSL_cleanse(rd, sizeof(rd));
    OPENSSL_cleanse(z, sizeof(z));
    OPENSSL_cleanse(point, sizeof(point));
    OPENSSL_cleanse(x, sizeof(x));
    OPENSSL_cleanse(y, sizeof(y));
    OPENSSL_cleanse(kbytes, sizeof(kbytes));
    OPENSSL_cleanse(&rng, sizeof(rng));
    return ret;
}

int secp384r1_ecdsa_verify(const secp384r1_ecdsa_signature *sig, const unsigned char *msghash48, const secp384r1_pubkey *pubkey)
{
    uint64_t r[6], s[6], h[6], e[6], w[6], u1[6], u2[6], qx[6], qy[6], q[18], point[18], x[6], xn[6];
    bignum_frombebytes_6(r, sig->data);
    bignum_frombebytes_6(s, sig->data + 48);
    if (!secp384r1_in_range(r, secp384r1_n) || !secp384r1_in_range(s, secp384r1_n) || !secp384r1_pubkey_load(qx, qy, pubkey)) {
        return 0;
    }
    bignum_frombebytes_6(h, msghash48);
    bignum_mod_n384_6(e, h);
    /* x(e/s * G + r/s * Q) mod n must equal r. */
    secp384r1_scalar_inverse(w, s);
    secp384r1_scalar_mul(u1, e, w);
    secp384r1_scalar_mul(u2, r, w);
    secp384r1_to_jacobian(q, qx, qy);
    S2N(p384_montjscalarmuldouble_VARIABLE_TIME)(point, u2, q, u1);
    if (!secp384r1_to_affine(x, qy, point)) {
        return 0;
    }
    bignum_mod_n384_6(xn, x);
    return (int)bignum_eq(6, xn, 6, r);
}

int secp384r1_ecdh(unsigned char *output48, const secp384r1_pubkey *pubkey, const unsigned char *seckey48)
{
    uint64_t d[6], qx[6], qy[6], q[18], point[18], x[6], y[6];
    int ret = 0;
    bignum_frombebytes_6(d, seckey48);
    if (secp384r1_in_range(d, secp384r1_n) && secp384r1_pubkey_load(qx, qy, pubkey)) {
        secp384r1_to_jacobian(q, qx, qy);
        S2N(p384_montjscalarmul)(point, d, q);
        if (secp384r1_to_affine(x, y, point)) {
            bignum_tobebytes_6(output48, x);
            ret = 1;
        }
    }
    OPENSSL_cleanse(d, sizeof(d));
    OPENSSL_cleanse(point, sizeof(point));
    OPENSSL_cleanse(x, sizeof(x));
    OPENSSL_cleanse(y, sizeof(y));
    return ret;
}

/* Low-level arithmetic, declared in secp384r1_arith.h. */

int secp384r1_scalar_set_b48(uint64_t r[6], const unsigned char *in48)
{
    uint64_t x[6];
    int overflow;
    bignum_frombebytes_6(x, in48);
    overflow = !bignum_lt(6, x, 6, secp384r1_n);
    bignum_mod_n384_6(r, x);
    OPENSSL_cleanse(x, sizeof(x));
    return overflow;
}

void secp384r1_scalar_get_b48(unsigned char *out48, const uint64_t a[6])
{
    bignum_tobebytes_6(out48, a);
}

void secp384r1_scalar_set_u64(uint64_t r[6], uint64_t v)
{
    memset(r, 0, 6 * sizeof(uint64_t));
    r[0] = v;
}

void secp384r1_scalar_add(uint64_t r[6], const uint64_t a[6], const uint64_t b[6])
{
    uint64_t t[6];
    bignum_modadd(6, t, a, b, secp384r1_n);
    memcpy(r, t, sizeof(t));
}

void secp384r1_scalar_negate(uint64_t r[6], const uint64_t a[6])
{
    static const uint64_t zero[6] = {0, 0, 0, 0, 0, 0};
    uint64_t t[6];
    bignum_modsub(6, t, zero, a, secp384r1_n);
    memcpy(r, t, sizeof(t));
}

int secp384r1_scalar_is_zero(const uint64_t a[6])
{
    return !bignum_nonzero_6(a);
}

int secp384r1_scalar_eq(const uint64_t a[6], const uint64_t b[6])
{
    return (int)bignum_eq(6, a, 6, b);
}

/* The generator, from SEC 2. */
static const unsigned char secp384r1_gx[48] = {
    0xaa, 0x87, 0xca, 0x22, 0xbe, 0x8b, 0x05, 0x37, 0x8e, 0xb1, 0xc7, 0x1e,
    0xf3, 0x20, 0xad, 0x74, 0x6e, 0x1d, 0x3b, 0x62, 0x8b, 0xa7, 0x9b, 0x98,
    0x59, 0xf7, 0x41, 0xe0, 0x82, 0x54, 0x2a, 0x38, 0x55, 0x02, 0xf2, 0x5d,
    0xbf, 0x55, 0x29, 0x6c, 0x3a, 0x54, 0x5e, 0x38, 0x72, 0x76, 0x0a, 0xb7};
static const unsigned char secp384r1_gy[48] = {
    0x36, 0x17, 0xde, 0x4a, 0x96, 0x26, 0x2c, 0x6f, 0x5d, 0x9e, 0x98, 0xbf,
    0x92, 0x92, 0xdc, 0x29, 0xf8, 0xf4, 0x1d, 0xbd, 0x28, 0x9a, 0x14, 0x7c,
    0xe9, 0xda, 0x31, 0x13, 0xb5, 0xf0, 0xb8, 0xc0, 0x0a, 0x60, 0xb1, 0xce,
    0x1d, 0x7e, 0x81, 0x9d, 0x7a, 0x43, 0x1d, 0x7c, 0x90, 0xea, 0x0e, 0x5f};

static int secp384r1_jac_is_infinity(const uint64_t a[18])
{
    uint64_t z[6];
    bignum_mod_p384_6(z, a + 12);
    return !bignum_nonzero_6(z);
}

/* 1 if two points, neither at infinity, are equal: X1 Z2^2 = X2 Z1^2 and
 * Y1 Z2^3 = Y2 Z1^3. */
static int secp384r1_jac_equal(const uint64_t a[18], const uint64_t b[18])
{
    uint64_t za2[6], zb2[6], za3[6], zb3[6], u1[6], u2[6], s1[6], s2[6];
    S2N(bignum_montsqr_p384)(za2, a + 12);
    S2N(bignum_montsqr_p384)(zb2, b + 12);
    S2N(bignum_montmul_p384)(za3, za2, a + 12);
    S2N(bignum_montmul_p384)(zb3, zb2, b + 12);
    S2N(bignum_montmul_p384)(u1, a, zb2);
    S2N(bignum_montmul_p384)(u2, b, za2);
    S2N(bignum_montmul_p384)(s1, a + 6, zb3);
    S2N(bignum_montmul_p384)(s2, b + 6, za3);
    return bignum_eq(6, u1, 6, u2) && bignum_eq(6, s1, 6, s2);
}

void secp384r1_point_set_infinity(uint64_t r[18])
{
    memset(r, 0, 18 * sizeof(uint64_t));
}

void secp384r1_point_set_generator(uint64_t r[18])
{
    secp384r1_point_set_xy(r, secp384r1_gx, secp384r1_gy);
}

int secp384r1_point_is_infinity(const uint64_t a[18])
{
    return secp384r1_jac_is_infinity(a);
}

int secp384r1_point_is_valid(const uint64_t a[18])
{
    uint64_t x[6], y[6];
    if (!secp384r1_to_affine(x, y, a)) {
        return 1;
    }
    return secp384r1_on_curve(x, y);
}

void secp384r1_point_set_xy(uint64_t r[18], const unsigned char *x48, const unsigned char *y48)
{
    uint64_t x[6], y[6], xr[6], yr[6];
    bignum_frombebytes_6(x, x48);
    bignum_frombebytes_6(y, y48);
    bignum_mod_p384_6(xr, x);
    bignum_mod_p384_6(yr, y);
    secp384r1_to_jacobian(r, xr, yr);
}

int secp384r1_point_set_xo(uint64_t r[18], const unsigned char *x48, int odd)
{
    uint64_t x[6], y[6];
    if (!secp384r1_decompress(x, y, x48, odd != 0)) {
        return 0;
    }
    secp384r1_to_jacobian(r, x, y);
    return 1;
}

int secp384r1_point_get_xy(unsigned char *x48, unsigned char *y48, const uint64_t a[18])
{
    uint64_t x[6], y[6];
    if (!secp384r1_to_affine(x, y, a)) {
        return 0;
    }
    bignum_tobebytes_6(x48, x);
    bignum_tobebytes_6(y48, y);
    return 1;
}

void secp384r1_point_add(uint64_t r[18], const uint64_t a[18], const uint64_t b[18])
{
    uint64_t t[18];
    /* p384_montjadd is proven correct for all inputs except two equal points. */
    if (!secp384r1_jac_is_infinity(a) && !secp384r1_jac_is_infinity(b) && secp384r1_jac_equal(a, b)) {
        S2N(p384_montjdouble)(t, a);
    } else {
        S2N(p384_montjadd)(t, a, b);
    }
    memcpy(r, t, sizeof(t));
}

void secp384r1_point_double(uint64_t r[18], const uint64_t a[18])
{
    uint64_t t[18];
    S2N(p384_montjdouble)(t, a);
    memcpy(r, t, sizeof(t));
}

void secp384r1_point_negate(uint64_t r[18], const uint64_t a[18])
{
    uint64_t t[18];
    memcpy(t, a, sizeof(t));
    bignum_neg_p384(t + 6, a + 6);
    memcpy(r, t, sizeof(t));
}

void secp384r1_point_mul(uint64_t r[18], const uint64_t a[18], const uint64_t k[6])
{
    uint64_t t[18];
    S2N(p384_montjscalarmul)(t, k, a);
    memcpy(r, t, sizeof(t));
    OPENSSL_cleanse(t, sizeof(t));
}

int secp384r1_point_eq(const uint64_t a[18], const uint64_t b[18])
{
    int ia = secp384r1_jac_is_infinity(a);
    int ib = secp384r1_jac_is_infinity(b);
    if (ia || ib) {
        return ia && ib;
    }
    return secp384r1_jac_equal(a, b);
}

/* Bits pos to pos + width - 1 of a scalar, for pos < 384 and width < 64. */
static size_t secp384r1_scalar_bits(const uint64_t k[6], unsigned pos, unsigned width)
{
    unsigned limb = pos / 64;
    unsigned shift = pos % 64;
    uint64_t v = k[limb] >> shift;
    if (shift + width > 64 && limb < 5) {
        v |= k[limb + 1] << (64 - shift);
    }
    return (size_t)(v & (((uint64_t)1 << width) - 1));
}

int secp384r1_point_multi_mul(uint64_t r[18], const uint64_t *points, const uint64_t *scalars, size_t n)
{
    /* Pippenger's bucket method, with windows of about log2(n) - 1 bits. */
    unsigned c = 2;
    unsigned w, i;
    size_t nbuckets, b, j;
    uint64_t acc[18], running[18], sum[18], *buckets;

    while (c < 16 && ((size_t)1 << (c + 2)) <= n) {
        ++c;
    }
    nbuckets = ((size_t)1 << c) - 1;
    buckets = (uint64_t *)malloc(nbuckets * 18 * sizeof(uint64_t));
    if (buckets == NULL) {
        return 0;
    }
    secp384r1_point_set_infinity(acc);
    for (w = (384 + c - 1) / c; w-- > 0;) {
        for (i = 0; i < c; ++i) {
            secp384r1_point_double(acc, acc);
        }
        for (b = 0; b < nbuckets; ++b) {
            secp384r1_point_set_infinity(buckets + 18 * b);
        }
        for (j = 0; j < n; ++j) {
            size_t d = secp384r1_scalar_bits(scalars + 6 * j, w * c, c);
            if (d != 0) {
                secp384r1_point_add(buckets + 18 * (d - 1), buckets + 18 * (d - 1), points + 18 * j);
            }
        }
        /* sum = sum over d of d * bucket[d], as a sum of running sums. */
        secp384r1_point_set_infinity(running);
        secp384r1_point_set_infinity(sum);
        for (b = nbuckets; b-- > 0;) {
            secp384r1_point_add(running, running, buckets + 18 * b);
            secp384r1_point_add(sum, sum, running);
        }
        secp384r1_point_add(acc, acc, sum);
    }
    free(buckets);
    memcpy(r, acc, sizeof(acc));
    return 1;
}

/* SHA-384 of the concatenation of count parts. */
static int secp384r1_sha384(unsigned char out[48], const unsigned char *const *parts, const size_t *lens, size_t count)
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    unsigned int len = 0;
    size_t i;
    int ok = ctx != NULL && EVP_DigestInit_ex(ctx, EVP_sha384(), NULL) == 1;
    for (i = 0; ok && i < count; ++i) {
        ok = EVP_DigestUpdate(ctx, parts[i], lens[i]) == 1;
    }
    ok = ok && EVP_DigestFinal_ex(ctx, out, &len) == 1 && len == 48;
    EVP_MD_CTX_free(ctx);
    return ok;
}

/* expand_message_xmd of RFC 9380 section 5.3.1 with SHA-384, for the 144
 * bytes that make two field elements. */
static int secp384r1_expand_message_xmd(unsigned char out[144], const unsigned char *msg, size_t msglen, const unsigned char *dst, size_t dstlen)
{
    static const unsigned char zpad[128] = {0};
    static const unsigned char lib_zero[3] = {0, 144, 0}; /* I2OSP(144, 2) || I2OSP(0, 1) */
    const unsigned char dstlen8 = (unsigned char)dstlen;
    unsigned char b0[48], x[48], idx = 1;
    int i;
    {
        const unsigned char *parts[] = {zpad, msg, lib_zero, dst, &dstlen8};
        const size_t lens[] = {sizeof(zpad), msglen, sizeof(lib_zero), dstlen, 1};
        if (!secp384r1_sha384(b0, parts, lens, 5)) {
            return 0;
        }
    }
    memcpy(x, b0, 48);
    for (i = 0; i < 3; ++i) {
        const unsigned char *parts[] = {x, &idx, dst, &dstlen8};
        const size_t lens[] = {48, 1, dstlen, 1};
        if (!secp384r1_sha384(out + 48 * i, parts, lens, 4)) {
            return 0;
        }
        /* The next block hashes b0 XOR this one. */
        for (int j = 0; j < 48; ++j) {
            x[j] = (unsigned char)(b0[j] ^ out[48 * i + j]);
        }
        ++idx;
    }
    return 1;
}

/* The simplified SWU map of RFC 9380 section 6.6.2, with A = -3 and Z = -12. */
static void secp384r1_map_to_curve(uint64_t x[6], uint64_t y[6], const uint64_t u[6])
{
    static const uint64_t one[6] = {1, 0, 0, 0, 0, 0};
    static const uint64_t three[6] = {3, 0, 0, 0, 0, 0};
    static const uint64_t twelve[6] = {12, 0, 0, 0, 0, 0};
    uint64_t a[6], z[6], u2[6], zu2[6], zu2sq[6], den[6], tv1[6], t[6], t2[6], c[6], x1[6], x2[6], gx[6], root[6];

    bignum_neg_p384(a, three);
    bignum_neg_p384(z, twelve);
    /* tv1 = 1 / (Z^2 u^4 + Z u^2), or 0 if that is 0 */
    S2N(bignum_sqr_p384)(u2, u);
    S2N(bignum_mul_p384)(zu2, z, u2);
    S2N(bignum_sqr_p384)(zu2sq, zu2);
    bignum_add_p384(den, zu2sq, zu2);
    bignum_inv_p384(tv1, den);
    if (bignum_nonzero_6(tv1)) {
        /* x1 = (-B / A) (1 + tv1) */
        bignum_inv_p384(t, a);
        S2N(bignum_mul_p384)(t2, secp384r1_b, t);
        bignum_neg_p384(c, t2);
        bignum_add_p384(t, one, tv1);
        S2N(bignum_mul_p384)(x1, c, t);
    } else {
        /* x1 = B / (Z A) */
        S2N(bignum_mul_p384)(t, z, a);
        bignum_inv_p384(t2, t);
        S2N(bignum_mul_p384)(x1, secp384r1_b, t2);
    }
    secp384r1_curve_rhs(gx, x1);
    if (secp384r1_sqrt(root, gx)) {
        memcpy(x, x1, sizeof(x1));
    } else {
        /* Then Z u^2 x1 is on the curve. */
        S2N(bignum_mul_p384)(x2, zu2, x1);
        secp384r1_curve_rhs(gx, x2);
        secp384r1_sqrt(root, gx);
        memcpy(x, x2, sizeof(x2));
    }
    /* y takes the sign of u. */
    bignum_optneg_p384(y, (root[0] ^ u[0]) & 1, root);
}

static uint64_t secp384r1_load_be64(const unsigned char *p)
{
    uint64_t v = 0;
    int i;
    for (i = 0; i < 8; ++i) {
        v = (v << 8) | p[i];
    }
    return v;
}

int secp384r1_hash_to_curve(uint64_t r[18], const unsigned char *msg, size_t msglen, const unsigned char *dst, size_t dstlen)
{
    unsigned char uniform[144];
    uint64_t wide[9], u[6], x[6], y[6], q[2][18];
    int i, j;
    if (dstlen > 255 || !secp384r1_expand_message_xmd(uniform, msg, msglen, dst, dstlen)) {
        return 0;
    }
    for (i = 0; i < 2; ++i) {
        /* u = OS2IP(72 bytes) mod p */
        for (j = 0; j < 9; ++j) {
            wide[j] = secp384r1_load_be64(uniform + 72 * i + 8 * (8 - j));
        }
        S2N(bignum_mod_p384)(u, 9, wide);
        secp384r1_map_to_curve(x, y, u);
        secp384r1_to_jacobian(q[i], x, y);
    }
    /* The cofactor of P-384 is 1. */
    secp384r1_point_add(r, q[0], q[1]);
    return 1;
}
