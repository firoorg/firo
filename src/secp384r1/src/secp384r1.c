/* NIST P-384 keys, ECDSA and ECDH. All arithmetic modulo p and n is done by
 * s2n-bignum; OpenSSL provides only HMAC-SHA384 for the RFC 6979 nonces. */

#include <stdint.h>
#include <string.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <s2n-bignum.h>

#include "../include/secp384r1.h"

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

/* r = a * b mod n. */
static void secp384r1_scalar_mul(uint64_t r[6], const uint64_t a[6], const uint64_t b[6])
{
    uint64_t t[12];
    S2N(bignum_mul_6_12)(t, a, b);
    S2N(bignum_mod_n384)(r, 12, t);
    OPENSSL_cleanse(t, sizeof(t));
}

/* r = a^-1 mod n, for a in [1, n-1]. */
static void secp384r1_scalar_inv(uint64_t r[6], const uint64_t a[6])
{
    uint64_t t[18];
    bignum_modinv(6, r, a, secp384r1_n, t);
    OPENSSL_cleanse(t, sizeof(t));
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
    uint64_t x[6], y[6], root[6], rhs[6];
    memset(pubkey, 0, sizeof(*pubkey));
    if (inputlen == 97 && input[0] == 0x04) {
        bignum_frombebytes_6(x, input + 1);
        bignum_frombebytes_6(y, input + 49);
        if (!bignum_lt(6, x, 6, secp384r1_p) || !bignum_lt(6, y, 6, secp384r1_p) || !secp384r1_on_curve(x, y)) {
            return 0;
        }
    } else if (inputlen == 49 && (input[0] == 0x02 || input[0] == 0x03)) {
        bignum_frombebytes_6(x, input + 1);
        if (!bignum_lt(6, x, 6, secp384r1_p)) {
            return 0;
        }
        secp384r1_curve_rhs(rhs, x);
        if (!secp384r1_sqrt(root, rhs)) {
            return 0;
        }
        /* The prefix gives the parity of y. */
        bignum_optneg_p384(y, (root[0] ^ input[0]) & 1, root);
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
                secp384r1_scalar_inv(kinv, k);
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
    secp384r1_scalar_inv(w, s);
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
