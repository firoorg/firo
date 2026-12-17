#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/sha.h>

#include "../include/secp384r1.h"

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #cond); \
            abort();                                                         \
        }                                                                    \
    } while (0)

static const char N_HEX[] = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973";
static const char P_HEX[] = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff";

static void from_hex(unsigned char *out, const char *hex, size_t len)
{
    size_t i;
    CHECK(strlen(hex) == 2 * len);
    for (i = 0; i < len; ++i) {
        unsigned int byte;
        CHECK(sscanf(hex + 2 * i, "%2x", &byte) == 1);
        out[i] = (unsigned char)byte;
    }
}

/* out = a - b for 48-byte big-endian integers, a >= b. */
static void sub48(unsigned char *out, const unsigned char *a, const unsigned char *b)
{
    int borrow = 0;
    int i;
    for (i = 47; i >= 0; --i) {
        int diff = a[i] - b[i] - borrow;
        borrow = diff < 0;
        out[i] = (unsigned char)(diff + 256 * borrow);
    }
}

/* RFC 6979 appendix A.2.6: P-384 with SHA-384. */
static void test_rfc6979(void)
{
    static const struct {
        const char *msg;
        const char *r;
        const char *s;
    } vectors[] = {
        {"sample",
         "94edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa73d64c4ea95ad133c81a648152e44acf96e36dd1e80fabe46",
         "99ef4aeb15f178cea1fe40db2603138f130e740a19624526203b6351d0a3a94fa329c145786e679e7b82c71a38628ac8"},
        {"test",
         "8203b63d3c853e8d77227fb377bcf7b7b772e97892a80f36ab775d509d7a5feb0542a7f0812998da8f1dd3ca3cf023db",
         "ddd0760448d42d8a43af45af836fce4de8be06b485e9b61b827c2f13173923e06a739f040649a667bf3b828246baa5a5"},
    };
    unsigned char seckey[48], expected_pub[97], pub[97], hash[48], expected_sig[96], sig96[96], n[48];
    secp384r1_pubkey pubkey;
    secp384r1_ecdsa_signature sig;
    size_t len = sizeof(pub);
    size_t i;

    from_hex(seckey, "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d896d5724e4c70a825f872c9ea60d2edf5", 48);
    expected_pub[0] = 0x04;
    from_hex(expected_pub + 1, "ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c64def8f0ea9055866064a254515480bc13", 48);
    from_hex(expected_pub + 49, "8015d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9f54ca84b3f1c9db1288b231c3ae0d4fe7344fd2533264720", 48);
    from_hex(n, N_HEX, 48);

    CHECK(secp384r1_ec_pubkey_create(&pubkey, seckey));
    CHECK(secp384r1_ec_pubkey_serialize(pub, &len, &pubkey, 0));
    CHECK(len == 97 && memcmp(pub, expected_pub, 97) == 0);

    for (i = 0; i < sizeof(vectors) / sizeof(vectors[0]); ++i) {
        SHA384((const unsigned char *)vectors[i].msg, strlen(vectors[i].msg), hash);
        from_hex(expected_sig, vectors[i].r, 48);
        from_hex(expected_sig + 48, vectors[i].s, 48);
        CHECK(secp384r1_ecdsa_sign(&sig, hash, seckey));
        secp384r1_ecdsa_signature_serialize_compact(sig96, &sig);
        CHECK(memcmp(sig96, expected_sig, 96) == 0);
        CHECK(secp384r1_ecdsa_verify(&sig, hash, &pubkey));

        /* n - s is valid too. */
        sub48(sig96 + 48, n, expected_sig + 48);
        CHECK(secp384r1_ecdsa_signature_parse_compact(&sig, sig96));
        CHECK(secp384r1_ecdsa_verify(&sig, hash, &pubkey));

        /* Another hash, or another r, is not. */
        hash[47] ^= 1;
        CHECK(!secp384r1_ecdsa_verify(&sig, hash, &pubkey));
        hash[47] ^= 1;
        sig96[47] ^= 1;
        CHECK(secp384r1_ecdsa_signature_parse_compact(&sig, sig96));
        CHECK(!secp384r1_ecdsa_verify(&sig, hash, &pubkey));
    }
}

/* Wycheproof ecdh_secp384r1_ecpoint_test.json, tcId 1. */
static void test_ecdh_vector(void)
{
    unsigned char pub[97], seckey[48], expected[48], shared[48];
    secp384r1_pubkey pubkey;

    from_hex(pub, "04790a6e059ef9a5940163183d4a7809135d29791643fc43a2f17ee8bf677ab84f791b64a6be15969ffa012dd9185d8796d9b954baa8a75e82df711b3b56eadff6b0f668c3b26b4b1aeb308a1fcc1c680d329a6705025f1c98a0b5e5bfcb163caa", 97);
    from_hex(seckey, "766e61425b2da9f846c09fc3564b93a6f8603b7392c785165bf20da948c49fd1fb1dee4edd64356b9f21c588b75dfd81", 48);
    from_hex(expected, "6461defb95d996b24296f5a1832b34db05ed031114fbe7d98d098f93859866e4de1e229da71fef0c77fe49b249190135", 48);
    CHECK(secp384r1_ec_pubkey_parse(&pubkey, pub, sizeof(pub)));
    CHECK(secp384r1_ecdh(shared, &pubkey, seckey));
    CHECK(memcmp(shared, expected, 48) == 0);
}

static void test_seckey_range(void)
{
    unsigned char key[48], n[48], one[48];
    memset(one, 0, 48);
    one[47] = 1;
    from_hex(n, N_HEX, 48);

    memset(key, 0, 48);
    CHECK(!secp384r1_ec_seckey_verify(key));
    CHECK(secp384r1_ec_seckey_verify(one));
    CHECK(!secp384r1_ec_seckey_verify(n));
    sub48(key, n, one);
    CHECK(secp384r1_ec_seckey_verify(key));
    memset(key, 0xff, 48);
    CHECK(!secp384r1_ec_seckey_verify(key));
}

static void test_pubkey_encoding(void)
{
    unsigned char seckey[48], uncompressed[97], compressed[49], out[97], bad[97];
    secp384r1_pubkey pubkey, parsed, zero;
    size_t len;

    memset(seckey, 0, 48);
    seckey[47] = 7;
    CHECK(secp384r1_ec_pubkey_create(&pubkey, seckey));
    len = sizeof(uncompressed);
    CHECK(secp384r1_ec_pubkey_serialize(uncompressed, &len, &pubkey, 0) && len == 97);
    len = sizeof(compressed);
    CHECK(secp384r1_ec_pubkey_serialize(compressed, &len, &pubkey, 1) && len == 49);
    CHECK(compressed[0] == (0x02 | (uncompressed[96] & 1)));
    CHECK(memcmp(compressed + 1, uncompressed + 1, 48) == 0);

    /* Both encodings parse to the same key. */
    CHECK(secp384r1_ec_pubkey_parse(&parsed, compressed, 49));
    CHECK(memcmp(&parsed, &pubkey, sizeof(pubkey)) == 0);
    CHECK(secp384r1_ec_pubkey_parse(&parsed, uncompressed, 97));
    CHECK(memcmp(&parsed, &pubkey, sizeof(pubkey)) == 0);

    /* The other prefix gives the negated point: same x, other y. */
    memcpy(bad, compressed, 49);
    bad[0] ^= 1;
    CHECK(secp384r1_ec_pubkey_parse(&parsed, bad, 49));
    len = sizeof(out);
    CHECK(secp384r1_ec_pubkey_serialize(out, &len, &parsed, 0));
    CHECK(memcmp(out, uncompressed, 49) == 0 && memcmp(out + 49, uncompressed + 49, 48) != 0);

    /* Wrong lengths, prefixes and hybrid encodings. */
    CHECK(!secp384r1_ec_pubkey_parse(&parsed, uncompressed, 96));
    CHECK(!secp384r1_ec_pubkey_parse(&parsed, compressed, 48));
    CHECK(!secp384r1_ec_pubkey_parse(&parsed, uncompressed, 49));
    CHECK(!secp384r1_ec_pubkey_parse(&parsed, compressed, 97));
    memcpy(bad, uncompressed, 97);
    bad[0] = 0x06 | (uncompressed[96] & 1);
    CHECK(!secp384r1_ec_pubkey_parse(&parsed, bad, 97));
    bad[0] = 0x05;
    CHECK(!secp384r1_ec_pubkey_parse(&parsed, bad, 97));

    /* A point off the curve, and a failed parse leaves no usable key. */
    memcpy(bad, uncompressed, 97);
    bad[96] ^= 1;
    CHECK(!secp384r1_ec_pubkey_parse(&parsed, bad, 97));
    len = sizeof(out);
    CHECK(!secp384r1_ec_pubkey_serialize(out, &len, &parsed, 0));

    /* x = p, and x = 1, which has no y on the curve. */
    bad[0] = 0x02;
    from_hex(bad + 1, P_HEX, 48);
    CHECK(!secp384r1_ec_pubkey_parse(&parsed, bad, 49));
    memset(bad + 1, 0, 48);
    bad[48] = 1;
    CHECK(!secp384r1_ec_pubkey_parse(&parsed, bad, 49));

    /* An output buffer that is too small. */
    len = 48;
    CHECK(!secp384r1_ec_pubkey_serialize(out, &len, &pubkey, 1));
    len = 96;
    CHECK(!secp384r1_ec_pubkey_serialize(out, &len, &pubkey, 0));

    /* A zeroed key is refused everywhere. */
    memset(&zero, 0, sizeof(zero));
    len = sizeof(out);
    CHECK(!secp384r1_ec_pubkey_serialize(out, &len, &zero, 0));
    CHECK(!secp384r1_ecdh(out, &zero, seckey));
}

static void test_signature_range(void)
{
    unsigned char sig96[96], n[48], one[48];
    secp384r1_ecdsa_signature sig, zero;
    secp384r1_pubkey pubkey;
    unsigned char hash[48];

    memset(one, 0, 48);
    one[47] = 1;
    from_hex(n, N_HEX, 48);

    sub48(sig96, n, one);
    memcpy(sig96 + 48, one, 48);
    CHECK(secp384r1_ecdsa_signature_parse_compact(&sig, sig96));
    memcpy(sig96, n, 48);
    CHECK(!secp384r1_ecdsa_signature_parse_compact(&sig, sig96));
    memset(sig96, 0, 48);
    CHECK(!secp384r1_ecdsa_signature_parse_compact(&sig, sig96));
    memcpy(sig96, one, 48);
    memcpy(sig96 + 48, n, 48);
    CHECK(!secp384r1_ecdsa_signature_parse_compact(&sig, sig96));
    memset(sig96 + 48, 0, 48);
    CHECK(!secp384r1_ecdsa_signature_parse_compact(&sig, sig96));

    /* A zeroed signature never verifies. */
    CHECK(secp384r1_ec_pubkey_create(&pubkey, one));
    memset(&zero, 0, sizeof(zero));
    memset(hash, 0, sizeof(hash));
    CHECK(!secp384r1_ecdsa_verify(&zero, hash, &pubkey));
}

static void test_sign_verify(void)
{
    int i;
    for (i = 0; i < 64; ++i) {
        unsigned char seed[2] = {(unsigned char)i, 0};
        unsigned char key_a[SHA384_DIGEST_LENGTH], key_b[SHA384_DIGEST_LENGTH], hash[SHA384_DIGEST_LENGTH];
        unsigned char shared_ab[48], shared_ba[48];
        secp384r1_pubkey pub_a, pub_b;
        secp384r1_ecdsa_signature sig;

        SHA384(seed, 2, key_a);
        seed[1] = 1;
        SHA384(seed, 2, key_b);
        seed[1] = 2;
        SHA384(seed, 2, hash);
        CHECK(secp384r1_ec_pubkey_create(&pub_a, key_a));
        CHECK(secp384r1_ec_pubkey_create(&pub_b, key_b));

        CHECK(secp384r1_ecdsa_sign(&sig, hash, key_a));
        CHECK(secp384r1_ecdsa_verify(&sig, hash, &pub_a));
        CHECK(!secp384r1_ecdsa_verify(&sig, hash, &pub_b));

        CHECK(secp384r1_ecdh(shared_ab, &pub_b, key_a));
        CHECK(secp384r1_ecdh(shared_ba, &pub_a, key_b));
        CHECK(memcmp(shared_ab, shared_ba, 48) == 0);
    }
}

int main(void)
{
    test_rfc6979();
    test_ecdh_vector();
    test_seckey_range();
    test_pubkey_encoding();
    test_signature_range();
    test_sign_verify();
    printf("secp384r1 tests passed\n");
    return 0;
}
