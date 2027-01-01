#ifndef SECP384R1_H
#define SECP384R1_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* NIST P-384 (secp384r1) keys, ECDSA and ECDH, with the formally verified
 * s2n-bignum routines doing all the arithmetic.
 *
 * Secret keys, message hashes and coordinates are 48-byte big-endian integers.
 * Functions return 1 on success and 0 on failure. There is no context object.
 * Everything that handles a secret key runs in constant time; signature
 * verification does not, and is meant for public data only. */

/** A parsed public key: a point on the curve, never the point at infinity. */
typedef struct {
    unsigned char data[96];
} secp384r1_pubkey;

/** A parsed ECDSA signature: r and s, both in [1, n-1]. */
typedef struct {
    unsigned char data[96];
} secp384r1_ecdsa_signature;

/** Return 1 if seckey48 is a valid secret key, an integer in [1, n-1]. */
int secp384r1_ec_seckey_verify(const unsigned char *seckey48);

/** Compute the public key of a secret key. Returns 0 if the secret key is invalid. */
int secp384r1_ec_pubkey_create(secp384r1_pubkey *pubkey, const unsigned char *seckey48);

/** Parse a SEC1 public key: 49 bytes compressed (0x02 or 0x03, then x) or
 *  97 bytes uncompressed (0x04, then x and y). Returns 0 for any other
 *  encoding, a coordinate >= p, or a point off the curve. */
int secp384r1_ec_pubkey_parse(secp384r1_pubkey *pubkey, const unsigned char *input, size_t inputlen);

/** Serialize a public key in SEC1 form, 49 bytes if compressed is nonzero and
 *  97 bytes otherwise. On input *outputlen is the size of output; on success
 *  it is set to the number of bytes written. */
int secp384r1_ec_pubkey_serialize(unsigned char *output, size_t *outputlen, const secp384r1_pubkey *pubkey, int compressed);

/** Parse a 96-byte signature, r then s (the IEEE P1363 and JOSE format).
 *  Returns 0 unless both are in [1, n-1]. */
int secp384r1_ecdsa_signature_parse_compact(secp384r1_ecdsa_signature *sig, const unsigned char *input96);

/** Serialize a signature as r then s, 96 bytes. */
void secp384r1_ecdsa_signature_serialize_compact(unsigned char *output96, const secp384r1_ecdsa_signature *sig);

/** Sign the SHA-384 hash of a message. The nonce is derived as in RFC 6979
 *  with HMAC-SHA384, so the same key and hash always give the same signature.
 *  s is not normalized: either s or n - s may come out. Returns 0 if the
 *  secret key is invalid. */
int secp384r1_ecdsa_sign(secp384r1_ecdsa_signature *sig, const unsigned char *msghash48, const unsigned char *seckey48);

/** Verify a signature on the SHA-384 hash of a message. Accepts s and n - s alike. */
int secp384r1_ecdsa_verify(const secp384r1_ecdsa_signature *sig, const unsigned char *msghash48, const secp384r1_pubkey *pubkey);

/** Compute the ECDH shared secret: the x coordinate of seckey * pubkey (Z in
 *  SEC1 and NIST SP 800-56A), 48 bytes. It is not hashed: derive keys from it
 *  with a KDF. Returns 0 if the secret key is invalid. */
int secp384r1_ecdh(unsigned char *output48, const secp384r1_pubkey *pubkey, const unsigned char *seckey48);

#ifdef __cplusplus
}
#endif

#endif /* SECP384R1_H */
