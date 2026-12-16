#ifndef DRN_FWRA_OPENSSL_H
#define DRN_FWRA_OPENSSL_H

#include <stddef.h>
#include <stdint.h>
#include "drn_fwra_tuf.h"
#include "drn_fwra_fit_verify.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Optional host-side crypto adapter. It is built as a separate library and
 * is not linked into the freestanding C11 core. */
typedef int (*drn_fwra_fit_pem_key_lookup_fn)(
    void *context,
    const char *key_name_hint,
    const char *algorithm,
    const uint8_t **public_key_pem,
    size_t *public_key_pem_size);

typedef struct drn_fwra_fit_openssl_context {
    drn_fwra_fit_pem_key_lookup_fn lookup_key;
    void *lookup_context;
} drn_fwra_fit_openssl_context_t;

/* TUF adapter: Ed25519 raw-hex public keys and RSA-PSS-SHA256 PEM keys.
 * ECDSA is not implemented by this adapter. */
int drn_fwra_tuf_openssl_hash(
    void *context,
    const char *algorithm,
    const uint8_t *data,
    size_t data_size,
    uint8_t *digest,
    size_t digest_capacity,
    size_t *digest_size);

/* HMAC-SHA256 state-record authenticator. The key is supplied by the caller
 * and should come from a protected key store or hardware-backed key slot. */
typedef struct drn_fwra_tuf_openssl_hmac_context {
    const uint8_t *key;
    size_t key_size;
} drn_fwra_tuf_openssl_hmac_context_t;

int drn_fwra_tuf_openssl_hmac_sha256(
    void *context, const uint8_t *data, size_t data_size,
    uint8_t *tag, size_t tag_capacity, size_t *tag_size);

int drn_fwra_tuf_openssl_verify(
    void *context,
    const char *keytype,
    const char *scheme,
    const uint8_t *public_key_text,
    size_t public_key_text_size,
    const uint8_t *signature,
    size_t signature_size,
    const uint8_t *canonical_signed_object,
    size_t canonical_signed_object_size);

/* OpenSSL-backed SHA-256/SHA-384/SHA-512 FIT image hash provider. */
int drn_fwra_fit_openssl_hash(
    void *context, const char *algorithm,
    const uint8_t *data, size_t data_size,
    uint8_t *digest, size_t digest_capacity, size_t *digest_size);

/* FIT configuration signature adapter: RSA-2048/3072/4096 with SHA-256;
 * key material is resolved out-of-band. key-name-hint is an untrusted
 * selector, never a trust anchor. */
int drn_fwra_fit_openssl_verify(
    void *context,
    const char *algorithm,
    const char *padding,
    const char *key_name_hint,
    const uint8_t *signature,
    size_t signature_size,
    const uint8_t *signed_message,
    size_t signed_message_size);

#ifdef __cplusplus
}
#endif
#endif
