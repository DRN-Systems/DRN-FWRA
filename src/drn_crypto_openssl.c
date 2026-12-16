#include "drn_fwra_openssl.h"

#include <limits.h>
#include <string.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>

static int text_eq(const char *a, const char *b)
{
    return a != NULL && b != NULL && strcmp(a, b) == 0;
}

static int decode_hex_public(const uint8_t *text, size_t text_size,
                             uint8_t *out, size_t out_capacity,
                             size_t *out_size)
{
    size_t i;
    if (text == NULL || out == NULL || out_size == NULL ||
        (text_size & 1u) != 0u || text_size / 2u > out_capacity) return 0;
    for (i = 0u; i < text_size / 2u; ++i) {
        int high, low;
        uint8_t a = text[i * 2u];
        uint8_t b = text[i * 2u + 1u];
        high = (a >= '0' && a <= '9') ? (int)(a - '0') :
               (a >= 'a' && a <= 'f') ? (int)(a - 'a') + 10 :
               (a >= 'A' && a <= 'F') ? (int)(a - 'A') + 10 : -1;
        low = (b >= '0' && b <= '9') ? (int)(b - '0') :
              (b >= 'a' && b <= 'f') ? (int)(b - 'a') + 10 :
              (b >= 'A' && b <= 'F') ? (int)(b - 'A') + 10 : -1;
        if (high < 0 || low < 0) return 0;
        out[i] = (uint8_t)(((unsigned)high << 4) | (unsigned)low);
    }
    *out_size = text_size / 2u;
    return 1;
}

int drn_fwra_tuf_openssl_hash(
    void *context, const char *algorithm, const uint8_t *data, size_t data_size,
    uint8_t *digest, size_t digest_capacity, size_t *digest_size)
{
    const EVP_MD *md = NULL;
    unsigned int result_size = 0u;
    (void)context;
    if (algorithm == NULL || data == NULL || digest == NULL || digest_size == NULL)
        return 0;
    if (text_eq(algorithm, "sha256")) md = EVP_sha256();
    else if (text_eq(algorithm, "sha512")) md = EVP_sha512();
    else return 0;
    if (digest_capacity < (size_t)EVP_MD_get_size(md)) return 0;
    if (EVP_Digest(data, data_size, digest, &result_size, md, NULL) != 1) return 0;
    *digest_size = (size_t)result_size;
    return 1;
}

int drn_fwra_fit_openssl_hash(
    void *context, const char *algorithm, const uint8_t *data, size_t data_size,
    uint8_t *digest, size_t digest_capacity, size_t *digest_size)
{
    const EVP_MD *md = NULL;
    unsigned int produced = 0u;
    (void)context;
    if (algorithm == NULL || (data == NULL && data_size != 0u) ||
        digest == NULL || digest_size == NULL) return 0;
    if (text_eq(algorithm, "sha256")) md = EVP_sha256();
    else if (text_eq(algorithm, "sha384")) md = EVP_sha384();
    else if (text_eq(algorithm, "sha512")) md = EVP_sha512();
    else return 0;
    if (digest_capacity < (size_t)EVP_MD_get_size(md)) return 0;
    if (EVP_Digest(data, data_size, digest, &produced, md, NULL) != 1) return 0;
    *digest_size = (size_t)produced;
    return 1;
}

static EVP_PKEY *read_pem_public_key(const uint8_t *data, size_t size)
{
    BIO *bio;
    EVP_PKEY *key;
    if (data == NULL || size == 0u || size > INT_MAX) return NULL;
    bio = BIO_new_mem_buf(data, (int)size);
    if (bio == NULL) return NULL;
    key = PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL);
    BIO_free(bio);
    return key;
}

int drn_fwra_tuf_openssl_hmac_sha256(
    void *context, const uint8_t *data, size_t data_size,
    uint8_t *tag, size_t tag_capacity, size_t *tag_size)
{
    const drn_fwra_tuf_openssl_hmac_context_t *ctx =
        (const drn_fwra_tuf_openssl_hmac_context_t *)context;
    unsigned int produced = 0u;
    if (ctx == NULL || ctx->key == NULL || ctx->key_size < 16u ||
        ctx->key_size > INT_MAX || data == NULL || tag == NULL ||
        tag_size == NULL || tag_capacity < DRN_FWRA_TUF_STATE_AUTH_TAG_SIZE)
        return 0;
    if (HMAC(EVP_sha256(), ctx->key, (int)ctx->key_size, data, data_size,
             tag, &produced) == NULL ||
        produced != DRN_FWRA_TUF_STATE_AUTH_TAG_SIZE)
        return 0;
    *tag_size = (size_t)produced;
    return 1;
}

int drn_fwra_tuf_openssl_verify(
    void *context, const char *keytype, const char *scheme,
    const uint8_t *public_key_text, size_t public_key_text_size,
    const uint8_t *signature, size_t signature_size,
    const uint8_t *message, size_t message_size)
{
    EVP_PKEY *key = NULL;
    EVP_MD_CTX *md = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    int ok = 0;
    (void)context;
    if (keytype == NULL || scheme == NULL || public_key_text == NULL ||
        signature == NULL || message == NULL || message_size == 0u) return 0;

    if (text_eq(keytype, "ed25519") && text_eq(scheme, "ed25519")) {
        uint8_t raw[32];
        size_t raw_size = 0u;
        if (!decode_hex_public(public_key_text, public_key_text_size,
                               raw, sizeof(raw), &raw_size) || raw_size != sizeof(raw) ||
            signature_size != 64u) return 0;
        key = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, raw, sizeof(raw));
        OPENSSL_cleanse(raw, sizeof(raw));
    } else if (text_eq(keytype, "rsa") && text_eq(scheme, "rsassa-pss-sha256")) {
        key = read_pem_public_key(public_key_text, public_key_text_size);
        if (key == NULL || EVP_PKEY_base_id(key) != EVP_PKEY_RSA ||
            EVP_PKEY_bits(key) < 2048) goto done;
    } else {
        goto done;
    }
    if (key == NULL) goto done;
    md = EVP_MD_CTX_new();
    if (md == NULL) goto done;
    if (EVP_DigestVerifyInit(md, &pctx,
            (EVP_PKEY_base_id(key) == EVP_PKEY_ED25519) ? NULL : EVP_sha256(),
            NULL, key) != 1) goto done;
    if (EVP_PKEY_base_id(key) == EVP_PKEY_RSA) {
        if (EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) <= 0 ||
            EVP_PKEY_CTX_set_rsa_mgf1_md(pctx, EVP_sha256()) <= 0 ||
            EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, RSA_PSS_SALTLEN_DIGEST) <= 0) goto done;
    }
    ok = EVP_DigestVerify(md, signature, signature_size, message, message_size) == 1;
done:
    EVP_MD_CTX_free(md);
    EVP_PKEY_free(key);
    return ok;
}

static int fit_expected_rsa_bits(const char *algorithm)
{
    if (text_eq(algorithm, "sha256,rsa2048")) return 2048;
    if (text_eq(algorithm, "sha256,rsa3072")) return 3072;
    if (text_eq(algorithm, "sha256,rsa4096")) return 4096;
    return 0;
}

int drn_fwra_fit_openssl_verify(
    void *context, const char *algorithm, const char *padding,
    const char *key_name_hint, const uint8_t *signature,
    size_t signature_size, const uint8_t *message, size_t message_size)
{
    drn_fwra_fit_openssl_context_t *ctx = (drn_fwra_fit_openssl_context_t *)context;
    const uint8_t *pem = NULL;
    size_t pem_size = 0u;
    int expected_bits, ok = 0;
    EVP_PKEY *key = NULL;
    EVP_MD_CTX *md = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    int rsa_padding;
    if (ctx == NULL || ctx->lookup_key == NULL || algorithm == NULL ||
        signature == NULL || message == NULL || message_size == 0u) return 0;
    expected_bits = fit_expected_rsa_bits(algorithm);
    if (expected_bits == 0) return 0;
    if (padding == NULL || padding[0] == '\0' || text_eq(padding, "pkcs-1.5"))
        rsa_padding = RSA_PKCS1_PADDING;
    else if (text_eq(padding, "pss"))
        rsa_padding = RSA_PKCS1_PSS_PADDING;
    else return 0;
    if (!ctx->lookup_key(ctx->lookup_context,
                         key_name_hint != NULL ? key_name_hint : "",
                         algorithm, &pem, &pem_size) || pem == NULL) return 0;
    key = read_pem_public_key(pem, pem_size);
    if (key == NULL || EVP_PKEY_base_id(key) != EVP_PKEY_RSA ||
        EVP_PKEY_bits(key) != expected_bits) goto done;
    md = EVP_MD_CTX_new();
    if (md == NULL || EVP_DigestVerifyInit(md, &pctx, EVP_sha256(), NULL, key) != 1)
        goto done;
    if (EVP_PKEY_CTX_set_rsa_padding(pctx, rsa_padding) <= 0) goto done;
    if (rsa_padding == RSA_PKCS1_PSS_PADDING &&
        (EVP_PKEY_CTX_set_rsa_mgf1_md(pctx, EVP_sha256()) <= 0 ||
         EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, RSA_PSS_SALTLEN_DIGEST) <= 0)) goto done;
    ok = EVP_DigestVerify(md, signature, signature_size, message, message_size) == 1;
done:
    EVP_MD_CTX_free(md);
    EVP_PKEY_free(key);
    return ok;
}
