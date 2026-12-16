#include "drn_fwra_openssl.h"
#include "drn_fwra.h"
#include "drn_fwra_manifest.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>

static int failures;
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #x); failures++; } } while (0)

static void hex_encode(const uint8_t *in, size_t n, char *out)
{
    static const char hex[] = "0123456789abcdef";
    size_t i;
    for (i = 0u; i < n; ++i) {
        out[i * 2u] = hex[in[i] >> 4];
        out[i * 2u + 1u] = hex[in[i] & 15u];
    }
    out[n * 2u] = '\0';
}

static EVP_PKEY *make_ed25519_key(void)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);
    EVP_PKEY *key = NULL;
    if (ctx == NULL) return NULL;
    if (EVP_PKEY_keygen_init(ctx) <= 0 || EVP_PKEY_keygen(ctx, &key) <= 0) {
        EVP_PKEY_free(key);
        key = NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    return key;
}

static EVP_PKEY *make_rsa_key(void)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    EVP_PKEY *key = NULL;
    if (ctx == NULL) return NULL;
    if (EVP_PKEY_keygen_init(ctx) <= 0 ||
        EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048) <= 0 ||
        EVP_PKEY_keygen(ctx, &key) <= 0) {
        EVP_PKEY_free(key);
        key = NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    return key;
}

static int sign_message(EVP_PKEY *key, const EVP_MD *md,
                        int rsa_padding, const uint8_t *message,
                        size_t message_size, uint8_t *signature,
                        size_t *signature_size)
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_PKEY_CTX *pctx = NULL;
    int ok = 0;
    if (ctx == NULL) return 0;
    if (EVP_DigestSignInit(ctx, &pctx, md, NULL, key) != 1) goto done;
    if (rsa_padding != 0 &&
        (pctx == NULL || EVP_PKEY_CTX_set_rsa_padding(pctx, rsa_padding) <= 0)) goto done;
    if (rsa_padding == RSA_PKCS1_PSS_PADDING &&
        (EVP_PKEY_CTX_set_rsa_mgf1_md(pctx, EVP_sha256()) <= 0 ||
         EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, RSA_PSS_SALTLEN_DIGEST) <= 0)) goto done;
    if (EVP_DigestSign(ctx, NULL, signature_size, message, message_size) != 1) goto done;
    if (EVP_DigestSign(ctx, signature, signature_size, message, message_size) != 1) goto done;
    ok = 1;
done:
    EVP_MD_CTX_free(ctx);
    return ok;
}

typedef struct pem_lookup_ctx {
    uint8_t pem[4096];
    size_t pem_size;
} pem_lookup_ctx_t;

typedef struct manifest_ed25519_context {
    char public_key_hex[65];
} manifest_ed25519_context_t;

static int verify_manifest_ed25519(void *context, const uint8_t *message,
                                   size_t message_size, const uint8_t *signature,
                                   size_t signature_size, const char *key_id)
{
    manifest_ed25519_context_t *manifest_context =
        (manifest_ed25519_context_t *)context;
    if (manifest_context == NULL || key_id == NULL ||
        strcmp(key_id, "manifest-ed25519-test") != 0)
        return 0;
    return drn_fwra_tuf_openssl_verify(NULL, "ed25519", "ed25519",
        (const uint8_t *)manifest_context->public_key_hex,
        strlen(manifest_context->public_key_hex), signature, signature_size,
        message, message_size);
}

static void test_signed_release_manifest_ed25519(void)
{
    static const uint8_t manifest[] =
        "{\"schema\":1,\"release\":\"board-x-2026.12\"}";
    uint8_t raw_public[32];
    uint8_t signature[128];
    size_t raw_public_size = sizeof(raw_public);
    size_t signature_size = sizeof(signature);
    EVP_PKEY *key = make_ed25519_key();
    manifest_ed25519_context_t verify_context;
    drn_fwra_manifest_result_t result;
    uint8_t expected_digest[DRN_FWRA_SHA256_SIZE];
    drn_fwra_release_t release;

    CHECK(key != NULL);
    if (key == NULL) return;
    CHECK(EVP_PKEY_get_raw_public_key(key, raw_public, &raw_public_size) == 1);
    CHECK(raw_public_size == sizeof(raw_public));
    hex_encode(raw_public, raw_public_size, verify_context.public_key_hex);
    CHECK(sign_message(key, NULL, 0, manifest, sizeof(manifest) - 1u,
                       signature, &signature_size) == 1);
    CHECK(drn_fwra_verify_signed_manifest(manifest, sizeof(manifest) - 1u,
        signature, signature_size, "manifest-ed25519-test",
        verify_manifest_ed25519, &verify_context, &result) == DRN_FWRA_MANIFEST_OK);
    CHECK(result.signature_verified == 1u);
    drn_fwra_sha256(manifest, sizeof(manifest) - 1u, expected_digest);
    CHECK(memcmp(result.canonical_sha256, expected_digest, sizeof(expected_digest)) == 0);

    release.canonical_manifest = manifest;
    release.canonical_manifest_size = sizeof(manifest) - 1u;
    release.manifest_signature = signature;
    release.manifest_signature_size = signature_size;
    release.manifest_key_id = "manifest-ed25519-test";
    CHECK(drn_fwra_verify_release_manifest(&release, verify_manifest_ed25519,
        &verify_context, &result) == DRN_FWRA_MANIFEST_OK);

    signature[0] ^= 0x01u;
    CHECK(drn_fwra_verify_signed_manifest(manifest, sizeof(manifest) - 1u,
        signature, signature_size, "manifest-ed25519-test",
        verify_manifest_ed25519, &verify_context, &result) == DRN_FWRA_MANIFEST_E_SIGNATURE);
    EVP_PKEY_free(key);
}

static int lookup_test_key(void *context, const char *hint, const char *algorithm,
                           const uint8_t **pem, size_t *pem_size)
{
    pem_lookup_ctx_t *ctx = (pem_lookup_ctx_t *)context;
    if (ctx == NULL || hint == NULL || algorithm == NULL ||
        strcmp(hint, "drn-test-key") != 0 || strcmp(algorithm, "sha256,rsa2048") != 0)
        return 0;
    *pem = ctx->pem;
    *pem_size = ctx->pem_size;
    return 1;
}

static int short_state_mac(void *context, const uint8_t *data, size_t data_size,
                           uint8_t *tag, size_t tag_capacity, size_t *tag_size)
{
    (void)context; (void)data; (void)data_size;
    if (tag == NULL || tag_size == NULL || tag_capacity < 31u) return 0;
    memset(tag, 0x5a, 31u);
    *tag_size = 31u; /* Deliberately violate the state-MAC callback contract. */
    return 1;
}


typedef enum journal_fail_point {
    JOURNAL_FAIL_NONE = 0,
    JOURNAL_FAIL_WRITE,
    JOURNAL_FAIL_FLUSH,
    JOURNAL_FAIL_READBACK,
    JOURNAL_FAIL_FLOOR
} journal_fail_point_t;

typedef struct memory_journal {
    uint8_t *slots[2];
    size_t sizes[2];
    uint64_t floor;
    uint32_t reads;
    journal_fail_point_t fail;
} memory_journal_t;

static int memory_journal_read(void *context, uint32_t slot,
                               uint8_t *output, size_t capacity,
                               size_t *output_size)
{
    memory_journal_t *journal = (memory_journal_t *)context;
    if (journal == NULL || slot > 1u || output == NULL || output_size == NULL) return -1;
    journal->reads++;
    if (journal->fail == JOURNAL_FAIL_READBACK && journal->reads == 3u) return -1;
    if (journal->sizes[slot] == 0u) { *output_size = 0u; return 0; }
    if (journal->sizes[slot] > capacity) return -1;
    memcpy(output, journal->slots[slot], journal->sizes[slot]);
    *output_size = journal->sizes[slot];
    return 1;
}

static int memory_journal_write(void *context, uint32_t slot,
                                const uint8_t *data, size_t data_size)
{
    memory_journal_t *journal = (memory_journal_t *)context;
    if (journal == NULL || slot > 1u || data == NULL || data_size == 0u ||
        data_size > DRN_FWRA_TUF_STATE_RECORD_WIRE_MAX) return 0;
    if (journal->fail == JOURNAL_FAIL_WRITE) return 0;
    memcpy(journal->slots[slot], data, data_size);
    journal->sizes[slot] = data_size;
    return 1;
}

static int memory_journal_flush(void *context, uint32_t slot)
{
    memory_journal_t *journal = (memory_journal_t *)context;
    if (journal == NULL || slot > 1u) return 0;
    return journal->fail != JOURNAL_FAIL_FLUSH;
}

static int memory_journal_read_floor(void *context, uint64_t *generation)
{
    memory_journal_t *journal = (memory_journal_t *)context;
    if (journal == NULL || generation == NULL) return 0;
    *generation = journal->floor;
    return 1;
}

static int memory_journal_advance_floor(void *context,
                                        uint64_t expected_generation,
                                        uint64_t new_generation)
{
    memory_journal_t *journal = (memory_journal_t *)context;
    if (journal == NULL || new_generation != expected_generation + 1u) return -1;
    if (journal->fail == JOURNAL_FAIL_FLOOR) return -1;
    if (journal->floor != expected_generation) return 0;
    journal->floor = new_generation;
    return 1;
}

static void memory_journal_setup(memory_journal_t *journal)
{
    memset(journal, 0, sizeof(*journal));
    journal->slots[0] = (uint8_t *)calloc(1u, DRN_FWRA_TUF_STATE_RECORD_WIRE_MAX);
    journal->slots[1] = (uint8_t *)calloc(1u, DRN_FWRA_TUF_STATE_RECORD_WIRE_MAX);
}

static void memory_journal_destroy(memory_journal_t *journal)
{
    free(journal->slots[0]);
    free(journal->slots[1]);
    memset(journal, 0, sizeof(*journal));
}

static void memory_journal_clone(memory_journal_t *destination,
                                 const memory_journal_t *source)
{
    memory_journal_setup(destination);
    destination->floor = source->floor;
    destination->sizes[0] = source->sizes[0];
    destination->sizes[1] = source->sizes[1];
    if (source->sizes[0] != 0u)
        memcpy(destination->slots[0], source->slots[0], source->sizes[0]);
    if (source->sizes[1] != 0u)
        memcpy(destination->slots[1], source->slots[1], source->sizes[1]);
}

static drn_fwra_tuf_journal_store_t memory_journal_store(memory_journal_t *journal)
{
    drn_fwra_tuf_journal_store_t store;
    store.context = journal;
    store.read_slot = memory_journal_read;
    store.write_slot = memory_journal_write;
    store.flush_slot = memory_journal_flush;
    store.read_generation_floor = memory_journal_read_floor;
    store.advance_generation_floor = memory_journal_advance_floor;
    return store;
}

static void test_tuf_state_journal_transaction(void)
{
    drn_fwra_tuf_root_t root;
    drn_fwra_tuf_state_t *state1 = (drn_fwra_tuf_state_t *)calloc(1u, sizeof(*state1));
    drn_fwra_tuf_state_t *state2 = (drn_fwra_tuf_state_t *)calloc(1u, sizeof(*state2));
    drn_fwra_tuf_state_t *recovered = (drn_fwra_tuf_state_t *)calloc(1u, sizeof(*recovered));
    uint8_t *buf_a = (uint8_t *)malloc(DRN_FWRA_TUF_STATE_RECORD_WIRE_MAX);
    uint8_t *buf_b = (uint8_t *)malloc(DRN_FWRA_TUF_STATE_RECORD_WIRE_MAX);
    uint8_t *readback = (uint8_t *)malloc(DRN_FWRA_TUF_STATE_RECORD_WIRE_MAX);
    uint8_t mac_key[32];
    drn_fwra_tuf_openssl_hmac_context_t mac_context;
    memory_journal_t base;
    drn_fwra_tuf_journal_store_t store;
    uint64_t generation = 0u;
    uint32_t selected_slot = UINT32_MAX;
    CHECK(state1 != NULL && state2 != NULL && recovered != NULL &&
          buf_a != NULL && buf_b != NULL && readback != NULL);
    if (state1 == NULL || state2 == NULL || recovered == NULL ||
        buf_a == NULL || buf_b == NULL || readback == NULL) goto done;
    memset(&root, 0, sizeof(root));
    root.version = 1u;
    root.role_count = 2u;
    strcpy(root.roles[0].name, "timestamp");
    strcpy(root.roles[1].name, "snapshot");
    CHECK(drn_fwra_tuf_state_init(&root, state1) == DRN_FWRA_TUF_OK);
    state1->timestamp_version = 1u;
    memcpy(state2, state1, sizeof(*state2));
    state2->timestamp_version = 2u;
    for (size_t i = 0u; i < sizeof(mac_key); ++i) mac_key[i] = (uint8_t)(0x41u + (uint8_t)i);
    mac_context.key = mac_key;
    mac_context.key_size = sizeof(mac_key);
    memory_journal_setup(&base);
    CHECK(base.slots[0] != NULL && base.slots[1] != NULL);
    if (base.slots[0] == NULL || base.slots[1] == NULL) goto cleanup_store;
    store = memory_journal_store(&base);

    CHECK(drn_fwra_tuf_state_journal_recover(&store,
        drn_fwra_tuf_openssl_hmac_sha256, &mac_context,
        buf_a, buf_b, DRN_FWRA_TUF_STATE_RECORD_WIRE_MAX,
        &generation, &selected_slot, recovered) == DRN_FWRA_TUF_E_NOT_FOUND);
    /* First enrollment may leave a staged slot-0 record if power is lost
     * before the floor advances. Recovery must report no enrolled state, and
     * a retry must safely overwrite that orphaned first-boot record. */
    base.fail = JOURNAL_FAIL_FLUSH;
    CHECK(drn_fwra_tuf_state_journal_commit(state1, &store,
        drn_fwra_tuf_openssl_hmac_sha256, &mac_context,
        buf_a, buf_b, readback, DRN_FWRA_TUF_STATE_RECORD_WIRE_MAX,
        &generation, &selected_slot) == DRN_FWRA_TUF_E_STORAGE);
    CHECK(base.floor == 0u && base.sizes[0] != 0u);
    base.fail = JOURNAL_FAIL_NONE;
    base.reads = 0u;
    CHECK(drn_fwra_tuf_state_journal_recover(&store,
        drn_fwra_tuf_openssl_hmac_sha256, &mac_context,
        buf_a, buf_b, DRN_FWRA_TUF_STATE_RECORD_WIRE_MAX,
        &generation, &selected_slot, recovered) == DRN_FWRA_TUF_E_NOT_FOUND);
    CHECK(drn_fwra_tuf_state_journal_commit(state1, &store,
        drn_fwra_tuf_openssl_hmac_sha256, &mac_context,
        buf_a, buf_b, readback, DRN_FWRA_TUF_STATE_RECORD_WIRE_MAX,
        &generation, &selected_slot) == DRN_FWRA_TUF_OK);
    CHECK(generation == 1u && selected_slot == 0u && base.floor == 1u);
    CHECK(drn_fwra_tuf_state_journal_recover(&store,
        drn_fwra_tuf_openssl_hmac_sha256, &mac_context,
        buf_a, buf_b, DRN_FWRA_TUF_STATE_RECORD_WIRE_MAX,
        &generation, &selected_slot, recovered) == DRN_FWRA_TUF_OK);
    CHECK(generation == 1u && selected_slot == 0u && recovered->timestamp_version == 1u);

    /* Simulate loss/failure at every pre-commit stage. A flushed generation
     * floor+1 record must remain invisible until the monotonic floor advances. */
    {
        const journal_fail_point_t failure_points[] = {
            JOURNAL_FAIL_WRITE, JOURNAL_FAIL_FLUSH,
            JOURNAL_FAIL_READBACK, JOURNAL_FAIL_FLOOR
        };
        for (size_t i = 0u; i < sizeof(failure_points) / sizeof(failure_points[0]); ++i) {
            memory_journal_t trial;
            drn_fwra_tuf_journal_store_t trial_store;
            memory_journal_clone(&trial, &base);
            trial_store = memory_journal_store(&trial);
            trial.fail = failure_points[i];
            trial.reads = 0u;
            CHECK(drn_fwra_tuf_state_journal_commit(state2, &trial_store,
                drn_fwra_tuf_openssl_hmac_sha256, &mac_context,
                buf_a, buf_b, readback, DRN_FWRA_TUF_STATE_RECORD_WIRE_MAX,
                &generation, &selected_slot) != DRN_FWRA_TUF_OK);
            CHECK(trial.floor == 1u);
            trial.fail = JOURNAL_FAIL_NONE;
            trial.reads = 0u;
            CHECK(drn_fwra_tuf_state_journal_recover(&trial_store,
                drn_fwra_tuf_openssl_hmac_sha256, &mac_context,
                buf_a, buf_b, DRN_FWRA_TUF_STATE_RECORD_WIRE_MAX,
                &generation, &selected_slot, recovered) == DRN_FWRA_TUF_OK);
            CHECK(generation == 1u && selected_slot == 0u &&
                  recovered->timestamp_version == 1u);
            memory_journal_destroy(&trial);
        }
    }

    base.reads = 0u;
    CHECK(drn_fwra_tuf_state_journal_commit(state2, &store,
        drn_fwra_tuf_openssl_hmac_sha256, &mac_context,
        buf_a, buf_b, readback, DRN_FWRA_TUF_STATE_RECORD_WIRE_MAX,
        &generation, &selected_slot) == DRN_FWRA_TUF_OK);
    CHECK(generation == 2u && selected_slot == 1u && base.floor == 2u);
    base.reads = 0u;
    CHECK(drn_fwra_tuf_state_journal_recover(&store,
        drn_fwra_tuf_openssl_hmac_sha256, &mac_context,
        buf_a, buf_b, DRN_FWRA_TUF_STATE_RECORD_WIRE_MAX,
        &generation, &selected_slot, recovered) == DRN_FWRA_TUF_OK);
    CHECK(generation == 2u && selected_slot == 1u && recovered->timestamp_version == 2u);

    /* If the only slot at the protected floor has a forged/tampered MAC, the
     * older but valid slot must not be accepted as a rollback fallback. */
    {
        memory_journal_t tampered;
        drn_fwra_tuf_journal_store_t tampered_store;
        memory_journal_clone(&tampered, &base);
        tampered_store = memory_journal_store(&tampered);
        tampered.slots[1][tampered.sizes[1] - 1u] ^= 0x80u;
        tampered.reads = 0u;
        CHECK(drn_fwra_tuf_state_journal_recover(&tampered_store,
            drn_fwra_tuf_openssl_hmac_sha256, &mac_context,
            buf_a, buf_b, DRN_FWRA_TUF_STATE_RECORD_WIRE_MAX,
            &generation, &selected_slot, recovered) == DRN_FWRA_TUF_E_AUTH);
        memory_journal_destroy(&tampered);
    }

    /* Once floor 2 is durable, rolling the journal back to generation 1 is
     * fail-closed even though the old authenticated slot still exists. */
    base.sizes[1] = 0u;
    base.reads = 0u;
    CHECK(drn_fwra_tuf_state_journal_recover(&store,
        drn_fwra_tuf_openssl_hmac_sha256, &mac_context,
        buf_a, buf_b, DRN_FWRA_TUF_STATE_RECORD_WIRE_MAX,
        &generation, &selected_slot, recovered) == DRN_FWRA_TUF_E_VERSION);

cleanup_store:
    memory_journal_destroy(&base);
done:
    free(readback);
    free(buf_b);
    free(buf_a);
    free(recovered);
    free(state2);
    free(state1);
}

static void test_fit_rsa_provider(void)
{
    static const uint8_t message[] = "DRN-FWRA FIT signature provider test";
    EVP_PKEY *key = make_rsa_key();
    BIO *bio = NULL;
    pem_lookup_ctx_t lookup;
    drn_fwra_fit_openssl_context_t context;
    uint8_t signature[512];
    size_t signature_size = sizeof(signature);
    char *pem_data = NULL;
    long pem_len;
    CHECK(key != NULL);
    if (key == NULL) return;
    bio = BIO_new(BIO_s_mem());
    CHECK(bio != NULL);
    if (bio == NULL) goto done;
    CHECK(PEM_write_bio_PUBKEY(bio, key) == 1);
    pem_len = BIO_get_mem_data(bio, &pem_data);
    CHECK(pem_len > 0 && (size_t)pem_len < sizeof(lookup.pem));
    if (pem_len <= 0 || (size_t)pem_len >= sizeof(lookup.pem)) goto done;
    memcpy(lookup.pem, pem_data, (size_t)pem_len);
    lookup.pem_size = (size_t)pem_len;
    context.lookup_key = lookup_test_key;
    context.lookup_context = &lookup;
    CHECK(sign_message(key, EVP_sha256(), RSA_PKCS1_PADDING,
                       message, sizeof(message) - 1u, signature, &signature_size));
    CHECK(drn_fwra_fit_openssl_verify(&context, "sha256,rsa2048", "pkcs-1.5",
          "drn-test-key", signature, signature_size, message,
          sizeof(message) - 1u) == 1);
    CHECK(drn_fwra_fit_openssl_verify(&context, "sha256,rsa2048", "pkcs-1.5",
          "untrusted-hint", signature, signature_size, message,
          sizeof(message) - 1u) == 0);
    signature_size = sizeof(signature);
    CHECK(sign_message(key, EVP_sha256(), RSA_PKCS1_PSS_PADDING,
                       message, sizeof(message) - 1u, signature, &signature_size));
    CHECK(drn_fwra_fit_openssl_verify(&context, "sha256,rsa2048", "pss",
          "drn-test-key", signature, signature_size, message,
          sizeof(message) - 1u) == 1);
    CHECK(drn_fwra_tuf_openssl_verify(NULL, "rsa", "rsassa-pss-sha256",
          lookup.pem, lookup.pem_size, signature, signature_size, message,
          sizeof(message) - 1u) == 1);
    signature[0] ^= 1u;
    CHECK(drn_fwra_fit_openssl_verify(&context, "sha256,rsa2048", "pkcs-1.5",
          "drn-test-key", signature, signature_size, message,
          sizeof(message) - 1u) == 0);
done:
    BIO_free(bio);
    EVP_PKEY_free(key);
}

static void test_tuf_ed25519_provider(void)
{
    EVP_PKEY *key = make_ed25519_key();
    uint8_t raw_public[32], signature[128], digest[32];
    size_t raw_size = sizeof(raw_public), signature_size = sizeof(signature);
    char public_hex[65], key_json[512], kid[65], root_json[4096];
    char metadata_json[4096], signature_hex[257];
    static const char signed_json[] =
        "{\"_type\":\"timestamp\",\"expires\":\"2030-01-01T00:00:00Z\","
        "\"meta\":{\"snapshot.json\":{\"hashes\":{\"sha256\":\"0000000000000000000000000000000000000000000000000000000000000000\"},\"length\":100,\"version\":2}},"
        "\"spec_version\":\"1.0.0\",\"version\":2}";
    static const char root_template[] =
        "{\"signed\":{\"_type\":\"root\",\"spec_version\":\"1.0.0\","
        "\"version\":1,\"expires\":\"2030-01-01T00:00:00Z\",\"keys\":{\"%s\":%s},"
        "\"roles\":{\"root\":{\"keyids\":[\"%s\"],\"threshold\":1},"
        "\"targets\":{\"keyids\":[\"%s\"],\"threshold\":1},"
        "\"snapshot\":{\"keyids\":[\"%s\"],\"threshold\":1},"
        "\"timestamp\":{\"keyids\":[\"%s\"],\"threshold\":1}}},"
        "\"signatures\":[{\"keyid\":\"%s\",\"sig\":\"00\"}]}";
    drn_fwra_tuf_root_t *root = NULL;
    drn_fwra_tuf_workspace_t *workspace = NULL;
    drn_fwra_tuf_report_t report;
    int n;
    CHECK(key != NULL);
    if (key == NULL) return;
    CHECK(EVP_PKEY_get_raw_public_key(key, raw_public, &raw_size) == 1);
    CHECK(raw_size == sizeof(raw_public));
    if (raw_size != sizeof(raw_public)) goto done;
    hex_encode(raw_public, sizeof(raw_public), public_hex);
    n = snprintf(key_json, sizeof(key_json),
        "{\"keytype\":\"ed25519\",\"keyval\":{\"public\":\"%s\"},\"scheme\":\"ed25519\"}",
        public_hex);
    CHECK(n > 0 && (size_t)n < sizeof(key_json));
    if (n <= 0 || (size_t)n >= sizeof(key_json)) goto done;
    drn_fwra_sha256((const uint8_t *)key_json, (size_t)n, digest);
    hex_encode(digest, sizeof(digest), kid);
    root = (drn_fwra_tuf_root_t *)calloc(1u, sizeof(*root));
    workspace = (drn_fwra_tuf_workspace_t *)calloc(1u, sizeof(*workspace));
    CHECK(root != NULL && workspace != NULL);
    if (root == NULL || workspace == NULL) goto done;
    n = snprintf(root_json, sizeof(root_json), root_template,
                 kid, key_json, kid, kid, kid, kid, kid);
    CHECK(n > 0 && (size_t)n < sizeof(root_json));
    if (n <= 0 || (size_t)n >= sizeof(root_json)) goto done;
    CHECK(drn_fwra_tuf_root_load((const uint8_t *)root_json, (size_t)n,
          root, workspace) == DRN_FWRA_TUF_OK);
    CHECK(sign_message(key, NULL, 0, (const uint8_t *)signed_json,
                       sizeof(signed_json) - 1u, signature, &signature_size));
    hex_encode(signature, signature_size, signature_hex);
    n = snprintf(metadata_json, sizeof(metadata_json),
        "{\"signatures\":[{\"keyid\":\"%s\",\"sig\":\"%s\"}],\"signed\":%s}",
        kid, signature_hex, signed_json);
    CHECK(n > 0 && (size_t)n < sizeof(metadata_json));
    if (n <= 0 || (size_t)n >= sizeof(metadata_json)) goto done;
    CHECK(drn_fwra_tuf_verify_metadata((const uint8_t *)metadata_json, (size_t)n,
          "timestamp", root, 1790000000ull, 2u, drn_fwra_tuf_openssl_verify,
          NULL, workspace, &report) == DRN_FWRA_TUF_OK);
    CHECK(report.valid_signatures == 1u && report.threshold == 1u);
    metadata_json[strstr(metadata_json, signature_hex) - metadata_json] =
        metadata_json[strstr(metadata_json, signature_hex) - metadata_json] == '0' ? '1' : '0';
    CHECK(drn_fwra_tuf_verify_metadata((const uint8_t *)metadata_json, strlen(metadata_json),
          "timestamp", root, 1790000000ull, 2u, drn_fwra_tuf_openssl_verify,
          NULL, workspace, &report) == DRN_FWRA_TUF_E_THRESHOLD);
done:
    free(workspace);
    free(root);
    EVP_PKEY_free(key);
}


static int make_ed25519_envelope(EVP_PKEY *key, const char *keyid,
                                  const char *signed_json,
                                  char *output, size_t output_capacity)
{
    uint8_t signature[128];
    size_t signature_size = sizeof(signature);
    char signature_hex[257];
    int n;
    if (!sign_message(key, NULL, 0, (const uint8_t *)signed_json,
                      strlen(signed_json), signature, &signature_size)) return 0;
    hex_encode(signature, signature_size, signature_hex);
    n = snprintf(output, output_capacity,
        "{\"signed\":%s,\"signatures\":[{\"keyid\":\"%s\",\"sig\":\"%s\"}]}",
        signed_json, keyid, signature_hex);
    return n > 0 && (size_t)n < output_capacity;
}

static void test_tuf_delegated_repository_ed25519(void)
{
    EVP_PKEY *key = make_ed25519_key();
    uint8_t raw_public[32], digest[32], payload_digest[32], top_digest[32];
    uint8_t delegated_digest[32], board_digest[32], snapshot_digest[32];
    size_t raw_size = sizeof(raw_public);
    char public_hex[65], key_json[512], keyid[65], root_json[4096];
    char payload_hex[65], top_hash[65], delegated_hash[65], board_hash[65], snapshot_hash[65];
    char top_signed[4096], board_signed[3072], delegated_signed[2048], snapshot_signed[6144], timestamp_signed[2048];
    char top_json[8192], board_json[6144], delegated_json[4096], snapshot_json[8192], timestamp_json[4096];
    char timestamp_sha512_signed[2048], timestamp_sha512_json[4096], snapshot_sha512_hex[129];
    uint8_t snapshot_sha512[64];
    size_t snapshot_sha512_size = 0u;
    static const uint8_t payload[] = "signed delegated firmware target";
    drn_fwra_tuf_root_t *root = NULL;
    drn_fwra_tuf_workspace_t *workspace = NULL;
    drn_fwra_tuf_repository_report_t report;
    drn_fwra_tuf_delegated_metadata_t steps[2];
    int n;
    CHECK(key != NULL);
    if (key == NULL) return;
    CHECK(EVP_PKEY_get_raw_public_key(key, raw_public, &raw_size) == 1);
    CHECK(raw_size == sizeof(raw_public));
    if (raw_size != sizeof(raw_public)) goto done;
    hex_encode(raw_public, sizeof(raw_public), public_hex);
    n = snprintf(key_json, sizeof(key_json),
        "{\"keytype\":\"ed25519\",\"keyval\":{\"public\":\"%s\"},\"scheme\":\"ed25519\"}", public_hex);
    CHECK(n > 0 && (size_t)n < sizeof(key_json));
    if (n <= 0 || (size_t)n >= sizeof(key_json)) goto done;
    drn_fwra_sha256((const uint8_t *)key_json, (size_t)n, digest);
    hex_encode(digest, sizeof(digest), keyid);
    n = snprintf(root_json, sizeof(root_json),
        "{\"signed\":{\"_type\":\"root\",\"spec_version\":\"1.0.0\",\"version\":1,\"expires\":\"2030-01-01T00:00:00Z\",\"keys\":{\"%s\":%s},\"roles\":{\"root\":{\"keyids\":[\"%s\"],\"threshold\":1},\"targets\":{\"keyids\":[\"%s\"],\"threshold\":1},\"snapshot\":{\"keyids\":[\"%s\"],\"threshold\":1},\"timestamp\":{\"keyids\":[\"%s\"],\"threshold\":1}}},\"signatures\":[{\"keyid\":\"%s\",\"sig\":\"00\"}]}",
        keyid, key_json, keyid, keyid, keyid, keyid, keyid);
    CHECK(n > 0 && (size_t)n < sizeof(root_json));
    if (n <= 0 || (size_t)n >= sizeof(root_json)) goto done;
    root = (drn_fwra_tuf_root_t *)calloc(1u, sizeof(*root));
    workspace = (drn_fwra_tuf_workspace_t *)calloc(1u, sizeof(*workspace));
    CHECK(root != NULL && workspace != NULL);
    if (root == NULL || workspace == NULL) goto done;
    CHECK(drn_fwra_tuf_root_load((const uint8_t *)root_json, (size_t)n, root,
          workspace) == DRN_FWRA_TUF_OK);

    drn_fwra_sha256(payload, sizeof(payload)-1u, payload_digest);
    hex_encode(payload_digest, sizeof(payload_digest), payload_hex);
    n = snprintf(delegated_signed, sizeof(delegated_signed),
        "{\"_type\":\"targets\",\"expires\":\"2030-01-01T00:00:00Z\",\"spec_version\":\"1.0.0\",\"targets\":{\"firmware/image.bin\":{\"hashes\":{\"sha256\":\"%s\"},\"length\":%zu}},\"version\":7}",
        payload_hex, sizeof(payload)-1u);
    CHECK(n > 0 && (size_t)n < sizeof(delegated_signed));
    if (n <= 0 || (size_t)n >= sizeof(delegated_signed)) goto done;
    CHECK(make_ed25519_envelope(key, keyid, delegated_signed, delegated_json, sizeof(delegated_json)));

    n = snprintf(board_signed, sizeof(board_signed),
        "{\"_type\":\"targets\",\"delegations\":{\"keys\":{\"%s\":%s},\"roles\":[{\"keyids\":[\"%s\"],\"name\":\"board-release\",\"paths\":[\"firmware/*.bin\"],\"terminating\":true,\"threshold\":1}]},\"expires\":\"2030-01-01T00:00:00Z\",\"spec_version\":\"1.0.0\",\"targets\":{},\"version\":4}",
        keyid, key_json, keyid);
    CHECK(n > 0 && (size_t)n < sizeof(board_signed));
    if (n <= 0 || (size_t)n >= sizeof(board_signed)) goto done;
    CHECK(make_ed25519_envelope(key, keyid, board_signed, board_json, sizeof(board_json)));

    n = snprintf(top_signed, sizeof(top_signed),
        "{\"_type\":\"targets\",\"delegations\":{\"keys\":{\"%s\":%s},\"roles\":[{\"keyids\":[\"%s\"],\"name\":\"vendor-board\",\"paths\":[\"firmware/*\"],\"terminating\":true,\"threshold\":1}]},\"expires\":\"2030-01-01T00:00:00Z\",\"spec_version\":\"1.0.0\",\"targets\":{},\"version\":3}",
        keyid, key_json, keyid);
    CHECK(n > 0 && (size_t)n < sizeof(top_signed));
    if (n <= 0 || (size_t)n >= sizeof(top_signed)) goto done;
    CHECK(make_ed25519_envelope(key, keyid, top_signed, top_json, sizeof(top_json)));

    drn_fwra_sha256((const uint8_t *)top_json, strlen(top_json), top_digest);
    drn_fwra_sha256((const uint8_t *)board_json, strlen(board_json), board_digest);
    drn_fwra_sha256((const uint8_t *)delegated_json, strlen(delegated_json), delegated_digest);
    hex_encode(top_digest, sizeof(top_digest), top_hash);
    hex_encode(board_digest, sizeof(board_digest), board_hash);
    hex_encode(delegated_digest, sizeof(delegated_digest), delegated_hash);
    n = snprintf(snapshot_signed, sizeof(snapshot_signed),
        "{\"_type\":\"snapshot\",\"expires\":\"2030-01-01T00:00:00Z\",\"meta\":{\"board-release.json\":{\"hashes\":{\"sha256\":\"%s\"},\"length\":%zu,\"version\":7},\"targets.json\":{\"hashes\":{\"sha256\":\"%s\"},\"length\":%zu,\"version\":3},\"vendor-board.json\":{\"hashes\":{\"sha256\":\"%s\"},\"length\":%zu,\"version\":4}},\"spec_version\":\"1.0.0\",\"version\":5}",
        delegated_hash, strlen(delegated_json), top_hash, strlen(top_json), board_hash, strlen(board_json));
    CHECK(n > 0 && (size_t)n < sizeof(snapshot_signed));
    if (n <= 0 || (size_t)n >= sizeof(snapshot_signed)) goto done;
    CHECK(make_ed25519_envelope(key, keyid, snapshot_signed, snapshot_json, sizeof(snapshot_json)));

    drn_fwra_sha256((const uint8_t *)snapshot_json, strlen(snapshot_json), snapshot_digest);
    hex_encode(snapshot_digest, sizeof(snapshot_digest), snapshot_hash);
    n = snprintf(timestamp_signed, sizeof(timestamp_signed),
        "{\"_type\":\"timestamp\",\"expires\":\"2030-01-01T00:00:00Z\",\"meta\":{\"snapshot.json\":{\"hashes\":{\"sha256\":\"%s\"},\"length\":%zu,\"version\":5}},\"spec_version\":\"1.0.0\",\"version\":6}",
        snapshot_hash, strlen(snapshot_json));
    CHECK(n > 0 && (size_t)n < sizeof(timestamp_signed));
    if (n <= 0 || (size_t)n >= sizeof(timestamp_signed)) goto done;
    CHECK(make_ed25519_envelope(key, keyid, timestamp_signed, timestamp_json, sizeof(timestamp_json)));

    steps[0].role_name = "vendor-board";
    steps[0].json = (const uint8_t *)board_json;
    steps[0].json_size = strlen(board_json);
    steps[0].minimum_version = 4u;
    steps[1].role_name = "board-release";
    steps[1].json = (const uint8_t *)delegated_json;
    steps[1].json_size = strlen(delegated_json);
    steps[1].minimum_version = 7u;
    CHECK(drn_fwra_tuf_verify_repository(root,
        (const uint8_t *)timestamp_json, strlen(timestamp_json), 6u,
        (const uint8_t *)snapshot_json, strlen(snapshot_json), 5u,
        (const uint8_t *)top_json, strlen(top_json), 3u,
        steps, 2u, "firmware/image.bin", payload, sizeof(payload)-1u,
        1790000000ull, drn_fwra_tuf_openssl_verify, NULL,
        NULL, NULL, workspace, &report) == DRN_FWRA_TUF_OK);
    CHECK(report.timestamp.valid_signatures == 1u && report.snapshot.valid_signatures == 1u &&
          report.targets.valid_signatures == 1u && report.leaf_delegated.valid_signatures == 1u);
    CHECK(report.delegated_roles_verified == 2u && report.leaf_delegated.version == 7u);
    /* The graph resolver performs ordered recursive delegation traversal while
       every metadata signature is verified with a real generated Ed25519 key. */
    CHECK(drn_fwra_tuf_verify_repository_resolved(root,
        (const uint8_t *)timestamp_json, strlen(timestamp_json), 6u,
        (const uint8_t *)snapshot_json, strlen(snapshot_json), 5u,
        (const uint8_t *)top_json, strlen(top_json), 3u,
        steps, 2u, "firmware/image.bin", payload, sizeof(payload)-1u,
        1790000000ull, 32u, drn_fwra_tuf_openssl_verify, NULL,
        NULL, NULL, workspace, &report) == DRN_FWRA_TUF_OK);
    CHECK(report.delegated_roles_verified == 2u && report.leaf_delegated.version == 7u);
    CHECK(strcmp(report.resolved_role, "board-release") == 0);
    CHECK(report.delegation_depth == 2u &&
          strcmp(report.delegation_path[1], "vendor-board") == 0 &&
          strcmp(report.delegation_path[2], "board-release") == 0);
    /* Verify a real SHA-512 timestamp -> snapshot link, then pass the same
       hash provider through persistent-state advancement. */
    {
        drn_fwra_tuf_state_t *state =
            (drn_fwra_tuf_state_t *)calloc(1u, sizeof(*state));
        drn_fwra_tuf_state_t *candidate =
            (drn_fwra_tuf_state_t *)calloc(1u, sizeof(*candidate));
        CHECK(state != NULL && candidate != NULL);
        if (state != NULL && candidate != NULL) {
            CHECK(drn_fwra_tuf_openssl_hash(NULL, "sha512",
                (const uint8_t *)snapshot_json, strlen(snapshot_json),
                snapshot_sha512, sizeof(snapshot_sha512),
                &snapshot_sha512_size) == 1);
            CHECK(snapshot_sha512_size == sizeof(snapshot_sha512));
            hex_encode(snapshot_sha512, snapshot_sha512_size, snapshot_sha512_hex);
            n = snprintf(timestamp_sha512_signed, sizeof(timestamp_sha512_signed),
                "{\"_type\":\"timestamp\",\"expires\":\"2030-01-01T00:00:00Z\",\"meta\":{\"snapshot.json\":{\"hashes\":{\"sha512\":\"%s\"},\"length\":%zu,\"version\":5}},\"spec_version\":\"1.0.0\",\"version\":7}",
                snapshot_sha512_hex, strlen(snapshot_json));
            CHECK(n > 0 && (size_t)n < sizeof(timestamp_sha512_signed));
            if (n > 0 && (size_t)n < sizeof(timestamp_sha512_signed)) {
                CHECK(make_ed25519_envelope(key, keyid, timestamp_sha512_signed,
                    timestamp_sha512_json, sizeof(timestamp_sha512_json)));
                CHECK(drn_fwra_tuf_verify_repository(root,
                    (const uint8_t *)timestamp_sha512_json, strlen(timestamp_sha512_json), 7u,
                    (const uint8_t *)snapshot_json, strlen(snapshot_json), 5u,
                    (const uint8_t *)top_json, strlen(top_json), 3u,
                    steps, 2u, "firmware/image.bin", payload, sizeof(payload)-1u,
                    1790000000ull, drn_fwra_tuf_openssl_verify, NULL,
                    drn_fwra_tuf_openssl_hash, NULL, workspace, &report) == DRN_FWRA_TUF_OK);
                CHECK(drn_fwra_tuf_state_init(root, state) == DRN_FWRA_TUF_OK);
                CHECK(drn_fwra_tuf_state_advance(state, root,
                    (const uint8_t *)timestamp_sha512_json, strlen(timestamp_sha512_json),
                    (const uint8_t *)snapshot_json, strlen(snapshot_json),
                    1790000000ull, drn_fwra_tuf_openssl_hash, NULL,
                    workspace, candidate) == DRN_FWRA_TUF_OK);
                CHECK(candidate->timestamp_version == 7u && candidate->snapshot_version == 5u);
                {
                    uint8_t mac_key[32];
                    uint8_t wrong_key[32];
                    drn_fwra_tuf_openssl_hmac_context_t hmac_ctx;
                    drn_fwra_tuf_openssl_hmac_context_t wrong_ctx;
                    uint8_t *record_a;
                    uint8_t *record_b;
                    size_t record_capacity = drn_fwra_tuf_state_record_wire_size(candidate);
                    size_t record_a_size = 0u, record_b_size = 0u;
                    uint64_t record_generation = 0u;
                    uint32_t selected_slot = UINT32_MAX;
                    for (size_t k = 0u; k < sizeof(mac_key); ++k) {
                        mac_key[k] = (uint8_t)(0x31u + (uint8_t)k);
                        wrong_key[k] = (uint8_t)(0x71u + (uint8_t)k);
                    }
                    hmac_ctx.key = mac_key; hmac_ctx.key_size = sizeof(mac_key);
                    wrong_ctx.key = wrong_key; wrong_ctx.key_size = sizeof(wrong_key);
                    record_a = (uint8_t *)malloc(record_capacity);
                    record_b = (uint8_t *)malloc(record_capacity);
                    CHECK(record_a != NULL && record_b != NULL && record_capacity > 0u);
                    if (record_a != NULL && record_b != NULL && record_capacity > 0u) {
                        CHECK(drn_fwra_tuf_state_record_encode(candidate, 8u,
                            drn_fwra_tuf_openssl_hmac_sha256, &hmac_ctx,
                            record_a, record_capacity, &record_a_size) == DRN_FWRA_TUF_OK);
                        CHECK(drn_fwra_tuf_state_record_decode(record_a, record_a_size, 8u,
                            drn_fwra_tuf_openssl_hmac_sha256, &hmac_ctx,
                            &record_generation, state) == DRN_FWRA_TUF_OK);
                        CHECK(record_generation == 8u && state->timestamp_version == 7u);
                        CHECK(drn_fwra_tuf_state_record_decode(record_a, record_a_size, 8u,
                            drn_fwra_tuf_openssl_hmac_sha256, &wrong_ctx,
                            &record_generation, state) == DRN_FWRA_TUF_E_AUTH);
                        {
                            uint8_t saved;
                            saved = record_a[0]; record_a[0] = 'X';
                            CHECK(drn_fwra_tuf_state_record_decode(record_a, record_a_size, 8u,
                                drn_fwra_tuf_openssl_hmac_sha256, &hmac_ctx,
                                &record_generation, state) == DRN_FWRA_TUF_E_SCHEMA);
                            record_a[0] = saved;
                            saved = record_a[7]; record_a[7] = 2u;
                            CHECK(drn_fwra_tuf_state_record_decode(record_a, record_a_size, 8u,
                                drn_fwra_tuf_openssl_hmac_sha256, &hmac_ctx,
                                &record_generation, state) == DRN_FWRA_TUF_E_UNSUPPORTED);
                            record_a[7] = saved;
                            saved = record_a[15]; record_a[15] = 0u;
                            CHECK(drn_fwra_tuf_state_record_decode(record_a, record_a_size, 8u,
                                drn_fwra_tuf_openssl_hmac_sha256, &hmac_ctx,
                                &record_generation, state) == DRN_FWRA_TUF_E_VERSION);
                            record_a[15] = saved;
                            saved = record_a[19]; record_a[19] ^= 1u;
                            CHECK(drn_fwra_tuf_state_record_decode(record_a, record_a_size, 8u,
                                drn_fwra_tuf_openssl_hmac_sha256, &hmac_ctx,
                                &record_generation, state) == DRN_FWRA_TUF_E_LENGTH);
                            record_a[19] = saved;
                            CHECK(drn_fwra_tuf_state_record_decode(record_a, record_a_size, 8u,
                                short_state_mac, NULL, &record_generation, state) ==
                                DRN_FWRA_TUF_E_AUTH);
                        }

                        candidate->timestamp_version++;
                        CHECK(drn_fwra_tuf_state_record_encode(candidate, 9u,
                            drn_fwra_tuf_openssl_hmac_sha256, &hmac_ctx,
                            record_b, record_capacity, &record_b_size) == DRN_FWRA_TUF_OK);
                        CHECK(drn_fwra_tuf_state_record_select(record_a, record_a_size,
                            record_b, record_b_size, 9u,
                            drn_fwra_tuf_openssl_hmac_sha256, &hmac_ctx,
                            &record_generation, &selected_slot, state) == DRN_FWRA_TUF_OK);
                        CHECK(record_generation == 9u && selected_slot == 1u &&
                              state->timestamp_version == 8u);

                        record_b[record_b_size - 1u] ^= 1u;
                        CHECK(drn_fwra_tuf_state_record_select(record_a, record_a_size,
                            record_b, record_b_size, 8u,
                            drn_fwra_tuf_openssl_hmac_sha256, &hmac_ctx,
                            &record_generation, &selected_slot, state) == DRN_FWRA_TUF_OK);
                        CHECK(record_generation == 8u && selected_slot == 0u);
                        CHECK(drn_fwra_tuf_state_record_select(record_a, record_a_size,
                            NULL, 0u, 9u, drn_fwra_tuf_openssl_hmac_sha256,
                            &hmac_ctx, &record_generation, &selected_slot,
                            state) == DRN_FWRA_TUF_E_VERSION);

                        /* Two different authenticated states with one generation
                         * indicate slot equivocation and must not be resolved by order. */
                        candidate->snapshot_version++;
                        CHECK(drn_fwra_tuf_state_record_encode(candidate, 10u,
                            drn_fwra_tuf_openssl_hmac_sha256, &hmac_ctx,
                            record_b, record_capacity, &record_b_size) == DRN_FWRA_TUF_OK);
                        CHECK(drn_fwra_tuf_state_record_encode(state, 10u,
                            drn_fwra_tuf_openssl_hmac_sha256, &hmac_ctx,
                            record_a, record_capacity, &record_a_size) == DRN_FWRA_TUF_OK);
                        CHECK(drn_fwra_tuf_state_record_select(record_a, record_a_size,
                            record_b, record_b_size, 1u,
                            drn_fwra_tuf_openssl_hmac_sha256, &hmac_ctx,
                            &record_generation, &selected_slot, candidate) ==
                            DRN_FWRA_TUF_E_CONFLICT);
                    }
                    free(record_b);
                    free(record_a);
                }
            }
        }
        free(candidate);
        free(state);
    }
    {
        drn_fwra_tuf_delegation_trust_t *delegated_trust =
            (drn_fwra_tuf_delegation_trust_t *)calloc(1u, sizeof(*delegated_trust));
        char tampered_json[sizeof(delegated_json)];
        char *signature_text;
        CHECK(delegated_trust != NULL);
        if (delegated_trust != NULL) {
            CHECK(drn_fwra_tuf_delegation_trust_load((const uint8_t *)board_json,
                strlen(board_json), "board-release", "firmware/image.bin",
                workspace, delegated_trust) == DRN_FWRA_TUF_OK);
            memcpy(tampered_json, delegated_json, strlen(delegated_json) + 1u);
            signature_text = strstr(tampered_json, "\"sig\":\"");
            CHECK(signature_text != NULL);
            if (signature_text != NULL) {
                signature_text += strlen("\"sig\":\"");
                signature_text[0] = signature_text[0] == '0' ? '1' : '0';
                CHECK(drn_fwra_tuf_verify_delegated_metadata((const uint8_t *)tampered_json,
                    strlen(tampered_json), delegated_trust, 1790000000ull, 7u,
                    drn_fwra_tuf_openssl_verify, NULL, workspace, &report.leaf_delegated)
                    == DRN_FWRA_TUF_E_THRESHOLD);
            }
            free(delegated_trust);
        }
    }
    /* Every delegation edge constrains the path: the top-level pattern is
       broad, but the nested board-release policy excludes this suffix. */
    CHECK(drn_fwra_tuf_verify_repository(root,
        (const uint8_t *)timestamp_json, strlen(timestamp_json), 6u,
        (const uint8_t *)snapshot_json, strlen(snapshot_json), 5u,
        (const uint8_t *)top_json, strlen(top_json), 3u,
        steps, 2u, "firmware/image.img", payload, sizeof(payload)-1u,
        1790000000ull, drn_fwra_tuf_openssl_verify, NULL,
        NULL, NULL, workspace, &report) == DRN_FWRA_TUF_E_PATH);

done:
    free(workspace);
    free(root);
    EVP_PKEY_free(key);
}

static void test_tuf_state_hmac_vector(void)
{
    static const uint8_t expected[32] = {
        0xb0,0x34,0x4c,0x61,0xd8,0xdb,0x38,0x53,
        0x5c,0xa8,0xaf,0xce,0xaf,0x0b,0xf1,0x2b,
        0x88,0x1d,0xc2,0x00,0xc9,0x83,0x3d,0xa7,
        0x26,0xe9,0x37,0x6c,0x2e,0x32,0xcf,0xf7
    };
    uint8_t key[20], tag[32];
    size_t tag_size = 0u;
    drn_fwra_tuf_openssl_hmac_context_t context;
    memset(key, 0x0b, sizeof(key));
    context.key = key;
    context.key_size = sizeof(key);
    CHECK(drn_fwra_tuf_openssl_hmac_sha256(&context,
        (const uint8_t *)"Hi There", 8u, tag, sizeof(tag), &tag_size) == 1);
    CHECK(tag_size == sizeof(expected));
    CHECK(tag_size == sizeof(expected) && memcmp(tag, expected, sizeof(expected)) == 0);
}

static void test_tuf_sha512_hash_provider(void)
{
    static const uint8_t payload[] = "TUF SHA-512 target payload";
    uint8_t digest[64];
    size_t digest_size = 0u;
    char hex[129];
    char targets[1024];
    drn_fwra_tuf_workspace_t *workspace =
        (drn_fwra_tuf_workspace_t *)calloc(1u, sizeof(*workspace));
    int n;
    CHECK(workspace != NULL);
    if (workspace == NULL) return;
    CHECK(drn_fwra_tuf_openssl_hash(NULL, "sha512", payload, sizeof(payload)-1u,
          digest, sizeof(digest), &digest_size) == 1);
    CHECK(digest_size == 64u);
    if (digest_size != 64u) { free(workspace); return; }
    hex_encode(digest, digest_size, hex);
    n = snprintf(targets, sizeof(targets),
       "{\"signed\":{\"_type\":\"targets\",\"targets\":{\"firmware.bin\":{\"length\":%zu,\"hashes\":{\"sha512\":\"%s\"}}}}}",
       sizeof(payload)-1u, hex);
    CHECK(n > 0 && (size_t)n < sizeof(targets));
    CHECK(drn_fwra_tuf_verify_target((const uint8_t *)targets, (size_t)n,
          "firmware.bin", payload, sizeof(payload)-1u,
          drn_fwra_tuf_openssl_hash, NULL, workspace) == DRN_FWRA_TUF_OK);
    CHECK(drn_fwra_tuf_verify_target((const uint8_t *)targets, (size_t)n,
          "firmware.bin", (const uint8_t *)"TUF SHA-512 target payloae", sizeof(payload)-1u,
          drn_fwra_tuf_openssl_hash, NULL, workspace) == DRN_FWRA_TUF_E_HASH);
    free(workspace);
}

static void test_fit_openssl_hash_vectors(void)
{
    static const char expected_sha256[] =
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    static const char expected_sha384[] =
        "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed"
        "8086072ba1e7cc2358baeca134c825a7";
    static const char expected_sha512[] =
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
        "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f";
    const char *algorithms[] = { "sha256", "sha384", "sha512" };
    const char *expected[] = { expected_sha256, expected_sha384, expected_sha512 };
    const size_t expected_sizes[] = { 32u, 48u, 64u };
    uint8_t digest[64];
    char hex[129];
    size_t digest_size = 0u;
    size_t i;
    for (i = 0u; i < 3u; ++i) {
        CHECK(drn_fwra_fit_openssl_hash(NULL, algorithms[i],
              (const uint8_t *)"abc", 3u, digest, sizeof(digest),
              &digest_size) == 1);
        CHECK(digest_size == expected_sizes[i]);
        if (digest_size == expected_sizes[i]) {
            hex_encode(digest, digest_size, hex);
            CHECK(strcmp(hex, expected[i]) == 0);
        }
    }
    CHECK(drn_fwra_fit_openssl_hash(NULL, "sha1",
          (const uint8_t *)"abc", 3u, digest, sizeof(digest),
          &digest_size) == 0);
    CHECK(drn_fwra_fit_openssl_hash(NULL, "sha512",
          (const uint8_t *)"abc", 3u, digest, 32u, &digest_size) == 0);
}

int main(void)
{
    test_fit_rsa_provider();
    test_tuf_ed25519_provider();
    test_tuf_delegated_repository_ed25519();
    test_tuf_sha512_hash_provider();
    test_tuf_state_hmac_vector();
    test_tuf_state_journal_transaction();
    test_fit_openssl_hash_vectors();
    test_signed_release_manifest_ed25519();
    if (failures != 0) {
        fprintf(stderr, "OpenSSL tests: %d failure(s)\n", failures);
        return 1;
    }
    puts("OpenSSL tests: 8 groups passed");
    return 0;
}
