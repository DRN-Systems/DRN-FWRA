#include "drn_fwra_manifest.h"

#include <stdio.h>
#include <string.h>

static unsigned failures;
#define CHECK(x) do { if (!(x)) { \
    (void)printf("FAIL:%d: %s\n", __LINE__, #x); ++failures; \
} } while (0)

typedef struct verifier_state {
    const uint8_t *expected_message;
    size_t expected_message_size;
    const char *expected_key_id;
    uint8_t expected_signature;
    unsigned calls;
} verifier_state_t;

static int verify_fixture(void *context, const uint8_t *message,
                          size_t message_size, const uint8_t *signature,
                          size_t signature_size, const char *key_id)
{
    verifier_state_t *state = (verifier_state_t *)context;
    if (state == NULL) return 0;
    state->calls++;
    return message == state->expected_message &&
           message_size == state->expected_message_size &&
           signature != NULL && signature_size == 1u &&
           signature[0] == state->expected_signature &&
           key_id != NULL && strcmp(key_id, state->expected_key_id) == 0;
}

int main(void)
{
    static const uint8_t canonical[] = "{\"release\":\"1.2\",\"channel\":\"stable\"}";
    const uint8_t signature[] = {0xa5u};
    drn_fwra_manifest_result_t result;
    verifier_state_t state;
    uint8_t expected[DRN_FWRA_SHA256_SIZE];
    drn_fwra_release_t release;

    state.expected_message = canonical;
    state.expected_message_size = sizeof(canonical) - 1u;
    state.expected_key_id = "release-key-01";
    state.expected_signature = signature[0];
    state.calls = 0u;
    drn_fwra_sha256(canonical, sizeof(canonical) - 1u, expected);

    CHECK(drn_fwra_verify_signed_manifest(canonical, sizeof(canonical) - 1u,
        signature, sizeof(signature), "release-key-01", verify_fixture,
        &state, &result) == DRN_FWRA_MANIFEST_OK);
    CHECK(state.calls == 1u);
    CHECK(result.signature_verified == 1u);
    CHECK(memcmp(result.canonical_sha256, expected, sizeof(expected)) == 0);

    state.expected_signature ^= 0x01u;
    CHECK(drn_fwra_verify_signed_manifest(canonical, sizeof(canonical) - 1u,
        signature, sizeof(signature), "release-key-01", verify_fixture,
        &state, &result) == DRN_FWRA_MANIFEST_E_SIGNATURE);
    CHECK(result.signature_verified == 0u);

    CHECK(drn_fwra_verify_signed_manifest(canonical, sizeof(canonical) - 1u,
        signature, sizeof(signature), "", verify_fixture,
        &state, &result) == DRN_FWRA_MANIFEST_E_ARGUMENT);
    CHECK(drn_fwra_verify_signed_manifest(canonical, 0u,
        signature, sizeof(signature), "release-key-01", verify_fixture,
        &state, &result) == DRN_FWRA_MANIFEST_E_ARGUMENT);

    (void)memset(&release, 0, sizeof(release));
    release.canonical_manifest = canonical;
    release.canonical_manifest_size = sizeof(canonical) - 1u;
    release.manifest_signature = signature;
    release.manifest_signature_size = sizeof(signature);
    release.manifest_key_id = "release-key-01";
    state.expected_signature = signature[0];
    CHECK(drn_fwra_verify_release_manifest(&release, verify_fixture,
        &state, &result) == DRN_FWRA_MANIFEST_OK);

    if (failures != 0u) return 1;
    (void)printf("DRN-FWRA manifest: 5 test groups passed\n");
    return 0;
}
