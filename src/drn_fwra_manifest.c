#include "drn_fwra_manifest.h"

static int text_present(const char *text)
{
    return text != (const char *)0 && text[0] != '\0';
}

static void clear_result(drn_fwra_manifest_result_t *result)
{
    uint8_t *bytes = (uint8_t *)result;
    size_t remaining = sizeof(*result);
    while (remaining != 0u) {
        *bytes++ = 0u;
        --remaining;
    }
}

drn_fwra_manifest_status_t drn_fwra_verify_signed_manifest(
    const uint8_t *canonical_manifest,
    size_t canonical_manifest_size,
    const uint8_t *signature,
    size_t signature_size,
    const char *key_id,
    drn_fwra_signature_verify_fn verify,
    void *verify_context,
    drn_fwra_manifest_result_t *result)
{
    if (result != (drn_fwra_manifest_result_t *)0)
        clear_result(result);
    if (canonical_manifest == (const uint8_t *)0 || canonical_manifest_size == 0u ||
        signature == (const uint8_t *)0 || signature_size == 0u ||
        !text_present(key_id) || verify == (drn_fwra_signature_verify_fn)0 ||
        result == (drn_fwra_manifest_result_t *)0)
        return DRN_FWRA_MANIFEST_E_ARGUMENT;

    if (!verify(verify_context, canonical_manifest, canonical_manifest_size,
                signature, signature_size, key_id))
        return DRN_FWRA_MANIFEST_E_SIGNATURE;

    drn_fwra_sha256(canonical_manifest, canonical_manifest_size,
                    result->canonical_sha256);
    result->signature_verified = 1u;
    return DRN_FWRA_MANIFEST_OK;
}

drn_fwra_manifest_status_t drn_fwra_verify_release_manifest(
    const drn_fwra_release_t *release,
    drn_fwra_signature_verify_fn verify,
    void *verify_context,
    drn_fwra_manifest_result_t *result)
{
    if (release == (const drn_fwra_release_t *)0)
        return DRN_FWRA_MANIFEST_E_ARGUMENT;
    return drn_fwra_verify_signed_manifest(
        release->canonical_manifest, release->canonical_manifest_size,
        release->manifest_signature, release->manifest_signature_size,
        release->manifest_key_id, verify, verify_context, result);
}
