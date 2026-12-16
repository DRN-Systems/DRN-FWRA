#ifndef DRN_FWRA_MANIFEST_H
#define DRN_FWRA_MANIFEST_H

#include "drn_fwra.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum drn_fwra_manifest_status {
    DRN_FWRA_MANIFEST_OK = 0,
    DRN_FWRA_MANIFEST_E_ARGUMENT = -1,
    DRN_FWRA_MANIFEST_E_SIGNATURE = -2
} drn_fwra_manifest_status_t;

typedef struct drn_fwra_manifest_result {
    uint8_t canonical_sha256[DRN_FWRA_SHA256_SIZE];
    uint8_t signature_verified;
} drn_fwra_manifest_result_t;

/* Verifies the exact canonical byte sequence supplied by the caller and
 * returns its SHA-256 identity. This function does not canonicalize JSON/CBOR,
 * parse a manifest, or establish key trust: verify/key_id policy is owned by
 * the caller. The artifact parser must derive its descriptors from these same
 * signed bytes before the release can be treated as bound to this manifest. */
drn_fwra_manifest_status_t drn_fwra_verify_signed_manifest(
    const uint8_t *canonical_manifest,
    size_t canonical_manifest_size,
    const uint8_t *signature,
    size_t signature_size,
    const char *key_id,
    drn_fwra_signature_verify_fn verify,
    void *verify_context,
    drn_fwra_manifest_result_t *result);

/* Convenience wrapper for the manifest fields carried by drn_fwra_release_t. */
drn_fwra_manifest_status_t drn_fwra_verify_release_manifest(
    const drn_fwra_release_t *release,
    drn_fwra_signature_verify_fn verify,
    void *verify_context,
    drn_fwra_manifest_result_t *result);

#ifdef __cplusplus
}
#endif
#endif
