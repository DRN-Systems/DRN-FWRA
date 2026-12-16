#ifndef DRN_FWRA_FIT_VERIFY_H
#define DRN_FWRA_FIT_VERIFY_H

#include "drn_fwra_formats.h"

#ifdef __cplusplus
extern "C" {
#endif

#define DRN_FWRA_FIT_SIGNED_MESSAGE_MAX 262144u

typedef int (*drn_fwra_fit_signature_verify_fn)(
    void *context,
    const char *algorithm,
    const char *padding,
    const char *key_name_hint,
    const uint8_t *signature,
    size_t signature_size,
    const uint8_t *signed_message,
    size_t signed_message_size);

typedef struct drn_fwra_fit_verify_result {
    char configuration[DRN_FWRA_FDT_MAX_NAME];
    char algorithm[32];
    char key_name_hint[DRN_FWRA_FDT_MAX_NAME];
    size_t signed_message_size;
    uint8_t signature_present;
    uint8_t image_hashes_valid;
    uint8_t signature_verified;
    uint8_t reserved;
} drn_fwra_fit_verify_result_t;

/* Reconstructs a bounded candidate signed-message byte stream for the
 * implemented U-Boot FIT signed-configuration subset (root/config/referenced
 * images and selected hash/cipher/verity subnodes; "data" properties excluded;
 * hashed string-table range appended). Cross-check against the exact U-Boot
 * release and mkimage fixtures used by the product before production use.
 * The caller supplies scratch storage to avoid heap allocation. */
drn_fwra_parse_status_t drn_fwra_fit_build_signed_message(
    const uint8_t *fit, size_t fit_size, const char *configuration,
    uint8_t *message, size_t message_capacity, size_t *message_size,
    drn_fwra_fit_verify_result_t *result);
/* Provider-enabled variant supports SHA-256/SHA-384/SHA-512 image hashes. */
drn_fwra_parse_status_t drn_fwra_fit_build_signed_message_ex(
    const uint8_t *fit, size_t fit_size, const char *configuration,
    drn_fwra_fit_hash_fn hash, void *hash_context,
    uint8_t *message, size_t message_capacity, size_t *message_size,
    drn_fwra_fit_verify_result_t *result);

/* Verifies the selected configuration using a caller-provided cryptographic
 * provider and trusted-key policy. The key-name-hint is only a hint, not trust.
 * The verifier must resolve it against an out-of-band trusted key store. */
drn_fwra_parse_status_t drn_fwra_fit_verify_configuration(
    const uint8_t *fit, size_t fit_size, const char *configuration,
    drn_fwra_fit_signature_verify_fn verify, void *verify_context,
    uint8_t *message_scratch, size_t message_capacity,
    drn_fwra_fit_verify_result_t *result);
drn_fwra_parse_status_t drn_fwra_fit_verify_configuration_ex(
    const uint8_t *fit, size_t fit_size, const char *configuration,
    drn_fwra_fit_signature_verify_fn verify, void *verify_context,
    drn_fwra_fit_hash_fn hash, void *hash_context,
    uint8_t *message_scratch, size_t message_capacity,
    drn_fwra_fit_verify_result_t *result);

#ifdef __cplusplus
}
#endif
#endif
