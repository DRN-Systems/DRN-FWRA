#ifndef DRN_FWRA_FORMATS_H
#define DRN_FWRA_FORMATS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DRN_FWRA_MCUBOOT_MAGIC       0x96f3b83du
#define DRN_FWRA_MCUBOOT_HEADER_MIN  32u
#define DRN_FWRA_MCUBOOT_TLV_INFO    0x6907u
#define DRN_FWRA_MCUBOOT_TLV_PROT    0x6908u
#define DRN_FWRA_FDT_MAGIC           0xd00dfeedu
#define DRN_FWRA_FIT_MAX_IMAGES      32u
#define DRN_FWRA_FIT_MAX_CONFIGS     16u
#define DRN_FWRA_FIT_MAX_HASHES      8u
#define DRN_FWRA_FIT_MAX_REFS        8u
#define DRN_FWRA_FDT_MAX_DEPTH       32u
#define DRN_FWRA_FDT_MAX_NAME        96u
#define DRN_FWRA_FDT_MAX_PATH        512u

typedef enum drn_fwra_parse_status {
    DRN_FWRA_PARSE_OK = 0,
    DRN_FWRA_PARSE_E_ARGUMENT = -1,
    DRN_FWRA_PARSE_E_TRUNCATED = -2,
    DRN_FWRA_PARSE_E_MAGIC = -3,
    DRN_FWRA_PARSE_E_RANGE = -4,
    DRN_FWRA_PARSE_E_FORMAT = -5,
    DRN_FWRA_PARSE_E_RESOURCE = -6,
    DRN_FWRA_PARSE_E_CALLBACK = -7
} drn_fwra_parse_status_t;

enum {
    DRN_FWRA_MCUBOOT_AUDIT_HASH_MISSING       = 1u << 0,
    DRN_FWRA_MCUBOOT_AUDIT_HASH_MISMATCH      = 1u << 1,
    DRN_FWRA_MCUBOOT_AUDIT_KEYHASH_MISSING    = 1u << 2,
    DRN_FWRA_MCUBOOT_AUDIT_UNKNOWN_TLV        = 1u << 3,
    DRN_FWRA_MCUBOOT_AUDIT_DUPLICATE_CRITICAL = 1u << 4,
    DRN_FWRA_MCUBOOT_AUDIT_COUNTER_DUPLICATE  = 1u << 5,
    DRN_FWRA_MCUBOOT_AUDIT_COUNTER_MISSING    = 1u << 6,
    DRN_FWRA_MCUBOOT_AUDIT_COUNTER_UNPROTECTED = 1u << 7,
    DRN_FWRA_MCUBOOT_AUDIT_COUNTER_MALFORMED  = 1u << 8
};

typedef struct drn_fwra_mcuboot_image {
    uint32_t load_address;
    uint32_t image_flags;
    uint32_t image_size;
    uint16_t header_size;
    uint16_t protected_tlv_size;
    uint8_t version_major;
    uint8_t version_minor;
    uint16_t version_revision;
    uint32_t version_build;
    uint64_t security_counter;
    size_t payload_offset;
    size_t payload_size;
    size_t protected_tlv_offset;
    size_t unprotected_tlv_offset;
    size_t total_image_extent;
    uint32_t protected_tlv_count;
    uint32_t unprotected_tlv_count;
    uint32_t signature_tlv_count;
    uint32_t audit_flags;
    uint8_t has_sha256;
    uint8_t sha256_matches;
    uint8_t has_keyhash;
    uint8_t has_signature;
    uint8_t has_security_counter;
    uint8_t security_counter_protected;
    uint8_t has_protected_tlvs;
    uint8_t reserved;
} drn_fwra_mcuboot_image_t;

/* Parses and performs static integrity checks. It does NOT verify a public-key
 * signature, MCUboot boot policy, slot policy, or on-device enforcement. */
drn_fwra_parse_status_t drn_fwra_mcuboot_parse(
    const uint8_t *image, size_t image_size,
    drn_fwra_mcuboot_image_t *result);

typedef enum drn_fwra_fdt_event_kind {
    DRN_FWRA_FDT_NODE_BEGIN = 1,
    DRN_FWRA_FDT_NODE_END = 2,
    DRN_FWRA_FDT_PROPERTY = 3
} drn_fwra_fdt_event_kind_t;

typedef struct drn_fwra_fdt_event {
    drn_fwra_fdt_event_kind_t kind;
    const char *path;
    const char *name;
    const uint8_t *value;
    size_t value_size;
} drn_fwra_fdt_event_t;

typedef int (*drn_fwra_fdt_visitor_fn)(void *context,
                                      const drn_fwra_fdt_event_t *event);

typedef struct drn_fwra_fdt_summary {
    uint32_t total_size;
    uint32_t version;
    uint32_t last_compatible_version;
    uint32_t node_count;
    uint32_t property_count;
    uint32_t structure_size;
    uint32_t strings_size;
} drn_fwra_fdt_summary_t;

/* Strict, bounded FDT v17+ structural parser. Visitor strings are valid only
 * for the duration of the callback. No allocation is performed. */
drn_fwra_parse_status_t drn_fwra_fdt_walk(
    const uint8_t *blob, size_t blob_size,
    drn_fwra_fdt_visitor_fn visitor, void *visitor_context,
    drn_fwra_fdt_summary_t *summary);

enum {
    DRN_FWRA_FIT_AUDIT_DEFAULT_MISSING       = 1u << 0,
    DRN_FWRA_FIT_AUDIT_CONFIG_MISSING        = 1u << 1,
    DRN_FWRA_FIT_AUDIT_CONFIG_REF_MISSING    = 1u << 2,
    DRN_FWRA_FIT_AUDIT_IMAGE_NO_HASH         = 1u << 3,
    DRN_FWRA_FIT_AUDIT_HASH_MISMATCH         = 1u << 4,
    DRN_FWRA_FIT_AUDIT_EXTERNAL_DATA         = 1u << 5,
    DRN_FWRA_FIT_AUDIT_UNSUPPORTED_HASH      = 1u << 6,
    DRN_FWRA_FIT_AUDIT_SIGNATURE_PRESENT     = 1u << 7,
    DRN_FWRA_FIT_AUDIT_SIGNATURE_UNVERIFIED  = 1u << 8,
    DRN_FWRA_FIT_AUDIT_DUPLICATE_PROPERTY    = 1u << 9,
    DRN_FWRA_FIT_AUDIT_RESOURCE_LIMIT        = 1u << 10
};

typedef struct drn_fwra_fit_image_info {
    char name[DRN_FWRA_FDT_MAX_NAME];
    uint32_t data_size;
    uint32_t external_data_offset;
    uint32_t hash_count;
    uint32_t verified_sha256_count;
    uint32_t verified_hash_count; /* all supported, verified hash algorithms */
    uint8_t has_embedded_data;
    uint8_t has_external_data;
    uint8_t has_type;
    uint8_t has_arch;
    uint8_t has_os;
    uint8_t has_compression;
    uint8_t reserved[2];
} drn_fwra_fit_image_info_t;

typedef struct drn_fwra_fit_config_info {
    char name[DRN_FWRA_FDT_MAX_NAME];
    char refs[DRN_FWRA_FIT_MAX_REFS][DRN_FWRA_FDT_MAX_NAME];
    char signature_algo[32];
    char key_name_hint[DRN_FWRA_FDT_MAX_NAME];
    char signature_padding[16];
    uint32_t ref_count;
    uint32_t hashed_strings_start;
    uint32_t hashed_strings_size;
    const uint8_t *signature_value;
    size_t signature_value_size;
    uint8_t has_signature;
    uint8_t has_signature_value;
    uint8_t has_hashed_nodes;
    uint8_t has_hashed_strings;
    uint8_t has_signature_algo;
    uint8_t has_key_name_hint;
    uint8_t has_padding;
    uint8_t reserved;
} drn_fwra_fit_config_info_t;

typedef struct drn_fwra_fit_result {
    drn_fwra_fdt_summary_t fdt;
    drn_fwra_fit_image_info_t images[DRN_FWRA_FIT_MAX_IMAGES];
    drn_fwra_fit_config_info_t configs[DRN_FWRA_FIT_MAX_CONFIGS];
    uint32_t image_count;
    uint32_t config_count;
    uint32_t audit_flags;
    char default_config[DRN_FWRA_FDT_MAX_NAME];
} drn_fwra_fit_result_t;

/* Optional FIT image hash provider. The core accepts sha256, sha384 and
 * sha512. Providers must return the exact digest size for the requested
 * algorithm. A NULL provider enables the built-in SHA-256 implementation only. */
typedef int (*drn_fwra_fit_hash_fn)(
    void *context, const char *algorithm,
    const uint8_t *data, size_t data_size,
    uint8_t *digest, size_t digest_capacity, size_t *digest_size);

/* Audits FIT structure, configuration references and embedded or external
 * image hashes. The legacy entry point uses built-in SHA-256 only. */
drn_fwra_parse_status_t drn_fwra_fit_audit(
    const uint8_t *fit, size_t fit_size,
    drn_fwra_fit_result_t *result);
drn_fwra_parse_status_t drn_fwra_fit_audit_ex(
    const uint8_t *fit, size_t fit_size,
    drn_fwra_fit_hash_fn hash, void *hash_context,
    drn_fwra_fit_result_t *result);

#ifdef __cplusplus
}
#endif
#endif
