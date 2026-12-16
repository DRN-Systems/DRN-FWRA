#ifndef DRN_FWRA_UEFI_H
#define DRN_FWRA_UEFI_H

#include <stddef.h>
#include <stdint.h>
#include "drn_fwra_formats.h"

#ifdef __cplusplus
extern "C" {
#endif

#define DRN_FWRA_UEFI_MAX_ITEMS 32u
#define DRN_FWRA_UEFI_CAPSULE_HEADER_SIZE 28u
#define DRN_FWRA_UEFI_FMP_GUID_SIZE 16u

enum {
    DRN_FWRA_UEFI_AUDIT_UNKNOWN_CAPSULE_FLAGS = 1u << 0,
    DRN_FWRA_UEFI_AUDIT_RESERVED_NONZERO      = 1u << 1,
    DRN_FWRA_UEFI_AUDIT_EMPTY_ITEM            = 1u << 2,
    DRN_FWRA_UEFI_AUDIT_TRAILING_BYTES         = 1u << 3,
    DRN_FWRA_UEFI_AUDIT_VERSION_UNSUPPORTED   = 1u << 4
};

typedef enum drn_fwra_uefi_item_kind {
    DRN_FWRA_UEFI_ITEM_DRIVER = 1,
    DRN_FWRA_UEFI_ITEM_PAYLOAD = 2
} drn_fwra_uefi_item_kind_t;

typedef struct drn_fwra_uefi_item {
    drn_fwra_uefi_item_kind_t kind;
    size_t offset;
    size_t extent;
    size_t image_offset;
    size_t image_size;
    size_t vendor_code_offset;
    size_t vendor_code_size;
    uint32_t image_header_version;
    uint8_t image_index;
    uint8_t update_image_type_id[16];
    uint64_t hardware_instance;
    uint64_t image_capsule_support;
} drn_fwra_uefi_item_t;

typedef struct drn_fwra_uefi_capsule {
    uint8_t capsule_guid[16];
    uint32_t header_size;
    uint32_t flags;
    uint32_t capsule_image_size;
    uint32_t fmp_version;
    uint16_t embedded_driver_count;
    uint16_t payload_item_count;
    uint32_t audit_flags;
    uint32_t item_count;
    drn_fwra_uefi_item_t items[DRN_FWRA_UEFI_MAX_ITEMS];
} drn_fwra_uefi_capsule_t;

/* Parses generic EFI_CAPSULE_HEADER and the UEFI FMP capsule body.
 * Payload offsets and extents are validated, but FMP image authentication
 * data is not cryptographically verified by this parser. */
drn_fwra_parse_status_t drn_fwra_uefi_capsule_parse(
    const uint8_t *capsule, size_t capsule_size,
    drn_fwra_uefi_capsule_t *result);

#ifdef __cplusplus
}
#endif
#endif
