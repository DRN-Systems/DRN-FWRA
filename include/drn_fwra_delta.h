#ifndef DRN_FWRA_DELTA_H
#define DRN_FWRA_DELTA_H

#include "drn_fwra.h"

#ifdef __cplusplus
extern "C" {
#endif

#define DRN_FWRA_DELTA_MAX_ENTRIES (DRN_FWRA_MAX_ARTIFACTS * 2u)

enum {
    DRN_FWRA_DELTA_F_ADDED                    = 1u << 0,
    DRN_FWRA_DELTA_F_REMOVED                  = 1u << 1,
    DRN_FWRA_DELTA_F_VERSION_CHANGED          = 1u << 2,
    DRN_FWRA_DELTA_F_SECURITY_COUNTER_CHANGED = 1u << 3,
    DRN_FWRA_DELTA_F_PAYLOAD_HASH_CHANGED     = 1u << 4,
    DRN_FWRA_DELTA_F_PAYLOAD_LAYOUT_CHANGED   = 1u << 5,
    DRN_FWRA_DELTA_F_TARGET_CHANGED           = 1u << 6,
    DRN_FWRA_DELTA_F_HARDWARE_RANGE_CHANGED   = 1u << 7,
    DRN_FWRA_DELTA_F_SLOT_CHANGED             = 1u << 8,
    DRN_FWRA_DELTA_F_FLAGS_CHANGED            = 1u << 9,
    DRN_FWRA_DELTA_F_DEPENDENCIES_CHANGED     = 1u << 10,
    DRN_FWRA_DELTA_F_VERSION_ROLLBACK         = 1u << 11,
    DRN_FWRA_DELTA_F_SECURITY_ROLLBACK        = 1u << 12,
    DRN_FWRA_DELTA_F_DUPLICATE_COMPONENT      = 1u << 13,
    DRN_FWRA_DELTA_F_INVALID_METADATA         = 1u << 14,
    DRN_FWRA_DELTA_F_NAME_CHANGED             = 1u << 15,
    DRN_FWRA_DELTA_F_CAPABILITIES_CHANGED     = 1u << 16,
    DRN_FWRA_DELTA_F_BOOT_ABI_CHANGED          = 1u << 17,
    DRN_FWRA_DELTA_F_FLASH_LAYOUT_CHANGED      = 1u << 18
};

typedef enum drn_fwra_delta_status {
    DRN_FWRA_DELTA_OK = 0,
    DRN_FWRA_DELTA_E_ARGUMENT = -1,
    DRN_FWRA_DELTA_E_CAPACITY = -2
} drn_fwra_delta_status_t;

typedef struct drn_fwra_delta_entry {
    const char *component_id;
    uint32_t differences;
    size_t previous_index;
    size_t candidate_index;
} drn_fwra_delta_entry_t;

typedef struct drn_fwra_delta_report {
    drn_fwra_delta_entry_t entries[DRN_FWRA_DELTA_MAX_ENTRIES];
    size_t entry_count;
    size_t added_components;
    size_t removed_components;
    size_t changed_components;
    size_t rollback_risks;
    uint8_t comparison_complete;
} drn_fwra_delta_report_t;

/* Compares release descriptors by unique component_id. This is metadata-only:
 * it compares expected payload hashes but does not read or hash container
 * bytes, verify signatures, or decide whether a delta is acceptable. Run the
 * normal release audit on both releases and apply policy to this report. */
drn_fwra_delta_status_t drn_fwra_compare_releases(
    const drn_fwra_release_t *previous,
    const drn_fwra_release_t *candidate,
    drn_fwra_delta_report_t *report);

#ifdef __cplusplus
}
#endif
#endif
