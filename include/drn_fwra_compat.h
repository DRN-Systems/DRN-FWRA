#ifndef DRN_FWRA_COMPAT_H
#define DRN_FWRA_COMPAT_H

#include "drn_fwra.h"

#ifdef __cplusplus
extern "C" {
#endif

enum {
    DRN_FWRA_UPDATE_F_REQUIRE_BOOTLOADER_ABI = 1u << 0,
    DRN_FWRA_UPDATE_F_REQUIRE_FLASH_LAYOUT = 1u << 1,
    DRN_FWRA_UPDATE_F_ALLOW_LAYOUT_TRANSITION = 1u << 2,
    DRN_FWRA_UPDATE_F_LAYOUT_CHANGE_REQUIRES_RECOVERY = 1u << 3,
    DRN_FWRA_UPDATE_F_REQUIRE_RECOVERY = 1u << 4,
    DRN_FWRA_UPDATE_F_REQUIRE_AB_PAIR = 1u << 5
};

typedef struct drn_fwra_update_target {
    const char *target_family;
    uint32_t hardware_revision;
    uint64_t minimum_security_counter;
    const drn_fwra_release_t *installed_release;
    const char *current_bootloader_abi_id;
    uint64_t current_bootloader_abi_version;
    const char *current_flash_layout_id;
    uint64_t current_flash_layout_version;
    uint32_t flags;
} drn_fwra_update_target_t;

typedef enum drn_fwra_compat_finding_code {
    DRN_FWRA_COMPAT_F_TARGET_MISMATCH = 1,
    DRN_FWRA_COMPAT_F_HARDWARE_MISMATCH,
    DRN_FWRA_COMPAT_F_SECURITY_FLOOR,
    DRN_FWRA_COMPAT_F_VERSION_ROLLBACK,
    DRN_FWRA_COMPAT_F_SECURITY_ROLLBACK,
    DRN_FWRA_COMPAT_F_BOOT_ABI_MISSING,
    DRN_FWRA_COMPAT_F_BOOT_ABI_MISMATCH,
    DRN_FWRA_COMPAT_F_BOOT_ABI_AMBIGUOUS,
    DRN_FWRA_COMPAT_F_FLASH_LAYOUT_MISSING,
    DRN_FWRA_COMPAT_F_FLASH_LAYOUT_MISMATCH,
    DRN_FWRA_COMPAT_F_FLASH_LAYOUT_INCONSISTENT,
    DRN_FWRA_COMPAT_F_RECOVERY_MISSING,
    DRN_FWRA_COMPAT_F_AB_PAIR_MISSING,
    DRN_FWRA_COMPAT_F_DUPLICATE_COMPONENT,
    DRN_FWRA_COMPAT_F_INVALID_METADATA,
    DRN_FWRA_COMPAT_F_RESOURCE_LIMIT
} drn_fwra_compat_finding_code_t;

typedef struct drn_fwra_compat_finding {
    drn_fwra_compat_finding_code_t code;
    drn_fwra_severity_t severity;
    size_t candidate_artifact_index;
    const char *subject;
} drn_fwra_compat_finding_t;

typedef struct drn_fwra_compat_report {
    drn_fwra_compat_finding_t findings[DRN_FWRA_MAX_FINDINGS];
    size_t finding_count;
    size_t error_count;
    size_t checked_artifacts;
    uint8_t compatibility_complete;
    uint8_t compatible;
    uint8_t layout_transition;
} drn_fwra_compat_report_t;

/* Evaluates static compatibility against a caller-supplied target snapshot.
 * It does not probe hardware, execute an update, or guarantee boot success. */
drn_fwra_code_t drn_fwra_check_update_compatibility(
    const drn_fwra_release_t *candidate,
    const drn_fwra_update_target_t *target,
    drn_fwra_compat_report_t *report);

#ifdef __cplusplus
}
#endif
#endif
