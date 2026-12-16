#ifndef DRN_FWRA_LAYOUT_H
#define DRN_FWRA_LAYOUT_H

#include "drn_fwra.h"

#ifdef __cplusplus
extern "C" {
#endif

#define DRN_FWRA_LAYOUT_MAX_PARTITIONS 64u
#define DRN_FWRA_LAYOUT_MAX_FINDINGS 256u

enum {
    DRN_FWRA_PARTITION_F_REQUIRED = 1u << 0,
    DRN_FWRA_PARTITION_F_RECOVERY = 1u << 1,
    DRN_FWRA_LAYOUT_F_REQUIRE_AB_PAIRS = 1u << 0,
    DRN_FWRA_LAYOUT_F_REQUIRE_COMPONENT_COVERAGE = 1u << 1,
    DRN_FWRA_LAYOUT_F_REJECT_GAPS = 1u << 2
};

typedef struct drn_fwra_partition {
    const char *partition_id;
    const char *component_id; /* Optional release-artifact mapping. */
    const char *slot_group;   /* Required for SLOT_A/SLOT_B entries. */
    uint64_t offset;
    uint64_t size;
    uint64_t alignment;       /* 0 disables check; otherwise an arbitrary positive alignment. */
    uint64_t erase_block_size;/* 0 disables erase alignment check. */
    uint32_t slot;             /* DRN_FWRA_NO_SLOT, SLOT_A or SLOT_B. */
    uint32_t flags;
} drn_fwra_partition_t;

typedef enum drn_fwra_layout_finding_code {
    DRN_FWRA_LAYOUT_F_INVALID_PARTITION = 1,
    DRN_FWRA_LAYOUT_F_DUPLICATE_ID,
    DRN_FWRA_LAYOUT_F_RANGE_OVERFLOW,
    DRN_FWRA_LAYOUT_F_OUT_OF_DEVICE,
    DRN_FWRA_LAYOUT_F_ALIGNMENT,
    DRN_FWRA_LAYOUT_F_ERASE_ALIGNMENT,
    DRN_FWRA_LAYOUT_F_OVERLAP,
    DRN_FWRA_LAYOUT_F_AB_PAIR_MISSING,
    DRN_FWRA_LAYOUT_F_AB_SIZE_MISMATCH,
    DRN_FWRA_LAYOUT_F_COMPONENT_MISSING,
    DRN_FWRA_LAYOUT_F_COMPONENT_AMBIGUOUS,
    DRN_FWRA_LAYOUT_F_PAYLOAD_TOO_LARGE,
    DRN_FWRA_LAYOUT_F_GAP
} drn_fwra_layout_finding_code_t;

typedef struct drn_fwra_layout_finding {
    drn_fwra_layout_finding_code_t code;
    drn_fwra_severity_t severity;
    size_t partition_index;
    size_t other_partition_index;
    const char *subject;
} drn_fwra_layout_finding_t;

typedef struct drn_fwra_layout {
    const char *layout_id;
    uint64_t device_size;
    const drn_fwra_partition_t *partitions;
    size_t partition_count;
    uint32_t flags;
} drn_fwra_layout_t;

typedef struct drn_fwra_layout_report {
    drn_fwra_layout_finding_t findings[DRN_FWRA_LAYOUT_MAX_FINDINGS];
    size_t finding_count;
    size_t error_count;
    size_t warning_count;
    size_t checked_partitions;
    size_t mapped_artifacts;
    uint8_t analysis_complete;
    uint8_t layout_valid;
} drn_fwra_layout_report_t;

/* Audits static partition geometry and optionally maps all release payloads to
 * unique partitions by component_id. Does not probe flash or execute writes.
 * Gaps are rejected only when REJECT_GAPS is enabled; gaps before the first
 * and after the last partition are not considered. */
drn_fwra_code_t drn_fwra_audit_flash_layout(
    const drn_fwra_layout_t *layout,
    const drn_fwra_release_t *release,
    drn_fwra_layout_report_t *report);

#ifdef __cplusplus
}
#endif
#endif
