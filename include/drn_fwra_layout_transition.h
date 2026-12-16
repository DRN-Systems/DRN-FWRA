#ifndef DRN_FWRA_LAYOUT_TRANSITION_H
#define DRN_FWRA_LAYOUT_TRANSITION_H

#include "drn_fwra_layout.h"

#ifdef __cplusplus
extern "C" {
#endif

#define DRN_FWRA_LAYOUT_TRANSITION_MAX_FINDINGS 256u

enum {
    DRN_FWRA_LAYOUT_TRANSITION_F_REQUIRE_STABLE_REQUIRED = 1u << 0,
    DRN_FWRA_LAYOUT_TRANSITION_F_REQUIRE_STABLE_AB = 1u << 1,
    DRN_FWRA_LAYOUT_TRANSITION_F_REJECT_LAYOUT_ID_CHANGE = 1u << 2
};

typedef enum drn_fwra_layout_transition_code {
    DRN_FWRA_LAYOUT_TRANSITION_F_PARTITION_ADDED = 1,
    DRN_FWRA_LAYOUT_TRANSITION_F_PARTITION_REMOVED,
    DRN_FWRA_LAYOUT_TRANSITION_F_PARTITION_MOVED,
    DRN_FWRA_LAYOUT_TRANSITION_F_PARTITION_SHRUNK,
    DRN_FWRA_LAYOUT_TRANSITION_F_PARTITION_GROWN,
    DRN_FWRA_LAYOUT_TRANSITION_F_GEOMETRY_CHANGED,
    DRN_FWRA_LAYOUT_TRANSITION_F_SLOT_CHANGED,
    DRN_FWRA_LAYOUT_TRANSITION_F_COMPONENT_MAPPING_CHANGED,
    DRN_FWRA_LAYOUT_TRANSITION_F_FLAGS_CHANGED,
    DRN_FWRA_LAYOUT_TRANSITION_F_LAYOUT_ID_CHANGED,
    DRN_FWRA_LAYOUT_TRANSITION_F_DEVICE_SIZE_CHANGED,
    DRN_FWRA_LAYOUT_TRANSITION_F_DUPLICATE_PARTITION_ID,
    DRN_FWRA_LAYOUT_TRANSITION_F_INVALID_LAYOUT,
    DRN_FWRA_LAYOUT_TRANSITION_F_REQUIRED_PARTITION_REMOVED,
    DRN_FWRA_LAYOUT_TRANSITION_F_REQUIRED_PARTITION_SHRUNK,
    DRN_FWRA_LAYOUT_TRANSITION_F_AB_GEOMETRY_CHANGED
} drn_fwra_layout_transition_code_t;

typedef struct drn_fwra_layout_transition_finding {
    drn_fwra_layout_transition_code_t code;
    size_t previous_index;
    size_t candidate_index;
    const char *partition_id;
} drn_fwra_layout_transition_finding_t;

typedef struct drn_fwra_layout_transition_report {
    drn_fwra_layout_transition_finding_t findings[DRN_FWRA_LAYOUT_TRANSITION_MAX_FINDINGS];
    size_t finding_count;
    size_t added_partitions;
    size_t removed_partitions;
    size_t moved_partitions;
    size_t shrunk_partitions;
    size_t grown_partitions;
    size_t data_at_risk_partitions;
    uint8_t comparison_complete;
    uint8_t previous_layout_valid;
    uint8_t candidate_layout_valid;
    uint8_t requires_data_migration;
    uint8_t possible_data_loss;
    uint8_t transition_safe;
} drn_fwra_layout_transition_report_t;

/* Metadata-only transition analysis. It does not inspect stored user data,
 * perform migration, probe flash, or prove that a recovery image can boot.
 * transition_safe is set only when the candidate geometry is valid and no
 * migration, possible data loss or selected policy violation is identified.
 * The API does not inspect stored user data or prove real-world power-fail
 * behavior; target validation remains required. */
drn_fwra_code_t drn_fwra_compare_layout_transition(
    const drn_fwra_layout_t *previous,
    const drn_fwra_layout_t *candidate,
    uint32_t policy_flags,
    drn_fwra_layout_transition_report_t *report);

#ifdef __cplusplus
}
#endif
#endif
