#ifndef DRN_FWRA_SIMULATE_H
#define DRN_FWRA_SIMULATE_H

#include "drn_fwra_compat.h"
#include "drn_fwra_delta.h"
#include "drn_fwra_sbom.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct drn_fwra_update_simulation {
    drn_fwra_delta_report_t delta;
    drn_fwra_compat_report_t compatibility;
    drn_fwra_release_plan_report_t candidate_plan;
    drn_fwra_sbom_report_t sbom;
    size_t affected_artifacts[DRN_FWRA_MAX_ARTIFACTS];
    size_t affected_count;
    uint8_t affected_order_valid;
    uint8_t sbom_checked;
    uint8_t simulation_complete;
    uint8_t can_apply;
} drn_fwra_update_simulation_t;

/* Performs metadata/policy simulation only. No payload is flashed and no
 * device state is changed. sbom may be NULL. profile must be non-NULL. */
drn_fwra_code_t drn_fwra_simulate_update(
    const drn_fwra_release_t *installed,
    const drn_fwra_release_t *candidate,
    const drn_fwra_update_target_t *target,
    const drn_fwra_policy_t *policy,
    const drn_fwra_release_profile_t *profile,
    const drn_fwra_sbom_t *sbom,
    uint32_t sbom_flags,
    drn_fwra_update_simulation_t *simulation);

#ifdef __cplusplus
}
#endif
#endif
