#include "drn_fwra_simulate.h"

static int text_equal(const char *a, const char *b)
{
    size_t i = 0u;
    if (a == b) return 1;
    if (a == (const char *)0 || b == (const char *)0) return 0;
    while (a[i] != '\0' && b[i] != '\0' && a[i] == b[i]) ++i;
    return a[i] == '\0' && b[i] == '\0';
}

static int text_present(const char *s)
{
    return s != (const char *)0 && s[0] != '\0';
}

static size_t find_component_index(const drn_fwra_release_t *release,
                                   const char *component_id, size_t *matches)
{
    size_t i, count = 0u, found = 0u;
    for (i = 0u; i < release->artifact_count; ++i) {
        if (text_equal(release->artifacts[i].component_id, component_id)) {
            ++count;
            found = i;
        }
    }
    if (matches != (size_t *)0) *matches = count;
    return found;
}

static size_t capability_provider_index(
    const drn_fwra_release_t *candidate, size_t consumer_index,
    const drn_fwra_capability_requirement_t *requirement, size_t *matches)
{
    size_t i, j, count = 0u, found = 0u;
    for (i = 0u; i < candidate->artifact_count; ++i) {
        const drn_fwra_artifact_t *artifact = &candidate->artifacts[i];
        if (i == consumer_index ||
            (text_present(requirement->provider_component_id) &&
             !text_equal(requirement->provider_component_id, artifact->component_id)) ||
            artifact->capabilities_provided_count > DRN_FWRA_MAX_CAPABILITIES_PER_ARTIFACT ||
            (artifact->capabilities_provided_count != 0u &&
             artifact->capabilities_provided == (const drn_fwra_capability_provide_t *)0))
            continue;
        for (j = 0u; j < artifact->capabilities_provided_count; ++j) {
            const drn_fwra_capability_provide_t *provided = &artifact->capabilities_provided[j];
            if (text_equal(provided->name, requirement->name) &&
                provided->version >= requirement->min_version &&
                (requirement->max_version == 0u ||
                 provided->version <= requirement->max_version)) {
                ++count;
                found = i;
                break;
            }
        }
    }
    if (matches != (size_t *)0) *matches = count;
    return found;
}

static int mark_affected_dependents(const drn_fwra_release_t *candidate,
                                    uint8_t *affected)
{
    size_t pass, i, j;
    int changed_any = 0;
    for (pass = 0u; pass < candidate->artifact_count; ++pass) {
        int changed = 0;
        for (i = 0u; i < candidate->artifact_count; ++i) {
            const drn_fwra_artifact_t *artifact = &candidate->artifacts[i];
            if (affected[i]) continue;
            if (artifact->dependency_count > DRN_FWRA_MAX_DEPENDENCIES_PER_ARTIFACT ||
                (artifact->dependency_count != 0u && artifact->dependencies == (const drn_fwra_dependency_t *)0) ||
                artifact->capabilities_required_count > DRN_FWRA_MAX_CAPABILITIES_PER_ARTIFACT ||
                (artifact->capabilities_required_count != 0u &&
                 artifact->capabilities_required == (const drn_fwra_capability_requirement_t *)0))
                continue;
            for (j = 0u; j < artifact->dependency_count; ++j) {
                size_t matches = 0u;
                size_t provider = find_component_index(candidate,
                    artifact->dependencies[j].component_id, &matches);
                if (text_present(artifact->dependencies[j].component_id) &&
                    matches == 1u && affected[provider]) {
                    affected[i] = 1u;
                    changed = 1;
                    break;
                }
            }
            if (!affected[i] && text_present(artifact->required_bootloader_abi_id)) {
                size_t provider_count = 0u;
                size_t provider_index = 0u;
                size_t provider;
                for (provider = 0u; provider < candidate->artifact_count; ++provider) {
                    const drn_fwra_artifact_t *provided = &candidate->artifacts[provider];
                    if (provider != i &&
                        text_equal(provided->bootloader_abi_id,
                                   artifact->required_bootloader_abi_id) &&
                        provided->bootloader_abi_version >= artifact->required_bootloader_abi_min &&
                        (artifact->required_bootloader_abi_max == 0u ||
                         provided->bootloader_abi_version <= artifact->required_bootloader_abi_max)) {
                        ++provider_count;
                        provider_index = provider;
                    }
                }
                if (provider_count == 1u && affected[provider_index]) {
                    affected[i] = 1u;
                    changed = 1;
                }
            }
            if (!affected[i]) {
                for (j = 0u; j < artifact->capabilities_required_count; ++j) {
                    size_t matches = 0u;
                    size_t provider = capability_provider_index(candidate, i,
                        &artifact->capabilities_required[j], &matches);
                    if (text_present(artifact->capabilities_required[j].name) &&
                        matches == 1u && affected[provider]) {
                        affected[i] = 1u;
                        changed = 1;
                        break;
                    }
                }
            }
        }
        if (!changed) break;
        changed_any = 1;
    }
    return changed_any;
}

drn_fwra_code_t drn_fwra_simulate_update(
    const drn_fwra_release_t *installed,
    const drn_fwra_release_t *candidate,
    const drn_fwra_update_target_t *target,
    const drn_fwra_policy_t *policy,
    const drn_fwra_release_profile_t *profile,
    const drn_fwra_sbom_t *sbom,
    uint32_t sbom_flags,
    drn_fwra_update_simulation_t *simulation)
{
    drn_fwra_update_target_t effective_target;
    uint8_t affected[DRN_FWRA_MAX_ARTIFACTS];
    size_t i;
    drn_fwra_code_t rc;
    drn_fwra_delta_status_t delta_rc;
    uint8_t *clear;
    size_t remaining;

    if (simulation == (drn_fwra_update_simulation_t *)0)
        return DRN_FWRA_E_INVALID_ARGUMENT;
    clear = (uint8_t *)simulation;
    remaining = sizeof(*simulation);
    while (remaining != 0u) { *clear++ = 0u; --remaining; }
    if (installed == (const drn_fwra_release_t *)0 ||
        candidate == (const drn_fwra_release_t *)0 ||
        target == (const drn_fwra_update_target_t *)0 ||
        policy == (const drn_fwra_policy_t *)0 ||
        profile == (const drn_fwra_release_profile_t *)0 ||
        installed->artifact_count > DRN_FWRA_MAX_ARTIFACTS ||
        candidate->artifact_count > DRN_FWRA_MAX_ARTIFACTS ||
        (installed->artifact_count != 0u && installed->artifacts == (const drn_fwra_artifact_t *)0) ||
        (candidate->artifact_count != 0u && candidate->artifacts == (const drn_fwra_artifact_t *)0))
        return DRN_FWRA_E_INVALID_ARGUMENT;

    delta_rc = drn_fwra_compare_releases(installed, candidate, &simulation->delta);
    if (delta_rc != DRN_FWRA_DELTA_OK) return DRN_FWRA_E_INVALID_ARGUMENT;
    effective_target = *target;
    effective_target.installed_release = installed;
    rc = drn_fwra_check_update_compatibility(candidate, &effective_target,
                                              &simulation->compatibility);
    if (rc != DRN_FWRA_OK) return rc;
    rc = drn_fwra_audit_release_profile(candidate, policy, profile,
                                         &simulation->candidate_plan);
    if (rc != DRN_FWRA_OK) return rc;

    if (sbom != (const drn_fwra_sbom_t *)0) {
        rc = drn_fwra_correlate_sbom(candidate, sbom, sbom_flags, &simulation->sbom);
        if (rc != DRN_FWRA_OK) return rc;
        simulation->sbom_checked = 1u;
    }

    for (i = 0u; i < DRN_FWRA_MAX_ARTIFACTS; ++i) affected[i] = 0u;
    for (i = 0u; i < simulation->delta.entry_count; ++i) {
        const drn_fwra_delta_entry_t *entry = &simulation->delta.entries[i];
        if (entry->candidate_index < candidate->artifact_count &&
            entry->differences != 0u)
            affected[entry->candidate_index] = 1u;
        if ((entry->differences & DRN_FWRA_DELTA_F_REMOVED) != 0u) {
            size_t consumer;
            for (consumer = 0u; consumer < candidate->artifact_count; ++consumer) {
                const drn_fwra_artifact_t *artifact = &candidate->artifacts[consumer];
                size_t dep;
                if (artifact->dependency_count > DRN_FWRA_MAX_DEPENDENCIES_PER_ARTIFACT ||
                    (artifact->dependency_count != 0u && artifact->dependencies == NULL))
                    continue;
                for (dep = 0u; dep < artifact->dependency_count; ++dep) {
                    if (text_present(artifact->dependencies[dep].component_id) &&
                        text_equal(artifact->dependencies[dep].component_id, entry->component_id)) {
                        affected[consumer] = 1u;
                        break;
                    }
                }
            }
        }
    }
    (void)mark_affected_dependents(candidate, affected);

    simulation->affected_order_valid = simulation->candidate_plan.dependency_graph_complete;
    if (simulation->affected_order_valid) {
        for (i = 0u; i < simulation->candidate_plan.install_order_count; ++i) {
            size_t index = simulation->candidate_plan.install_order[i];
            if (index < candidate->artifact_count && affected[index])
                simulation->affected_artifacts[simulation->affected_count++] = index;
        }
    } else {
        for (i = 0u; i < candidate->artifact_count; ++i)
            if (affected[i])
                simulation->affected_artifacts[simulation->affected_count++] = i;
    }

    simulation->simulation_complete = (uint8_t)(
        simulation->delta.comparison_complete != 0u &&
        simulation->compatibility.compatibility_complete != 0u &&
        simulation->candidate_plan.dependency_graph_complete != 0u &&
        (simulation->sbom_checked == 0u || simulation->sbom.correlation_complete != 0u));
    simulation->can_apply = (uint8_t)(
        simulation->simulation_complete != 0u &&
        simulation->delta.rollback_risks == 0u &&
        simulation->compatibility.compatible != 0u &&
        simulation->candidate_plan.audit.error_count == 0u &&
        (simulation->sbom_checked == 0u || simulation->sbom.consistent != 0u));
    return DRN_FWRA_OK;
}
