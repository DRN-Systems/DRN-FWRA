#include "drn_fwra_compat.h"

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

static void clear_report(drn_fwra_compat_report_t *report)
{
    uint8_t *bytes = (uint8_t *)report;
    size_t count = sizeof(*report);
    while (count != 0u) { *bytes++ = 0u; --count; }
}

static int add_finding(drn_fwra_compat_report_t *report,
                       drn_fwra_compat_finding_code_t code,
                       size_t artifact_index, const char *subject)
{
    drn_fwra_compat_finding_t *finding;
    if (report->finding_count >= DRN_FWRA_MAX_FINDINGS) return 0;
    finding = &report->findings[report->finding_count++];
    finding->code = code;
    finding->severity = DRN_FWRA_SEV_ERROR;
    finding->candidate_artifact_index = artifact_index;
    finding->subject = subject;
    ++report->error_count;
    return 1;
}

static size_t count_component(const drn_fwra_release_t *release,
                              const char *component_id, size_t *index)
{
    size_t i, count = 0u, found = 0u;
    if (release == (const drn_fwra_release_t *)0 ||
        release->artifacts == (const drn_fwra_artifact_t *)0) return 0u;
    for (i = 0u; i < release->artifact_count; ++i) {
        if (text_equal(release->artifacts[i].component_id, component_id)) {
            ++count;
            found = i;
        }
    }
    if (index != (size_t *)0) *index = found;
    return count;
}

static int abi_version_matches(const char *have_id, uint64_t have_version,
                               const char *need_id, uint64_t minimum,
                               uint64_t maximum)
{
    if (!text_present(have_id) || !text_equal(have_id, need_id)) return 0;
    if (have_version < minimum) return 0;
    if (maximum != 0u && have_version > maximum) return 0;
    return 1;
}

static size_t candidate_abi_providers(const drn_fwra_release_t *candidate,
                                      size_t requester_index, const char *abi_id,
                                      uint64_t minimum, uint64_t maximum,
                                      size_t *provider_index)
{
    size_t i, matches = 0u, found = 0u;
    for (i = 0u; i < candidate->artifact_count; ++i) {
        const drn_fwra_artifact_t *artifact = &candidate->artifacts[i];
        if (i != requester_index && abi_version_matches(artifact->bootloader_abi_id,
                artifact->bootloader_abi_version, abi_id, minimum, maximum)) {
            ++matches;
            found = i;
        }
    }
    if (provider_index != (size_t *)0) *provider_index = found;
    return matches;
}

static int has_recovery(const drn_fwra_release_t *release)
{
    size_t i;
    for (i = 0u; i < release->artifact_count; ++i)
        if ((release->artifacts[i].flags & DRN_FWRA_ARTIFACT_F_RECOVERY) != 0u)
            return 1;
    return 0;
}

static int has_ab_pair(const drn_fwra_release_t *release, size_t artifact_index)
{
    const drn_fwra_artifact_t *artifact = &release->artifacts[artifact_index];
    size_t i, a = 0u, b = 0u;
    if ((artifact->flags & (DRN_FWRA_ARTIFACT_F_RECOVERY | DRN_FWRA_ARTIFACT_F_OPTIONAL)) != 0u)
        return 1;
    if (!text_present(artifact->slot_group)) return 0;
    for (i = 0u; i < release->artifact_count; ++i) {
        const drn_fwra_artifact_t *other = &release->artifacts[i];
        if (text_equal(other->component_id, artifact->component_id) &&
            text_equal(other->slot_group, artifact->slot_group)) {
            if (other->slot == DRN_FWRA_SLOT_A) ++a;
            if (other->slot == DRN_FWRA_SLOT_B) ++b;
        }
    }
    return a == 1u && b == 1u;
}

drn_fwra_code_t drn_fwra_check_update_compatibility(
    const drn_fwra_release_t *candidate,
    const drn_fwra_update_target_t *target,
    drn_fwra_compat_report_t *report)
{
    size_t i;
    const uint32_t allowed_flags = DRN_FWRA_UPDATE_F_REQUIRE_BOOTLOADER_ABI |
        DRN_FWRA_UPDATE_F_REQUIRE_FLASH_LAYOUT |
        DRN_FWRA_UPDATE_F_ALLOW_LAYOUT_TRANSITION |
        DRN_FWRA_UPDATE_F_LAYOUT_CHANGE_REQUIRES_RECOVERY |
        DRN_FWRA_UPDATE_F_REQUIRE_RECOVERY |
        DRN_FWRA_UPDATE_F_REQUIRE_AB_PAIR;
    const char *package_layout_id = (const char *)0;
    uint64_t package_layout_version = 0u;
    int package_layout_seen = 0;

    if (report == (drn_fwra_compat_report_t *)0) return DRN_FWRA_E_INVALID_ARGUMENT;
    clear_report(report);
    if (candidate == (const drn_fwra_release_t *)0 ||
        target == (const drn_fwra_update_target_t *)0 ||
        candidate->artifact_count > DRN_FWRA_MAX_ARTIFACTS ||
        (candidate->artifact_count != 0u && candidate->artifacts == (const drn_fwra_artifact_t *)0) ||
        (target->installed_release != (const drn_fwra_release_t *)0 &&
         (target->installed_release->artifact_count > DRN_FWRA_MAX_ARTIFACTS ||
          (target->installed_release->artifact_count != 0u &&
           target->installed_release->artifacts == (const drn_fwra_artifact_t *)0))) ||
        (target->flags & ~allowed_flags) != 0u ||
        ((target->flags & DRN_FWRA_UPDATE_F_LAYOUT_CHANGE_REQUIRES_RECOVERY) != 0u &&
         (target->flags & DRN_FWRA_UPDATE_F_ALLOW_LAYOUT_TRANSITION) == 0u))
        return DRN_FWRA_E_INVALID_ARGUMENT;

    report->compatibility_complete = 1u;
    if (candidate->artifact_count == 0u) {
        report->compatibility_complete = 0u;
        if (!add_finding(report, DRN_FWRA_COMPAT_F_INVALID_METADATA, 0u, "empty-candidate"))
            return DRN_FWRA_E_TOO_MANY_FINDINGS;
    }
    if (target->installed_release != (const drn_fwra_release_t *)0) {
        for (i = 0u; i < target->installed_release->artifact_count; ++i) {
            const char *id = target->installed_release->artifacts[i].component_id;
            if (!text_present(id) || count_component(target->installed_release, id, (size_t *)0) > 1u) {
                report->compatibility_complete = 0u;
                if (!add_finding(report, DRN_FWRA_COMPAT_F_DUPLICATE_COMPONENT, i, id))
                    return DRN_FWRA_E_TOO_MANY_FINDINGS;
            }
        }
    }
    for (i = 0u; i < candidate->artifact_count; ++i) {
        const drn_fwra_artifact_t *artifact = &candidate->artifacts[i];
        size_t previous_index = 0u;
        size_t previous_matches = 0u;
        ++report->checked_artifacts;

        if ((!text_present(artifact->bootloader_abi_id) && artifact->bootloader_abi_version != 0u) ||
            (!text_present(artifact->required_bootloader_abi_id) &&
             (artifact->required_bootloader_abi_min != 0u ||
              artifact->required_bootloader_abi_max != 0u)) ||
            (text_present(artifact->required_bootloader_abi_id) &&
             artifact->required_bootloader_abi_max != 0u &&
             artifact->required_bootloader_abi_min > artifact->required_bootloader_abi_max) ||
            (!text_present(artifact->flash_layout_id) && artifact->flash_layout_version != 0u)) {
            report->compatibility_complete = 0u;
            if (!add_finding(report, DRN_FWRA_COMPAT_F_INVALID_METADATA, i, artifact->component_id))
                return DRN_FWRA_E_TOO_MANY_FINDINGS;
        }
        if (!text_present(artifact->component_id)) {
            report->compatibility_complete = 0u;
            if (!add_finding(report, DRN_FWRA_COMPAT_F_INVALID_METADATA, i, artifact->name))
                return DRN_FWRA_E_TOO_MANY_FINDINGS;
        } else if (count_component(candidate, artifact->component_id, (size_t *)0) > 1u) {
            report->compatibility_complete = 0u;
            if (!add_finding(report, DRN_FWRA_COMPAT_F_DUPLICATE_COMPONENT, i, artifact->component_id))
                return DRN_FWRA_E_TOO_MANY_FINDINGS;
        }
        if (text_present(target->target_family) &&
            !text_equal(artifact->target_family, target->target_family)) {
            if (!add_finding(report, DRN_FWRA_COMPAT_F_TARGET_MISMATCH, i, artifact->component_id))
                return DRN_FWRA_E_TOO_MANY_FINDINGS;
        }
        if ((artifact->hardware_revision_min != 0u || artifact->hardware_revision_max != 0u) &&
            (target->hardware_revision < artifact->hardware_revision_min ||
             (artifact->hardware_revision_max != 0u &&
              target->hardware_revision > artifact->hardware_revision_max))) {
            if (!add_finding(report, DRN_FWRA_COMPAT_F_HARDWARE_MISMATCH, i, artifact->component_id))
                return DRN_FWRA_E_TOO_MANY_FINDINGS;
        }
        if (artifact->security_counter < target->minimum_security_counter) {
            if (!add_finding(report, DRN_FWRA_COMPAT_F_SECURITY_FLOOR, i, artifact->component_id))
                return DRN_FWRA_E_TOO_MANY_FINDINGS;
        }
        if (target->installed_release != (const drn_fwra_release_t *)0 &&
            text_present(artifact->component_id)) {
            previous_matches = count_component(target->installed_release,
                                               artifact->component_id, &previous_index);
            if (previous_matches > 1u) {
                report->compatibility_complete = 0u;
                if (!add_finding(report, DRN_FWRA_COMPAT_F_DUPLICATE_COMPONENT,
                        i, artifact->component_id))
                    return DRN_FWRA_E_TOO_MANY_FINDINGS;
            } else if (previous_matches == 1u) {
                const drn_fwra_artifact_t *previous =
                    &target->installed_release->artifacts[previous_index];
                if (artifact->version < previous->version &&
                    !add_finding(report, DRN_FWRA_COMPAT_F_VERSION_ROLLBACK,
                                 i, artifact->component_id))
                    return DRN_FWRA_E_TOO_MANY_FINDINGS;
                if (artifact->security_counter < previous->security_counter &&
                    !add_finding(report, DRN_FWRA_COMPAT_F_SECURITY_ROLLBACK,
                                 i, artifact->component_id))
                    return DRN_FWRA_E_TOO_MANY_FINDINGS;
            }
        }

        if (text_present(artifact->required_bootloader_abi_id)) {
            int current_ok = abi_version_matches(target->current_bootloader_abi_id,
                target->current_bootloader_abi_version,
                artifact->required_bootloader_abi_id,
                artifact->required_bootloader_abi_min,
                artifact->required_bootloader_abi_max);
            if (!current_ok) {
                size_t provider_index = 0u;
                size_t providers = candidate_abi_providers(candidate, i,
                    artifact->required_bootloader_abi_id,
                    artifact->required_bootloader_abi_min,
                    artifact->required_bootloader_abi_max, &provider_index);
                if (providers == 0u) {
                    drn_fwra_compat_finding_code_t code =
                        text_present(target->current_bootloader_abi_id) ?
                        DRN_FWRA_COMPAT_F_BOOT_ABI_MISMATCH :
                        DRN_FWRA_COMPAT_F_BOOT_ABI_MISSING;
                    if (!add_finding(report, code, i, artifact->required_bootloader_abi_id))
                        return DRN_FWRA_E_TOO_MANY_FINDINGS;
                } else if (providers > 1u) {
                    if (!add_finding(report, DRN_FWRA_COMPAT_F_BOOT_ABI_AMBIGUOUS,
                            i, artifact->required_bootloader_abi_id))
                        return DRN_FWRA_E_TOO_MANY_FINDINGS;
                } else if (candidate->artifacts[provider_index].security_counter <
                           target->minimum_security_counter) {
                    if (!add_finding(report, DRN_FWRA_COMPAT_F_SECURITY_FLOOR,
                            provider_index, candidate->artifacts[provider_index].component_id))
                        return DRN_FWRA_E_TOO_MANY_FINDINGS;
                }
            }
        }

        if (text_present(artifact->flash_layout_id)) {
            if (!package_layout_seen) {
                package_layout_id = artifact->flash_layout_id;
                package_layout_version = artifact->flash_layout_version;
                package_layout_seen = 1;
            } else if (!text_equal(package_layout_id, artifact->flash_layout_id) ||
                       package_layout_version != artifact->flash_layout_version) {
                if (!add_finding(report, DRN_FWRA_COMPAT_F_FLASH_LAYOUT_INCONSISTENT,
                        i, artifact->flash_layout_id))
                    return DRN_FWRA_E_TOO_MANY_FINDINGS;
            }
            if (text_present(target->current_flash_layout_id) &&
                (!text_equal(target->current_flash_layout_id, artifact->flash_layout_id) ||
                 target->current_flash_layout_version != artifact->flash_layout_version)) {
                if ((target->flags & DRN_FWRA_UPDATE_F_ALLOW_LAYOUT_TRANSITION) != 0u) {
                    report->layout_transition = 1u;
                } else if (!add_finding(report, DRN_FWRA_COMPAT_F_FLASH_LAYOUT_MISMATCH,
                        i, artifact->flash_layout_id)) {
                    return DRN_FWRA_E_TOO_MANY_FINDINGS;
                }
            }
        } else if ((target->flags & DRN_FWRA_UPDATE_F_REQUIRE_FLASH_LAYOUT) != 0u) {
            if (!add_finding(report, DRN_FWRA_COMPAT_F_FLASH_LAYOUT_MISSING,
                    i, artifact->component_id))
                return DRN_FWRA_E_TOO_MANY_FINDINGS;
        }

        if ((target->flags & DRN_FWRA_UPDATE_F_REQUIRE_AB_PAIR) != 0u &&
            !has_ab_pair(candidate, i)) {
            if (!add_finding(report, DRN_FWRA_COMPAT_F_AB_PAIR_MISSING,
                    i, artifact->component_id))
                return DRN_FWRA_E_TOO_MANY_FINDINGS;
        }
    }

    if ((target->flags & DRN_FWRA_UPDATE_F_REQUIRE_BOOTLOADER_ABI) != 0u &&
        !text_present(target->current_bootloader_abi_id)) {
        int provider_seen = 0;
        for (i = 0u; i < candidate->artifact_count; ++i) {
            if (text_present(candidate->artifacts[i].bootloader_abi_id)) {
                provider_seen = 1;
                break;
            }
        }
        if (!provider_seen && !add_finding(report, DRN_FWRA_COMPAT_F_BOOT_ABI_MISSING,
                0u, (const char *)0))
            return DRN_FWRA_E_TOO_MANY_FINDINGS;
    }
    if ((target->flags & DRN_FWRA_UPDATE_F_REQUIRE_FLASH_LAYOUT) != 0u &&
        (!text_present(target->current_flash_layout_id) || !package_layout_seen)) {
        if (!add_finding(report, DRN_FWRA_COMPAT_F_FLASH_LAYOUT_MISSING,
                0u, (const char *)0))
            return DRN_FWRA_E_TOO_MANY_FINDINGS;
    }
    if ((target->flags & DRN_FWRA_UPDATE_F_REQUIRE_RECOVERY) != 0u && !has_recovery(candidate)) {
        if (!add_finding(report, DRN_FWRA_COMPAT_F_RECOVERY_MISSING,
                0u, (const char *)0))
            return DRN_FWRA_E_TOO_MANY_FINDINGS;
    }
    if (report->layout_transition != 0u &&
        (target->flags & DRN_FWRA_UPDATE_F_LAYOUT_CHANGE_REQUIRES_RECOVERY) != 0u &&
        !has_recovery(candidate)) {
        if (!add_finding(report, DRN_FWRA_COMPAT_F_RECOVERY_MISSING,
                0u, "flash-layout-transition"))
            return DRN_FWRA_E_TOO_MANY_FINDINGS;
    }
    report->compatible = (uint8_t)(report->compatibility_complete != 0u && report->error_count == 0u);
    return DRN_FWRA_OK;
}
