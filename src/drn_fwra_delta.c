#include "drn_fwra_delta.h"

static int text_equal(const char *a, const char *b)
{
    size_t i = 0u;
    if (a == b) return 1;
    if (a == (const char *)0 || b == (const char *)0) return 0;
    while (a[i] != '\0' && b[i] != '\0' && a[i] == b[i]) ++i;
    return a[i] == '\0' && b[i] == '\0';
}

static int text_present(const char *text)
{
    return text != (const char *)0 && text[0] != '\0';
}

static int bytes_equal(const uint8_t *a, const uint8_t *b, size_t size)
{
    uint8_t difference = 0u;
    size_t i;
    for (i = 0u; i < size; ++i) difference |= (uint8_t)(a[i] ^ b[i]);
    return difference == 0u;
}

static size_t count_id(const drn_fwra_artifact_t *items, size_t count,
                       const char *id, size_t *index)
{
    size_t i, matches = 0u, found = 0u;
    for (i = 0u; i < count; ++i) {
        if (text_equal(items[i].component_id, id)) {
            ++matches;
            found = i;
        }
    }
    if (index != (size_t *)0) *index = found;
    return matches;
}

static int dependencies_equal(const drn_fwra_artifact_t *a,
                              const drn_fwra_artifact_t *b)
{
    size_t i, j;
    if (a->dependency_count != b->dependency_count ||
        a->dependency_count > DRN_FWRA_MAX_DEPENDENCIES_PER_ARTIFACT) return 0;
    if ((a->dependency_count != 0u && a->dependencies == (const drn_fwra_dependency_t *)0) ||
        (b->dependency_count != 0u && b->dependencies == (const drn_fwra_dependency_t *)0))
        return 0;
    for (i = 0u; i < a->dependency_count; ++i) {
        const drn_fwra_dependency_t *left = &a->dependencies[i];
        int found = 0;
        for (j = 0u; j < b->dependency_count; ++j) {
            const drn_fwra_dependency_t *right = &b->dependencies[j];
            if (text_equal(left->component_id, right->component_id) &&
                left->min_version == right->min_version &&
                left->max_version == right->max_version) {
                found = 1;
                break;
            }
        }
        if (!found) return 0;
    }
    return 1;
}

static int provided_capabilities_equal(const drn_fwra_artifact_t *a,
                                        const drn_fwra_artifact_t *b)
{
    size_t i, j;
    if (a->capabilities_provided_count != b->capabilities_provided_count ||
        a->capabilities_provided_count > DRN_FWRA_MAX_CAPABILITIES_PER_ARTIFACT ||
        b->capabilities_provided_count > DRN_FWRA_MAX_CAPABILITIES_PER_ARTIFACT)
        return 0;
    if ((a->capabilities_provided_count != 0u && a->capabilities_provided == NULL) ||
        (b->capabilities_provided_count != 0u && b->capabilities_provided == NULL))
        return 0;
    for (i = 0u; i < a->capabilities_provided_count; ++i) {
        int found = 0;
        for (j = 0u; j < b->capabilities_provided_count; ++j) {
            if (text_equal(a->capabilities_provided[i].name,
                           b->capabilities_provided[j].name) &&
                a->capabilities_provided[i].version == b->capabilities_provided[j].version) {
                found = 1;
                break;
            }
        }
        if (!found) return 0;
    }
    return 1;
}

static int required_capabilities_equal(const drn_fwra_artifact_t *a,
                                       const drn_fwra_artifact_t *b)
{
    size_t i, j;
    if (a->capabilities_required_count != b->capabilities_required_count ||
        a->capabilities_required_count > DRN_FWRA_MAX_CAPABILITIES_PER_ARTIFACT ||
        b->capabilities_required_count > DRN_FWRA_MAX_CAPABILITIES_PER_ARTIFACT)
        return 0;
    if ((a->capabilities_required_count != 0u && a->capabilities_required == NULL) ||
        (b->capabilities_required_count != 0u && b->capabilities_required == NULL))
        return 0;
    for (i = 0u; i < a->capabilities_required_count; ++i) {
        const drn_fwra_capability_requirement_t *left = &a->capabilities_required[i];
        int found = 0;
        for (j = 0u; j < b->capabilities_required_count; ++j) {
            const drn_fwra_capability_requirement_t *right = &b->capabilities_required[j];
            if (text_equal(left->name, right->name) &&
                left->min_version == right->min_version &&
                left->max_version == right->max_version &&
                text_equal(left->provider_component_id, right->provider_component_id)) {
                found = 1;
                break;
            }
        }
        if (!found) return 0;
    }
    return 1;
}

static int artifact_metadata_valid(const drn_fwra_artifact_t *artifact)
{
    size_t i, j;
    if (!text_present(artifact->component_id) ||
        artifact->dependency_count > DRN_FWRA_MAX_DEPENDENCIES_PER_ARTIFACT ||
        artifact->capabilities_provided_count > DRN_FWRA_MAX_CAPABILITIES_PER_ARTIFACT ||
        artifact->capabilities_required_count > DRN_FWRA_MAX_CAPABILITIES_PER_ARTIFACT ||
        (artifact->dependency_count != 0u && artifact->dependencies == NULL) ||
        (artifact->capabilities_provided_count != 0u && artifact->capabilities_provided == NULL) ||
        (artifact->capabilities_required_count != 0u && artifact->capabilities_required == NULL) ||
        (!text_present(artifact->bootloader_abi_id) && artifact->bootloader_abi_version != 0u) ||
        (!text_present(artifact->required_bootloader_abi_id) &&
         (artifact->required_bootloader_abi_min != 0u ||
          artifact->required_bootloader_abi_max != 0u)) ||
        (text_present(artifact->required_bootloader_abi_id) &&
         artifact->required_bootloader_abi_max != 0u &&
         artifact->required_bootloader_abi_min > artifact->required_bootloader_abi_max) ||
        (!text_present(artifact->flash_layout_id) && artifact->flash_layout_version != 0u))
        return 0;
    for (i = 0u; i < artifact->dependency_count; ++i) {
        const drn_fwra_dependency_t *dependency = &artifact->dependencies[i];
        if (!text_present(dependency->component_id) ||
            (dependency->max_version != 0u && dependency->min_version > dependency->max_version))
            return 0;
        for (j = 0u; j < i; ++j)
            if (text_equal(dependency->component_id, artifact->dependencies[j].component_id))
                return 0;
    }
    for (i = 0u; i < artifact->capabilities_provided_count; ++i) {
        const drn_fwra_capability_provide_t *provided = &artifact->capabilities_provided[i];
        if (!text_present(provided->name)) return 0;
        for (j = 0u; j < i; ++j)
            if (text_equal(provided->name, artifact->capabilities_provided[j].name))
                return 0;
    }
    for (i = 0u; i < artifact->capabilities_required_count; ++i) {
        const drn_fwra_capability_requirement_t *required = &artifact->capabilities_required[i];
        if (!text_present(required->name) ||
            (required->max_version != 0u && required->min_version > required->max_version))
            return 0;
        for (j = 0u; j < i; ++j)
            if (text_equal(required->name, artifact->capabilities_required[j].name))
                return 0;
    }
    return 1;
}

static uint32_t compare_artifact(const drn_fwra_artifact_t *old_item,
                                 const drn_fwra_artifact_t *new_item)
{
    uint32_t differences = 0u;
    if (!text_equal(old_item->name, new_item->name))
        differences |= DRN_FWRA_DELTA_F_NAME_CHANGED;
    if (old_item->version != new_item->version) {
        differences |= DRN_FWRA_DELTA_F_VERSION_CHANGED;
        if (new_item->version < old_item->version)
            differences |= DRN_FWRA_DELTA_F_VERSION_ROLLBACK;
    }
    if (old_item->security_counter != new_item->security_counter) {
        differences |= DRN_FWRA_DELTA_F_SECURITY_COUNTER_CHANGED;
        if (new_item->security_counter < old_item->security_counter)
            differences |= DRN_FWRA_DELTA_F_SECURITY_ROLLBACK;
    }
    if (!bytes_equal(old_item->expected_sha256, new_item->expected_sha256,
                     DRN_FWRA_SHA256_SIZE))
        differences |= DRN_FWRA_DELTA_F_PAYLOAD_HASH_CHANGED;
    if (old_item->payload_offset != new_item->payload_offset ||
        old_item->payload_size != new_item->payload_size)
        differences |= DRN_FWRA_DELTA_F_PAYLOAD_LAYOUT_CHANGED;
    if (!text_equal(old_item->target_family, new_item->target_family))
        differences |= DRN_FWRA_DELTA_F_TARGET_CHANGED;
    if (old_item->hardware_revision_min != new_item->hardware_revision_min ||
        old_item->hardware_revision_max != new_item->hardware_revision_max)
        differences |= DRN_FWRA_DELTA_F_HARDWARE_RANGE_CHANGED;
    if (!text_equal(old_item->slot_group, new_item->slot_group) ||
        old_item->slot != new_item->slot)
        differences |= DRN_FWRA_DELTA_F_SLOT_CHANGED;
    if (old_item->flags != new_item->flags)
        differences |= DRN_FWRA_DELTA_F_FLAGS_CHANGED;
    if (!dependencies_equal(old_item, new_item))
        differences |= DRN_FWRA_DELTA_F_DEPENDENCIES_CHANGED;
    if (!provided_capabilities_equal(old_item, new_item) ||
        !required_capabilities_equal(old_item, new_item))
        differences |= DRN_FWRA_DELTA_F_CAPABILITIES_CHANGED;
    if (!text_equal(old_item->bootloader_abi_id, new_item->bootloader_abi_id) ||
        old_item->bootloader_abi_version != new_item->bootloader_abi_version ||
        !text_equal(old_item->required_bootloader_abi_id,
                    new_item->required_bootloader_abi_id) ||
        old_item->required_bootloader_abi_min != new_item->required_bootloader_abi_min ||
        old_item->required_bootloader_abi_max != new_item->required_bootloader_abi_max)
        differences |= DRN_FWRA_DELTA_F_BOOT_ABI_CHANGED;
    if (!text_equal(old_item->flash_layout_id, new_item->flash_layout_id) ||
        old_item->flash_layout_version != new_item->flash_layout_version)
        differences |= DRN_FWRA_DELTA_F_FLASH_LAYOUT_CHANGED;
    if ((old_item->capabilities_provided_count != 0u && old_item->capabilities_provided == NULL) ||
        (new_item->capabilities_provided_count != 0u && new_item->capabilities_provided == NULL) ||
        (old_item->capabilities_required_count != 0u && old_item->capabilities_required == NULL) ||
        (new_item->capabilities_required_count != 0u && new_item->capabilities_required == NULL) ||
        old_item->capabilities_provided_count > DRN_FWRA_MAX_CAPABILITIES_PER_ARTIFACT ||
        new_item->capabilities_provided_count > DRN_FWRA_MAX_CAPABILITIES_PER_ARTIFACT ||
        old_item->capabilities_required_count > DRN_FWRA_MAX_CAPABILITIES_PER_ARTIFACT ||
        new_item->capabilities_required_count > DRN_FWRA_MAX_CAPABILITIES_PER_ARTIFACT ||
        (old_item->dependency_count != 0u && old_item->dependencies == (const drn_fwra_dependency_t *)0) ||
        (new_item->dependency_count != 0u && new_item->dependencies == (const drn_fwra_dependency_t *)0) ||
        old_item->dependency_count > DRN_FWRA_MAX_DEPENDENCIES_PER_ARTIFACT ||
        new_item->dependency_count > DRN_FWRA_MAX_DEPENDENCIES_PER_ARTIFACT)
        differences |= DRN_FWRA_DELTA_F_INVALID_METADATA;
    return differences;
}

static int append_entry(drn_fwra_delta_report_t *report, const char *id,
                        uint32_t differences, size_t old_index, size_t new_index)
{
    drn_fwra_delta_entry_t *entry;
    if (report->entry_count >= DRN_FWRA_DELTA_MAX_ENTRIES) return 0;
    entry = &report->entries[report->entry_count++];
    entry->component_id = id;
    entry->differences = differences;
    entry->previous_index = old_index;
    entry->candidate_index = new_index;
    if ((differences & DRN_FWRA_DELTA_F_ADDED) != 0u) ++report->added_components;
    else if ((differences & DRN_FWRA_DELTA_F_REMOVED) != 0u) ++report->removed_components;
    else if ((differences & ~(uint32_t)DRN_FWRA_DELTA_F_DUPLICATE_COMPONENT) != 0u)
        ++report->changed_components;
    if ((differences & (DRN_FWRA_DELTA_F_VERSION_ROLLBACK |
                        DRN_FWRA_DELTA_F_SECURITY_ROLLBACK)) != 0u)
        ++report->rollback_risks;
    return 1;
}

drn_fwra_delta_status_t drn_fwra_compare_releases(
    const drn_fwra_release_t *previous,
    const drn_fwra_release_t *candidate,
    drn_fwra_delta_report_t *report)
{
    size_t i, matches_old, matches_new, old_index, new_index;
    uint8_t *clear;
    size_t remaining;
    if (previous == (const drn_fwra_release_t *)0 ||
        candidate == (const drn_fwra_release_t *)0 ||
        report == (drn_fwra_delta_report_t *)0 ||
        previous->artifact_count > DRN_FWRA_MAX_ARTIFACTS ||
        candidate->artifact_count > DRN_FWRA_MAX_ARTIFACTS ||
        (previous->artifact_count != 0u && previous->artifacts == (const drn_fwra_artifact_t *)0) ||
        (candidate->artifact_count != 0u && candidate->artifacts == (const drn_fwra_artifact_t *)0))
        return DRN_FWRA_DELTA_E_ARGUMENT;
    clear = (uint8_t *)report;
    remaining = sizeof(*report);
    while (remaining != 0u) { *clear++ = 0u; --remaining; }
    report->comparison_complete = 1u;

    for (i = 0u; i < previous->artifact_count; ++i) {
        const drn_fwra_artifact_t *old_item = &previous->artifacts[i];
        uint32_t differences;
        size_t k;
        int already_reported = 0;
        if (!text_present(old_item->component_id)) {
            report->comparison_complete = 0u;
            if (!append_entry(report, old_item->component_id,
                    DRN_FWRA_DELTA_F_INVALID_METADATA, i, (size_t)-1))
                return DRN_FWRA_DELTA_E_CAPACITY;
            continue;
        }
        for (k = 0u; k < i; ++k) {
            if (text_equal(previous->artifacts[k].component_id, old_item->component_id)) {
                already_reported = 1;
                break;
            }
        }
        if (already_reported) continue;
        matches_old = count_id(previous->artifacts, previous->artifact_count,
                               old_item->component_id, &old_index);
        matches_new = count_id(candidate->artifacts, candidate->artifact_count,
                               old_item->component_id, &new_index);
        if (matches_old > 1u || matches_new > 1u) {
            report->comparison_complete = 0u;
            differences = DRN_FWRA_DELTA_F_DUPLICATE_COMPONENT;
            if (!append_entry(report, old_item->component_id, differences,
                              i, matches_new ? new_index : (size_t)-1))
                return DRN_FWRA_DELTA_E_CAPACITY;
            continue;
        }
        if (matches_new == 0u) {
            uint32_t removed_flags = DRN_FWRA_DELTA_F_REMOVED;
            if (!artifact_metadata_valid(old_item)) {
                removed_flags |= DRN_FWRA_DELTA_F_INVALID_METADATA;
                report->comparison_complete = 0u;
            }
            if (!append_entry(report, old_item->component_id,
                              removed_flags, i, (size_t)-1))
                return DRN_FWRA_DELTA_E_CAPACITY;
            continue;
        }
        differences = compare_artifact(old_item, &candidate->artifacts[new_index]);
        if (!artifact_metadata_valid(old_item) ||
            !artifact_metadata_valid(&candidate->artifacts[new_index]))
            differences |= DRN_FWRA_DELTA_F_INVALID_METADATA;
        if ((differences & DRN_FWRA_DELTA_F_INVALID_METADATA) != 0u)
            report->comparison_complete = 0u;
        if (differences != 0u &&
            !append_entry(report, old_item->component_id, differences, i, new_index))
            return DRN_FWRA_DELTA_E_CAPACITY;
    }

    for (i = 0u; i < candidate->artifact_count; ++i) {
        const drn_fwra_artifact_t *new_item = &candidate->artifacts[i];
        int already_reported = 0;
        size_t k;
        if (!text_present(new_item->component_id)) {
            int earlier_invalid = 0;
            for (k = 0u; k < i; ++k) {
                if (!text_present(candidate->artifacts[k].component_id)) {
                    earlier_invalid = 1;
                    break;
                }
            }
            report->comparison_complete = 0u;
            if (!earlier_invalid &&
                !append_entry(report, new_item->component_id,
                    DRN_FWRA_DELTA_F_INVALID_METADATA, (size_t)-1, i))
                return DRN_FWRA_DELTA_E_CAPACITY;
            continue;
        }
        for (k = 0u; k < i; ++k) {
            if (text_equal(candidate->artifacts[k].component_id,
                           new_item->component_id)) {
                already_reported = 1;
                break;
            }
        }
        if (already_reported) continue;
        matches_old = count_id(previous->artifacts, previous->artifact_count,
                               new_item->component_id, (size_t *)0);
        matches_new = count_id(candidate->artifacts, candidate->artifact_count,
                               new_item->component_id, (size_t *)0);
        if (matches_old == 0u && matches_new == 1u) {
            uint32_t added_flags = DRN_FWRA_DELTA_F_ADDED;
            if (!artifact_metadata_valid(new_item)) {
                added_flags |= DRN_FWRA_DELTA_F_INVALID_METADATA;
                report->comparison_complete = 0u;
            }
            if (!append_entry(report, new_item->component_id,
                              added_flags, (size_t)-1, i))
                return DRN_FWRA_DELTA_E_CAPACITY;
        } else if (matches_new > 1u) {
            report->comparison_complete = 0u;
            /* Duplicate was already emitted during the previous-side pass
             * when a matching old component existed. */
            if (matches_old == 0u &&
                !append_entry(report, new_item->component_id,
                    DRN_FWRA_DELTA_F_DUPLICATE_COMPONENT, (size_t)-1, i))
                return DRN_FWRA_DELTA_E_CAPACITY;
        }
    }
    return DRN_FWRA_DELTA_OK;
}
