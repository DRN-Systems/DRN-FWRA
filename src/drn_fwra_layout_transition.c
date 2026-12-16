#include "drn_fwra_layout_transition.h"

static int text_equal(const char *a, const char *b)
{
    size_t i = 0u;
    if (a == b) return 1;
    if (a == NULL || b == NULL) return 0;
    while (a[i] != '\0' && b[i] != '\0' && a[i] == b[i]) ++i;
    return a[i] == '\0' && b[i] == '\0';
}

static int text_present(const char *s) { return s != NULL && s[0] != '\0'; }

static int append(drn_fwra_layout_transition_report_t *r,
                  drn_fwra_layout_transition_code_t code,
                  size_t old_i, size_t new_i, const char *id)
{
    drn_fwra_layout_transition_finding_t *f;
    if (r->finding_count >= DRN_FWRA_LAYOUT_TRANSITION_MAX_FINDINGS) return 0;
    f = &r->findings[r->finding_count++];
    f->code = code; f->previous_index = old_i; f->candidate_index = new_i;
    f->partition_id = id;
    return 1;
}

static size_t match_count(const drn_fwra_layout_t *l, const char *id, size_t *index)
{
    size_t i, count = 0u, found = 0u;
    for (i = 0u; i < l->partition_count; ++i) {
        if (text_equal(l->partitions[i].partition_id, id)) { ++count; found = i; }
    }
    if (index != NULL) *index = found;
    return count;
}

static int layout_input_valid(const drn_fwra_layout_t *l)
{
    size_t i;
    if (l == NULL || !text_present(l->layout_id) || l->device_size == 0u ||
        l->partition_count == 0u || l->partition_count > DRN_FWRA_LAYOUT_MAX_PARTITIONS ||
        l->partitions == NULL) return 0;
    for (i = 0u; i < l->partition_count; ++i) {
        const drn_fwra_partition_t *p = &l->partitions[i];
        if (!text_present(p->partition_id) || p->size == 0u ||
            p->offset > UINT64_MAX - p->size || p->slot > DRN_FWRA_SLOT_B ||
            ((p->slot == DRN_FWRA_SLOT_A || p->slot == DRN_FWRA_SLOT_B) &&
             !text_present(p->slot_group))) return 0;
    }
    return 1;
}

drn_fwra_code_t drn_fwra_compare_layout_transition(
    const drn_fwra_layout_t *old_layout,
    const drn_fwra_layout_t *new_layout,
    uint32_t policy_flags,
    drn_fwra_layout_transition_report_t *r)
{
    drn_fwra_layout_report_t old_audit, new_audit;
    uint8_t new_seen[DRN_FWRA_LAYOUT_MAX_PARTITIONS] = {0};
    size_t i;
    const uint32_t allowed = DRN_FWRA_LAYOUT_TRANSITION_F_REQUIRE_STABLE_REQUIRED |
        DRN_FWRA_LAYOUT_TRANSITION_F_REQUIRE_STABLE_AB |
        DRN_FWRA_LAYOUT_TRANSITION_F_REJECT_LAYOUT_ID_CHANGE;
    if (r == NULL) return DRN_FWRA_E_INVALID_ARGUMENT;
    for (i = 0u; i < sizeof(*r); ++i) ((uint8_t *)r)[i] = 0u;
    if (!layout_input_valid(old_layout) || !layout_input_valid(new_layout) ||
        (policy_flags & ~allowed) != 0u) return DRN_FWRA_E_INVALID_ARGUMENT;

    r->comparison_complete = 1u;
    if (drn_fwra_audit_flash_layout(old_layout, NULL, &old_audit) != DRN_FWRA_OK ||
        drn_fwra_audit_flash_layout(new_layout, NULL, &new_audit) != DRN_FWRA_OK)
        return DRN_FWRA_E_INVALID_ARGUMENT;
    r->previous_layout_valid = old_audit.layout_valid;
    r->candidate_layout_valid = new_audit.layout_valid;
    if (old_audit.layout_valid == 0u || new_audit.layout_valid == 0u) {
        r->comparison_complete = 0u;
        if (!append(r, DRN_FWRA_LAYOUT_TRANSITION_F_INVALID_LAYOUT, SIZE_MAX, SIZE_MAX, NULL))
            return DRN_FWRA_E_TOO_MANY_FINDINGS;
    }
    if (!text_equal(old_layout->layout_id, new_layout->layout_id)) {
        if (!append(r, DRN_FWRA_LAYOUT_TRANSITION_F_LAYOUT_ID_CHANGED, SIZE_MAX, SIZE_MAX,
                    new_layout->layout_id)) return DRN_FWRA_E_TOO_MANY_FINDINGS;
        r->requires_data_migration = 1u;
        if ((policy_flags & DRN_FWRA_LAYOUT_TRANSITION_F_REJECT_LAYOUT_ID_CHANGE) != 0u)
            r->possible_data_loss = 1u;
    }
    if (old_layout->device_size != new_layout->device_size) {
        if (!append(r, DRN_FWRA_LAYOUT_TRANSITION_F_DEVICE_SIZE_CHANGED, SIZE_MAX, SIZE_MAX,
                    new_layout->layout_id)) return DRN_FWRA_E_TOO_MANY_FINDINGS;
        r->requires_data_migration = 1u;
        if (new_layout->device_size < old_layout->device_size) r->possible_data_loss = 1u;
    }

    for (i = 0u; i < old_layout->partition_count; ++i) {
        size_t found = 0u;
        size_t matches = match_count(new_layout, old_layout->partitions[i].partition_id, &found);
        if (matches > 1u) {
            r->comparison_complete = 0u;
            if (!append(r, DRN_FWRA_LAYOUT_TRANSITION_F_DUPLICATE_PARTITION_ID,
                        i, found, old_layout->partitions[i].partition_id))
                return DRN_FWRA_E_TOO_MANY_FINDINGS;
            continue;
        }
        if (matches == 0u) {
            const drn_fwra_partition_t *oldp = &old_layout->partitions[i];
            ++r->removed_partitions;
            ++r->data_at_risk_partitions;
            r->requires_data_migration = 1u;
            r->possible_data_loss = 1u;
            if (!append(r, DRN_FWRA_LAYOUT_TRANSITION_F_PARTITION_REMOVED,
                        i, SIZE_MAX, oldp->partition_id)) return DRN_FWRA_E_TOO_MANY_FINDINGS;
            if ((oldp->flags & DRN_FWRA_PARTITION_F_REQUIRED) != 0u) {
                if (!append(r, DRN_FWRA_LAYOUT_TRANSITION_F_REQUIRED_PARTITION_REMOVED,
                            i, SIZE_MAX, oldp->partition_id)) return DRN_FWRA_E_TOO_MANY_FINDINGS;
            }
            continue;
        }
        new_seen[found] = 1u;
        {
            const drn_fwra_partition_t *a = &old_layout->partitions[i];
            const drn_fwra_partition_t *b = &new_layout->partitions[found];
            if (a->offset != b->offset) {
                ++r->moved_partitions;
                r->requires_data_migration = 1u;
                if (!append(r, DRN_FWRA_LAYOUT_TRANSITION_F_PARTITION_MOVED,
                            i, found, a->partition_id)) return DRN_FWRA_E_TOO_MANY_FINDINGS;
            }
            if (b->size < a->size) {
                ++r->shrunk_partitions;
                r->requires_data_migration = 1u;
                r->possible_data_loss = 1u;
                ++r->data_at_risk_partitions;
                if (!append(r, DRN_FWRA_LAYOUT_TRANSITION_F_PARTITION_SHRUNK,
                            i, found, a->partition_id)) return DRN_FWRA_E_TOO_MANY_FINDINGS;
                if ((a->flags & DRN_FWRA_PARTITION_F_REQUIRED) != 0u &&
                    (policy_flags & DRN_FWRA_LAYOUT_TRANSITION_F_REQUIRE_STABLE_REQUIRED) != 0u) {
                    if (!append(r, DRN_FWRA_LAYOUT_TRANSITION_F_REQUIRED_PARTITION_SHRUNK,
                                i, found, a->partition_id)) return DRN_FWRA_E_TOO_MANY_FINDINGS;
                }
            } else if (b->size > a->size) {
                ++r->grown_partitions;
                r->requires_data_migration = 1u;
                if (!append(r, DRN_FWRA_LAYOUT_TRANSITION_F_PARTITION_GROWN,
                            i, found, a->partition_id)) return DRN_FWRA_E_TOO_MANY_FINDINGS;
            }
            if (a->alignment != b->alignment || a->erase_block_size != b->erase_block_size) {
                r->requires_data_migration = 1u;
                if (!append(r, DRN_FWRA_LAYOUT_TRANSITION_F_GEOMETRY_CHANGED,
                            i, found, a->partition_id)) return DRN_FWRA_E_TOO_MANY_FINDINGS;
            }
            if (a->slot != b->slot || !text_equal(a->slot_group, b->slot_group)) {
                r->requires_data_migration = 1u;
                if (!append(r, DRN_FWRA_LAYOUT_TRANSITION_F_SLOT_CHANGED,
                            i, found, a->partition_id)) return DRN_FWRA_E_TOO_MANY_FINDINGS;
            }
            if (!text_equal(a->component_id, b->component_id)) {
                r->requires_data_migration = 1u;
                if (!append(r, DRN_FWRA_LAYOUT_TRANSITION_F_COMPONENT_MAPPING_CHANGED,
                            i, found, a->partition_id)) return DRN_FWRA_E_TOO_MANY_FINDINGS;
            }
            if (a->flags != b->flags) {
                if (!append(r, DRN_FWRA_LAYOUT_TRANSITION_F_FLAGS_CHANGED,
                            i, found, a->partition_id)) return DRN_FWRA_E_TOO_MANY_FINDINGS;
            }
        }
    }
    for (i = 0u; i < new_layout->partition_count; ++i) {
        if (!new_seen[i]) {
            ++r->added_partitions;
            r->requires_data_migration = 1u;
            if (!append(r, DRN_FWRA_LAYOUT_TRANSITION_F_PARTITION_ADDED,
                        SIZE_MAX, i, new_layout->partitions[i].partition_id))
                return DRN_FWRA_E_TOO_MANY_FINDINGS;
        }
    }
    if ((policy_flags & DRN_FWRA_LAYOUT_TRANSITION_F_REQUIRE_STABLE_AB) != 0u) {
        for (i = 0u; i < old_layout->partition_count; ++i) {
            const drn_fwra_partition_t *a = &old_layout->partitions[i];
            size_t found = 0u;
            if (a->slot != DRN_FWRA_SLOT_A && a->slot != DRN_FWRA_SLOT_B) continue;
            if (match_count(new_layout, a->partition_id, &found) == 1u) {
                const drn_fwra_partition_t *b = &new_layout->partitions[found];
                if (a->slot != b->slot || !text_equal(a->slot_group, b->slot_group) || a->size != b->size) {
                    if (!append(r, DRN_FWRA_LAYOUT_TRANSITION_F_AB_GEOMETRY_CHANGED,
                                i, found, a->slot_group)) return DRN_FWRA_E_TOO_MANY_FINDINGS;
                    r->possible_data_loss = 1u;
                }
            }
        }
    }
    r->transition_safe = (uint8_t)(r->comparison_complete != 0u &&
        r->candidate_layout_valid != 0u && r->possible_data_loss == 0u &&
        r->requires_data_migration == 0u &&
        !((policy_flags & DRN_FWRA_LAYOUT_TRANSITION_F_REJECT_LAYOUT_ID_CHANGE) != 0u &&
          !text_equal(old_layout->layout_id, new_layout->layout_id)));
    return DRN_FWRA_OK;
}
