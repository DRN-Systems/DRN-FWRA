#include "drn_fwra_diff.h"

static int id_equal(const char *a, const char *b) {
    size_t i = 0u;
    if (!a || !b) return 0;
    while (a[i] != '\0' && b[i] != '\0' && a[i] == b[i]) ++i;
    return a[i] == '\0' && b[i] == '\0';
}
static int digest_equal(const uint8_t *a, const uint8_t *b) {
    uint8_t diff = 0u; size_t i;
    for (i = 0u; i < DRN_FWRA_DIFF_SHA256_SIZE; ++i) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0u;
}
static size_t find_id(const drn_fwra_semantic_item_t *items, size_t count,
                      const char *id, size_t *matches) {
    size_t i, found = 0u, index = 0u;
    for (i = 0u; i < count; ++i) if (id_equal(items[i].id, id)) { ++found; index = i; }
    if (matches) *matches = found;
    return index;
}
int drn_fwra_compare_views(const drn_fwra_semantic_item_t *left, size_t left_count,
                           const drn_fwra_semantic_item_t *right, size_t right_count,
                           drn_fwra_diff_report_t *report) {
    size_t i, j, matches_left, matches_right;
    if (!report || (left_count && !left) || (right_count && !right) ||
        left_count > DRN_FWRA_DIFF_MAX_ITEMS || right_count > DRN_FWRA_DIFF_MAX_ITEMS)
        return -1;
    for (i = 0u; i < sizeof(*report); ++i) ((uint8_t *)report)[i] = 0u;
    for (i = 0u; i < left_count; ++i) {
        const drn_fwra_semantic_item_t *a = &left[i];
        size_t ri = find_id(right, right_count, a->id, &matches_right);
        size_t li = find_id(left, left_count, a->id, &matches_left);
        uint32_t bits = 0u;
        if (!a->id || a->id[0] == '\0') bits |= DRN_FWRA_DIFF_ID_MISSING_LEFT;
        if (matches_left > 1u || matches_right > 1u) bits |= DRN_FWRA_DIFF_DUPLICATE_ID;
        if (matches_right == 0u) bits |= DRN_FWRA_DIFF_ID_MISSING_RIGHT;
        else {
            const drn_fwra_semantic_item_t *b = &right[ri];
            if (a->offset != b->offset) bits |= DRN_FWRA_DIFF_OFFSET;
            if (a->size != b->size) bits |= DRN_FWRA_DIFF_SIZE;
            if (!digest_equal(a->sha256, b->sha256)) bits |= DRN_FWRA_DIFF_HASH;
            if (a->flags != b->flags) bits |= DRN_FWRA_DIFF_FLAGS;
        }
        (void)li;
        if (bits) {
            drn_fwra_diff_entry_t *e;
            if (report->entry_count >= DRN_FWRA_DIFF_MAX_ITEMS) return -2;
            e = &report->entries[report->entry_count++];
            e->id = a->id; e->differences = bits; e->left_index = i;
            e->right_index = matches_right ? ri : (size_t)-1;
            report->differing_items++;
        } else report->identical_items++;
    }
    for (j = 0u; j < right_count; ++j) {
        size_t left_matches, right_matches, k;
        int earlier_same_id = 0;
        (void)find_id(left, left_count, right[j].id, &left_matches);
        (void)find_id(right, right_count, right[j].id, &right_matches);
        if (left_matches != 0u) continue; /* Already reported by the left pass. */
        for (k = 0u; k < j; ++k) {
            if (id_equal(right[k].id, right[j].id)) {
                earlier_same_id = 1;
                break;
            }
        }
        if (earlier_same_id) continue;
        if (report->entry_count >= DRN_FWRA_DIFF_MAX_ITEMS) return -2;
        {
            drn_fwra_diff_entry_t *e = &report->entries[report->entry_count++];
            e->id = right[j].id;
            e->differences = DRN_FWRA_DIFF_ID_MISSING_LEFT |
                (right_matches > 1u ? DRN_FWRA_DIFF_DUPLICATE_ID : 0u);
            e->left_index = (size_t)-1;
            e->right_index = j;
            report->differing_items++;
        }
    }
    return 0;
}
