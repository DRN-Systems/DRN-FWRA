#ifndef DRN_FWRA_DIFF_H
#define DRN_FWRA_DIFF_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DRN_FWRA_DIFF_MAX_ITEMS 64u
#define DRN_FWRA_DIFF_ID_MAX 96u
#define DRN_FWRA_DIFF_SHA256_SIZE 32u

enum {
    DRN_FWRA_DIFF_ID_MISSING_LEFT  = 1u << 0,
    DRN_FWRA_DIFF_ID_MISSING_RIGHT = 1u << 1,
    DRN_FWRA_DIFF_OFFSET           = 1u << 2,
    DRN_FWRA_DIFF_SIZE             = 1u << 3,
    DRN_FWRA_DIFF_HASH             = 1u << 4,
    DRN_FWRA_DIFF_FLAGS            = 1u << 5,
    DRN_FWRA_DIFF_DUPLICATE_ID     = 1u << 6
};

typedef struct drn_fwra_semantic_item {
    const char *id;
    uint64_t offset;
    uint64_t size;
    uint32_t flags;
    uint8_t sha256[DRN_FWRA_DIFF_SHA256_SIZE];
} drn_fwra_semantic_item_t;

typedef struct drn_fwra_diff_entry {
    const char *id;
    uint32_t differences;
    size_t left_index;
    size_t right_index;
} drn_fwra_diff_entry_t;

typedef struct drn_fwra_diff_report {
    drn_fwra_diff_entry_t entries[DRN_FWRA_DIFF_MAX_ITEMS];
    size_t entry_count;
    size_t identical_items;
    size_t differing_items;
} drn_fwra_diff_report_t;

/* Compares normalized inventories exported by two independent parsers.
 * This detects semantic disagreement; it does not prove either parser correct. */
int drn_fwra_compare_views(const drn_fwra_semantic_item_t *left, size_t left_count,
                           const drn_fwra_semantic_item_t *right, size_t right_count,
                           drn_fwra_diff_report_t *report);

#ifdef __cplusplus
}
#endif
#endif
