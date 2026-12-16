#ifndef DRN_FWRA_LAYOUT_FDT_H
#define DRN_FWRA_LAYOUT_FDT_H

#include "drn_fwra_layout.h"
#include "drn_fwra_formats.h"

#ifdef __cplusplus
extern "C" {
#endif

#define DRN_FWRA_LAYOUT_FDT_MAX_TEXT 96u

typedef struct drn_fwra_layout_fdt_workspace {
    drn_fwra_partition_t partitions[DRN_FWRA_LAYOUT_MAX_PARTITIONS];
    char partition_ids[DRN_FWRA_LAYOUT_MAX_PARTITIONS][DRN_FWRA_LAYOUT_FDT_MAX_TEXT];
    char component_ids[DRN_FWRA_LAYOUT_MAX_PARTITIONS][DRN_FWRA_LAYOUT_FDT_MAX_TEXT];
    char slot_groups[DRN_FWRA_LAYOUT_MAX_PARTITIONS][DRN_FWRA_LAYOUT_FDT_MAX_TEXT];
    size_t partition_count;
} drn_fwra_layout_fdt_workspace_t;

/* Extracts the standard Device Tree "fixed-partitions" binding into a
 * caller-owned layout. The caller supplies the physical flash capacity and
 * layout identity because those are not reliably inferable from every DTB.
 * Supported #address-cells/#size-cells are 1 or 2; each partition must have
 * exactly one reg tuple. Optional DRN properties: drn,component-id,
 * drn,slot-group, drn,slot ("A"/"B"), drn,required, drn,recovery,
 * drn,alignment and drn,erase-block-size (32-bit cells). */
drn_fwra_parse_status_t drn_fwra_layout_from_fdt(
    const uint8_t *fdt, size_t fdt_size,
    const char *layout_id, uint64_t device_size, uint32_t layout_flags,
    drn_fwra_layout_fdt_workspace_t *workspace,
    drn_fwra_layout_t *layout,
    drn_fwra_fdt_summary_t *summary);

#ifdef __cplusplus
}
#endif
#endif
