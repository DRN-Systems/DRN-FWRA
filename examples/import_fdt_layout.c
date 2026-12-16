#include "drn_fwra_layout_fdt.h"
#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv)
{
    FILE *f;
    long file_size;
    uint8_t *blob;
    drn_fwra_layout_fdt_workspace_t *workspace;
    drn_fwra_layout_t layout;
    drn_fwra_layout_report_t report;
    drn_fwra_fdt_summary_t summary;
    drn_fwra_parse_status_t st;
    uint64_t device_size;
    size_t i;
    if (argc != 3) {
        (void)fprintf(stderr, "usage: %s <board.dtb> <flash-size-hex>\n", argv[0]);
        return 2;
    }
    device_size = (uint64_t)strtoull(argv[2], NULL, 0);
    if (device_size == 0u) return 2;
    f = fopen(argv[1], "rb");
    if (f == NULL || fseek(f, 0, SEEK_END) != 0 || (file_size = ftell(f)) <= 0 ||
        fseek(f, 0, SEEK_SET) != 0) {
        if (f != NULL) (void)fclose(f);
        return 2;
    }
    blob = (uint8_t *)malloc((size_t)file_size);
    workspace = (drn_fwra_layout_fdt_workspace_t *)malloc(sizeof(*workspace));
    if (blob == NULL || workspace == NULL) {
        free(blob); free(workspace); (void)fclose(f); return 2;
    }
    if (fread(blob, 1u, (size_t)file_size, f) != (size_t)file_size) {
        free(blob); free(workspace); (void)fclose(f); return 2;
    }
    (void)fclose(f);
    st = drn_fwra_layout_from_fdt(blob, (size_t)file_size, "device-tree-layout",
        device_size, DRN_FWRA_LAYOUT_F_REQUIRE_AB_PAIRS |
        DRN_FWRA_LAYOUT_F_REJECT_GAPS, workspace, &layout, &summary);
    if (st != DRN_FWRA_PARSE_OK) {
        (void)fprintf(stderr, "FDT layout extraction failed: %d\n", (int)st);
        free(blob); free(workspace); return 1;
    }
    for (i = 0u; i < layout.partition_count; ++i) {
        const drn_fwra_partition_t *p = &layout.partitions[i];
        (void)printf("%s offset=0x%llx size=0x%llx component=%s slot=%u\n",
            p->partition_id, (unsigned long long)p->offset,
            (unsigned long long)p->size,
            p->component_id != NULL ? p->component_id : "(unmapped)", p->slot);
    }
    if (drn_fwra_audit_flash_layout(&layout, NULL, &report) != DRN_FWRA_OK) {
        free(blob); free(workspace); return 1;
    }
    (void)printf("layout_valid=%u partitions=%zu findings=%zu\n",
        layout.partition_count != 0u && report.layout_valid != 0u,
        report.checked_partitions, report.finding_count);
    free(blob); free(workspace);
    return report.layout_valid != 0u ? 0 : 1;
}
