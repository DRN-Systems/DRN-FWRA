#include "drn_fwra_layout_transition.h"
#include <stdio.h>

int main(void)
{
    drn_fwra_partition_t old_parts[2] = {0};
    drn_fwra_partition_t new_parts[2] = {0};
    drn_fwra_layout_t old_layout = {0}, new_layout = {0};
    drn_fwra_layout_transition_report_t report;
    size_t i;

    old_parts[0].partition_id = "boot";
    old_parts[0].component_id = "bootloader";
    old_parts[0].offset = 0u; old_parts[0].size = 0x20000u;
    old_parts[0].alignment = 0x1000u; old_parts[0].erase_block_size = 0x1000u;
    old_parts[0].flags = DRN_FWRA_PARTITION_F_REQUIRED;
    old_parts[1].partition_id = "app";
    old_parts[1].component_id = "application";
    old_parts[1].offset = 0x20000u; old_parts[1].size = 0x60000u;
    old_parts[1].alignment = 0x1000u; old_parts[1].erase_block_size = 0x1000u;
    new_parts[0] = old_parts[0]; new_parts[1] = old_parts[1];
    new_parts[1].offset = 0x30000u; new_parts[1].size = 0x50000u;
    old_layout.layout_id = "board-layout-v1"; old_layout.device_size = 0x80000u;
    old_layout.partitions = old_parts; old_layout.partition_count = 2u;
    new_layout.layout_id = "board-layout-v2"; new_layout.device_size = 0x80000u;
    new_layout.partitions = new_parts; new_layout.partition_count = 2u;

    if (drn_fwra_compare_layout_transition(&old_layout, &new_layout,
        DRN_FWRA_LAYOUT_TRANSITION_F_REQUIRE_STABLE_REQUIRED, &report) != DRN_FWRA_OK)
        return 2;
    (void)printf("complete=%u safe=%u migrate=%u possible_data_loss=%u findings=%zu\n",
        report.comparison_complete, report.transition_safe,
        report.requires_data_migration, report.possible_data_loss, report.finding_count);
    for (i = 0u; i < report.finding_count; ++i)
        (void)printf("finding[%zu]=%u partition=%s\n", i,
            (unsigned)report.findings[i].code,
            report.findings[i].partition_id != NULL ? report.findings[i].partition_id : "<layout>");
    return 0;
}
