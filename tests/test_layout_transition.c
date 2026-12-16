#include "drn_fwra_layout_transition.h"
#include <stdio.h>

static unsigned failures;
#define CHECK(x) do { if (!(x)) { (void)printf("FAIL:%d: %s\n", __LINE__, #x); ++failures; } } while (0)

static drn_fwra_layout_t make_layout(const char *id, drn_fwra_partition_t *parts,
                                     uint64_t device_size)
{
    drn_fwra_layout_t l = {0};
    l.layout_id = id;
    l.device_size = device_size;
    l.partitions = parts;
    l.partition_count = 3u;
    return l;
}

int main(void)
{
    drn_fwra_partition_t old_parts[3] = {0};
    drn_fwra_partition_t new_parts[3] = {0};
    drn_fwra_layout_t old_layout, new_layout;
    drn_fwra_layout_transition_report_t report;

    old_parts[0].partition_id = "boot"; old_parts[0].component_id = "boot";
    old_parts[0].offset = 0u; old_parts[0].size = 0x2000u;
    old_parts[0].alignment = 0x1000u; old_parts[0].erase_block_size = 0x1000u;
    old_parts[0].flags = DRN_FWRA_PARTITION_F_REQUIRED;
    old_parts[1].partition_id = "app-a"; old_parts[1].component_id = "app";
    old_parts[1].slot_group = "app"; old_parts[1].slot = DRN_FWRA_SLOT_A;
    old_parts[1].offset = 0x2000u; old_parts[1].size = 0x4000u;
    old_parts[1].alignment = 0x1000u; old_parts[1].erase_block_size = 0x1000u;
    old_parts[2].partition_id = "app-b"; old_parts[2].component_id = "app";
    old_parts[2].slot_group = "app"; old_parts[2].slot = DRN_FWRA_SLOT_B;
    old_parts[2].offset = 0x6000u; old_parts[2].size = 0x4000u;
    old_parts[2].alignment = 0x1000u; old_parts[2].erase_block_size = 0x1000u;
    old_layout = make_layout("layout-v1", old_parts, 0xa000u);

    for (size_t i = 0u; i < 3u; ++i) new_parts[i] = old_parts[i];
    new_layout = make_layout("layout-v1", new_parts, 0xa000u);
    CHECK(drn_fwra_compare_layout_transition(&old_layout, &new_layout, 0u, &report) == DRN_FWRA_OK);
    CHECK(report.comparison_complete == 1u && report.candidate_layout_valid == 1u);
    CHECK(report.transition_safe == 1u && report.finding_count == 0u);

    new_parts[1].offset = 0x3000u;
    CHECK(drn_fwra_compare_layout_transition(&old_layout, &new_layout, 0u, &report) == DRN_FWRA_OK);
    CHECK(report.requires_data_migration == 1u && report.possible_data_loss == 0u);
    CHECK(report.transition_safe == 0u);
    new_parts[1].offset = 0x3000u;
    new_parts[1].size = 0x3000u;
    CHECK(drn_fwra_compare_layout_transition(&old_layout, &new_layout,
        DRN_FWRA_LAYOUT_TRANSITION_F_REQUIRE_STABLE_REQUIRED |
        DRN_FWRA_LAYOUT_TRANSITION_F_REQUIRE_STABLE_AB, &report) == DRN_FWRA_OK);
    CHECK(report.moved_partitions == 1u && report.shrunk_partitions == 1u);
    CHECK(report.requires_data_migration == 1u && report.possible_data_loss == 1u);
    CHECK(report.transition_safe == 0u);
    {
        int found_ab = 0, found_shrink = 0;
        for (size_t i = 0u; i < report.finding_count; ++i) {
            if (report.findings[i].code == DRN_FWRA_LAYOUT_TRANSITION_F_AB_GEOMETRY_CHANGED)
                found_ab = 1;
            if (report.findings[i].code == DRN_FWRA_LAYOUT_TRANSITION_F_PARTITION_SHRUNK)
                found_shrink = 1;
        }
        CHECK(found_ab == 1 && found_shrink == 1);
    }

    /* A removed required partition is explicitly surfaced as a data-loss risk. */
    new_parts[0].partition_id = "boot-renamed";
    CHECK(drn_fwra_compare_layout_transition(&old_layout, &new_layout, 0u, &report) == DRN_FWRA_OK);
    {
        int found_required_remove = 0;
        for (size_t i = 0u; i < report.finding_count; ++i)
            if (report.findings[i].code == DRN_FWRA_LAYOUT_TRANSITION_F_REQUIRED_PARTITION_REMOVED)
                found_required_remove = 1;
        CHECK(found_required_remove == 1);
    }

    new_parts[0].partition_id = "boot";
    new_parts[0].size = 0x1000u;
    CHECK(drn_fwra_compare_layout_transition(&old_layout, &new_layout,
        DRN_FWRA_LAYOUT_TRANSITION_F_REQUIRE_STABLE_REQUIRED, &report) == DRN_FWRA_OK);
    {
        int found_required_shrink = 0;
        for (size_t i = 0u; i < report.finding_count; ++i)
            if (report.findings[i].code == DRN_FWRA_LAYOUT_TRANSITION_F_REQUIRED_PARTITION_SHRUNK)
                found_required_shrink = 1;
        CHECK(found_required_shrink == 1);
    }
    new_parts[0].size = old_parts[0].size;
    new_parts[2].partition_id = "app-a"; /* Duplicate ID in candidate. */
    CHECK(drn_fwra_compare_layout_transition(&old_layout, &new_layout, 0u, &report) == DRN_FWRA_OK);
    CHECK(report.comparison_complete == 0u && report.candidate_layout_valid == 0u);
    if (failures != 0u) return 1;
    (void)printf("DRN-FWRA layout transition: 4 scenarios passed\n");
    return 0;
}
