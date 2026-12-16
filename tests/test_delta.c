#include "drn_fwra_delta.h"

#include <stdio.h>
#include <string.h>

static unsigned failures;
#define CHECK(x) do { if (!(x)) { \
    (void)printf("FAIL:%d: %s\n", __LINE__, #x); ++failures; \
} } while (0)

static const drn_fwra_delta_entry_t *find_entry(
    const drn_fwra_delta_report_t *report, const char *id)
{
    size_t i;
    for (i = 0u; i < report->entry_count; ++i) {
        if (report->entries[i].component_id != NULL &&
            strcmp(report->entries[i].component_id, id) == 0)
            return &report->entries[i];
    }
    return NULL;
}

static void fill(drn_fwra_artifact_t *a, const char *id, uint64_t version,
                 uint64_t counter, uint8_t hash_byte)
{
    size_t i;
    a->name = id;
    a->component_id = id;
    a->target_family = "board-x";
    a->hardware_revision_min = 1u;
    a->hardware_revision_max = 4u;
    a->version = version;
    a->security_counter = counter;
    a->payload_offset = 16u;
    a->payload_size = 32u;
    a->slot_group = "main";
    a->slot = DRN_FWRA_SLOT_A;
    for (i = 0u; i < DRN_FWRA_SHA256_SIZE; ++i)
        a->expected_sha256[i] = hash_byte;
}

static void test_added_removed_changed_and_rollback(void)
{
    drn_fwra_artifact_t old_items[3] = {{0}};
    drn_fwra_artifact_t new_items[3] = {{0}};
    drn_fwra_release_t old_release = {0}, new_release = {0};
    drn_fwra_delta_report_t report;
    const drn_fwra_delta_entry_t *app;

    fill(&old_items[0], "boot", 4u, 10u, 0x11u);
    fill(&old_items[1], "app", 8u, 12u, 0x22u);
    fill(&old_items[2], "debug", 1u, 1u, 0x33u);
    fill(&new_items[0], "boot", 5u, 11u, 0x11u);
    fill(&new_items[1], "app", 7u, 9u, 0x44u);
    fill(&new_items[2], "radio", 1u, 1u, 0x55u);
    old_items[1].bootloader_abi_id = "boot-abi";
    old_items[1].bootloader_abi_version = 1u;
    new_items[1].bootloader_abi_id = "boot-abi";
    new_items[1].bootloader_abi_version = 2u;
    old_items[1].required_bootloader_abi_id = "old-abi";
    old_items[1].required_bootloader_abi_min = 1u;
    new_items[1].required_bootloader_abi_id = "new-abi";
    new_items[1].required_bootloader_abi_min = 2u;
    old_items[1].flash_layout_id = "layout-a";
    old_items[1].flash_layout_version = 1u;
    new_items[1].flash_layout_id = "layout-b";
    new_items[1].flash_layout_version = 2u;
    new_items[1].target_family = "board-y";
    new_items[1].hardware_revision_max = 5u;
    new_items[1].slot = DRN_FWRA_SLOT_B;
    old_release.artifacts = old_items; old_release.artifact_count = 3u;
    new_release.artifacts = new_items; new_release.artifact_count = 3u;

    CHECK(drn_fwra_compare_releases(&old_release, &new_release, &report) == DRN_FWRA_DELTA_OK);
    CHECK(report.comparison_complete == 1u);
    CHECK(report.added_components == 1u);
    CHECK(report.removed_components == 1u);
    CHECK(report.changed_components == 2u);
    CHECK(report.rollback_risks == 1u);
    app = find_entry(&report, "app");
    CHECK(app != NULL);
    CHECK((app->differences & DRN_FWRA_DELTA_F_VERSION_ROLLBACK) != 0u);
    CHECK((app->differences & DRN_FWRA_DELTA_F_SECURITY_ROLLBACK) != 0u);
    CHECK((app->differences & DRN_FWRA_DELTA_F_PAYLOAD_HASH_CHANGED) != 0u);
    CHECK((app->differences & DRN_FWRA_DELTA_F_TARGET_CHANGED) != 0u);
    CHECK((app->differences & DRN_FWRA_DELTA_F_HARDWARE_RANGE_CHANGED) != 0u);
    CHECK((app->differences & DRN_FWRA_DELTA_F_SLOT_CHANGED) != 0u);
    CHECK((app->differences & DRN_FWRA_DELTA_F_BOOT_ABI_CHANGED) != 0u);
    CHECK((app->differences & DRN_FWRA_DELTA_F_FLASH_LAYOUT_CHANGED) != 0u);
    CHECK(find_entry(&report, "radio") != NULL);
    CHECK(find_entry(&report, "debug") != NULL);
}

static void test_dependency_and_capability_delta_order_independent(void)
{
    drn_fwra_artifact_t old_item = {0}, new_item = {0};
    drn_fwra_dependency_t old_deps[2] = {{"boot", 1u, 0u}, {"radio", 2u, 0u}};
    drn_fwra_dependency_t new_deps[2] = {{"radio", 2u, 0u}, {"boot", 1u, 0u}};
    drn_fwra_capability_provide_t old_provides[2] = {{"crypto", 2u}, {"radio-api", 1u}};
    drn_fwra_capability_provide_t new_provides[2] = {{"radio-api", 1u}, {"crypto", 2u}};
    drn_fwra_capability_requirement_t old_requires[1] = {{"boot-api", 1u, 0u, "boot"}};
    drn_fwra_capability_requirement_t new_requires[1] = {{"boot-api", 1u, 0u, "boot"}};
    drn_fwra_release_t old_release = {0}, new_release = {0};
    drn_fwra_delta_report_t report;
    const drn_fwra_delta_entry_t *app;
    fill(&old_item, "app", 1u, 1u, 0x55u);
    fill(&new_item, "app", 1u, 1u, 0x55u);
    old_item.dependencies = old_deps; old_item.dependency_count = 2u;
    new_item.dependencies = new_deps; new_item.dependency_count = 2u;
    old_item.capabilities_provided = old_provides; old_item.capabilities_provided_count = 2u;
    new_item.capabilities_provided = new_provides; new_item.capabilities_provided_count = 2u;
    old_item.capabilities_required = old_requires; old_item.capabilities_required_count = 1u;
    new_item.capabilities_required = new_requires; new_item.capabilities_required_count = 1u;
    old_release.artifacts = &old_item; old_release.artifact_count = 1u;
    new_release.artifacts = &new_item; new_release.artifact_count = 1u;
    CHECK(drn_fwra_compare_releases(&old_release, &new_release, &report) == DRN_FWRA_DELTA_OK);
    CHECK(report.entry_count == 0u);
    new_deps[1].min_version = 2u;
    CHECK(drn_fwra_compare_releases(&old_release, &new_release, &report) == DRN_FWRA_DELTA_OK);
    app = find_entry(&report, "app");
    CHECK(app != NULL);
    if (app != NULL)
        CHECK((app->differences & DRN_FWRA_DELTA_F_DEPENDENCIES_CHANGED) != 0u);
    new_deps[1].min_version = 1u;
    new_provides[0].version = 3u;
    CHECK(drn_fwra_compare_releases(&old_release, &new_release, &report) == DRN_FWRA_DELTA_OK);
    app = find_entry(&report, "app");
    CHECK(app != NULL);
    if (app != NULL)
        CHECK((app->differences & DRN_FWRA_DELTA_F_CAPABILITIES_CHANGED) != 0u);
}

static void test_duplicate_and_invalid_metadata(void)
{
    drn_fwra_artifact_t old_items[2] = {{0}}, new_item = {0};
    drn_fwra_release_t old_release = {0}, new_release = {0};
    drn_fwra_delta_report_t report;
    fill(&old_items[0], "boot", 1u, 1u, 0x10u);
    fill(&old_items[1], "boot", 2u, 2u, 0x20u);
    fill(&new_item, "boot", 2u, 2u, 0x20u);
    old_release.artifacts = old_items; old_release.artifact_count = 2u;
    new_release.artifacts = &new_item; new_release.artifact_count = 1u;
    CHECK(drn_fwra_compare_releases(&old_release, &new_release, &report) == DRN_FWRA_DELTA_OK);
    CHECK(report.comparison_complete == 0u);
    CHECK((report.entries[0].differences & DRN_FWRA_DELTA_F_DUPLICATE_COMPONENT) != 0u);

    old_release.artifact_count = DRN_FWRA_MAX_ARTIFACTS + 1u;
    CHECK(drn_fwra_compare_releases(&old_release, &new_release, &report) == DRN_FWRA_DELTA_E_ARGUMENT);
}

static void test_incomplete_metadata_rejected_for_decisions(void)
{
    drn_fwra_artifact_t old_item = {0}, new_item = {0};
    drn_fwra_release_t old_release = {0}, new_release = {0};
    drn_fwra_delta_report_t report;
    fill(&old_item, "app", 1u, 1u, 0x11u);
    fill(&new_item, "app", 1u, 1u, 0x11u);
    old_item.dependency_count = 1u;
    old_item.dependencies = NULL;
    new_item.dependency_count = 1u;
    new_item.dependencies = NULL;
    old_release.artifacts = &old_item; old_release.artifact_count = 1u;
    new_release.artifacts = &new_item; new_release.artifact_count = 1u;
    CHECK(drn_fwra_compare_releases(&old_release, &new_release, &report) == DRN_FWRA_DELTA_OK);
    CHECK(report.comparison_complete == 0u);
    {
        const drn_fwra_delta_entry_t *entry = find_entry(&report, "app");
        CHECK(entry != NULL);
        if (entry != NULL)
            CHECK((entry->differences & DRN_FWRA_DELTA_F_INVALID_METADATA) != 0u);
    }
}

int main(void)
{
    test_added_removed_changed_and_rollback();
    test_dependency_and_capability_delta_order_independent();
    test_duplicate_and_invalid_metadata();
    test_incomplete_metadata_rejected_for_decisions();
    if (failures != 0u) return 1;
    (void)printf("DRN-FWRA delta: 4 test groups passed\n");
    return 0;
}
