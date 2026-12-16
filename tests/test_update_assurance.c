#include "drn_fwra_simulate.h"

#include <stdio.h>
#include <string.h>

static unsigned failures;
#define CHECK(x) do { if (!(x)) { \
    (void)printf("FAIL:%d: %s\n", __LINE__, #x); ++failures; \
} } while (0)

static void fill_artifact(drn_fwra_artifact_t *artifact, const char *id,
                          const uint8_t *container, size_t offset,
                          uint64_t version, uint64_t counter)
{
    artifact->name = id;
    artifact->component_id = id;
    artifact->target_family = "board-z";
    artifact->hardware_revision_min = 2u;
    artifact->hardware_revision_max = 5u;
    artifact->version = version;
    artifact->security_counter = counter;
    artifact->payload_offset = (uint64_t)offset;
    artifact->payload_size = 16u;
    artifact->slot_group = "main";
    artifact->slot = DRN_FWRA_SLOT_A;
    drn_fwra_sha256(container + offset, 16u, artifact->expected_sha256);
}

static void fixture(drn_fwra_release_t *installed,
                    drn_fwra_release_t *candidate,
                    drn_fwra_artifact_t old_items[2],
                    drn_fwra_artifact_t new_items[2],
                    drn_fwra_dependency_t *app_dependency,
                    uint8_t old_container[64], uint8_t new_container[64])
{
    size_t i;
    for (i = 0u; i < 64u; ++i) {
        old_container[i] = (uint8_t)(i + 1u);
        new_container[i] = (uint8_t)(i + 2u);
    }
    fill_artifact(&old_items[0], "boot", old_container, 0u, 1u, 10u);
    fill_artifact(&old_items[1], "app", old_container, 32u, 1u, 10u);
    fill_artifact(&new_items[0], "boot", new_container, 0u, 2u, 11u);
    fill_artifact(&new_items[1], "app", new_container, 32u, 2u, 11u);
    new_items[0].bootloader_abi_id = "boot-abi";
    new_items[0].bootloader_abi_version = 2u;
    new_items[0].flash_layout_id = "layout-a";
    new_items[0].flash_layout_version = 1u;
    new_items[1].required_bootloader_abi_id = "boot-abi";
    new_items[1].required_bootloader_abi_min = 2u;
    new_items[1].required_bootloader_abi_max = 3u;
    new_items[1].flash_layout_id = "layout-a";
    new_items[1].flash_layout_version = 1u;
    new_items[1].dependencies = app_dependency;
    new_items[1].dependency_count = app_dependency == NULL ? 0u : 1u;
    installed->container = old_container;
    installed->container_size = 64u;
    installed->artifacts = old_items;
    installed->artifact_count = 2u;
    candidate->container = new_container;
    candidate->container_size = 64u;
    candidate->artifacts = new_items;
    candidate->artifact_count = 2u;
}

static void test_sbom_correlation(void)
{
    uint8_t container[64] = {0};
    drn_fwra_artifact_t artifacts[2] = {{0}};
    drn_fwra_dependency_t app_deps[1] = {{"boot", 1u, 0u}};
    const char *sbom_app_deps[1] = {"boot"};
    drn_fwra_sbom_component_t components[2] = {{0}};
    drn_fwra_sbom_t sbom = {0};
    drn_fwra_release_t release = {0};
    drn_fwra_sbom_report_t report;
    size_t i;
    for (i = 0u; i < sizeof(container); ++i) container[i] = (uint8_t)(0xa0u + i);
    fill_artifact(&artifacts[0], "boot", container, 0u, 2u, 7u);
    fill_artifact(&artifacts[1], "app", container, 32u, 3u, 8u);
    artifacts[1].dependencies = app_deps;
    artifacts[1].dependency_count = 1u;
    components[0].component_id = "boot";
    components[0].version = 2u;
    components[0].hash_algorithm = "SHA256";
    components[0].hash = artifacts[0].expected_sha256;
    components[0].hash_size = DRN_FWRA_SHA256_SIZE;
    components[1].component_id = "app";
    components[1].version = 3u;
    components[1].hash_algorithm = "SHA-256";
    components[1].hash = artifacts[1].expected_sha256;
    components[1].hash_size = DRN_FWRA_SHA256_SIZE;
    components[1].dependencies = sbom_app_deps;
    components[1].dependency_count = 1u;
    sbom.source_format = DRN_FWRA_SBOM_FORMAT_CYCLONEDX;
    sbom.document_id = "urn:example:sbom:release-2";
    sbom.components = components;
    sbom.component_count = 2u;
    release.container = container;
    release.container_size = sizeof(container);
    release.artifacts = artifacts;
    release.artifact_count = 2u;
    CHECK(drn_fwra_correlate_sbom(&release, &sbom,
        DRN_FWRA_SBOM_F_REQUIRE_SHA256 |
        DRN_FWRA_SBOM_F_REQUIRE_DEPENDENCY_PARITY |
        DRN_FWRA_SBOM_F_REQUIRE_ALL_RELEASE_COMPONENTS,
        &report) == DRN_FWRA_OK);
    CHECK(report.correlation_complete == 1u);
    CHECK(report.consistent == 1u);
    CHECK(report.matched_components == 2u);
    CHECK(report.verified_hashes == 2u);
    components[1].hash = components[0].hash;
    CHECK(drn_fwra_correlate_sbom(&release, &sbom,
        DRN_FWRA_SBOM_F_REQUIRE_SHA256, &report) == DRN_FWRA_OK);
    CHECK(report.consistent == 0u);
}

static void test_compatibility_and_layout_transition(void)
{
    uint8_t old_container[64], new_container[64];
    drn_fwra_artifact_t old_items[2] = {{0}}, new_items[2] = {{0}};
    drn_fwra_dependency_t app_dep = {"boot", 1u, 0u};
    drn_fwra_release_t installed = {0}, candidate = {0};
    drn_fwra_update_target_t target = {0};
    drn_fwra_compat_report_t report;
    fixture(&installed, &candidate, old_items, new_items, &app_dep,
            old_container, new_container);
    target.target_family = "board-z";
    target.hardware_revision = 3u;
    target.minimum_security_counter = 10u;
    target.installed_release = &installed;
    target.current_bootloader_abi_id = "boot-abi";
    target.current_bootloader_abi_version = 1u;
    target.current_flash_layout_id = "layout-a";
    target.current_flash_layout_version = 1u;
    target.flags = DRN_FWRA_UPDATE_F_REQUIRE_BOOTLOADER_ABI |
                   DRN_FWRA_UPDATE_F_REQUIRE_FLASH_LAYOUT;
    CHECK(drn_fwra_check_update_compatibility(&candidate, &target, &report) == DRN_FWRA_OK);
    CHECK(report.compatible == 1u);
    new_items[1].version = 0u;
    CHECK(drn_fwra_check_update_compatibility(&candidate, &target, &report) == DRN_FWRA_OK);
    CHECK(report.compatible == 0u);
    new_items[1].version = old_items[1].version + 1u;
    new_items[1].flash_layout_id = "layout-b";
    target.flags |= DRN_FWRA_UPDATE_F_ALLOW_LAYOUT_TRANSITION |
                    DRN_FWRA_UPDATE_F_LAYOUT_CHANGE_REQUIRES_RECOVERY;
    CHECK(drn_fwra_check_update_compatibility(&candidate, &target, &report) == DRN_FWRA_OK);
    CHECK(report.layout_transition == 1u);
    CHECK(report.compatible == 0u); /* Layout change lacks recovery artifact. */
}

static void test_simulation_dependency_impact(void)
{
    uint8_t old_container[64], new_container[64];
    drn_fwra_artifact_t old_items[2] = {{0}}, new_items[2] = {{0}};
    drn_fwra_release_t installed = {0}, candidate = {0};
    drn_fwra_update_target_t target = {0};
    drn_fwra_policy_t policy = {0};
    drn_fwra_release_profile_t profile = {0};
    drn_fwra_sbom_component_t sbom_components[2] = {{0}};
    drn_fwra_sbom_t sbom = {0};
    drn_fwra_update_simulation_t simulation;
    fixture(&installed, &candidate, old_items, new_items, NULL,
            old_container, new_container);
    /* Only the bootloader changes. The app's ABI requirement stays the same,
     * so the simulation must mark it affected through the ABI provider edge. */
    old_items[0].bootloader_abi_id = "boot-abi";
    old_items[0].bootloader_abi_version = 1u;
    old_items[0].flash_layout_id = "layout-a";
    old_items[0].flash_layout_version = 1u;
    new_items[0].bootloader_abi_id = "boot-abi";
    new_items[0].bootloader_abi_version = 2u;
    old_items[1].required_bootloader_abi_id = "boot-abi";
    old_items[1].required_bootloader_abi_min = 1u;
    old_items[1].required_bootloader_abi_max = 2u;
    old_items[1].flash_layout_id = "layout-a";
    old_items[1].flash_layout_version = 1u;
    new_items[1].required_bootloader_abi_min = 1u;
    new_items[1].required_bootloader_abi_max = 2u;
    new_items[1].version = old_items[1].version;
    new_items[1].security_counter = old_items[1].security_counter;
    (void)memcpy(new_container + 32u, old_container + 32u, 16u);
    (void)memcpy(new_items[1].expected_sha256, old_items[1].expected_sha256,
                 DRN_FWRA_SHA256_SIZE);
    old_items[1].flash_layout_id = "layout-a";
    old_items[1].flash_layout_version = 1u;
    target.target_family = "board-z";
    target.hardware_revision = 3u;
    target.minimum_security_counter = 10u;
    target.current_bootloader_abi_id = "boot-abi";
    target.current_bootloader_abi_version = 1u;
    target.current_flash_layout_id = "layout-a";
    target.current_flash_layout_version = 1u;
    policy.target_family = "board-z";
    policy.hardware_revision = 3u;
    policy.minimum_security_counter = 10u;
    sbom_components[0].component_id = "boot";
    sbom_components[0].version = 2u;
    sbom_components[0].hash_algorithm = "SHA256";
    sbom_components[0].hash = new_items[0].expected_sha256;
    sbom_components[0].hash_size = DRN_FWRA_SHA256_SIZE;
    sbom_components[1].component_id = "app";
    sbom_components[1].version = new_items[1].version;
    sbom_components[1].hash_algorithm = "SHA256";
    sbom_components[1].hash = new_items[1].expected_sha256;
    sbom_components[1].hash_size = DRN_FWRA_SHA256_SIZE;
    sbom_components[1].dependencies = NULL; /* ABI edge is the dependency in this test. */
    sbom_components[1].dependency_count = 0u;
    sbom.components = sbom_components;
    sbom.component_count = 2u;
    CHECK(drn_fwra_simulate_update(&installed, &candidate, &target, &policy,
        &profile, &sbom,
        DRN_FWRA_SBOM_F_REQUIRE_SHA256 |
        DRN_FWRA_SBOM_F_REQUIRE_DEPENDENCY_PARITY |
        DRN_FWRA_SBOM_F_REQUIRE_ALL_RELEASE_COMPONENTS,
        &simulation) == DRN_FWRA_OK);
    CHECK(simulation.simulation_complete == 1u);
    CHECK(simulation.can_apply == 1u);
    CHECK(simulation.affected_order_valid == 1u);
    CHECK(simulation.affected_count == 2u);
    CHECK(simulation.delta.entry_count == 1u); /* only boot changed */
    CHECK(simulation.affected_artifacts[0] == 0u); /* boot first */
    CHECK(simulation.affected_artifacts[1] == 1u); /* ABI-dependent app */
}


static void test_simulation_capability_impact(void)
{
    uint8_t old_container[64], new_container[64];
    drn_fwra_artifact_t old_items[2] = {{0}}, new_items[2] = {{0}};
    drn_fwra_release_t installed = {0}, candidate = {0};
    drn_fwra_update_target_t target = {0};
    drn_fwra_policy_t policy = {0};
    drn_fwra_release_profile_t profile = {0};
    drn_fwra_capability_provide_t old_provide = {"storage-api", 1u};
    drn_fwra_capability_provide_t new_provide = {"storage-api", 2u};
    drn_fwra_capability_requirement_t requirement = {"storage-api", 1u, 2u, "boot"};
    drn_fwra_update_simulation_t simulation;

    fixture(&installed, &candidate, old_items, new_items, NULL,
            old_container, new_container);
    /* Isolate the capability edge: the app has no component dependency array
     * and no bootloader ABI requirement. Only its provider changes. */
    old_items[0].capabilities_provided = &old_provide;
    old_items[0].capabilities_provided_count = 1u;
    new_items[0].capabilities_provided = &new_provide;
    new_items[0].capabilities_provided_count = 1u;
    new_items[1].required_bootloader_abi_id = NULL;
    new_items[1].required_bootloader_abi_min = 0u;
    new_items[1].required_bootloader_abi_max = 0u;
    old_items[1].required_bootloader_abi_id = NULL;
    old_items[1].required_bootloader_abi_min = 0u;
    old_items[1].required_bootloader_abi_max = 0u;
    old_items[0].flash_layout_id = "layout-a";
    old_items[0].flash_layout_version = 1u;
    old_items[1].flash_layout_id = "layout-a";
    old_items[1].flash_layout_version = 1u;
    old_items[1].capabilities_required = &requirement;
    old_items[1].capabilities_required_count = 1u;
    new_items[1].capabilities_required = &requirement;
    new_items[1].capabilities_required_count = 1u;
    new_items[1].version = old_items[1].version;
    new_items[1].security_counter = old_items[1].security_counter;
    (void)memcpy(new_container + 32u, old_container + 32u, 16u);
    (void)memcpy(new_items[1].expected_sha256, old_items[1].expected_sha256,
                 DRN_FWRA_SHA256_SIZE);

    target.target_family = "board-z";
    target.hardware_revision = 3u;
    target.minimum_security_counter = 10u;
    policy.target_family = "board-z";
    policy.hardware_revision = 3u;
    policy.minimum_security_counter = 10u;

    CHECK(drn_fwra_simulate_update(&installed, &candidate, &target, &policy,
        &profile, NULL, 0u, &simulation) == DRN_FWRA_OK);
    CHECK(simulation.simulation_complete == 1u);
    CHECK(simulation.affected_order_valid == 1u);
    CHECK(simulation.delta.entry_count == 1u);
    CHECK(simulation.affected_count == 2u);
    CHECK(simulation.affected_artifacts[0] == 0u); /* provider first */
    CHECK(simulation.affected_artifacts[1] == 1u); /* capability consumer */
}

static void test_boot_abi_ordering(void)
{
    uint8_t container[64] = {0};
    drn_fwra_artifact_t items[2] = {{0}};
    drn_fwra_release_t release = {0};
    drn_fwra_policy_t policy = {0};
    drn_fwra_release_profile_t profile = {0};
    drn_fwra_release_plan_report_t report;
    size_t i;
    for (i = 0u; i < sizeof(container); ++i) container[i] = (uint8_t)(0x30u + i);
    fill_artifact(&items[0], "app", container, 0u, 2u, 5u);
    fill_artifact(&items[1], "boot", container, 32u, 2u, 5u);
    items[0].required_bootloader_abi_id = "boot-abi";
    items[0].required_bootloader_abi_min = 2u;
    items[1].bootloader_abi_id = "boot-abi";
    items[1].bootloader_abi_version = 2u;
    release.container = container;
    release.container_size = sizeof(container);
    release.artifacts = items;
    release.artifact_count = 2u;
    policy.target_family = "board-z";
    policy.hardware_revision = 3u;
    policy.minimum_security_counter = 1u;
    CHECK(drn_fwra_audit_release_profile(&release, &policy, &profile, &report) == DRN_FWRA_OK);
    CHECK(report.audit.error_count == 0u);
    CHECK(report.dependency_graph_complete == 1u);
    CHECK(report.install_order_count == 2u);
    CHECK(report.install_order[0] == 1u); /* provider bootloader first */
    CHECK(report.install_order[1] == 0u); /* ABI consumer second */

    /* Two artifacts cannot mutually provide the ABI they require. */
    items[1].required_bootloader_abi_id = "app-abi";
    items[1].required_bootloader_abi_min = 1u;
    items[0].bootloader_abi_id = "app-abi";
    items[0].bootloader_abi_version = 1u;
    CHECK(drn_fwra_audit_release_profile(&release, &policy, &profile, &report) == DRN_FWRA_OK);
    CHECK(report.dependency_graph_complete == 0u);
}

static int has_finding(const drn_fwra_report_t *report, drn_fwra_finding_code_t code)
{
    size_t i;
    for (i = 0u; i < report->finding_count; ++i)
        if (report->findings[i].code == code) return 1;
    return 0;
}

static void test_ambiguous_boot_abi_providers(void)
{
    uint8_t container[96] = {0};
    drn_fwra_artifact_t items[3] = {{0}};
    drn_fwra_release_t release = {0};
    drn_fwra_policy_t policy = {0};
    drn_fwra_release_profile_t profile = {0};
    drn_fwra_release_plan_report_t report;
    size_t i;
    for (i = 0u; i < sizeof(container); ++i) container[i] = (uint8_t)(0x50u + i);
    fill_artifact(&items[0], "app", container, 0u, 1u, 2u);
    fill_artifact(&items[1], "boot-a", container, 32u, 1u, 2u);
    fill_artifact(&items[2], "boot-b", container, 64u, 1u, 2u);
    items[0].required_bootloader_abi_id = "boot-abi";
    items[0].required_bootloader_abi_min = 1u;
    items[1].bootloader_abi_id = "boot-abi";
    items[1].bootloader_abi_version = 1u;
    items[2].bootloader_abi_id = "boot-abi";
    items[2].bootloader_abi_version = 2u;
    release.container = container;
    release.container_size = sizeof(container);
    release.artifacts = items;
    release.artifact_count = 3u;
    policy.target_family = "board-z";
    policy.hardware_revision = 3u;
    policy.minimum_security_counter = 1u;
    CHECK(drn_fwra_audit_release_profile(&release, &policy, &profile, &report) == DRN_FWRA_OK);
    CHECK(report.dependency_graph_complete == 0u);
    CHECK(has_finding(&report.audit, DRN_FWRA_F_BOOT_ABI_AMBIGUOUS));
}

int main(void)
{
    test_sbom_correlation();
    test_compatibility_and_layout_transition();
    test_simulation_dependency_impact();
    test_simulation_capability_impact();
    test_boot_abi_ordering();
    test_ambiguous_boot_abi_providers();
    if (failures != 0u) return 1;
    (void)printf("DRN-FWRA update assurance: 6 test groups passed\n");
    return 0;
}
