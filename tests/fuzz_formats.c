#include "drn_fwra_formats.h"
#include "drn_fwra_uefi.h"
#include "drn_fwra_tuf.h"
#include "drn_fwra_fit_verify.h"
#include "drn_fwra.h"
#include "drn_fwra_delta.h"
#include "drn_fwra_manifest.h"
#include "drn_fwra_simulate.h"
#include "drn_fwra_sbom_json.h"
#include "drn_fwra_elf_abi.h"
#include "drn_fwra_dwarf.h"
#include "drn_fwra_binary_sbom.h"
#include "drn_fwra_layout.h"
#include "drn_fwra_layout_fdt.h"
#include "drn_fwra_layout_transition.h"
#include <string.h>

/* The fuzzer is single-threaded by default. Static workspaces keep this
 * allocation-free core exercised without large per-input stack frames. */
static drn_fwra_tuf_workspace_t g_tuf_workspace;
static drn_fwra_tuf_root_t g_tuf_root;
static drn_fwra_tuf_state_t g_tuf_state;
static uint8_t g_tuf_state_wire[DRN_FWRA_TUF_STATE_WIRE_MAX];
static drn_fwra_tuf_report_t g_tuf_report;
static drn_fwra_tuf_report_t g_delegated_report;
static drn_fwra_tuf_delegation_trust_t g_delegated_trust;
static drn_fwra_tuf_repository_report_t g_repository_report;
static drn_fwra_uefi_capsule_t g_uefi_capsule;
static drn_fwra_mcuboot_image_t g_mcuboot;
static drn_fwra_fit_result_t g_fit;
static drn_fwra_fdt_summary_t g_fdt;
static drn_fwra_fit_verify_result_t g_fit_verify;
static uint8_t g_fit_message[DRN_FWRA_FIT_SIGNED_MESSAGE_MAX];
static uint8_t g_policy_container[32];
static drn_fwra_artifact_t g_policy_artifacts[2];
static drn_fwra_dependency_t g_policy_dependencies[2];
static drn_fwra_component_rule_t g_policy_rules[2];
static drn_fwra_component_conflict_t g_policy_conflicts[1];
static drn_fwra_release_plan_report_t g_policy_report;
static drn_fwra_artifact_t g_delta_old[2];
static drn_fwra_artifact_t g_delta_new[2];
static drn_fwra_release_t g_delta_old_release;
static drn_fwra_release_t g_delta_new_release;
static drn_fwra_delta_report_t g_delta_report;
static drn_fwra_manifest_result_t g_manifest_result;
static drn_fwra_capability_provide_t g_fuzz_provided[1];
static drn_fwra_capability_requirement_t g_fuzz_required[1];
static drn_fwra_sbom_component_t g_sbom_components[2];
static drn_fwra_sbom_t g_sbom;
static drn_fwra_sbom_report_t g_sbom_report;
static drn_fwra_update_target_t g_update_target;
static drn_fwra_compat_report_t g_compat_report;
static drn_fwra_update_simulation_t g_update_simulation;
static drn_fwra_release_profile_t g_empty_profile;
static drn_fwra_sbom_json_workspace_t g_sbom_json_workspace;
static const drn_fwra_sbom_t *g_parsed_sbom;
static drn_fwra_elf_abi_workspace_t g_elf_abi_workspace;
static drn_fwra_elf_abi_report_t g_elf_abi_report;
static drn_fwra_dwarf_model_t g_dwarf_model;
static drn_fwra_dwarf_workspace_t g_dwarf_workspace;
static drn_fwra_dwarf_report_t g_dwarf_report;
static drn_fwra_binary_sbom_report_t g_binary_sbom_report;
static drn_fwra_sbom_component_t g_binary_sbom_component;
static drn_fwra_artifact_t g_binary_sbom_artifact;
static uint8_t g_binary_sbom_hash[DRN_FWRA_SHA256_SIZE];
static drn_fwra_layout_transition_report_t g_layout_transition_report;
static drn_fwra_partition_t g_layout_old_partitions[1];
static drn_fwra_partition_t g_layout_new_partitions[1];
static drn_fwra_layout_t g_layout_old, g_layout_new;
static drn_fwra_partition_t g_partitions[2];
static drn_fwra_layout_t g_layout;
static drn_fwra_layout_report_t g_layout_report;
static drn_fwra_layout_fdt_workspace_t g_layout_fdt_workspace;
static drn_fwra_layout_t g_layout_from_fdt;

/* Deliberately non-cryptographic FIT hash provider. It exists only to exercise
 * provider dispatch, digest-size checks and signed-message parser branches.
 * Never use it for release verification or production code. */
static int fuzz_fit_hash(void *context, const char *algorithm,
    const uint8_t *data, size_t data_size, uint8_t *digest,
    size_t digest_capacity, size_t *digest_size)
{
    uint8_t block[DRN_FWRA_SHA256_SIZE];
    size_t wanted, offset = 0u, round = 0u, i;
    (void)context;
    if (algorithm == NULL || digest == NULL || digest_size == NULL ||
        (data == NULL && data_size != 0u)) return 0;
    if (strcmp(algorithm, "sha256") == 0) wanted = 32u;
    else if (strcmp(algorithm, "sha384") == 0) wanted = 48u;
    else if (strcmp(algorithm, "sha512") == 0) wanted = 64u;
    else return 0;
    if (digest_capacity < wanted) return 0;
    while (offset < wanted) {
        uint8_t round_byte = (uint8_t)round;
        drn_fwra_sha256(data, data_size, block);
        for (i = 0u; i < sizeof(block); ++i)
            block[i] ^= (uint8_t)(round_byte + (uint8_t)(i * 29u));
        for (i = 0u; i < sizeof(block) && offset < wanted; ++i)
            digest[offset++] = block[i];
        ++round;
    }
    *digest_size = wanted;
    return 1;
}

/* Deliberately non-cryptographic callback. It exists only to reach TUF parser
 * and threshold-policy branches under fuzzing; never use it in a product. */
static int fuzz_accept_signature(void *context, const char *keytype,
    const char *scheme, const uint8_t *public_key, size_t public_key_size,
    const uint8_t *signature, size_t signature_size,
    const uint8_t *message, size_t message_size)
{
    (void)context;
    return keytype != NULL && scheme != NULL && public_key != NULL &&
           public_key_size != 0u && signature != NULL && signature_size != 0u &&
           message != NULL && message_size != 0u;
}

static int fuzz_manifest_accept(void *context, const uint8_t *message,
                                size_t message_size, const uint8_t *signature,
                                size_t signature_size, const char *key_id)
{
    (void)context;
    return message != NULL && message_size != 0u && signature != NULL &&
           signature_size != 0u && key_id != NULL && key_id[0] != '\0';
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    drn_fwra_tuf_status_t tuf_status;
    size_t message_size = 0u;
    drn_fwra_release_t policy_release;
    drn_fwra_policy_t policy_base;
    drn_fwra_release_profile_t policy_profile;
    size_t i;

    /* Exercise bounded DWARF4/5 ELF debug-info parsing. The parser must reject
     * unsupported unit types/forms explicitly and never infer an empty ABI
     * surface from an unsupported input. */
    (void)drn_fwra_dwarf_inspect_elf(data, size, &g_dwarf_model);
    if (size >= 4u && data[0] == 0x7fu && data[1] == 'E' &&
        data[2] == 'L' && data[3] == 'F') {
        (void)drn_fwra_dwarf_compare_elf(data, size, data, size,
                                        &g_dwarf_workspace, &g_dwarf_report);
    }

    /* Exercise the whole-release profile engine with bounded synthetic
     * metadata derived from the fuzz input. Payload hashes are recomputed so
     * the fuzzer reaches graph/profile logic as well as hash-mismatch paths. */
    for (i = 0u; i < sizeof(g_policy_container); ++i)
        g_policy_container[i] = size ? data[i % size] : 0u;
    for (i = 0u; i < 2u; ++i) {
        uint8_t version_byte = (size > i) ? data[i] : 1u;
        uint8_t counter_byte = (size > (i + 2u)) ? data[i + 2u] : 1u;
        const char *component_id = (i == 0u || size == 0u ||
            (data[0] & 0x02u) == 0u) ? (i == 0u ? "app" : "boot") : "app";
        g_policy_artifacts[i].name = (i == 0u) ? "app.bin" : "boot.bin";
        g_policy_artifacts[i].component_id = component_id;
        g_policy_artifacts[i].target_family = "fuzz-target";
        g_policy_artifacts[i].hardware_revision_min = 1u;
        g_policy_artifacts[i].hardware_revision_max = 4u;
        g_policy_artifacts[i].version = version_byte;
        g_policy_artifacts[i].security_counter = counter_byte;
        g_policy_artifacts[i].payload_offset = (uint64_t)(i * 16u);
        g_policy_artifacts[i].payload_size = 8u;
        drn_fwra_sha256(g_policy_container + (i * 16u), 8u,
                        g_policy_artifacts[i].expected_sha256);
        g_policy_artifacts[i].dependencies = NULL;
        g_policy_artifacts[i].dependency_count = 0u;
        g_policy_artifacts[i].capabilities_provided = NULL;
        g_policy_artifacts[i].capabilities_provided_count = 0u;
        g_policy_artifacts[i].capabilities_required = NULL;
        g_policy_artifacts[i].capabilities_required_count = 0u;
        g_policy_artifacts[i].bootloader_abi_id = NULL;
        g_policy_artifacts[i].bootloader_abi_version = 0u;
        g_policy_artifacts[i].required_bootloader_abi_id = NULL;
        g_policy_artifacts[i].required_bootloader_abi_min = 0u;
        g_policy_artifacts[i].required_bootloader_abi_max = 0u;
        g_policy_artifacts[i].flash_layout_id = NULL;
        g_policy_artifacts[i].flash_layout_version = 0u;
    }
    if ((size > 1u && (data[1] & 0x01u) != 0u) || size == 0u) {
        g_policy_dependencies[0].component_id =
            (size > 1u && (data[1] & 0x02u) != 0u) ? "app" : "boot";
        g_policy_dependencies[0].min_version = (size > 2u) ? data[2] : 1u;
        g_policy_dependencies[0].max_version = (size > 3u) ? data[3] : 0u;
        g_policy_artifacts[0].dependencies = &g_policy_dependencies[0];
        g_policy_artifacts[0].dependency_count = 1u;
    }
    policy_release.container = g_policy_container;
    policy_release.container_size = sizeof(g_policy_container);
    policy_release.artifacts = g_policy_artifacts;
    policy_release.artifact_count = 2u;
    policy_base.target_family = "fuzz-target";
    policy_base.hardware_revision = (size > 4u) ? data[4] : 2u;
    policy_base.minimum_security_counter = (size > 5u) ? data[5] : 0u;
    policy_base.flags = 0u;
    policy_base.verify_signature = NULL;
    policy_base.signature_context = NULL;
    g_policy_rules[0].component_id = "app";
    g_policy_rules[0].min_version = (size > 6u) ? data[6] : 0u;
    g_policy_rules[0].max_version = (size > 7u) ? data[7] : 0u;
    g_policy_rules[0].min_security_counter = (size > 8u) ? data[8] : 0u;
    g_policy_rules[0].flags = (size > 9u && (data[9] & 0x01u) != 0u) ?
        DRN_FWRA_COMPONENT_RULE_F_REQUIRED : 0u;
    g_policy_rules[1].component_id = "boot";
    g_policy_rules[1].min_version = 0u;
    g_policy_rules[1].max_version = 0u;
    g_policy_rules[1].min_security_counter = 0u;
    g_policy_rules[1].flags = (size > 9u && (data[9] & 0x02u) != 0u) ?
        DRN_FWRA_COMPONENT_RULE_F_FORBIDDEN : 0u;
    g_policy_conflicts[0].component_id_a = "app";
    g_policy_conflicts[0].component_id_b = "boot";
    policy_profile.rules = g_policy_rules;
    policy_profile.rule_count = 2u;
    policy_profile.conflicts = g_policy_conflicts;
    policy_profile.conflict_count = 1u;
    policy_profile.flags = (size > 10u && (data[10] & 0x01u) != 0u) ?
        DRN_FWRA_PROFILE_F_REJECT_UNLISTED_COMPONENTS : 0u;
    (void)drn_fwra_audit_release_profile(&policy_release, &policy_base,
                                         &policy_profile, &g_policy_report);

    /* Exercise capability edge resolution and release delta metadata using
     * fixed names with fuzz-derived versions, counters and digest bytes. */
    for (i = 0u; i < 2u; ++i) {
        size_t j;
        g_delta_old[i] = g_policy_artifacts[i];
        g_delta_new[i] = g_policy_artifacts[i];
        g_delta_old[i].component_id = (i == 0u) ? "app" : "boot";
        g_delta_new[i].component_id = g_delta_old[i].component_id;
        g_delta_old[i].name = (i == 0u) ? "app-old.bin" : "boot-old.bin";
        g_delta_new[i].name = (i == 0u) ? "app-new.bin" : "boot-new.bin";
        g_delta_old[i].version = (size > (12u + i)) ? data[12u + i] : 1u;
        g_delta_new[i].version = (size > (14u + i)) ? data[14u + i] : 2u;
        g_delta_old[i].security_counter = (size > (16u + i)) ? data[16u + i] : 1u;
        g_delta_new[i].security_counter = (size > (18u + i)) ? data[18u + i] : 2u;
        for (j = 0u; j < DRN_FWRA_SHA256_SIZE; ++j) {
            uint8_t old_byte = size ? data[(j + i) % size] : 0u;
            uint8_t new_byte = size ? data[(j + i + 1u) % size] : 1u;
            g_delta_old[i].expected_sha256[j] = old_byte;
            g_delta_new[i].expected_sha256[j] = new_byte;
        }
        g_delta_old[i].dependencies = NULL;
        g_delta_old[i].dependency_count = 0u;
        g_delta_new[i].dependencies = NULL;
        g_delta_new[i].dependency_count = 0u;
        g_delta_old[i].capabilities_provided = NULL;
        g_delta_old[i].capabilities_provided_count = 0u;
        g_delta_old[i].capabilities_required = NULL;
        g_delta_old[i].capabilities_required_count = 0u;
        g_delta_new[i].capabilities_provided = NULL;
        g_delta_new[i].capabilities_provided_count = 0u;
        g_delta_new[i].capabilities_required = NULL;
        g_delta_new[i].capabilities_required_count = 0u;
    }
    g_fuzz_provided[0].name = "boot-api";
    g_fuzz_provided[0].version = (size > 20u) ? data[20] : 1u;
    g_fuzz_required[0].name = "boot-api";
    g_fuzz_required[0].min_version = (size > 21u) ? data[21] : 1u;
    g_fuzz_required[0].max_version = (size > 22u) ? data[22] : 0u;
    g_fuzz_required[0].provider_component_id = "boot";
    g_delta_new[1].capabilities_provided = g_fuzz_provided;
    g_delta_new[1].capabilities_provided_count = 1u;
    g_delta_new[0].capabilities_required = g_fuzz_required;
    g_delta_new[0].capabilities_required_count = 1u;
    g_delta_old_release.artifacts = g_delta_old;
    g_delta_old_release.artifact_count = 2u;
    g_delta_new_release.artifacts = g_delta_new;
    g_delta_new_release.artifact_count = 2u;
    (void)drn_fwra_compare_releases(&g_delta_old_release,
                                    &g_delta_new_release, &g_delta_report);
    if (size != 0u) {
        (void)drn_fwra_verify_signed_manifest(data, size, data, size,
            "fuzz-manifest-key", fuzz_manifest_accept, NULL, &g_manifest_result);
    }

    /* Exercise normalized SBOM correlation, target compatibility and update
     * simulation with caller-owned bounded models. */
    for (i = 0u; i < 2u; ++i) {
        g_sbom_components[i].component_id = g_policy_artifacts[i].component_id;
        g_sbom_components[i].version = g_policy_artifacts[i].version;
        g_sbom_components[i].version_text = "fuzz-version";
        g_sbom_components[i].purl = "pkg:generic/fuzz";
        g_sbom_components[i].hash_algorithm =
            (size > 23u && (data[23] & 0x01u) != 0u) ? "SHA512" : "SHA256";
        g_sbom_components[i].hash = g_policy_artifacts[i].expected_sha256;
        g_sbom_components[i].hash_size =
            (size > 24u && (data[24] & 0x01u) != 0u) ? 48u : DRN_FWRA_SHA256_SIZE;
        g_sbom_components[i].dependencies = NULL;
        g_sbom_components[i].dependency_count = 0u;
    }
    g_sbom.source_format = (size > 25u && (data[25] % 3u) == 1u) ?
        DRN_FWRA_SBOM_FORMAT_SPDX :
        ((size > 25u && (data[25] % 3u) == 2u) ?
         DRN_FWRA_SBOM_FORMAT_CYCLONEDX : DRN_FWRA_SBOM_FORMAT_NORMALIZED);
    g_sbom.document_id = "urn:fuzz:sbom";
    g_sbom.components = g_sbom_components;
    g_sbom.component_count = 2u;
    (void)drn_fwra_correlate_sbom(&policy_release, &g_sbom,
        DRN_FWRA_SBOM_F_REQUIRE_SHA256 |
        DRN_FWRA_SBOM_F_REQUIRE_ALL_RELEASE_COMPONENTS, &g_sbom_report);

    g_update_target.target_family = "fuzz-target";
    g_update_target.hardware_revision = policy_base.hardware_revision;
    g_update_target.minimum_security_counter = policy_base.minimum_security_counter;
    g_update_target.installed_release = &g_delta_old_release;
    g_update_target.current_bootloader_abi_id =
        (size > 26u && (data[26] & 0x01u) != 0u) ? "boot-abi" : NULL;
    g_update_target.current_bootloader_abi_version = (size > 27u) ? data[27] : 1u;
    g_update_target.current_flash_layout_id = "layout-fuzz";
    g_update_target.current_flash_layout_version = 1u;
    g_update_target.flags = (size > 28u) ?
        ((uint32_t)data[28] & (DRN_FWRA_UPDATE_F_REQUIRE_BOOTLOADER_ABI |
          DRN_FWRA_UPDATE_F_REQUIRE_FLASH_LAYOUT |
          DRN_FWRA_UPDATE_F_ALLOW_LAYOUT_TRANSITION |
          DRN_FWRA_UPDATE_F_LAYOUT_CHANGE_REQUIRES_RECOVERY |
          DRN_FWRA_UPDATE_F_REQUIRE_RECOVERY |
          DRN_FWRA_UPDATE_F_REQUIRE_AB_PAIR)) : 0u;
    (void)drn_fwra_check_update_compatibility(&policy_release, &g_update_target,
                                               &g_compat_report);
    (void)drn_fwra_simulate_update(&g_delta_old_release, &policy_release,
        &g_update_target, &policy_base, &g_empty_profile, &g_sbom,
        DRN_FWRA_SBOM_F_REQUIRE_SHA256, &g_update_simulation);

    (void)drn_fwra_sbom_parse_json(data, size, &g_sbom_json_workspace,
                                         &g_parsed_sbom);
    (void)drn_fwra_elf_compare_abi(data, size, data, size,
                                  &g_elf_abi_workspace, &g_elf_abi_report);
    if (size != 0u) {
        drn_fwra_sha256(data, size, g_binary_sbom_hash);
        g_binary_sbom_artifact.component_id = "fuzz-elf";
        for (i = 0u; i < DRN_FWRA_SHA256_SIZE; ++i)
            g_binary_sbom_artifact.expected_sha256[i] = g_binary_sbom_hash[i];
        g_binary_sbom_component.component_id = "fuzz-elf";
        g_binary_sbom_component.hash_algorithm = "SHA256";
        g_binary_sbom_component.hash = g_binary_sbom_hash;
        g_binary_sbom_component.hash_size = DRN_FWRA_SHA256_SIZE;
        (void)drn_fwra_correlate_elf_binary_sbom(data, size,
            &g_binary_sbom_artifact, &g_binary_sbom_component,
            &g_elf_abi_workspace, &g_binary_sbom_report);
    }
    g_partitions[0].partition_id = "fuzz-partition";
    g_partitions[0].component_id = "app";
    g_partitions[0].offset = (size > 29u) ? data[29] : 0u;
    g_partitions[0].size = (size > 30u) ? ((uint64_t)data[30] + 1u) : 16u;
    g_partitions[0].alignment = (size > 31u && (data[31] & 1u) != 0u) ? 16u : 0u;
    g_partitions[0].erase_block_size = (size > 32u && (data[32] & 1u) != 0u) ? 4096u : 0u;
    g_partitions[0].slot = DRN_FWRA_NO_SLOT;
    g_partitions[0].flags = 0u;
    g_layout.layout_id = "fuzz-layout";
    g_layout.device_size = 4096u;
    g_layout.partitions = g_partitions;
    g_layout.partition_count = 1u;
    g_layout.flags = (size > 33u && (data[33] & 1u) != 0u) ? DRN_FWRA_LAYOUT_F_REJECT_GAPS : 0u;
    (void)drn_fwra_audit_flash_layout(&g_layout, NULL, &g_layout_report);
    g_layout_old_partitions[0] = g_partitions[0];
    g_layout_new_partitions[0] = g_partitions[0];
    if (size > 34u) g_layout_new_partitions[0].offset = data[34];
    if (size > 35u) g_layout_new_partitions[0].size = (uint64_t)data[35] + 1u;
    g_layout_old.layout_id = "fuzz-layout-old";
    g_layout_old.device_size = 4096u;
    g_layout_old.partitions = g_layout_old_partitions;
    g_layout_old.partition_count = 1u;
    g_layout_new.layout_id = "fuzz-layout-new";
    g_layout_new.device_size = 4096u;
    g_layout_new.partitions = g_layout_new_partitions;
    g_layout_new.partition_count = 1u;
    (void)drn_fwra_compare_layout_transition(&g_layout_old, &g_layout_new,
        (size > 36u && (data[36] & 1u) != 0u) ?
        DRN_FWRA_LAYOUT_TRANSITION_F_REQUIRE_STABLE_REQUIRED : 0u,
        &g_layout_transition_report);

    (void)drn_fwra_mcuboot_parse(data, size, &g_mcuboot);
    (void)drn_fwra_fdt_walk(data, size, 0, 0, &g_fdt);
    (void)drn_fwra_layout_from_fdt(data, size, "fuzz-fdt", UINT64_MAX, 0u,
        &g_layout_fdt_workspace, &g_layout_from_fdt, &g_fdt);
    (void)drn_fwra_fit_audit(data, size, &g_fit);
    (void)drn_fwra_fit_audit_ex(data, size, fuzz_fit_hash, NULL, &g_fit);
    (void)drn_fwra_uefi_capsule_parse(data, size, &g_uefi_capsule);
    (void)drn_fwra_fit_build_signed_message(data, size, NULL,
        g_fit_message, sizeof(g_fit_message), &message_size, &g_fit_verify);
    if (drn_fwra_fit_build_signed_message_ex(data, size, NULL,
            fuzz_fit_hash, NULL, g_fit_message, sizeof(g_fit_message),
            &message_size, &g_fit_verify) == DRN_FWRA_PARSE_OK &&
        g_fit.config_count != 0u) {
        (void)drn_fwra_fit_build_signed_message_ex(data, size,
            g_fit.configs[0].name, fuzz_fit_hash, NULL, g_fit_message,
            sizeof(g_fit_message), &message_size, &g_fit_verify);
    }

    tuf_status = drn_fwra_tuf_root_load(data, size, &g_tuf_root,
                                        &g_tuf_workspace);
    if (tuf_status == DRN_FWRA_TUF_OK) {
        drn_fwra_tuf_delegated_metadata_t delegated_step;
        (void)drn_fwra_tuf_verify_metadata(data, size, "root", &g_tuf_root,
            0u, 0u, fuzz_accept_signature, NULL, &g_tuf_workspace,
            &g_tuf_report);
        (void)drn_fwra_tuf_verify_metadata(data, size, "timestamp", &g_tuf_root,
            0u, 0u, fuzz_accept_signature, NULL, &g_tuf_workspace,
            &g_tuf_report);
        if (drn_fwra_tuf_delegation_trust_load(data, size, "fuzz-role", "fuzz.bin",
                &g_tuf_workspace, &g_delegated_trust) == DRN_FWRA_TUF_OK) {
            (void)drn_fwra_tuf_verify_delegated_metadata(data, size,
                &g_delegated_trust, 0u, 0u, fuzz_accept_signature, NULL,
                &g_tuf_workspace, &g_delegated_report);
        }
        delegated_step.role_name = "fuzz-role";
        delegated_step.json = data;
        delegated_step.json_size = size;
        delegated_step.minimum_version = 0u;
        (void)drn_fwra_tuf_verify_repository(&g_tuf_root,
            data, size, 0u, data, size, 0u, data, size, 0u,
            &delegated_step, 1u, "fuzz.bin", data, size, 0u,
            fuzz_accept_signature, NULL, NULL, NULL, &g_tuf_workspace,
            &g_repository_report);
        (void)drn_fwra_tuf_verify_repository_resolved(&g_tuf_root,
            data, size, 0u, data, size, 0u, data, size, 0u,
            &delegated_step, 1u, "fuzz.bin", data, size, 0u, 32u,
            fuzz_accept_signature, NULL, NULL, NULL, &g_tuf_workspace,
            &g_repository_report);
    }
    (void)drn_fwra_tuf_verify_metadata_link(data, size, "snapshot.json",
        data, size, NULL, NULL, &g_tuf_workspace);
    (void)drn_fwra_tuf_verify_target(data, size, "fuzz.bin", data, size,
        NULL, NULL, &g_tuf_workspace);
    if (drn_fwra_tuf_state_decode(data, size, &g_tuf_state) == DRN_FWRA_TUF_OK) {
        size_t encoded_size = 0u;
        (void)drn_fwra_tuf_state_encode(&g_tuf_state, g_tuf_state_wire,
            sizeof(g_tuf_state_wire), &encoded_size);
    }
    return 0;
}
