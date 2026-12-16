#include "drn_fwra.h"
#include <stdio.h>

int main(void) {
    static const uint8_t container[32] = {
        'A','P','P','-','I','M','G','1',
        'B','O','O','T','-','I','M','G',
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0
    };
    drn_fwra_dependency_t app_dependencies[1] = {
        {"boot", 4u, 0u}
    };
    drn_fwra_artifact_t artifacts[2] = {{0}};
    drn_fwra_release_t release = {0};
    drn_fwra_policy_t policy = {0};
    drn_fwra_component_rule_t rules[2] = {
        {"app", 7u, 0u, 12u, DRN_FWRA_COMPONENT_RULE_F_REQUIRED},
        {"boot", 4u, 0u, 12u, DRN_FWRA_COMPONENT_RULE_F_REQUIRED}
    };
    drn_fwra_release_profile_t profile = {0};
    drn_fwra_release_plan_report_t report;
    size_t i;
    drn_fwra_code_t status;

    artifacts[0].name = "application.bin";
    artifacts[0].component_id = "app";
    artifacts[0].target_family = "demo-board";
    artifacts[0].version = 7u;
    artifacts[0].security_counter = 14u;
    artifacts[0].payload_offset = 0u;
    artifacts[0].payload_size = 8u;
    drn_fwra_sha256(container, 8u, artifacts[0].expected_sha256);
    artifacts[0].dependencies = app_dependencies;
    artifacts[0].dependency_count = 1u;

    artifacts[1].name = "bootloader.bin";
    artifacts[1].component_id = "boot";
    artifacts[1].target_family = "demo-board";
    artifacts[1].version = 4u;
    artifacts[1].security_counter = 14u;
    artifacts[1].payload_offset = 8u;
    artifacts[1].payload_size = 8u;
    drn_fwra_sha256(container + 8u, 8u, artifacts[1].expected_sha256);

    release.container = container;
    release.container_size = sizeof(container);
    release.artifacts = artifacts;
    release.artifact_count = 2u;
    policy.target_family = "demo-board";
    policy.hardware_revision = 2u;
    policy.minimum_security_counter = 10u;
    profile.rules = rules;
    profile.rule_count = 2u;
    profile.flags = DRN_FWRA_PROFILE_F_REJECT_UNLISTED_COMPONENTS;

    status = drn_fwra_audit_release_profile(&release, &policy, &profile,
                                            &report);
    if (status != DRN_FWRA_OK) {
        (void)fprintf(stderr, "FWRA API error: %d\n", (int)status);
        return 2;
    }
    for (i = 0u; i < report.audit.finding_count; ++i) {
        const drn_fwra_finding_t *finding = &report.audit.findings[i];
        (void)printf("%s: %s\n",
            finding->severity == DRN_FWRA_SEV_ERROR ? "ERROR" : "WARNING",
            drn_fwra_finding_name(finding->code));
    }
    if (report.audit.error_count != 0u ||
        report.dependency_graph_complete == 0u) {
        (void)fprintf(stderr, "Release profile rejected (%lu errors).\n",
                      (unsigned long)report.audit.error_count);
        return 1;
    }
    (void)printf("Dependency-first install order:\n");
    for (i = 0u; i < report.install_order_count; ++i) {
        size_t index = report.install_order[i];
        (void)printf("  %lu: %s (%s)\n", (unsigned long)i,
                     artifacts[index].name, artifacts[index].component_id);
    }
    return 0;
}
