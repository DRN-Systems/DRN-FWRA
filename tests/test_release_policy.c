#include "drn_fwra.h"
#include <stdio.h>
#include <string.h>

static unsigned failures;
#define CHECK(x) do { if (!(x)) { \
    (void)printf("FAIL:%d: %s\n", __LINE__, #x); ++failures; \
} } while (0)

static int has_finding(const drn_fwra_report_t *report,
                       drn_fwra_finding_code_t code) {
    size_t i;
    for (i = 0u; i < report->finding_count; ++i) {
        if (report->findings[i].code == code) return 1;
    }
    return 0;
}

static void fill_artifact(drn_fwra_artifact_t *artifact,
                          const char *name,
                          const char *component_id,
                          const uint8_t *container,
                          uint64_t offset,
                          uint64_t size,
                          uint64_t version,
                          uint64_t security_counter) {
    artifact->name = name;
    artifact->component_id = component_id;
    artifact->target_family = "demo-board";
    artifact->hardware_revision_min = 1u;
    artifact->hardware_revision_max = 4u;
    artifact->version = version;
    artifact->security_counter = security_counter;
    artifact->payload_offset = offset;
    artifact->payload_size = size;
    drn_fwra_sha256(container + (size_t)offset, (size_t)size,
                    artifact->expected_sha256);
}

static void make_base(drn_fwra_release_t *release,
                      drn_fwra_policy_t *policy,
                      drn_fwra_artifact_t *artifacts,
                      size_t artifact_count,
                      uint8_t *container,
                      size_t container_size) {
    release->container = container;
    release->container_size = container_size;
    release->artifacts = artifacts;
    release->artifact_count = artifact_count;
    policy->target_family = "demo-board";
    policy->hardware_revision = 2u;
    policy->minimum_security_counter = 1u;
}

static void test_version(void) {
    CHECK(strcmp(drn_fwra_version_string(), "0.19.0") == 0);
    CHECK(DRN_FWRA_VERSION_MAJOR == 0);
    CHECK(DRN_FWRA_VERSION_MINOR == 19);
    CHECK(DRN_FWRA_VERSION_PATCH == 0);
}

static void test_dependency_first_plan(void) {
    uint8_t container[96];
    drn_fwra_release_t release = {0};
    drn_fwra_policy_t policy = {0};
    drn_fwra_artifact_t artifacts[3] = {{0}};
    drn_fwra_dependency_t app_deps[2] = {
        {"boot", 3u, 5u}, {"radio", 2u, 4u}
    };
    drn_fwra_dependency_t radio_deps[1] = {{"boot", 3u, 5u}};
    drn_fwra_component_rule_t rules[3] = {
        {"app", 2u, 9u, 10u, DRN_FWRA_COMPONENT_RULE_F_REQUIRED},
        {"boot", 3u, 5u, 8u, DRN_FWRA_COMPONENT_RULE_F_REQUIRED},
        {"radio", 2u, 4u, 8u, DRN_FWRA_COMPONENT_RULE_F_REQUIRED}
    };
    drn_fwra_release_profile_t profile = {0};
    drn_fwra_release_plan_report_t report;

    (void)memset(container, 0x5a, sizeof(container));
    make_base(&release, &policy, artifacts, 3u, container, sizeof(container));
    fill_artifact(&artifacts[0], "app.bin", "app", container, 0u, 8u, 5u, 12u);
    fill_artifact(&artifacts[1], "boot.bin", "boot", container, 16u, 8u, 4u, 12u);
    fill_artifact(&artifacts[2], "radio.bin", "radio", container, 32u, 8u, 3u, 12u);
    artifacts[0].dependencies = app_deps;
    artifacts[0].dependency_count = 2u;
    artifacts[2].dependencies = radio_deps;
    artifacts[2].dependency_count = 1u;
    profile.rules = rules;
    profile.rule_count = 3u;
    profile.flags = DRN_FWRA_PROFILE_F_REJECT_UNLISTED_COMPONENTS;

    CHECK(drn_fwra_audit_release_profile(&release, &policy, &profile,
                                         &report) == DRN_FWRA_OK);
    CHECK(report.audit.error_count == 0u);
    CHECK(report.dependency_graph_complete == 1u);
    CHECK(report.install_order_count == 3u);
    CHECK(report.install_order[0] == 1u); /* boot */
    CHECK(report.install_order[1] == 2u); /* radio */
    CHECK(report.install_order[2] == 0u); /* app */
}

static void test_independent_order_and_hash_gate(void) {
    uint8_t container[64];
    drn_fwra_release_t release = {0};
    drn_fwra_policy_t policy = {0};
    drn_fwra_artifact_t artifacts[2] = {{0}};
    drn_fwra_release_profile_t profile = {0};
    drn_fwra_release_plan_report_t report;

    (void)memset(container, 0x2a, sizeof(container));
    make_base(&release, &policy, artifacts, 2u, container, sizeof(container));
    fill_artifact(&artifacts[0], "first.bin", "first", container, 0u, 8u, 1u, 1u);
    fill_artifact(&artifacts[1], "second.bin", "second", container, 16u, 8u, 1u, 1u);
    container[0] ^= 0x01u; /* Graph is valid, but the release payload is not. */
    CHECK(drn_fwra_audit_release_profile(&release, &policy, &profile,
                                         &report) == DRN_FWRA_OK);
    CHECK(report.install_order_count == 2u);
    CHECK(report.install_order[0] == 0u);
    CHECK(report.install_order[1] == 1u);
    CHECK(report.dependency_graph_complete == 1u);
    CHECK(report.audit.error_count != 0u);
    CHECK(has_finding(&report.audit, DRN_FWRA_F_PAYLOAD_HASH_MISMATCH));
}

static void test_cycle_detection(void) {
    uint8_t container[96];
    drn_fwra_release_t release = {0};
    drn_fwra_policy_t policy = {0};
    drn_fwra_artifact_t artifacts[3] = {{0}};
    drn_fwra_dependency_t service_dep[1] = {{"app", 1u, 0u}};
    drn_fwra_dependency_t app_dep[1] = {{"boot", 1u, 0u}};
    drn_fwra_dependency_t boot_dep[1] = {{"app", 1u, 0u}};
    drn_fwra_release_profile_t profile = {0};
    drn_fwra_release_plan_report_t report;
    size_t i;

    (void)memset(container, 0x33, sizeof(container));
    make_base(&release, &policy, artifacts, 3u, container, sizeof(container));
    fill_artifact(&artifacts[0], "service.bin", "service", container, 0u, 8u, 2u, 2u);
    fill_artifact(&artifacts[1], "app.bin", "app", container, 16u, 8u, 2u, 2u);
    fill_artifact(&artifacts[2], "boot.bin", "boot", container, 32u, 8u, 2u, 2u);
    artifacts[0].dependencies = service_dep;
    artifacts[0].dependency_count = 1u;
    artifacts[1].dependencies = app_dep;
    artifacts[1].dependency_count = 1u;
    artifacts[2].dependencies = boot_dep;
    artifacts[2].dependency_count = 1u;
    CHECK(drn_fwra_audit_release_profile(&release, &policy, &profile,
                                         &report) == DRN_FWRA_OK);
    CHECK(has_finding(&report.audit, DRN_FWRA_F_DEPENDENCY_CYCLE));
    CHECK(report.dependency_graph_complete == 0u);
    CHECK(report.install_order_count == 0u);
    for (i = 0u; i < report.audit.finding_count; ++i) {
        if (report.audit.findings[i].code == DRN_FWRA_F_DEPENDENCY_CYCLE) {
            CHECK(report.audit.findings[i].artifact_index == 1u);
            break;
        }
    }
    CHECK(i < report.audit.finding_count);
}

static void test_ambiguous_component(void) {
    uint8_t container[96];
    drn_fwra_release_t release = {0};
    drn_fwra_policy_t policy = {0};
    drn_fwra_artifact_t artifacts[3] = {{0}};
    drn_fwra_dependency_t app_dep[1] = {{"boot", 1u, 0u}};
    drn_fwra_release_profile_t profile = {0};
    drn_fwra_release_plan_report_t report;

    (void)memset(container, 0x44, sizeof(container));
    make_base(&release, &policy, artifacts, 3u, container, sizeof(container));
    fill_artifact(&artifacts[0], "app.bin", "app", container, 0u, 8u, 2u, 2u);
    fill_artifact(&artifacts[1], "boot-a.bin", "boot", container, 16u, 8u, 2u, 2u);
    fill_artifact(&artifacts[2], "boot-b.bin", "boot", container, 32u, 8u, 3u, 2u);
    artifacts[0].dependencies = app_dep;
    artifacts[0].dependency_count = 1u;
    CHECK(drn_fwra_audit_release_profile(&release, &policy, &profile,
                                         &report) == DRN_FWRA_OK);
    CHECK(has_finding(&report.audit, DRN_FWRA_F_DUPLICATE_COMPONENT));
    CHECK(has_finding(&report.audit, DRN_FWRA_F_DEPENDENCY_AMBIGUOUS));
    CHECK(report.dependency_graph_complete == 0u);
}

static void test_profile_constraints(void) {
    uint8_t container[96];
    drn_fwra_release_t release = {0};
    drn_fwra_policy_t policy = {0};
    drn_fwra_artifact_t artifacts[3] = {{0}};
    drn_fwra_component_rule_t rules[3] = {
        {"app", 5u, 8u, 10u, 0u},
        {"boot", 1u, 0u, 0u, DRN_FWRA_COMPONENT_RULE_F_REQUIRED},
        {"debug", 0u, 0u, 0u, DRN_FWRA_COMPONENT_RULE_F_FORBIDDEN}
    };
    drn_fwra_component_conflict_t conflicts[1] = {{"app", "debug"}};
    drn_fwra_release_profile_t profile = {0};
    drn_fwra_release_plan_report_t report;

    (void)memset(container, 0x66, sizeof(container));
    make_base(&release, &policy, artifacts, 3u, container, sizeof(container));
    fill_artifact(&artifacts[0], "app.bin", "app", container, 0u, 8u, 3u, 4u);
    fill_artifact(&artifacts[1], "debug.bin", "debug", container, 16u, 8u, 1u, 2u);
    fill_artifact(&artifacts[2], "rogue.bin", "rogue", container, 32u, 8u, 1u, 2u);
    profile.rules = rules;
    profile.rule_count = 3u;
    profile.conflicts = conflicts;
    profile.conflict_count = 1u;
    profile.flags = DRN_FWRA_PROFILE_F_REJECT_UNLISTED_COMPONENTS;

    CHECK(drn_fwra_audit_release_profile(&release, &policy, &profile,
                                         &report) == DRN_FWRA_OK);
    CHECK(has_finding(&report.audit, DRN_FWRA_F_COMPONENT_VERSION_POLICY));
    CHECK(has_finding(&report.audit, DRN_FWRA_F_COMPONENT_SECURITY_POLICY));
    CHECK(has_finding(&report.audit, DRN_FWRA_F_COMPONENT_REQUIRED));
    CHECK(has_finding(&report.audit, DRN_FWRA_F_COMPONENT_FORBIDDEN));
    CHECK(has_finding(&report.audit, DRN_FWRA_F_COMPONENT_UNLISTED));
    CHECK(has_finding(&report.audit, DRN_FWRA_F_COMPONENT_CONFLICT));
}

static void test_bad_dependency_metadata(void) {
    uint8_t container[64];
    drn_fwra_release_t release = {0};
    drn_fwra_policy_t policy = {0};
    drn_fwra_artifact_t artifacts[2] = {{0}};
    drn_fwra_dependency_t dependencies[2] = {
        {"boot", 9u, 4u}, {"boot", 1u, 0u}
    };
    drn_fwra_release_profile_t profile = {0};
    drn_fwra_release_plan_report_t report;

    (void)memset(container, 0x77, sizeof(container));
    make_base(&release, &policy, artifacts, 2u, container, sizeof(container));
    fill_artifact(&artifacts[0], "app.bin", "app", container, 0u, 8u, 2u, 2u);
    fill_artifact(&artifacts[1], "boot.bin", "boot", container, 16u, 8u, 2u, 2u);
    artifacts[0].dependencies = dependencies;
    artifacts[0].dependency_count = 2u;
    CHECK(drn_fwra_audit_release_profile(&release, &policy, &profile,
                                         &report) == DRN_FWRA_OK);
    CHECK(has_finding(&report.audit, DRN_FWRA_F_DEPENDENCY_INVALID_RANGE));
    CHECK(has_finding(&report.audit, DRN_FWRA_F_DUPLICATE_DEPENDENCY));
    CHECK(report.dependency_graph_complete == 0u);
}

static void test_empty_release_required_component(void) {
    drn_fwra_release_t release = {0};
    drn_fwra_policy_t policy = {0};
    drn_fwra_component_rule_t rule[1] = {
        {"boot", 1u, 0u, 0u, DRN_FWRA_COMPONENT_RULE_F_REQUIRED}
    };
    drn_fwra_release_profile_t profile = {0};
    drn_fwra_release_plan_report_t report;

    profile.rules = rule;
    profile.rule_count = 1u;
    CHECK(drn_fwra_audit_release_profile(&release, &policy, &profile,
                                         &report) == DRN_FWRA_OK);
    CHECK(has_finding(&report.audit, DRN_FWRA_F_EMPTY_RELEASE));
    CHECK(has_finding(&report.audit, DRN_FWRA_F_COMPONENT_REQUIRED));
    CHECK(report.dependency_graph_complete == 0u);
}

static void test_invalid_profile(void) {
    drn_fwra_release_t release = {0};
    drn_fwra_policy_t policy = {0};
    drn_fwra_release_profile_t profile = {0};
    drn_fwra_release_plan_report_t report;
    drn_fwra_component_rule_t duplicate_rules[2] = {
        {"app", 1u, 0u, 0u, 0u}, {"app", 2u, 0u, 0u, 0u}
    };
    drn_fwra_component_rule_t invalid_range[1] = {{"app", 5u, 4u, 0u, 0u}};
    drn_fwra_component_conflict_t duplicate_conflicts[2] = {
        {"app", "boot"}, {"boot", "app"}
    };

    profile.rules = duplicate_rules;
    profile.rule_count = 2u;
    CHECK(drn_fwra_audit_release_profile(&release, &policy, &profile,
                                         &report) == DRN_FWRA_E_INVALID_ARGUMENT);
    profile.rules = invalid_range;
    profile.rule_count = 1u;
    CHECK(drn_fwra_audit_release_profile(&release, &policy, &profile,
                                         &report) == DRN_FWRA_E_INVALID_ARGUMENT);
    profile.rules = NULL;
    profile.rule_count = 0u;
    profile.conflicts = duplicate_conflicts;
    profile.conflict_count = 2u;
    CHECK(drn_fwra_audit_release_profile(&release, &policy, &profile,
                                         &report) == DRN_FWRA_E_INVALID_ARGUMENT);
}

static void test_capability_dependency_plan(void) {
    uint8_t container[96];
    drn_fwra_release_t release = {0};
    drn_fwra_policy_t policy = {0};
    drn_fwra_artifact_t artifacts[3] = {{0}};
    drn_fwra_capability_provide_t boot_provides[1] = {{"boot-api", 3u}};
    drn_fwra_capability_provide_t radio_provides[1] = {{"radio-api", 2u}};
    drn_fwra_capability_requirement_t radio_requires[1] = {{"boot-api", 2u, 4u, "boot"}};
    drn_fwra_capability_requirement_t app_requires[2] = {
        {"boot-api", 3u, 3u, NULL}, {"radio-api", 2u, 0u, NULL}
    };
    drn_fwra_release_profile_t profile = {0};
    drn_fwra_release_plan_report_t report;

    (void)memset(container, 0x29, sizeof(container));
    make_base(&release, &policy, artifacts, 3u, container, sizeof(container));
    fill_artifact(&artifacts[0], "app.bin", "app", container, 0u, 8u, 1u, 2u);
    fill_artifact(&artifacts[1], "radio.bin", "radio", container, 16u, 8u, 1u, 2u);
    fill_artifact(&artifacts[2], "boot.bin", "boot", container, 32u, 8u, 1u, 2u);
    artifacts[1].capabilities_provided = radio_provides;
    artifacts[1].capabilities_provided_count = 1u;
    artifacts[1].capabilities_required = radio_requires;
    artifacts[1].capabilities_required_count = 1u;
    artifacts[2].capabilities_provided = boot_provides;
    artifacts[2].capabilities_provided_count = 1u;
    artifacts[0].capabilities_required = app_requires;
    artifacts[0].capabilities_required_count = 2u;

    CHECK(drn_fwra_audit_release_profile(&release, &policy, &profile,
                                         &report) == DRN_FWRA_OK);
    CHECK(report.audit.error_count == 0u);
    CHECK(report.dependency_graph_complete == 1u);
    CHECK(report.install_order_count == 3u);
    CHECK(report.install_order[0] == 2u); /* boot provider */
    CHECK(report.install_order[1] == 1u); /* radio provider */
    CHECK(report.install_order[2] == 0u); /* app consumer */
}

static void test_capability_ambiguity_and_version(void) {
    uint8_t container[96];
    drn_fwra_release_t release = {0};
    drn_fwra_policy_t policy = {0};
    drn_fwra_artifact_t artifacts[3] = {{0}};
    drn_fwra_capability_provide_t p0[1] = {{"crypto-api", 1u}};
    drn_fwra_capability_provide_t p1[1] = {{"crypto-api", 2u}};
    drn_fwra_capability_requirement_t req[1] = {{"crypto-api", 2u, 3u, NULL}};
    drn_fwra_release_profile_t profile = {0};
    drn_fwra_release_plan_report_t report;

    (void)memset(container, 0x31, sizeof(container));
    make_base(&release, &policy, artifacts, 3u, container, sizeof(container));
    fill_artifact(&artifacts[0], "client.bin", "client", container, 0u, 8u, 1u, 1u);
    fill_artifact(&artifacts[1], "crypto-a.bin", "crypto-a", container, 16u, 8u, 1u, 1u);
    fill_artifact(&artifacts[2], "crypto-b.bin", "crypto-b", container, 32u, 8u, 1u, 1u);
    artifacts[0].capabilities_required = req;
    artifacts[0].capabilities_required_count = 1u;
    artifacts[1].capabilities_provided = p0;
    artifacts[1].capabilities_provided_count = 1u;
    artifacts[2].capabilities_provided = p1;
    artifacts[2].capabilities_provided_count = 1u;
    CHECK(drn_fwra_audit_release_profile(&release, &policy, &profile,
                                         &report) == DRN_FWRA_OK);
    CHECK(report.audit.error_count == 0u);
    CHECK(report.dependency_graph_complete == 1u);

    req[0].min_version = 3u;
    req[0].max_version = 4u;
    CHECK(drn_fwra_audit_release_profile(&release, &policy, &profile,
                                         &report) == DRN_FWRA_OK);
    CHECK(has_finding(&report.audit, DRN_FWRA_F_CAPABILITY_VERSION));
    CHECK(report.dependency_graph_complete == 0u);

    req[0].min_version = 1u;
    req[0].max_version = 0u;
    CHECK(drn_fwra_audit_release_profile(&release, &policy, &profile,
                                         &report) == DRN_FWRA_OK);
    CHECK(has_finding(&report.audit, DRN_FWRA_F_CAPABILITY_AMBIGUOUS));
    CHECK(report.dependency_graph_complete == 0u);
}

static void test_capability_cycle(void) {
    uint8_t container[64];
    drn_fwra_release_t release = {0};
    drn_fwra_policy_t policy = {0};
    drn_fwra_artifact_t artifacts[2] = {{0}};
    drn_fwra_capability_provide_t a_provides[1] = {{"cap-a", 1u}};
    drn_fwra_capability_provide_t b_provides[1] = {{"cap-b", 1u}};
    drn_fwra_capability_requirement_t a_requires[1] = {{"cap-b", 1u, 0u, NULL}};
    drn_fwra_capability_requirement_t b_requires[1] = {{"cap-a", 1u, 0u, NULL}};
    drn_fwra_release_profile_t profile = {0};
    drn_fwra_release_plan_report_t report;

    (void)memset(container, 0x42, sizeof(container));
    make_base(&release, &policy, artifacts, 2u, container, sizeof(container));
    fill_artifact(&artifacts[0], "a.bin", "a", container, 0u, 8u, 1u, 1u);
    fill_artifact(&artifacts[1], "b.bin", "b", container, 16u, 8u, 1u, 1u);
    artifacts[0].capabilities_provided = a_provides;
    artifacts[0].capabilities_provided_count = 1u;
    artifacts[0].capabilities_required = a_requires;
    artifacts[0].capabilities_required_count = 1u;
    artifacts[1].capabilities_provided = b_provides;
    artifacts[1].capabilities_provided_count = 1u;
    artifacts[1].capabilities_required = b_requires;
    artifacts[1].capabilities_required_count = 1u;
    CHECK(drn_fwra_audit_release_profile(&release, &policy, &profile,
                                         &report) == DRN_FWRA_OK);
    CHECK(has_finding(&report.audit, DRN_FWRA_F_DEPENDENCY_CYCLE));
    CHECK(report.dependency_graph_complete == 0u);
    CHECK(report.install_order_count == 0u);
}

static void test_capability_missing_invalid_and_duplicate(void) {
    uint8_t container[32];
    drn_fwra_release_t release = {0};
    drn_fwra_policy_t policy = {0};
    drn_fwra_artifact_t artifacts[2] = {{0}};
    drn_fwra_capability_provide_t duplicate_provides[2] = {
        {"transport-api", 1u}, {"transport-api", 2u}
    };
    drn_fwra_capability_requirement_t requirement[1] = {
        {"absent-api", 1u, 0u, NULL}
    };
    drn_fwra_release_profile_t profile = {0};
    drn_fwra_release_plan_report_t report;

    (void)memset(container, 0x53, sizeof(container));
    make_base(&release, &policy, artifacts, 2u, container, sizeof(container));
    fill_artifact(&artifacts[0], "client.bin", "client", container, 0u, 8u, 1u, 1u);
    fill_artifact(&artifacts[1], "provider.bin", "provider", container, 16u, 8u, 1u, 1u);
    artifacts[0].capabilities_required = requirement;
    artifacts[0].capabilities_required_count = 1u;
    CHECK(drn_fwra_audit_release_profile(&release, &policy, &profile,
                                         &report) == DRN_FWRA_OK);
    CHECK(has_finding(&report.audit, DRN_FWRA_F_CAPABILITY_MISSING));
    CHECK(report.dependency_graph_complete == 0u);

    requirement[0].name = "transport-api";
    requirement[0].min_version = 4u;
    requirement[0].max_version = 2u;
    CHECK(drn_fwra_audit_release_profile(&release, &policy, &profile,
                                         &report) == DRN_FWRA_OK);
    CHECK(has_finding(&report.audit, DRN_FWRA_F_CAPABILITY_INVALID_RANGE));

    artifacts[1].capabilities_provided = duplicate_provides;
    artifacts[1].capabilities_provided_count = 2u;
    artifacts[0].capabilities_required_count = 0u;
    CHECK(drn_fwra_audit_release_profile(&release, &policy, &profile,
                                         &report) == DRN_FWRA_OK);
    CHECK(has_finding(&report.audit, DRN_FWRA_F_DUPLICATE_CAPABILITY));
    CHECK(report.dependency_graph_complete == 0u);
}

int main(void) {
    test_version();
    test_dependency_first_plan();
    test_independent_order_and_hash_gate();
    test_cycle_detection();
    test_ambiguous_component();
    test_profile_constraints();
    test_bad_dependency_metadata();
    test_empty_release_required_component();
    test_invalid_profile();
    test_capability_dependency_plan();
    test_capability_ambiguity_and_version();
    test_capability_cycle();
    test_capability_missing_invalid_and_duplicate();
    if (failures != 0u) {
        (void)printf("DRN-FWRA release policy: %u assertion(s) failed\n", failures);
        return 1;
    }
    (void)printf("DRN-FWRA release policy: 13 test groups passed\n");
    return 0;
}
