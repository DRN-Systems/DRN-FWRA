#include "drn_fwra_simulate.h"

#include <stdio.h>

static void initialize_artifact(drn_fwra_artifact_t *artifact,
                                const char *name,
                                const uint8_t payload[16],
                                uint64_t version,
                                uint64_t security_counter)
{
    artifact->name = name;
    artifact->component_id = "application";
    artifact->target_family = "example-board";
    artifact->hardware_revision_min = 1u;
    artifact->hardware_revision_max = 3u;
    artifact->version = version;
    artifact->security_counter = security_counter;
    artifact->payload_offset = 0u;
    artifact->payload_size = 16u;
    drn_fwra_sha256(payload, 16u, artifact->expected_sha256);
}

int main(void)
{
    uint8_t installed_payload[16];
    uint8_t candidate_payload[16];
    drn_fwra_artifact_t installed_artifact = {0};
    drn_fwra_artifact_t candidate_artifact = {0};
    drn_fwra_release_t installed = {0};
    drn_fwra_release_t candidate = {0};
    drn_fwra_update_target_t target = {0};
    drn_fwra_policy_t policy = {0};
    drn_fwra_release_profile_t profile = {0};
    drn_fwra_update_simulation_t simulation;
    drn_fwra_code_t rc;
    size_t i;

    for (i = 0u; i < sizeof(installed_payload); ++i) {
        installed_payload[i] = (uint8_t)(0x10u + i);
        candidate_payload[i] = (uint8_t)(0x30u + i);
    }
    initialize_artifact(&installed_artifact, "application-v1.bin",
                         installed_payload, 1u, 4u);
    initialize_artifact(&candidate_artifact, "application-v2.bin",
                         candidate_payload, 2u, 5u);

    installed.container = installed_payload;
    installed.container_size = sizeof(installed_payload);
    installed.artifacts = &installed_artifact;
    installed.artifact_count = 1u;
    candidate.container = candidate_payload;
    candidate.container_size = sizeof(candidate_payload);
    candidate.artifacts = &candidate_artifact;
    candidate.artifact_count = 1u;

    target.target_family = "example-board";
    target.hardware_revision = 2u;
    target.minimum_security_counter = 4u;
    target.installed_release = &installed;
    policy.target_family = "example-board";
    policy.hardware_revision = 2u;
    policy.minimum_security_counter = 4u;

    rc = drn_fwra_simulate_update(&installed, &candidate, &target,
        &policy, &profile, NULL, 0u, &simulation);
    if (rc != DRN_FWRA_OK) {
        (void)printf("Update simulation API error: %d\n", (int)rc);
        return 1;
    }
    (void)printf("simulation complete=%u can_apply=%u delta_entries=%zu affected=%zu order_valid=%u\n",
        (unsigned)simulation.simulation_complete,
        (unsigned)simulation.can_apply,
        simulation.delta.entry_count,
        simulation.affected_count,
        (unsigned)simulation.affected_order_valid);
    return simulation.can_apply != 0u ? 0 : 2;
}
