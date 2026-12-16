#include "drn_fwra_delta.h"

#include <stdio.h>
#include <string.h>

static void fill_artifact(drn_fwra_artifact_t *artifact, const char *id,
                          uint64_t version, uint64_t counter, uint8_t hash_byte)
{
    size_t i;
    artifact->name = id;
    artifact->component_id = id;
    artifact->target_family = "example-board";
    artifact->version = version;
    artifact->security_counter = counter;
    artifact->payload_size = 4096u;
    for (i = 0u; i < DRN_FWRA_SHA256_SIZE; ++i)
        artifact->expected_sha256[i] = hash_byte;
}

int main(void)
{
    drn_fwra_artifact_t previous_items[2] = {{0}};
    drn_fwra_artifact_t candidate_items[2] = {{0}};
    drn_fwra_release_t previous = {0};
    drn_fwra_release_t candidate = {0};
    drn_fwra_delta_report_t report;
    size_t i;

    fill_artifact(&previous_items[0], "bootloader", 4u, 10u, 0x11u);
    fill_artifact(&previous_items[1], "application", 8u, 20u, 0x22u);
    fill_artifact(&candidate_items[0], "bootloader", 5u, 11u, 0x11u);
    fill_artifact(&candidate_items[1], "application", 7u, 19u, 0x33u);
    previous.artifacts = previous_items;
    previous.artifact_count = 2u;
    candidate.artifacts = candidate_items;
    candidate.artifact_count = 2u;

    if (drn_fwra_compare_releases(&previous, &candidate, &report) != DRN_FWRA_DELTA_OK)
        return 1;
    if (!report.comparison_complete) return 2;
    (void)printf("Changed: %zu, rollback risks: %zu\n",
                 report.changed_components, report.rollback_risks);
    for (i = 0u; i < report.entry_count; ++i) {
        (void)printf("%s: 0x%08x\n",
            report.entries[i].component_id != NULL ? report.entries[i].component_id : "<invalid>",
            (unsigned)report.entries[i].differences);
    }
    return report.rollback_risks != 0u ? 3 : 0;
}
