#include "drn_fwra_sbom.h"

#include <stdio.h>

int main(void)
{
    uint8_t payload[16];
    drn_fwra_artifact_t artifact = {0};
    drn_fwra_release_t release = {0};
    drn_fwra_sbom_component_t component = {0};
    drn_fwra_sbom_t sbom = {0};
    drn_fwra_sbom_report_t report;
    drn_fwra_code_t rc;
    size_t i;

    for (i = 0u; i < sizeof(payload); ++i) payload[i] = (uint8_t)(0x40u + i);

    artifact.name = "bootloader.bin";
    artifact.component_id = "bootloader";
    artifact.target_family = "example-board";
    artifact.version = 12u;
    artifact.security_counter = 12u;
    artifact.payload_offset = 0u;
    artifact.payload_size = sizeof(payload);
    drn_fwra_sha256(payload, sizeof(payload), artifact.expected_sha256);

    release.container = payload;
    release.container_size = sizeof(payload);
    release.artifacts = &artifact;
    release.artifact_count = 1u;

    component.component_id = "bootloader";
    component.version_text = "12.0";
    component.version = 12u;
    component.purl = "pkg:generic/example-board-bootloader@12.0";
    component.hash_algorithm = "SHA-256";
    component.hash = artifact.expected_sha256;
    component.hash_size = DRN_FWRA_SHA256_SIZE;

    sbom.source_format = DRN_FWRA_SBOM_FORMAT_CYCLONEDX;
    sbom.document_id = "urn:example:sbom:bootloader-release-12";
    sbom.components = &component;
    sbom.component_count = 1u;

    rc = drn_fwra_correlate_sbom(&release, &sbom,
        DRN_FWRA_SBOM_F_REQUIRE_SHA256 |
        DRN_FWRA_SBOM_F_REQUIRE_ALL_RELEASE_COMPONENTS,
        &report);
    if (rc != DRN_FWRA_OK) {
        (void)printf("SBOM correlation API error: %d\n", (int)rc);
        return 1;
    }
    (void)printf("SBOM complete=%u consistent=%u matched=%zu hashes=%zu findings=%zu\n",
        (unsigned)report.correlation_complete,
        (unsigned)report.consistent,
        report.matched_components,
        report.verified_hashes,
        report.finding_count);
    return report.consistent != 0u ? 0 : 2;
}
