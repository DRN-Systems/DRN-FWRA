#include "drn_fwra_binary_sbom.h"
#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv)
{
    FILE *f;
    long file_size;
    uint8_t *bytes;
    drn_fwra_artifact_t artifact = {0};
    drn_fwra_sbom_component_t sbom = {0};
    drn_fwra_elf_abi_workspace_t *workspace;
    drn_fwra_binary_sbom_report_t report;
    size_t got;
    if (argc != 2) {
        (void)fprintf(stderr, "usage: %s shared-object.elf\n", argv[0]);
        return 2;
    }
    f = fopen(argv[1], "rb");
    if (f == NULL || fseek(f, 0, SEEK_END) != 0 || (file_size = ftell(f)) <= 0L ||
        fseek(f, 0, SEEK_SET) != 0) {
        if (f != NULL) (void)fclose(f);
        return 2;
    }
    bytes = (uint8_t *)malloc((size_t)file_size);
    workspace = (drn_fwra_elf_abi_workspace_t *)malloc(sizeof(*workspace));
    if (bytes == NULL || workspace == NULL) {
        free(bytes); free(workspace); (void)fclose(f); return 2;
    }
    got = fread(bytes, 1u, (size_t)file_size, f);
    (void)fclose(f);
    if (got != (size_t)file_size) { free(bytes); free(workspace); return 2; }

    artifact.component_id = "application-binary";
    sbom.component_id = "application-binary";
    sbom.hash_algorithm = "SHA256";
    sbom.hash = artifact.expected_sha256;
    sbom.hash_size = DRN_FWRA_SHA256_SIZE;
    /* Demo only: production values must come from an authenticated release
     * manifest and SBOM, not be calculated from the candidate being checked. */
    drn_fwra_sha256(bytes, (size_t)file_size, artifact.expected_sha256);
    if (drn_fwra_correlate_elf_binary_sbom(bytes, (size_t)file_size,
        &artifact, &sbom, workspace, &report) != DRN_FWRA_BINARY_SBOM_OK) {
        free(bytes); free(workspace); return 1;
    }
    (void)printf("consistent=%u complete=%u imports=%zu exports=%zu build_id_size=%u\n",
        report.consistent, report.correlation_complete,
        report.versioned_import_count, report.versioned_export_count,
        report.elf_build_id_size);
    free(bytes); free(workspace);
    return report.consistent != 0u ? 0 : 1;
}
