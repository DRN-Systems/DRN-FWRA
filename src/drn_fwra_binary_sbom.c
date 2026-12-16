#include "drn_fwra_binary_sbom.h"

static int text_equal(const char *a, const char *b)
{
    size_t i = 0u;
    if (a == b) return 1;
    if (a == NULL || b == NULL) return 0;
    while (a[i] != '\0' && b[i] != '\0' && a[i] == b[i]) ++i;
    return a[i] == '\0' && b[i] == '\0';
}

static int ascii_equal_fold(const char *a, const char *b)
{
    size_t i = 0u;
    if (a == NULL || b == NULL) return 0;
    while (a[i] != '\0' && b[i] != '\0') {
        unsigned char ca = (unsigned char)a[i];
        unsigned char cb = (unsigned char)b[i];
        if (ca >= 'a' && ca <= 'z') ca = (unsigned char)(ca - 'a' + 'A');
        if (cb >= 'a' && cb <= 'z') cb = (unsigned char)(cb - 'a' + 'A');
        if (ca != cb) return 0;
        ++i;
    }
    return a[i] == '\0' && b[i] == '\0';
}

static int bytes_equal(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint8_t diff = 0u;
    size_t i;
    for (i = 0u; i < n; ++i) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0u;
}

drn_fwra_binary_sbom_status_t drn_fwra_correlate_elf_binary_sbom(
    const uint8_t *elf_bytes, size_t elf_size,
    const drn_fwra_artifact_t *artifact,
    const drn_fwra_sbom_component_t *sbom_component,
    drn_fwra_elf_abi_workspace_t *elf_workspace,
    drn_fwra_binary_sbom_report_t *report)
{
    drn_fwra_elf_abi_report_t elf_report;
    drn_fwra_elf_status_t elf_status;
    size_t i;
    if (report == NULL) return DRN_FWRA_BINARY_SBOM_E_ARGUMENT;
    for (i = 0u; i < sizeof(*report); ++i) ((uint8_t *)report)[i] = 0u;
    if (elf_bytes == NULL || elf_size == 0u || artifact == NULL || sbom_component == NULL ||
        elf_workspace == NULL || artifact->component_id == NULL ||
        artifact->component_id[0] == '\0' || sbom_component->component_id == NULL ||
        sbom_component->component_id[0] == '\0')
        return DRN_FWRA_BINARY_SBOM_E_ARGUMENT;
    if (!text_equal(artifact->component_id, sbom_component->component_id))
        report->flags |= DRN_FWRA_BINARY_SBOM_F_COMPONENT_ID_MISMATCH;
    drn_fwra_sha256(elf_bytes, elf_size, report->binary_sha256);
    if (!bytes_equal(report->binary_sha256, artifact->expected_sha256, DRN_FWRA_SHA256_SIZE))
        report->flags |= DRN_FWRA_BINARY_SBOM_F_ARTIFACT_HASH_MISMATCH;
    if (!ascii_equal_fold(sbom_component->hash_algorithm, "SHA256") ||
        sbom_component->hash == NULL || sbom_component->hash_size != DRN_FWRA_SHA256_SIZE)
        return DRN_FWRA_BINARY_SBOM_E_HASH;
    if (!bytes_equal(report->binary_sha256, sbom_component->hash, DRN_FWRA_SHA256_SIZE))
        report->flags |= DRN_FWRA_BINARY_SBOM_F_SBOM_HASH_MISMATCH;

    elf_status = drn_fwra_elf_compare_abi(elf_bytes, elf_size, elf_bytes, elf_size,
                                          elf_workspace, &elf_report);
    if (elf_status != DRN_FWRA_ELF_OK) return DRN_FWRA_BINARY_SBOM_E_ELF;
    report->elf_metadata_available = 1u;
    report->elf_build_id_size = elf_report.previous_build_id_size;
    for (i = 0u; i < elf_report.previous_build_id_size; ++i)
        report->elf_build_id[i] = elf_report.previous_build_id[i];
    for (i = 0u; i < DRN_FWRA_SHA256_SIZE; ++i)
        report->elf_abi_fingerprint[i] = elf_report.previous_fingerprint[i];
    report->versioned_import_count = elf_report.previous_versioned_imports;
    report->versioned_export_count = elf_report.previous_versioned_symbols;
    if (elf_report.comparison_complete == 0u)
        report->flags |= DRN_FWRA_BINARY_SBOM_F_ELF_VERSION_DATA_INCOMPLETE;
    report->correlation_complete = (uint8_t)(
        (report->flags & DRN_FWRA_BINARY_SBOM_F_ELF_VERSION_DATA_INCOMPLETE) == 0u);
    report->consistent = (uint8_t)(report->correlation_complete != 0u && report->flags == 0u);
    return DRN_FWRA_BINARY_SBOM_OK;
}
