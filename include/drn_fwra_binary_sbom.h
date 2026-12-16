#ifndef DRN_FWRA_BINARY_SBOM_H
#define DRN_FWRA_BINARY_SBOM_H

#include "drn_fwra_elf_abi.h"
#include "drn_fwra_sbom.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum drn_fwra_binary_sbom_status {
    DRN_FWRA_BINARY_SBOM_OK = 0,
    DRN_FWRA_BINARY_SBOM_E_ARGUMENT = -1,
    DRN_FWRA_BINARY_SBOM_E_HASH = -2,
    DRN_FWRA_BINARY_SBOM_E_ELF = -3
} drn_fwra_binary_sbom_status_t;

enum {
    DRN_FWRA_BINARY_SBOM_F_COMPONENT_ID_MISMATCH = 1u << 0,
    DRN_FWRA_BINARY_SBOM_F_ARTIFACT_HASH_MISMATCH = 1u << 1,
    DRN_FWRA_BINARY_SBOM_F_SBOM_HASH_MISMATCH = 1u << 2,
    DRN_FWRA_BINARY_SBOM_F_ELF_VERSION_DATA_INCOMPLETE = 1u << 3
};

typedef struct drn_fwra_binary_sbom_report {
    uint8_t binary_sha256[DRN_FWRA_SHA256_SIZE];
    uint8_t elf_abi_fingerprint[DRN_FWRA_SHA256_SIZE];
    uint8_t elf_build_id[DRN_FWRA_ELF_ABI_MAX_BUILD_ID];
    uint8_t elf_build_id_size;
    size_t versioned_import_count;
    size_t versioned_export_count;
    uint32_t flags;
    uint8_t elf_metadata_available;
    uint8_t correlation_complete;
    uint8_t consistent;
} drn_fwra_binary_sbom_report_t;

/* Correlates one ELF byte buffer with the release descriptor and one
 * normalized SBOM component. SHA-256 is calculated over the exact ELF bytes;
 * neither the SBOM digest nor artifact descriptor is treated as proof of ELF
 * ABI compatibility. The ELF ABI fingerprint is metadata-only. */
drn_fwra_binary_sbom_status_t drn_fwra_correlate_elf_binary_sbom(
    const uint8_t *elf_bytes, size_t elf_size,
    const drn_fwra_artifact_t *artifact,
    const drn_fwra_sbom_component_t *sbom_component,
    drn_fwra_elf_abi_workspace_t *elf_workspace,
    drn_fwra_binary_sbom_report_t *report);

#ifdef __cplusplus
}
#endif
#endif
