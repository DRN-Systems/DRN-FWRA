#ifndef DRN_FWRA_SBOM_H
#define DRN_FWRA_SBOM_H

#include "drn_fwra.h"

#ifdef __cplusplus
extern "C" {
#endif

#define DRN_FWRA_SBOM_MAX_DEPENDENCIES 64u
#define DRN_FWRA_SBOM_MAX_FINDINGS 512u

typedef enum drn_fwra_sbom_format {
    DRN_FWRA_SBOM_FORMAT_NORMALIZED = 0,
    DRN_FWRA_SBOM_FORMAT_SPDX = 1,
    DRN_FWRA_SBOM_FORMAT_CYCLONEDX = 2
} drn_fwra_sbom_format_t;

enum {
    DRN_FWRA_SBOM_F_REQUIRE_SHA256 = 1u << 0,
    DRN_FWRA_SBOM_F_REQUIRE_DEPENDENCY_PARITY = 1u << 1,
    DRN_FWRA_SBOM_F_REJECT_UNMAPPED_COMPONENTS = 1u << 2,
    DRN_FWRA_SBOM_F_REQUIRE_ALL_RELEASE_COMPONENTS = 1u << 3
};

typedef struct drn_fwra_sbom_component {
    /* Normalized identity must match artifact.component_id. */
    const char *component_id;
    const char *version_text;
    uint64_t version; /* Numeric version mapped by the source adapter. */
    const char *purl;
    const char *hash_algorithm; /* SHA256 only in this release. */
    const uint8_t *hash;
    size_t hash_size;
    const char *const *dependencies;
    size_t dependency_count;
} drn_fwra_sbom_component_t;

typedef struct drn_fwra_sbom {
    drn_fwra_sbom_format_t source_format;
    const char *document_id;
    const drn_fwra_sbom_component_t *components;
    size_t component_count;
} drn_fwra_sbom_t;

typedef enum drn_fwra_sbom_finding_code {
    DRN_FWRA_SBOM_F_INVALID_DOCUMENT = 1,
    DRN_FWRA_SBOM_F_DUPLICATE_COMPONENT,
    DRN_FWRA_SBOM_F_COMPONENT_NOT_IN_RELEASE,
    DRN_FWRA_SBOM_F_COMPONENT_NOT_IN_SBOM,
    DRN_FWRA_SBOM_F_VERSION_MISMATCH,
    DRN_FWRA_SBOM_F_HASH_MISSING,
    DRN_FWRA_SBOM_F_HASH_UNSUPPORTED,
    DRN_FWRA_SBOM_F_HASH_MISMATCH,
    DRN_FWRA_SBOM_F_DEPENDENCY_MISSING,
    DRN_FWRA_SBOM_F_DEPENDENCY_MISMATCH,
    DRN_FWRA_SBOM_F_RESOURCE_LIMIT
} drn_fwra_sbom_finding_code_t;

typedef struct drn_fwra_sbom_finding {
    drn_fwra_sbom_finding_code_t code;
    drn_fwra_severity_t severity;
    size_t sbom_component_index;
    size_t artifact_index;
    const char *subject;
} drn_fwra_sbom_finding_t;

typedef struct drn_fwra_sbom_report {
    drn_fwra_sbom_finding_t findings[DRN_FWRA_SBOM_MAX_FINDINGS];
    size_t finding_count;
    size_t error_count;
    size_t warning_count;
    size_t matched_components;
    size_t verified_hashes;
    size_t checked_dependencies;
    uint8_t correlation_complete;
    uint8_t consistent;
} drn_fwra_sbom_report_t;

/* Correlates a caller-normalized SPDX/CycloneDX component model with release
 * descriptors. This function does not parse SPDX JSON/XML or CycloneDX JSON;
 * format adapters must populate this bounded model from the source document.
 * Only SHA-256 package hashes are compared in 0.14.0. */
 drn_fwra_code_t drn_fwra_correlate_sbom(
    const drn_fwra_release_t *release,
    const drn_fwra_sbom_t *sbom,
    uint32_t flags,
    drn_fwra_sbom_report_t *report);

#ifdef __cplusplus
}
#endif
#endif
