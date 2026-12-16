#ifndef DRN_FWRA_SBOM_JSON_H
#define DRN_FWRA_SBOM_JSON_H

#include "drn_fwra_sbom.h"
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DRN_FWRA_SBOM_JSON_MAX_TOKENS 4096u
#define DRN_FWRA_SBOM_JSON_STRING_POOL 65536u
#define DRN_FWRA_SBOM_JSON_MAX_VERSION_TEXT 96u

typedef enum drn_fwra_sbom_json_status {
    DRN_FWRA_SBOM_JSON_OK = 0,
    DRN_FWRA_SBOM_JSON_E_ARGUMENT = -1,
    DRN_FWRA_SBOM_JSON_E_SYNTAX = -2,
    DRN_FWRA_SBOM_JSON_E_SCHEMA = -3,
    DRN_FWRA_SBOM_JSON_E_UNSUPPORTED = -4,
    DRN_FWRA_SBOM_JSON_E_RESOURCE = -5
} drn_fwra_sbom_json_status_t;

typedef struct drn_fwra_sbom_json_node {
    uint32_t start;
    uint32_t end;
    uint32_t first_child;
    uint32_t next_sibling;
    uint16_t child_count;
    uint8_t type;
    uint8_t reserved;
} drn_fwra_sbom_json_node_t;

typedef struct drn_fwra_sbom_json_workspace {
    drn_fwra_sbom_json_node_t nodes[DRN_FWRA_SBOM_JSON_MAX_TOKENS];
    drn_fwra_sbom_t model;
    drn_fwra_sbom_component_t components[DRN_FWRA_MAX_ARTIFACTS];
    const char *dependencies[DRN_FWRA_MAX_ARTIFACTS][DRN_FWRA_SBOM_MAX_DEPENDENCIES];
    uint8_t hashes[DRN_FWRA_MAX_ARTIFACTS][DRN_FWRA_SHA256_SIZE];
    const char *external_refs[DRN_FWRA_MAX_ARTIFACTS];
    char string_pool[DRN_FWRA_SBOM_JSON_STRING_POOL];
    size_t node_count;
    size_t pool_used;
} drn_fwra_sbom_json_workspace_t;

/* Parses bounded SPDX 2.3 JSON or CycloneDX 1.4-1.6 JSON into an owned,
 * normalized SBOM model. component_id is chosen as CycloneDX bom-ref, then
 * purl, then name; for SPDX it is purl, then package name, then SPDXID.
 * Numeric versions accept unsigned decimal integers or MAJOR.MINOR.PATCH
 * (each subfield < 1000, mapped to major*1,000,000+minor*1,000+patch).
 * SHA-256 package hashes and DEPENDS_ON relationships are imported. Unsupported
 * document versions, malformed data and workspace exhaustion fail closed.
 * The returned model and all strings remain valid until workspace reuse. */
drn_fwra_sbom_json_status_t drn_fwra_sbom_parse_json(
    const uint8_t *json, size_t json_size,
    drn_fwra_sbom_json_workspace_t *workspace,
    const drn_fwra_sbom_t **sbom_out);

#ifdef __cplusplus
}
#endif
#endif
