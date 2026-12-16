#ifndef DRN_FWRA_H
#define DRN_FWRA_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DRN_FWRA_VERSION_MAJOR 0
#define DRN_FWRA_VERSION_MINOR 19
#define DRN_FWRA_VERSION_PATCH 0
#define DRN_FWRA_SHA256_SIZE 32u
#define DRN_FWRA_MAX_FINDINGS 128u
#define DRN_FWRA_MAX_ARTIFACTS 256u
#define DRN_FWRA_MAX_DEPENDENCIES_PER_ARTIFACT 64u
#define DRN_FWRA_MAX_COMPONENT_RULES DRN_FWRA_MAX_ARTIFACTS
#define DRN_FWRA_MAX_COMPONENT_CONFLICTS 256u
#define DRN_FWRA_MAX_CAPABILITIES_PER_ARTIFACT 16u

#define DRN_FWRA_ARTIFACT_F_RECOVERY 0x00000001u
#define DRN_FWRA_ARTIFACT_F_OPTIONAL 0x00000002u

#define DRN_FWRA_POLICY_F_REQUIRE_SIGNATURE 0x00000001u
#define DRN_FWRA_POLICY_F_REQUIRE_RECOVERY  0x00000002u
#define DRN_FWRA_POLICY_F_REQUIRE_AB_PAIR   0x00000004u
#define DRN_FWRA_POLICY_F_REJECT_OVERLAP    0x00000008u

#define DRN_FWRA_PROFILE_F_REJECT_UNLISTED_COMPONENTS 0x00000001u
#define DRN_FWRA_COMPONENT_RULE_F_REQUIRED             0x00000001u
#define DRN_FWRA_COMPONENT_RULE_F_FORBIDDEN            0x00000002u

#define DRN_FWRA_NO_SLOT 0u
#define DRN_FWRA_SLOT_A  1u
#define DRN_FWRA_SLOT_B  2u

typedef enum drn_fwra_severity {
    DRN_FWRA_SEV_INFO = 0,
    DRN_FWRA_SEV_WARNING = 1,
    DRN_FWRA_SEV_ERROR = 2
} drn_fwra_severity_t;

typedef enum drn_fwra_code {
    DRN_FWRA_OK = 0,
    DRN_FWRA_E_INVALID_ARGUMENT = -1,
    DRN_FWRA_E_TOO_MANY_FINDINGS = -2
} drn_fwra_code_t;

typedef enum drn_fwra_finding_code {
    DRN_FWRA_F_SIGNATURE_MISSING = 1,
    DRN_FWRA_F_SIGNATURE_VERIFIER_MISSING,
    DRN_FWRA_F_SIGNATURE_INVALID,
    DRN_FWRA_F_EMPTY_RELEASE,
    DRN_FWRA_F_ARTIFACT_NAME_MISSING,
    DRN_FWRA_F_COMPONENT_ID_MISSING,
    DRN_FWRA_F_PAYLOAD_EMPTY,
    DRN_FWRA_F_PAYLOAD_OUT_OF_RANGE,
    DRN_FWRA_F_PAYLOAD_HASH_MISMATCH,
    DRN_FWRA_F_TARGET_MISMATCH,
    DRN_FWRA_F_HARDWARE_REVISION_MISMATCH,
    DRN_FWRA_F_ROLLBACK_INDEX_TOO_LOW,
    DRN_FWRA_F_DUPLICATE_ARTIFACT,
    DRN_FWRA_F_PAYLOAD_OVERLAP,
    DRN_FWRA_F_DEPENDENCY_MISSING,
    DRN_FWRA_F_DEPENDENCY_VERSION,
    DRN_FWRA_F_RECOVERY_MISSING,
    DRN_FWRA_F_AB_SLOT_MISSING,
    DRN_FWRA_F_AB_SLOT_MISMATCH,
    DRN_FWRA_F_METADATA_UNVERIFIABLE,
    DRN_FWRA_F_RESOURCE_LIMIT,
    DRN_FWRA_F_DUPLICATE_COMPONENT,
    DRN_FWRA_F_DEPENDENCY_AMBIGUOUS,
    DRN_FWRA_F_DEPENDENCY_INVALID_RANGE,
    DRN_FWRA_F_DUPLICATE_DEPENDENCY,
    DRN_FWRA_F_DEPENDENCY_CYCLE,
    DRN_FWRA_F_COMPONENT_REQUIRED,
    DRN_FWRA_F_COMPONENT_FORBIDDEN,
    DRN_FWRA_F_COMPONENT_VERSION_POLICY,
    DRN_FWRA_F_COMPONENT_SECURITY_POLICY,
    DRN_FWRA_F_COMPONENT_UNLISTED,
    DRN_FWRA_F_COMPONENT_CONFLICT,
    DRN_FWRA_F_CAPABILITY_MISSING,
    DRN_FWRA_F_CAPABILITY_VERSION,
    DRN_FWRA_F_CAPABILITY_AMBIGUOUS,
    DRN_FWRA_F_CAPABILITY_INVALID_RANGE,
    DRN_FWRA_F_DUPLICATE_CAPABILITY,
    DRN_FWRA_F_BOOT_ABI_AMBIGUOUS
} drn_fwra_finding_code_t;

typedef struct drn_fwra_dependency {
    const char *component_id;
    uint64_t min_version;
    /* 0 means no upper bound. */
    uint64_t max_version;
} drn_fwra_dependency_t;

typedef struct drn_fwra_capability_provide {
    const char *name;
    uint64_t version;
} drn_fwra_capability_provide_t;

typedef struct drn_fwra_capability_requirement {
    const char *name;
    uint64_t min_version;
    /* 0 means no upper bound. */
    uint64_t max_version;
    /* Optional provider pin. NULL allows unique version-compatible provider. */
    const char *provider_component_id;
} drn_fwra_capability_requirement_t;

typedef struct drn_fwra_artifact {
    const char *name;
    const char *component_id;
    const char *target_family;
    uint32_t hardware_revision_min;
    uint32_t hardware_revision_max;
    uint64_t version;
    uint64_t security_counter;
    uint64_t payload_offset;
    uint64_t payload_size;
    uint8_t expected_sha256[DRN_FWRA_SHA256_SIZE];
    const char *slot_group;
    uint32_t slot;
    uint32_t flags;
    const drn_fwra_dependency_t *dependencies;
    size_t dependency_count;
    const drn_fwra_capability_provide_t *capabilities_provided;
    size_t capabilities_provided_count;
    const drn_fwra_capability_requirement_t *capabilities_required;
    size_t capabilities_required_count;
    /* Optional compatibility metadata. A bootloader artifact may provide an
     * ABI; other artifacts may declare the ABI they require. */
    const char *bootloader_abi_id;
    uint64_t bootloader_abi_version;
    const char *required_bootloader_abi_id;
    uint64_t required_bootloader_abi_min;
    uint64_t required_bootloader_abi_max; /* 0 means no upper bound. */
    const char *flash_layout_id;
    uint64_t flash_layout_version;
} drn_fwra_artifact_t;

typedef int (*drn_fwra_signature_verify_fn)(
    void *context,
    const uint8_t *canonical_manifest,
    size_t canonical_manifest_size,
    const uint8_t *signature,
    size_t signature_size,
    const char *key_id);

typedef struct drn_fwra_release {
    const uint8_t *container;
    size_t container_size;
    /* Exact canonical bytes that were signed; parser adapters must derive
       artifact descriptors from these same bytes. */
    const uint8_t *canonical_manifest;
    size_t canonical_manifest_size;
    const uint8_t *manifest_signature;
    size_t manifest_signature_size;
    const char *manifest_key_id;
    const drn_fwra_artifact_t *artifacts;
    size_t artifact_count;
} drn_fwra_release_t;

typedef struct drn_fwra_policy {
    const char *target_family;
    uint32_t hardware_revision;
    uint64_t minimum_security_counter;
    uint32_t flags;
    drn_fwra_signature_verify_fn verify_signature;
    void *signature_context;
} drn_fwra_policy_t;

typedef struct drn_fwra_finding {
    drn_fwra_finding_code_t code;
    drn_fwra_severity_t severity;
    size_t artifact_index;
    const char *subject;
} drn_fwra_finding_t;

typedef struct drn_fwra_report {
    drn_fwra_finding_t findings[DRN_FWRA_MAX_FINDINGS];
    size_t finding_count;
    size_t error_count;
    size_t warning_count;
    size_t checked_artifacts;
    size_t verified_payloads;
    size_t verified_signatures;
} drn_fwra_report_t;

/* A release profile constrains the complete component set, not only the
 * dependencies declared by individual artifacts. max_version == 0 means
 * no upper bound. A rule with neither REQUIRED nor FORBIDDEN only constrains
 * a component when it is present. REQUIRED and FORBIDDEN are mutually exclusive. */
typedef struct drn_fwra_component_rule {
    const char *component_id;
    uint64_t min_version;
    uint64_t max_version;
    uint64_t min_security_counter;
    uint32_t flags;
} drn_fwra_component_rule_t;

typedef struct drn_fwra_component_conflict {
    const char *component_id_a;
    const char *component_id_b;
} drn_fwra_component_conflict_t;

typedef struct drn_fwra_release_profile {
    const drn_fwra_component_rule_t *rules;
    size_t rule_count;
    const drn_fwra_component_conflict_t *conflicts;
    size_t conflict_count;
    uint32_t flags;
} drn_fwra_release_profile_t;

typedef struct drn_fwra_release_plan_report {
    drn_fwra_report_t audit;
    /* Artifact indices in dependency-first order. Only consume this order
     * when dependency_graph_complete is non-zero. */
    size_t install_order[DRN_FWRA_MAX_ARTIFACTS];
    size_t install_order_count;
    uint8_t dependency_graph_complete;
} drn_fwra_release_plan_report_t;

/* Deterministic SHA-256 implementation. No heap or libc dependency. */
void drn_fwra_sha256(const uint8_t *data, size_t size,
                     uint8_t digest[DRN_FWRA_SHA256_SIZE]);

/*
 * Audits a release bundle without communicating with a target device.
 * Returns DRN_FWRA_OK when the audit ran; findings are returned separately.
 * A clean report means only that the supplied artifacts satisfy the selected
 * static policy. It does not prove that a device enforces these properties.
 */
drn_fwra_code_t drn_fwra_audit(const drn_fwra_release_t *release,
                               const drn_fwra_policy_t *policy,
                               drn_fwra_report_t *report);
/* Performs the base audit plus whole-release component constraints and
 * dependency-graph analysis. Consume the output install order only when both
 * dependency_graph_complete != 0 and audit.error_count == 0.
 * Configuration errors (duplicate/invalid rules or conflicts) return
 * DRN_FWRA_E_INVALID_ARGUMENT. */
drn_fwra_code_t drn_fwra_audit_release_profile(
    const drn_fwra_release_t *release,
    const drn_fwra_policy_t *policy,
    const drn_fwra_release_profile_t *profile,
    drn_fwra_release_plan_report_t *report);

/* Capability requirements participate in release-profile validation and the
 * dependency-first install graph. A requirement must resolve to exactly one
 * other artifact; provider_component_id can pin an implementation. */
const char *drn_fwra_finding_name(drn_fwra_finding_code_t code);
const char *drn_fwra_version_string(void);

#ifdef __cplusplus
}
#endif
#endif
