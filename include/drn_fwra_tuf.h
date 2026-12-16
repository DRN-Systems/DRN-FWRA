#ifndef DRN_FWRA_TUF_H
#define DRN_FWRA_TUF_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DRN_FWRA_TUF_MAX_TOKENS 4096u
#define DRN_FWRA_TUF_MAX_KEYS 32u
#define DRN_FWRA_TUF_MAX_ROLES 16u
#define DRN_FWRA_TUF_MAX_KEYS_PER_ROLE 32u
#define DRN_FWRA_TUF_MAX_KEY_TEXT 2048u
#define DRN_FWRA_TUF_MAX_CANONICAL 65536u
#define DRN_FWRA_TUF_MAX_SIGNATURE 8192u
#define DRN_FWRA_TUF_MAX_DELEGATIONS 32u
#define DRN_FWRA_TUF_MAX_DELEGATION_PATHS 16u
#define DRN_FWRA_TUF_MAX_PATH_PATTERN 256u
#define DRN_FWRA_TUF_MAX_DELEGATION_DEPTH 8u
#define DRN_FWRA_TUF_MAX_VISITED_ROLES 256u
#define DRN_FWRA_TUF_ID_SIZE 65u
#define DRN_FWRA_TUF_ROLE_NAME_SIZE 128u
#define DRN_FWRA_TUF_METADATA_FILENAME_SIZE (((DRN_FWRA_TUF_ROLE_NAME_SIZE - 1u) * 3u) + 27u)
#define DRN_FWRA_TUF_STATE_MAX_METADATA 256u
#define DRN_FWRA_TUF_STATE_NAME_SIZE (DRN_FWRA_TUF_ROLE_NAME_SIZE + 27u)
#define DRN_FWRA_TUF_STATE_FORMAT_VERSION 2u
#define DRN_FWRA_TUF_STATE_WIRE_MAX (196u + (DRN_FWRA_TUF_STATE_MAX_METADATA * (DRN_FWRA_TUF_STATE_NAME_SIZE + 40u)))
#define DRN_FWRA_TUF_STATE_RECORD_HEADER_SIZE 20u
#define DRN_FWRA_TUF_STATE_AUTH_TAG_SIZE 32u
#define DRN_FWRA_TUF_STATE_RECORD_VERSION 1u
#define DRN_FWRA_TUF_STATE_RECORD_WIRE_MAX (DRN_FWRA_TUF_STATE_WIRE_MAX + DRN_FWRA_TUF_STATE_RECORD_HEADER_SIZE + DRN_FWRA_TUF_STATE_AUTH_TAG_SIZE)

typedef enum drn_fwra_tuf_status {
    DRN_FWRA_TUF_OK = 0,
    DRN_FWRA_TUF_E_ARGUMENT = -1,
    DRN_FWRA_TUF_E_JSON = -2,
    DRN_FWRA_TUF_E_LIMIT = -3,
    DRN_FWRA_TUF_E_SCHEMA = -4,
    DRN_FWRA_TUF_E_KEY_ID = -5,
    DRN_FWRA_TUF_E_EXPIRED = -6,
    DRN_FWRA_TUF_E_VERSION = -7,
    DRN_FWRA_TUF_E_SIGNATURE = -8,
    DRN_FWRA_TUF_E_THRESHOLD = -9,
    DRN_FWRA_TUF_E_UNSUPPORTED = -10,
    DRN_FWRA_TUF_E_HASH = -11,
    DRN_FWRA_TUF_E_LENGTH = -12,
    DRN_FWRA_TUF_E_PATH = -13,
    DRN_FWRA_TUF_E_NOT_FOUND = -14,
    DRN_FWRA_TUF_E_METADATA = -15,
    DRN_FWRA_TUF_E_NO_UPDATE = -16,
    DRN_FWRA_TUF_E_AUTH = -17,
    DRN_FWRA_TUF_E_CONFLICT = -18,
    DRN_FWRA_TUF_E_STORAGE = -19
} drn_fwra_tuf_status_t;

enum {
    DRN_FWRA_TUF_F_UNKNOWN_FIELDS_PRESERVED = 1u << 0,
    DRN_FWRA_TUF_F_SIGNATURE_DUPLICATE = 1u << 1,
    DRN_FWRA_TUF_F_SIGNATURE_UNAUTHORIZED = 1u << 2,
    DRN_FWRA_TUF_F_EXPIRY_NOT_CHECKED = 1u << 3,
    DRN_FWRA_TUF_F_TARGET_PATH_SUSPICIOUS = 1u << 4
};

typedef struct drn_fwra_tuf_key {
    char keyid[DRN_FWRA_TUF_ID_SIZE];
    char keytype[16];
    char scheme[40];
    char public_key[DRN_FWRA_TUF_MAX_KEY_TEXT];
    size_t public_key_size;
} drn_fwra_tuf_key_t;

typedef struct drn_fwra_tuf_role {
    char name[64];
    char keyids[DRN_FWRA_TUF_MAX_KEYS_PER_ROLE][DRN_FWRA_TUF_ID_SIZE];
    uint32_t key_count;
    uint32_t threshold;
} drn_fwra_tuf_role_t;

typedef struct drn_fwra_tuf_root {
    uint64_t version;
    uint64_t expires_epoch;
    uint32_t key_count;
    uint32_t role_count;
    drn_fwra_tuf_key_t keys[DRN_FWRA_TUF_MAX_KEYS];
    drn_fwra_tuf_role_t roles[DRN_FWRA_TUF_MAX_ROLES];
} drn_fwra_tuf_root_t;

typedef int (*drn_fwra_tuf_verify_fn)(
    void *context,
    const char *keytype,
    const char *scheme,
    const uint8_t *public_key_text,
    size_t public_key_text_size,
    const uint8_t *signature,
    size_t signature_size,
    const uint8_t *canonical_signed_object,
    size_t canonical_signed_object_size);
typedef int (*drn_fwra_tuf_hash_fn)(
    void *context,
    const char *algorithm,
    const uint8_t *data,
    size_t data_size,
    uint8_t *digest,
    size_t digest_capacity,
    size_t *digest_size);

typedef struct drn_fwra_tuf_report {
    char role[DRN_FWRA_TUF_ROLE_NAME_SIZE];
    uint64_t version;
    uint64_t expires_epoch;
    uint32_t threshold;
    uint32_t valid_signatures;
    uint32_t signature_entries;
    uint32_t flags;
} drn_fwra_tuf_report_t;

typedef struct drn_fwra_tuf_workspace {
    /* Workspace is caller-owned. No heap allocation is performed. */
    uint64_t _alignment;
    uint8_t opaque[262144u];
} drn_fwra_tuf_workspace_t;

/* Persistent rollback/freeze state. Treat this object as security-critical: a
 * deployment must store it atomically and authenticate it (for example with a
 * device-held MAC key or protected storage). The wire checksum detects
 * accidental corruption but is NOT an authenticity mechanism. */
typedef struct drn_fwra_tuf_state_metadata {
    char filename[DRN_FWRA_TUF_STATE_NAME_SIZE];
    uint64_t version;
    uint8_t descriptor_sha256[32];
} drn_fwra_tuf_state_metadata_t;

typedef struct drn_fwra_tuf_state {
    uint32_t magic;
    uint32_t format_version;
    uint64_t root_version;
    uint64_t timestamp_version;
    uint64_t snapshot_version;
    uint8_t timestamp_sha256[32];
    uint8_t snapshot_sha256[32];
    uint8_t timestamp_role_trust_sha256[32];
    uint8_t snapshot_role_trust_sha256[32];
    uint32_t metadata_count;
    drn_fwra_tuf_state_metadata_t metadata[DRN_FWRA_TUF_STATE_MAX_METADATA];
} drn_fwra_tuf_state_t;

/* Initialize state from an already authenticated trusted root. */
drn_fwra_tuf_status_t drn_fwra_tuf_state_init(
    const drn_fwra_tuf_root_t *trusted_root,
    drn_fwra_tuf_state_t *state);

/* Build a candidate persistent state after the caller has successfully run
 * drn_fwra_tuf_verify_repository[_resolved]() with the SAME root, timestamp,
 * snapshot and fixed update start time. Enforces monotonic timestamp,
 * snapshot and every targets/delegated-targets metadata version, preserves all
 * previously listed snapshot metadata filenames, and rejects changed bytes
 * under an unchanged timestamp/snapshot/role version. Does not modify
 * trusted_state. Commit candidate_state only after all application checks
 * succeed and only via atomic, authenticated persistent storage. The output
 * buffer may be partially written on any non-OK return and must be ignored.
 * hash/hash_context are the optional metadata-link hash provider (NULL means
 * SHA-256 only); use the same provider policy as the repository verifier.
 * If timestamp version is unchanged and its bytes are identical, returns
 * DRN_FWRA_TUF_E_NO_UPDATE (normal no-update condition). */
drn_fwra_tuf_status_t drn_fwra_tuf_state_advance(
    const drn_fwra_tuf_state_t *trusted_state,
    const drn_fwra_tuf_root_t *trusted_root,
    const uint8_t *timestamp_json, size_t timestamp_json_size,
    const uint8_t *snapshot_json, size_t snapshot_json_size,
    uint64_t fixed_update_start_epoch,
    drn_fwra_tuf_hash_fn hash, void *hash_context,
    drn_fwra_tuf_workspace_t *workspace,
    drn_fwra_tuf_state_t *candidate_state);

/* Portable, fixed-endian state encoding. The trailing SHA-256 checksum is for
 * corruption detection only; authenticate the encoded bytes externally. */
size_t drn_fwra_tuf_state_wire_size(const drn_fwra_tuf_state_t *state);
drn_fwra_tuf_status_t drn_fwra_tuf_state_encode(
    const drn_fwra_tuf_state_t *state, uint8_t *output, size_t output_capacity,
    size_t *output_size);
/* On a malformed but checksum-valid wire record, state may be partially
 * written and must be ignored unless DRN_FWRA_TUF_OK is returned. */
drn_fwra_tuf_status_t drn_fwra_tuf_state_decode(
    const uint8_t *input, size_t input_size, drn_fwra_tuf_state_t *state);

/* Authenticated state records wrap the portable state wire format in a
 * generation-numbered envelope. The MAC is supplied by the embedding
 * application (hardware-backed key slots are supported). The callback must
 * produce exactly DRN_FWRA_TUF_STATE_AUTH_TAG_SIZE bytes. The MAC covers the
 * complete record header and payload, including the inner corruption digest.
 * A generation floor must come from independently protected monotonic storage
 * to prevent replay of an older but correctly authenticated record. */
typedef int (*drn_fwra_tuf_state_mac_fn)(
    void *context, const uint8_t *data, size_t data_size,
    uint8_t *tag, size_t tag_capacity, size_t *tag_size);

size_t drn_fwra_tuf_state_record_wire_size(const drn_fwra_tuf_state_t *state);
drn_fwra_tuf_status_t drn_fwra_tuf_state_record_encode(
    const drn_fwra_tuf_state_t *state, uint64_t generation,
    drn_fwra_tuf_state_mac_fn mac, void *mac_context,
    uint8_t *output, size_t output_capacity, size_t *output_size);
drn_fwra_tuf_status_t drn_fwra_tuf_state_record_decode(
    const uint8_t *input, size_t input_size, uint64_t minimum_generation,
    drn_fwra_tuf_state_mac_fn mac, void *mac_context,
    uint64_t *generation, drn_fwra_tuf_state_t *state);

/* Select the newest authenticated record from a two-slot journal. One valid
 * slot is sufficient for power-loss recovery. Equal generations with different
 * bytes are rejected as a conflict. Callers write the inactive slot, flush,
 * read it back and only then publish its slot index. Both slots must live in
 * storage whose key/MAC verifier cannot be replaced by the attacker. */
drn_fwra_tuf_status_t drn_fwra_tuf_state_record_select(
    const uint8_t *slot_a, size_t slot_a_size,
    const uint8_t *slot_b, size_t slot_b_size,
    uint64_t minimum_generation,
    drn_fwra_tuf_state_mac_fn mac, void *mac_context,
    uint64_t *generation, uint32_t *selected_slot,
    drn_fwra_tuf_state_t *state);

/* Durable two-slot journal transaction callbacks. read_slot returns 1 when a
 * slot exists, 0 when it is empty, and -1 on storage failure. write_slot and
 * flush_slot return exactly 1 on success and 0 on failure. read_generation_floor returns 1 on
 * success. advance_generation_floor MUST implement an atomic durable compare-
 * and-set: return 1 only if the current floor equals expected_generation and
 * it was durably advanced to new_generation; return 0 on compare conflict and
 * -1 on I/O failure WITHOUT changing the floor. The floor must reside in
 * independently rollback-resistant storage (e.g. TPM NV counter/secure
 * element monotonic counter), not in either journal slot. */
typedef int (*drn_fwra_tuf_journal_read_slot_fn)(
    void *context, uint32_t slot, uint8_t *output, size_t output_capacity,
    size_t *output_size);
typedef int (*drn_fwra_tuf_journal_write_slot_fn)(
    void *context, uint32_t slot, const uint8_t *data, size_t data_size);
typedef int (*drn_fwra_tuf_journal_flush_slot_fn)(void *context, uint32_t slot);
typedef int (*drn_fwra_tuf_journal_read_floor_fn)(void *context, uint64_t *generation);
typedef int (*drn_fwra_tuf_journal_advance_floor_fn)(
    void *context, uint64_t expected_generation, uint64_t new_generation);
typedef struct drn_fwra_tuf_journal_store {
    void *context;
    drn_fwra_tuf_journal_read_slot_fn read_slot;
    drn_fwra_tuf_journal_write_slot_fn write_slot;
    drn_fwra_tuf_journal_flush_slot_fn flush_slot;
    drn_fwra_tuf_journal_read_floor_fn read_generation_floor;
    drn_fwra_tuf_journal_advance_floor_fn advance_generation_floor;
} drn_fwra_tuf_journal_store_t;

/* Recover only the record whose generation EXACTLY equals the protected floor.
 * A newer record is treated as an uncommitted staged write; an older record is
 * stale. This makes power loss before the floor compare-and-set recover the
 * previous state, and power loss after it recover the new state. At least one
 * slot must contain the authenticated floor generation. Both buffers are
 * caller-owned and each must have DRN_FWRA_TUF_STATE_RECORD_WIRE_MAX bytes. */
drn_fwra_tuf_status_t drn_fwra_tuf_state_journal_recover(
    const drn_fwra_tuf_journal_store_t *store,
    drn_fwra_tuf_state_mac_fn mac, void *mac_context,
    uint8_t *slot_a_buffer, uint8_t *slot_b_buffer, size_t buffer_capacity,
    uint64_t *generation, uint32_t *selected_slot,
    drn_fwra_tuf_state_t *state);

/* Commit a fully verified candidate state. The caller MUST serialize all
 * commits against one journal store (e.g. with an external mutex); this API is
 * not a multi-writer lock. The inactive slot is written and flushed, read back,
 * byte-compared and MAC-verified BEFORE the protected floor
 * is atomically advanced. A slot with generation floor+1 is ignored by
 * recover() until the floor advances. If power fails before that compare-and-set
 * the old state remains active; after it, the new state is active. Do not
 * install/publish a firmware update until this function returns OK. Uses three
 * caller-owned buffers (slot A, slot B, read-back), each at least
 * DRN_FWRA_TUF_STATE_RECORD_WIRE_MAX bytes. */
drn_fwra_tuf_status_t drn_fwra_tuf_state_journal_commit(
    const drn_fwra_tuf_state_t *candidate_state,
    const drn_fwra_tuf_journal_store_t *store,
    drn_fwra_tuf_state_mac_fn mac, void *mac_context,
    uint8_t *slot_a_buffer, uint8_t *slot_b_buffer, uint8_t *readback_buffer,
    size_t buffer_capacity, uint64_t *committed_generation,
    uint32_t *committed_slot);

/* Load and structurally validate a trusted root.json. Each key ID is
 * recomputed as SHA-256(canonical JSON key object). This function does not
 * authenticate root.json; bootstrap/rotation signatures must be verified
 * with drn_fwra_tuf_verify_metadata(). */
drn_fwra_tuf_status_t drn_fwra_tuf_root_load(
    const uint8_t *json, size_t json_size,
    drn_fwra_tuf_root_t *root,
    drn_fwra_tuf_workspace_t *workspace);

/* Verify a sequential TUF root rotation. The candidate root must have
 * version current_root->version + 1 and satisfy the root signature threshold
 * under BOTH the currently trusted root and the candidate root. The caller
 * must persist candidate_root atomically only after DRN_FWRA_TUF_OK. This
 * routine does not provide durable rollback protection by itself. */
drn_fwra_tuf_status_t drn_fwra_tuf_rotate_root(
    const uint8_t *candidate_json, size_t candidate_json_size,
    const drn_fwra_tuf_root_t *current_root,
    uint64_t now_epoch,
    drn_fwra_tuf_verify_fn verify, void *verify_context,
    drn_fwra_tuf_workspace_t *workspace,
    drn_fwra_tuf_root_t *candidate_root);

/* Verify one TUF metadata role against an already trusted root. Signatures
 * use TUF's hex encoding and are checked over canonical JSON of "signed".
 * now_epoch and minimum_version are caller-supplied to avoid hidden clock or
 * persistent-state dependencies. */
drn_fwra_tuf_status_t drn_fwra_tuf_verify_metadata(
    const uint8_t *json, size_t json_size,
    const char *expected_role,
    const drn_fwra_tuf_root_t *trusted_root,
    uint64_t now_epoch,
    uint64_t minimum_version,
    drn_fwra_tuf_verify_fn verify,
    void *verify_context,
    drn_fwra_tuf_workspace_t *workspace,
    drn_fwra_tuf_report_t *report);

/* Checks a parent metadata file's signed.meta[child_name] descriptor against
 * the exact child bytes: length, hash and child signed.version. The child's
 * signature must be checked separately with drn_fwra_tuf_verify_metadata().
 * A NULL hash provider supports SHA-256 only; optional providers can add
 * SHA-512 or other explicitly supported algorithms. */
drn_fwra_tuf_status_t drn_fwra_tuf_verify_metadata_link(
    const uint8_t *parent_json, size_t parent_json_size,
    const char *child_name,
    const uint8_t *child_json, size_t child_json_size,
    drn_fwra_tuf_hash_fn hash, void *hash_context,
    drn_fwra_tuf_workspace_t *workspace);

/* Extract and enforce one delegation edge from a signed targets metadata
 * document. The function checks role uniqueness, delegated key references,
 * threshold bounds, path/path_hash_prefixes syntax and target authorization.
 * It returns the delegated key IDs and threshold for the caller's signature
 * verification step. Call this once for EVERY edge in a nested delegation
 * chain: authorization must satisfy every ancestor's path constraints.
 * path_hash_prefixes are evaluated as SHA-256(target_path) hex prefixes. */
typedef struct drn_fwra_tuf_delegation {
    char name[DRN_FWRA_TUF_ROLE_NAME_SIZE];
    char keyids[DRN_FWRA_TUF_MAX_KEYS_PER_ROLE][DRN_FWRA_TUF_ID_SIZE];
    uint32_t key_count;
    uint32_t threshold;
    uint32_t path_count;
    char paths[DRN_FWRA_TUF_MAX_DELEGATION_PATHS][DRN_FWRA_TUF_MAX_PATH_PATTERN];
    uint32_t hash_prefix_count;
    char hash_prefixes[DRN_FWRA_TUF_MAX_DELEGATION_PATHS][65];
    uint8_t terminating;
    uint8_t uses_hash_prefixes;
} drn_fwra_tuf_delegation_t;

drn_fwra_tuf_status_t drn_fwra_tuf_delegation_authorize(
    const uint8_t *parent_targets_json, size_t parent_targets_json_size,
    const char *delegated_role, const char *target_path,
    drn_fwra_tuf_workspace_t *workspace,
    drn_fwra_tuf_delegation_t *delegation);

/* Caller-owned delegated trust material. The public keys are copied from the
 * parent's signed delegations.keys map only after key-ID recomputation and
 * path authorization. This object is intentionally separate from workspace
 * to keep the parser workspace bounded and reusable. */
typedef struct drn_fwra_tuf_delegation_trust {
    drn_fwra_tuf_delegation_t policy;
    uint32_t key_count;
    drn_fwra_tuf_key_t keys[DRN_FWRA_TUF_MAX_KEYS_PER_ROLE];
} drn_fwra_tuf_delegation_trust_t;

drn_fwra_tuf_status_t drn_fwra_tuf_delegation_trust_load(
    const uint8_t *parent_targets_json, size_t parent_targets_json_size,
    const char *delegated_role, const char *target_path,
    drn_fwra_tuf_workspace_t *workspace,
    drn_fwra_tuf_delegation_trust_t *trust);

/* Verify a delegated targets metadata file against the delegated key set
 * extracted from its already-authenticated parent targets metadata. The
 * parent must itself have passed its own TUF signature verification. */
drn_fwra_tuf_status_t drn_fwra_tuf_verify_delegated_metadata(
    const uint8_t *delegated_json, size_t delegated_json_size,
    const drn_fwra_tuf_delegation_trust_t *trust,
    uint64_t now_epoch, uint64_t minimum_version,
    drn_fwra_tuf_verify_fn verify, void *verify_context,
    drn_fwra_tuf_workspace_t *workspace,
    drn_fwra_tuf_report_t *report);

typedef struct drn_fwra_tuf_delegated_metadata {
    const char *role_name;
    const uint8_t *json;
    size_t json_size;
    uint64_t minimum_version;
} drn_fwra_tuf_delegated_metadata_t;

typedef struct drn_fwra_tuf_repository_report {
    drn_fwra_tuf_report_t timestamp;
    drn_fwra_tuf_report_t snapshot;
    drn_fwra_tuf_report_t targets;
    drn_fwra_tuf_report_t leaf_delegated;
    uint32_t delegated_roles_verified;
    uint32_t roles_considered;
    uint32_t roles_visited;
    uint32_t roles_skipped_cycles;
    uint32_t terminating_stops;
    uint32_t delegation_depth;
    char resolved_role[DRN_FWRA_TUF_ROLE_NAME_SIZE];
    char delegation_path[DRN_FWRA_TUF_MAX_DELEGATION_DEPTH + 1u][DRN_FWRA_TUF_ROLE_NAME_SIZE];
} drn_fwra_tuf_repository_report_t;

/* End-to-end offline repository check:
 * timestamp -> snapshot -> top-level targets -> optional delegated targets
 * chain -> exact target payload. Every metadata signature, version, expiry,
 * parent length/hash link, delegation path constraint and final target hash
 * is checked. Snapshot metadata uses logical names such as "vendor.json";
 * callers may obtain consistent-snapshot fetch names with
 * drn_fwra_tuf_metadata_filename(). The first targets metadata must already
 * be trusted by the supplied trusted_root. The trusted root itself must have
 * been authenticated during bootstrap/rotation. */
drn_fwra_tuf_status_t drn_fwra_tuf_verify_repository(
    const drn_fwra_tuf_root_t *trusted_root,
    const uint8_t *timestamp_json, size_t timestamp_json_size,
    uint64_t minimum_timestamp_version,
    const uint8_t *snapshot_json, size_t snapshot_json_size,
    uint64_t minimum_snapshot_version,
    const uint8_t *targets_json, size_t targets_json_size,
    uint64_t minimum_targets_version,
    const drn_fwra_tuf_delegated_metadata_t *delegated,
    size_t delegated_count,
    const char *target_path,
    const uint8_t *target_data, size_t target_data_size,
    uint64_t now_epoch,
    drn_fwra_tuf_verify_fn verify, void *verify_context,
    drn_fwra_tuf_hash_fn hash, void *hash_context,
    drn_fwra_tuf_workspace_t *workspace,
    drn_fwra_tuf_repository_report_t *report);

/* Resolve a target through the ordered delegation graph. Unlike the explicit
 * chain API above, this API receives a catalog of available delegated
 * metadata and follows each parent's signed delegations.roles array in order.
 * A matching terminating delegation prunes later DFS work outside that
 * delegation subtree when the subtree does not contain the target. Cycles are
 * skipped along the active delegation path. Missing metadata for a matching
 * role is fatal and returns DRN_FWRA_TUF_E_METADATA.
 * max_roles_visited=0 selects DRN_FWRA_TUF_MAX_VISITED_ROLES; larger values
 * are rejected. Metadata catalog role names are logical names (without the
 * .json suffix); snapshot links are checked against role.json. */
drn_fwra_tuf_status_t drn_fwra_tuf_verify_repository_resolved(
    const drn_fwra_tuf_root_t *trusted_root,
    const uint8_t *timestamp_json, size_t timestamp_json_size,
    uint64_t minimum_timestamp_version,
    const uint8_t *snapshot_json, size_t snapshot_json_size,
    uint64_t minimum_snapshot_version,
    const uint8_t *targets_json, size_t targets_json_size,
    uint64_t minimum_targets_version,
    const drn_fwra_tuf_delegated_metadata_t *metadata_catalog,
    size_t metadata_catalog_count,
    const char *target_path,
    const uint8_t *target_data, size_t target_data_size,
    uint64_t now_epoch,
    size_t max_roles_visited,
    drn_fwra_tuf_verify_fn verify, void *verify_context,
    drn_fwra_tuf_hash_fn hash, void *hash_context,
    drn_fwra_tuf_workspace_t *workspace,
    drn_fwra_tuf_repository_report_t *report);

/* Construct the transport filename for one metadata role. The logical
 * snapshot METAPATH remains the raw role name plus ".json"; this function
 * percent-encodes the role as ONE URL path component before adding .json.
 * This is not a local filesystem path: callers must not percent-decode it and
 * concatenate it with a filesystem directory. Examples: 7.targets.json,
 * 12.team%2Fboard.json, 12.%2E%2E%2Frole.json. Non-consistent snapshots omit
 * the version prefix. Role names are bounded UTF-8 strings. */
drn_fwra_tuf_status_t drn_fwra_tuf_metadata_filename(
    const char *role_name, uint64_t version, int consistent_snapshot,
    char *output, size_t output_capacity);

/* Checks a target file's exact length and hashes against a targets role
 * metadata object. Path matching is exact; the target path is also checked
 * against absolute paths, backslashes and dot/dot-dot path segments. */
drn_fwra_tuf_status_t drn_fwra_tuf_verify_target(
    const uint8_t *targets_json, size_t targets_json_size,
    const char *target_path,
    const uint8_t *target_data, size_t target_data_size,
    drn_fwra_tuf_hash_fn hash, void *hash_context,
    drn_fwra_tuf_workspace_t *workspace);

#ifdef __cplusplus
}
#endif
#endif
