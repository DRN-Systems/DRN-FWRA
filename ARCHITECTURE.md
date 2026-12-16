# DRN-FWRA 0.19.0 architecture


## 0.12.0 whole-release component policy and dependency plan

The original `drn_fwra_audit()` API remains available for compatibility. The
new `drn_fwra_audit_release_profile()` API layers a release-wide profile over
the base artifact checks. Profiles define unique component rules, required or
forbidden components, version intervals, minimum security counters, an
optional component allow-list, and explicit pairwise conflicts.

The extended audit also rejects duplicate component identifiers, ambiguous
component dependencies, invalid version intervals and repeated dependency
entries. It produces a deterministic Kahn topological ordering in fixed-size
caller-independent report storage. A dependency must appear before every
artifact that requires it. Ties are resolved by original manifest order.

`dependency_graph_complete` means all dependency edges could be resolved
unambiguously and the graph was acyclic. It does not mean the complete release
passed policy. A caller must also require `audit.error_count == 0` before using
the install order. On cycles the report contains only the acyclic prefix and
marks the graph incomplete; consumers must reject it rather than execute that
partial prefix. Duplicate identifiers and unresolved/ambiguous edges also
invalidate graph completeness.

The algorithm is bounded by `DRN_FWRA_MAX_ARTIFACTS` and
`DRN_FWRA_MAX_DEPENDENCIES_PER_ARTIFACT`, uses fixed arrays, performs no heap
allocation, and does not recurse. Profile configuration errors (duplicate
rules/conflicts, invalid intervals, unknown flags or malformed pairs) are
reported as `DRN_FWRA_E_INVALID_ARGUMENT` rather than as release findings.

## 0.13.0 capability graph, manifest identity and release delta

Each artifact can declare a bounded array of provided capabilities and
required capabilities. A requirement is resolved against other artifacts only
and can pin a provider component ID. Resolution is strict: one compatible
provider is required. No compatible provider, provider-version mismatch and
multiple matching providers are distinct findings. Capability edges contribute
to indegree and edge-removal processing in the existing Kahn topological sort;
they also participate in cycle detection. The graph remains incomplete when
any capability declaration is malformed or unresolved.

Capability declarations are assertions made by the release author. FWRA
checks their internal consistency and ordering implications; it does not
reverse engineer a binary to prove that an API or feature is implemented.
Names and version semantics are application-defined and should be bound to the
same signed manifest used to produce the artifact descriptors.

`drn_fwra_verify_signed_manifest()` verifies the exact byte sequence passed by
the application callback and produces a SHA-256 digest of those bytes. It does
not canonicalize structured data, parse policy fields, or establish the key
trust path. Parser and trust adapters remain outside the small C11 core. An
OpenSSL integration test signs and verifies a canonical test manifest with an
actual Ed25519 key pair.

`drn_fwra_compare_releases()` performs a bounded descriptor-level comparison
by unique component ID. It detects additions/removals, version and security
counter changes (including decreases), payload digest/layout changes,
target/hardware compatibility changes, slot/flag changes, and dependency or
capability metadata changes. Dependency/capability declaration ordering alone
does not create a delta. Duplicate IDs and malformed descriptors mark the
comparison incomplete. The delta engine does not hash container bytes, verify
signatures, determine semantic compatibility, or accept/reject an update;
those decisions require the normal release audit and application policy.

## 0.16.0 ELF symbol-version resolution and Device Tree layout import

### GNU ELF symbol versions and build IDs

The ELF scanner resolves the `SHT_GNU_versym` index associated with each
`.dynsym` entry through `SHT_GNU_verdef` records and their auxiliary version
names. It preserves the version-hidden bit so default and non-default exports
remain distinguishable. Version names and defaultness participate in normalized
symbol identity and fingerprinting. `SHT_NOTE` GNU build IDs are extracted and
reported separately from the ABI fingerprint; the build ID is an artifact
identity hint, not an ABI compatibility decision.

`SHT_GNU_VERNEED` is detected but imported symbol-version requirements are not
parsed in this release. The comparison is therefore marked incomplete when
version-needed metadata exists. Version-definition hashes and `VERNEED`
string-table links/file ranges are checked before that conservative result is
reported. The parser requires usable section headers,
`.dynsym`, associated string tables and section-based note records. It does not
reconstruct prototypes, relocation behavior or complete platform ABI rules.

### Device Tree fixed-partitions adapter

`drn_fwra_layout_from_fdt()` performs a bounded two-pass walk over the supplied
FDT: the first pass requires exactly one `compatible = "fixed-partitions"`
container; the second imports its direct partition children. Address and size
cell widths must be explicitly set to one or two, and each child must have one
`reg` tuple. The caller provides device capacity and layout identity. Optional
`drn,*` properties map release component, A/B slot group, required and recovery
metadata into the common partition structure.

The adapter deliberately supports one non-nested fixed-partitions container
per DTB. It does not recursively interpret nested partition containers or
vendor-specific partition schemas. The existing layout auditor still performs
overflow, capacity, alignment, erase, overlap, A/B, payload mapping and
internal-gap checks after import. Leading/trailing unused capacity is allowed.
The FDT adapter and the layout auditor do not probe or modify hardware.

The 0.16.0 tests use GNU version-script shared objects with link-generated
build IDs and a synthetic FDT fixture. The fixture DSOs are linked without a
host C runtime to isolate defined-symbol version data; the comparison parser
and test executable remain sanitizer-instrumented.

## 0.15.0 SBOM JSON ingestion, ELF export inventory and flash layout

The 0.15.0 modules add three bounded, offline input paths on top of the 0.14.0
release-policy and update-assurance layer.

### SBOM JSON parser

`drn_fwra_sbom_json.c` (public header `drn_fwra_sbom_json.h`) parses JSON
into the existing normalized SBOM structures. It recognizes SPDX 2.3 JSON and
CycloneDX JSON 1.4-1.6, imports component/package identity, PURL, version text,
SHA-256 and dependency relations, and explicitly returns unsupported for
features outside the implemented subset. The parser rejects duplicate object
keys, escaped member names, malformed JSON, excessive depth/token count and
workspace exhaustion. The parser's fixed workspace is approximately 300 KiB
on the tested 64-bit ABI. No heap allocation or external JSON dependency is
used by the core.

The adapter does not claim full format conformance. It currently does not
support SPDX XML/tag-value/SPDX 3.x, CycloneDX XML or nested CycloneDX
components, and it rejects non-empty SPDX file collections. Unicode
surrogate-pair escapes are unsupported. Version text is retained; numeric
version conversion is limited to unsigned decimal and bounded three-part
numeric semantic versions. Only SHA-256 package hashes are mapped to the
normalized digest field. Applications should reject unsupported input or use
an independently validated richer adapter.

### ELF ABI-surface comparison

`drn_fwra_elf_abi.c` reads the ELF header and section-header table, locates one
`.dynsym` table and its linked string table, then normalizes defined dynamic
exports into a bounded symbol inventory. It accepts ELF32/ELF64 in either
endianness and compares `ET_EXEC`/`ET_DYN` type, class, byte order, machine,
header ABI flags and exported symbol names/types/bindings/visibility. OBJECT
and TLS symbol sizes participate in equality and fingerprinting. ELF type is
also included in the fingerprint.

GNU version sections cause an incomplete comparison because their semantic
version names/indices are not decoded. Prototypes, calling conventions derived
from source types, relocation semantics, aliases and implementation behavior
are outside scope. Sectionless ELF without `.dynsym` section metadata is not
supported. Therefore the module reports a dynamic export-surface difference;
it does not certify ABI or behavioral compatibility.

### Flash partition geometry

`drn_fwra_layout.c` evaluates a caller-provided partition table without opening
a device. It uses overflow-checked offset/size arithmetic and bounded pairwise
checks for overlaps, alignment, erase-block boundaries, A/B groups, required
component coverage and optional leading/internal gap rejection. The maximum is
64 partitions; the report is fixed-capacity. There is no direct flash probing,
partition-table parsing, erase operation or write operation.

These three modules are independent of networking and physical hardware. Their
results should be combined with authenticated release descriptors and the
existing base payload audit; metadata consistency alone does not establish
that the bytes on a device match the description.

## Position in the release pipeline

```text
Build / release pipeline
       |
       +-------------------------+--------------------------+
       |                         |                          |
       v                         v                          v
 MCUboot image               U-Boot FIT / FDT          UEFI FMP capsule
       |                         |                          |
       +-------------------------+--------------------------+
                                 |
                                 v
                     Structural and payload checks
                                 |
                 +---------------+----------------+
                 |                                |
                 v                                v
          TUF metadata chain               Generic policy core
          + target hash checks                     |
                 |                                |
                 +---------------+----------------+
                                 |
                                 v
                         Release decision
```

## Library layers

- `drn_fwra.c`: normalized release policy and bounded finding report.
- `drn_sha256.c`: deterministic SHA-256 with optional architecture-specific rotate primitives.
- `drn_mcuboot.c`: MCUboot image header and protected/unprotected TLV inspection.
- `drn_fdt.c`: bounded FDT v17+ parser and event walker.
- `drn_fit.c`: FIT image/configuration inventory, embedded/external image ranges, and callback-enabled SHA-256/SHA-384/SHA-512 payload-hash checks.
- `drn_fit_verify.c`: reconstructs the supported FIT signed-configuration message using the selected configuration and already-verified referenced-image hashes; delegates cryptographic verification.
- `drn_uefi_capsule.c`: EFI/FMP capsule and FMP image-header structure parser.
- `drn_tuf.c`: bounded JSON parser, canonicalization, root and delegated key-ID calculation, threshold/expiry/version checks, repository metadata links, nested delegation validation, ordered resolution, persistent rollback/freeze state checks, authenticated two-slot journal transactions with protected-floor recovery and target hash checks.
- `drn_fwra_diff.c`: normalized semantic-view comparison.
- `drn_crypto_openssl.c`: optional host-side OpenSSL adapters for TUF/FIT verification and SHA-256/SHA-512 hashing; not linked into core.

## Trust boundaries

### General release policy

Caller adapters must derive artifact descriptors and signature input from the same signed representation. The core does not parse arbitrary vendor manifests or silently select one of multiple conflicting fields. Unsupported fields and unverified signatures must stay unresolved.

### MCUboot

The parser validates image-header/TLV bounds, protected/unprotected region separation, SHA-256 TLVs and security-counter placement. It does not verify the MCUboot public-key signature or prove that an on-device bootloader enforces the package's counter.

### U-Boot FIT

The parser validates FDT structure, configuration references, embedded data, and in-container external `data-offset`/`data-position` ranges. The legacy audit API verifies SHA-256 in the freestanding core. The provider-enabled APIs accept SHA-256/SHA-384/SHA-512 callbacks and verify every supported hash node before configuration-signature verification. The signed-message builder uses a bounded selected-node subset and excludes signature subnodes and image `data` properties. A caller-supplied signature provider must resolve key hints through a trusted key store. Version 0.11.0 expands the `mkimage` harness to create and verify embedded, external-offset and fixed-external-position FIT artifacts, each with kernel-only and kernel+FDT+ramdisk configurations. `mkimage` and `dtc` were unavailable in this build environment, so the real-tool test was skipped. The implementation still needs a matrix of actual U-Boot releases before it is treated as production-compatible.

### UEFI FMP capsule

The parser checks EFI capsule and FMP item offsets, ordering, image header sizes and payload/vendor-code extents. Authentication and authorization are outside its scope.

### TUF

The 0.7.0 repository resolver verifies timestamp, snapshot and top-level targets metadata, then walks the authenticated delegation graph in signed array order. It validates each child metadata byte length/hash/version link, verifies the child threshold using keys from its authenticated parent, enforces every path/path-hash-prefix edge, and checks the final firmware payload. Search is pre-order depth-first, cycle-aware on the active path, bounded by eight delegation edges and a caller-selected visited-role budget. A matching terminating delegation stops later sibling search when its subtree has no target. The explicit caller-supplied-chain API remains available. The implementation uses caller-owned workspace and performs no network, filesystem or persistence operations.

The TUF implementation remains a bounded subset, not a full TUF client or conformance-certified implementation. `drn_fwra_tuf_state_advance()` must only be called after complete repository verification using the same authenticated root, timestamp/snapshot bytes, hash-provider policy and fixed update-start time. It prepares a candidate, checks timestamp/snapshot rollback and same-version immutability, enforces targets metadata version monotonicity and filename continuity, and resets cached snapshot/targets history when timestamp or snapshot role trust keys rotate. Version 0.9 added an authenticated state-record envelope, MAC callback and optional OpenSSL HMAC-SHA256 adapter. Version 0.10 adds callback-driven two-slot journal commit/recovery: write inactive slot, flush, read back, byte-compare and verify MAC, then atomically advance the independent generation floor. The application still owns durable storage callbacks, physical atomicity/flush semantics, MAC-key lifecycle, independent monotonic generation floor and secure clock. Commit calls against one journal store must be externally serialized. Root loading is structural, not authentication. The parser rejects floating-point JSON numbers. The dependency-free core supports SHA-256; the optional OpenSSL hash provider adds SHA-512. The optional OpenSSL signature provider supports Ed25519 and RSA-PSS-SHA256 for TUF, and RSA FIT configuration signatures with SHA-256. OpenSSL-backed FIT image hashing supports SHA-256/SHA-384/SHA-512; this does not imply support for every U-Boot signature algorithm. ECDSA is not supported yet.

### Differential path

`drn_fwra_compare_views()` compares two supplied normalized views. It is a detector of disagreement, not an oracle. The provenance and independence of the upstream parsers remain the caller's responsibility.

## Memory and resource model

- Core code does not call `malloc`, `calloc`, `realloc` or `free`.
- Public output structures have fixed maximum counts.
- TUF parsing uses a caller-owned 256 KiB opaque workspace; no heap or large temporary state-object stack allocation is required. The persistent state object is caller-owned; applications must size it with `sizeof(drn_fwra_tuf_state_t)` rather than hard-coding a byte count.
- FDT and firmware format parsers are bounded by maximum depth, node, image, config, key, token and input sizes.
- Resource-limit outcomes must be treated as inconclusive/fail-closed by a release pipeline.
- The 0.14.0 host validation inspected the core archive for allocator and libc memory/string/printing references; none of the checked symbols were undefined external dependencies.

## Performance and assembly

Portable C11 is the baseline. Optional x86/x86-64 and AArch64 inline assembly only replaces fixed rotate primitives in SHA-256; it is not a dedicated SHA instruction backend. Benchmarking on this host did not show a repeatable improvement, so the assembly option is not a universal optimization claim. Optional OpenSSL is isolated in another library and may use platform-optimized cryptographic primitives.

## Deliberate exclusions

No OTA transport, target flashing, boot ROM interaction, hardware fuse reading, filesystem extraction, general firmware decompression, MCUboot signing backend, full U-Boot compatibility matrix, full TUF repository client, network repository client, storage backend, secure clock or built-in device-specific state-MAC implementation is included.


## 0.7.0 delegated repository resolution

`drn_fwra_tuf_delegation_trust_load()` extracts and validates delegated public keys from an authenticated parent. `drn_fwra_tuf_verify_delegated_metadata()` verifies the delegated targets role's canonical signed object and threshold. `drn_fwra_tuf_verify_repository_resolved()` composes timestamp, snapshot, top-level targets, ordered sibling/nested delegation search and the final target payload. `drn_fwra_tuf_verify_repository()` remains as the explicit-chain interface. Snapshot metadata binds each delegated metadata file by logical `<role>.json` name, version, length and hash. Path restrictions are enforced at every edge. The maximum chain depth is eight.

The resolver does not perform network discovery or fetching: the caller supplies an offline catalog. Parent metadata order, not catalog order, determines priority. A matching role with missing or invalid metadata aborts resolution rather than falling through to a lower-priority sibling. Cycles on the active path are skipped. A terminating edge prunes pending DFS branches outside its subtree, including siblings queued by ancestor frames, after that subtree is exhausted. The caller is responsible for fetching the matching consistent-snapshot filename. Durable root/version state uses the caller-owned state API and the authenticated record/journal orchestration added in 0.9.0–0.10.0; the physical storage backend remains caller-supplied.

## 0.4.0 TUF root rotation

`drn_fwra_tuf_rotate_root()` implements the sequential root-rotation verification primitive. It parses the candidate root, requires `candidate.version == current.version + 1`, then verifies the candidate root metadata against the current root's `root` role and against the candidate root's own `root` role. A successful return yields a candidate trust structure; it does not mutate or persist the current trust root. The integrator must atomically persist the candidate only after success and must retain monotonic version state across restarts. This API does not implement repository fetching, delegated roles or consistent-snapshot naming/orchestration.


## 0.8.0 persistent TUF state foundation

`drn_fwra_tuf_state_init()` binds a new state record to an already authenticated root version and the root's timestamp/snapshot role key sets. After a repository verifier returns success, `drn_fwra_tuf_state_advance()` parses the exact timestamp/snapshot bytes and creates a caller-owned candidate. It compares timestamps strictly (equal version/equal bytes is `E_NO_UPDATE`), allows an unchanged snapshot under a newer timestamp only if the snapshot bytes are identical, and rejects snapshot rollback. For every `meta` entry in snapshot metadata it stores the logical filename, version and canonical descriptor fingerprint. Previously recorded filenames must remain present; versions cannot decrease; descriptors cannot change while keeping the same version.

If the authenticated root changes the timestamp or snapshot key set/threshold, prior timestamp/snapshot and targets-version state is discarded before accepting the new metadata. This mirrors TUF's cache invalidation behavior for recovery after fast-forward incidents. The application must first verify the complete repository and root-rotation chain; the state helper does not repeat metadata signature checks.

`drn_fwra_tuf_state_encode()` / `decode()` use a fixed-endian wire format, strict lengths/names and a trailing SHA-256 corruption checksum. The checksum is not an authenticity mechanism. The caller must MAC or otherwise authenticate stored bytes, protect against clock rollback, and commit state atomically. The API accepts the same optional metadata hash-provider callback as metadata-link verification, so repositories using SHA-512 snapshot links can use the OpenSSL provider; NULL selects SHA-256-only core verification. It has no filesystem, flash, secure-element or network dependency.

## 0.10.0 FIT interoperability harness

`tests/fit-mkimage-interop/run.sh` creates a three-image FIT and two RSA-signed configurations using real `mkimage` and `dtc`, then verifies both configurations through the current reconstruction and OpenSSL adapter. The harness is optional and CTest marks it skipped if the required U-Boot tools are not installed. The current 0.10.0 build environment lacks those tools, so real `mkimage` interoperability remains unverified here.


## 0.10.0 authenticated persistent state and journal

The state record envelope uses a fixed 20-byte header (`DRFA`, record version, 64-bit generation, 32-bit payload length), the portable state wire payload, and a 32-byte MAC. The MAC callback is invoked over the header and payload and must return exactly 32 bytes. The OpenSSL adapter uses HMAC-SHA256; a hardware-backed callback may keep the key non-exportable. The inner state wire retains a SHA-256 corruption checksum, which is not treated as an authentication mechanism.

`drn_fwra_tuf_state_record_select()` remains a low-level authenticated record selector. Production two-slot integrations should use `drn_fwra_tuf_state_journal_commit()` and `drn_fwra_tuf_state_journal_recover()`: the former writes and verifies the inactive slot before advancing the external generation floor; the latter accepts only the record exactly matching that floor. The physical storage backend and its durability guarantees remain caller-supplied.

State wire v2 expands snapshot metadata filename entries for longer delegated role names. The decoder continues to read 0.8.0 v1 records and materializes them as the current in-memory state version; the next successful authenticated write emits v2. Delegated role names are bounded UTF-8 strings up to 127 bytes. Snapshot metadata keys retain the raw logical `<role>.json` name; `drn_fwra_tuf_metadata_filename()` percent-encodes the complete role into a single transport/path component, including slash, dot and percent bytes. The OpenSSL adapter's HMAC implementation uses caller-supplied key bytes; integrations with TPMs or secure elements can implement the same callback without exporting key material. The generic core verifies the callback result, not the hardware key store itself.


## 0.10.0 journal transaction and recovery semantics

The journal uses two replaceable records and a separate monotonic generation floor. `drn_fwra_tuf_state_journal_commit()` stages the next generation into the inactive slot, flushes it, reads it back, compares exact bytes and verifies the MAC before calling the durable floor compare-and-set. Recovery accepts only a record whose authenticated generation equals the protected floor. A newer record is staged/uncommitted; an older one is stale. If the floor is zero, a previous interrupted first-enrollment write is not trusted and slot 0 is overwritten on retry.

The floor callback has a strict contract: compare-and-set must be atomic and durable; return 1 only after success, 0 on a compare conflict, and -1 only when no change occurred. Backends whose hardware reports an ambiguous counter-write result must read/resolve the counter before returning. The MAC key and floor must not be stored only in the two replaceable slots. This design has been tested with an in-memory fault-injection backend; no physical flash, TPM NV or secure-element power-loss test has been performed.


## 0.11.0 FIT hash-provider extension

`drn_fwra_fit_audit_ex()` applies a caller-provided hash callback to each FIT image hash node. The accepted names are `sha256`, `sha384` and `sha512`, and the returned digest length must match the algorithm exactly. A NULL provider preserves the freestanding SHA-256-only path. The OpenSSL adapter exposes `drn_fwra_fit_openssl_hash()` for the three algorithms. Provider-enabled signed-message and configuration-verification entry points reuse the same hash policy, ensuring that a selected configuration is not reported verified when one of its referenced images has no supported, valid hash.

The `mkimage` harness now covers the embedded-data form, external `data-offset` form (`-E`) and fixed `data-position` form (`-E -p`). It verifies two signed configurations in each form. The current environment did not have `mkimage` or `dtc`; those interoperability runs remain skipped. Synthetic host tests cover offset arithmetic, truncation, out-of-range positions and payload tampering.


## 0.14.0 SBOM, target compatibility and update simulation

The 0.14.0 assurance layer introduces three format-neutral modules:

- `drn_fwra_sbom.c` correlates caller-normalized SPDX/CycloneDX component data
  with release component IDs, numeric versions, SHA-256 descriptors and
  dependency sets. It is not an SPDX or CycloneDX parser.
- `drn_fwra_compat.c` evaluates a candidate against a target snapshot,
  including hardware range, security floor, installed component rollback,
  bootloader ABI providers/requirements, flash-layout identity, recovery and
  A/B constraints.
- `drn_fwra_simulate.c` composes delta, compatibility, release-profile and
  optional SBOM reports, then calculates the transitive impact set across
  component, capability and bootloader-ABI dependency edges. ABI and capability
  provider edges participate in topological ordering and cycle detection.

All structures are caller-owned and fixed-capacity. No hardware probing,
filesystem access, JSON/XML parsing or update execution is performed. SBOM
format adapters and authenticated target-state acquisition remain application
responsibilities. The simulation propagates a changed provider to its consumers,
including capability consumers whose ordinary component-dependency vector is
empty. `can_apply` is therefore a static metadata/policy result, not a promise
that a physical update will succeed.


## 0.17.0 imported ELF symbol-version requirements

The ELF scanner now parses `SHT_GNU_VERNEED` records and their `Vernaux`
chains, resolves provider SONAMEs and required version names through the
linked dynamic string table, verifies the GNU ELF name hash, enforces unique
version indices and binds undefined `.dynsym` entries through `.gnu.version`.
Resolved imports are sorted into a deterministic inventory and participate in
ABI comparison and SHA-256 ABI fingerprints. A malformed or unmapped import
version index fails closed; the parser does not silently omit it. Function
prototypes, C++ ABI, relocation semantics and loader search/interposition are
still outside this ABI surface.

## 0.17.0 binary/SBOM correlation

`drn_fwra_correlate_elf_binary_sbom()` computes SHA-256 over exact ELF bytes,
compares it with the authenticated release descriptor and normalized SBOM
hash, and reports the ELF build ID and ABI fingerprint. The function does not
promote a build ID or ABI fingerprint to a content-integrity primitive; only
the exact byte digest is used for artifact/SBOM hash equality.

## 0.17.0 layout transition analysis

`drn_fwra_compare_layout_transition()` performs a bounded metadata comparison
between old and candidate layouts. Removed/shrunk partitions mark possible
data loss; moved, resized, remapped or geometrically changed partitions require
migration. The result is static planning metadata only: no flash reads/writes,
data migration, filesystem resize or power-fail simulation is performed.


## 0.19.0 bounded DWARF4/5 and C++ base-layout surface

`drn_fwra_dwarf_inspect_elf()` reads linked ELF32/ELF64 `ET_EXEC` and
`ET_DYN` files. The parser supports a bounded DWARF4/5 DWARF32 subset,
including DWARF5 compile/partial unit headers and indexed string/address
forms when the CU base attributes and version-5 contribution headers are
valid. Indexed strings resolve through `.debug_str_offsets` and `.debug_str`;
indexed addresses resolve through `.debug_addr` using the CU address size.
The parser does not allocate and writes into caller-owned bounded models.

The DIE model includes named base, aggregate/class/union/enum/typedef,
pointer/reference, array and cv/restrict/atomic types; fixed one-dimensional
array counts; aggregate members and bitfields; enum values; and external
function linkage names, return/parameter type labels, prototype/variadic
state and calling-convention codes. Direct non-virtual C++ base classes with
constant member offsets are represented with base type, offset, class-versus-
struct identity and accessibility metadata when present. Virtual or dynamic
base offsets make the model incomplete.

The parser rejects ET_REL because `.rel[a].debug_*` relocations are not
applied. DWARF64, DWARF4 `.debug_types`, DWARF5 type/skeleton/split unit types,
split-DWARF `.dwo`, compressed sections, duplicate debug section names and
unresolved debug relocations are unsupported. DWARF5 supplementary forms and
`DW_FORM_data16` are not implemented; `loclistx`/`rnglistx` indices can be
consumed but location/range lists are not expanded. Unsupported declaration
indirection, unresolved/anonymous types, non-constant member locations,
multidimensional or non-C array bounds, templates, pointer-to-member types
and virtual inheritance result in an incomplete model or `UNSUPPORTED`.

C++ fixture compilation is optional when a GNU/Clang C++ compiler is
available. This does not change the library language: the production library
and public API remain C11. Model and workspace sizes are large and must be
caller-owned static/application memory, not a small embedded stack. A
complete/equal result only covers this bounded debug-info surface; it does
not prove full C/C++ ABI, runtime loader or relocation compatibility. The
DWARF result must be combined with dynamic symbol/version comparison and
other binary assurance checks.
