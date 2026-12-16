# DRN Firmware Release Assurance (DRN-FWRA) 0.19.0

DRN-FWRA is a native C11 library for **offline firmware-release assurance**. It inspects firmware images, update metadata and release artifacts before they enter a distribution pipeline. It is designed to be embedded in CI systems, release tooling, vendor applications and other C/C++ software. The core does not communicate with a target device and does not require physical hardware.

It is not an OTA client, bootloader, flasher, firmware extractor or replacement for MCUboot, U-Boot, TUF or Uptane. It is an independent inspection and policy layer around release artifacts.

## 0.19.0 capabilities

### Generic release policy core

- Overflow-safe payload ranges and overlap detection.
- SHA-256 payload verification.
- Signature-provider callback over caller-supplied canonical manifest bytes.
- Hardware family/revision compatibility policy.
- Rollback/security-counter policy checks.
- Dependency presence and version-range checks.
- Whole-release required/forbidden component rules, version/security-counter bounds, allow-list and conflicts.
- Versioned capability providers/requirements, unique-provider resolution and capability dependency edges.
- Duplicate/ambiguous component detection, cycle detection and dependency-first install planning.
- Standalone exact-byte signed-manifest verification with a SHA-256 manifest identity.
- Previous-to-candidate release descriptor delta report, including added/removed components, ABI/layout changes and rollback-risk flags.
- Normalized SBOM-to-release correlation for component identity, numeric version, SHA-256 and dependency parity.
- Target update compatibility checks for hardware revision, bootloader ABI, flash layout, rollback floor, recovery and A/B requirements.
- Update impact simulation with affected-component dependency closure and dependency-first execution order.
- Direct bounded JSON ingestion for SPDX 2.3 and CycloneDX 1.4-1.6 SBOM documents.
- ELF32/ELF64 dynamic-export and imported symbol-version requirement comparison, including GNU VERDEF/VERNEED, provider SONAMEs, version flags, GNU build IDs and normalized import/export fingerprints.
- Bounded DWARF4/5 DWARF32 debug type and external-function prototype extraction/comparison from linked ET_EXEC/ET_DYN ELF files, including DWARF5 indexed strings/addresses, named structures/classes/unions/enums, non-virtual base-class layout, member offsets/bitfields, enumerator constants, typedef/pointer/array/qualifier chains and function parameter/return labels.
- Static flash partition geometry and previous-to-candidate layout transition analysis, including data-migration/data-loss risk; bounded Device Tree `fixed-partitions` import.
- Exact-binary SHA-256 correlation against signed release descriptors and normalized SBOM components; A/B slot metadata and recovery-artifact presence checks.
- Bounded reports; no heap allocation in the core.


### Whole-release component profiles and dependency planning (0.12.0)

`drn_fwra_audit_release_profile()` builds on the base artifact audit and evaluates
release-wide component constraints:

- Required and forbidden components.
- Per-component minimum/maximum version and minimum security counter.
- Optional allow-list mode (`DRN_FWRA_PROFILE_F_REJECT_UNLISTED_COMPONENTS`).
- Explicit mutually-conflicting component pairs.
- Duplicate component-ID detection and ambiguous dependency rejection.
- Invalid and repeated dependency declaration detection.
- Dependency-cycle detection and deterministic dependency-first install order.

The install order is a list of artifact indices in the caller's original array.
Independent components retain manifest order. It is safe to consume the order
only when `dependency_graph_complete != 0` **and** `audit.error_count == 0`.
The flag describes graph resolution/topology; it does not override hash,
signature, target, rollback, component-profile or other audit findings. The API
uses bounded fixed-size storage and does not allocate heap memory.

Example:

```c
#include <drn_fwra.h>

/* release, policy, artifacts and component rules are populated by the
 * caller from the exact signed release manifest. */
drn_fwra_release_profile_t profile = {0};
drn_fwra_release_plan_report_t report;
profile.rules = component_rules;
profile.rule_count = component_rule_count;
profile.flags = DRN_FWRA_PROFILE_F_REJECT_UNLISTED_COMPONENTS;

if (drn_fwra_audit_release_profile(&release, &policy, &profile,
                                   &report) != DRN_FWRA_OK) {
    /* API/configuration error */
} else if (report.audit.error_count != 0u ||
           report.dependency_graph_complete == 0u) {
    /* Reject the release; do not execute a partial install order. */
} else {
    /* report.install_order[0..install_order_count) is dependency-first. */
}
```

See `examples/audit_release_profile.c` for a complete runnable example.


### Capability-based dependencies (0.13.0 retained)

An artifact may declare capabilities it provides and capabilities it requires.
A requirement includes a capability name, an inclusive minimum version, an
optional inclusive maximum (`0` means no upper bound), and an optional provider
component pin. The release-profile graph resolves each requirement to exactly
one *other* artifact. Zero providers, an incompatible provider version, or
multiple matching providers are separate findings; the engine never chooses
an arbitrary first provider. Resolved capability edges participate in the same
deterministic dependency-first install order as component-ID dependencies.

```c
static const drn_fwra_capability_provide_t boot_caps[] = {
    { "boot-api", 3u }
};
static const drn_fwra_capability_requirement_t app_caps[] = {
    { "boot-api", 2u, 0u, "bootloader" }
};

bootloader.capabilities_provided = boot_caps;
bootloader.capabilities_provided_count = 1u;
application.capabilities_required = app_caps;
application.capabilities_required_count = 1u;
```

Capability names and version semantics are defined by the product/release
author. The library does not infer that a binary truly implements a declared
capability; it validates the signed metadata declaration and its dependency
consistency. A caller must derive these structures from the same authenticated
manifest bytes used for the release.

### Signed release manifest helper (0.13.0 retained)

`drn_fwra_verify_signed_manifest()` verifies the exact canonical byte sequence
with the caller's signature callback and returns its SHA-256 identity. The
OpenSSL test suite verifies a real Ed25519-signed manifest. The function does
not parse or canonicalize JSON/CBOR, select trust roots, or authorize a key ID;
those remain the responsibility of the parser and key-policy adapter. The
artifact descriptors must be derived from the same verified bytes. The helper
is useful when an application needs a stable manifest digest for an external
release record or audit log. `drn_fwra_verify_release_manifest()` is a convenience wrapper over
`drn_fwra_release_t`; both APIs return `DRN_FWRA_MANIFEST_E_SIGNATURE` for a
failed signature and `DRN_FWRA_MANIFEST_E_ARGUMENT` for incomplete inputs.

```c
 drn_fwra_manifest_result_t manifest_result;
 if (drn_fwra_verify_release_manifest(&release, policy.verify_signature,
         policy.signature_context, &manifest_result) != DRN_FWRA_MANIFEST_OK) {
     /* Do not use artifact descriptors from an unverified manifest. */
 }
```

### Release delta analysis (0.13.0 retained)

`drn_fwra_compare_releases()` compares previous and candidate release
*descriptors* by unique component ID. It reports component additions/removals,
version and security-counter changes, lower-version/lower-counter rollback
risks, payload SHA-256 changes, payload layout changes, target/hardware-range
changes, slot/flag changes, and dependency/capability metadata changes. The
comparison is order-independent for dependency and capability declarations.

This is a metadata comparison, not a payload parser or release acceptance
policy: it does not read container bytes, re-hash payloads, verify either
release signature, or decide whether a change is permitted. Run the normal
release audit on both sides and apply an explicit deployment policy to the
delta report. If duplicate component IDs or malformed metadata are present,
`comparison_complete` is cleared; do not make automated decisions from an
incomplete report.

Example: `examples/compare_release_delta.c` demonstrates detection of version
and security-counter rollback. A rollback finding is informational to the
comparison API; the caller decides whether to reject it.

```c
 drn_fwra_delta_report_t delta;
 if (drn_fwra_compare_releases(&previous_release, &candidate_release,
                               &delta) != DRN_FWRA_DELTA_OK ||
     delta.comparison_complete == 0u) {
     /* Reject or require manual review of incomplete comparison data. */
 }
 if (delta.rollback_risks != 0u) {
     /* Apply product-specific rollback policy. */
 }
```

### SBOM correlation (0.14.0)

`drn_fwra_correlate_sbom()` compares a bounded, caller-normalized SBOM model with
the release artifact descriptors. It checks component identity, mapped numeric
version, SHA-256 digest and (when requested) dependency parity. Policies can
require a SHA-256 entry for every mapped component, require every release
artifact to appear in the SBOM, and reject SBOM-only components.

The 0.15.0 JSON adapter is described in the next section. The normalized
`drn_fwra_correlate_sbom()` API remains available for callers that already own
an SBOM model or support formats outside the bounded JSON parser.
Only SHA-256 is compared here. The SBOM hash is compared with the release's
expected payload descriptor, not re-read from the container; run `drn_fwra_audit()`
in the same workflow to verify the actual payload bytes.

```c
#include <drn_fwra_sbom.h>

drn_fwra_sbom_report_t sbom_report;
if (drn_fwra_correlate_sbom(&release, &sbom,
        DRN_FWRA_SBOM_F_REQUIRE_SHA256 |
        DRN_FWRA_SBOM_F_REQUIRE_DEPENDENCY_PARITY |
        DRN_FWRA_SBOM_F_REQUIRE_ALL_RELEASE_COMPONENTS,
        &sbom_report) != DRN_FWRA_OK ||
    sbom_report.consistent == 0u) {
    /* SBOM/release correlation failed; reject or require review. */
}
```

See `examples/correlate_sbom.c` for normalized-model correlation and
`examples/parse_sbom_json.c` for direct parsing of a JSON document before
correlation.

### Update compatibility and simulation (0.14.0)

The optional compatibility metadata appended to `drn_fwra_artifact_t` describes
provided/required bootloader ABI identifiers and versions, plus flash-layout
identity/version. `drn_fwra_check_update_compatibility()` evaluates a candidate
release against a caller-supplied target snapshot: target family and hardware
revision, installed component versions/security counters, monotonic security
floor, current bootloader ABI and current flash layout. Optional flags enforce
recovery-artifact and A/B-pair requirements or explicitly allow a flash-layout
transition. A layout transition can be configured to require a recovery image.

When a candidate contains exactly one artifact providing an ABI required by
another candidate artifact, that provider becomes an implicit dependency edge in
the release-profile graph. It therefore participates in cycle detection and
installation ordering. Ambiguous candidate ABI providers are rejected. If no
candidate provider exists, the device's current ABI may satisfy the requirement;
`drn_fwra_check_update_compatibility()` makes that target-dependent decision.

`drn_fwra_simulate_update()` combines descriptor delta analysis, compatibility
checks, the ordinary release/profile audit, optional SBOM correlation and the
transitive affected-artifact set. A changed provider marks its ABI consumers
as affected even if the consumer's own payload and version are unchanged.
The affected list follows the install order only when the candidate dependency
graph is complete; otherwise `affected_order_valid` is zero and the list is not
an executable plan.

`can_apply` is a static decision over the supplied metadata and audits. It does
not probe the target, verify that a device truly implements a declared ABI,
perform a write, or guarantee boot success. The target snapshot and release
metadata must come from authenticated sources. The caller still controls
signature/trust policy, time, durable rollback state, atomic installation and
recovery behavior.

See `examples/simulate_update.c` for a runnable in-memory example. The sample
builds old/new payload descriptors and demonstrates a valid one-component
update. The API is intended to be called only after installed and candidate
descriptors have been derived from their respective authenticated manifests.

### Direct SPDX/CycloneDX JSON parsing (0.15.0)

`drn_fwra_sbom_parse_json()` parses a bounded JSON subset directly into a
caller-owned normalized SBOM model. Supported document identifiers are SPDX
2.3 JSON and CycloneDX JSON `specVersion` 1.4, 1.5 and 1.6. It imports package /
component identity, version text, PURL when present, SHA-256 digests and
`DEPENDS_ON` / `dependsOn` relationships. The returned model and strings remain
valid until the workspace is reused.

The parser is intentionally not a complete SPDX or CycloneDX implementation:
SPDX tag-value/XML and SPDX 3.x are unsupported; CycloneDX XML and nested
components are unsupported; non-empty SPDX `files` collections are unsupported.
Escaped object keys and UTF-16 surrogate-pair escapes are rejected. The parser
uses a fixed 4,096-token table, a 64 KiB string pool and a bounded depth of 32.
On the tested 64-bit ABI, `drn_fwra_sbom_json_workspace_t` is approximately
300 KiB, so callers should usually keep it in static or caller-managed storage
rather than on a small thread stack. Unsupported schema features return an
explicit status instead of being silently discarded.

Version conversion is deliberately narrow: unsigned decimal strings retain
full `uint64_t` range; `MAJOR.MINOR.PATCH` strings with each component below
1,000 map to `major*1,000,000 + minor*1,000 + patch`. Other version text is
retained but maps to numeric zero and therefore needs an application adapter
or an explicit policy decision. Only SHA-256 is imported into the normalized
hash field. A caller can then pass the returned model to
`drn_fwra_correlate_sbom()`; the usual warning still applies that descriptor
hash correlation and actual payload-byte hashing are separate operations.

```c
#include <drn_fwra_sbom_json.h>

drn_fwra_sbom_json_workspace_t *workspace = obtain_workspace();
const drn_fwra_sbom_t *sbom = NULL;
if (drn_fwra_sbom_parse_json(json_bytes, json_size, workspace, &sbom) !=
        DRN_FWRA_SBOM_JSON_OK) {
    /* Reject or require a format-specific adapter/manual review. */
}
```

### ELF dynamic export / ABI-surface inventory (0.16.0)

`drn_fwra_elf_compare_abi()` compares bounded dynamic-symbol inventories from
ELF32/ELF64, little-/big-endian `ET_EXEC` and `ET_DYN` inputs. It records
exported defined GLOBAL/WEAK/GNU_UNIQUE symbols with DEFAULT/PROTECTED
visibility and supported symbol types. It reports added/removed/changed names,
object/TLS symbol sizes, ELF class, endianness, ELF type, machine and target ABI
flags, plus SHA-256 fingerprints of the normalized surface.

On GNU-versioned ELF inputs, the parser resolves `SHT_GNU_versym` entries
against both `SHT_GNU_verdef` and `SHT_GNU_VERNEED`. For exports it records
version names and the `VERSYM_HIDDEN` default/non-default distinction. For
imports it records the required symbol name, provider SONAME, version name,
weak-version flag, type and binding. It verifies GNU ELF hashes for version
names, unique version indices, provider string references, linked auxiliary
chains and import-to-version-index associations. Imported requirements now
participate in ABI comparison and normalized fingerprints; additions,
removals and changed import bindings/flags are reported separately. GNU build
IDs are extracted from `SHT_NOTE` and reported separately; a build-ID change
is not automatically an ABI break. [LSB symbol-versioning specification](https://www.linuxbase.org/betaspecs/lsb/LSB-Core-generic/LSB-Core-generic/symversion.html)

This remains an ABI-surface inventory, not a complete compatibility proof:
function prototypes, C++ ABI details, calling conventions beyond ELF machine
and ABI flags, relocations, symbol aliases, dynamic-loader search semantics
and symbol interposition behavior are not evaluated. Section-header-based
`.dynsym` is required, so sectionless/stripped ELF inputs without usable section
metadata are not supported. GNU version requirements that cannot be mapped to
an imported dynamic symbol fail closed. The caller-owned workspace is about
812 KiB on the tested 64-bit ABI; allocate it statically or in application-owned
long-lived memory, not on a small stack.

The test suite includes synthetic ELF parser fixtures and real shared objects
compiled with GNU version scripts. One fixture imports `puts@GLIBC_2.2.5`; a
second imports `getchar@GLIBC_2.2.5`. Tests verify provider SONAME/version
resolution, import requirement additions/removals, export changes, corrupted
Vernaux hash rejection and build-ID reporting. The comparator and test
executable remain sanitizer-instrumented.


### Binary-to-SBOM correlation (0.17.0)

`drn_fwra_correlate_elf_binary_sbom()` hashes the exact ELF byte buffer with
SHA-256 and compares that digest against both the release artifact descriptor
and one normalized SBOM component. It also invokes the ELF ABI parser and
returns the GNU build ID, imported/exported versioned symbol counts and
normalized ABI fingerprint. `consistent` requires component identity and all
provided digest values to match; `correlation_complete` reports whether the
ELF version metadata was fully understood. The ELF fingerprint is descriptive
metadata and is not a replacement for the exact binary digest or signature.
The release descriptor hash and SBOM hash must come from authenticated sources;
do not calculate both expected values from the candidate binary in production.
See `examples/correlate_binary_sbom.c` (the example demonstrates API wiring
with a self-derived fixture hash, not independent trust).

### Static flash partition / layout audit (0.16.0)

`drn_fwra_audit_flash_layout()` checks caller-supplied partition metadata for
range overflow, device-capacity violations, arbitrary positive alignment,
erase-block alignment, overlaps, duplicate IDs, A/B pair count and equal-size
requirements, required release-component coverage, ambiguous component mapping
and payload-too-large conditions. Optional gap rejection checks only internal
gaps between sorted partitions; leading/trailing unused device capacity is
allowed.

The API does not read a flash chip, infer an on-disk partition table, verify
actual erase geometry, reserve boot ROM regions or perform writes. Its report
is only as trustworthy as the signed/authenticated layout descriptor supplied
by the caller. Maximum capacity is 64 partitions and reports are bounded.
See `examples/audit_flash_layout.c` for a runnable metadata-only example.


### Previous-to-candidate flash layout transition (0.17.0)

`drn_fwra_compare_layout_transition()` compares partition identities and
geometry across two caller-supplied layouts. It reports additions/removals,
movement, shrink/growth, alignment/erase-block changes, slot/group changes,
component remapping, device-capacity changes and layout-ID changes. Removal
or shrinkage marks possible data loss; movement and geometry changes indicate
that data migration is required. Optional policy flags can require retention
of required partitions, stable A/B geometry and an unchanged layout identity.
`transition_safe` is true only if comparison is complete, the candidate layout
passes the static layout audit, and no migration/data-loss/policy condition
requires further action. It does not inspect stored user data, perform
migration, validate power-fail recovery or prove that a target can boot. See
`examples/compare_layout_transition.c`.

### Device Tree `fixed-partitions` layout import (0.16.0)

`drn_fwra_layout_from_fdt()` imports a standard Device Tree `fixed-partitions`
container into the existing layout model. It requires explicit
`#address-cells` and `#size-cells` values of 1 or 2 and exactly one `reg` tuple
per partition. The caller supplies the physical device capacity and layout ID;
neither is inferred from the DTB. The Linux binding defines the same cell-width
constraints and partition subnode model. [Linux fixed-partitions binding](https://linux.googlesource.com/linux/kernel/git/torvalds/linux/+/1b49e363252632d0493546511a41a65ed1a6fbbb/Documentation/devicetree/bindings/mtd/partitions/fixed-partitions.yaml)

Optional adapter-specific properties map `drn,component-id`, `drn,slot-group`,
`drn,slot` (`A`/`B`), `drn,required`, `drn,recovery`, `drn,alignment` and
`drn,erase-block-size` into FWRA metadata. The adapter supports one matching,
non-nested fixed-partitions container per DTB; nested/multiple containers,
non-single `reg` tuples and unsupported cell widths return a parse error. A
Device Tree property is not automatically trusted: production callers must
bind the DTB and any adapter-specific properties to an authenticated release
or board description. The FDT workspace is 22,536 bytes on the tested 64-bit
ABI. `examples/import_fdt_layout.c` demonstrates parsing a `.dtb` file and
checking the imported layout; it is a host-side example and does not probe
physical flash.

### MCUboot image inspection

- Image header and payload bounds.
- Protected and unprotected TLV region parsing.
- SHA-256 TLV integrity comparison.
- Key-hash and signature TLV presence detection.
- Security-counter extraction and protected/unprotected classification.
- Duplicate critical TLV, malformed counter and unknown-TLV findings.

**Trust limit:** MCUboot signatures are detected, not verified by the core. A matching SHA-256 TLV proves only that the bytes match the digest in the package; it does not authenticate the publisher. FWRA does not implement the complete MCUboot boot configuration, encryption, compression, dependency semantics or device-side monotonic-counter enforcement.

### U-Boot FIT / FDT inspection and signed-configuration verification

- Strict bounded FDT v17+ structural parsing.
- FIT image/configuration inventory and default configuration checks.
- Kernel/FDT/ramdisk/firmware/loadables reference validation.
- Embedded payload and external `data-offset` / `data-position` range validation.
- SHA-256 image hashes in the dependency-free core; callback-enabled SHA-256, SHA-384 and SHA-512 verification.
- Bounded signed-configuration message reconstruction for the implemented FIT node subset.
- Caller-provided signature-verification callback, with an optional OpenSSL RSA backend.
- OpenSSL hash adapter with SHA-256/SHA-384/SHA-512 support for FIT image payloads.

The FIT verifier excludes signature nodes from the message being verified, reconstructs selected configuration/image/hash regions, checks the `hashed-strings` range and verifies the referenced image hashes first. The key-name-hint is not trusted: the callback must resolve it against an out-of-band trust store. `drn_fwra_fit_audit_ex()`, `drn_fwra_fit_build_signed_message_ex()` and `drn_fwra_fit_verify_configuration_ex()` accept an application hash provider. The legacy APIs remain SHA-256-only and fail closed for other algorithms.

**Trust limit:** The interoperability harness generates embedded, `-E` external-offset and `-E -p` fixed-position FIT images with real `mkimage`/`dtc` tools and verifies kernel-only and multi-image configurations. Those tools are unavailable in the current build container, so the real-tool test is skipped here; no `mkimage`-generated fixture is claimed as tested. The signed-node reconstruction remains a bounded supported subset, not a claim of full U-Boot FIT compatibility. Run the harness against each supported U-Boot release before using it as a production release gate. The optional OpenSSL signature verifier still supports RSA-2048/3072/4096 with SHA-256; SHA-384/SHA-512 support in this release concerns FIT image payload hashes, not the FIT configuration-signature algorithm. Unknown image hash algorithms fail closed.

A FIT containing SHA-384/SHA-512 image hash nodes must use the provider-enabled API. The callback validates the image payload hashes before the signed-configuration signature callback is invoked:

```c
status = drn_fwra_fit_verify_configuration_ex(
    fit_bytes, fit_size, "conf-production",
    drn_fwra_fit_openssl_verify, &trusted_fit_key_lookup,
    drn_fwra_fit_openssl_hash, NULL,
    message_scratch, sizeof(message_scratch), &fit_report);
```

The OpenSSL provider implements only SHA-256/SHA-384/SHA-512. The firmware release policy must reject any `DRN_FWRA_FIT_AUDIT_UNSUPPORTED_HASH` or `DRN_FWRA_FIT_AUDIT_HASH_MISMATCH` finding.

### UEFI Firmware Management Protocol (FMP) capsule inspection

- EFI capsule header bounds and size consistency.
- FMP capsule GUID recognition.
- FMP header version 1 and item-offset list validation.
- Driver/payload item accounting and offset-order checks.
- FMP image header versions 1, 2 and 3.
- Image/vendor-code extent checks, hardware-instance and capsule-support field extraction.

**Trust limit:** The FMP parser validates structure and byte extents. It does not verify vendor signatures, update authorization policy, firmware dependencies, or target-device behavior.

### TUF metadata validation and release-chain links

- Bounded JSON parser with duplicate-key rejection and UTF-8 validation.
- Canonical serialization of supported JSON values and root key-ID recomputation.
- Role threshold accounting with duplicate/unauthorized signature detection.
- Expiry and minimum-version checks using caller-supplied time and trusted state.
- Timestamp-to-snapshot and snapshot-to-targets metadata length/hash/version link checks.
- Delegated key-ID recomputation, delegated public-key extraction and threshold-based signature verification.
- Nested delegated-role validation up to a fixed depth of eight; every ancestor path/path-hash-prefix constraint is enforced.
- One-call offline repository-chain verification from timestamp through snapshot, top-level targets, delegated targets and the exact firmware payload.
- Ordered pre-order DFS delegation resolution using the signed `delegations.roles` order, independent of catalog order; active-path cycle detection and bounded role-visit budget.
- TUF terminating-delegation pruning: after a matching terminating subtree is exhausted, pending DFS siblings are pruned. An omitted `terminating` field is treated as `false`.
- Per-edge path/path-hash-prefix authorization, strict failure when matching delegated metadata is missing, and resolved delegation-path reporting.
- Caller-owned persistent rollback/freeze candidate state for root, timestamp, snapshot and every targets metadata filename/version; same-version immutability and snapshot metadata-name continuity checks.
- Timestamp/snapshot trust-key rotation detection with appropriate cached version-history reset.
- Portable big-endian state wire format v2, with strict decoding and backward reading/migration of 0.8.0 v1 records.
- Authenticated generation-numbered state records through an application-supplied MAC callback; optional OpenSSL HMAC-SHA256 adapter and two-slot journal commit/recovery bound to an independent protected generation floor, with explicit stage/flush/read-back/authenticate/floor-CAS ordering.
- Caller-supplied minimum-generation floor for replay protection; the floor and MAC key must be protected independently of the replaceable journal slots.
- Bounded UTF-8 delegated role names up to 127 bytes, including hierarchical names; physical metadata filenames percent-encode the entire logical role as one path component.
- SHA-256 in the dependency-free core; optional OpenSSL hash provider adds SHA-512. Optional OpenSSL signature provider supports Ed25519 and RSA-PSS-SHA256, and the same optional library provides the HMAC-SHA256 state-record adapter.

**Trust limit:** The core TUF implementation supports a bounded schema subset for root, timestamp, snapshot and targets roles; it is not a full TUF client or conformance-certified implementation. The embedding application must bootstrap/authenticate the trusted root and verify sequential root rotations, run the complete repository verifier before advancing state, and use the exact same root, metadata bytes, hash-provider policy and fixed update-start time. Version 0.10 adds callback-driven two-slot journal orchestration, but physical storage, flush guarantees, MAC-key custody, the independently protected monotonic generation floor and a rollback-resistant clock remain application responsibilities. Delegated role names are bounded UTF-8 strings (127 bytes maximum); the filename helper percent-encodes the complete role name as one URL path component (not a local filesystem path), while signed snapshot metadata keys retain the raw logical `<role>.json` name. The JSON parser rejects floating-point numbers. The optional OpenSSL signature provider supports Ed25519 and RSA-PSS-SHA256; ECDSA is unsupported. SHA-512 metadata-link checks require the optional OpenSSL hash provider.

### Authenticated persistent-state journal (0.10.0, retained in 0.16.0)

The state APIs separate policy evaluation from durable storage. The caller first verifies the complete repository and application policy, then uses `drn_fwra_tuf_state_advance()` to create a candidate. The candidate is committed with the callback-driven journal transaction API. The optional OpenSSL adapter provides HMAC-SHA256; a hardware-backed MAC callback can keep its key non-exportable.

The journal store supplies two slots and an independently rollback-resistant generation floor. The floor callback must implement an atomic, durable compare-and-set and must return `-1` only when it can guarantee that the floor was not changed. The commit sequence is: read both slots and floor, write the inactive slot, flush, read back, byte-compare and authenticate the record, then advance the protected floor. Recovery accepts only a valid record whose generation exactly equals the protected floor. A higher generation is an interrupted staged write; a lower generation is stale. Thus a power loss before the floor CAS leaves the old record active, and a power loss after the CAS leaves the new record active.

```c
#include "drn_fwra_tuf.h"
#include "drn_fwra_openssl.h"

/* Bind these callbacks to a durable two-slot store and protected NV counter. */
extern drn_fwra_tuf_journal_store_t durable_store;
extern const uint8_t state_mac_key[32];
static drn_fwra_tuf_openssl_hmac_context_t mac = {
    state_mac_key, sizeof(state_mac_key)
};
static uint8_t slot_a[DRN_FWRA_TUF_STATE_RECORD_WIRE_MAX];
static uint8_t slot_b[DRN_FWRA_TUF_STATE_RECORD_WIRE_MAX];
static uint8_t readback[DRN_FWRA_TUF_STATE_RECORD_WIRE_MAX];
uint64_t committed_generation = 0u;
uint32_t committed_slot = 0u;

status = drn_fwra_tuf_state_journal_commit(
    &candidate_state, &durable_store,
    drn_fwra_tuf_openssl_hmac_sha256, &mac,
    slot_a, slot_b, readback, sizeof(slot_a),
    &committed_generation, &committed_slot);
```

At startup, call `drn_fwra_tuf_state_journal_recover()` with two distinct caller-owned slot buffers. On first enrollment (protected floor zero), recovery reports `DRN_FWRA_TUF_E_NOT_FOUND`; a retry may overwrite an orphaned first-boot slot left by an interrupted write. Once enrolled, a missing record at the protected floor fails closed. If the floor callback reports an I/O error, it must guarantee no floor change; backends with an ambiguous outcome must resolve the counter value before returning.

The API does not itself authenticate repository metadata or prove that a candidate was verified; that is a call-order precondition. Do not install/publish an update until commit returns `DRN_FWRA_TUF_OK`. Protect the MAC key, monotonic floor and clock independently of the replaceable journal slots. The inner state wire SHA-256 checksum detects accidental corruption only; the outer MAC authenticates the record.

### Parser semantic-differential API

`drn_fwra_compare_views()` compares two caller-supplied normalized inventories. It reports disagreements in identifiers, offsets, sizes, hashes, flags and duplicate identifiers. It helps identify parser ambiguity and implementation differences; it does not prove which parser is correct. The two views must come from independently implemented parsers and should retain provenance.

## C11, freestanding and optional crypto

- C11 implementation and public headers.
- Core has no heap allocation.
- GCC/Clang core builds use `-ffreestanding -fno-builtin`.
- Static core archive has no external libc/heap symbols; only internal cross-object references remain.
- Optional x86/x86-64 and AArch64 inline assembly for SHA-256 rotate operations, with portable C fallback.
- Assembly is not guaranteed to be faster; benchmark on the target CPU and compiler before enabling it.
- Optional OpenSSL adapter is built separately and does not introduce OpenSSL into the freestanding core.

## Build and test

The `DRN_FWRA_BUILD_EXAMPLES=ON` option builds format-inspection,
whole-release policy, release-delta, SBOM, update-simulation, ELF ABI and flash
layout/FDT import examples. These examples are host-side and do not require hardware.

Core-only build (no OpenSSL dependency):

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release \
  -DDRN_FWRA_BUILD_TESTS=ON \
  -DDRN_FWRA_BUILD_EXAMPLES=ON
cmake --build build -j
ctest --test-dir build --output-on-failure
```

Enable optional OpenSSL signature/hash adapters:

```sh
cmake -S . -B build-openssl -DCMAKE_BUILD_TYPE=Release \
  -DDRN_FWRA_WITH_OPENSSL=ON \
  -DDRN_FWRA_BUILD_TESTS=ON
cmake --build build-openssl -j
ctest --test-dir build-openssl --output-on-failure
```

Install and consume from another CMake project:

```sh
cmake --install build-openssl --prefix "$PWD/stage"
```

Core target:

```cmake
find_package(drn_fwra 0.16 CONFIG REQUIRED)
target_link_libraries(my_tool PRIVATE DRN::FWRA)
```

Optional crypto target (only when configured with `DRN_FWRA_WITH_OPENSSL=ON`):

```cmake
find_package(drn_fwra 0.16 CONFIG REQUIRED)
target_link_libraries(my_tool PRIVATE DRN::FWRAOpenSSL)
```

Headers:

```c
#include <drn_fwra.h>
#include <drn_fwra_formats.h>
#include <drn_fwra_diff.h>
#include <drn_fwra_uefi.h>
#include <drn_fwra_tuf.h>
#include <drn_fwra_fit_verify.h>
#include <drn_fwra_manifest.h>
#include <drn_fwra_delta.h>
#include <drn_fwra_sbom.h>
#include <drn_fwra_compat.h>
#include <drn_fwra_simulate.h>
#include <drn_fwra_sbom_json.h>
#include <drn_fwra_elf_abi.h>
#include <drn_fwra_layout.h>
#include <drn_fwra_layout_fdt.h>
/* Optional adapter: #include <drn_fwra_openssl.h> */
```

## Fuzzing

Clang/libFuzzer support is optional:

```sh
python3 tests/make_fuzz_corpus.py
CC=clang cmake -S . -B build-fuzz -DDRN_FWRA_BUILD_TESTS=OFF \
  -DDRN_FWRA_BUILD_FUZZERS=ON -DCMAKE_BUILD_TYPE=Debug
cmake --build build-fuzz -j
./build-fuzz/fuzz_fwra_formats tests/corpus -max_total_time=60
```

The generated nine-file seed corpus includes minimal MCUboot, FIT/FDT, a valid Device Tree `fixed-partitions` blob, UEFI FMP, TUF root/timestamp, a persistent TUF state record, SPDX 2.3 JSON and CycloneDX JSON. The harness exercises MCUboot, FDT/FIT, UEFI FMP, TUF metadata paths, persistent-state decoding, FIT signed-message reconstruction, SBOM JSON parsing, ELF ABI parsing/comparison and flash-layout analysis. Its TUF and FIT callbacks are intentionally permissive/non-cryptographic and exist only to reach parser/policy code; they are not production verifiers. It also exercises normalized SBOM correlation, compatibility checks and update simulation with mutated release metadata. Add minimized crashers to the corpus and regression tests before changing parsers.

## Important security boundaries

- A clean parse is not synonymous with a secure release. Consumers must examine all audit flags, authenticate metadata, define a release policy and treat unsupported/unverified controls as unresolved.
- `UNKNOWN`, unsupported or unverified states must never be converted to `PASS` by an integration layer.
- A signature callback must verify the exact canonical bytes that the parser/policy layer uses. Trust keys must come from an out-of-band trusted store, never from package-provided key hints alone.
- The TUF caller must authenticate the trusted root and use `drn_fwra_tuf_state_advance()` to produce a candidate after repository verification with the same hash-provider policy. The inner state wire checksum is not a MAC: wrap it with the authenticated state-record API and use the 0.10 callback-driven two-slot journal transaction, and protect the MAC key, independent generation floor and clock against rollback. Root rotation must be authenticated sequentially before the new root is passed to the state API.
- Target and metadata link checks do not authenticate the metadata by themselves; call the role-signature verifier first.
- No hardware state, secure element, ROM behavior, physical debug lock, anti-rollback fuse or recovery boot behavior is measured or simulated. Update compatibility and flash layout use caller-supplied metadata. The optional ELF module inventories dynamic exports but does not prove ABI or behavioral compatibility.
- No general firmware decompression, filesystem extraction, ELF/PE vulnerability scanning or target flashing is included.

## TUF offline repository verification and delegation resolution (0.7.0)

The explicit-chain API validates a caller-supplied offline repository chain. The 0.7.0 resolver validates the repository and discovers the applicable delegated role by traversing the signed delegation graph. It verifies top-level timestamp, snapshot and targets metadata, binds their exact serialized bytes through parent `meta` descriptors, verifies each delegated metadata file using keys authorized by its parent, checks the target path against every delegation edge, then verifies the exact firmware bytes against the final targets role.

The API is deliberately data-in/data-out: it performs no network fetch, filesystem access, persistent storage or device interaction. The embedding application supplies exact metadata bytes and minimum trusted versions. Delegated metadata's logical snapshot entry is named `<role>.json`; the actual on-disk/download name for consistent snapshots can be obtained with `drn_fwra_tuf_metadata_filename()` using the version taken from snapshot metadata.

```c
const drn_fwra_tuf_delegated_metadata_t chain[] = {
    { "vendor-board", vendor_board_json, vendor_board_json_size, 4u },
    { "board-release", board_release_json, board_release_json_size, 7u }
};

drn_fwra_tuf_repository_report_t report;
drn_fwra_tuf_status_t status = drn_fwra_tuf_verify_repository(
    &trusted_root,
    timestamp_json, timestamp_json_size, 6u,
    snapshot_json, snapshot_json_size, 5u,
    targets_json, targets_json_size, 3u,
    chain, sizeof(chain) / sizeof(chain[0]),
    "firmware/image.bin", firmware_bytes, firmware_size,
    now_epoch, verify_signature, crypto_context,
    hash_provider, hash_context, &workspace, &report);
```

The maximum delegated chain depth is eight. Every delegated file must also be present in the authenticated snapshot metadata with matching version, byte length and hash. The parent's targets metadata must already be authenticated before its delegation keys are trusted; the repository API enforces this ordering for the top-level targets and each subsequent delegated role.

The explicit-chain API remains available for integrations that have already selected a delegation path. For repository discovery within the supplied offline metadata catalog, use `drn_fwra_tuf_verify_repository_resolved()`:

```c
const drn_fwra_tuf_delegated_metadata_t catalog[] = {
    { "vendor-board", vendor_board_json, vendor_board_json_size, 4u },
    { "board-release", board_release_json, board_release_json_size, 7u },
    { "recovery", recovery_json, recovery_json_size, 2u }
};

drn_fwra_tuf_repository_report_t report;
drn_fwra_tuf_status_t status = drn_fwra_tuf_verify_repository_resolved(
    &trusted_root,
    timestamp_json, timestamp_json_size, minimum_timestamp_version,
    snapshot_json, snapshot_json_size, minimum_snapshot_version,
    targets_json, targets_json_size, minimum_targets_version,
    catalog, sizeof(catalog) / sizeof(catalog[0]),
    "firmware/image.bin", firmware_bytes, firmware_size,
    now_epoch, 128u, verify_signature, crypto_context,
    hash_provider, hash_context, &workspace, &report);
```

An omitted `terminating` boolean is treated as `false`, matching common TUF metadata implementations. The catalog is only a pool of supplied metadata bytes; it does not determine priority. Priority comes from each authenticated parent's signed `delegations.roles` array. The resolver performs pre-order depth-first traversal, applies each edge's path/path-hash-prefix constraints, verifies the matching child through the snapshot link and parent-authorized signature threshold, skips cycles on the active path, and applies TUF terminating-delegation queue pruning after an exhausted matching subtree. Missing metadata for a matching role aborts resolution with `DRN_FWRA_TUF_E_METADATA`; it is distinct from `DRN_FWRA_TUF_E_NOT_FOUND`, which means the supplied, validated search tree did not contain the target. A terminating delegation prunes pending DFS branches outside its subtree, including ancestor-level siblings, once that subtree is exhausted. `max_roles_visited=0` selects the compile-time maximum (256 total roles, including top-level `targets`); delegation depth remains limited to eight. The report includes the resolved role, delegation path, roles considered/visited, cycle skips and terminating stops.

The resolver itself does not fetch metadata or filenames; the embedding application supplies all metadata bytes needed for matching roles and uses `drn_fwra_tuf_metadata_filename()` to derive consistent-snapshot fetch names. Persistent root/rollback state is handled by the caller-owned state model and authenticated journal transaction API described below. This remains a bounded offline resolver, not a full TUF client or a TUF conformance certification; see the trust-limit section for unsupported schema and algorithm areas.

The workspace is caller-owned and allocation-free, and its public opaque storage is now 256 KiB to accommodate parser tokens and the bounded delegated trust set without a large temporary stack allocation. `drn_fwra_tuf_delegation_trust_t` is also caller-owned when using the lower-level delegated APIs directly.

## Persistent TUF rollback/freeze state (0.8.0–0.10.0)

`drn_fwra_tuf_state_t` stores the authenticated root version, timestamp and snapshot versions, raw timestamp/snapshot digests, the trusted timestamp/snapshot role key-set fingerprints, and every targets metadata filename/version/descriptor fingerprint in snapshot metadata. The state API returns a candidate; it never writes storage.

Call `drn_fwra_tuf_verify_repository_resolved()` (or the explicit-chain repository verifier) successfully first, using one fixed update-start timestamp. Then prepare the state candidate from the exact same root/timestamp/snapshot bytes and timestamp:

```c
static drn_fwra_tuf_state_t stored_state;
static drn_fwra_tuf_state_t candidate_state;
static uint8_t encoded_state[DRN_FWRA_TUF_STATE_WIRE_MAX];
size_t encoded_state_size = 0u;

/* Load and authenticate stored_state from protected persistent storage. */
status = drn_fwra_tuf_state_advance(
    &stored_state, &trusted_root,
    timestamp_json, timestamp_json_size,
    snapshot_json, snapshot_json_size,
    update_start_epoch, hash_provider, hash_context,
    &workspace, &candidate_state);
if (status == DRN_FWRA_TUF_OK) {
    status = drn_fwra_tuf_state_encode(&candidate_state, encoded_state,
        sizeof(encoded_state), &encoded_state_size);
    /* MAC/authenticate encoded_state, then atomically persist it. */
} else if (status == DRN_FWRA_TUF_E_NO_UPDATE) {
    /* The timestamp version and exact bytes are already trusted. */
}
```

`drn_fwra_tuf_state_advance()` accepts the same optional hash provider as metadata-link verification (NULL means SHA-256 only), enforces nondecreasing snapshot and targets metadata versions, prevents previously trusted targets metadata filenames from disappearing, and rejects changed metadata descriptors under an unchanged version. If timestamp or snapshot role key IDs/threshold change in an authenticated root, cached timestamp/snapshot and targets-version history are reset as required for recovery from fast-forward attacks. A successful state candidate must only be committed after the complete repository and application policy checks succeed. The API checks metadata expiry against `update_start_epoch`, which must be fixed once at the beginning of the update workflow. `DRN_FWRA_TUF_E_NO_UPDATE` means the same timestamp version and identical bytes were already recorded.

The wire format is fixed-endian and independent of host struct padding. State wire v2 retains decoding/migration for 0.8.0 v1 records. Its trailing SHA-256 checksum detects accidental corruption only. Wrap the state wire in a MAC-authenticated record and use `drn_fwra_tuf_state_journal_commit()` / `drn_fwra_tuf_state_journal_recover()` to orchestrate the two-slot transaction. The caller still supplies durable slot read/write/flush functions and an independently protected monotonic generation floor. Commit calls against one store must be externally serialized; the library does not provide a multi-writer lock. Protect the MAC key and clock as well.

## Real U-Boot FIT interoperability harness (expanded in 0.11.0)

The optional `tests/fit-mkimage-interop/run.sh build-openssl` harness generates an ephemeral RSA key/certificate and invokes installed U-Boot `mkimage` and `dtc` tools. It creates three-image/two-configuration FITs in embedded, external `data-offset` (`-E`) and fixed `data-position` (`-E -p`) modes, then verifies kernel-only and kernel+FDT+ramdisk configurations with DRN-FWRA's signed-message reconstruction and OpenSSL verifier. It requires `mkimage`, `dtc`, `openssl` and a build configured with `DRN_FWRA_WITH_OPENSSL=ON`. CTest reports the test as skipped (not passed) when `mkimage` or `dtc` is absent. The current build environment lacks `mkimage` and `dtc`, so the real-tool test remains skipped for 0.19.0.


### DWARF4/5 type, prototype and bounded C++ base-layout comparison (0.19.0)

`drn_fwra_dwarf_inspect_elf()` reads linked ELF32/ELF64 `ET_EXEC` or `ET_DYN`
files and extracts a bounded DWARF4/5 DWARF32 model. DWARF5 compile and partial
units are supported. Indexed strings and addresses (`DW_FORM_strx`,
`strx1..4`, `DW_FORM_addrx`, `addrx1..4`) are resolved using the CU's
`DW_AT_str_offsets_base` / `DW_AT_addr_base` and validated version-5
`.debug_str_offsets` / `.debug_addr` contributions. The implementation is
native C11, allocation-free and uses caller-owned model/workspace memory.

The supported DIE/type surface includes named base, structure/class, union,
enum, typedef, pointer/reference, array and const/volatile/restrict/atomic
types. Aggregate member names, constant byte offsets, bit sizes/offsets,
byte sizes and enum constants are recorded. Fixed one-dimensional array
bounds are represented. External subprogram declarations include linkage
names, return/parameter type labels, prototype/variadic state and the DWARF
calling-convention code.

Bounded C++ support captures direct non-virtual `DW_TAG_inheritance` entries
whose `DW_AT_data_member_location` is a supported constant offset. Base type,
offset, class-versus-struct identity, explicit accessibility (when emitted)
and virtuality metadata are represented and compared. Virtual inheritance
with dynamic/unknown base offsets is marked incomplete; it is never treated as
a verified equal layout. The optional C++ fixture is built only when a GNU or
Clang C++ compiler is available; the library itself and all public production
interfaces remain C11.

Fail-closed boundaries:

- Linked ELF `ET_EXEC` / `ET_DYN` only. `ET_REL` is rejected because
  `.rel[a].debug_*` relocations are not applied. DWARF64, DWARF4
  `.debug_types`, DWARF5 type/skeleton/split unit types, split-DWARF `.dwo`,
  compressed debug sections, duplicate debug section names and unresolved
  debug relocations are unsupported.
- DWARF5 `strx` / `addrx` require valid CU base attributes and correctly
  versioned contribution headers. `DW_FORM_loclistx` and `DW_FORM_rnglistx`
  indices may be consumed but their location/range lists are not expanded.
  Supplementary string/reference forms and `DW_FORM_data16` are unsupported.
- `DW_AT_specification` / `DW_AT_abstract_origin` indirection, unresolved or
  anonymous type references, complex member-location expressions, negative
  or non-C array bounds, multidimensional array layout, templates,
  pointer-to-member types, virtual inheritance and unsupported C++ constructs
  make the model incomplete or return `UNSUPPORTED`.
- Type/function/member/parameter/DIE counts are bounded by the public
  `DRN_FWRA_DWARF_MAX_*` limits. Exhaustion marks the model incomplete or
  returns a resource error. Consumers must not treat an incomplete comparison
  as proof of equality.

The model and comparison workspace are large and caller-owned. Allocate them
statically or in application-owned heap, not on a small embedded stack. A
complete/equal result covers only the supported DWARF surface; it is not a
complete C/C++ ABI proof and does not model all namespaces, templates,
virtual dispatch, relocation semantics, calling sequences, loader behavior
or stripped-binary interfaces. Use this analyzer alongside the ELF dynamic
symbol and GNU VERDEF/VERNEED analyzer.

Tests include GCC and Clang DWARF5 fixtures. The Clang fixture exercises
indexed string and address resolution through `.debug_str_offsets` and
`.debug_addr`; GCC fixtures exercise DWARF5 compilation-unit and classic
forms. Real GCC C++ shared-object fixtures verify non-virtual base-class
layout and fail-closed virtual inheritance. DWARF4 `.debug_types`, DWARF64,
DWARF5 unsupported unit kinds, ET_REL and unsupported C++ constructs have
negative fixtures. The C++ test fixture is optional and does not make C++ a
core-library language or dependency.

## License

MIT. See `LICENSE`.

### Sequential TUF root rotation API (0.4.0)

```c
/* current_root was authenticated and persisted by the embedding application. */
 drn_fwra_tuf_root_t candidate_root;
 drn_fwra_tuf_status_t status = drn_fwra_tuf_rotate_root(
     candidate_root_json, candidate_root_json_size,
     &current_root, now_epoch,
     verify_signature, crypto_context,
     &workspace, &candidate_root);

if (status == DRN_FWRA_TUF_OK) {
    /* Persist candidate_root atomically before using it as the new trust root. */
}
```

The caller must not persist `candidate_root` on any non-OK result. Production integrations should also retain monotonic root-version state in durable storage.
