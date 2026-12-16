# Format references used by DRN-FWRA 0.18.0

The parser behavior is based on public format specifications and upstream documentation. This list is not a claim of full format conformance.

- MCUboot image and TLV format: https://github.com/mcu-tools/mcuboot/blob/main/docs/design.md
- Devicetree Specification, Flattened Devicetree (FDT) format: https://devicetree-specification.readthedocs.io/en/stable/flattened-format.html
- Linux fixed-partitions binding (`compatible`, `#address-cells`, `#size-cells`, partition child `reg`): https://linux.googlesource.com/linux/kernel/git/torvalds/linux/+/1b49e363252632d0493546511a41a65ed1a6fbbb/Documentation/devicetree/bindings/mtd/partitions/fixed-partitions.yaml
- U-Boot FIT source-file format and external data (`data-offset`, `data-position`, `-E`, `-p`): https://docs.u-boot.org/en/stable/usage/fit/source_file_format.html
- U-Boot FIT signature verification: https://docs.u-boot.org/en/stable/usage/fit/signature.html (image hashes, trusted public keys, rebuilt signed-node list and signed configurations)
- U-Boot `mkimage` options and external-data layout: https://qemu.googlesource.com/u-boot/+/refs/tags/v2025.01-rc4/doc/mkimage.1
- UEFI Specification, Firmware Management Protocol capsules: https://uefi.org/specs/UEFI/2.11/23_Protocols_Boot_Independent.html
- TUF role/delegation metadata, unique role names, ordered delegations and terminating semantics: https://theupdateframework.github.io/specification/latest/
- TUF snapshot METAPATH definition and metadata version/length/hash binding: https://theupdateframework.github.io/specification/latest/
- python-tuf repository simulator's percent-encoding of delegated role names into one path component: https://github.com/theupdateframework/python-tuf/blob/develop/tests/repository_simulator.py
- Uptane Standard: https://uptane.org/docs/standard/uptane-standard
- OpenSSL HMAC documentation: https://docs.openssl.org/3.5/man3/HMAC/
- OpenSSL EVP documentation: https://docs.openssl.org/3.5/man3/EVP_DigestVerifyInit/

- DWARF Version 4 standard: https://dwarfstd.org/dwarf4std.html
- Official DWARF standards and downloads: https://dwarfstd.org/download.html

Consumers should pin the relevant upstream specification and implementation release for regulated or safety-critical release workflows and test every adapter against that exact version.

## Release manifest and capability policy notes

- DRN-FWRA's signed-manifest helper verifies exact caller-supplied bytes; canonicalization and trusted-key selection are intentionally delegated to the embedding application.
- Capability names and version schemes are product-defined metadata, not a standardized firmware capability registry. Consumers should define a stable namespace and bind declarations to the authenticated release manifest.
- Release delta analysis compares descriptors only. It does not replace the release audit, cryptographic signature validation or payload hashing.


## SBOM and binary metadata integration notes

0.14.0 introduced normalized SBOM correlation; 0.15.0 adds a bounded JSON parser
for SPDX 2.3 and CycloneDX 1.4-1.6. The parser maps package/component identity
into the library's `component_id` namespace and deliberately rejects features
outside its documented subset. Product-specific ABI and flash-layout metadata
must still be sourced from authenticated release descriptors and trusted target
inventory.


## SBOM and binary metadata formats

- SPDX 2.3 specification: https://spdx.github.io/spdx-spec/v2.3/
- CycloneDX specification overview and versioned schemas: https://cyclonedx.org/specification/overview/
- System V ABI / ELF generic ABI: https://gabi.xinuos.com/elf/
- Linux Standard Base ELF symbol versioning (`SHT_GNU_versym`, `SHT_GNU_verdef`, `SHT_GNU_verneed`): https://www.linuxbase.org/betaspecs/lsb/LSB-Core-generic/LSB-Core-generic/symversion.html
- LLVM ELF version-symbol constants (`VERSYM_HIDDEN`, version-index mask): https://llvm.org/doxygen/BinaryFormat_2ELF_8h_source.html

DRN-FWRA 0.15.0 implements only the explicitly documented SPDX 2.3 JSON and
CycloneDX JSON 1.4-1.6 subsets. Version 0.16.0 added GNU defined-symbol version resolution and build-ID
extraction. Version 0.17.0 additionally parses bounded GNU `SHT_GNU_VERNEED`
records, resolves imported symbol-version requirements to provider SONAMEs,
and includes those requirements in ABI-surface comparison. This remains a
section-based ABI inventory, not full ABI conformance: prototypes, C++ ABI,
relocations, loader lookup/interposition and sectionless ELF are outside scope.
The 0.16.0 Device Tree adapter supports one non-nested `fixed-partitions`
container with one `reg` tuple per partition. Flash-layout checks operate on
supplied metadata and do not inspect a physical device.

- ELF GNU symbol versioning (`SHT_GNU_versym`, `SHT_GNU_verdef`, `SHT_GNU_verneed`, `Verneed` and `Vernaux`): https://www.linuxbase.org/betaspecs/lsb/LSB-Core-generic/LSB-Core-generic/symversion.html
- Linux Standard Base ELF symbol-versioning structure descriptions: https://refspecs.linuxfoundation.org/LSB_4.1.0/LSB-Core-generic/LSB-Core-generic.pdf
