#!/usr/bin/env python3
"""Generate small valid MCUboot, FIT/FDT, UEFI FMP and TUF fuzz seeds."""
from pathlib import Path
import hashlib
import json
import struct

ROOT = Path(__file__).resolve().parent / "corpus"
ROOT.mkdir(parents=True, exist_ok=True)

# MCUboot: 32-byte header, payload, protected security counter TLV,
# unprotected SHA-256 TLV.
payload = b"FWRA-FUZZ-SEED"
header = bytearray(32)
struct.pack_into("<I", header, 0, 0x96F3B83D)
struct.pack_into("<I", header, 4, 0x08020000)
struct.pack_into("<H", header, 8, 32)
struct.pack_into("<H", header, 10, 12)
struct.pack_into("<I", header, 12, len(payload))
header[20:24] = bytes((1, 2, 0, 0))
struct.pack_into("<I", header, 24, 7)
protected = struct.pack("<HHHHI", 0x6908, 12, 0x50, 4, 7)
signed = bytes(header) + payload + protected
digest = hashlib.sha256(signed).digest()
unprotected = struct.pack("<HHHH", 0x6907, 40, 0x10, 32) + digest
(ROOT / "valid-mcuboot.bin").write_bytes(signed + unprotected)

# Minimal UEFI FMP capsule (one FMP image header v3 payload).
guid = bytes((0xED, 0xD5, 0xCB, 0x6D, 0x2D, 0xE8, 0x44, 0x4C,
               0xBD, 0xA1, 0x71, 0x94, 0x19, 0x9A, 0xD9, 0x2A))
fmp = bytearray(98)
fmp[0:16] = guid
struct.pack_into("<III", fmp, 16, 28, 1, 98)
struct.pack_into("<IHHQ", fmp, 28, 1, 0, 1, 16)
struct.pack_into("<I", fmp, 44, 3)
fmp[48:64] = bytes(range(0x80, 0x90))
fmp[64] = 2
struct.pack_into("<IIQQ", fmp, 68, 4, 2, 0x1122334455667788, 3)
fmp[92:98] = bytes((0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22))
(ROOT / "valid-fmp-capsule.bin").write_bytes(fmp)

# Minimal FDT v17 FIT with one embedded kernel payload and a default config.
payload = b"FIT-FWRA-SEED"
digest = hashlib.sha256(payload).digest()
structure = bytearray()
strings = bytearray()
string_offsets = {}

def be32(value: int) -> bytes:
    return struct.pack(">I", value)

def token(value: int) -> None:
    structure.extend(be32(value))

def node(name: str) -> None:
    token(1)
    structure.extend(name.encode() + b"\0")
    while len(structure) & 3:
        structure.append(0)

def end_node() -> None:
    token(2)

def prop(name: str, value: bytes) -> None:
    if name not in string_offsets:
        string_offsets[name] = len(strings)
        strings.extend(name.encode() + b"\0")
    token(3)
    structure.extend(be32(len(value)))
    structure.extend(be32(string_offsets[name]))
    structure.extend(value)
    while len(structure) & 3:
        structure.append(0)

node("")
node("images")
node("kernel-1")
prop("data", payload)
prop("type", b"kernel\0")
prop("arch", b"arm\0")
prop("os", b"linux\0")
prop("compression", b"none\0")
node("hash-1")
prop("algo", b"sha256\0")
prop("value", digest)
end_node()
end_node()
end_node()
node("configurations")
prop("default", b"conf-1\0")
node("conf-1")
prop("kernel", b"kernel-1\0")
end_node()
end_node()
end_node()
token(9)

reserve_map = bytes(16)
off_mem_rsvmap = 40
off_struct = off_mem_rsvmap + len(reserve_map)
off_strings = off_struct + len(structure)
total_size = off_strings + len(strings)
header = struct.pack(
    ">10I", 0xD00DFEED, total_size, off_struct, off_strings,
    off_mem_rsvmap, 17, 16, 0, len(strings), len(structure)
)
fit = header + reserve_map + structure + strings
(ROOT / "valid-fit.itb").write_bytes(fit)

# TUF root.json + timestamp.json seeds. The accept callback in the fuzz harness
# is intentionally not cryptographic; this drives parser/policy paths only.
key_value = "72378e5bc588793e58f81c8533da64a2e8f1565c1fcc7f253496394ffc52542c"
key_object = {"keytype": "ed25519", "keyval": {"public": key_value}, "scheme": "ed25519"}
canonical_key = json.dumps(key_object, sort_keys=True, separators=(",", ":")).encode()
keyid = hashlib.sha256(canonical_key).hexdigest()
root_signed = {
    "_type": "root", "spec_version": "1.0.0", "version": 1,
    "expires": "2030-01-01T00:00:00Z",
    "keys": {keyid: key_object},
    "roles": {name: {"keyids": [keyid], "threshold": 1}
              for name in ("root", "targets", "snapshot", "timestamp")},
}
root_doc = {"signatures": [{"keyid": keyid, "sig": "aabb"}], "signed": root_signed}
(ROOT / "valid-tuf-root.json").write_text(
    json.dumps(root_doc, sort_keys=True, separators=(",", ":")), encoding="utf-8")

timestamp_signed = {
    "_type": "timestamp", "spec_version": "1.0.0", "version": 2,
    "expires": "2030-01-01T00:00:00Z",
    "meta": {"snapshot.json": {"version": 3, "length": 0,
                                "hashes": {"sha256": "0" * 64}}},
}
timestamp_doc = {"signatures": [{"keyid": keyid, "sig": "aabb"}],
                 "signed": timestamp_signed}
(ROOT / "valid-tuf-timestamp.json").write_text(
    json.dumps(timestamp_doc, sort_keys=True, separators=(",", ":")), encoding="utf-8")

# DRN-FWRA persistent TUF state wire seed. Layout is fixed-endian:
# magic, format, root/timestamp/snapshot versions, four SHA-256 fields,
# metadata count, then SHA-256 checksum. Empty metadata list is valid.
state_wire = bytearray(b"DRFS")
state_wire += struct.pack(">IQQQ", 1, 1, 0, 0)
state_wire += bytes(32 * 4)
state_wire += struct.pack(">I", 0)
state_wire += hashlib.sha256(state_wire).digest()
assert len(state_wire) == 196
(ROOT / "valid-tuf-state.bin").write_bytes(state_wire)

# SPDX 2.3 JSON and CycloneDX 1.5 JSON for the bounded native SBOM parser.
cyclone_seed = {
    "bomFormat": "CycloneDX", "specVersion": "1.5", "serialNumber": "urn:uuid:fwra-seed",
    "components": [
        {"type": "firmware", "bom-ref": "boot", "name": "bootloader", "version": "2",
         "hashes": [{"alg": "SHA-256", "content": "0" * 64}]},
        {"type": "firmware", "bom-ref": "app", "name": "application", "version": "7"},
    ],
    "dependencies": [{"ref": "app", "dependsOn": ["boot"]}],
}
(ROOT / "valid-cyclonedx.json").write_text(
    json.dumps(cyclone_seed, separators=(",", ":")), encoding="utf-8")
spdx_seed = {
    "spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "name": "fwra-seed",
    "packages": [
        {"name": "boot", "SPDXID": "SPDXRef-Boot", "versionInfo": "2",
         "checksums": [{"algorithm": "SHA256", "checksumValue": "0" * 64}]},
        {"name": "app", "SPDXID": "SPDXRef-App", "versionInfo": "7"},
    ],
    "relationships": [{"spdxElementId": "SPDXRef-App", "relationshipType": "DEPENDS_ON",
                        "relatedSpdxElement": "SPDXRef-Boot"}],
}
(ROOT / "valid-spdx-2.3.json").write_text(
    json.dumps(spdx_seed, separators=(",", ":")), encoding="utf-8")

# A valid fixed-partitions DTB so the FDT layout adapter receives structured
# container/partition/property events during fuzzing, not only generic FIT trees.
fixed_structure = bytearray()
fixed_strings = bytearray()
fixed_offsets = {}

def fixed_token(value: int) -> None:
    fixed_structure.extend(struct.pack(">I", value))

def fixed_align() -> None:
    while len(fixed_structure) & 3:
        fixed_structure.append(0)

def fixed_node(name: str) -> None:
    fixed_token(1)
    fixed_structure.extend(name.encode() + b"\0")
    fixed_align()

def fixed_end_node() -> None:
    fixed_token(2)

def fixed_prop(name: str, value: bytes) -> None:
    if name not in fixed_offsets:
        fixed_offsets[name] = len(fixed_strings)
        fixed_strings.extend(name.encode() + b"\0")
    fixed_token(3)
    fixed_structure.extend(struct.pack(">II", len(value), fixed_offsets[name]))
    fixed_structure.extend(value)
    fixed_align()

def fixed_string(name: str, value: str) -> None:
    fixed_prop(name, value.encode() + b"\0")

def fixed_cell(name: str, value: int) -> None:
    fixed_prop(name, struct.pack(">I", value))

fixed_node("")
fixed_node("flash@0")
fixed_node("partitions")
fixed_string("compatible", "fixed-partitions")
fixed_cell("#address-cells", 1)
fixed_cell("#size-cells", 1)
for part_name, label, offset, size, component, slot in (
    ("boot-a@0", "boot-a", 0x0000, 0x2000, "bootloader-a", "A"),
    ("boot-b@2000", "boot-b", 0x2000, 0x2000, "bootloader-b", "B"),
    ("app@4000", "app", 0x4000, 0xC000, "application", ""),
):
    fixed_node(part_name)
    fixed_string("label", label)
    fixed_prop("reg", struct.pack(">II", offset, size))
    fixed_string("drn,component-id", component)
    if slot:
        fixed_string("drn,slot-group", "boot")
        fixed_string("drn,slot", slot)
    fixed_cell("drn,alignment", 0x1000)
    fixed_cell("drn,erase-block-size", 0x1000)
    if label == "boot-a":
        fixed_prop("drn,required", b"")
    fixed_end_node()
fixed_end_node()
fixed_end_node()
fixed_end_node()
fixed_token(9)
fixed_reserve = bytes(16)
fixed_mem_offset = 40
fixed_struct_offset = fixed_mem_offset + len(fixed_reserve)
fixed_strings_offset = fixed_struct_offset + len(fixed_structure)
fixed_total = fixed_strings_offset + len(fixed_strings)
fixed_header = struct.pack(
    ">10I", 0xD00DFEED, fixed_total, fixed_struct_offset,
    fixed_strings_offset, fixed_mem_offset, 17, 16, 0,
    len(fixed_strings), len(fixed_structure)
)
(ROOT / "valid-fixed-partitions.dtb").write_bytes(
    fixed_header + fixed_reserve + fixed_structure + fixed_strings
)
