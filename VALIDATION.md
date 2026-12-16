# DRN-FWRA 0.19.0 validation record

## Build and test matrix

- GCC 14.2 Release + OpenSSL 3.5.7: 13 runnable CTest targets passed; the real U-Boot `mkimage`/`dtc` interoperability target was skipped because neither executable is installed (14 total).
- Clang 17 Debug + AddressSanitizer/UndefinedBehaviorSanitizer + OpenSSL: 13 runnable CTest targets passed; the real U-Boot interoperability target was skipped (14 total). No sanitizer findings.
- GCC 14.2 core-only, OpenSSL disabled: 12/12 CTest targets passed.
- GCC 14.2 `-fanalyzer`, OpenSSL disabled: 12/12 CTest targets passed.
- Installed downstream CMake consumer: passed `find_package(drn_fwra 0.19 CONFIG REQUIRED)`, included `drn_fwra_dwarf.h`, linked `DRN::FWRA` and `DRN::FWRAOpenSSL`, and printed runtime version `0.19.0`.
- All 13 optional examples compiled successfully in a separate Release + OpenSSL examples build.
- Optional C++ fixture compilation was enabled with the available GNU/Clang compiler. The core library and installed API remain C11.
- Core static archive inspection found no undefined references to checked heap/libc helpers: `malloc`, `calloc`, `realloc`, `free`, `memcpy`, `memmove`, `memset`, `printf`, `strcmp`, `strlen`, `strcpy` and `snprintf`.
- libFuzzer smoke test: 785 runs in 9 seconds, 21 additional corpus units, 8,288 coverage counters, 15,526 features and 58 MiB peak RSS. No crash or sanitizer finding. This is a short smoke test, not a sustained fuzz campaign.
- Real U-Boot `mkimage`/`dtc` interoperability remains skipped because the tools are unavailable. No `mkimage`-generated fixture or physical device result is claimed.

## 0.19.0 DWARF regression coverage

- Linked GCC DWARF4 shared-object fixtures exercise named structure members, array fields, enum constants, function return/parameter types and changed v1/v2 declarations.
- GCC DWARF5 fixture exercises version-5 compile-unit headers and classic string forms.
- Clang DWARF5 fixture exercises indexed strings (`DW_FORM_strx1`, `DW_AT_str_offsets_base`, `.debug_str_offsets`) and indexed addresses (`DW_FORM_addrx`, `DW_AT_addr_base`, `.debug_addr`).
- C++ fixture verifies direct non-virtual base type and constant offset extraction, class/struct distinction and explicit access metadata when emitted. Virtual inheritance with dynamic base location marks the model incomplete.
- GCC-only DWARF4 `.debug_types` fixture returns `DRN_FWRA_DWARF_E_UNSUPPORTED` and sets the type-unit unsupported flag.
- ET_REL object fixture returns `DRN_FWRA_DWARF_E_UNSUPPORTED` and sets `DRN_FWRA_DWARF_F_RELOCATIONS_UNRESOLVED`; unresolved debug relocations are not interpreted as valid attributes.
- DWARF64, unsupported DWARF5 unit kinds/forms, invalid ELF magic, unsupported C++ type constructs and capacity/error boundaries have negative coverage.

## Explicit validation boundaries

- The parser supports linked ELF32/ELF64 `ET_EXEC`/`ET_DYN` and a bounded DWARF4/5 DWARF32 subset. It rejects ET_REL, DWARF64, DWARF4 `.debug_types`, DWARF5 type/skeleton/split unit types, `.dwo`, compressed sections, duplicate debug section names and unresolved debug relocations. It does not apply relocations.
- DWARF5 indexed string/address forms require valid CU base attributes and well-formed version-5 `.debug_str_offsets`/`.debug_addr` contributions. Supplementary forms and `DW_FORM_data16` are unsupported. `loclistx`/`rnglistx` indices may be consumed, but lists are not expanded.
- C++ support is limited to direct non-virtual base classes with constant offsets. Virtual inheritance, templates, pointer-to-member types and full method/object-pointer/namespace semantics are not modeled; incomplete models must not be treated as equal.
- Type/function/member/parameter/DIE counts are bounded by public `DRN_FWRA_DWARF_MAX_*` limits. Exhaustion marks the model incomplete or returns a resource error.
- The DWARF model and comparison workspace are large and caller-owned; allocate statically or in application-owned heap, not on a small embedded stack.
- The library does not prove full C/C++ ABI equivalence, dynamic-loader behavior, physical update success, flash power-fail behavior or boot success.
- FIT interoperability is a real-tool harness, but it did not run in this environment because `mkimage` and `dtc` are absent. It is recorded as skipped, not passed.
