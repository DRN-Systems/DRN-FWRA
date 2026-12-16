#ifndef DRN_FWRA_ELF_ABI_H
#define DRN_FWRA_ELF_ABI_H

#include "drn_fwra.h"

#ifdef __cplusplus
extern "C" {
#endif

#define DRN_FWRA_ELF_ABI_MAX_SYMBOLS 512u
#define DRN_FWRA_ELF_ABI_MAX_NAME 128u
#define DRN_FWRA_ELF_ABI_MAX_VERSION 64u
#define DRN_FWRA_ELF_ABI_MAX_BUILD_ID 64u
#define DRN_FWRA_ELF_ABI_MAX_IMPORTS 512u
#define DRN_FWRA_ELF_ABI_MAX_LIBRARY 128u

typedef enum drn_fwra_elf_status {
    DRN_FWRA_ELF_OK = 0,
    DRN_FWRA_ELF_E_ARGUMENT = -1,
    DRN_FWRA_ELF_E_FORMAT = -2,
    DRN_FWRA_ELF_E_RANGE = -3,
    DRN_FWRA_ELF_E_RESOURCE = -4,
    DRN_FWRA_ELF_E_NO_DYNSYM = -5
} drn_fwra_elf_status_t;

typedef struct drn_fwra_elf_symbol {
    char name[DRN_FWRA_ELF_ABI_MAX_NAME];
    char version_name[DRN_FWRA_ELF_ABI_MAX_VERSION];
    uint64_t object_size;
    uint8_t type;
    uint8_t binding;
    uint8_t visibility;
    uint8_t version_hidden;
} drn_fwra_elf_symbol_t;

typedef struct drn_fwra_elf_import {
    char name[DRN_FWRA_ELF_ABI_MAX_NAME];
    char needed_library[DRN_FWRA_ELF_ABI_MAX_LIBRARY];
    char version_name[DRN_FWRA_ELF_ABI_MAX_VERSION];
    uint16_t version_flags;
    uint8_t type;
    uint8_t binding;
} drn_fwra_elf_import_t;

typedef struct drn_fwra_elf_abi_workspace {
    drn_fwra_elf_symbol_t previous[DRN_FWRA_ELF_ABI_MAX_SYMBOLS];
    drn_fwra_elf_symbol_t candidate[DRN_FWRA_ELF_ABI_MAX_SYMBOLS];
    drn_fwra_elf_import_t previous_imports[DRN_FWRA_ELF_ABI_MAX_IMPORTS];
    drn_fwra_elf_import_t candidate_imports[DRN_FWRA_ELF_ABI_MAX_IMPORTS];
    uint8_t canonical[DRN_FWRA_ELF_ABI_MAX_SYMBOLS *
        (DRN_FWRA_ELF_ABI_MAX_NAME + DRN_FWRA_ELF_ABI_MAX_VERSION + 32u) +
        DRN_FWRA_ELF_ABI_MAX_IMPORTS *
        (DRN_FWRA_ELF_ABI_MAX_NAME + DRN_FWRA_ELF_ABI_MAX_LIBRARY +
         DRN_FWRA_ELF_ABI_MAX_VERSION + 16u)];
} drn_fwra_elf_abi_workspace_t;

enum {
    DRN_FWRA_ELF_ABI_F_VERSION_SECTIONS_PRESENT = 1u << 0,
    DRN_FWRA_ELF_ABI_F_NO_EXPORTS = 1u << 1,
    DRN_FWRA_ELF_ABI_F_TARGET_ABI_FLAGS_MISMATCH = 1u << 2,
    DRN_FWRA_ELF_ABI_F_ELF_TYPE_MISMATCH = 1u << 3,
    DRN_FWRA_ELF_ABI_F_BUILD_ID_CHANGED = 1u << 4,
    DRN_FWRA_ELF_ABI_F_BUILD_ID_MISSING_PREVIOUS = 1u << 5,
    DRN_FWRA_ELF_ABI_F_BUILD_ID_MISSING_CANDIDATE = 1u << 6,
    DRN_FWRA_ELF_ABI_F_VERSION_DATA_UNRESOLVED = 1u << 7,
    DRN_FWRA_ELF_ABI_F_DEPENDENCY_VERSION_SECTIONS = 1u << 8,
    DRN_FWRA_ELF_ABI_F_IMPORT_VERSION_UNRESOLVED = 1u << 9,
    DRN_FWRA_ELF_ABI_F_IMPORT_VERSION_REQUIREMENTS_PRESENT = 1u << 10
};

typedef struct drn_fwra_elf_abi_report {
    uint8_t previous_class;
    uint8_t candidate_class;
    uint8_t previous_endian;
    uint8_t candidate_endian;
    uint8_t previous_type;
    uint8_t candidate_type;
    uint16_t previous_machine;
    uint16_t candidate_machine;
    uint32_t previous_abi_flags;
    uint32_t candidate_abi_flags;
    size_t previous_export_count;
    size_t candidate_export_count;
    size_t added_symbols;
    size_t removed_symbols;
    size_t changed_symbols;
    size_t previous_versioned_symbols;
    size_t candidate_versioned_symbols;
    size_t previous_versioned_imports;
    size_t candidate_versioned_imports;
    size_t added_import_requirements;
    size_t removed_import_requirements;
    size_t changed_import_requirements;
    uint8_t previous_build_id[DRN_FWRA_ELF_ABI_MAX_BUILD_ID];
    uint8_t candidate_build_id[DRN_FWRA_ELF_ABI_MAX_BUILD_ID];
    uint8_t previous_build_id_size;
    uint8_t candidate_build_id_size;
    uint32_t flags;
    uint8_t comparison_complete;
    uint8_t abi_surface_equal;
    uint8_t previous_fingerprint[DRN_FWRA_SHA256_SIZE];
    uint8_t candidate_fingerprint[DRN_FWRA_SHA256_SIZE];
} drn_fwra_elf_abi_report_t;

/* Compares ELF32/ELF64 dynamic-symbol surfaces for little-/big-endian
 * ET_EXEC/ET_DYN files. It inventories defined GLOBAL/WEAK/GNU_UNIQUE exports
 * with DEFAULT/PROTECTED visibility and resolves SHT_GNU_VERDEF exports plus
 * SHT_GNU_VERNEED imports (provider filename, version name and weak flag)
 * through SHT_GNU_VERSYM. Imported requirements participate in comparison
 * and fingerprints. GNU build IDs are reported separately. Function
 * prototypes, C++ ABI and relocation/loader semantics are not reconstructed;
 * this is an ABI-surface inventory, not proof of binary compatibility. */
drn_fwra_elf_status_t drn_fwra_elf_compare_abi(
    const uint8_t *previous_elf, size_t previous_size,
    const uint8_t *candidate_elf, size_t candidate_size,
    drn_fwra_elf_abi_workspace_t *workspace,
    drn_fwra_elf_abi_report_t *report);

#ifdef __cplusplus
}
#endif
#endif
