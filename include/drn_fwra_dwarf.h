#ifndef DRN_FWRA_DWARF_H
#define DRN_FWRA_DWARF_H

#include "drn_fwra.h"
#include "drn_fwra_elf_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

#define DRN_FWRA_DWARF_MAX_TYPES 96u
#define DRN_FWRA_DWARF_MAX_MEMBERS 12u
#define DRN_FWRA_DWARF_MAX_FUNCTIONS 96u
#define DRN_FWRA_DWARF_MAX_PARAMS 10u
#define DRN_FWRA_DWARF_MAX_NAME 96u
#define DRN_FWRA_DWARF_MAX_TYPE_LABEL 112u

/* The native parser intentionally supports a bounded DWARF 4/5 DWARF32 subset.
 * Unsupported forms/units are reported as incomplete, never treated as an
 * empty debug model. See README for the exact form/tag/attribute matrix. */
typedef enum drn_fwra_dwarf_status {
    DRN_FWRA_DWARF_OK = 0,
    DRN_FWRA_DWARF_E_ARGUMENT = -1,
    DRN_FWRA_DWARF_E_ELF = -2,
    DRN_FWRA_DWARF_E_NO_DEBUG = -3,
    DRN_FWRA_DWARF_E_FORMAT = -4,
    DRN_FWRA_DWARF_E_RANGE = -5,
    DRN_FWRA_DWARF_E_RESOURCE = -6,
    DRN_FWRA_DWARF_E_UNSUPPORTED = -7
} drn_fwra_dwarf_status_t;

typedef enum drn_fwra_dwarf_type_kind {
    DRN_FWRA_DWARF_TYPE_BASE = 1,
    DRN_FWRA_DWARF_TYPE_STRUCT = 2,
    DRN_FWRA_DWARF_TYPE_UNION = 3,
    DRN_FWRA_DWARF_TYPE_ENUM = 4,
    DRN_FWRA_DWARF_TYPE_TYPEDEF = 5,
    DRN_FWRA_DWARF_TYPE_POINTER = 6,
    DRN_FWRA_DWARF_TYPE_REFERENCE = 7,
    DRN_FWRA_DWARF_TYPE_ARRAY = 8,
    DRN_FWRA_DWARF_TYPE_CONST = 9,
    DRN_FWRA_DWARF_TYPE_VOLATILE = 10,
    DRN_FWRA_DWARF_TYPE_RESTRICT = 11,
    DRN_FWRA_DWARF_TYPE_ATOMIC = 12
} drn_fwra_dwarf_type_kind_t;

enum {
    DRN_FWRA_DWARF_F_NO_DEBUG_INFO = 1u << 0,
    DRN_FWRA_DWARF_F_UNSUPPORTED_UNIT = 1u << 1,
    DRN_FWRA_DWARF_F_UNSUPPORTED_FORM = 1u << 2,
    DRN_FWRA_DWARF_F_LIMIT_REACHED = 1u << 3,
    DRN_FWRA_DWARF_F_UNRESOLVED_TYPE = 1u << 4,
    DRN_FWRA_DWARF_F_DUPLICATE_PUBLIC_NAME = 1u << 5,
    DRN_FWRA_DWARF_F_NO_NAMED_TYPES = 1u << 6,
    DRN_FWRA_DWARF_F_NO_EXTERNAL_FUNCTIONS = 1u << 7,
    DRN_FWRA_DWARF_F_INDIRECT_DECLARATION = 1u << 8,
    DRN_FWRA_DWARF_F_COMPRESSED_SECTIONS = 1u << 9,
    DRN_FWRA_DWARF_F_RELOCATIONS_UNRESOLVED = 1u << 10,
    DRN_FWRA_DWARF_F_UNSUPPORTED_MEMBER_LOCATION = 1u << 11,
    DRN_FWRA_DWARF_F_TYPE_UNITS_UNSUPPORTED = 1u << 12,
    DRN_FWRA_DWARF_F_SPLIT_DWARF_UNSUPPORTED = 1u << 13,
    DRN_FWRA_DWARF_F_UNSUPPORTED_TYPE_CONSTRUCT = 1u << 14
};

typedef struct drn_fwra_dwarf_member {
    char name[DRN_FWRA_DWARF_MAX_NAME];
    char type_label[DRN_FWRA_DWARF_MAX_TYPE_LABEL];
    uint64_t byte_offset;
    uint64_t bit_size;
    uint64_t bit_offset;
    uint32_t type_ref;
    uint8_t offset_known;
    uint8_t bit_size_known;
    uint8_t bit_offset_known;
    uint8_t is_base_class;
    uint8_t accessibility;
    uint8_t accessibility_known;
    uint8_t virtuality;
} drn_fwra_dwarf_member_t;

typedef struct drn_fwra_dwarf_type {
    char name[DRN_FWRA_DWARF_MAX_NAME];
    char type_label[DRN_FWRA_DWARF_MAX_TYPE_LABEL];
    char referenced_type_label[DRN_FWRA_DWARF_MAX_TYPE_LABEL];
    uint32_t die_offset;
    uint32_t type_ref;
    uint64_t byte_size;
    uint64_t array_count;
    uint16_t member_count;
    uint8_t kind;
    uint8_t encoding;
    uint8_t is_class;
    uint8_t byte_size_known;
    uint8_t array_count_known;
    drn_fwra_dwarf_member_t members[DRN_FWRA_DWARF_MAX_MEMBERS];
} drn_fwra_dwarf_type_t;

typedef struct drn_fwra_dwarf_parameter {
    char name[DRN_FWRA_DWARF_MAX_NAME];
    char type_label[DRN_FWRA_DWARF_MAX_TYPE_LABEL];
    uint32_t type_ref;
} drn_fwra_dwarf_parameter_t;

typedef struct drn_fwra_dwarf_function {
    char name[DRN_FWRA_DWARF_MAX_NAME];
    char linkage_name[DRN_FWRA_DWARF_MAX_NAME];
    char return_type[DRN_FWRA_DWARF_MAX_TYPE_LABEL];
    uint32_t die_offset;
    uint32_t return_type_ref;
    uint16_t parameter_count;
    uint8_t prototyped;
    uint8_t variadic;
    uint8_t calling_convention;
    drn_fwra_dwarf_parameter_t parameters[DRN_FWRA_DWARF_MAX_PARAMS];
} drn_fwra_dwarf_function_t;

typedef struct drn_fwra_dwarf_model {
    size_t type_count;
    size_t function_count;
    uint32_t flags;
    uint8_t complete;
    uint8_t dwarf_version;
    drn_fwra_dwarf_type_t types[DRN_FWRA_DWARF_MAX_TYPES];
    drn_fwra_dwarf_function_t functions[DRN_FWRA_DWARF_MAX_FUNCTIONS];
} drn_fwra_dwarf_model_t;

typedef struct drn_fwra_dwarf_report {
    size_t previous_type_count;
    size_t candidate_type_count;
    size_t previous_function_count;
    size_t candidate_function_count;
    size_t added_types;
    size_t removed_types;
    size_t changed_types;
    size_t added_functions;
    size_t removed_functions;
    size_t changed_functions;
    uint32_t previous_flags;
    uint32_t candidate_flags;
    uint8_t previous_complete;
    uint8_t candidate_complete;
    uint8_t comparison_complete;
    uint8_t named_type_surface_equal;
    uint8_t external_function_surface_equal;
} drn_fwra_dwarf_report_t;

typedef struct drn_fwra_dwarf_workspace {
    drn_fwra_dwarf_model_t previous;
    drn_fwra_dwarf_model_t candidate;
    uint8_t reserved[64];
} drn_fwra_dwarf_workspace_t;

/* Extracts public-facing DWARF type and function declarations from ELF32/64
 * little-/big-endian linked ET_EXEC/ET_DYN files with a bounded DWARF32
 * version 4/5 subset. DWARF5 compile/partial units and strx/addrx indexed
 * forms are supported when their contribution bases/tables are present and
 * valid. ET_REL, DWARF64, type/skeleton/split units, split-DWARF and unresolved
 * relocations are rejected. Pass a heap/static model/workspace (intentionally large). */
drn_fwra_dwarf_status_t drn_fwra_dwarf_inspect_elf(
    const uint8_t *elf, size_t elf_size,
    drn_fwra_dwarf_model_t *model);

/* Compares named aggregate/type declarations and DW_AT_external function
 * declarations found in the debug information. These are not guaranteed to
 * correspond one-to-one with dynamic exports; use drn_fwra_elf_compare_abi()
 * for ELF dynamic-symbol/version inventory as a separate check. A complete/
 * equal result only describes this supported DWARF4/5 debug-info subset. */
drn_fwra_dwarf_status_t drn_fwra_dwarf_compare_elf(
    const uint8_t *previous_elf, size_t previous_size,
    const uint8_t *candidate_elf, size_t candidate_size,
    drn_fwra_dwarf_workspace_t *workspace,
    drn_fwra_dwarf_report_t *report);

#ifdef __cplusplus
}
#endif
#endif
