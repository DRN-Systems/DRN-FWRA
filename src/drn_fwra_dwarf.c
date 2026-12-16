#include "drn_fwra_dwarf.h"

#define SHT_PROGBITS 1u
#define SHT_NOBITS 8u
#define SHT_SYMTAB_SHNDX 18u
#define SHF_COMPRESSED 0x800u

#define DW_TAG_array_type          0x01u
#define DW_TAG_class_type          0x02u
#define DW_TAG_enumeration_type    0x04u
#define DW_TAG_formal_parameter    0x05u
#define DW_TAG_member              0x0du
#define DW_TAG_pointer_type        0x0fu
#define DW_TAG_reference_type      0x10u
#define DW_TAG_compile_unit        0x11u
#define DW_TAG_partial_unit        0x3cu
#define DW_TAG_structure_type      0x13u
#define DW_TAG_inheritance         0x1cu
#define DW_TAG_ptr_to_member_type  0x1fu
#define DW_TAG_template_type_param 0x2fu
#define DW_TAG_template_value_param 0x30u
#define DW_TAG_subroutine_type     0x15u
#define DW_TAG_typedef             0x16u
#define DW_TAG_union_type          0x17u
#define DW_TAG_unspecified_params  0x18u
#define DW_TAG_subprogram          0x2eu
#define DW_TAG_base_type           0x24u
#define DW_TAG_const_type          0x26u
#define DW_TAG_volatile_type       0x35u
#define DW_TAG_restrict_type       0x37u
#define DW_TAG_rvalue_reference    0x42u
#define DW_TAG_atomic_type         0x47u
#define DW_TAG_subrange_type       0x21u
#define DW_TAG_enumerator          0x28u

#define DW_AT_sibling              0x01u
#define DW_AT_name                 0x03u
#define DW_AT_byte_size            0x0bu
#define DW_AT_bit_size             0x0du
#define DW_AT_bit_offset           0x0cu
#define DW_AT_data_member_location 0x38u
#define DW_AT_encoding             0x3eu
#define DW_AT_external             0x3fu
#define DW_AT_type                 0x49u
#define DW_AT_prototyped           0x27u
#define DW_AT_linkage_name         0x6eu
#define DW_AT_MIPS_linkage_name     0x2007u
#define DW_AT_data_bit_offset      0x6bu
#define DW_AT_lower_bound          0x22u
#define DW_AT_upper_bound          0x2fu
#define DW_AT_count                0x37u
#define DW_AT_calling_convention   0x36u
#define DW_AT_declaration          0x3cu
#define DW_AT_const_value          0x1cu
#define DW_AT_specification        0x47u
#define DW_AT_abstract_origin      0x31u
#define DW_AT_accessibility        0x32u
#define DW_AT_virtuality           0x4cu
#define DW_AT_str_offsets_base     0x72u
#define DW_AT_addr_base            0x73u

#define DW_FORM_addr          0x01u
#define DW_FORM_block2        0x03u
#define DW_FORM_block4        0x04u
#define DW_FORM_data2         0x05u
#define DW_FORM_data4         0x06u
#define DW_FORM_data8         0x07u
#define DW_FORM_string        0x08u
#define DW_FORM_block         0x09u
#define DW_FORM_block1        0x0au
#define DW_FORM_data1         0x0bu
#define DW_FORM_flag          0x0cu
#define DW_FORM_sdata         0x0du
#define DW_FORM_strp          0x0eu
#define DW_FORM_udata         0x0fu
#define DW_FORM_ref_addr      0x10u
#define DW_FORM_ref1          0x11u
#define DW_FORM_ref2          0x12u
#define DW_FORM_ref4          0x13u
#define DW_FORM_ref8          0x14u
#define DW_FORM_ref_udata     0x15u
#define DW_FORM_indirect      0x16u
#define DW_FORM_sec_offset    0x17u
#define DW_FORM_exprloc       0x18u
#define DW_FORM_flag_present  0x19u
#define DW_FORM_ref_sig8      0x20u
#define DW_FORM_implicit_const 0x21u
#define DW_FORM_strx          0x1au
#define DW_FORM_addrx         0x1bu
#define DW_FORM_strx1         0x25u
#define DW_FORM_strx2         0x26u
#define DW_FORM_strx3         0x27u
#define DW_FORM_strx4         0x28u
#define DW_FORM_addrx1        0x29u
#define DW_FORM_addrx2        0x2au
#define DW_FORM_addrx3        0x2bu
#define DW_FORM_addrx4        0x2cu
#define DW_FORM_loclistx      0x22u
#define DW_FORM_rnglistx      0x23u
#define DW_FORM_data16        0x1eu
#define DW_FORM_ref_sup4      0x1cu
#define DW_FORM_strp_sup      0x1du
#define DW_FORM_ref_sup8      0x24u
#define DW_FORM_line_strp     0x1fu

#define ATTR_NONE 0u
#define ATTR_NUMBER 1u
#define ATTR_STRING 2u
#define ATTR_BLOCK 3u
#define ATTR_INDEX 4u

#define MAX_SECTIONS 4096u
#define MAX_ABBREVS 128u
#define MAX_ABBREV_ATTRS 24u
#define MAX_DIE_DEPTH 64u
#define MAX_DIES_PER_CU 200000u

/* Bounded DWARF4/DWARF5 DWARF32 parser. */
typedef struct dwarf_section {
    char name[32];
    uint32_t type;
    uint64_t flags;
    uint64_t offset;
    uint64_t size;
} dwarf_section_t;

typedef struct dwarf_sections {
    dwarf_section_t info;
    dwarf_section_t abbrev;
    dwarf_section_t strings;
    dwarf_section_t line_strings;
    dwarf_section_t str_offsets;
    dwarf_section_t addresses;
    uint8_t have_info;
    uint8_t have_abbrev;
    uint8_t have_strings;
    uint8_t have_line_strings;
    uint8_t have_str_offsets;
    uint8_t have_addresses;
    uint8_t elf_class;
    uint8_t little_endian;
    uint16_t elf_type;
    uint8_t have_types;
    uint8_t have_split_dwarf;
    uint8_t have_debug_relocations;
} dwarf_sections_t;

typedef struct dwarf_abbrev_attr {
    uint64_t name;
    uint64_t form;
    int64_t implicit_value;
} dwarf_abbrev_attr_t;

typedef struct dwarf_abbrev {
    uint64_t code;
    uint64_t tag;
    uint8_t children;
    uint8_t attr_count;
    dwarf_abbrev_attr_t attrs[MAX_ABBREV_ATTRS];
} dwarf_abbrev_t;

typedef struct dwarf_value {
    uint64_t form;
    uint8_t kind;
    uint8_t unsupported;
    uint64_t number;
    const uint8_t *bytes;
    size_t length;
} dwarf_value_t;

typedef struct dwarf_context {
    int type_index;
    int function_index;
} dwarf_context_t;

typedef struct dwarf_parse_state {
    const uint8_t *elf;
    size_t elf_size;
    const uint8_t *info;
    size_t info_size;
    const uint8_t *abbrev;
    size_t abbrev_size;
    const uint8_t *strings;
    size_t strings_size;
    const uint8_t *line_strings;
    size_t line_strings_size;
    const uint8_t *str_offsets;
    size_t str_offsets_size;
    const uint8_t *addresses;
    size_t addresses_size;
    uint64_t str_offsets_base;
    uint64_t addr_base;
    int little_endian;
    uint8_t address_size;
    uint8_t have_str_offsets_base;
    uint8_t have_addr_base;
    uint8_t priming_bases;
    uint8_t dwarf_version;
    uint8_t offset_size;
    uint32_t unit_start;
    drn_fwra_dwarf_model_t *model;
} dwarf_parse_state_t;

static int range_ok(size_t size, uint64_t offset, uint64_t length)
{
    return offset <= (uint64_t)size && length <= (uint64_t)size - offset;
}

static uint16_t rd16(const uint8_t *p, int le)
{
    return le ? (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8))
              : (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t rd24(const uint8_t *p, int le)
{
    return le ? ((uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16))
              : (((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | (uint32_t)p[2]);
}

static uint32_t rd32(const uint8_t *p, int le)
{
    return le ? ((uint32_t)p[0] | ((uint32_t)p[1] << 8) |
                 ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24))
              : (((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
                 ((uint32_t)p[2] << 8) | (uint32_t)p[3]);
}

static uint64_t rd64(const uint8_t *p, int le)
{
    uint64_t value = 0u;
    size_t i;
    if (le) {
        for (i = 0u; i < 8u; ++i) value |= (uint64_t)p[i] << (8u * (unsigned)i);
    } else {
        for (i = 0u; i < 8u; ++i) value = (value << 8) | (uint64_t)p[i];
    }
    return value;
}

static int copy_text(char *destination, size_t capacity,
                     const uint8_t *source, size_t length)
{
    size_t i;
    if (capacity == 0u || length >= capacity) return 0;
    for (i = 0u; i < length; ++i) {
        if (source[i] == 0u) return 0;
        destination[i] = (char)source[i];
    }
    destination[length] = '\0';
    return 1;
}

static int text_equal(const char *a, const char *b)
{
    size_t i = 0u;
    while (a[i] != '\0' && b[i] != '\0' && a[i] == b[i]) ++i;
    return a[i] == b[i];
}

static size_t bounded_string_length(const uint8_t *bytes, size_t available)
{
    size_t i;
    for (i = 0u; i < available; ++i) if (bytes[i] == 0u) return i;
    return SIZE_MAX;
}

static int read_uleb(const uint8_t *data, size_t size, size_t *position,
                     uint64_t *value)
{
    uint64_t result = 0u;
    unsigned shift = 0u;
    unsigned count = 0u;
    while (*position < size && count < 10u) {
        uint8_t byte = data[(*position)++];
        uint64_t part = (uint64_t)(byte & 0x7fu);
        if (shift >= 64u || (shift == 63u && part > 1u)) return 0;
        result |= part << shift;
        ++count;
        if ((byte & 0x80u) == 0u) { *value = result; return 1; }
        shift += 7u;
    }
    return 0;
}

static int read_sleb(const uint8_t *data, size_t size, size_t *position,
                     int64_t *value)
{
    uint64_t result = 0u;
    unsigned shift = 0u;
    unsigned count = 0u;
    uint8_t byte = 0u;
    do {
        uint64_t part;
        if (*position >= size || count >= 10u) return 0;
        byte = data[(*position)++];
        part = (uint64_t)(byte & 0x7fu);
        if (shift < 64u) result |= part << shift;
        shift += 7u;
        ++count;
    } while ((byte & 0x80u) != 0u);
    if (shift < 64u && (byte & 0x40u) != 0u) result |= (~(uint64_t)0) << shift;
    *value = (int64_t)result;
    return 1;
}

static int extract_sections(const uint8_t *elf, size_t elf_size,
                            dwarf_sections_t *sections)
{
    uint8_t cls, data;
    uint64_t shoff;
    uint16_t shentsize, shnum, shstrndx;
    const uint8_t *shstr;
    size_t shstr_size;
    uint32_t i;
    if (elf_size < 64u || elf[0] != 0x7fu || elf[1] != 'E' ||
        elf[2] != 'L' || elf[3] != 'F' || elf[6] != 1u) return 0;
    cls = elf[4]; data = elf[5];
    if ((cls != 1u && cls != 2u) || (data != 1u && data != 2u)) return 0;
    sections->elf_class = cls;
    sections->little_endian = (uint8_t)(data == 1u);
    sections->elf_type = rd16(elf + 16u, data == 1u);
    if (cls == 2u) {
        shoff = rd64(elf + 40u, data == 1u);
        shentsize = rd16(elf + 58u, data == 1u);
        shnum = rd16(elf + 60u, data == 1u);
        shstrndx = rd16(elf + 62u, data == 1u);
        if (shentsize < 64u) return 0;
    } else {
        shoff = rd32(elf + 32u, data == 1u);
        shentsize = rd16(elf + 46u, data == 1u);
        shnum = rd16(elf + 48u, data == 1u);
        shstrndx = rd16(elf + 50u, data == 1u);
        if (shentsize < 40u) return 0;
    }
    if (shnum == 0u || shnum > MAX_SECTIONS || shstrndx >= shnum ||
        !range_ok(elf_size, shoff, (uint64_t)shentsize * shnum)) return 0;
    {
        const uint8_t *sh = elf + (size_t)shoff + (size_t)shstrndx * shentsize;
        uint64_t off = cls == 2u ? rd64(sh + 24u, data == 1u) : rd32(sh + 16u, data == 1u);
        uint64_t len = cls == 2u ? rd64(sh + 32u, data == 1u) : rd32(sh + 20u, data == 1u);
        if (len > SIZE_MAX || !range_ok(elf_size, off, len)) return 0;
        shstr = elf + (size_t)off;
        shstr_size = (size_t)len;
    }
    for (i = 0u; i < shnum; ++i) {
        const uint8_t *sh = elf + (size_t)shoff + (size_t)i * shentsize;
        uint32_t name_off = rd32(sh, data == 1u);
        uint32_t type = rd32(sh + 4u, data == 1u);
        uint64_t flags = cls == 2u ? rd64(sh + 8u, data == 1u) : rd32(sh + 8u, data == 1u);
        uint64_t off = cls == 2u ? rd64(sh + 24u, data == 1u) : rd32(sh + 16u, data == 1u);
        uint64_t len = cls == 2u ? rd64(sh + 32u, data == 1u) : rd32(sh + 20u, data == 1u);
        size_t name_len;
        const uint8_t *name;
        if (name_off >= shstr_size) return 0;
        name = shstr + name_off;
        name_len = bounded_string_length(name, shstr_size - name_off);
        if (name_len == SIZE_MAX) return 0;
        if (name_len == 0u) continue;
        if ((type != SHT_NOBITS) && !range_ok(elf_size, off, len)) return 0;
        if (name_len == 11u && text_equal((const char *)name, ".debug_info")) {
            if (sections->have_info != 0u) return 0;
            sections->info.type = type; sections->info.flags = flags;
            sections->info.offset = off; sections->info.size = len; sections->have_info = 1u;
        } else if (name_len == 13u && text_equal((const char *)name, ".debug_abbrev")) {
            if (sections->have_abbrev != 0u) return 0;
            sections->abbrev.type = type; sections->abbrev.flags = flags;
            sections->abbrev.offset = off; sections->abbrev.size = len; sections->have_abbrev = 1u;
        } else if (name_len == 10u && text_equal((const char *)name, ".debug_str")) {
            if (sections->have_strings != 0u) return 0;
            sections->strings.type = type; sections->strings.flags = flags;
            sections->strings.offset = off; sections->strings.size = len; sections->have_strings = 1u;
        } else if (name_len == 15u && text_equal((const char *)name, ".debug_line_str")) {
            if (sections->have_line_strings != 0u) return 0;
            sections->line_strings.type = type; sections->line_strings.flags = flags;
            sections->line_strings.offset = off; sections->line_strings.size = len; sections->have_line_strings = 1u;
        } else if (name_len == 18u && text_equal((const char *)name, ".debug_str_offsets")) {
            if (sections->have_str_offsets != 0u) return 0;
            sections->str_offsets.type = type; sections->str_offsets.flags = flags;
            sections->str_offsets.offset = off; sections->str_offsets.size = len; sections->have_str_offsets = 1u;
        } else if (name_len == 11u && text_equal((const char *)name, ".debug_addr")) {
            if (sections->have_addresses != 0u) return 0;
            sections->addresses.type = type; sections->addresses.flags = flags;
            sections->addresses.offset = off; sections->addresses.size = len; sections->have_addresses = 1u;
        } else if (name_len == 12u && text_equal((const char *)name, ".debug_types")) {
            sections->have_types = 1u;
        } else if ((name_len == 15u && text_equal((const char *)name, ".debug_info.dwo")) ||
                   (name_len == 17u && text_equal((const char *)name, ".debug_abbrev.dwo")) ||
                   (name_len == 14u && text_equal((const char *)name, ".debug_str.dwo")) ||
                   (name_len == 15u && text_equal((const char *)name, ".debug_line.dwo"))) {
            sections->have_split_dwarf = 1u;
        } else if ((name_len == 16u && text_equal((const char *)name, ".rela.debug_info")) ||
                   (name_len == 15u && text_equal((const char *)name, ".rel.debug_info")) ||
                   (name_len == 18u && text_equal((const char *)name, ".rela.debug_abbrev")) ||
                   (name_len == 17u && text_equal((const char *)name, ".rel.debug_abbrev"))) {
            sections->have_debug_relocations = 1u;
        } else if ((name_len == 12u && text_equal((const char *)name, ".zdebug_info")) ||
                   (name_len == 14u && text_equal((const char *)name, ".zdebug_abbrev")) ||
                   ((flags & SHF_COMPRESSED) != 0u &&
                    ((name_len == 11u && text_equal((const char *)name, ".debug_info")) ||
                     (name_len == 13u && text_equal((const char *)name, ".debug_abbrev")) ||
                     (name_len == 10u && text_equal((const char *)name, ".debug_str")) ||
                     (name_len == 15u && text_equal((const char *)name, ".debug_line_str")) ||
                     (name_len == 18u && text_equal((const char *)name, ".debug_str_offsets")) ||
                     (name_len == 11u && text_equal((const char *)name, ".debug_addr"))))) {
            /* Compressed DWARF sections are deliberately not inflated here. */
            sections->info.flags |= SHF_COMPRESSED;
        }
    }
    return 1;
}

static int parse_abbrevs(const uint8_t *data, size_t size, uint64_t offset,
                         int64_t implicit_values[], dwarf_abbrev_t abbrevs[MAX_ABBREVS],
                         size_t *count)
{
    size_t pos;
    (void)implicit_values;
    if (offset >= size) return 0;
    pos = (size_t)offset;
    *count = 0u;
    while (pos < size) {
        dwarf_abbrev_t *entry;
        uint64_t code, tag, attr_name, form;
        if (!read_uleb(data, size, &pos, &code)) return 0;
        if (code == 0u) return 1;
        if (*count >= MAX_ABBREVS || !read_uleb(data, size, &pos, &tag) || pos >= size)
            return 0;
        entry = &abbrevs[(*count)++];
        entry->code = code;
        entry->tag = tag;
        entry->children = data[pos++];
        entry->attr_count = 0u;
        for (;;) {
            dwarf_abbrev_attr_t *attribute;
            int64_t implicit_value = 0;
            if (!read_uleb(data, size, &pos, &attr_name) ||
                !read_uleb(data, size, &pos, &form)) return 0;
            if (attr_name == 0u && form == 0u) break;
            if (entry->attr_count >= MAX_ABBREV_ATTRS) return 0;
            if (form == DW_FORM_implicit_const && !read_sleb(data, size, &pos, &implicit_value))
                return 0;
            attribute = &entry->attrs[entry->attr_count++];
            attribute->name = attr_name;
            attribute->form = form;
            attribute->implicit_value = implicit_value;
        }
    }
    return 0;
}

static const dwarf_abbrev_t *find_abbrev(const dwarf_abbrev_t *abbrevs,
                                         size_t count, uint64_t code)
{
    size_t i;
    for (i = 0u; i < count; ++i) if (abbrevs[i].code == code) return &abbrevs[i];
    return NULL;
}

static int validate_dwarf5_contribution(const uint8_t *section, size_t section_size,
                                        uint64_t base, int little_endian,
                                        uint8_t expected_address_size)
{
    uint64_t contribution_length;
    size_t header;
    if (section == NULL || base < 8u || base > section_size) return 0;
    header = (size_t)base - 8u;
    if (!range_ok(section_size, header, 8u)) return 0;
    contribution_length = rd32(section + header, little_endian);
    if (contribution_length < 4u ||
        !range_ok(section_size, (uint64_t)header + 4u, contribution_length)) return 0;
    if (rd16(section + header + 4u, little_endian) != 5u) return 0;
    if (expected_address_size == 0u) {
        return rd16(section + header + 6u, little_endian) == 0u;
    }
    return section[header + 6u] == expected_address_size && section[header + 7u] == 0u;
}

static int read_fixed_index(const uint8_t *data, size_t size, size_t *position,
                            unsigned width, int little_endian, uint64_t *index)
{
    if (width == 1u) {
        if (!range_ok(size, *position, 1u)) return 0;
        *index = data[(*position)++];
    } else if (width == 2u) {
        if (!range_ok(size, *position, 2u)) return 0;
        *index = rd16(data + *position, little_endian); *position += 2u;
    } else if (width == 3u) {
        if (!range_ok(size, *position, 3u)) return 0;
        *index = rd24(data + *position, little_endian); *position += 3u;
    } else if (width == 4u) {
        if (!range_ok(size, *position, 4u)) return 0;
        *index = rd32(data + *position, little_endian); *position += 4u;
    } else {
        return 0;
    }
    return 1;
}

static int resolve_str_index(dwarf_parse_state_t *state, uint64_t index,
                             dwarf_value_t *value)
{
    uint64_t entry_offset, string_offset;
    size_t length;
    if (state->have_str_offsets_base == 0u) {
        value->kind = ATTR_INDEX; value->number = index;
        value->unsupported = (uint8_t)(state->priming_bases == 0u);
        return 1;
    }
    if (!validate_dwarf5_contribution(state->str_offsets, state->str_offsets_size,
                                      state->str_offsets_base, state->little_endian, 0u) ||
        state->strings == NULL || index > (UINT64_MAX - state->str_offsets_base) / 4u) {
        value->kind = ATTR_INDEX; value->number = index; value->unsupported = 1u;
        return 1;
    }
    entry_offset = state->str_offsets_base + index * 4u;
    if (!range_ok(state->str_offsets_size, entry_offset, 4u)) {
        value->kind = ATTR_INDEX; value->number = index; value->unsupported = 1u;
        return 1;
    }
    string_offset = rd32(state->str_offsets + (size_t)entry_offset, state->little_endian);
    if (string_offset >= state->strings_size) {
        value->kind = ATTR_INDEX; value->number = index; value->unsupported = 1u;
        return 1;
    }
    length = bounded_string_length(state->strings + (size_t)string_offset,
                                    state->strings_size - (size_t)string_offset);
    if (length == SIZE_MAX) {
        value->kind = ATTR_INDEX; value->number = index; value->unsupported = 1u;
        return 1;
    }
    value->kind = ATTR_STRING; value->bytes = state->strings + (size_t)string_offset;
    value->length = length;
    return 1;
}

static int resolve_addr_index(dwarf_parse_state_t *state, uint64_t index,
                              dwarf_value_t *value)
{
    uint64_t entry_offset;
    if (state->have_addr_base == 0u) {
        value->kind = ATTR_INDEX; value->number = index;
        value->unsupported = (uint8_t)(state->priming_bases == 0u);
        return 1;
    }
    if (!validate_dwarf5_contribution(state->addresses, state->addresses_size,
                                      state->addr_base, state->little_endian,
                                      state->address_size) ||
        index > (UINT64_MAX - state->addr_base) / state->address_size) {
        value->kind = ATTR_INDEX; value->number = index; value->unsupported = 1u;
        return 1;
    }
    entry_offset = state->addr_base + index * state->address_size;
    if (!range_ok(state->addresses_size, entry_offset, state->address_size)) {
        value->kind = ATTR_INDEX; value->number = index; value->unsupported = 1u;
        return 1;
    }
    value->kind = ATTR_NUMBER;
    value->number = state->address_size == 8u ? rd64(state->addresses + (size_t)entry_offset, state->little_endian) :
        (state->address_size == 4u ? rd32(state->addresses + (size_t)entry_offset, state->little_endian) :
         (state->address_size == 2u ? rd16(state->addresses + (size_t)entry_offset, state->little_endian) :
          state->addresses[(size_t)entry_offset]));
    return 1;
}

static int read_form(dwarf_parse_state_t *state, const uint8_t *data, size_t size,
                     size_t *position, uint64_t form, int64_t implicit_value,
                     unsigned indirect_depth, dwarf_value_t *value)
{
    uint64_t number = 0u;
    size_t len = 0u;
    value->form = form;
    value->kind = ATTR_NONE; value->number = 0u; value->bytes = NULL;
    value->length = 0u; value->unsupported = 0u;
    if (indirect_depth > 3u) return 0;
    if (form == DW_FORM_indirect) {
        if (!read_uleb(data, size, position, &number)) return 0;
        return read_form(state, data, size, position, number, implicit_value,
                         indirect_depth + 1u, value);
    }
    if (form == DW_FORM_strx || form == DW_FORM_addrx ||
        (form >= DW_FORM_strx1 && form <= DW_FORM_strx4) ||
        (form >= DW_FORM_addrx1 && form <= DW_FORM_addrx4)) {
        unsigned width = 0u;
        if (form == DW_FORM_strx || form == DW_FORM_addrx) {
            if (!read_uleb(data, size, position, &number)) return 0;
        } else {
            if (form >= DW_FORM_strx1 && form <= DW_FORM_strx4)
                width = (unsigned)(form - DW_FORM_strx1) + 1u;
            else width = (unsigned)(form - DW_FORM_addrx1) + 1u;
            if (!read_fixed_index(data, size, position, width, state->little_endian, &number)) return 0;
        }
        if (form == DW_FORM_strx || (form >= DW_FORM_strx1 && form <= DW_FORM_strx4))
            return resolve_str_index(state, number, value);
        return resolve_addr_index(state, number, value);
    }
    if (form == DW_FORM_loclistx || form == DW_FORM_rnglistx) {
        if (!read_uleb(data, size, position, &number)) return 0;
        value->kind = ATTR_NUMBER; value->number = number;
        return 1; /* list index is intentionally not expanded; attribute is not part of the ABI model */
    }
    if (form == DW_FORM_ref_sup4 || form == DW_FORM_ref_sup8) {
        size_t width = form == DW_FORM_ref_sup4 ? 4u : 8u;
        if (!range_ok(size, *position, width)) return 0;
        *position += width; value->unsupported = 1u; return 1;
    }
    if (form == DW_FORM_strp_sup) {
        if (!range_ok(size, *position, state->offset_size)) return 0;
        *position += state->offset_size; value->unsupported = 1u; return 1;
    }
    if (form == DW_FORM_data16) {
        if (!range_ok(size, *position, 16u)) return 0;
        value->kind = ATTR_BLOCK; value->bytes = data + *position; value->length = 16u;
        *position += 16u; value->unsupported = 1u; return 1;
    }
    if (form == DW_FORM_string) {
        if (*position > size) return 0;
        len = bounded_string_length(data + *position, size - *position);
        if (len == SIZE_MAX) return 0;
        value->kind = ATTR_STRING; value->bytes = data + *position; value->length = len;
        *position += len + 1u; return 1;
    }
    if (form == DW_FORM_strp || form == DW_FORM_line_strp) {
        const uint8_t *table;
        size_t table_size;
        if (size - *position < 4u) return 0;
        number = rd32(data + *position, state->little_endian); *position += 4u;
        if (form == DW_FORM_strp) { table = state->strings; table_size = state->strings_size; }
        else { table = state->line_strings; table_size = state->line_strings_size; }
        if (table == NULL || number >= table_size) return 0;
        len = bounded_string_length(table + (size_t)number, table_size - (size_t)number);
        if (len == SIZE_MAX) return 0;
        value->kind = ATTR_STRING; value->bytes = table + (size_t)number; value->length = len;
        return 1;
    }
    if (form == DW_FORM_data1 || form == DW_FORM_flag ||
        form == DW_FORM_ref1) {
        if (size - *position < 1u) return 0;
        number = data[(*position)++];
    } else if (form == DW_FORM_data2 || form == DW_FORM_ref2) {
        if (size - *position < 2u) return 0;
        number = rd16(data + *position, state->little_endian); *position += 2u;
    } else if (form == DW_FORM_data4 || form == DW_FORM_ref4 || form == DW_FORM_sec_offset) {
        if (size - *position < 4u) return 0;
        number = rd32(data + *position, state->little_endian); *position += 4u;
    } else if (form == DW_FORM_data8 || form == DW_FORM_ref8) {
        if (size - *position < 8u) return 0;
        number = rd64(data + *position, state->little_endian); *position += 8u;
    } else if (form == DW_FORM_udata || form == DW_FORM_ref_udata) {
        if (!read_uleb(data, size, position, &number)) return 0;
    } else if (form == DW_FORM_sdata) {
        int64_t signed_value;
        if (!read_sleb(data, size, position, &signed_value)) return 0;
        number = (uint64_t)signed_value;
    } else if (form == DW_FORM_addr) {
        if (size - *position < state->address_size) return 0;
        number = state->address_size == 8u ? rd64(data + *position, state->little_endian)
                                           : rd32(data + *position, state->little_endian);
        *position += state->address_size;
    } else if (form == DW_FORM_ref_addr) {
        size_t width = state->offset_size;
        if (!range_ok(size, *position, width)) return 0;
        number = rd32(data + *position, state->little_endian); *position += width;
    } else if (form == DW_FORM_flag_present) {
        number = 1u;
    } else if (form == DW_FORM_implicit_const) {
        number = (uint64_t)implicit_value;
    } else if (form == DW_FORM_exprloc || form == DW_FORM_block) {
        if (!read_uleb(data, size, position, &number) || number > SIZE_MAX ||
            !range_ok(size, *position, number)) return 0;
        value->kind = ATTR_BLOCK; value->bytes = data + *position;
        value->length = (size_t)number; *position += (size_t)number; return 1;
    } else if (form == DW_FORM_block1) {
        if (*position >= size) return 0;
        number = data[(*position)++];
        if (!range_ok(size, *position, number)) return 0;
        value->kind = ATTR_BLOCK; value->bytes = data + *position;
        value->length = (size_t)number; *position += (size_t)number; return 1;
    } else if (form == DW_FORM_block2) {
        if (size - *position < 2u) return 0;
        number = rd16(data + *position, state->little_endian); *position += 2u;
        if (!range_ok(size, *position, number)) return 0;
        value->kind = ATTR_BLOCK; value->bytes = data + *position;
        value->length = (size_t)number; *position += (size_t)number; return 1;
    } else if (form == DW_FORM_block4) {
        if (size - *position < 4u) return 0;
        number = rd32(data + *position, state->little_endian); *position += 4u;
        if (!range_ok(size, *position, number)) return 0;
        value->kind = ATTR_BLOCK; value->bytes = data + *position;
        value->length = (size_t)number; *position += (size_t)number; return 1;
    } else if (form == DW_FORM_ref_sig8) {
        if (size - *position < 8u) return 0;
        *position += 8u; value->unsupported = 1u; return 1;
    } else {
        /* Indexed/string-table forms and DWARF5-only forms are not resolved. */
        value->unsupported = 1u;
        return 0;
    }
    value->kind = ATTR_NUMBER; value->number = number;
    return 1;
}

static int prime_unit_bases(dwarf_parse_state_t *state,
                            const dwarf_abbrev_t *abbrevs, size_t abbrev_count,
                            size_t unit_start, size_t unit_end)
{
    size_t pos = unit_start;
    uint64_t code;
    const dwarf_abbrev_t *root;
    size_t i;
    if (!read_uleb(state->info, unit_end, &pos, &code) || code == 0u) return 0;
    root = find_abbrev(abbrevs, abbrev_count, code);
    if (root == NULL || (root->tag != DW_TAG_compile_unit && root->tag != DW_TAG_partial_unit)) return 0;
    state->priming_bases = 1u;
    for (i = 0u; i < root->attr_count; ++i) {
        const dwarf_abbrev_attr_t *attribute = &root->attrs[i];
        dwarf_value_t value;
        if (!read_form(state, state->info, unit_end, &pos, attribute->form,
                       attribute->implicit_value, 0u, &value)) {
            state->priming_bases = 0u;
            return 0;
        }
        if (value.kind == ATTR_NUMBER && attribute->name == DW_AT_str_offsets_base) {
            state->str_offsets_base = value.number;
            state->have_str_offsets_base = 1u;
        } else if (value.kind == ATTR_NUMBER && attribute->name == DW_AT_addr_base) {
            state->addr_base = value.number;
            state->have_addr_base = 1u;
        }
    }
    state->priming_bases = 0u;
    if (state->have_str_offsets_base != 0u &&
        !validate_dwarf5_contribution(state->str_offsets, state->str_offsets_size,
                                      state->str_offsets_base, state->little_endian, 0u)) return 0;
    if (state->have_addr_base != 0u &&
        !validate_dwarf5_contribution(state->addresses, state->addresses_size,
                                      state->addr_base, state->little_endian,
                                      state->address_size)) return 0;
    return 1;
}

static int copy_value_string(char *out, size_t capacity, const dwarf_value_t *value)
{
    if (value->kind != ATTR_STRING) return 0;
    if (value->length == 0u) { out[0] = '\0'; return 1; }
    return copy_text(out, capacity, value->bytes, value->length);
}

static int kind_from_tag(uint64_t tag, uint8_t *kind)
{
    switch (tag) {
    case DW_TAG_base_type: *kind = DRN_FWRA_DWARF_TYPE_BASE; return 1;
    case DW_TAG_structure_type: case DW_TAG_class_type: *kind = DRN_FWRA_DWARF_TYPE_STRUCT; return 1;
    case DW_TAG_union_type: *kind = DRN_FWRA_DWARF_TYPE_UNION; return 1;
    case DW_TAG_enumeration_type: *kind = DRN_FWRA_DWARF_TYPE_ENUM; return 1;
    case DW_TAG_typedef: *kind = DRN_FWRA_DWARF_TYPE_TYPEDEF; return 1;
    case DW_TAG_pointer_type: *kind = DRN_FWRA_DWARF_TYPE_POINTER; return 1;
    case DW_TAG_reference_type: case DW_TAG_rvalue_reference: *kind = DRN_FWRA_DWARF_TYPE_REFERENCE; return 1;
    case DW_TAG_array_type: *kind = DRN_FWRA_DWARF_TYPE_ARRAY; return 1;
    case DW_TAG_const_type: *kind = DRN_FWRA_DWARF_TYPE_CONST; return 1;
    case DW_TAG_volatile_type: *kind = DRN_FWRA_DWARF_TYPE_VOLATILE; return 1;
    case DW_TAG_restrict_type: *kind = DRN_FWRA_DWARF_TYPE_RESTRICT; return 1;
    case DW_TAG_atomic_type: *kind = DRN_FWRA_DWARF_TYPE_ATOMIC; return 1;
    default: return 0;
    }
}

static int add_type(drn_fwra_dwarf_model_t *model, uint8_t kind,
                    uint32_t die_offset, const char *name,
                    uint8_t has_size, uint64_t byte_size,
                    uint8_t encoding, uint32_t type_ref)
{
    drn_fwra_dwarf_type_t *type;
    size_t i;
    if (model->type_count >= DRN_FWRA_DWARF_MAX_TYPES) {
        model->flags |= DRN_FWRA_DWARF_F_LIMIT_REACHED; model->complete = 0u; return -1;
    }
    for (i = 0u; i < model->type_count; ++i)
        if (model->types[i].die_offset == die_offset) return (int)i;
    type = &model->types[model->type_count];
    type->kind = kind; type->die_offset = die_offset; type->type_ref = type_ref;
    type->byte_size = byte_size; type->byte_size_known = has_size; type->encoding = encoding;
    type->array_count = 0u; type->array_count_known = 0u;
    type->member_count = 0u; type->name[0] = '\0'; type->type_label[0] = '\0';
    type->referenced_type_label[0] = '\0';
    if (name != NULL) {
        size_t n = 0u; while (name[n] != '\0') ++n;
        if (n >= sizeof(type->name)) { model->flags |= DRN_FWRA_DWARF_F_LIMIT_REACHED; model->complete = 0u; return -1; }
        for (i = 0u; i <= n; ++i) type->name[i] = name[i];
    }
    return (int)model->type_count++;
}

static size_t text_length(const char *text);

static int add_function(drn_fwra_dwarf_model_t *model, uint32_t die_offset,
                        const char *name, const char *linkage,
                        uint32_t return_ref, uint8_t prototyped)
{
    drn_fwra_dwarf_function_t *function;
    size_t i, n;
    if (model->function_count >= DRN_FWRA_DWARF_MAX_FUNCTIONS) {
        model->flags |= DRN_FWRA_DWARF_F_LIMIT_REACHED; model->complete = 0u; return -1;
    }
    function = &model->functions[model->function_count];
    function->die_offset = die_offset; function->return_type_ref = return_ref;
    function->parameter_count = 0u;
    function->prototyped = prototyped; function->variadic = 0u; function->calling_convention = 0u;
    function->return_type[0] = '\0'; function->name[0] = '\0'; function->linkage_name[0] = '\0';
    n = 0u; while (name[n] != '\0') ++n;
    if (n >= sizeof(function->name)) { model->flags |= DRN_FWRA_DWARF_F_LIMIT_REACHED; model->complete = 0u; return -1; }
    for (i = 0u; i <= n; ++i) function->name[i] = name[i];
    if (linkage != NULL) {
        n = 0u; while (linkage[n] != '\0') ++n;
        if (n >= sizeof(function->linkage_name)) { model->flags |= DRN_FWRA_DWARF_F_LIMIT_REACHED; model->complete = 0u; return -1; }
        for (i = 0u; i <= n; ++i) function->linkage_name[i] = linkage[i];
    }
    if (function->linkage_name[0] == '\0') {
        for (i = 0u; i <= text_length(name); ++i) function->linkage_name[i] = name[i];
    }
    return (int)model->function_count++;
}

static size_t text_length(const char *text)
{
    size_t n = 0u; while (text[n] != '\0') ++n; return n;
}

static const drn_fwra_dwarf_type_t *find_type_offset(
    const drn_fwra_dwarf_model_t *model, uint32_t offset)
{
    size_t i;
    for (i = 0u; i < model->type_count; ++i)
        if (model->types[i].die_offset == offset) return &model->types[i];
    return NULL;
}

static int append_char(char *out, size_t capacity, size_t *length, char c)
{
    if (*length + 1u >= capacity) return 0;
    out[(*length)++] = c; out[*length] = '\0'; return 1;
}

static int append_text(char *out, size_t capacity, size_t *length, const char *text)
{
    size_t i;
    for (i = 0u; text[i] != '\0'; ++i) if (!append_char(out, capacity, length, text[i])) return 0;
    return 1;
}

static int resolve_type_label_inner(const drn_fwra_dwarf_model_t *model,
                                    uint32_t reference, unsigned depth,
                                    uint32_t seen[16], char *out,
                                    size_t capacity, size_t *length)
{
    const drn_fwra_dwarf_type_t *type;
    size_t i;
    if (reference == 0u) return append_text(out, capacity, length, "void");
    if (depth >= 15u) return append_text(out, capacity, length, "<recursive>");
    for (i = 0u; i < depth; ++i) if (seen[i] == reference)
        return append_text(out, capacity, length, "<recursive>");
    seen[depth] = reference;
    type = find_type_offset(model, reference);
    if (type == NULL) return append_text(out, capacity, length, "<unresolved>");
    if (type->kind == DRN_FWRA_DWARF_TYPE_POINTER || type->kind == DRN_FWRA_DWARF_TYPE_REFERENCE) {
        if (!resolve_type_label_inner(model, type->type_ref, depth + 1u, seen, out, capacity, length)) return 0;
        return append_char(out, capacity, length, type->kind == DRN_FWRA_DWARF_TYPE_POINTER ? '*' : '&');
    }
    if (type->kind == DRN_FWRA_DWARF_TYPE_ARRAY) {
        if (!resolve_type_label_inner(model, type->type_ref, depth + 1u, seen, out, capacity, length)) return 0;
        return append_text(out, capacity, length, "[]");
    }
    if (type->kind == DRN_FWRA_DWARF_TYPE_CONST || type->kind == DRN_FWRA_DWARF_TYPE_VOLATILE ||
        type->kind == DRN_FWRA_DWARF_TYPE_RESTRICT || type->kind == DRN_FWRA_DWARF_TYPE_ATOMIC) {
        const char *prefix = type->kind == DRN_FWRA_DWARF_TYPE_CONST ? "const " :
            (type->kind == DRN_FWRA_DWARF_TYPE_VOLATILE ? "volatile " :
             (type->kind == DRN_FWRA_DWARF_TYPE_RESTRICT ? "restrict " : "_Atomic "));
        if (!append_text(out, capacity, length, prefix)) return 0;
        return resolve_type_label_inner(model, type->type_ref, depth + 1u, seen, out, capacity, length);
    }
    if (type->name[0] != '\0') {
        if (type->kind == DRN_FWRA_DWARF_TYPE_STRUCT) return append_text(out, capacity, length, "struct ") && append_text(out, capacity, length, type->name);
        if (type->kind == DRN_FWRA_DWARF_TYPE_UNION) return append_text(out, capacity, length, "union ") && append_text(out, capacity, length, type->name);
        if (type->kind == DRN_FWRA_DWARF_TYPE_ENUM) return append_text(out, capacity, length, "enum ") && append_text(out, capacity, length, type->name);
        return append_text(out, capacity, length, type->name);
    }
    if (type->type_ref != 0u) return resolve_type_label_inner(model, type->type_ref, depth + 1u, seen, out, capacity, length);
    return append_text(out, capacity, length, "<anonymous>");
}

static void resolve_type_label(const drn_fwra_dwarf_model_t *model,
                               uint32_t reference, char *out, size_t capacity)
{
    uint32_t seen[16] = {0u};
    size_t length = 0u;
    out[0] = '\0';
    if (!resolve_type_label_inner(model, reference, 0u, seen, out, capacity, &length)) {
        out[0] = '\0';
    }
}

static int decode_member_location(const dwarf_value_t *value, uint64_t *offset)
{
    uint64_t uleb;
    size_t pos = 1u;
    if (value->kind == ATTR_NUMBER) { *offset = value->number; return 1; }
    if (value->kind != ATTR_BLOCK || value->length == 0u) return 0;
    /* Common constant-expression encodings emitted by GCC/Clang. */
    if (value->bytes[0] == 0x23u && read_uleb(value->bytes, value->length, &pos, &uleb)) {
        *offset = uleb; return 1;
    }
    if (value->bytes[0] == 0x10u && read_uleb(value->bytes, value->length, &pos, &uleb)) {
        *offset = uleb; return 1;
    }
    return 0;
}

static drn_fwra_dwarf_status_t parse_one_unit(dwarf_parse_state_t *state,
                                               size_t unit_start, size_t unit_end,
                                               uint64_t abbrev_offset,
                                               uint8_t address_size)
{
    dwarf_abbrev_t abbrevs[MAX_ABBREVS];
    int64_t unused_implicit[MAX_ABBREVS];
    size_t abbrev_count = 0u, pos = unit_start, die_count = 0u;
    dwarf_context_t stack[MAX_DIE_DEPTH];
    size_t depth = 0u;
    if (!parse_abbrevs(state->abbrev, state->abbrev_size, abbrev_offset,
                       unused_implicit, abbrevs, &abbrev_count)) return DRN_FWRA_DWARF_E_FORMAT;
    state->address_size = address_size;
    state->have_str_offsets_base = 0u;
    state->have_addr_base = 0u;
    state->str_offsets_base = 0u;
    state->addr_base = 0u;
    if (state->dwarf_version >= 5u &&
        !prime_unit_bases(state, abbrevs, abbrev_count, unit_start, unit_end)) {
        state->model->flags |= DRN_FWRA_DWARF_F_UNSUPPORTED_FORM;
        state->model->complete = 0u;
        return DRN_FWRA_DWARF_E_UNSUPPORTED;
    }
    while (pos < unit_end) {
        uint64_t code;
        size_t die_start;
        const dwarf_abbrev_t *abbrev;
        dwarf_context_t current;
        uint32_t die_offset;
        char name[DRN_FWRA_DWARF_MAX_NAME] = {0};
        char linkage[DRN_FWRA_DWARF_MAX_NAME] = {0};
        uint64_t byte_size = 0u, encoding = 0u, member_offset = 0u, bit_size = 0u;
        uint64_t bit_offset = 0u, array_count = 0u, enum_value = 0u;
        uint64_t accessibility = 0u, virtuality = 0u;
        uint64_t array_lower_bound = 0u, array_upper_bound = 0u;
        uint32_t type_ref = 0u;
        uint8_t has_size = 0u, external = 0u, prototyped = 0u;
        uint8_t declaration = 0u, member_offset_known = 0u, bit_size_known = 0u;
        uint8_t accessibility_known = 0u;
        uint8_t bit_offset_known = 0u, array_count_known = 0u, calling_convention = 0u;
        uint8_t array_lower_known = 0u, array_upper_known = 0u;
        uint8_t array_bound_unsupported = 0u;
        size_t ai;
        int type_index = -1, function_index = -1;
        if (++die_count > MAX_DIES_PER_CU) { state->model->flags |= DRN_FWRA_DWARF_F_LIMIT_REACHED; state->model->complete = 0u; return DRN_FWRA_DWARF_E_RESOURCE; }
        die_start = pos;
        if (!read_uleb(state->info, unit_end, &pos, &code)) return DRN_FWRA_DWARF_E_FORMAT;
        if (code == 0u) {
            if (depth == 0u) break;
            --depth;
            continue;
        }
        abbrev = find_abbrev(abbrevs, abbrev_count, code);
        if (abbrev == NULL) return DRN_FWRA_DWARF_E_FORMAT;
        if (die_start > UINT32_MAX) return DRN_FWRA_DWARF_E_RANGE;
        die_offset = (uint32_t)die_start;
        current.type_index = depth != 0u ? stack[depth - 1u].type_index : -1;
        current.function_index = depth != 0u ? stack[depth - 1u].function_index : -1;
        for (ai = 0u; ai < abbrev->attr_count; ++ai) {
            const dwarf_abbrev_attr_t *attribute = &abbrev->attrs[ai];
            dwarf_value_t value;
            if (!read_form(state, state->info, unit_end, &pos, attribute->form,
                           attribute->implicit_value, 0u, &value)) {
                if (value.unsupported != 0u) {
                    state->model->flags |= DRN_FWRA_DWARF_F_UNSUPPORTED_FORM;
                    state->model->complete = 0u;
                    return DRN_FWRA_DWARF_E_UNSUPPORTED;
                }
                return DRN_FWRA_DWARF_E_FORMAT;
            }
            if (value.unsupported != 0u) {
                state->model->flags |= DRN_FWRA_DWARF_F_UNSUPPORTED_FORM;
                state->model->complete = 0u;
            }
            switch (attribute->name) {
            case DW_AT_name:
                if (value.kind == ATTR_STRING &&
                    (kind_from_tag(abbrev->tag, &(uint8_t){0}) ||
                     abbrev->tag == DW_TAG_subprogram || abbrev->tag == DW_TAG_member ||
                     abbrev->tag == DW_TAG_formal_parameter || abbrev->tag == DW_TAG_enumerator) &&
                    !copy_value_string(name, sizeof(name), &value)) return DRN_FWRA_DWARF_E_RESOURCE;
                break;
            case DW_AT_linkage_name: case DW_AT_MIPS_linkage_name:
                if (value.kind == ATTR_STRING && abbrev->tag == DW_TAG_subprogram &&
                    !copy_value_string(linkage, sizeof(linkage), &value)) return DRN_FWRA_DWARF_E_RESOURCE;
                break;
            case DW_AT_byte_size:
                if (value.kind == ATTR_NUMBER) { byte_size = value.number; has_size = 1u; }
                break;
            case DW_AT_encoding:
                if (value.kind == ATTR_NUMBER) encoding = value.number;
                break;
            case DW_AT_type:
                if (value.kind == ATTR_NUMBER) {
                    uint64_t absolute = value.number;
                    if (value.form == DW_FORM_ref1 || value.form == DW_FORM_ref2 ||
                        value.form == DW_FORM_ref4 || value.form == DW_FORM_ref8 ||
                        value.form == DW_FORM_ref_udata) absolute += state->unit_start;
                    if (absolute > UINT32_MAX) return DRN_FWRA_DWARF_E_RANGE;
                    type_ref = (uint32_t)absolute;
                }
                break;
            case DW_AT_external: if (value.kind == ATTR_NUMBER) external = (uint8_t)(value.number != 0u); break;
            case DW_AT_prototyped: if (value.kind == ATTR_NUMBER) prototyped = (uint8_t)(value.number != 0u); break;
            case DW_AT_declaration: if (value.kind == ATTR_NUMBER) declaration = (uint8_t)(value.number != 0u); break;
            case DW_AT_data_member_location:
                member_offset_known = (uint8_t)decode_member_location(&value, &member_offset);
                if (member_offset_known == 0u) {
                    state->model->flags |= DRN_FWRA_DWARF_F_UNSUPPORTED_MEMBER_LOCATION;
                    state->model->complete = 0u;
                }
                break;
            case DW_AT_bit_size: if (value.kind == ATTR_NUMBER) { bit_size = value.number; bit_size_known = 1u; } break;
            case DW_AT_bit_offset: if (value.kind == ATTR_NUMBER) { bit_offset = value.number; bit_offset_known = 1u; } break;
            case DW_AT_data_bit_offset:
                if (value.kind == ATTR_NUMBER) { bit_offset = value.number; bit_offset_known = 1u; member_offset = value.number / 8u; member_offset_known = 1u; }
                break;
            case DW_AT_lower_bound:
                if (value.kind == ATTR_NUMBER) {
                    if (value.form == DW_FORM_sdata && (int64_t)value.number < 0) array_bound_unsupported = 1u;
                    else { array_lower_bound = value.number; array_lower_known = 1u; }
                }
                break;
            case DW_AT_upper_bound:
                if (value.kind == ATTR_NUMBER) {
                    if (value.form == DW_FORM_sdata && (int64_t)value.number < 0) array_bound_unsupported = 1u;
                    else { array_upper_bound = value.number; array_upper_known = 1u; }
                }
                break;
            case DW_AT_count:
                if (value.kind == ATTR_NUMBER) { array_count = value.number; array_count_known = 1u; }
                break;
            case DW_AT_const_value:
                if (value.kind == ATTR_NUMBER) enum_value = value.number;
                break;
            case DW_AT_calling_convention:
                if (value.kind == ATTR_NUMBER && value.number <= UINT8_MAX) calling_convention = (uint8_t)value.number;
                break;
            case DW_AT_accessibility:
                if (value.kind == ATTR_NUMBER && value.number <= UINT8_MAX) {
                    accessibility = value.number;
                    accessibility_known = 1u;
                }
                break;
            case DW_AT_virtuality:
                if (value.kind == ATTR_NUMBER) virtuality = value.number;
                break;
            case DW_AT_sibling: case DW_AT_specification: case DW_AT_abstract_origin:
                if (attribute->name == DW_AT_specification || attribute->name == DW_AT_abstract_origin) {
                    state->model->flags |= DRN_FWRA_DWARF_F_INDIRECT_DECLARATION;
                    state->model->complete = 0u;
                }
                break;
            default: break;
            }
        }
        if (array_bound_unsupported != 0u) {
            state->model->complete = 0u;
            state->model->flags |= DRN_FWRA_DWARF_F_UNRESOLVED_TYPE;
        } else if (array_upper_known != 0u) {
            if (array_lower_known != 0u && array_upper_bound >= array_lower_bound &&
                array_upper_bound - array_lower_bound != UINT64_MAX) {
                array_count = array_upper_bound - array_lower_bound + 1u;
                array_count_known = 1u;
            } else if (array_lower_known == 0u && array_upper_bound != UINT64_MAX) {
                array_count = array_upper_bound + 1u;
                array_count_known = 1u;
            } else {
                state->model->complete = 0u;
                state->model->flags |= DRN_FWRA_DWARF_F_UNRESOLVED_TYPE;
            }
        }
        if ((abbrev->tag == DW_TAG_inheritance &&
             (virtuality != 0u || type_ref == 0u || member_offset_known == 0u)) ||
            abbrev->tag == DW_TAG_ptr_to_member_type ||
            abbrev->tag == DW_TAG_template_type_param ||
            abbrev->tag == DW_TAG_template_value_param) {
            state->model->flags |= DRN_FWRA_DWARF_F_UNSUPPORTED_TYPE_CONSTRUCT;
            state->model->complete = 0u;
        }
        {
            uint8_t kind;
            if (!declaration && kind_from_tag(abbrev->tag, &kind)) {
                type_index = add_type(state->model, kind, die_offset, name,
                    has_size, byte_size, (uint8_t)encoding, type_ref);
                if (type_index < 0) return DRN_FWRA_DWARF_E_RESOURCE;
                state->model->types[(size_t)type_index].array_count = array_count;
                state->model->types[(size_t)type_index].array_count_known = array_count_known;
                state->model->types[(size_t)type_index].is_class =
                    (uint8_t)(abbrev->tag == DW_TAG_class_type);
                current.type_index = type_index;
            } else if (abbrev->tag == DW_TAG_subprogram && external != 0u && name[0] != '\0' && declaration == 0u) {
                function_index = add_function(state->model, die_offset, name,
                    linkage[0] != '\0' ? linkage : NULL, type_ref, prototyped);
                if (function_index < 0) return DRN_FWRA_DWARF_E_RESOURCE;
                state->model->functions[(size_t)function_index].calling_convention = calling_convention;
                current.function_index = function_index;
            } else if ((abbrev->tag == DW_TAG_member ||
                        (abbrev->tag == DW_TAG_inheritance && virtuality == 0u &&
                         type_ref != 0u && member_offset_known != 0u)) && current.type_index >= 0) {
                drn_fwra_dwarf_type_t *parent = &state->model->types[(size_t)current.type_index];
                if (parent->member_count >= DRN_FWRA_DWARF_MAX_MEMBERS) {
                    state->model->flags |= DRN_FWRA_DWARF_F_LIMIT_REACHED; state->model->complete = 0u;
                } else {
                    drn_fwra_dwarf_member_t *member = &parent->members[parent->member_count++];
                    size_t n = 0u;
                    member->type_label[0] = '\0'; member->type_ref = 0u;
                    member->byte_offset = 0u; member->bit_size = 0u; member->bit_offset = 0u;
                    member->offset_known = 0u; member->bit_size_known = 0u; member->bit_offset_known = 0u;
                    member->is_base_class = (uint8_t)(abbrev->tag == DW_TAG_inheritance);
                    member->accessibility = (uint8_t)accessibility;
                    member->accessibility_known = accessibility_known;
                    member->virtuality = (uint8_t)virtuality;
                    while (name[n] != '\0' && n + 1u < sizeof(member->name)) { member->name[n] = name[n]; ++n; }
                    member->name[n] = '\0'; member->type_ref = type_ref;
                    member->byte_offset = member_offset; member->offset_known = member_offset_known;
                    member->bit_size = bit_size; member->bit_size_known = bit_size_known;
                    member->bit_offset = bit_offset; member->bit_offset_known = bit_offset_known;
                    if (member_offset_known == 0u) {
                        if (parent->kind == DRN_FWRA_DWARF_TYPE_UNION) {
                            member->byte_offset = 0u;
                            member->offset_known = 1u;
                        } else {
                            state->model->flags |= DRN_FWRA_DWARF_F_UNSUPPORTED_MEMBER_LOCATION;
                            state->model->complete = 0u;
                        }
                    }
                }
            } else if (abbrev->tag == DW_TAG_subrange_type && current.type_index >= 0) {
                drn_fwra_dwarf_type_t *parent = &state->model->types[(size_t)current.type_index];
                if (parent->kind == DRN_FWRA_DWARF_TYPE_ARRAY && array_count_known != 0u) {
                    /* Multidimensional arrays are not fully modeled; retain the
                     * first dimension and mark additional dimensions incomplete. */
                    if (parent->array_count_known == 0u) {
                        parent->array_count = array_count;
                        parent->array_count_known = 1u;
                    } else {
                        state->model->flags |= DRN_FWRA_DWARF_F_UNRESOLVED_TYPE;
                        state->model->complete = 0u;
                    }
                }
            } else if (abbrev->tag == DW_TAG_enumerator && current.type_index >= 0) {
                drn_fwra_dwarf_type_t *parent = &state->model->types[(size_t)current.type_index];
                if (parent->kind == DRN_FWRA_DWARF_TYPE_ENUM && parent->member_count < DRN_FWRA_DWARF_MAX_MEMBERS) {
                    drn_fwra_dwarf_member_t *enumerator = &parent->members[parent->member_count++];
                    size_t n = 0u;
                    enumerator->type_ref = 0u; enumerator->bit_size = 0u;
                    enumerator->bit_offset = 0u; enumerator->bit_size_known = 0u;
                    enumerator->bit_offset_known = 0u;
                    enumerator->is_base_class = 0u; enumerator->accessibility = 0u;
                    enumerator->accessibility_known = 0u; enumerator->virtuality = 0u;
                    while (name[n] != '\0' && n + 1u < sizeof(enumerator->name)) { enumerator->name[n] = name[n]; ++n; }
                    enumerator->name[n] = '\0';
                    enumerator->type_label[0] = '\0';
                    enumerator->offset_known = 1u;
                    enumerator->byte_offset = enum_value;
                }
            } else if (abbrev->tag == DW_TAG_formal_parameter && current.function_index >= 0) {
                drn_fwra_dwarf_function_t *parent = &state->model->functions[(size_t)current.function_index];
                if (parent->parameter_count >= DRN_FWRA_DWARF_MAX_PARAMS) {
                    state->model->flags |= DRN_FWRA_DWARF_F_LIMIT_REACHED; state->model->complete = 0u;
                } else {
                    drn_fwra_dwarf_parameter_t *parameter = &parent->parameters[parent->parameter_count++];
                    size_t n = 0u;
                    while (name[n] != '\0' && n + 1u < sizeof(parameter->name)) { parameter->name[n] = name[n]; ++n; }
                    parameter->name[n] = '\0'; parameter->type_ref = type_ref;
                }
            } else if (abbrev->tag == DW_TAG_unspecified_params && current.function_index >= 0) {
                state->model->functions[(size_t)current.function_index].variadic = 1u;
            }
        }
        if (abbrev->children != 0u) {
            if (depth >= MAX_DIE_DEPTH) {
                state->model->flags |= DRN_FWRA_DWARF_F_LIMIT_REACHED; state->model->complete = 0u;
                return DRN_FWRA_DWARF_E_RESOURCE;
            }
            stack[depth++] = current;
        }
    }
    if (depth != 0u) return DRN_FWRA_DWARF_E_FORMAT;
    return DRN_FWRA_DWARF_OK;
}

static int type_equal(const drn_fwra_dwarf_type_t *a, const drn_fwra_dwarf_type_t *b);
static int function_equal(const drn_fwra_dwarf_function_t *a,
                          const drn_fwra_dwarf_function_t *b);

static void finalize_model(drn_fwra_dwarf_model_t *model)
{
    size_t i, j;
    for (i = 0u; i < model->type_count; ++i) {
        drn_fwra_dwarf_type_t *type = &model->types[i];
        size_t n;
        if (type->kind == DRN_FWRA_DWARF_TYPE_ARRAY) {
            uint32_t seen[16] = {0u};
            size_t length = 0u;
            char digits[21];
            size_t digit_count = 0u;
            uint64_t count = type->array_count;
            resolve_type_label_inner(model, type->type_ref, 0u, seen, type->type_label,
                                     sizeof(type->type_label), &length);
            if (type->array_count_known != 0u) {
                do { digits[digit_count++] = (char)('0' + (char)(count % 10u)); count /= 10u; } while (count != 0u && digit_count < sizeof(digits));
            }
            if (length + (type->array_count_known != 0u ? digit_count : 1u) + 2u < sizeof(type->type_label)) {
                size_t d;
                type->type_label[length++] = '[';
                if (type->array_count_known != 0u) {
                    for (d = 0u; d < digit_count; ++d) type->type_label[length++] = digits[digit_count - d - 1u];
                } else type->type_label[length++] = '?';
                type->type_label[length++] = ']'; type->type_label[length] = '\0';
            }
        } else {
            resolve_type_label(model, type->die_offset, type->type_label, sizeof(type->type_label));
        }
        if (type->type_ref != 0u) {
            resolve_type_label(model, type->type_ref, type->referenced_type_label,
                               sizeof(type->referenced_type_label));
            if (text_equal(type->referenced_type_label, "<unresolved>") ||
                text_equal(type->referenced_type_label, "<anonymous>")) {
                model->flags |= DRN_FWRA_DWARF_F_UNRESOLVED_TYPE;
                model->complete = 0u;
            }
        }
        for (j = 0u; j < type->member_count; ++j) {
            drn_fwra_dwarf_member_t *member = &type->members[j];
            resolve_type_label(model, member->type_ref, member->type_label, sizeof(member->type_label));
            if (member->type_ref != 0u && (member->type_label[0] == '\0' ||
                text_equal(member->type_label, "<unresolved>") ||
                text_equal(member->type_label, "<anonymous>"))) {
                model->flags |= DRN_FWRA_DWARF_F_UNRESOLVED_TYPE; model->complete = 0u;
            }
        }
        (void)n;
    }
    for (i = 0u; i < model->function_count; ++i) {
        drn_fwra_dwarf_function_t *function = &model->functions[i];
        resolve_type_label(model, function->return_type_ref, function->return_type, sizeof(function->return_type));
        for (j = 0u; j < function->parameter_count; ++j) {
            drn_fwra_dwarf_parameter_t *parameter = &function->parameters[j];
            resolve_type_label(model, parameter->type_ref, parameter->type_label, sizeof(parameter->type_label));
            if (parameter->type_ref != 0u && (parameter->type_label[0] == '\0' ||
                text_equal(parameter->type_label, "<unresolved>") ||
                text_equal(parameter->type_label, "<anonymous>"))) {
                model->flags |= DRN_FWRA_DWARF_F_UNRESOLVED_TYPE; model->complete = 0u;
            }
        }
    }
    for (i = 0u; i < model->type_count; ++i) {
        if ((model->types[i].kind == DRN_FWRA_DWARF_TYPE_STRUCT ||
             model->types[i].kind == DRN_FWRA_DWARF_TYPE_UNION ||
             model->types[i].kind == DRN_FWRA_DWARF_TYPE_ENUM) &&
            model->types[i].name[0] == '\0') {
            model->flags |= DRN_FWRA_DWARF_F_UNRESOLVED_TYPE;
            model->complete = 0u;
        }
    }
    if (model->type_count == 0u) model->flags |= DRN_FWRA_DWARF_F_NO_NAMED_TYPES;
    if (model->function_count == 0u) model->flags |= DRN_FWRA_DWARF_F_NO_EXTERNAL_FUNCTIONS;
    /* Duplicate named public entries make name-based comparison ambiguous. */
    for (i = 0u; i < model->type_count; ++i) {
        if (model->types[i].name[0] == '\0') continue;
        for (j = i + 1u; j < model->type_count; ++j) {
            if (model->types[i].kind == model->types[j].kind &&
                text_equal(model->types[i].name, model->types[j].name) &&
                !type_equal(&model->types[i], &model->types[j])) {
                model->flags |= DRN_FWRA_DWARF_F_DUPLICATE_PUBLIC_NAME;
                model->complete = 0u;
            }
        }
    }
    for (i = 0u; i < model->function_count; ++i) {
        for (j = i + 1u; j < model->function_count; ++j) {
            if (text_equal(model->functions[i].linkage_name, model->functions[j].linkage_name) &&
                !function_equal(&model->functions[i], &model->functions[j])) {
                model->flags |= DRN_FWRA_DWARF_F_DUPLICATE_PUBLIC_NAME;
                model->complete = 0u;
            }
        }
    }
}

static drn_fwra_dwarf_status_t inspect_into_model(const uint8_t *elf, size_t elf_size,
                                                   drn_fwra_dwarf_model_t *model)
{
    dwarf_sections_t sections = {0};
    dwarf_parse_state_t state = {0};
    size_t unit_pos = 0u;
    drn_fwra_dwarf_status_t result = DRN_FWRA_DWARF_OK;
    model->complete = 0u; model->flags = 0u; model->type_count = 0u;
    model->function_count = 0u; model->dwarf_version = 0u;
    if (!extract_sections(elf, elf_size, &sections)) return DRN_FWRA_DWARF_E_ELF;
    if (sections.elf_type == 1u) { /* ET_REL: debug relocations have not been applied. */
        model->flags |= DRN_FWRA_DWARF_F_RELOCATIONS_UNRESOLVED;
        return DRN_FWRA_DWARF_E_UNSUPPORTED;
    }
    if (sections.elf_type != 2u && sections.elf_type != 3u) { /* ET_EXEC / ET_DYN only. */
        model->flags |= DRN_FWRA_DWARF_F_UNSUPPORTED_UNIT;
        return DRN_FWRA_DWARF_E_UNSUPPORTED;
    }
    if (sections.have_debug_relocations != 0u) {
        model->flags |= DRN_FWRA_DWARF_F_RELOCATIONS_UNRESOLVED;
        return DRN_FWRA_DWARF_E_UNSUPPORTED;
    }
    if (sections.have_types != 0u) {
        model->flags |= DRN_FWRA_DWARF_F_TYPE_UNITS_UNSUPPORTED;
        return DRN_FWRA_DWARF_E_UNSUPPORTED;
    }
    if (sections.have_split_dwarf != 0u) {
        model->flags |= DRN_FWRA_DWARF_F_SPLIT_DWARF_UNSUPPORTED;
        return DRN_FWRA_DWARF_E_UNSUPPORTED;
    }
    if ((sections.info.flags & SHF_COMPRESSED) != 0u) {
        model->flags |= DRN_FWRA_DWARF_F_COMPRESSED_SECTIONS;
        return DRN_FWRA_DWARF_E_UNSUPPORTED;
    }
    if (!sections.have_info || !sections.have_abbrev || sections.info.size > SIZE_MAX ||
        sections.abbrev.size > SIZE_MAX) {
        model->flags |= DRN_FWRA_DWARF_F_NO_DEBUG_INFO;
        return DRN_FWRA_DWARF_E_NO_DEBUG;
    }
    state.elf = elf; state.elf_size = elf_size;
    state.info = elf + (size_t)sections.info.offset; state.info_size = (size_t)sections.info.size;
    state.abbrev = elf + (size_t)sections.abbrev.offset; state.abbrev_size = (size_t)sections.abbrev.size;
    if (sections.have_strings && sections.strings.size <= SIZE_MAX) {
        state.strings = elf + (size_t)sections.strings.offset; state.strings_size = (size_t)sections.strings.size;
    }
    if (sections.have_line_strings && sections.line_strings.size <= SIZE_MAX) {
        state.line_strings = elf + (size_t)sections.line_strings.offset;
        state.line_strings_size = (size_t)sections.line_strings.size;
    }
    if (sections.have_str_offsets && sections.str_offsets.size <= SIZE_MAX) {
        state.str_offsets = elf + (size_t)sections.str_offsets.offset;
        state.str_offsets_size = (size_t)sections.str_offsets.size;
    }
    if (sections.have_addresses && sections.addresses.size <= SIZE_MAX) {
        state.addresses = elf + (size_t)sections.addresses.offset;
        state.addresses_size = (size_t)sections.addresses.size;
    }
    state.little_endian = sections.little_endian; state.model = model;
    state.offset_size = 4u;
    model->complete = 1u;
    while (unit_pos < state.info_size) {
        uint32_t unit_length;
        uint16_t version;
        uint32_t abbrev_offset;
        uint8_t address_size;
        size_t unit_start, unit_end;
        if (state.info_size - unit_pos < 4u) return DRN_FWRA_DWARF_E_FORMAT;
        unit_length = rd32(state.info + unit_pos, state.little_endian);
        if (unit_length == 0u) { unit_pos += 4u; continue; }
        if (unit_length == 0xffffffffu) {
            model->flags |= DRN_FWRA_DWARF_F_UNSUPPORTED_UNIT; model->complete = 0u;
            return DRN_FWRA_DWARF_E_UNSUPPORTED;
        }
        if (!range_ok(state.info_size, unit_pos + 4u, unit_length)) return DRN_FWRA_DWARF_E_RANGE;
        unit_end = unit_pos + 4u + (size_t)unit_length;
        if (unit_length < 7u) return DRN_FWRA_DWARF_E_FORMAT;
        version = rd16(state.info + unit_pos + 4u, state.little_endian);
        model->dwarf_version = (uint8_t)version;
        if (version == 4u) {
            abbrev_offset = rd32(state.info + unit_pos + 6u, state.little_endian);
            address_size = state.info[unit_pos + 10u];
            unit_start = unit_pos + 11u;
        } else if (version == 5u) {
            uint8_t unit_type;
            if (unit_length < 8u) return DRN_FWRA_DWARF_E_FORMAT;
            unit_type = state.info[unit_pos + 6u];
            address_size = state.info[unit_pos + 7u];
            abbrev_offset = rd32(state.info + unit_pos + 8u, state.little_endian);
            /* This implementation supports compile and partial units only.
             * Type/skeleton/split units carry additional signatures or DWO state. */
            if (unit_type != 1u && unit_type != 3u) {
                model->flags |= DRN_FWRA_DWARF_F_UNSUPPORTED_UNIT;
                model->complete = 0u;
                return DRN_FWRA_DWARF_E_UNSUPPORTED;
            }
            unit_start = unit_pos + 12u;
        } else {
            model->flags |= DRN_FWRA_DWARF_F_UNSUPPORTED_UNIT; model->complete = 0u;
            return DRN_FWRA_DWARF_E_UNSUPPORTED;
        }
        if (address_size != 1u && address_size != 2u &&
            address_size != 4u && address_size != 8u) return DRN_FWRA_DWARF_E_FORMAT;
        state.unit_start = (uint32_t)unit_pos;
        state.dwarf_version = (uint8_t)version;
        result = parse_one_unit(&state, unit_start, unit_end, abbrev_offset, address_size);
        if (result != DRN_FWRA_DWARF_OK) return result;
        unit_pos = unit_end;
    }
    finalize_model(model);
    return DRN_FWRA_DWARF_OK;
}

static int type_equal(const drn_fwra_dwarf_type_t *a, const drn_fwra_dwarf_type_t *b)
{
    size_t i;
    if (a->byte_size_known != b->byte_size_known ||
        (a->byte_size_known != 0u && a->byte_size != b->byte_size) ||
        a->encoding != b->encoding || a->is_class != b->is_class ||
        a->member_count != b->member_count ||
        a->array_count_known != b->array_count_known ||
        (a->array_count_known != 0u && a->array_count != b->array_count) ||
        !text_equal(a->referenced_type_label, b->referenced_type_label)) return 0;
    for (i = 0u; i < a->member_count; ++i) {
        const drn_fwra_dwarf_member_t *x = &a->members[i], *y = &b->members[i];
        if (!text_equal(x->name, y->name) || !text_equal(x->type_label, y->type_label) ||
            x->offset_known != y->offset_known ||
            (x->offset_known != 0u && x->byte_offset != y->byte_offset) ||
            x->bit_offset_known != y->bit_offset_known ||
            (x->bit_offset_known != 0u && x->bit_offset != y->bit_offset) ||
            x->bit_size_known != y->bit_size_known ||
            (x->bit_size_known != 0u && x->bit_size != y->bit_size) ||
            x->is_base_class != y->is_base_class ||
            x->accessibility != y->accessibility ||
            x->accessibility_known != y->accessibility_known ||
            x->virtuality != y->virtuality) return 0;
    }
    return 1;
}

static int function_equal(const drn_fwra_dwarf_function_t *a,
                          const drn_fwra_dwarf_function_t *b)
{
    size_t i;
    if (!text_equal(a->return_type, b->return_type) ||
        a->parameter_count != b->parameter_count ||
        a->prototyped != b->prototyped || a->variadic != b->variadic ||
        a->calling_convention != b->calling_convention) return 0;
    for (i = 0u; i < a->parameter_count; ++i)
        if (!text_equal(a->parameters[i].type_label, b->parameters[i].type_label)) return 0;
    return 1;
}

static const drn_fwra_dwarf_type_t *find_named_type(const drn_fwra_dwarf_model_t *model,
                                                     const drn_fwra_dwarf_type_t *key)
{
    size_t i;
    for (i = 0u; i < model->type_count; ++i)
        if (model->types[i].kind == key->kind && text_equal(model->types[i].name, key->name))
            return &model->types[i];
    return NULL;
}

static const drn_fwra_dwarf_function_t *find_named_function(
    const drn_fwra_dwarf_model_t *model, const drn_fwra_dwarf_function_t *key)
{
    size_t i;
    for (i = 0u; i < model->function_count; ++i)
        if (text_equal(model->functions[i].linkage_name, key->linkage_name))
            return &model->functions[i];
    return NULL;
}

drn_fwra_dwarf_status_t drn_fwra_dwarf_inspect_elf(
    const uint8_t *elf, size_t elf_size,
    drn_fwra_dwarf_model_t *model)
{
    if (elf == NULL || model == NULL) return DRN_FWRA_DWARF_E_ARGUMENT;
    return inspect_into_model(elf, elf_size, model);
}

drn_fwra_dwarf_status_t drn_fwra_dwarf_compare_elf(
    const uint8_t *previous_elf, size_t previous_size,
    const uint8_t *candidate_elf, size_t candidate_size,
    drn_fwra_dwarf_workspace_t *workspace,
    drn_fwra_dwarf_report_t *report)
{
    drn_fwra_dwarf_status_t previous_status, candidate_status;
    const drn_fwra_dwarf_model_t *a, *b;
    size_t i;
    if (previous_elf == NULL || candidate_elf == NULL || workspace == NULL || report == NULL)
        return DRN_FWRA_DWARF_E_ARGUMENT;
    previous_status = inspect_into_model(previous_elf, previous_size, &workspace->previous);
    candidate_status = inspect_into_model(candidate_elf, candidate_size, &workspace->candidate);
    a = &workspace->previous; b = &workspace->candidate;
    report->previous_type_count = a->type_count; report->candidate_type_count = b->type_count;
    report->previous_function_count = a->function_count; report->candidate_function_count = b->function_count;
    report->added_types = 0u; report->removed_types = 0u; report->changed_types = 0u;
    report->added_functions = 0u; report->removed_functions = 0u; report->changed_functions = 0u;
    report->previous_flags = a->flags; report->candidate_flags = b->flags;
    report->previous_complete = (uint8_t)(previous_status == DRN_FWRA_DWARF_OK && a->complete != 0u);
    report->candidate_complete = (uint8_t)(candidate_status == DRN_FWRA_DWARF_OK && b->complete != 0u);
    report->comparison_complete = (uint8_t)(report->previous_complete != 0u && report->candidate_complete != 0u);
    report->named_type_surface_equal = 1u; report->external_function_surface_equal = 1u;
    for (i = 0u; i < a->type_count; ++i) {
        const drn_fwra_dwarf_type_t *match;
        if (a->types[i].name[0] == '\0') continue;
        match = find_named_type(b, &a->types[i]);
        if (match == NULL) { ++report->removed_types; report->named_type_surface_equal = 0u; }
        else if (!type_equal(&a->types[i], match)) { ++report->changed_types; report->named_type_surface_equal = 0u; }
    }
    for (i = 0u; i < b->type_count; ++i) {
        if (b->types[i].name[0] != '\0' && find_named_type(a, &b->types[i]) == NULL) {
            ++report->added_types; report->named_type_surface_equal = 0u;
        }
    }
    for (i = 0u; i < a->function_count; ++i) {
        const drn_fwra_dwarf_function_t *match = find_named_function(b, &a->functions[i]);
        if (match == NULL) { ++report->removed_functions; report->external_function_surface_equal = 0u; }
        else if (!function_equal(&a->functions[i], match)) { ++report->changed_functions; report->external_function_surface_equal = 0u; }
    }
    for (i = 0u; i < b->function_count; ++i) {
        if (find_named_function(a, &b->functions[i]) == NULL) {
            ++report->added_functions; report->external_function_surface_equal = 0u;
        }
    }
    if (report->comparison_complete == 0u) {
        report->named_type_surface_equal = 0u;
        report->external_function_surface_equal = 0u;
    }
    if (previous_status != DRN_FWRA_DWARF_OK) return previous_status;
    if (candidate_status != DRN_FWRA_DWARF_OK) return candidate_status;
    return DRN_FWRA_DWARF_OK;
}
