#include "drn_fwra_elf_abi.h"

#define ELF_SHT_DYNAMIC       6u
#define ELF_SHT_NOTE          7u
#define ELF_SHT_DYNSYM       11u
#define ELF_SHT_GNU_VERDEF   0x6ffffffdu
#define ELF_SHT_GNU_VERNEED  0x6ffffffeu
#define ELF_SHT_GNU_VERSYM   0x6fffffffu
#define ELF_SHN_UNDEF         0u
#define ELF_STB_GLOBAL        1u
#define ELF_STB_WEAK          2u
#define ELF_STB_GNU_UNIQUE   10u
#define ELF_STT_NOTYPE        0u
#define ELF_STT_OBJECT        1u
#define ELF_STT_FUNC          2u
#define ELF_STT_TLS           6u
#define ELF_STT_GNU_IFUNC    10u
#define ELF_VER_NDX_GLOBAL    1u
#define ELF_VER_NDX_MASK  0x7fffu
#define ELF_VER_HIDDEN     0x8000u
#define ELF_NT_GNU_BUILD_ID    3u

typedef struct elf_section {
    uint32_t type;
    uint32_t link;
    uint64_t offset;
    uint64_t size;
    uint64_t entsize;
} elf_section_t;

typedef struct elf_info {
    uint8_t cls, endian, type;
    uint16_t machine;
    uint32_t abi_flags;
    size_t count;
    size_t versioned_count;
    size_t import_count;
    uint32_t flags;
    uint8_t build_id[DRN_FWRA_ELF_ABI_MAX_BUILD_ID];
    uint8_t build_id_size;
} elf_info_t;

static int range_ok(size_t size, uint64_t off, uint64_t len)
{
    return off <= (uint64_t)size && len <= (uint64_t)size - off;
}

static uint16_t rd16(const uint8_t *p, int le)
{
    return le ? (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8))
              : (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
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
    uint64_t v = 0u;
    size_t i;
    if (le) {
        for (i = 0u; i < 8u; ++i) v |= (uint64_t)p[i] << (8u * (unsigned)i);
    } else {
        for (i = 0u; i < 8u; ++i) v = (v << 8) | (uint64_t)p[i];
    }
    return v;
}

static size_t align4(size_t n)
{
    return (n + 3u) & ~(size_t)3u;
}

static int text_compare(const char *a, const char *b)
{
    size_t i = 0u;
    while (a[i] != '\0' && b[i] != '\0' && a[i] == b[i]) ++i;
    if (a[i] == b[i]) return 0;
    return (unsigned char)a[i] < (unsigned char)b[i] ? -1 : 1;
}

static size_t text_length(const char *s)
{
    size_t n = 0u;
    while (s[n] != '\0') ++n;
    return n;
}

static size_t bounded_length(const uint8_t *p, size_t available)
{
    size_t n;
    for (n = 0u; n < available; ++n) if (p[n] == 0u) return n;
    return SIZE_MAX;
}

static int symbol_identity_equal(const drn_fwra_elf_symbol_t *a,
                                 const drn_fwra_elf_symbol_t *b)
{
    return text_compare(a->name, b->name) == 0 &&
           text_compare(a->version_name, b->version_name) == 0 &&
           a->version_hidden == b->version_hidden;
}

static int symbol_attributes_equal(const drn_fwra_elf_symbol_t *a,
                                   const drn_fwra_elf_symbol_t *b)
{
    return a->type == b->type && a->binding == b->binding &&
           a->visibility == b->visibility && a->object_size == b->object_size;
}

static int symbol_compare(const drn_fwra_elf_symbol_t *a,
                          const drn_fwra_elf_symbol_t *b)
{
    int c;
    c = text_compare(a->name, b->name);
    if (c != 0) return c;
    c = text_compare(a->version_name, b->version_name);
    if (c != 0) return c;
    if (a->version_hidden != b->version_hidden)
        return a->version_hidden < b->version_hidden ? -1 : 1;
    if (a->type != b->type) return a->type < b->type ? -1 : 1;
    if (a->binding != b->binding) return a->binding < b->binding ? -1 : 1;
    if (a->visibility != b->visibility) return a->visibility < b->visibility ? -1 : 1;
    if (a->object_size != b->object_size) return a->object_size < b->object_size ? -1 : 1;
    return 0;
}

static void sort_symbols(drn_fwra_elf_symbol_t *a, size_t n)
{
    size_t i, j;
    drn_fwra_elf_symbol_t tmp;
    for (i = 1u; i < n; ++i) {
        tmp = a[i];
        j = i;
        while (j > 0u && symbol_compare(&tmp, &a[j - 1u]) < 0) {
            a[j] = a[j - 1u];
            --j;
        }
        a[j] = tmp;
    }
}

static int get_section(const uint8_t *b, int le, uint8_t cls,
                       uint64_t shoff, uint16_t shentsize, uint32_t index,
                       elf_section_t *out)
{
    const uint8_t *sh = b + (size_t)shoff + (size_t)index * shentsize;
    if (cls == 2u) {
        out->type = rd32(sh + 4u, le);
        out->offset = rd64(sh + 24u, le);
        out->size = rd64(sh + 32u, le);
        out->link = rd32(sh + 40u, le);
        out->entsize = rd64(sh + 56u, le);
    } else {
        out->type = rd32(sh + 4u, le);
        out->offset = rd32(sh + 16u, le);
        out->size = rd32(sh + 20u, le);
        out->link = rd32(sh + 24u, le);
        out->entsize = rd32(sh + 36u, le);
    }
    return 1;
}

static uint32_t elf_name_hash(const char *name)
{
    uint32_t h = 0u;
    while (*name != '\0') {
        uint32_t g;
        h = (h << 4) + (uint8_t)*name++;
        g = h & 0xf0000000u;
        if (g != 0u) h ^= g >> 24;
        h &= ~g;
    }
    return h;
}

static int copy_string(char *dst, size_t capacity,
                       const uint8_t *strtab, size_t strtab_size,
                       uint32_t string_offset)
{
    size_t len;
    if ((size_t)string_offset >= strtab_size) return 0;
    len = bounded_length(strtab + string_offset, strtab_size - string_offset);
    if (len == SIZE_MAX || len == 0u || len >= capacity) return 0;
    for (size_t i = 0u; i < len; ++i) dst[i] = (char)strtab[string_offset + i];
    dst[len] = '\0';
    return 1;
}

/* Resolve a GNU version index through the first Verdaux name in a Verdef.
 * The chain is bounded by the containing section and every relative offset. */
static int resolve_verdef(const uint8_t *b, int le, const elf_section_t *verdef,
                          const uint8_t *strtab, size_t strtab_size,
                          uint16_t wanted_index, char out[DRN_FWRA_ELF_ABI_MAX_VERSION])
{
    uint64_t pos = 0u;
    size_t matches = 0u;
    size_t loops = 0u;
    if (verdef->size > SIZE_MAX || !range_ok(SIZE_MAX, verdef->offset, verdef->size)) return 0;
    while (pos < verdef->size && loops++ < 4096u) {
        const uint8_t *vd;
        uint16_t version, ndx, cnt;
        uint32_t aux, next;
        if (verdef->size - pos < 20u) return 0;
        vd = b + (size_t)(verdef->offset + pos);
        version = rd16(vd, le);
        ndx = (uint16_t)(rd16(vd + 4u, le) & ELF_VER_NDX_MASK);
        cnt = rd16(vd + 6u, le);
        aux = rd32(vd + 12u, le);
        next = rd32(vd + 16u, le);
        if (version != 1u || cnt == 0u || aux < 20u || aux > verdef->size - pos ||
            verdef->size - pos - aux < 8u) return 0;
        {
            uint64_t aux_pos = pos + aux;
            uint64_t aux_end = pos + 20u;
            uint16_t aux_i;
            char first_name[DRN_FWRA_ELF_ABI_MAX_VERSION] = {0};
            for (aux_i = 0u; aux_i < cnt; ++aux_i) {
                const uint8_t *va;
                uint32_t name_off, aux_next;
                if (aux_pos > verdef->size || verdef->size - aux_pos < 8u) return 0;
                va = b + (size_t)(verdef->offset + aux_pos);
                name_off = rd32(va, le);
                aux_next = rd32(va + 4u, le);
                if (aux_i == 0u && !copy_string(first_name, sizeof(first_name),
                                               strtab, strtab_size, name_off)) return 0;
                else if (aux_i != 0u) {
                    char ignored[DRN_FWRA_ELF_ABI_MAX_VERSION];
                    if (!copy_string(ignored, sizeof(ignored), strtab, strtab_size, name_off)) return 0;
                }
                if (aux_pos + 8u > aux_end) aux_end = aux_pos + 8u;
                if (aux_i + 1u < cnt) {
                    if (aux_next < 8u || aux_next > verdef->size - aux_pos) return 0;
                    aux_pos += aux_next;
                } else if (aux_next != 0u) return 0;
            }
            if (rd32(vd + 8u, le) != elf_name_hash(first_name)) return 0;
            if (next != 0u && next < aux_end - pos) return 0;
            if ((next & 3u) != 0u) return 0;
            if (ndx == wanted_index) {
                if (++matches != 1u) return 0;
                for (size_t k = 0u; k < sizeof(first_name); ++k) out[k] = first_name[k];
            }
        }
        if (next == 0u) {
            pos = verdef->size;
            break;
        }
        if (next < 20u || next > verdef->size - pos) return 0;
        pos += next;
    }
    return loops <= 4096u && matches == 1u;
}

static int parse_build_id(const uint8_t *b, int le, const elf_section_t *note,
                          elf_info_t *info)
{
    uint64_t pos = 0u;
    if (note->size > SIZE_MAX || !range_ok(SIZE_MAX, note->offset, note->size)) return 0;
    while (pos < note->size) {
        const uint8_t *nh;
        uint32_t namesz, descsz, type;
        size_t name_pad, desc_pad;
        if (note->size - pos < 12u) return 0;
        nh = b + (size_t)(note->offset + pos);
        namesz = rd32(nh, le);
        descsz = rd32(nh + 4u, le);
        type = rd32(nh + 8u, le);
        pos += 12u;
#if SIZE_MAX <= UINT32_MAX
        if (namesz > (uint32_t)(SIZE_MAX - 3u) ||
            descsz > (uint32_t)(SIZE_MAX - 3u)) return 0;
#endif
        if ((uint64_t)align4((size_t)namesz) > note->size - pos) return 0;
        name_pad = align4((size_t)namesz);
        if ((uint64_t)align4((size_t)descsz) > note->size - pos - name_pad) return 0;
        desc_pad = align4((size_t)descsz);
        if (type == ELF_NT_GNU_BUILD_ID && namesz == 4u &&
            b[(size_t)(note->offset + pos)] == 'G' &&
            b[(size_t)(note->offset + pos + 1u)] == 'N' &&
            b[(size_t)(note->offset + pos + 2u)] == 'U' &&
            b[(size_t)(note->offset + pos + 3u)] == 0u) {
            const uint8_t *desc = b + (size_t)(note->offset + pos + name_pad);
            if (descsz == 0u || descsz > DRN_FWRA_ELF_ABI_MAX_BUILD_ID) return 0;
            if (info->build_id_size != 0u) {
                if (info->build_id_size != descsz) return 0;
                for (size_t i = 0u; i < descsz; ++i)
                    if (info->build_id[i] != desc[i]) return 0;
            } else {
                for (size_t i = 0u; i < descsz; ++i) info->build_id[i] = desc[i];
                info->build_id_size = (uint8_t)descsz;
            }
        }
        pos += (uint64_t)name_pad + desc_pad;
    }
    return pos == note->size;
}

typedef struct elf_verneed_map {
    uint16_t index;
    uint16_t flags;
    char library[DRN_FWRA_ELF_ABI_MAX_LIBRARY];
    char version[DRN_FWRA_ELF_ABI_MAX_VERSION];
} elf_verneed_map_t;

static int symbol_fields(const uint8_t *sym, uint8_t cls, int le,
                         uint32_t *name, uint8_t *bind, uint8_t *type,
                         uint16_t *shndx)
{
    uint8_t info;
    *name = rd32(sym, le);
    if (cls == 2u) {
        info = sym[4];
        *shndx = rd16(sym + 6u, le);
    } else {
        info = sym[12];
        *shndx = rd16(sym + 14u, le);
    }
    *bind = (uint8_t)(info >> 4);
    *type = (uint8_t)(info & 0x0fu);
    return 1;
}

static int parse_verneed_imports(const uint8_t *b, int le, uint8_t cls,
    const elf_section_t *dynsym, const elf_section_t *dynstr,
    const elf_section_t *versym, const elf_section_t *verneed,
    size_t dynsym_count, drn_fwra_elf_import_t *imports, elf_info_t *info)
{
    uint16_t seen_indexes[DRN_FWRA_ELF_ABI_MAX_IMPORTS];
    size_t seen_count = 0u, loops = 0u;
    uint64_t pos = 0u;
    while (pos < verneed->size && loops++ < DRN_FWRA_ELF_ABI_MAX_IMPORTS) {
        const uint8_t *vn;
        uint16_t version, aux_count;
        uint32_t file_off, aux_rel, next_rel;
        char library[DRN_FWRA_ELF_ABI_MAX_LIBRARY] = {0};
        uint64_t aux_pos;
        uint16_t ai;
        if (verneed->size - pos < 16u) return 0;
        vn = b + (size_t)(verneed->offset + pos);
        version = rd16(vn, le);
        aux_count = rd16(vn + 2u, le);
        file_off = rd32(vn + 4u, le);
        aux_rel = rd32(vn + 8u, le);
        next_rel = rd32(vn + 12u, le);
        if (version != 1u || aux_count == 0u || aux_rel < 16u ||
            (aux_rel & 3u) != 0u || aux_rel > verneed->size - pos ||
            !copy_string(library, sizeof(library), b + (size_t)dynstr->offset,
                         (size_t)dynstr->size, file_off)) return 0;
        aux_pos = pos + aux_rel;
        for (ai = 0u; ai < aux_count; ++ai) {
            const uint8_t *va;
            uint32_t hash, name_off, aux_next;
            uint16_t vflags, other, vindex;
            char version_name[DRN_FWRA_ELF_ABI_MAX_VERSION];
            size_t sym_i, matched = 0u;
            if (aux_pos > verneed->size || verneed->size - aux_pos < 16u) return 0;
            va = b + (size_t)(verneed->offset + aux_pos);
            hash = rd32(va, le);
            vflags = rd16(va + 4u, le);
            other = rd16(va + 6u, le);
            name_off = rd32(va + 8u, le);
            aux_next = rd32(va + 12u, le);
            vindex = (uint16_t)(other & ELF_VER_NDX_MASK);
            if ((other & ELF_VER_HIDDEN) != 0u || vindex <= ELF_VER_NDX_GLOBAL ||
                (vflags & (uint16_t)~2u) != 0u ||
                !copy_string(version_name, sizeof(version_name),
                    b + (size_t)dynstr->offset, (size_t)dynstr->size, name_off) ||
                hash != elf_name_hash(version_name)) return 0;
            for (sym_i = 0u; sym_i < seen_count; ++sym_i)
                if (seen_indexes[sym_i] == vindex) return 0;
            if (seen_count >= DRN_FWRA_ELF_ABI_MAX_IMPORTS) return 0;
            seen_indexes[seen_count++] = vindex;

            for (sym_i = 0u; sym_i < dynsym_count; ++sym_i) {
                const uint8_t *sym = b + (size_t)dynsym->offset + sym_i * (size_t)dynsym->entsize;
                uint32_t sym_name;
                uint8_t bind, type;
                uint16_t shndx, raw_version;
                drn_fwra_elf_import_t *dst;
                if (!symbol_fields(sym, cls, le, &sym_name, &bind, &type, &shndx)) return 0;
                if (shndx != ELF_SHN_UNDEF) continue;
                raw_version = rd16(b + (size_t)versym->offset + sym_i * 2u, le);
                if ((raw_version & ELF_VER_NDX_MASK) != vindex) continue;
                if (sym_name == 0u ||
                    (bind != ELF_STB_GLOBAL && bind != ELF_STB_WEAK && bind != ELF_STB_GNU_UNIQUE))
                    return 0;
                if (info->import_count >= DRN_FWRA_ELF_ABI_MAX_IMPORTS) return 0;
                dst = &imports[info->import_count];
                for (size_t k = 0u; k < sizeof(*dst); ++k) ((uint8_t *)dst)[k] = 0u;
                if (!copy_string(dst->name, sizeof(dst->name),
                    b + (size_t)dynstr->offset, (size_t)dynstr->size, sym_name)) return 0;
                for (size_t k = 0u; library[k] != '\0'; ++k) dst->needed_library[k] = library[k];
                for (size_t k = 0u; version_name[k] != '\0'; ++k) dst->version_name[k] = version_name[k];
                dst->version_flags = vflags;
                dst->type = type;
                dst->binding = bind;
                ++info->import_count;
                ++matched;
            }
            if (matched == 0u) return 0;
            if (ai + 1u < aux_count) {
                if (aux_next < 16u || (aux_next & 3u) != 0u || aux_next > verneed->size - aux_pos)
                    return 0;
                aux_pos += aux_next;
            } else if (aux_next != 0u) return 0;
        }
        if (next_rel == 0u) {
            pos = verneed->size;
        } else {
            if (next_rel < 16u || (next_rel & 3u) != 0u || next_rel > verneed->size - pos ||
                pos + next_rel < aux_pos + 16u) return 0;
            pos += next_rel;
        }
    }
    if (loops > DRN_FWRA_ELF_ABI_MAX_IMPORTS) return 0;
    /* Every undefined dynamic symbol with a non-global version index must
     * resolve to exactly one Vernaux entry. */
    for (size_t i = 0u; i < dynsym_count; ++i) {
        const uint8_t *sym = b + (size_t)dynsym->offset + i * (size_t)dynsym->entsize;
        uint32_t sym_name;
        uint8_t bind, type;
        uint16_t shndx, raw_version;
        int found = 0;
        (void)symbol_fields(sym, cls, le, &sym_name, &bind, &type, &shndx);
        if (shndx != ELF_SHN_UNDEF) continue;
        raw_version = rd16(b + (size_t)versym->offset + i * 2u, le);
        if ((raw_version & ELF_VER_NDX_MASK) <= ELF_VER_NDX_GLOBAL) continue;
        for (size_t j = 0u; j < seen_count; ++j)
            if (seen_indexes[j] == (raw_version & ELF_VER_NDX_MASK)) { found = 1; break; }
        if (!found) return 0;
        (void)sym_name; (void)bind; (void)type;
    }
    return 1;
}

static int import_compare(const drn_fwra_elf_import_t *a,
                          const drn_fwra_elf_import_t *b)
{
    int c = text_compare(a->needed_library, b->needed_library);
    if (c != 0) return c;
    c = text_compare(a->version_name, b->version_name);
    if (c != 0) return c;
    c = text_compare(a->name, b->name);
    if (c != 0) return c;
    if (a->version_flags != b->version_flags) return a->version_flags < b->version_flags ? -1 : 1;
    if (a->binding != b->binding) return a->binding < b->binding ? -1 : 1;
    if (a->type != b->type) return a->type < b->type ? -1 : 1;
    return 0;
}

static void sort_imports(drn_fwra_elf_import_t *a, size_t n)
{
    size_t i, j;
    drn_fwra_elf_import_t tmp;
    for (i = 1u; i < n; ++i) {
        tmp = a[i]; j = i;
        while (j > 0u && import_compare(&tmp, &a[j - 1u]) < 0) {
            a[j] = a[j - 1u]; --j;
        }
        a[j] = tmp;
    }
}

static drn_fwra_elf_status_t scan_elf(const uint8_t *b, size_t n,
    drn_fwra_elf_symbol_t *symbols, drn_fwra_elf_import_t *imports, elf_info_t *info)
{
    uint64_t shoff;
    uint16_t shentsize, shnum, etype;
    uint32_t dynsym_idx = UINT32_MAX, versym_idx = UINT32_MAX;
    uint32_t verdef_idx = UINT32_MAX, verneed_idx = UINT32_MAX;
    size_t i, count;
    int le;
    elf_section_t dynsym = {0}, dynstr = {0}, versym = {0}, verdef = {0}, verneed = {0};
    int has_versym = 0, has_verdef = 0;
    const uint8_t *strtab;

    if (b == NULL || info == NULL || n < 52u) return DRN_FWRA_ELF_E_ARGUMENT;
    if (b[0] != 0x7fu || b[1] != 'E' || b[2] != 'L' || b[3] != 'F' || b[6] != 1u)
        return DRN_FWRA_ELF_E_FORMAT;
    if ((b[4] != 1u && b[4] != 2u) || (b[5] != 1u && b[5] != 2u))
        return DRN_FWRA_ELF_E_FORMAT;
    le = b[5] == 1u;
    if (rd32(b + 20u, le) != 1u) return DRN_FWRA_ELF_E_FORMAT;
    info->cls = b[4]; info->endian = b[5]; info->machine = rd16(b + 18u, le);
    info->abi_flags = b[4] == 2u ? rd32(b + 48u, le) : rd32(b + 36u, le);
    info->flags = 0u; info->count = 0u; info->versioned_count = 0u; info->import_count = 0u;
    info->build_id_size = 0u;
    etype = rd16(b + 16u, le);
    if (etype != 2u && etype != 3u) return DRN_FWRA_ELF_E_FORMAT;
    info->type = (uint8_t)etype;
    if (b[4] == 2u) {
        if (n < 64u) return DRN_FWRA_ELF_E_RANGE;
        if (rd16(b + 52u, le) != 64u) return DRN_FWRA_ELF_E_FORMAT;
        shoff = rd64(b + 40u, le); shentsize = rd16(b + 58u, le); shnum = rd16(b + 60u, le);
        if (shentsize < 64u) return DRN_FWRA_ELF_E_FORMAT;
    } else {
        if (rd16(b + 40u, le) != 52u) return DRN_FWRA_ELF_E_FORMAT;
        shoff = rd32(b + 32u, le); shentsize = rd16(b + 46u, le); shnum = rd16(b + 48u, le);
        if (shentsize < 40u) return DRN_FWRA_ELF_E_FORMAT;
    }
    if (shnum == 0u || shnum > 4096u || !range_ok(n, shoff, (uint64_t)shentsize * shnum))
        return DRN_FWRA_ELF_E_RANGE;

    for (i = 0u; i < shnum; ++i) {
        elf_section_t sec;
        (void)get_section(b, le, info->cls, shoff, shentsize, (uint32_t)i, &sec);
        switch (sec.type) {
        case ELF_SHT_DYNSYM:
            if (dynsym_idx != UINT32_MAX) return DRN_FWRA_ELF_E_FORMAT;
            dynsym_idx = (uint32_t)i; dynsym = sec; break;
        case ELF_SHT_GNU_VERSYM:
            if (versym_idx != UINT32_MAX) return DRN_FWRA_ELF_E_FORMAT;
            versym_idx = (uint32_t)i; versym = sec; break;
        case ELF_SHT_GNU_VERDEF:
            if (verdef_idx != UINT32_MAX) return DRN_FWRA_ELF_E_FORMAT;
            verdef_idx = (uint32_t)i; verdef = sec; break;
        case ELF_SHT_GNU_VERNEED:
            if (verneed_idx != UINT32_MAX) return DRN_FWRA_ELF_E_FORMAT;
            verneed_idx = (uint32_t)i; verneed = sec; break;
        case ELF_SHT_NOTE:
            if (!parse_build_id(b, le, &sec, info)) return DRN_FWRA_ELF_E_FORMAT;
            break;
        default: break;
        }
    }
    if (dynsym_idx == UINT32_MAX) return DRN_FWRA_ELF_E_NO_DYNSYM;
    if (dynsym.link >= shnum || dynsym.entsize < (info->cls == 2u ? 24u : 16u) ||
        dynsym.entsize == 0u || dynsym.size % dynsym.entsize != 0u ||
        !range_ok(n, dynsym.offset, dynsym.size)) return DRN_FWRA_ELF_E_RANGE;
    (void)get_section(b, le, info->cls, shoff, shentsize, dynsym.link, &dynstr);
    if (dynstr.type != 3u || !range_ok(n, dynstr.offset, dynstr.size) || dynstr.size == 0u)
        return DRN_FWRA_ELF_E_FORMAT;
    strtab = b + (size_t)dynstr.offset;
    count = (size_t)(dynsym.size / dynsym.entsize);
    if (count > 65536u) return DRN_FWRA_ELF_E_RESOURCE;

    if (versym_idx != UINT32_MAX) {
        if (versym.link != dynsym_idx || versym.entsize != 2u ||
            versym.size != (uint64_t)count * 2u || !range_ok(n, versym.offset, versym.size))
            return DRN_FWRA_ELF_E_FORMAT;
        has_versym = 1;
    }
    if (verdef_idx != UINT32_MAX) {
        if (verdef.link != dynsym.link || !range_ok(n, verdef.offset, verdef.size))
            return DRN_FWRA_ELF_E_FORMAT;
        has_verdef = 1;
    }
    if (verneed_idx != UINT32_MAX) {
        if (!has_versym || verneed.link != dynsym.link || verneed.size == 0u ||
            !range_ok(n, verneed.offset, verneed.size)) return DRN_FWRA_ELF_E_FORMAT;
        info->flags |= DRN_FWRA_ELF_ABI_F_DEPENDENCY_VERSION_SECTIONS;
    }
    if (versym_idx != UINT32_MAX || verdef_idx != UINT32_MAX)
        info->flags |= DRN_FWRA_ELF_ABI_F_VERSION_SECTIONS_PRESENT;
    /* A Verdef without Versym cannot be associated with exported symbols.
     * Versym without Verdef is valid when all defined exports use the global
     * index; any exported index > 1 is checked below and then fails closed. */
    if (has_verdef && !has_versym)
        info->flags |= DRN_FWRA_ELF_ABI_F_VERSION_DATA_UNRESOLVED;

    for (i = 0u; i < count; ++i) {
        const uint8_t *sym = b + (size_t)dynsym.offset + i * (size_t)dynsym.entsize;
        uint32_t name = rd32(sym, le);
        uint8_t inf, other, bind, typ, vis;
        uint16_t shndx, vraw = ELF_VER_NDX_GLOBAL;
        uint64_t objsz = 0u;
        size_t k;
        drn_fwra_elf_symbol_t *dst;
        if (info->cls == 2u) {
            inf = sym[4]; other = sym[5]; shndx = rd16(sym + 6u, le); objsz = rd64(sym + 16u, le);
        } else {
            objsz = rd32(sym + 8u, le); inf = sym[12]; other = sym[13]; shndx = rd16(sym + 14u, le);
        }
        bind = (uint8_t)(inf >> 4); typ = (uint8_t)(inf & 0x0fu); vis = (uint8_t)(other & 3u);
        if (shndx == ELF_SHN_UNDEF ||
            (bind != ELF_STB_GLOBAL && bind != ELF_STB_WEAK && bind != ELF_STB_GNU_UNIQUE) ||
            (vis != 0u && vis != 3u) ||
            (typ != ELF_STT_NOTYPE && typ != ELF_STT_OBJECT && typ != ELF_STT_FUNC &&
             typ != ELF_STT_TLS && typ != ELF_STT_GNU_IFUNC)) continue;
        if (name == 0u || (uint64_t)name >= dynstr.size) continue;
        if (has_versym) vraw = rd16(b + (size_t)versym.offset + i * 2u, le);
        if (info->count >= DRN_FWRA_ELF_ABI_MAX_SYMBOLS) return DRN_FWRA_ELF_E_RESOURCE;
        dst = &symbols[info->count];
        for (k = 0u; k < sizeof(*dst); ++k) ((uint8_t *)dst)[k] = 0u;
        if (!copy_string(dst->name, sizeof(dst->name), strtab, (size_t)dynstr.size, name))
            return DRN_FWRA_ELF_E_FORMAT;
        dst->type = typ; dst->binding = bind; dst->visibility = vis;
        dst->object_size = (typ == ELF_STT_OBJECT || typ == ELF_STT_TLS) ? objsz : 0u;
        dst->version_hidden = (uint8_t)((vraw & ELF_VER_HIDDEN) != 0u);
        if (dst->version_hidden != 0u && (vraw & ELF_VER_NDX_MASK) <= ELF_VER_NDX_GLOBAL)
            return DRN_FWRA_ELF_E_FORMAT;
        if ((vraw & ELF_VER_NDX_MASK) > ELF_VER_NDX_GLOBAL) {
            if (!has_versym || !has_verdef ||
                !resolve_verdef(b, le, &verdef, strtab, (size_t)dynstr.size,
                    (uint16_t)(vraw & ELF_VER_NDX_MASK), dst->version_name)) {
                info->flags |= DRN_FWRA_ELF_ABI_F_VERSION_DATA_UNRESOLVED;
                return DRN_FWRA_ELF_E_FORMAT;
            }
            ++info->versioned_count;
        }
        ++info->count;
    }
    if (verneed_idx != UINT32_MAX) {
        if (!has_versym || !parse_verneed_imports(b, le, info->cls, &dynsym, &dynstr,
                &versym, &verneed, count, imports, info)) {
            info->flags |= DRN_FWRA_ELF_ABI_F_IMPORT_VERSION_UNRESOLVED;
            return DRN_FWRA_ELF_E_FORMAT;
        }
        info->flags |= DRN_FWRA_ELF_ABI_F_IMPORT_VERSION_REQUIREMENTS_PRESENT;
    } else if (has_versym) {
        /* Undefined symbols with a non-global version index must have a
         * matching Vernaux provider record; never silently omit imports. */
        for (i = 0u; i < count; ++i) {
            const uint8_t *sym = b + (size_t)dynsym.offset + i * (size_t)dynsym.entsize;
            uint32_t sym_name;
            uint8_t bind, type;
            uint16_t shndx, raw_version;
            (void)symbol_fields(sym, info->cls, le, &sym_name, &bind, &type, &shndx);
            if (shndx != ELF_SHN_UNDEF) continue;
            raw_version = rd16(b + (size_t)versym.offset + i * 2u, le);
            if ((raw_version & ELF_VER_NDX_MASK) > ELF_VER_NDX_GLOBAL) {
                info->flags |= DRN_FWRA_ELF_ABI_F_IMPORT_VERSION_UNRESOLVED;
                return DRN_FWRA_ELF_E_FORMAT;
            }
        }
    }
    if (info->count == 0u) info->flags |= DRN_FWRA_ELF_ABI_F_NO_EXPORTS;
    sort_symbols(symbols, info->count);
    sort_imports(imports, info->import_count);
    return DRN_FWRA_ELF_OK;
}

static int bytes_equal(const uint8_t *a, const uint8_t *b, size_t n)
{
    size_t i;
    for (i = 0u; i < n; ++i) if (a[i] != b[i]) return 0;
    return 1;
}

static void fingerprint(const elf_info_t *info, const drn_fwra_elf_symbol_t *syms,
                        const drn_fwra_elf_import_t *imports, uint8_t *buf,
                        uint8_t out[DRN_FWRA_SHA256_SIZE])
{
    size_t p = 0u, i, j;
    buf[p++] = info->cls; buf[p++] = info->endian; buf[p++] = info->type;
    buf[p++] = (uint8_t)(info->machine >> 8); buf[p++] = (uint8_t)info->machine;
    buf[p++] = (uint8_t)(info->abi_flags >> 24); buf[p++] = (uint8_t)(info->abi_flags >> 16);
    buf[p++] = (uint8_t)(info->abi_flags >> 8); buf[p++] = (uint8_t)info->abi_flags;
    for (i = 0u; i < info->count; ++i) {
        size_t nl = text_length(syms[i].name), vl = text_length(syms[i].version_name);
        buf[p++] = (uint8_t)(nl >> 8); buf[p++] = (uint8_t)nl;
        for (j = 0u; j < nl; ++j) buf[p++] = (uint8_t)syms[i].name[j];
        buf[p++] = (uint8_t)vl;
        for (j = 0u; j < vl; ++j) buf[p++] = (uint8_t)syms[i].version_name[j];
        buf[p++] = syms[i].version_hidden;
        buf[p++] = syms[i].type; buf[p++] = syms[i].binding; buf[p++] = syms[i].visibility;
        for (j = 0u; j < 8u; ++j)
            buf[p++] = (uint8_t)(syms[i].object_size >> (56u - (unsigned)(j * 8u)));
    }
    for (i = 0u; i < info->import_count; ++i) {
        size_t nl = text_length(imports[i].name);
        size_t ll = text_length(imports[i].needed_library);
        size_t vl = text_length(imports[i].version_name);
        buf[p++] = (uint8_t)(nl >> 8); buf[p++] = (uint8_t)nl;
        for (j = 0u; j < nl; ++j) buf[p++] = (uint8_t)imports[i].name[j];
        buf[p++] = (uint8_t)(ll >> 8); buf[p++] = (uint8_t)ll;
        for (j = 0u; j < ll; ++j) buf[p++] = (uint8_t)imports[i].needed_library[j];
        buf[p++] = (uint8_t)vl;
        for (j = 0u; j < vl; ++j) buf[p++] = (uint8_t)imports[i].version_name[j];
        buf[p++] = (uint8_t)(imports[i].version_flags >> 8);
        buf[p++] = (uint8_t)imports[i].version_flags;
        buf[p++] = imports[i].type; buf[p++] = imports[i].binding;
    }
    drn_fwra_sha256(buf, p, out);
}

drn_fwra_elf_status_t drn_fwra_elf_compare_abi(
    const uint8_t *old_b, size_t old_n, const uint8_t *new_b, size_t new_n,
    drn_fwra_elf_abi_workspace_t *ws, drn_fwra_elf_abi_report_t *r)
{
    elf_info_t oi = {0}, ni = {0};
    drn_fwra_elf_status_t st;
    uint8_t old_used[DRN_FWRA_ELF_ABI_MAX_SYMBOLS] = {0};
    uint8_t new_used[DRN_FWRA_ELF_ABI_MAX_SYMBOLS] = {0};
    uint8_t old_import_used[DRN_FWRA_ELF_ABI_MAX_IMPORTS] = {0};
    uint8_t new_import_used[DRN_FWRA_ELF_ABI_MAX_IMPORTS] = {0};
    size_t i, j;
    if (ws == NULL || r == NULL || old_b == NULL || new_b == NULL) return DRN_FWRA_ELF_E_ARGUMENT;
    for (i = 0u; i < sizeof(*r); ++i) ((uint8_t *)r)[i] = 0u;
    st = scan_elf(old_b, old_n, ws->previous, ws->previous_imports, &oi); if (st != DRN_FWRA_ELF_OK) return st;
    st = scan_elf(new_b, new_n, ws->candidate, ws->candidate_imports, &ni); if (st != DRN_FWRA_ELF_OK) return st;
    r->previous_class = oi.cls; r->candidate_class = ni.cls;
    r->previous_endian = oi.endian; r->candidate_endian = ni.endian;
    r->previous_type = oi.type; r->candidate_type = ni.type;
    r->previous_machine = oi.machine; r->candidate_machine = ni.machine;
    r->previous_abi_flags = oi.abi_flags; r->candidate_abi_flags = ni.abi_flags;
    r->previous_export_count = oi.count; r->candidate_export_count = ni.count;
    r->previous_versioned_symbols = oi.versioned_count;
    r->candidate_versioned_symbols = ni.versioned_count;
    r->previous_versioned_imports = oi.import_count;
    r->candidate_versioned_imports = ni.import_count;
    r->previous_build_id_size = oi.build_id_size; r->candidate_build_id_size = ni.build_id_size;
    for (i = 0u; i < oi.build_id_size; ++i) r->previous_build_id[i] = oi.build_id[i];
    for (i = 0u; i < ni.build_id_size; ++i) r->candidate_build_id[i] = ni.build_id[i];
    r->flags = oi.flags | ni.flags;
    if (oi.abi_flags != ni.abi_flags) r->flags |= DRN_FWRA_ELF_ABI_F_TARGET_ABI_FLAGS_MISMATCH;
    if (oi.type != ni.type) r->flags |= DRN_FWRA_ELF_ABI_F_ELF_TYPE_MISMATCH;
    if (oi.build_id_size == 0u) r->flags |= DRN_FWRA_ELF_ABI_F_BUILD_ID_MISSING_PREVIOUS;
    if (ni.build_id_size == 0u) r->flags |= DRN_FWRA_ELF_ABI_F_BUILD_ID_MISSING_CANDIDATE;
    if (oi.build_id_size != 0u && ni.build_id_size != 0u &&
        (oi.build_id_size != ni.build_id_size ||
         !bytes_equal(oi.build_id, ni.build_id, oi.build_id_size)))
        r->flags |= DRN_FWRA_ELF_ABI_F_BUILD_ID_CHANGED;

    for (i = 0u; i < oi.count; ++i) {
        for (j = 0u; j < ni.count; ++j) {
            if (!new_used[j] && symbol_identity_equal(&ws->previous[i], &ws->candidate[j])) {
                new_used[j] = 1u; old_used[i] = 1u;
                if (!symbol_attributes_equal(&ws->previous[i], &ws->candidate[j])) ++r->changed_symbols;
                break;
            }
        }
    }
    for (i = 0u; i < oi.count; ++i) if (!old_used[i]) ++r->removed_symbols;
    for (j = 0u; j < ni.count; ++j) if (!new_used[j]) ++r->added_symbols;
    for (i = 0u; i < oi.import_count; ++i) {
        for (j = 0u; j < ni.import_count; ++j) {
            const drn_fwra_elf_import_t *a = &ws->previous_imports[i];
            const drn_fwra_elf_import_t *b = &ws->candidate_imports[j];
            if (!new_import_used[j] && text_compare(a->name, b->name) == 0 &&
                text_compare(a->needed_library, b->needed_library) == 0 &&
                text_compare(a->version_name, b->version_name) == 0) {
                old_import_used[i] = 1u; new_import_used[j] = 1u;
                if (a->version_flags != b->version_flags || a->type != b->type ||
                    a->binding != b->binding) ++r->changed_import_requirements;
                break;
            }
        }
    }
    for (i = 0u; i < oi.import_count; ++i)
        if (!old_import_used[i]) ++r->removed_import_requirements;
    for (j = 0u; j < ni.import_count; ++j)
        if (!new_import_used[j]) ++r->added_import_requirements;
    fingerprint(&oi, ws->previous, ws->previous_imports, ws->canonical, r->previous_fingerprint);
    fingerprint(&ni, ws->candidate, ws->candidate_imports, ws->canonical, r->candidate_fingerprint);
    r->comparison_complete = (uint8_t)((r->flags &
        (DRN_FWRA_ELF_ABI_F_VERSION_DATA_UNRESOLVED |
         DRN_FWRA_ELF_ABI_F_IMPORT_VERSION_UNRESOLVED)) == 0u);
    r->abi_surface_equal = (uint8_t)(r->comparison_complete != 0u &&
        oi.cls == ni.cls && oi.type == ni.type && oi.endian == ni.endian &&
        oi.machine == ni.machine && oi.abi_flags == ni.abi_flags &&
        oi.count != 0u && ni.count != 0u &&
        r->added_symbols == 0u && r->removed_symbols == 0u && r->changed_symbols == 0u &&
        r->added_import_requirements == 0u && r->removed_import_requirements == 0u &&
        r->changed_import_requirements == 0u);
    return DRN_FWRA_ELF_OK;
}
