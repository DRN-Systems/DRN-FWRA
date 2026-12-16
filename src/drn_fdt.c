#include "drn_fwra_formats.h"

#define FDT_BEGIN_NODE 1u
#define FDT_END_NODE   2u
#define FDT_PROP       3u
#define FDT_NOP        4u
#define FDT_END        9u

static uint32_t rd_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
static uint64_t rd_be64(const uint8_t *p) {
    return ((uint64_t)rd_be32(p) << 32) | rd_be32(p + 4u);
}
static int range_ok_u32(uint32_t off, uint32_t len, uint32_t total) {
    return off <= total && len <= total - off;
}
static int regions_overlap(uint32_t a, uint32_t alen, uint32_t b, uint32_t blen) {
    return a < b + blen && b < a + alen;
}
static size_t align4_size(size_t x) { return (x + 3u) & ~(size_t)3u; }
static int zero_padding(const uint8_t *p, size_t from, size_t to) {
    size_t i; for (i = from; i < to; ++i) if (p[i] != 0u) return 0; return 1;
}
static int bounded_cstr(const uint8_t *p, size_t available, size_t *length) {
    size_t i; for (i = 0; i < available; ++i) if (p[i] == 0u) { *length = i; return 1; }
    return 0;
}
static int make_path(char out[DRN_FWRA_FDT_MAX_PATH],
                     char names[DRN_FWRA_FDT_MAX_DEPTH][DRN_FWRA_FDT_MAX_NAME],
                     size_t depth) {
    size_t i, n = 0u;
    if (depth == 0u) return 0;
    out[n++] = '/';
    for (i = 1u; i < depth; ++i) {
        size_t j = 0u;
        if (i > 1u) {
            if (n + 1u >= DRN_FWRA_FDT_MAX_PATH) return 0;
            out[n++] = '/';
        }
        while (names[i][j] != '\0') {
            if (n + 1u >= DRN_FWRA_FDT_MAX_PATH) return 0;
            out[n++] = names[i][j++];
        }
    }
    out[n] = '\0';
    return 1;
}
static int dispatch_event(drn_fwra_fdt_visitor_fn visitor, void *ctx,
                          drn_fwra_fdt_event_kind_t kind,
                          const char *path, const char *name,
                          const uint8_t *value, size_t value_size) {
    drn_fwra_fdt_event_t event;
    if (!visitor) return 1;
    event.kind = kind; event.path = path; event.name = name;
    event.value = value; event.value_size = value_size;
    return visitor(ctx, &event) != 0;
}

drn_fwra_parse_status_t drn_fwra_fdt_walk(
    const uint8_t *blob, size_t blob_size,
    drn_fwra_fdt_visitor_fn visitor, void *visitor_context,
    drn_fwra_fdt_summary_t *summary)
{
    uint32_t total, off_struct, off_strings, off_reserve;
    uint32_t version, last_compat, strings_size, struct_size;
    uint32_t reserve_end = 0u;
    size_t rp, pos, end, depth = 0u;
    int root_seen = 0, ended = 0;
    char names[DRN_FWRA_FDT_MAX_DEPTH][DRN_FWRA_FDT_MAX_NAME];
    uint8_t child_seen[DRN_FWRA_FDT_MAX_DEPTH];
    drn_fwra_fdt_summary_t local;
    size_t i;

    if (!blob || !summary) return DRN_FWRA_PARSE_E_ARGUMENT;
    for (i = 0u; i < sizeof(local); ++i) ((uint8_t *)&local)[i] = 0u;
    if (blob_size < 40u) return DRN_FWRA_PARSE_E_TRUNCATED;
    if (rd_be32(blob) != DRN_FWRA_FDT_MAGIC) return DRN_FWRA_PARSE_E_MAGIC;
    total = rd_be32(blob + 4u);
    off_struct = rd_be32(blob + 8u);
    off_strings = rd_be32(blob + 12u);
    off_reserve = rd_be32(blob + 16u);
    version = rd_be32(blob + 20u);
    last_compat = rd_be32(blob + 24u);
    strings_size = rd_be32(blob + 32u);
    struct_size = rd_be32(blob + 36u);
    if (total < 40u || (size_t)total > blob_size) return DRN_FWRA_PARSE_E_RANGE;
    if (version < 17u || last_compat > 17u || last_compat > version)
        return DRN_FWRA_PARSE_E_FORMAT;
    if ((off_struct & 3u) != 0u || (off_reserve & 7u) != 0u)
        return DRN_FWRA_PARSE_E_FORMAT;
    if (struct_size == 0u || strings_size == 0u ||
        !range_ok_u32(off_struct, struct_size, total) ||
        !range_ok_u32(off_strings, strings_size, total) ||
        off_struct < 40u || off_strings < 40u || off_reserve < 40u)
        return DRN_FWRA_PARSE_E_RANGE;
    if (regions_overlap(0u, 40u, off_struct, struct_size) ||
        regions_overlap(0u, 40u, off_strings, strings_size) ||
        regions_overlap(off_struct, struct_size, off_strings, strings_size))
        return DRN_FWRA_PARSE_E_RANGE;

    /* Validate the reservation map and find its mandatory zero/zero terminator. */
    rp = (size_t)off_reserve;
    for (;;) {
        uint64_t address, size;
        if (rp > (size_t)total || 16u > (size_t)total - rp)
            return DRN_FWRA_PARSE_E_TRUNCATED;
        address = rd_be64(blob + rp);
        size = rd_be64(blob + rp + 8u);
        rp += 16u;
        if (address == 0u && size == 0u) break;
        if (size != 0u && size > UINT64_MAX - address)
            return DRN_FWRA_PARSE_E_RANGE;
    }
    if (rp > UINT32_MAX) return DRN_FWRA_PARSE_E_RANGE;
    reserve_end = (uint32_t)rp;
    if (regions_overlap(off_reserve, reserve_end - off_reserve, off_struct, struct_size) ||
        regions_overlap(off_reserve, reserve_end - off_reserve, off_strings, strings_size))
        return DRN_FWRA_PARSE_E_RANGE;

    local.total_size = total; local.version = version;
    local.last_compatible_version = last_compat;
    local.structure_size = struct_size; local.strings_size = strings_size;
    pos = (size_t)off_struct; end = pos + (size_t)struct_size;
    while (pos < end) {
        uint32_t token;
        char path[DRN_FWRA_FDT_MAX_PATH];
        if (!range_ok_u32((uint32_t)pos, 4u, (uint32_t)end))
            return DRN_FWRA_PARSE_E_TRUNCATED;
        token = rd_be32(blob + pos); pos += 4u;
        if (token == FDT_BEGIN_NODE) {
            size_t name_len, name_storage;
            if (depth >= DRN_FWRA_FDT_MAX_DEPTH) return DRN_FWRA_PARSE_E_RESOURCE;
            if (depth != 0u) child_seen[depth - 1u] = 1u;
            if (!bounded_cstr(blob + pos, end - pos, &name_len)) return DRN_FWRA_PARSE_E_FORMAT;
            if (name_len >= DRN_FWRA_FDT_MAX_NAME) return DRN_FWRA_PARSE_E_RESOURCE;
            if (depth == 0u && (root_seen || name_len != 0u)) return DRN_FWRA_PARSE_E_FORMAT;
            if (depth != 0u && name_len == 0u) return DRN_FWRA_PARSE_E_FORMAT;
            name_storage = align4_size(name_len + 1u);
            if (name_storage > end - pos) return DRN_FWRA_PARSE_E_TRUNCATED;
            if (!zero_padding(blob + pos, name_len + 1u, name_storage))
                return DRN_FWRA_PARSE_E_FORMAT;
            for (i = 0u; i <= name_len; ++i)
                names[depth][i] = (char)blob[pos + i];
            pos += name_storage;
            child_seen[depth] = 0u;
            depth++;
            root_seen = 1;
            if (!make_path(path, names, depth)) return DRN_FWRA_PARSE_E_RESOURCE;
            local.node_count++;
            if (!dispatch_event(visitor, visitor_context, DRN_FWRA_FDT_NODE_BEGIN,
                                path, names[depth - 1u], NULL, 0u))
                return DRN_FWRA_PARSE_E_CALLBACK;
        } else if (token == FDT_END_NODE) {
            if (depth == 0u) return DRN_FWRA_PARSE_E_FORMAT;
            if (!make_path(path, names, depth)) return DRN_FWRA_PARSE_E_RESOURCE;
            if (!dispatch_event(visitor, visitor_context, DRN_FWRA_FDT_NODE_END,
                                path, names[depth - 1u], NULL, 0u))
                return DRN_FWRA_PARSE_E_CALLBACK;
            depth--;
        } else if (token == FDT_PROP) {
            uint32_t prop_len, name_off;
            size_t padded_len, prop_name_len;
            const uint8_t *prop_name;
            if (depth == 0u || child_seen[depth - 1u]) return DRN_FWRA_PARSE_E_FORMAT;
            if (end - pos < 8u) return DRN_FWRA_PARSE_E_TRUNCATED;
            prop_len = rd_be32(blob + pos);
            name_off = rd_be32(blob + pos + 4u);
            pos += 8u;
            if (name_off >= strings_size) return DRN_FWRA_PARSE_E_RANGE;
            prop_name = blob + off_strings + name_off;
            if (!bounded_cstr(prop_name, (size_t)strings_size - name_off, &prop_name_len) ||
                prop_name_len == 0u) return DRN_FWRA_PARSE_E_FORMAT;
            padded_len = align4_size((size_t)prop_len);
            if (padded_len > end - pos) return DRN_FWRA_PARSE_E_TRUNCATED;
            if (!zero_padding(blob + pos, (size_t)prop_len, padded_len))
                return DRN_FWRA_PARSE_E_FORMAT;
            if (!make_path(path, names, depth)) return DRN_FWRA_PARSE_E_RESOURCE;
            {
                char prop_name_copy[DRN_FWRA_FDT_MAX_NAME];
                size_t copy_len = prop_name_len;
                if (copy_len >= sizeof(prop_name_copy)) return DRN_FWRA_PARSE_E_RESOURCE;
                for (i = 0u; i < copy_len; ++i) prop_name_copy[i] = (char)prop_name[i];
                prop_name_copy[copy_len] = '\0';
                local.property_count++;
                if (!dispatch_event(visitor, visitor_context, DRN_FWRA_FDT_PROPERTY,
                                    path, prop_name_copy, blob + pos, (size_t)prop_len))
                    return DRN_FWRA_PARSE_E_CALLBACK;
            }
            pos += padded_len;
        } else if (token == FDT_NOP) {
            /* NOP carries no payload and is intentionally ignored. */
        } else if (token == FDT_END) {
            if (depth != 0u || !root_seen || ended || pos != end)
                return DRN_FWRA_PARSE_E_FORMAT;
            ended = 1;
            break;
        } else {
            return DRN_FWRA_PARSE_E_FORMAT;
        }
    }
    if (!ended || depth != 0u) return DRN_FWRA_PARSE_E_FORMAT;
    *summary = local;
    return DRN_FWRA_PARSE_OK;
}
