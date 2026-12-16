#include "drn_fwra_fit_verify.h"
#include "drn_fwra.h"

#define FDT_BEGIN_NODE 1u
#define FDT_END_NODE 2u
#define FDT_PROP 3u
#define FDT_NOP 4u
#define FDT_END 9u

static uint32_t be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
static size_t align4(size_t n) { return (n + 3u) & ~(size_t)3u; }
static int add_bytes(uint8_t *out, size_t cap, size_t *used,
                     const uint8_t *src, size_t n) {
    size_t i;
    if (*used > cap || n > cap - *used) return 0;
    for (i = 0u; i < n; ++i) out[(*used)++] = src[i];
    return 1;
}
static int str_eq(const char *a, const char *b) {
    size_t i = 0u; if (!a || !b) return 0;
    while (a[i] && b[i]) { if (a[i] != b[i]) return 0; ++i; }
    return a[i] == b[i];
}
static int starts(const char *s, const char *prefix) {
    size_t i = 0u; if (!s || !prefix) return 0;
    while (prefix[i]) { if (s[i] != prefix[i]) return 0; ++i; }
    return 1;
}
static int find_image_info(const drn_fwra_fit_result_t *r, const char *name) {
    uint32_t i;
    for (i = 0u; i < r->image_count; ++i) if (str_eq(r->images[i].name, name)) return (int)i;
    return -1;
}
static int make_path(char out[DRN_FWRA_FDT_MAX_PATH],
                     char names[DRN_FWRA_FDT_MAX_DEPTH][DRN_FWRA_FDT_MAX_NAME],
                     size_t depth) {
    size_t i, n = 0u;
    if (depth == 0u) return 0;
    out[n++] = '/';
    for (i = 1u; i < depth; ++i) {
        size_t j = 0u;
        if (i > 1u) { if (n + 1u >= DRN_FWRA_FDT_MAX_PATH) return 0; out[n++] = '/'; }
        while (names[i][j]) { if (n + 1u >= DRN_FWRA_FDT_MAX_PATH) return 0; out[n++] = names[i][j++]; }
    }
    out[n] = '\0'; return 1;
}
static int selected_image(const drn_fwra_fit_config_info_t *cfg, const char *name) {
    uint32_t i;
    for (i = 0u; i < cfg->ref_count; ++i) if (str_eq(cfg->refs[i], name)) return 1;
    return 0;
}
static int path_eq(const char *a, const char *b) { return str_eq(a, b); }
static int path_is_parent_of(const char *parent, const char *child) {
    size_t i = 0u;
    if (!parent || !child) return 0;
    while (parent[i] && child[i] && parent[i] == child[i]) ++i;
    if (parent[i] != '\0') return 0;
    return child[i] == '/';
}
/* Return 2 for a node whose properties are signed, 1 for structural-only
 * ancestors needed to preserve the FDT token stream, and 0 for excluded nodes.
 * Signature nodes are deliberately excluded: otherwise a signature would
 * recursively include its own value in the signed message. */
static int node_inclusion(const char *path, const char *config_path,
                          const drn_fwra_fit_config_info_t *cfg) {
    char image[DRN_FWRA_FDT_MAX_NAME];
    size_t p = 7u, n = 0u;
    if (path_eq(path, "/") || path_eq(path, config_path)) return 2;
    if (path_eq(path, "/images") || path_eq(path, "/configurations")) return 1;
    if (path_is_parent_of(path, config_path)) return 1;
    if (!starts(path, "/images/")) return 0;
    while (path[p] && path[p] != '/') {
        if (n + 1u >= sizeof(image)) return 0;
        image[n++] = path[p++];
    }
    image[n] = '\0';
    if (n == 0u || !selected_image(cfg, image)) return 0;
    if (path[p] == '\0') return 2;
    if (path[p] != '/') return 0;
    ++p;
    if (starts(path + p, "signature-")) return 0;
    if (!(starts(path + p, "hash-") || starts(path + p, "cipher-") ||
          str_eq(path + p, "verity") || starts(path + p, "dm-verity"))) return 0;
    /* Only direct hash/cipher/verity nodes are selected. Do not implicitly
     * include arbitrary descendants or similarly prefixed names. */
    {
        size_t child_start = p;
        while (path[p] && path[p] != '/') ++p;
        if (path[p] != '\0') return 0;
        if (starts(path + child_start, "hash-") || starts(path + child_start, "cipher-") ||
            str_eq(path + child_start, "verity") || starts(path + child_start, "dm-verity"))
            return 2;
    }
    return 0;
}
static int selected_config_index(const drn_fwra_fit_result_t *fit, const char *configuration) {
    uint32_t i;
    const char *name = configuration && configuration[0] ? configuration : fit->default_config;
    for (i = 0u; i < fit->config_count; ++i) if (str_eq(fit->configs[i].name, name)) return (int)i;
    return -1;
}
static int has_valid_image_hashes(const drn_fwra_fit_result_t *fit,
                                  const drn_fwra_fit_config_info_t *cfg) {
    uint32_t i;
    for (i = 0u; i < cfg->ref_count; ++i) {
        int ix = find_image_info(fit, cfg->refs[i]);
        if (ix < 0 || fit->images[ix].verified_hash_count == 0u) return 0;
    }
    return cfg->ref_count != 0u;
}

drn_fwra_parse_status_t drn_fwra_fit_build_signed_message_ex(
    const uint8_t *fit_data, size_t fit_size, const char *configuration,
    drn_fwra_fit_hash_fn hash, void *hash_context,
    uint8_t *message, size_t capacity, size_t *message_size,
    drn_fwra_fit_verify_result_t *result)
{
    drn_fwra_fit_result_t parsed;
    const drn_fwra_fit_config_info_t *cfg;
    int cfg_idx;
    uint32_t total, off_struct, off_strings, struct_size, strings_size;
    size_t pos, end, used = 0u, depth = 0u, i;
    char names[DRN_FWRA_FDT_MAX_DEPTH][DRN_FWRA_FDT_MAX_NAME];
    uint8_t include_mode[DRN_FWRA_FDT_MAX_DEPTH];
    char config_path[DRN_FWRA_FDT_MAX_PATH];
    int ended = 0;
    if (!fit_data || !message || !message_size || !result) return DRN_FWRA_PARSE_E_ARGUMENT;
    for (i = 0u; i < sizeof(*result); ++i) ((uint8_t *)result)[i] = 0u;
    if (drn_fwra_fit_audit_ex(fit_data, fit_size, hash, hash_context, &parsed) != DRN_FWRA_PARSE_OK)
        return DRN_FWRA_PARSE_E_FORMAT;
    cfg_idx = selected_config_index(&parsed, configuration);
    if (cfg_idx < 0) return DRN_FWRA_PARSE_E_FORMAT;
    cfg = &parsed.configs[cfg_idx];
    if ((parsed.audit_flags & (DRN_FWRA_FIT_AUDIT_CONFIG_REF_MISSING |
         DRN_FWRA_FIT_AUDIT_HASH_MISMATCH | DRN_FWRA_FIT_AUDIT_UNSUPPORTED_HASH |
         DRN_FWRA_FIT_AUDIT_DUPLICATE_PROPERTY |
         DRN_FWRA_FIT_AUDIT_RESOURCE_LIMIT)) != 0u) return DRN_FWRA_PARSE_E_FORMAT;
    if (!cfg->has_signature || !cfg->has_signature_value || !cfg->has_signature_algo ||
        !cfg->signature_value || cfg->signature_value_size == 0u || !cfg->has_hashed_strings || !cfg->has_hashed_nodes)
        return DRN_FWRA_PARSE_E_FORMAT;
    if (cfg->hashed_strings_start != 0u) return DRN_FWRA_PARSE_E_FORMAT;
    if (!has_valid_image_hashes(&parsed, cfg)) return DRN_FWRA_PARSE_E_FORMAT;
    if (cfg->signature_algo[0] == '\0') return DRN_FWRA_PARSE_E_FORMAT;
    if (parsed.fdt.total_size < 40u) return DRN_FWRA_PARSE_E_FORMAT;
    total = be32(fit_data + 4u); off_struct = be32(fit_data + 8u);
    off_strings = be32(fit_data + 12u); strings_size = be32(fit_data + 32u);
    struct_size = be32(fit_data + 36u);
    if ((uint64_t)off_struct + struct_size > total || (uint64_t)off_strings + strings_size > total)
        return DRN_FWRA_PARSE_E_RANGE;
    if ((uint64_t)cfg->hashed_strings_start + cfg->hashed_strings_size > strings_size)
        return DRN_FWRA_PARSE_E_RANGE;
    if (cfg->hashed_strings_size == 0u) return DRN_FWRA_PARSE_E_FORMAT;
    if (capacity == 0u) return DRN_FWRA_PARSE_E_RESOURCE;
    if (cfg->name[0] == '\0') return DRN_FWRA_PARSE_E_FORMAT;
    {
        size_t n = 0u; static const char prefix[] = "/configurations/";
        for (i = 0u; prefix[i]; ++i) config_path[n++] = prefix[i];
        for (i = 0u; cfg->name[i]; ++i) {
            if (n + 1u >= sizeof(config_path)) return DRN_FWRA_PARSE_E_RESOURCE;
            config_path[n++] = cfg->name[i];
        }
        config_path[n] = '\0';
    }
    pos = (size_t)off_struct; end = pos + (size_t)struct_size;
    while (pos < end) {
        size_t token_start = pos;
        uint32_t token;
        if (end - pos < 4u) return DRN_FWRA_PARSE_E_TRUNCATED;
        token = be32(fit_data + pos); pos += 4u;
        if (token == FDT_BEGIN_NODE) {
            size_t name_len = 0u, padded;
            char path[DRN_FWRA_FDT_MAX_PATH];
            int mode;
            if (depth >= DRN_FWRA_FDT_MAX_DEPTH) return DRN_FWRA_PARSE_E_RESOURCE;
            while (pos + name_len < end && fit_data[pos + name_len] != 0u) ++name_len;
            if (pos + name_len >= end || name_len >= DRN_FWRA_FDT_MAX_NAME) return DRN_FWRA_PARSE_E_FORMAT;
            padded = align4(name_len + 1u);
            if (padded > end - pos) return DRN_FWRA_PARSE_E_TRUNCATED;
            for (i = 0u; i <= name_len; ++i) names[depth][i] = (char)fit_data[pos + i];
            pos += padded;
            if (!make_path(path, names, depth + 1u)) return DRN_FWRA_PARSE_E_RESOURCE;
            mode = node_inclusion(path, config_path, cfg);
            include_mode[depth] = (uint8_t)mode;
            if (mode != 0 && !add_bytes(message, capacity, &used, fit_data + token_start, pos - token_start))
                return DRN_FWRA_PARSE_E_RESOURCE;
            depth++;
        } else if (token == FDT_END_NODE) {
            if (depth == 0u) return DRN_FWRA_PARSE_E_FORMAT;
            if (include_mode[depth - 1u] != 0u && !add_bytes(message, capacity, &used, fit_data + token_start, 4u))
                return DRN_FWRA_PARSE_E_RESOURCE;
            depth--;
        } else if (token == FDT_PROP) {
            uint32_t prop_len, name_off;
            size_t padded_len, name_len = 0u;
            const uint8_t *prop_name;
            if (depth == 0u || end - pos < 8u) return DRN_FWRA_PARSE_E_FORMAT;
            prop_len = be32(fit_data + pos); name_off = be32(fit_data + pos + 4u); pos += 8u;
            if (name_off >= strings_size) return DRN_FWRA_PARSE_E_RANGE;
            prop_name = fit_data + off_strings + name_off;
            while ((size_t)name_off + name_len < strings_size && prop_name[name_len] != 0u) ++name_len;
            if ((size_t)name_off + name_len >= strings_size) return DRN_FWRA_PARSE_E_FORMAT;
            padded_len = align4((size_t)prop_len);
            if (padded_len > end - pos) return DRN_FWRA_PARSE_E_TRUNCATED;
            if (include_mode[depth - 1u] == 2u && !(name_len == 4u && prop_name[0]=='d' && prop_name[1]=='a' && prop_name[2]=='t' && prop_name[3]=='a')) {
                if (!add_bytes(message, capacity, &used, fit_data + token_start, 12u + padded_len))
                    return DRN_FWRA_PARSE_E_RESOURCE;
            }
            pos += padded_len;
        } else if (token == FDT_NOP) {
            if (depth > 0u && include_mode[depth - 1u] == 2u && !add_bytes(message, capacity, &used, fit_data + token_start, 4u))
                return DRN_FWRA_PARSE_E_RESOURCE;
        } else if (token == FDT_END) {
            if (depth != 0u || pos != end) return DRN_FWRA_PARSE_E_FORMAT;
            if (!add_bytes(message, capacity, &used, fit_data + token_start, 4u)) return DRN_FWRA_PARSE_E_RESOURCE;
            ended = 1; break;
        } else return DRN_FWRA_PARSE_E_FORMAT;
    }
    if (!ended || depth != 0u) return DRN_FWRA_PARSE_E_FORMAT;
    if (!add_bytes(message, capacity, &used, fit_data + off_strings + cfg->hashed_strings_start,
                   cfg->hashed_strings_size)) return DRN_FWRA_PARSE_E_RESOURCE;
    result->signature_present = 1u;
    result->image_hashes_valid = 1u;
    result->signed_message_size = used;
    for (i = 0u; i < sizeof(result->configuration); ++i) result->configuration[i] = cfg->name[i];
    for (i = 0u; i < sizeof(result->algorithm); ++i) result->algorithm[i] = cfg->signature_algo[i];
    for (i = 0u; i < sizeof(result->key_name_hint); ++i) result->key_name_hint[i] = cfg->key_name_hint[i];
    *message_size = used;
    return DRN_FWRA_PARSE_OK;
}

drn_fwra_parse_status_t drn_fwra_fit_build_signed_message(
    const uint8_t *fit, size_t fit_size, const char *configuration,
    uint8_t *message, size_t message_capacity, size_t *message_size,
    drn_fwra_fit_verify_result_t *result)
{
    return drn_fwra_fit_build_signed_message_ex(
        fit, fit_size, configuration, NULL, NULL,
        message, message_capacity, message_size, result);
}

drn_fwra_parse_status_t drn_fwra_fit_verify_configuration_ex(
    const uint8_t *fit, size_t fit_size, const char *configuration,
    drn_fwra_fit_signature_verify_fn verify, void *verify_context,
    drn_fwra_fit_hash_fn hash, void *hash_context,
    uint8_t *message_scratch, size_t message_capacity,
    drn_fwra_fit_verify_result_t *result)
{
    drn_fwra_fit_result_t parsed;
    drn_fwra_fit_verify_result_t local;
    int idx; size_t message_size = 0u;
    drn_fwra_parse_status_t rc;
    if (!fit || !verify || !message_scratch || !result) return DRN_FWRA_PARSE_E_ARGUMENT;
    rc = drn_fwra_fit_audit_ex(fit, fit_size, hash, hash_context, &parsed);
    if (rc != DRN_FWRA_PARSE_OK) return rc;
    idx = selected_config_index(&parsed, configuration);
    if (idx < 0) return DRN_FWRA_PARSE_E_FORMAT;
    rc = drn_fwra_fit_build_signed_message_ex(fit, fit_size, parsed.configs[idx].name,
                                              hash, hash_context,
                                              message_scratch, message_capacity,
                                              &message_size, &local);
    if (rc != DRN_FWRA_PARSE_OK) return rc;
    if (!verify(verify_context, parsed.configs[idx].signature_algo,
                parsed.configs[idx].has_padding ? parsed.configs[idx].signature_padding : "pkcs-1.5",
                parsed.configs[idx].has_key_name_hint ? parsed.configs[idx].key_name_hint : "",
                parsed.configs[idx].signature_value, parsed.configs[idx].signature_value_size,
                message_scratch, message_size)) return DRN_FWRA_PARSE_E_CALLBACK;
    local.signature_verified = 1u;
    *result = local;
    return DRN_FWRA_PARSE_OK;
}


drn_fwra_parse_status_t drn_fwra_fit_verify_configuration(
    const uint8_t *fit, size_t fit_size, const char *configuration,
    drn_fwra_fit_signature_verify_fn verify, void *verify_context,
    uint8_t *message_scratch, size_t message_capacity,
    drn_fwra_fit_verify_result_t *result)
{
    return drn_fwra_fit_verify_configuration_ex(
        fit, fit_size, configuration, verify, verify_context, NULL, NULL,
        message_scratch, message_capacity, result);
}
