#include "drn_fwra_formats.h"
#include "drn_fwra.h"

#define FIT_HASH_ALGO_MAX 24u

typedef struct fit_hash_work {
    char node_name[DRN_FWRA_FDT_MAX_NAME];
    char algo[FIT_HASH_ALGO_MAX];
    const uint8_t *value;
    size_t value_size;
    uint8_t has_algo;
    uint8_t has_value;
} fit_hash_work_t;

typedef struct fit_image_work {
    const uint8_t *data;
    size_t data_size;
    uint32_t external_offset;
    uint32_t external_size;
    uint32_t seen_mask;
    uint8_t external_kind; /* 1=data-position, 2=data-offset */
    fit_hash_work_t hashes[DRN_FWRA_FIT_MAX_HASHES];
} fit_image_work_t;

typedef struct fit_scan_work {
    drn_fwra_fit_result_t *out;
    fit_image_work_t images[DRN_FWRA_FIT_MAX_IMAGES];
    uint32_t config_seen[DRN_FWRA_FIT_MAX_CONFIGS];
    uint32_t config_signature_seen[DRN_FWRA_FIT_MAX_CONFIGS];
    uint8_t default_seen;
} fit_scan_work_t;

static int text_eq(const char *a, const char *b) {
    size_t i = 0u;
    if (!a || !b) return 0;
    while (a[i] != '\0' && b[i] != '\0' && a[i] == b[i]) ++i;
    return a[i] == '\0' && b[i] == '\0';
}
static int starts_with(const char *s, const char *prefix) {
    size_t i = 0u;
    if (!s || !prefix) return 0;
    while (prefix[i] != '\0') {
        if (s[i] != prefix[i]) return 0;
        ++i;
    }
    return 1;
}
static int copy_cstr_value(char *out, size_t cap, const uint8_t *value, size_t len) {
    size_t i;
    if (!out || !value || len == 0u || value[len - 1u] != 0u || len > cap) return 0;
    for (i = 0u; i + 1u < len; ++i) if (value[i] == 0u) return 0;
    for (i = 0u; i < len; ++i) out[i] = (char)value[i];
    return 1;
}
static int path_direct_child(const char *path, const char *prefix,
                             char *name, size_t name_cap) {
    size_t p = 0u, n = 0u;
    while (prefix[p] != '\0') { if (path[p] != prefix[p]) return 0; ++p; }
    if (path[p] == '\0' || path[p] == '/') return 0;
    while (path[p] != '\0' && path[p] != '/') {
        if (n + 1u >= name_cap) return 0;
        name[n++] = path[p++];
    }
    if (n == 0u || path[p] != '\0') return 0;
    name[n] = '\0';
    return 1;
}
static int path_child_of(const char *path, const char *prefix,
                         char *parent, size_t parent_cap,
                         char *child, size_t child_cap) {
    size_t p = 0u, pn = 0u, cn = 0u;
    while (prefix[p] != '\0') { if (path[p] != prefix[p]) return 0; ++p; }
    while (path[p] != '\0' && path[p] != '/') {
        if (pn + 1u >= parent_cap) return 0;
        parent[pn++] = path[p++];
    }
    if (pn == 0u || path[p] != '/') return 0;
    parent[pn] = '\0'; ++p;
    while (path[p] != '\0' && path[p] != '/') {
        if (cn + 1u >= child_cap) return 0;
        child[cn++] = path[p++];
    }
    if (cn == 0u || path[p] != '\0') return 0;
    child[cn] = '\0';
    return 1;
}
static int string_ref_list(drn_fwra_fit_config_info_t *cfg,
                           const uint8_t *value, size_t value_size) {
    size_t pos = 0u;
    if (!value || value_size == 0u) return 0;
    while (pos < value_size) {
        size_t len = 0u, i;
        while (pos + len < value_size && value[pos + len] != 0u) ++len;
        if (pos + len >= value_size || len == 0u) return 0;
        if (cfg->ref_count >= DRN_FWRA_FIT_MAX_REFS || len >= DRN_FWRA_FDT_MAX_NAME)
            return -1;
        for (i = 0u; i < len; ++i) cfg->refs[cfg->ref_count][i] = (char)value[pos + i];
        cfg->refs[cfg->ref_count][len] = '\0';
        cfg->ref_count++;
        pos += len + 1u;
    }
    return 1;
}
static int find_image(const drn_fwra_fit_result_t *out, const char *name) {
    uint32_t i;
    for (i = 0u; i < out->image_count; ++i)
        if (text_eq(out->images[i].name, name)) return (int)i;
    return -1;
}
static int find_config(const drn_fwra_fit_result_t *out, const char *name) {
    uint32_t i;
    for (i = 0u; i < out->config_count; ++i)
        if (text_eq(out->configs[i].name, name)) return (int)i;
    return -1;
}
static int add_node_name(char *dst, const char *src, size_t cap) {
    size_t i = 0u;
    while (src[i] != '\0') {
        if (i + 1u >= cap) return 0;
        dst[i] = src[i]; ++i;
    }
    dst[i] = '\0';
    return 1;
}
static fit_hash_work_t *find_hash(fit_image_work_t *iw, const char *name) {
    uint32_t i;
    for (i = 0u; i < DRN_FWRA_FIT_MAX_HASHES; ++i)
        if (iw->hashes[i].node_name[0] != '\0' && text_eq(iw->hashes[i].node_name, name))
            return &iw->hashes[i];
    return NULL;
}
static fit_hash_work_t *add_hash(fit_image_work_t *iw, const char *name) {
    uint32_t i;
    for (i = 0u; i < DRN_FWRA_FIT_MAX_HASHES; ++i) {
        if (iw->hashes[i].node_name[0] == '\0') {
            if (!add_node_name(iw->hashes[i].node_name, name, sizeof(iw->hashes[i].node_name)))
                return NULL;
            return &iw->hashes[i];
        }
    }
    return NULL;
}
static int fit_visitor(void *context, const drn_fwra_fdt_event_t *ev) {
    fit_scan_work_t *w = (fit_scan_work_t *)context;
    drn_fwra_fit_result_t *out = w->out;
    char node[DRN_FWRA_FDT_MAX_NAME];
    char parent[DRN_FWRA_FDT_MAX_NAME];
    char child[DRN_FWRA_FDT_MAX_NAME];
    int idx;

    if (ev->kind == DRN_FWRA_FDT_NODE_BEGIN) {
        if (path_direct_child(ev->path, "/images/", node, sizeof(node))) {
            if (out->image_count >= DRN_FWRA_FIT_MAX_IMAGES) {
                out->audit_flags |= DRN_FWRA_FIT_AUDIT_RESOURCE_LIMIT; return 1;
            }
            if (find_image(out, node) >= 0) {
                out->audit_flags |= DRN_FWRA_FIT_AUDIT_DUPLICATE_PROPERTY;
            } else {
                idx = (int)out->image_count++;
                if (!add_node_name(out->images[idx].name, node, sizeof(out->images[idx].name)))
                    out->audit_flags |= DRN_FWRA_FIT_AUDIT_RESOURCE_LIMIT;
            }
        } else if (path_direct_child(ev->path, "/configurations/", node, sizeof(node))) {
            if (out->config_count >= DRN_FWRA_FIT_MAX_CONFIGS) {
                out->audit_flags |= DRN_FWRA_FIT_AUDIT_RESOURCE_LIMIT; return 1;
            }
            if (find_config(out, node) >= 0) {
                out->audit_flags |= DRN_FWRA_FIT_AUDIT_DUPLICATE_PROPERTY;
            } else {
                idx = (int)out->config_count++;
                if (!add_node_name(out->configs[idx].name, node, sizeof(out->configs[idx].name)))
                    out->audit_flags |= DRN_FWRA_FIT_AUDIT_RESOURCE_LIMIT;
            }
        } else if (path_child_of(ev->path, "/images/", parent, sizeof(parent), child, sizeof(child))) {
            idx = find_image(out, parent);
            if (idx >= 0 && starts_with(child, "hash-")) {
                if (!find_hash(&w->images[idx], child) && !add_hash(&w->images[idx], child))
                    out->audit_flags |= DRN_FWRA_FIT_AUDIT_RESOURCE_LIMIT;
            } else if (idx >= 0 && starts_with(child, "signature-")) {
                out->audit_flags |= DRN_FWRA_FIT_AUDIT_SIGNATURE_PRESENT |
                                    DRN_FWRA_FIT_AUDIT_SIGNATURE_UNVERIFIED;
            }
        } else if (path_child_of(ev->path, "/configurations/", parent, sizeof(parent), child, sizeof(child))) {
            idx = find_config(out, parent);
            if (idx >= 0 && starts_with(child, "signature-")) {
                if (out->configs[idx].has_signature)
                    out->audit_flags |= DRN_FWRA_FIT_AUDIT_DUPLICATE_PROPERTY;
                out->configs[idx].has_signature = 1u;
                out->audit_flags |= DRN_FWRA_FIT_AUDIT_SIGNATURE_PRESENT |
                                    DRN_FWRA_FIT_AUDIT_SIGNATURE_UNVERIFIED;
            }
        }
        return 1;
    }
    if (ev->kind != DRN_FWRA_FDT_PROPERTY || !ev->name) return 1;

    /* /images/<image>: direct image properties. */
    if (path_direct_child(ev->path, "/images/", node, sizeof(node))) {
        idx = find_image(out, node);
        if (idx < 0) return 1;
        {
            fit_image_work_t *iw = &w->images[idx];
            drn_fwra_fit_image_info_t *im = &out->images[idx];
            uint32_t bit = 0u;
            if (text_eq(ev->name, "data")) bit = 1u << 0;
            else if (text_eq(ev->name, "data-size")) bit = 1u << 1;
            else if (text_eq(ev->name, "data-offset") || text_eq(ev->name, "data-position")) bit = 1u << 2;
            else if (text_eq(ev->name, "type")) bit = 1u << 3;
            else if (text_eq(ev->name, "arch")) bit = 1u << 4;
            else if (text_eq(ev->name, "os")) bit = 1u << 5;
            else if (text_eq(ev->name, "compression")) bit = 1u << 6;
            if (bit && (iw->seen_mask & bit)) {
                out->audit_flags |= DRN_FWRA_FIT_AUDIT_DUPLICATE_PROPERTY;
                return 1;
            }
            iw->seen_mask |= bit;
            if (text_eq(ev->name, "data")) {
                iw->data = ev->value; iw->data_size = ev->value_size;
                im->has_embedded_data = 1u;
                im->data_size = ev->value_size > UINT32_MAX ? UINT32_MAX : (uint32_t)ev->value_size;
            } else if (text_eq(ev->name, "data-size")) {
                if (ev->value_size != 4u) out->audit_flags |= DRN_FWRA_FIT_AUDIT_EXTERNAL_DATA;
                else iw->external_size = ((uint32_t)ev->value[0] << 24) |
                    ((uint32_t)ev->value[1] << 16) | ((uint32_t)ev->value[2] << 8) | ev->value[3];
            } else if (text_eq(ev->name, "data-position") || text_eq(ev->name, "data-offset")) {
                if (ev->value_size != 4u) out->audit_flags |= DRN_FWRA_FIT_AUDIT_EXTERNAL_DATA;
                else {
                    iw->external_kind = (uint8_t)(text_eq(ev->name, "data-position") ? 1u : 2u);
                    iw->external_offset = ((uint32_t)ev->value[0] << 24) |
                        ((uint32_t)ev->value[1] << 16) | ((uint32_t)ev->value[2] << 8) | ev->value[3];
                    im->has_external_data = 1u;
                }
            } else if (text_eq(ev->name, "type")) im->has_type = 1u;
            else if (text_eq(ev->name, "arch")) im->has_arch = 1u;
            else if (text_eq(ev->name, "os")) im->has_os = 1u;
            else if (text_eq(ev->name, "compression")) im->has_compression = 1u;
        }
        return 1;
    }

    /* /images/<image>/hash-N: hash metadata. */
    if (path_child_of(ev->path, "/images/", parent, sizeof(parent), child, sizeof(child))) {
        idx = find_image(out, parent);
        if (idx >= 0 && starts_with(child, "hash-")) {
            fit_hash_work_t *hw = find_hash(&w->images[idx], child);
            if (!hw) {
                out->audit_flags |= DRN_FWRA_FIT_AUDIT_RESOURCE_LIMIT;
                return 1;
            }
            if (text_eq(ev->name, "algo")) {
                if (hw->has_algo || !copy_cstr_value(hw->algo, sizeof(hw->algo), ev->value, ev->value_size))
                    out->audit_flags |= DRN_FWRA_FIT_AUDIT_DUPLICATE_PROPERTY;
                else hw->has_algo = 1u;
            } else if (text_eq(ev->name, "value")) {
                if (hw->has_value) out->audit_flags |= DRN_FWRA_FIT_AUDIT_DUPLICATE_PROPERTY;
                else { hw->value = ev->value; hw->value_size = ev->value_size; hw->has_value = 1u; }
            }
        } else if (idx >= 0 && starts_with(child, "signature-")) {
            out->audit_flags |= DRN_FWRA_FIT_AUDIT_SIGNATURE_PRESENT |
                                DRN_FWRA_FIT_AUDIT_SIGNATURE_UNVERIFIED;
        }
        return 1;
    }

    /* /configurations/default and configuration references. */
    if (text_eq(ev->path, "/configurations") && text_eq(ev->name, "default")) {
        if (w->default_seen || !copy_cstr_value(out->default_config,
                sizeof(out->default_config), ev->value, ev->value_size))
            out->audit_flags |= DRN_FWRA_FIT_AUDIT_DUPLICATE_PROPERTY;
        else w->default_seen = 1u;
        return 1;
    }
    if (path_direct_child(ev->path, "/configurations/", node, sizeof(node))) {
        idx = find_config(out, node);
        if (idx >= 0) {
            drn_fwra_fit_config_info_t *cfg = &out->configs[idx];
            uint32_t bit = 0u;
            if (text_eq(ev->name, "kernel")) bit = 1u << 0;
            else if (text_eq(ev->name, "fdt")) bit = 1u << 1;
            else if (text_eq(ev->name, "ramdisk")) bit = 1u << 2;
            else if (text_eq(ev->name, "firmware")) bit = 1u << 3;
            else if (text_eq(ev->name, "loadables")) bit = 1u << 4;
            if (bit) {
                int rc;
                if (w->config_seen[idx] & bit) {
                    out->audit_flags |= DRN_FWRA_FIT_AUDIT_DUPLICATE_PROPERTY;
                    return 1;
                }
                w->config_seen[idx] |= bit;
                rc = string_ref_list(cfg, ev->value, ev->value_size);
                if (rc <= 0) out->audit_flags |= (rc < 0) ?
                    DRN_FWRA_FIT_AUDIT_RESOURCE_LIMIT : DRN_FWRA_FIT_AUDIT_DUPLICATE_PROPERTY;
            }
        }
        return 1;
    }

    /* /configurations/<config>/signature-N: signature metadata only. */
    if (path_child_of(ev->path, "/configurations/", parent, sizeof(parent), child, sizeof(child))) {
        idx = find_config(out, parent);
        if (idx >= 0 && starts_with(child, "signature-")) {
            drn_fwra_fit_config_info_t *cfg = &out->configs[idx];
            uint32_t bit = 0u;
            if (text_eq(ev->name, "value")) bit = 1u << 0;
            else if (text_eq(ev->name, "hashed-nodes")) bit = 1u << 1;
            else if (text_eq(ev->name, "hashed-strings")) bit = 1u << 2;
            else if (text_eq(ev->name, "algo")) bit = 1u << 3;
            else if (text_eq(ev->name, "key-name-hint")) bit = 1u << 4;
            else if (text_eq(ev->name, "padding")) bit = 1u << 5;
            if (bit != 0u && (w->config_signature_seen[idx] & bit) != 0u) {
                out->audit_flags |= DRN_FWRA_FIT_AUDIT_DUPLICATE_PROPERTY;
                return 1;
            }
            w->config_signature_seen[idx] |= bit;
            if (bit == (1u << 0)) {
                cfg->has_signature_value = 1u;
                cfg->signature_value = ev->value;
                cfg->signature_value_size = ev->value_size;
            } else if (bit == (1u << 1)) {
                cfg->has_hashed_nodes = 1u;
                if (ev->value_size == 0u || ev->value[ev->value_size - 1u] != 0u)
                    out->audit_flags |= DRN_FWRA_FIT_AUDIT_DUPLICATE_PROPERTY;
            } else if (bit == (1u << 2)) {
                cfg->has_hashed_strings = 1u;
                if (ev->value_size == 8u) {
                    cfg->hashed_strings_start = ((uint32_t)ev->value[0] << 24) |
                        ((uint32_t)ev->value[1] << 16) | ((uint32_t)ev->value[2] << 8) | ev->value[3];
                    cfg->hashed_strings_size = ((uint32_t)ev->value[4] << 24) |
                        ((uint32_t)ev->value[5] << 16) | ((uint32_t)ev->value[6] << 8) | ev->value[7];
                } else out->audit_flags |= DRN_FWRA_FIT_AUDIT_DUPLICATE_PROPERTY;
            } else if (bit == (1u << 3)) {
                if (copy_cstr_value(cfg->signature_algo, sizeof(cfg->signature_algo), ev->value, ev->value_size))
                    cfg->has_signature_algo = 1u;
                else out->audit_flags |= DRN_FWRA_FIT_AUDIT_DUPLICATE_PROPERTY;
            } else if (bit == (1u << 4)) {
                if (copy_cstr_value(cfg->key_name_hint, sizeof(cfg->key_name_hint), ev->value, ev->value_size))
                    cfg->has_key_name_hint = 1u;
                else out->audit_flags |= DRN_FWRA_FIT_AUDIT_DUPLICATE_PROPERTY;
            } else if (bit == (1u << 5)) {
                if (copy_cstr_value(cfg->signature_padding, sizeof(cfg->signature_padding), ev->value, ev->value_size))
                    cfg->has_padding = 1u;
                else out->audit_flags |= DRN_FWRA_FIT_AUDIT_DUPLICATE_PROPERTY;
            }
        }
    }
    return 1;
}

static size_t fit_hash_size(const char *algorithm)
{
    if (text_eq(algorithm, "sha256")) return 32u;
    if (text_eq(algorithm, "sha384")) return 48u;
    if (text_eq(algorithm, "sha512")) return 64u;
    return 0u;
}

drn_fwra_parse_status_t drn_fwra_fit_audit_ex(
    const uint8_t *fit, size_t fit_size,
    drn_fwra_fit_hash_fn hash, void *hash_context,
    drn_fwra_fit_result_t *out)
{
    fit_scan_work_t work;
    drn_fwra_parse_status_t status;
    uint32_t i, h, c;
    size_t j;
    if (!fit || !out) return DRN_FWRA_PARSE_E_ARGUMENT;
    for (j = 0u; j < sizeof(*out); ++j) ((uint8_t *)out)[j] = 0u;
    for (j = 0u; j < sizeof(work); ++j) ((uint8_t *)&work)[j] = 0u;
    work.out = out;
    status = drn_fwra_fdt_walk(fit, fit_size, fit_visitor, &work, &out->fdt);
    if (status != DRN_FWRA_PARSE_OK) return status;

    if (!work.default_seen || out->default_config[0] == '\0')
        out->audit_flags |= DRN_FWRA_FIT_AUDIT_DEFAULT_MISSING;
    if (out->config_count == 0u ||
        (out->default_config[0] != '\0' && find_config(out, out->default_config) < 0))
        out->audit_flags |= DRN_FWRA_FIT_AUDIT_CONFIG_MISSING;

    for (i = 0u; i < out->image_count; ++i) {
        fit_image_work_t *iw = &work.images[i];
        drn_fwra_fit_image_info_t *im = &out->images[i];
        if (im->has_embedded_data && im->has_external_data) {
            out->audit_flags |= DRN_FWRA_FIT_AUDIT_DUPLICATE_PROPERTY;
        } else if (im->has_external_data) {
            uint64_t ext_off = (uint64_t)iw->external_offset;
            if (iw->external_size == 0u) {
                out->audit_flags |= DRN_FWRA_FIT_AUDIT_EXTERNAL_DATA;
            } else {
                if (iw->external_kind == 2u)
                    ext_off += ((uint64_t)out->fdt.total_size + 3u) & ~(uint64_t)3u;
                if (ext_off > (uint64_t)fit_size ||
                    (uint64_t)iw->external_size > (uint64_t)fit_size - ext_off ||
                    ext_off > UINT32_MAX) {
                    out->audit_flags |= DRN_FWRA_FIT_AUDIT_EXTERNAL_DATA;
                } else {
                    iw->data = fit + (size_t)ext_off;
                    iw->data_size = (size_t)iw->external_size;
                    im->external_data_offset = (uint32_t)ext_off;
                    im->data_size = iw->external_size;
                }
            }
        } else if (!im->has_embedded_data) {
            out->audit_flags |= DRN_FWRA_FIT_AUDIT_EXTERNAL_DATA;
        }

        for (h = 0u; h < DRN_FWRA_FIT_MAX_HASHES; ++h) {
            fit_hash_work_t *hw = &iw->hashes[h];
            if (hw->node_name[0] == '\0') continue;
            if (!hw->has_algo || !hw->has_value) {
                out->audit_flags |= DRN_FWRA_FIT_AUDIT_UNSUPPORTED_HASH;
                continue;
            }
            {
                uint8_t digest[64];
                uint8_t diff = 0u;
                size_t expected_size = fit_hash_size(hw->algo);
                size_t digest_size = 0u;
                size_t k;
                int hash_ok = 0;
                if (!iw->data || expected_size == 0u) {
                    out->audit_flags |= DRN_FWRA_FIT_AUDIT_UNSUPPORTED_HASH;
                    continue;
                }
                if (hw->value_size != expected_size) {
                    out->audit_flags |= DRN_FWRA_FIT_AUDIT_HASH_MISMATCH;
                    continue;
                }
                if (hash != NULL) {
                    hash_ok = hash(hash_context, hw->algo, iw->data, iw->data_size,
                                   digest, sizeof(digest), &digest_size);
                } else if (text_eq(hw->algo, "sha256")) {
                    drn_fwra_sha256(iw->data, iw->data_size, digest);
                    digest_size = DRN_FWRA_SHA256_SIZE;
                    hash_ok = 1;
                }
                if (!hash_ok) {
                    out->audit_flags |= DRN_FWRA_FIT_AUDIT_UNSUPPORTED_HASH;
                    continue;
                }
                if (digest_size != expected_size) {
                    out->audit_flags |= DRN_FWRA_FIT_AUDIT_UNSUPPORTED_HASH;
                    continue;
                }
                for (k = 0u; k < expected_size; ++k)
                    diff |= (uint8_t)(digest[k] ^ hw->value[k]);
                if (diff == 0u) {
                    im->verified_hash_count++;
                    if (text_eq(hw->algo, "sha256")) im->verified_sha256_count++;
                } else out->audit_flags |= DRN_FWRA_FIT_AUDIT_HASH_MISMATCH;
            }
        }
        for (h = 0u; h < DRN_FWRA_FIT_MAX_HASHES; ++h)
            if (iw->hashes[h].node_name[0] != '\0') im->hash_count++;
        if (im->hash_count == 0u)
            out->audit_flags |= DRN_FWRA_FIT_AUDIT_IMAGE_NO_HASH;
    }

    for (c = 0u; c < out->config_count; ++c) {
        drn_fwra_fit_config_info_t *cfg = &out->configs[c];
        if (cfg->has_signature)
            out->audit_flags |= DRN_FWRA_FIT_AUDIT_SIGNATURE_PRESENT |
                                DRN_FWRA_FIT_AUDIT_SIGNATURE_UNVERIFIED;
        for (i = 0u; i < cfg->ref_count; ++i)
            if (find_image(out, cfg->refs[i]) < 0)
                out->audit_flags |= DRN_FWRA_FIT_AUDIT_CONFIG_REF_MISSING;
    }
    return DRN_FWRA_PARSE_OK;
}

drn_fwra_parse_status_t drn_fwra_fit_audit(
    const uint8_t *fit, size_t fit_size,
    drn_fwra_fit_result_t *out)
{
    return drn_fwra_fit_audit_ex(fit, fit_size, NULL, NULL, out);
}
