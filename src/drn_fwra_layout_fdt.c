#include "drn_fwra_layout_fdt.h"

#define FDT_PROP_SEEN_LABEL       (1u << 0)
#define FDT_PROP_SEEN_REG         (1u << 1)
#define FDT_PROP_SEEN_COMPONENT   (1u << 2)
#define FDT_PROP_SEEN_SLOT_GROUP  (1u << 3)
#define FDT_PROP_SEEN_SLOT        (1u << 4)
#define FDT_PROP_SEEN_REQUIRED    (1u << 5)
#define FDT_PROP_SEEN_RECOVERY    (1u << 6)
#define FDT_PROP_SEEN_ALIGNMENT   (1u << 7)
#define FDT_PROP_SEEN_ERASE       (1u << 8)
#define FDT_PROP_SEEN_ADDR_CELLS  (1u << 9)
#define FDT_PROP_SEEN_SIZE_CELLS  (1u << 10)

typedef struct find_ctx {
    char path[DRN_FWRA_FDT_MAX_PATH];
    unsigned matches;
} find_ctx_t;

typedef struct parse_ctx {
    drn_fwra_layout_fdt_workspace_t *ws;
    char container_path[DRN_FWRA_FDT_MAX_PATH];
    char active_path[DRN_FWRA_FDT_MAX_PATH];
    uint32_t seen_container;
    uint32_t addr_cells;
    uint32_t size_cells;
    uint32_t active_seen;
    size_t active_index;
    int have_addr_cells;
    int have_size_cells;
    int active;
    int error;
} parse_ctx_t;

static size_t text_len(const char *s)
{
    size_t n = 0u;
    while (s[n] != '\0') ++n;
    return n;
}

static int text_eq(const char *a, const char *b)
{
    size_t i = 0u;
    if (a == NULL || b == NULL) return 0;
    while (a[i] != '\0' && b[i] != '\0' && a[i] == b[i]) ++i;
    return a[i] == '\0' && b[i] == '\0';
}

static int path_eq(const char *a, const char *b)
{
    return text_eq(a, b);
}

static int is_direct_child(const char *path, const char *parent)
{
    size_t n;
    if (path == NULL || parent == NULL) return 0;
    n = text_len(parent);
    if (n == 0u) return 0;
    if (path[0] == '\0') return 0;
    for (size_t i = 0u; i < n; ++i)
        if (path[i] == '\0' || path[i] != parent[i]) return 0;
    if (path[n] != '/') return 0;
    if (path[n + 1u] == '\0') return 0;
    for (size_t i = n + 1u; path[i] != '\0'; ++i) if (path[i] == '/') return 0;
    return 1;
}

static int copy_dt_string(char *dst, size_t capacity,
                          const uint8_t *value, size_t value_size)
{
    size_t n;
    if (value == NULL || value_size < 2u) return 0;
    for (n = 0u; n < value_size && value[n] != 0u; ++n) { }
    if (n == 0u || n == value_size || n >= capacity) return 0;
    for (size_t i = 0u; i < n; ++i) dst[i] = (char)value[i];
    dst[n] = '\0';
    /* String properties used by this adapter must contain exactly one string. */
    if (n + 1u != value_size) return 0;
    return 1;
}

static uint32_t be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint64_t read_cells(const uint8_t *p, uint32_t cells)
{
    if (cells == 1u) return be32(p);
    return ((uint64_t)be32(p) << 32) | be32(p + 4u);
}

static int compatible_fixed_partitions(const uint8_t *v, size_t n)
{
    size_t pos = 0u;
    if (v == NULL || n == 0u) return 0;
    while (pos < n) {
        size_t len = 0u;
        while (pos + len < n && v[pos + len] != 0u) ++len;
        if (pos + len >= n || len == 0u) return 0;
        if (len == sizeof("fixed-partitions") - 1u) {
            size_t i;
            for (i = 0u; i < len; ++i)
                if (v[pos + i] != (uint8_t)"fixed-partitions"[i]) break;
            if (i == len) return 1;
        }
        pos += len + 1u;
    }
    return 0;
}

static int find_container(void *opaque, const drn_fwra_fdt_event_t *event)
{
    find_ctx_t *ctx = (find_ctx_t *)opaque;
    if (event->kind == DRN_FWRA_FDT_PROPERTY && text_eq(event->name, "compatible") &&
        compatible_fixed_partitions(event->value, event->value_size)) {
        size_t n = text_len(event->path);
        if (n >= sizeof(ctx->path) || ++ctx->matches != 1u) return 0;
        for (size_t i = 0u; i <= n; ++i) ctx->path[i] = event->path[i];
    }
    return 1;
}

static int parse_partition_property(parse_ctx_t *ctx,
                                    const drn_fwra_fdt_event_t *event)
{
    drn_fwra_partition_t *p = &ctx->ws->partitions[ctx->active_index];
    uint32_t bit = 0u;
    if (text_eq(event->name, "label")) {
        bit = FDT_PROP_SEEN_LABEL;
        if ((ctx->active_seen & bit) != 0u ||
            !copy_dt_string(ctx->ws->partition_ids[ctx->active_index],
                            DRN_FWRA_LAYOUT_FDT_MAX_TEXT, event->value, event->value_size)) return 0;
        p->partition_id = ctx->ws->partition_ids[ctx->active_index];
    } else if (text_eq(event->name, "reg")) {
        uint32_t cells = ctx->addr_cells + ctx->size_cells;
        uint64_t offset, size;
        bit = FDT_PROP_SEEN_REG;
        if ((ctx->active_seen & bit) != 0u || cells < 2u || cells > 4u ||
            event->value_size != (size_t)cells * 4u) return 0;
        offset = read_cells(event->value, ctx->addr_cells);
        size = read_cells(event->value + (size_t)ctx->addr_cells * 4u, ctx->size_cells);
        p->offset = offset; p->size = size;
    } else if (text_eq(event->name, "drn,component-id")) {
        bit = FDT_PROP_SEEN_COMPONENT;
        if ((ctx->active_seen & bit) != 0u ||
            !copy_dt_string(ctx->ws->component_ids[ctx->active_index],
                            DRN_FWRA_LAYOUT_FDT_MAX_TEXT, event->value, event->value_size)) return 0;
        p->component_id = ctx->ws->component_ids[ctx->active_index];
    } else if (text_eq(event->name, "drn,slot-group")) {
        bit = FDT_PROP_SEEN_SLOT_GROUP;
        if ((ctx->active_seen & bit) != 0u ||
            !copy_dt_string(ctx->ws->slot_groups[ctx->active_index],
                            DRN_FWRA_LAYOUT_FDT_MAX_TEXT, event->value, event->value_size)) return 0;
        p->slot_group = ctx->ws->slot_groups[ctx->active_index];
    } else if (text_eq(event->name, "drn,slot")) {
        char slot[8];
        bit = FDT_PROP_SEEN_SLOT;
        if ((ctx->active_seen & bit) != 0u ||
            !copy_dt_string(slot, sizeof(slot), event->value, event->value_size)) return 0;
        if (text_eq(slot, "A") || text_eq(slot, "a")) p->slot = DRN_FWRA_SLOT_A;
        else if (text_eq(slot, "B") || text_eq(slot, "b")) p->slot = DRN_FWRA_SLOT_B;
        else return 0;
    } else if (text_eq(event->name, "drn,required")) {
        bit = FDT_PROP_SEEN_REQUIRED;
        if ((ctx->active_seen & bit) != 0u || event->value_size != 0u) return 0;
        p->flags |= DRN_FWRA_PARTITION_F_REQUIRED;
    } else if (text_eq(event->name, "drn,recovery")) {
        bit = FDT_PROP_SEEN_RECOVERY;
        if ((ctx->active_seen & bit) != 0u || event->value_size != 0u) return 0;
        p->flags |= DRN_FWRA_PARTITION_F_RECOVERY;
    } else if (text_eq(event->name, "drn,alignment")) {
        bit = FDT_PROP_SEEN_ALIGNMENT;
        if ((ctx->active_seen & bit) != 0u || event->value_size != 4u) return 0;
        p->alignment = be32(event->value);
    } else if (text_eq(event->name, "drn,erase-block-size")) {
        bit = FDT_PROP_SEEN_ERASE;
        if ((ctx->active_seen & bit) != 0u || event->value_size != 4u) return 0;
        p->erase_block_size = be32(event->value);
    } else {
        return 1; /* Unknown properties are not interpreted by this adapter. */
    }
    ctx->active_seen |= bit;
    return 1;
}

static int parse_container(void *opaque, const drn_fwra_fdt_event_t *event)
{
    parse_ctx_t *ctx = (parse_ctx_t *)opaque;
    if (event->kind == DRN_FWRA_FDT_PROPERTY && path_eq(event->path, ctx->container_path)) {
        uint32_t bit = 0u;
        if (text_eq(event->name, "#address-cells")) {
            bit = FDT_PROP_SEEN_ADDR_CELLS;
            if ((ctx->seen_container & bit) != 0u || event->value_size != 4u) return 0;
            ctx->addr_cells = be32(event->value);
            if (ctx->addr_cells < 1u || ctx->addr_cells > 2u) return 0;
            ctx->have_addr_cells = 1;
        } else if (text_eq(event->name, "#size-cells")) {
            bit = FDT_PROP_SEEN_SIZE_CELLS;
            if ((ctx->seen_container & bit) != 0u || event->value_size != 4u) return 0;
            ctx->size_cells = be32(event->value);
            if (ctx->size_cells < 1u || ctx->size_cells > 2u) return 0;
            ctx->have_size_cells = 1;
        }
        ctx->seen_container |= bit;
        return 1;
    }
    if (event->kind == DRN_FWRA_FDT_NODE_BEGIN && is_direct_child(event->path, ctx->container_path)) {
        drn_fwra_partition_t *p;
        size_t i, n;
        if (ctx->active || ctx->ws->partition_count >= DRN_FWRA_LAYOUT_MAX_PARTITIONS) return 0;
        i = ctx->ws->partition_count++;
        p = &ctx->ws->partitions[i];
        for (size_t k = 0u; k < sizeof(*p); ++k) ((uint8_t *)p)[k] = 0u;
        p->slot = DRN_FWRA_NO_SLOT;
        n = text_len(event->name);
        if (n == 0u || n >= DRN_FWRA_LAYOUT_FDT_MAX_TEXT ||
            n >= sizeof(ctx->active_path)) return 0;
        for (size_t k = 0u; k <= n; ++k) ctx->ws->partition_ids[i][k] = event->name[k];
        p->partition_id = ctx->ws->partition_ids[i];
        ctx->active_index = i; ctx->active = 1; ctx->active_seen = 0u;
        n = text_len(event->path);
        if (n >= sizeof(ctx->active_path)) return 0;
        for (size_t k = 0u; k <= n; ++k) ctx->active_path[k] = event->path[k];
        return 1;
    }
    if (event->kind == DRN_FWRA_FDT_NODE_BEGIN && ctx->active &&
        is_direct_child(event->path, ctx->active_path)) return 0; /* Nested partitions unsupported. */
    if (event->kind == DRN_FWRA_FDT_PROPERTY && ctx->active && path_eq(event->path, ctx->active_path))
        return parse_partition_property(ctx, event);
    if (event->kind == DRN_FWRA_FDT_NODE_END && ctx->active && path_eq(event->path, ctx->active_path)) {
        if ((ctx->active_seen & FDT_PROP_SEEN_REG) == 0u) return 0;
        ctx->active = 0;
    }
    return 1;
}

drn_fwra_parse_status_t drn_fwra_layout_from_fdt(
    const uint8_t *fdt, size_t fdt_size, const char *layout_id,
    uint64_t device_size, uint32_t layout_flags,
    drn_fwra_layout_fdt_workspace_t *ws, drn_fwra_layout_t *layout,
    drn_fwra_fdt_summary_t *summary)
{
    find_ctx_t find = {{0}, 0u};
    parse_ctx_t ctx;
    drn_fwra_fdt_summary_t first_summary;
    drn_fwra_parse_status_t st;
    size_t i;
    if (fdt == NULL || layout_id == NULL || layout_id[0] == '\0' || device_size == 0u ||
        ws == NULL || layout == NULL || summary == NULL) return DRN_FWRA_PARSE_E_ARGUMENT;
    for (i = 0u; i < sizeof(*ws); ++i) ((uint8_t *)ws)[i] = 0u;
    for (i = 0u; i < sizeof(ctx); ++i) ((uint8_t *)&ctx)[i] = 0u;
    st = drn_fwra_fdt_walk(fdt, fdt_size, find_container, &find, &first_summary);
    if (st != DRN_FWRA_PARSE_OK) return st;
    if (find.matches != 1u) return DRN_FWRA_PARSE_E_FORMAT;
    for (i = 0u; i < sizeof(ctx.container_path); ++i) ctx.container_path[i] = find.path[i];
    ctx.ws = ws;
    ctx.active_index = SIZE_MAX;
    st = drn_fwra_fdt_walk(fdt, fdt_size, parse_container, &ctx, summary);
    if (st != DRN_FWRA_PARSE_OK) return st;
    if (ctx.active || !ctx.have_addr_cells || !ctx.have_size_cells || ws->partition_count == 0u)
        return DRN_FWRA_PARSE_E_FORMAT;
    layout->layout_id = layout_id;
    layout->device_size = device_size;
    layout->partitions = ws->partitions;
    layout->partition_count = ws->partition_count;
    layout->flags = layout_flags;
    return DRN_FWRA_PARSE_OK;
}
