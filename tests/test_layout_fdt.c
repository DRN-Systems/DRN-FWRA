#include "drn_fwra_layout_fdt.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned failures;
#define CHECK(x) do { if (!(x)) { (void)printf("FAIL:%d: %s\n", __LINE__, #x); ++failures; } } while (0)

typedef struct builder {
    uint8_t blob[4096];
    uint8_t strings[512];
    size_t pos;
    size_t strings_size;
} builder_t;

static void be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}

static void token(builder_t *b, uint32_t v)
{
    be32(b->blob + b->pos, v); b->pos += 4u;
}

static void be64(uint8_t *p, uint64_t v)
{
    be32(p, (uint32_t)(v >> 32));
    be32(p + 4u, (uint32_t)v);
}

static void set_reg(uint8_t *reg, uint32_t cells, uint64_t offset, uint64_t size)
{
    if (cells == 1u) {
        be32(reg, (uint32_t)offset);
        be32(reg + 4u, (uint32_t)size);
    } else {
        be64(reg, offset);
        be64(reg + 8u, size);
    }
}

static void align4(builder_t *b)
{
    while ((b->pos & 3u) != 0u) b->blob[b->pos++] = 0u;
}

static void node(builder_t *b, uint32_t t, const char *name)
{
    size_t n = strlen(name);
    token(b, t); memcpy(b->blob + b->pos, name, n + 1u); b->pos += n + 1u; align4(b);
}

static uint32_t name_offset(builder_t *b, const char *name)
{
    size_t pos = 0u, n = strlen(name);
    while (pos < b->strings_size) {
        size_t old = strlen((const char *)b->strings + pos);
        if (old == n && memcmp(b->strings + pos, name, n) == 0) return (uint32_t)pos;
        pos += old + 1u;
    }
    if (b->strings_size + n + 1u > sizeof(b->strings)) return UINT32_MAX;
    { uint32_t off = (uint32_t)b->strings_size;
      memcpy(b->strings + b->strings_size, name, n + 1u); b->strings_size += n + 1u; return off; }
}

static void prop(builder_t *b, const char *name, const void *value, size_t size)
{
    uint32_t off = name_offset(b, name);
    token(b, 3u); be32(b->blob + b->pos, (uint32_t)size);
    be32(b->blob + b->pos + 4u, off); b->pos += 8u;
    if (size != 0u) memcpy(b->blob + b->pos, value, size);
    b->pos += size; align4(b);
}

static void prop_string(builder_t *b, const char *name, const char *value)
{
    prop(b, name, value, strlen(value) + 1u);
}

static void prop_cell(builder_t *b, const char *name, uint32_t value)
{
    uint8_t v[4]; be32(v, value); prop(b, name, v, sizeof(v));
}

static void build_tree(builder_t *b, uint32_t cells)
{
    uint8_t reg[16];
    size_t struct_off = 56u, strings_off, total;
    memset(b, 0, sizeof(*b)); b->pos = struct_off;
    node(b, 1u, "");
    node(b, 1u, "flash@0");
    node(b, 1u, "partitions");
    prop_string(b, "compatible", "fixed-partitions");
    prop_cell(b, "#address-cells", cells);
    prop_cell(b, "#size-cells", cells);

    node(b, 1u, "boot-a@0");
    prop_string(b, "label", "boot-a");
    set_reg(reg, cells, 0u, 0x2000u); prop(b, "reg", reg, (size_t)cells * 8u);
    prop_string(b, "drn,component-id", "bootloader-a");
    prop_string(b, "drn,slot-group", "boot");
    prop_string(b, "drn,slot", "A");
    prop(b, "drn,required", NULL, 0u);
    token(b, 2u);

    node(b, 1u, "boot-b@2000");
    prop_string(b, "label", "boot-b");
    set_reg(reg, cells, 0x2000u, 0x2000u); prop(b, "reg", reg, (size_t)cells * 8u);
    prop_string(b, "drn,component-id", "bootloader-b");
    prop_string(b, "drn,slot-group", "boot");
    prop_string(b, "drn,slot", "B");
    token(b, 2u);

    node(b, 1u, "app@4000");
    prop_string(b, "label", "app");
    set_reg(reg, cells, 0x4000u, 0xc000u); prop(b, "reg", reg, (size_t)cells * 8u);
    prop_string(b, "drn,component-id", "application");
    prop_cell(b, "drn,alignment", 0x1000u);
    prop_cell(b, "drn,erase-block-size", 0x1000u);
    token(b, 2u);

    token(b, 2u);
    token(b, 2u);
    token(b, 2u);
    token(b, 9u);
    align4(b);
    strings_off = b->pos;
    memcpy(b->blob + strings_off, b->strings, b->strings_size);
    total = strings_off + b->strings_size;
    be32(b->blob, DRN_FWRA_FDT_MAGIC);
    be32(b->blob + 4u, (uint32_t)total);
    be32(b->blob + 8u, (uint32_t)struct_off);
    be32(b->blob + 12u, (uint32_t)strings_off);
    be32(b->blob + 16u, 40u);
    be32(b->blob + 20u, 17u);
    be32(b->blob + 24u, 16u);
    be32(b->blob + 28u, 0u);
    be32(b->blob + 32u, (uint32_t)b->strings_size);
    be32(b->blob + 36u, (uint32_t)(strings_off - struct_off));
}

static void test_extract_and_audit(void)
{
    builder_t b;
    drn_fwra_layout_fdt_workspace_t *ws = NULL;
    drn_fwra_layout_t layout;
    drn_fwra_layout_report_t report;
    drn_fwra_fdt_summary_t summary;
    build_tree(&b, 1u);
    ws = (drn_fwra_layout_fdt_workspace_t *)malloc(sizeof(*ws));
    CHECK(ws != NULL); if (ws == NULL) return;
    {
        drn_fwra_parse_status_t st = drn_fwra_layout_from_fdt(b.blob, (size_t)((b.blob[4] << 24) |
              (b.blob[5] << 16) | (b.blob[6] << 8) | b.blob[7]),
              "dt-fixed-v1", 0x10000u,
              DRN_FWRA_LAYOUT_F_REQUIRE_AB_PAIRS | DRN_FWRA_LAYOUT_F_REJECT_GAPS,
              ws, &layout, &summary);
        if (st != DRN_FWRA_PARSE_OK) {
            (void)printf("layout_from_fdt status=%d\n", (int)st);
            ++failures; free(ws); return;
        }
    }
    CHECK(layout.partition_count == 3u);
    CHECK(strcmp(layout.partitions[0].partition_id, "boot-a") == 0);
    CHECK(layout.partitions[0].offset == 0u && layout.partitions[0].size == 0x2000u);
    CHECK(layout.partitions[0].slot == DRN_FWRA_SLOT_A);
    CHECK(strcmp(layout.partitions[1].slot_group, "boot") == 0);
    CHECK(strcmp(layout.partitions[2].component_id, "application") == 0);
    CHECK(drn_fwra_audit_flash_layout(&layout, NULL, &report) == DRN_FWRA_OK);
    CHECK(report.layout_valid == 1u && report.error_count == 0u);
    /* Leading and trailing gaps are deliberately ignored; internal gaps are not. */
    ws->partitions[0].offset = 0x1000u;
    ws->partitions[1].offset = 0x3000u;
    ws->partitions[2].offset = 0x5000u;
    ws->partitions[2].size = 0x8000u;
    CHECK(drn_fwra_audit_flash_layout(&layout, NULL, &report) == DRN_FWRA_OK);
    CHECK(report.layout_valid == 1u);
    ws->partitions[2].offset = 0x6000u;
    CHECK(drn_fwra_audit_flash_layout(&layout, NULL, &report) == DRN_FWRA_OK);
    CHECK(report.layout_valid == 0u);
    CHECK(report.finding_count != 0u && report.findings[0].code == DRN_FWRA_LAYOUT_F_GAP);

    /* Exercise 64-bit offset/size decoding through two-cell reg tuples. */
    build_tree(&b, 2u);
    {
        size_t fdt_size = ((size_t)b.blob[4] << 24) | ((size_t)b.blob[5] << 16) |
                          ((size_t)b.blob[6] << 8) | (size_t)b.blob[7];
        CHECK(drn_fwra_layout_from_fdt(b.blob, fdt_size, "dt-fixed-64", 0x10000u,
              DRN_FWRA_LAYOUT_F_REQUIRE_AB_PAIRS, ws, &layout, &summary) == DRN_FWRA_PARSE_OK);
        CHECK(layout.partition_count == 3u);
        CHECK(layout.partitions[2].offset == 0x4000u && layout.partitions[2].size == 0xc000u);
        CHECK(drn_fwra_audit_flash_layout(&layout, NULL, &report) == DRN_FWRA_OK);
        CHECK(report.layout_valid == 1u);
    }
    free(ws);
}

int main(void)
{
    test_extract_and_audit();
    if (failures != 0u) return 1;
    (void)puts("DRN-FWRA Device Tree layout adapter: all tests passed");
    return 0;
}
