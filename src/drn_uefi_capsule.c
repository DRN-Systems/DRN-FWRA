#include "drn_fwra_uefi.h"

static uint16_t rd16(const uint8_t *p) { return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8)); }
static uint32_t rd32(const uint8_t *p) { return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24); }
static uint64_t rd64(const uint8_t *p) { return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4u) << 32); }
static int all_zero(const uint8_t *p, size_t n) { size_t i; for (i = 0u; i < n; ++i) if (p[i] != 0u) return 0; return 1; }
static int range_ok(size_t total, size_t off, size_t len) { return off <= total && len <= total - off; }

/* EFI_FIRMWARE_MANAGEMENT_CAPSULE_ID_GUID in EFI byte layout. */
static const uint8_t fmp_capsule_guid[16] = {
    0xEDu,0xD5u,0xCBu,0x6Du,0x2Du,0xE8u,0x44u,0x4Cu,
    0xBDu,0xA1u,0x71u,0x94u,0x19u,0x9Au,0xD9u,0x2Au
};

drn_fwra_parse_status_t drn_fwra_uefi_capsule_parse(
    const uint8_t *buf, size_t size, drn_fwra_uefi_capsule_t *out)
{
    size_t i, body_base, fmp_header_size, offsets_bytes, next_min;
    uint32_t cap_size, cap_header, fmp_ver;
    uint16_t drivers, payloads;
    uint32_t item_total;
    if (!buf || !out) return DRN_FWRA_PARSE_E_ARGUMENT;
    for (i = 0u; i < sizeof(*out); ++i) ((uint8_t *)out)[i] = 0u;
    if (size < DRN_FWRA_UEFI_CAPSULE_HEADER_SIZE) return DRN_FWRA_PARSE_E_TRUNCATED;
    for (i = 0u; i < 16u; ++i) out->capsule_guid[i] = buf[i];
    cap_header = rd32(buf + 16u);
    out->header_size = cap_header;
    out->flags = rd32(buf + 20u);
    cap_size = rd32(buf + 24u);
    out->capsule_image_size = cap_size;
    if (cap_header < DRN_FWRA_UEFI_CAPSULE_HEADER_SIZE || cap_header > cap_size ||
        cap_size > size) return DRN_FWRA_PARSE_E_RANGE;
    if ((out->flags & ~7u) != 0u) out->audit_flags |= DRN_FWRA_UEFI_AUDIT_UNKNOWN_CAPSULE_FLAGS;
    if (cap_size < size) out->audit_flags |= DRN_FWRA_UEFI_AUDIT_TRAILING_BYTES;
    for (i = 0u; i < 16u; ++i) if (buf[i] != fmp_capsule_guid[i]) return DRN_FWRA_PARSE_E_MAGIC;
    body_base = (size_t)cap_header;
    if (body_base > (size_t)cap_size || 8u > (size_t)cap_size - body_base)
        return DRN_FWRA_PARSE_E_TRUNCATED;
    fmp_ver = rd32(buf + body_base);
    drivers = rd16(buf + body_base + 4u);
    payloads = rd16(buf + body_base + 6u);
    out->fmp_version = fmp_ver;
    out->embedded_driver_count = drivers;
    out->payload_item_count = payloads;
    if (fmp_ver != 1u) return DRN_FWRA_PARSE_E_FORMAT;
    item_total = (uint32_t)drivers + (uint32_t)payloads;
    if (item_total == 0u || item_total > DRN_FWRA_UEFI_MAX_ITEMS) return DRN_FWRA_PARSE_E_RESOURCE;
    offsets_bytes = (size_t)item_total * 8u;
    if (offsets_bytes > (size_t)cap_size - body_base - 8u) return DRN_FWRA_PARSE_E_TRUNCATED;
    fmp_header_size = 8u + offsets_bytes;
    next_min = fmp_header_size;
    for (i = 0u; i < (size_t)item_total; ++i) {
        uint64_t off64 = rd64(buf + body_base + 8u + i * 8u);
        size_t off, end;
        drn_fwra_uefi_item_t *it = &out->items[i];
        if (off64 > SIZE_MAX) return DRN_FWRA_PARSE_E_RANGE;
        off = (size_t)off64;
        if (off < fmp_header_size || off < next_min || off >= (size_t)cap_size - body_base)
            return DRN_FWRA_PARSE_E_RANGE;
        if (i + 1u < (size_t)item_total) {
            uint64_t next64 = rd64(buf + body_base + 8u + (i + 1u) * 8u);
            if (next64 > SIZE_MAX || next64 <= off64 || next64 > (uint64_t)((size_t)cap_size - body_base))
                return DRN_FWRA_PARSE_E_RANGE;
            end = (size_t)next64;
        } else end = (size_t)cap_size - body_base;
        if (end <= off) return DRN_FWRA_PARSE_E_RANGE;
        it->kind = i < (size_t)drivers ? DRN_FWRA_UEFI_ITEM_DRIVER : DRN_FWRA_UEFI_ITEM_PAYLOAD;
        it->offset = body_base + off;
        it->extent = end - off;
        if (it->kind == DRN_FWRA_UEFI_ITEM_DRIVER) {
            if (it->extent == 0u) out->audit_flags |= DRN_FWRA_UEFI_AUDIT_EMPTY_ITEM;
        } else {
            const uint8_t *p = buf + body_base + off;
            uint32_t ver, image_size, vendor_size;
            size_t image_header_size, consumed;
            if (it->extent < 32u) return DRN_FWRA_PARSE_E_TRUNCATED;
            ver = rd32(p);
            if (ver == 1u) image_header_size = 32u;
            else if (ver == 2u) image_header_size = 40u;
            else if (ver == 3u) image_header_size = 48u;
            else { out->audit_flags |= DRN_FWRA_UEFI_AUDIT_VERSION_UNSUPPORTED; return DRN_FWRA_PARSE_E_FORMAT; }
            if (it->extent < image_header_size) return DRN_FWRA_PARSE_E_TRUNCATED;
            if (!all_zero(p + 21u, 3u)) out->audit_flags |= DRN_FWRA_UEFI_AUDIT_RESERVED_NONZERO;
            it->image_header_version = ver;
            for (size_t j = 0u; j < 16u; ++j) it->update_image_type_id[j] = p[4u + j];
            it->image_index = p[20u];
            image_size = rd32(p + 24u);
            vendor_size = rd32(p + 28u);
            it->image_offset = it->offset + image_header_size;
            it->image_size = image_size;
            consumed = image_header_size;
            if (!range_ok(it->extent, consumed, (size_t)image_size)) return DRN_FWRA_PARSE_E_RANGE;
            consumed += (size_t)image_size;
            it->vendor_code_offset = it->offset + consumed;
            it->vendor_code_size = vendor_size;
            if (!range_ok(it->extent, consumed, (size_t)vendor_size)) return DRN_FWRA_PARSE_E_RANGE;
            consumed += (size_t)vendor_size;
            if (consumed < it->extent && !all_zero(buf + it->offset + consumed, it->extent - consumed))
                out->audit_flags |= DRN_FWRA_UEFI_AUDIT_TRAILING_BYTES;
            if (ver >= 2u) it->hardware_instance = rd64(p + 32u);
            if (ver >= 3u) it->image_capsule_support = rd64(p + 40u);
            if (image_size == 0u) out->audit_flags |= DRN_FWRA_UEFI_AUDIT_EMPTY_ITEM;
        }
        next_min = end;
        out->item_count++;
    }
    return DRN_FWRA_PARSE_OK;
}
