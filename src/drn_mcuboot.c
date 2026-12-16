#include "drn_fwra_formats.h"
#include "drn_fwra.h"

#define TLV_KEYHASH 0x01u
#define TLV_PUBKEY 0x02u
#define TLV_SHA256 0x10u
#define TLV_SHA384 0x11u
#define TLV_SHA512 0x12u
#define TLV_RSA2048_PSS 0x20u
#define TLV_ECDSA224 0x21u
#define TLV_ECDSA_SIG 0x22u
#define TLV_RSA3072_PSS 0x23u
#define TLV_ED25519 0x24u
#define TLV_SIG_PURE 0x25u
#define TLV_ENC_RSA2048 0x30u
#define TLV_ENC_KW 0x31u
#define TLV_ENC_EC256 0x32u
#define TLV_ENC_X25519 0x33u
#define TLV_ENC_X25519_SHA512 0x34u
#define TLV_DEPENDENCY 0x40u
#define TLV_SEC_CNT 0x50u
#define TLV_BOOT_RECORD 0x60u
#define TLV_DECOMP_SIZE 0x70u
#define TLV_DECOMP_SHA 0x71u
#define TLV_DECOMP_SIGNATURE 0x72u
#define TLV_COMP_DEC_SIZE 0x73u

static uint16_t rd_le16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}
static uint32_t rd_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static int range_ok(size_t off, size_t len, size_t total) {
    return off <= total && len <= total - off;
}
static int known_tlv(uint16_t type) {
    switch (type) {
    case TLV_KEYHASH: case TLV_PUBKEY: case TLV_SHA256: case TLV_SHA384:
    case TLV_SHA512: case TLV_RSA2048_PSS: case TLV_ECDSA224:
    case TLV_ECDSA_SIG: case TLV_RSA3072_PSS: case TLV_ED25519:
    case TLV_SIG_PURE: case TLV_ENC_RSA2048: case TLV_ENC_KW:
    case TLV_ENC_EC256: case TLV_ENC_X25519: case TLV_ENC_X25519_SHA512:
    case TLV_DEPENDENCY: case TLV_SEC_CNT: case TLV_BOOT_RECORD:
    case TLV_DECOMP_SIZE: case TLV_DECOMP_SHA: case TLV_DECOMP_SIGNATURE:
    case TLV_COMP_DEC_SIZE:
        return 1;
    default:
        /* MCUboot reserves vendor TLV ranges xxA0-xxFF. */
        return (type & 0x00ffu) >= 0x00a0u && (type & 0x00ffu) <= 0x00ffu;
    }
}
static int is_signature_tlv(uint16_t type) {
    return type == TLV_RSA2048_PSS || type == TLV_ECDSA224 ||
           type == TLV_ECDSA_SIG || type == TLV_RSA3072_PSS ||
           type == TLV_ED25519;
}

static drn_fwra_parse_status_t parse_tlv_region(
    const uint8_t *buf, size_t total, size_t off, size_t expected_size,
    uint16_t expected_magic, int protected_region,
    drn_fwra_mcuboot_image_t *out)
{
    size_t pos, end;
    uint16_t declared;
    if (!range_ok(off, 4u, total)) return DRN_FWRA_PARSE_E_TRUNCATED;
    if (rd_le16(buf + off) != expected_magic) return DRN_FWRA_PARSE_E_MAGIC;
    declared = rd_le16(buf + off + 2u);
    if (declared < 4u || (size_t)declared != expected_size ||
        !range_ok(off, (size_t)declared, total)) return DRN_FWRA_PARSE_E_RANGE;
    pos = off + 4u;
    end = off + (size_t)declared;
    while (pos < end) {
        uint16_t type, len;
        const uint8_t *value;
        if (!range_ok(pos, 4u, end)) return DRN_FWRA_PARSE_E_TRUNCATED;
        type = rd_le16(buf + pos);
        len = rd_le16(buf + pos + 2u);
        pos += 4u;
        if (!range_ok(pos, (size_t)len, end)) return DRN_FWRA_PARSE_E_RANGE;
        value = buf + pos;
        if (protected_region) out->protected_tlv_count++;
        else out->unprotected_tlv_count++;

        if (type == TLV_SHA256) {
            if (protected_region || len != DRN_FWRA_SHA256_SIZE || out->has_sha256) {
                out->audit_flags |= DRN_FWRA_MCUBOOT_AUDIT_DUPLICATE_CRITICAL;
            } else {
                uint8_t digest[DRN_FWRA_SHA256_SIZE];
                size_t signed_size = (size_t)out->header_size + out->payload_size +
                                     (size_t)out->protected_tlv_size;
                out->has_sha256 = 1u;
                if (!range_ok(0u, signed_size, total)) return DRN_FWRA_PARSE_E_RANGE;
                drn_fwra_sha256(buf, signed_size, digest);
                out->sha256_matches = (uint8_t)(
                    digest[0] == value[0] && digest[1] == value[1] &&
                    digest[2] == value[2] && digest[3] == value[3] &&
                    digest[4] == value[4] && digest[5] == value[5] &&
                    digest[6] == value[6] && digest[7] == value[7] &&
                    digest[8] == value[8] && digest[9] == value[9] &&
                    digest[10] == value[10] && digest[11] == value[11] &&
                    digest[12] == value[12] && digest[13] == value[13] &&
                    digest[14] == value[14] && digest[15] == value[15] &&
                    digest[16] == value[16] && digest[17] == value[17] &&
                    digest[18] == value[18] && digest[19] == value[19] &&
                    digest[20] == value[20] && digest[21] == value[21] &&
                    digest[22] == value[22] && digest[23] == value[23] &&
                    digest[24] == value[24] && digest[25] == value[25] &&
                    digest[26] == value[26] && digest[27] == value[27] &&
                    digest[28] == value[28] && digest[29] == value[29] &&
                    digest[30] == value[30] && digest[31] == value[31]);
                if (!out->sha256_matches)
                    out->audit_flags |= DRN_FWRA_MCUBOOT_AUDIT_HASH_MISMATCH;
            }
        } else if (type == TLV_KEYHASH) {
            if (out->has_keyhash || len == 0u)
                out->audit_flags |= DRN_FWRA_MCUBOOT_AUDIT_DUPLICATE_CRITICAL;
            out->has_keyhash = 1u;
        } else if (is_signature_tlv(type)) {
            out->has_signature = 1u;
            out->signature_tlv_count++;
        } else if (type == TLV_SEC_CNT) {
            if (out->has_security_counter) {
                out->audit_flags |= DRN_FWRA_MCUBOOT_AUDIT_COUNTER_DUPLICATE;
            } else if (len != 4u) {
                out->audit_flags |= DRN_FWRA_MCUBOOT_AUDIT_COUNTER_MALFORMED;
            } else {
                out->security_counter = rd_le32(value);
                out->has_security_counter = 1u;
                out->security_counter_protected = (uint8_t)(protected_region != 0);
                if (!protected_region)
                    out->audit_flags |= DRN_FWRA_MCUBOOT_AUDIT_COUNTER_UNPROTECTED;
            }
        } else if (!known_tlv(type)) {
            out->audit_flags |= DRN_FWRA_MCUBOOT_AUDIT_UNKNOWN_TLV;
        }
        pos += (size_t)len;
    }
    return pos == end ? DRN_FWRA_PARSE_OK : DRN_FWRA_PARSE_E_FORMAT;
}

drn_fwra_parse_status_t drn_fwra_mcuboot_parse(
    const uint8_t *image, size_t image_size,
    drn_fwra_mcuboot_image_t *out)
{
    size_t payload_end, protected_end, unprot_off, extent;
    uint16_t protected_size;
    drn_fwra_parse_status_t st;
    uint8_t *clear;
    size_t i;
    if (!image || !out) return DRN_FWRA_PARSE_E_ARGUMENT;
    clear = (uint8_t *)out;
    for (i = 0u; i < sizeof(*out); ++i) clear[i] = 0u;
    if (image_size < DRN_FWRA_MCUBOOT_HEADER_MIN) return DRN_FWRA_PARSE_E_TRUNCATED;
    if (rd_le32(image) != DRN_FWRA_MCUBOOT_MAGIC) return DRN_FWRA_PARSE_E_MAGIC;

    out->load_address = rd_le32(image + 4u);
    out->header_size = rd_le16(image + 8u);
    protected_size = rd_le16(image + 10u);
    out->protected_tlv_size = protected_size;
    out->image_size = rd_le32(image + 12u);
    out->image_flags = rd_le32(image + 16u);
    out->version_major = image[20u];
    out->version_minor = image[21u];
    out->version_revision = rd_le16(image + 22u);
    out->version_build = rd_le32(image + 24u);

    if (out->header_size < DRN_FWRA_MCUBOOT_HEADER_MIN ||
        !range_ok(0u, (size_t)out->header_size, image_size))
        return DRN_FWRA_PARSE_E_RANGE;
    out->payload_offset = (size_t)out->header_size;
    out->payload_size = (size_t)out->image_size;
    if (!range_ok(out->payload_offset, out->payload_size, image_size))
        return DRN_FWRA_PARSE_E_RANGE;
    payload_end = out->payload_offset + out->payload_size;
    out->protected_tlv_offset = payload_end;
    out->has_protected_tlvs = (uint8_t)(protected_size != 0u);

    if (protected_size != 0u) {
        st = parse_tlv_region(image, image_size, payload_end,
                              (size_t)protected_size,
                              DRN_FWRA_MCUBOOT_TLV_PROT, 1, out);
        if (st != DRN_FWRA_PARSE_OK) return st;
        protected_end = payload_end + (size_t)protected_size;
    } else {
        protected_end = payload_end;
    }
    unprot_off = protected_end;
    out->unprotected_tlv_offset = unprot_off;
    if (!range_ok(unprot_off, 4u, image_size)) return DRN_FWRA_PARSE_E_TRUNCATED;
    if (rd_le16(image + unprot_off) != DRN_FWRA_MCUBOOT_TLV_INFO)
        return DRN_FWRA_PARSE_E_MAGIC;
    {
        uint16_t unprot_size = rd_le16(image + unprot_off + 2u);
        if (unprot_size < 4u || !range_ok(unprot_off, (size_t)unprot_size, image_size))
            return DRN_FWRA_PARSE_E_RANGE;
        st = parse_tlv_region(image, image_size, unprot_off,
                              (size_t)unprot_size,
                              DRN_FWRA_MCUBOOT_TLV_INFO, 0, out);
        if (st != DRN_FWRA_PARSE_OK) return st;
        extent = unprot_off + (size_t)unprot_size;
    }
    out->total_image_extent = extent;
    if (!out->has_sha256)
        out->audit_flags |= DRN_FWRA_MCUBOOT_AUDIT_HASH_MISSING;
    if (out->has_signature && !out->has_keyhash)
        out->audit_flags |= DRN_FWRA_MCUBOOT_AUDIT_KEYHASH_MISSING;
    if (!out->has_security_counter)
        out->audit_flags |= DRN_FWRA_MCUBOOT_AUDIT_COUNTER_MISSING;
    return DRN_FWRA_PARSE_OK;
}
