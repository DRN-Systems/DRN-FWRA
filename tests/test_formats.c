#include "drn_fwra_formats.h"
#include "drn_fwra_diff.h"
#include "drn_fwra.h"
#include "drn_fwra_fit_verify.h"
#include <stdio.h>
#include <string.h>

static int failures;
#define CHECK(x) do { if (!(x)) { printf("FAIL:%s:%d: %s\n", __FILE__, __LINE__, #x); failures++; } } while (0)

static void put_be32(uint8_t *p, uint32_t v) {
    p[0]=(uint8_t)(v>>24); p[1]=(uint8_t)(v>>16); p[2]=(uint8_t)(v>>8); p[3]=(uint8_t)v;
}
static void put_le16(uint8_t *p, uint16_t v) { p[0]=(uint8_t)v; p[1]=(uint8_t)(v>>8); }
static void put_le32(uint8_t *p, uint32_t v) {
    p[0]=(uint8_t)v; p[1]=(uint8_t)(v>>8); p[2]=(uint8_t)(v>>16); p[3]=(uint8_t)(v>>24);
}

static void build_mcuboot(uint8_t *b, size_t *n, int protected_area) {
    size_t p = 0u, digest_len;
    uint8_t digest[32];
    memset(b, 0, 160u);
    put_le32(b, DRN_FWRA_MCUBOOT_MAGIC);
    put_le32(b + 4u, 0x08020000u);
    put_le16(b + 8u, 32u);
    put_le16(b + 10u, protected_area ? 12u : 0u);
    put_le32(b + 12u, 4u);
    b[20]=1u; b[21]=2u; put_le16(b + 22u, 3u); put_le32(b + 24u, 4u);
    b[32]='F'; b[33]='W'; b[34]='R'; b[35]='A';
    p = 36u;
    if (protected_area) {
        put_le16(b + p, DRN_FWRA_MCUBOOT_TLV_PROT); put_le16(b + p + 2u, 12u);
        put_le16(b + p + 4u, 0x50u); put_le16(b + p + 6u, 4u);
        put_le32(b + p + 8u, 7u); p += 12u;
    }
    put_le16(b + p, DRN_FWRA_MCUBOOT_TLV_INFO); put_le16(b + p + 2u, 40u);
    put_le16(b + p + 4u, 0x10u); put_le16(b + p + 6u, 32u);
    digest_len = p;
    drn_fwra_sha256(b, digest_len, digest);
    memcpy(b + p + 8u, digest, sizeof(digest));
    *n = p + 40u;
}
static void test_mcuboot(void) {
    uint8_t b[160]; size_t n; drn_fwra_mcuboot_image_t out;
    build_mcuboot(b, &n, 0);
    CHECK(drn_fwra_mcuboot_parse(b, n, &out) == DRN_FWRA_PARSE_OK);
    CHECK(out.has_sha256 && out.sha256_matches);
    CHECK(out.version_major == 1u && out.version_build == 4u);
    CHECK((out.audit_flags & DRN_FWRA_MCUBOOT_AUDIT_COUNTER_MISSING) != 0u);
    build_mcuboot(b, &n, 1);
    CHECK(drn_fwra_mcuboot_parse(b, n, &out) == DRN_FWRA_PARSE_OK);
    CHECK(out.has_protected_tlvs && out.protected_tlv_count == 1u);
    CHECK(out.has_security_counter && out.security_counter == 7u && out.security_counter_protected);
    CHECK(out.sha256_matches);
    b[44] ^= 0x80u;
    CHECK(drn_fwra_mcuboot_parse(b, n, &out) == DRN_FWRA_PARSE_OK);
    CHECK((out.audit_flags & DRN_FWRA_MCUBOOT_AUDIT_HASH_MISMATCH) != 0u);
    build_mcuboot(b, &n, 0);
    put_le16(b + 38u, 48u);
    put_le16(b + 76u, 0x50u); put_le16(b + 78u, 4u); put_le32(b + 80u, 3u);
    n += 8u;
    CHECK(drn_fwra_mcuboot_parse(b, n, &out) == DRN_FWRA_PARSE_OK);
    CHECK(out.has_security_counter && !out.security_counter_protected);
    CHECK((out.audit_flags & DRN_FWRA_MCUBOOT_AUDIT_COUNTER_UNPROTECTED) != 0u);
    CHECK(drn_fwra_mcuboot_parse(b, 12u, &out) == DRN_FWRA_PARSE_E_TRUNCATED);
    b[0] = 0u;
    CHECK(drn_fwra_mcuboot_parse(b, n, &out) == DRN_FWRA_PARSE_E_MAGIC);
}

typedef struct fdt_builder {
    uint8_t bytes[4096];
    uint8_t strings[512];
    size_t struct_pos;
    size_t strings_size;
    size_t strings_base;
    size_t signature_value_offset;
    size_t hashed_strings_value_offset;
    size_t external_position_value_offset;
} fdt_builder_t;
static void fdt_token(fdt_builder_t *b, uint32_t token) {
    put_be32(b->bytes + b->struct_pos, token); b->struct_pos += 4u;
}
static void fdt_align(fdt_builder_t *b) {
    while ((b->struct_pos & 3u) != 0u) b->bytes[b->struct_pos++] = 0u;
}
static void fdt_node(fdt_builder_t *b, uint32_t tok, const char *name) {
    size_t n = strlen(name);
    fdt_token(b, tok);
    memcpy(b->bytes + b->struct_pos, name, n + 1u);
    b->struct_pos += n + 1u;
    fdt_align(b);
}
static uint32_t fdt_string_off(fdt_builder_t *b, const char *name) {
    size_t n = strlen(name), p = 0u;
    while (p < b->strings_size) {
        size_t old = strlen((const char *)(b->strings + p));
        if (old == n && memcmp(b->strings + p, name, n) == 0) return (uint32_t)p;
        p += old + 1u;
    }
    if (b->strings_size + n + 1u > sizeof(b->strings)) return UINT32_MAX;
    {
        uint32_t off = (uint32_t)b->strings_size;
        memcpy(b->strings + b->strings_size, name, n + 1u);
        b->strings_size += n + 1u;
        return off;
    }
}
static void fdt_prop(fdt_builder_t *b, const char *name, const void *value, size_t size) {
    uint32_t off = fdt_string_off(b, name);
    fdt_token(b, 3u);
    put_be32(b->bytes + b->struct_pos, (uint32_t)size);
    put_be32(b->bytes + b->struct_pos + 4u, off);
    b->struct_pos += 8u;
    if (size) memcpy(b->bytes + b->struct_pos, value, size);
    b->struct_pos += size;
    fdt_align(b);
}
static size_t build_fit_variant(fdt_builder_t *b, int missing_reference,
                                 int external_data, const char *hash_algo) {
    static const uint8_t payload[] = {0x11u,0x22u,0x33u,0x44u,0x55u};
    static const uint8_t signature[256] = {1u,2u,3u,4u};
    static const char type[] = "kernel";
    static const char arch[] = "arm";
    static const char os[] = "linux";
    static const char compression[] = "none";
    static const char sha[] = "sha256";
    static const char config_name[] = "conf-1";
    static const char kernel_ref[] = "kernel-1";
    static const char missing_ref[] = "not-present";
    static const char hashed_nodes[] = "/\0/configurations/conf-1\0/images/kernel-1\0";
    uint8_t digest[64], hashed_strings[8] = {0};
    size_t digest_size = 32u, strings_base, total, k;
    const char *algo = hash_algo != NULL ? hash_algo : sha;
    uint32_t i;
    memset(b, 0, sizeof(*b));
    b->struct_pos = 56u;
    fdt_node(b,1u,"");
    fdt_node(b,1u,"images");
    fdt_node(b,1u,"kernel-1");
    if (external_data) {
        uint8_t data_size_be[4] = {0u,0u,0u,(uint8_t)sizeof(payload)};
        uint8_t data_offset_be[4] = {0u,0u,0u,0u};
        fdt_prop(b,"data-size",data_size_be,sizeof(data_size_be));
        if (external_data == 2) {
            b->external_position_value_offset = b->struct_pos + 12u;
            fdt_prop(b,"data-position",data_offset_be,sizeof(data_offset_be));
        } else {
            fdt_prop(b,"data-offset",data_offset_be,sizeof(data_offset_be));
        }
    } else {
        fdt_prop(b,"data",payload,sizeof(payload));
    }
    fdt_prop(b,"type",type,sizeof(type));
    fdt_prop(b,"arch",arch,sizeof(arch));
    fdt_prop(b,"os",os,sizeof(os));
    fdt_prop(b,"compression",compression,sizeof(compression));
    fdt_node(b,1u,"hash-1");
    fdt_prop(b,"algo",algo,strlen(algo) + 1u);
    if (strcmp(algo, "sha256") == 0) {
        drn_fwra_sha256(payload,sizeof(payload),digest);
        digest_size = 32u;
    } else if (strcmp(algo, "sha384") == 0) {
        digest_size = 48u;
        for (k = 0u; k < digest_size; ++k)
            digest[k] = (uint8_t)(payload[k % sizeof(payload)] ^ (uint8_t)k);
    } else if (strcmp(algo, "sha512") == 0) {
        digest_size = 64u;
        for (k = 0u; k < digest_size; ++k)
            digest[k] = (uint8_t)(payload[k % sizeof(payload)] ^ (uint8_t)k);
    } else {
        digest_size = 0u;
    }
    fdt_prop(b,"value",digest,digest_size);
    fdt_token(b,2u);
    fdt_token(b,2u);
    fdt_token(b,2u);
    fdt_node(b,1u,"configurations");
    fdt_prop(b,"default",config_name,sizeof(config_name));
    fdt_node(b,1u,"conf-1");
    fdt_prop(b,"kernel",missing_reference ? missing_ref : kernel_ref,
             missing_reference ? sizeof(missing_ref) : sizeof(kernel_ref));
    fdt_node(b,1u,"signature-1");
    fdt_prop(b,"algo","sha256,rsa2048",15u);
    b->signature_value_offset = b->struct_pos + 12u;
    fdt_prop(b,"value",signature,sizeof(signature));
    fdt_prop(b,"hashed-nodes",hashed_nodes,sizeof(hashed_nodes));
    b->hashed_strings_value_offset = b->struct_pos + 12u;
    fdt_prop(b,"hashed-strings",hashed_strings,sizeof(hashed_strings));
    fdt_token(b,2u);
    fdt_token(b,2u);
    fdt_token(b,2u);
    fdt_token(b,2u);
    fdt_token(b,9u);
    strings_base = b->struct_pos;
    memcpy(b->bytes + strings_base, b->strings, b->strings_size);
    total = strings_base + b->strings_size;
    put_be32(b->bytes, DRN_FWRA_FDT_MAGIC);
    put_be32(b->bytes + 4u, (uint32_t)total);
    put_be32(b->bytes + 8u, 56u);
    put_be32(b->bytes + 12u, (uint32_t)strings_base);
    put_be32(b->bytes + 16u, 40u);
    put_be32(b->bytes + 20u, 17u);
    put_be32(b->bytes + 24u, 16u);
    put_be32(b->bytes + 28u, 0u);
    put_be32(b->bytes + 32u, (uint32_t)b->strings_size);
    put_be32(b->bytes + 36u, (uint32_t)(strings_base - 56u));
    /* U-Boot hashed-strings is the prefix of the final FDT strings block. */
    put_be32(b->bytes + b->hashed_strings_value_offset + 4u, (uint32_t)b->strings_size);
    for (i = (uint32_t)total; i < sizeof(b->bytes); ++i) b->bytes[i] = 0u;
    (void)strings_base;
    if (external_data) {
        size_t data_off = external_data == 2 ? 0x800u : ((total + 3u) & ~(size_t)3u);
        if (external_data == 2) put_be32(b->bytes + b->external_position_value_offset,
                                           (uint32_t)data_off);
        memcpy(b->bytes + data_off, payload, sizeof(payload));
        return data_off + sizeof(payload);
    }
    return total;
}

static size_t build_fit(fdt_builder_t *b, int missing_reference, int external_data) {
    return build_fit_variant(b, missing_reference, external_data, "sha256");
}

static int fit_test_hash(void *context, const char *algorithm,
                         const uint8_t *data, size_t data_size,
                         uint8_t *digest, size_t digest_capacity,
                         size_t *digest_size)
{
    size_t expected, i;
    (void)context;
    if (algorithm == NULL || data == NULL || data_size == 0u ||
        digest == NULL || digest_size == NULL) return 0;
    if (strcmp(algorithm, "sha384") == 0) expected = 48u;
    else if (strcmp(algorithm, "sha512") == 0) expected = 64u;
    else return 0;
    if (digest_capacity < expected) return 0;
    for (i = 0u; i < expected; ++i)
        digest[i] = (uint8_t)(data[i % data_size] ^ (uint8_t)i);
    *digest_size = expected;
    return 1;
}

static int fit_test_hash_wrong_size(void *context, const char *algorithm,
                                    const uint8_t *data, size_t data_size,
                                    uint8_t *digest, size_t digest_capacity,
                                    size_t *digest_size)
{
    if (!fit_test_hash(context, algorithm, data, data_size, digest,
                       digest_capacity, digest_size)) return 0;
    if (*digest_size != 0u) --*digest_size;
    return 1;
}

static int fit_accept_signature(void *context, const char *algorithm,
    const char *padding, const char *key_hint, const uint8_t *signature,
    size_t signature_size, const uint8_t *message, size_t message_size) {
    unsigned *calls = (unsigned *)context;
    if (!algorithm || strcmp(algorithm, "sha256,rsa2048") != 0 ||
        !padding || strcmp(padding, "pkcs-1.5") != 0 ||
        !key_hint || !signature || signature_size != 256u ||
        !message || message_size == 0u) return 0;
    (*calls)++;
    return 1;
}

static void test_fdt_fit(void) {
    fdt_builder_t b; drn_fwra_fit_result_t out; drn_fwra_fdt_summary_t sum;
    size_t n = build_fit(&b, 0, 0);
    CHECK(drn_fwra_fdt_walk(b.bytes,n,NULL,NULL,&sum) == DRN_FWRA_PARSE_OK);
    CHECK(sum.node_count == 7u);
    CHECK(drn_fwra_fit_audit(b.bytes,n,&out) == DRN_FWRA_PARSE_OK);
    CHECK(out.image_count == 1u && out.config_count == 1u);
    CHECK(out.images[0].has_embedded_data && out.images[0].verified_sha256_count == 1u);
    CHECK(out.configs[0].has_signature && out.configs[0].has_signature_value);
    CHECK((out.audit_flags & DRN_FWRA_FIT_AUDIT_SIGNATURE_UNVERIFIED) != 0u);
    n = build_fit(&b, 1, 0);
    CHECK(drn_fwra_fit_audit(b.bytes,n,&out) == DRN_FWRA_PARSE_OK);
    CHECK((out.audit_flags & DRN_FWRA_FIT_AUDIT_CONFIG_REF_MISSING) != 0u);
    n = build_fit(&b, 0, 1);
    CHECK(drn_fwra_fit_audit(b.bytes,n,&out) == DRN_FWRA_PARSE_OK);
    CHECK(out.images[0].has_external_data && !out.images[0].has_embedded_data);
    CHECK(out.images[0].verified_sha256_count == 1u);
    CHECK(out.images[0].external_data_offset == ((out.fdt.total_size + 3u) & ~3u));
    CHECK(drn_fwra_fit_audit(b.bytes,n - 1u,&out) == DRN_FWRA_PARSE_OK);
    CHECK((out.audit_flags & DRN_FWRA_FIT_AUDIT_EXTERNAL_DATA) != 0u);
    n = build_fit_variant(&b, 0, 2, "sha256");
    CHECK(drn_fwra_fit_audit(b.bytes,n,&out) == DRN_FWRA_PARSE_OK);
    CHECK(out.images[0].has_external_data && out.images[0].external_data_offset == 0x800u);
    CHECK(out.images[0].verified_sha256_count == 1u);
    b.bytes[0x800u] ^= 1u;
    CHECK(drn_fwra_fit_audit(b.bytes,n,&out) == DRN_FWRA_PARSE_OK);
    CHECK((out.audit_flags & DRN_FWRA_FIT_AUDIT_HASH_MISMATCH) != 0u);
    n = build_fit_variant(&b, 0, 2, "sha256");
    put_be32(b.bytes + b.external_position_value_offset, 0x7ffffff0u);
    CHECK(drn_fwra_fit_audit(b.bytes,n,&out) == DRN_FWRA_PARSE_OK);
    CHECK((out.audit_flags & DRN_FWRA_FIT_AUDIT_EXTERNAL_DATA) != 0u);
    n = build_fit(&b, 0, 0);
    {
        uint8_t signed_message[16384];
        size_t signed_size = 0u;
        unsigned calls = 0u;
        drn_fwra_fit_verify_result_t verified;
        CHECK(drn_fwra_fit_build_signed_message(b.bytes,n,"conf-1",signed_message,
              sizeof(signed_message),&signed_size,&verified)==DRN_FWRA_PARSE_OK);
        CHECK(signed_size > 0u && verified.signature_present && verified.image_hashes_valid);
        CHECK(drn_fwra_fit_verify_configuration(b.bytes,n,"conf-1",fit_accept_signature,
              &calls,signed_message,sizeof(signed_message),&verified)==DRN_FWRA_PARSE_OK);
        CHECK(calls == 1u && verified.signature_verified);
    }
    {
        size_t k;
        for (k = 0u; k + 4u < n; ++k) {
            if (b.bytes[k] == 0x11u && b.bytes[k+1u] == 0x22u &&
                b.bytes[k+2u] == 0x33u && b.bytes[k+3u] == 0x44u) {
                b.bytes[k] ^= 1u; break;
            }
        }
        CHECK(k + 4u < n);
        CHECK(drn_fwra_fit_audit(b.bytes,n,&out) == DRN_FWRA_PARSE_OK);
        CHECK((out.audit_flags & DRN_FWRA_FIT_AUDIT_HASH_MISMATCH) != 0u);
    }
    put_be32(b.bytes + 12u, UINT32_MAX);
    CHECK(drn_fwra_fdt_walk(b.bytes,n,NULL,NULL,&sum) == DRN_FWRA_PARSE_E_RANGE);
    b.bytes[0] = 0u;
    CHECK(drn_fwra_fdt_walk(b.bytes,n,NULL,NULL,&sum) == DRN_FWRA_PARSE_E_MAGIC);
}
static void test_fit_hash_provider(void) {
    fdt_builder_t b;
    drn_fwra_fit_result_t out;
    uint8_t message[16384];
    size_t n, message_size = 0u;
    drn_fwra_fit_verify_result_t verify_result;
    unsigned calls = 0u;
    n = build_fit_variant(&b, 0, 1, "sha512");
    CHECK(drn_fwra_fit_audit(b.bytes, n, &out) == DRN_FWRA_PARSE_OK);
    CHECK((out.audit_flags & DRN_FWRA_FIT_AUDIT_UNSUPPORTED_HASH) != 0u);
    CHECK(out.images[0].verified_hash_count == 0u);
    CHECK(drn_fwra_fit_audit_ex(b.bytes, n, fit_test_hash, NULL, &out) == DRN_FWRA_PARSE_OK);
    CHECK(out.images[0].verified_hash_count == 1u);
    CHECK(out.images[0].verified_sha256_count == 0u);
    CHECK((out.audit_flags & (DRN_FWRA_FIT_AUDIT_HASH_MISMATCH |
          DRN_FWRA_FIT_AUDIT_UNSUPPORTED_HASH)) == 0u);
    CHECK(drn_fwra_fit_build_signed_message_ex(b.bytes, n, "conf-1",
          fit_test_hash, NULL, message, sizeof(message), &message_size,
          &verify_result) == DRN_FWRA_PARSE_OK);
    CHECK(message_size > 0u && verify_result.image_hashes_valid);
    n = build_fit_variant(&b, 0, 0, "sha384");
    CHECK(drn_fwra_fit_verify_configuration_ex(b.bytes, n, "conf-1",
          fit_accept_signature, &calls, fit_test_hash, NULL,
          message, sizeof(message), &verify_result) == DRN_FWRA_PARSE_OK);
    CHECK(verify_result.signature_verified && calls == 1u);
    /* Wrong-sized digest output is not accepted as a successful hash. */
    n = build_fit_variant(&b, 0, 0, "sha512");
    CHECK(drn_fwra_fit_audit_ex(b.bytes, n, NULL, NULL, &out) == DRN_FWRA_PARSE_OK);
    CHECK((out.audit_flags & DRN_FWRA_FIT_AUDIT_UNSUPPORTED_HASH) != 0u);
    CHECK(drn_fwra_fit_audit_ex(b.bytes, n, fit_test_hash_wrong_size, NULL, &out) == DRN_FWRA_PARSE_OK);
    CHECK((out.audit_flags & DRN_FWRA_FIT_AUDIT_UNSUPPORTED_HASH) != 0u);
    CHECK(out.images[0].verified_hash_count == 0u);
    CHECK(drn_fwra_fit_build_signed_message(b.bytes, n, "conf-1", message,
          sizeof(message), &message_size, &verify_result) == DRN_FWRA_PARSE_E_FORMAT);
}

static void test_diff(void) {
    drn_fwra_semantic_item_t a[2] = {{0}}, b[2] = {{0}};
    drn_fwra_diff_report_t r;
    a[0].id="kernel"; a[0].offset=10u; a[0].size=20u; a[0].sha256[0]=1u;
    a[1].id="rootfs"; a[1].offset=30u; a[1].size=40u; a[1].sha256[0]=2u;
    b[0]=a[0]; b[1]=a[1]; b[1].sha256[0]=3u;
    CHECK(drn_fwra_compare_views(a,2u,b,2u,&r)==0);
    CHECK(r.identical_items==1u && r.differing_items==1u);
    CHECK((r.entries[0].differences & DRN_FWRA_DIFF_HASH)!=0u);
    b[1] = b[0];
    CHECK(drn_fwra_compare_views(a, 1u, b, 2u, &r) == 0);
    CHECK(r.differing_items == 1u);
    CHECK((r.entries[0].differences & DRN_FWRA_DIFF_DUPLICATE_ID) != 0u);
}
int main(void) {
    test_mcuboot(); test_fdt_fit(); test_fit_hash_provider(); test_diff();
    if (failures) { printf("format tests: %d failure(s)\n", failures); return 1; }
    printf("format tests: 4 test groups passed\n"); return 0;
}
