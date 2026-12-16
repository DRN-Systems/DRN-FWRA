#include "drn_fwra_uefi.h"
#include "drn_fwra_tuf.h"
#include "drn_fwra.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static int failures;
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"FAIL %s:%d: %s\n",__FILE__,__LINE__,#x); failures++; } } while (0)
static void le16(uint8_t *p,uint16_t v){p[0]=(uint8_t)v;p[1]=(uint8_t)(v>>8);}
static void le32(uint8_t *p,uint32_t v){p[0]=(uint8_t)v;p[1]=(uint8_t)(v>>8);p[2]=(uint8_t)(v>>16);p[3]=(uint8_t)(v>>24);}
static void le64(uint8_t *p,uint64_t v){le32(p,(uint32_t)v);le32(p+4u,(uint32_t)(v>>32));}
static void be32_test(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}
static void be64_test(uint8_t *p, uint64_t v)
{
    be32_test(p, (uint32_t)(v >> 32)); be32_test(p + 4u, (uint32_t)v);
}
static size_t make_v1_state_wire(const drn_fwra_tuf_state_t *state,
                                 uint8_t *output, size_t capacity)
{
    size_t required, pos = 0u;
    uint32_t i;
    uint8_t digest[32];
    const size_t base = 196u, entry = 104u;
    if (state == NULL || output == NULL || state->metadata_count > DRN_FWRA_TUF_STATE_MAX_METADATA)
        return 0u;
    required = base + (size_t)state->metadata_count * entry;
    if (capacity < required) return 0u;
    memset(output, 0, required);
    output[pos++] = 'D'; output[pos++] = 'R'; output[pos++] = 'F'; output[pos++] = 'S';
    be32_test(output + pos, 1u); pos += 4u;
    be64_test(output + pos, state->root_version); pos += 8u;
    be64_test(output + pos, state->timestamp_version); pos += 8u;
    be64_test(output + pos, state->snapshot_version); pos += 8u;
    memcpy(output + pos, state->timestamp_sha256, 32u); pos += 32u;
    memcpy(output + pos, state->snapshot_sha256, 32u); pos += 32u;
    memcpy(output + pos, state->timestamp_role_trust_sha256, 32u); pos += 32u;
    memcpy(output + pos, state->snapshot_role_trust_sha256, 32u); pos += 32u;
    be32_test(output + pos, state->metadata_count); pos += 4u;
    for (i = 0u; i < state->metadata_count; ++i) {
        memcpy(output + pos, state->metadata[i].filename, 64u); pos += 64u;
        be64_test(output + pos, state->metadata[i].version); pos += 8u;
        memcpy(output + pos, state->metadata[i].descriptor_sha256, 32u); pos += 32u;
    }
    drn_fwra_sha256(output, pos, digest);
    memcpy(output + pos, digest, sizeof(digest)); pos += sizeof(digest);
    return pos;
}

static size_t make_fmp(uint8_t *b) {
    static const uint8_t guid[16]={0xED,0xD5,0xCB,0x6D,0x2D,0xE8,0x44,0x4C,0xBD,0xA1,0x71,0x94,0x19,0x9A,0xD9,0x2A};
    size_t p=44u;
    memset(b,0,256u);memcpy(b,guid,16u);le32(b+16u,28u);le32(b+20u,1u);le32(b+24u,98u);
    le32(b+28u,1u);le16(b+32u,0u);le16(b+34u,1u);le64(b+36u,16u);
    le32(b+p,3u);for(size_t i=0u;i<16u;++i)b[p+4u+i]=(uint8_t)(0x80u+i);
    b[p+20u]=2u;le32(b+p+24u,4u);le32(b+p+28u,2u);
    le64(b+p+32u,0x1122334455667788ull);le64(b+p+40u,3u);
    b[p+48u]=0xAAu;b[p+49u]=0xBBu;b[p+50u]=0xCCu;b[p+51u]=0xDDu;b[p+52u]=0x11u;b[p+53u]=0x22u;
    return 98u;
}
static void test_uefi(void) {
    uint8_t b[256]; size_t n=make_fmp(b); drn_fwra_uefi_capsule_t out;
    CHECK(drn_fwra_uefi_capsule_parse(b,n,&out)==DRN_FWRA_PARSE_OK);
    CHECK(out.item_count==1u && out.payload_item_count==1u);
    CHECK(out.items[0].kind==DRN_FWRA_UEFI_ITEM_PAYLOAD);
    CHECK(out.items[0].image_header_version==3u && out.items[0].image_size==4u);
    CHECK(out.items[0].vendor_code_size==2u && out.items[0].hardware_instance==0x1122334455667788ull);
    CHECK(out.items[0].image_capsule_support==3u);
    CHECK(drn_fwra_uefi_capsule_parse(b,n-1u,&out)==DRN_FWRA_PARSE_E_RANGE);
    n=make_fmp(b);le64(b+36u,UINT64_MAX);
    CHECK(drn_fwra_uefi_capsule_parse(b,n,&out)==DRN_FWRA_PARSE_E_RANGE);
    n=make_fmp(b);b[0]^=1u;
    CHECK(drn_fwra_uefi_capsule_parse(b,n,&out)==DRN_FWRA_PARSE_E_MAGIC);
}

static int accept_signature(void *ctx,const char *keytype,const char *scheme,
    const uint8_t *pub,size_t pubn,const uint8_t *sig,size_t sign,
    const uint8_t *msg,size_t msgn) {
    unsigned *calls=(unsigned *)ctx;
    (void)keytype;(void)scheme;(void)pub;(void)pubn;(void)sig;(void)sign;
    if(!msg||msgn==0u)return 0;
    (*calls)++;return 1;
}
static void test_tuf(void) {
    /* The key ID in this fixture is replaced at runtime with the canonical
       key-object digest, so the test also exercises canonical JSON sorting. */
    static const char key_prefix[]="{\"keytype\":\"ed25519\",\"keyval\":{\"public\":\"72378e5bc588793e58f81c8533da64a2e8f1565c1fcc7f253496394ffc52542c\"},\"scheme\":\"ed25519\"}";
    static const char root_tmpl[]="{\"signed\":{\"_type\":\"root\",\"spec_version\":\"1.0.0\",\"version\":1,\"expires\":\"2030-01-01T00:00:00Z\",\"keys\":{\"%s\":{\"keytype\":\"ed25519\",\"scheme\":\"ed25519\",\"keyval\":{\"public\":\"72378e5bc588793e58f81c8533da64a2e8f1565c1fcc7f253496394ffc52542c\"}}},\"roles\":{\"root\":{\"keyids\":[\"%s\"],\"threshold\":1},\"targets\":{\"keyids\":[\"%s\"],\"threshold\":1},\"snapshot\":{\"keyids\":[\"%s\"],\"threshold\":1},\"timestamp\":{\"keyids\":[\"%s\"],\"threshold\":1}}},\"signatures\":[{\"keyid\":\"%s\",\"sig\":\"aabb\"}]}";
    char root_json[8192],meta_json[2048],kid[65]; uint8_t digest[32]; drn_fwra_tuf_workspace_t *ws;
    drn_fwra_tuf_root_t *root; drn_fwra_tuf_report_t report; unsigned calls=0u; int n;
    ws=(drn_fwra_tuf_workspace_t *)malloc(sizeof(*ws));root=(drn_fwra_tuf_root_t *)malloc(sizeof(*root));
    if(!ws||!root){CHECK(0);free(ws);free(root);return;}
    drn_fwra_sha256((const uint8_t *)key_prefix,strlen(key_prefix),digest);
    {static const char h[]="0123456789abcdef";for(size_t i=0u;i<32u;++i){kid[2u*i]=h[digest[i]>>4];kid[2u*i+1u]=h[digest[i]&15u];}kid[64]='\0';}
    /* key object in root is canonical-equivalent to key_prefix, despite whitespace/order. */
    n=snprintf(root_json,sizeof(root_json),root_tmpl,kid,kid,kid,kid,kid,kid);
    CHECK(n>0 && (size_t)n<sizeof(root_json));
    CHECK(drn_fwra_tuf_root_load((const uint8_t *)root_json,(size_t)n,root,ws)==DRN_FWRA_TUF_OK);
    {
        static const uint8_t duplicate_key_json[] =
          "{\"signed\":{},\"signed\":{},\"signatures\":[]}";
        CHECK(drn_fwra_tuf_root_load(duplicate_key_json, sizeof(duplicate_key_json)-1u,
            root, ws) == DRN_FWRA_TUF_E_JSON);
    }
    n=snprintf(meta_json,sizeof(meta_json),"{\"signatures\":[{\"keyid\":\"%s\",\"sig\":\"aabb\"}],\"signed\":{\"_type\":\"timestamp\",\"spec_version\":\"1.0.0\",\"expires\":\"2030-01-01T00:00:00Z\",\"meta\":{\"snapshot.json\":{\"version\":2,\"length\":100,\"hashes\":{\"sha256\":\"0000000000000000000000000000000000000000000000000000000000000000\"}}},\"version\":2}}",kid);
    CHECK(n>0 && (size_t)n<sizeof(meta_json));
    CHECK(drn_fwra_tuf_verify_metadata((const uint8_t *)meta_json,(size_t)n,"timestamp",root,1790000000ull,2u,accept_signature,&calls,ws,&report)==DRN_FWRA_TUF_OK);
    CHECK(report.valid_signatures==1u && report.threshold==1u && calls==1u);
    CHECK(drn_fwra_tuf_verify_metadata((const uint8_t *)meta_json,(size_t)n,"timestamp",root,1900000000ull,2u,accept_signature,&calls,ws,&report)==DRN_FWRA_TUF_E_EXPIRED);
    CHECK(drn_fwra_tuf_verify_metadata((const uint8_t *)meta_json,(size_t)n,"timestamp",root,1790000000ull,3u,accept_signature,&calls,ws,&report)==DRN_FWRA_TUF_E_VERSION);
    {
        char candidate[sizeof(root_json)];
        drn_fwra_tuf_root_t *rotated = (drn_fwra_tuf_root_t *)malloc(sizeof(*rotated));
        char *v;
        CHECK(rotated != NULL);
        if (rotated != NULL) {
            memcpy(candidate, root_json, strlen(root_json) + 1u);
            v = strstr(candidate, "\"version\":1");
            CHECK(v != NULL);
            if (v != NULL) v[10] = '2';
            CHECK(drn_fwra_tuf_rotate_root((const uint8_t *)candidate, strlen(candidate),
                root, 1790000000ull, accept_signature, &calls, ws, rotated) == DRN_FWRA_TUF_OK);
            CHECK(rotated->version == 2u);
            /* A skipped version must never be accepted as a sequential rotation. */
            if (v != NULL) v[10] = '3';
            CHECK(drn_fwra_tuf_rotate_root((const uint8_t *)candidate, strlen(candidate),
                root, 1790000000ull, accept_signature, &calls, ws, rotated) == DRN_FWRA_TUF_E_VERSION);
            free(rotated);
        }
    }
    free(root);free(ws);
}

static void test_tuf_delegations_and_names(void) {
    static const char json[] =
      "{\"signed\":{\"_type\":\"targets\",\"delegations\":{" 
      "\"keys\":{\"44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a\":{}},"
      "\"roles\":[{\"name\":\"vendor-board\",\"keyids\":["
      "\"44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a\"],"
      "\"threshold\":1,\"paths\":[\"releases/*.bin\",\"boot-?.img\"],\"terminating\":true}]}}}";
    drn_fwra_tuf_workspace_t *ws = (drn_fwra_tuf_workspace_t *)malloc(sizeof(*ws));
    drn_fwra_tuf_delegation_t *d = (drn_fwra_tuf_delegation_t *)malloc(sizeof(*d));
    char name[DRN_FWRA_TUF_METADATA_FILENAME_SIZE];
    CHECK(ws != NULL && d != NULL);
    if (ws && d) {
        CHECK(drn_fwra_tuf_delegation_authorize((const uint8_t *)json, sizeof(json)-1u,
            "vendor-board", "releases/fw.bin", ws, d) == DRN_FWRA_TUF_OK);
        CHECK(d->threshold == 1u && d->key_count == 1u && d->terminating == 1u);
        {
            char json_no_term[sizeof(json)];
            const char *term_field = ",\"terminating\":true";
            char *term_pos;
            memcpy(json_no_term, json, sizeof(json));
            term_pos = strstr(json_no_term, term_field);
            CHECK(term_pos != NULL);
            if (term_pos != NULL) {
                size_t tail = strlen(term_pos + strlen(term_field));
                memmove(term_pos, term_pos + strlen(term_field), tail + 1u);
            }
            CHECK(drn_fwra_tuf_delegation_authorize((const uint8_t *)json_no_term,
                strlen(json_no_term), "vendor-board", "releases/fw.bin", ws, d) == DRN_FWRA_TUF_OK);
            CHECK(d->terminating == 0u);
        }
        CHECK(drn_fwra_tuf_delegation_authorize((const uint8_t *)json, sizeof(json)-1u,
            "vendor-board", "releases/sub/fw.bin", ws, d) == DRN_FWRA_TUF_E_PATH);
        CHECK(drn_fwra_tuf_delegation_authorize((const uint8_t *)json, sizeof(json)-1u,
            "vendor-board", "../releases/fw.bin", ws, d) == DRN_FWRA_TUF_E_PATH);
        {
            uint8_t path_hash[32]; char hash_hex[65], hash_json[1024]; int n;
            static const char hex[] = "0123456789abcdef";
            drn_fwra_sha256((const uint8_t *)"releases/fw.bin", strlen("releases/fw.bin"), path_hash);
            for (size_t z = 0u; z < 32u; ++z) { hash_hex[2u*z] = hex[path_hash[z] >> 4]; hash_hex[2u*z+1u] = hex[path_hash[z] & 15u]; }
            hash_hex[64] = '\0';
            n = snprintf(hash_json, sizeof(hash_json),
                "{\"signed\":{\"_type\":\"targets\",\"delegations\":{\"keys\":{\"44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a\":{}},\"roles\":[{\"name\":\"vendor-board\",\"keyids\":[\"44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a\"],\"threshold\":1,\"path_hash_prefixes\":[\"%s\"],\"terminating\":false}]}}}", hash_hex);
            CHECK(n > 0 && (size_t)n < sizeof(hash_json));
            CHECK(drn_fwra_tuf_delegation_authorize((const uint8_t *)hash_json, (size_t)n,
                "vendor-board", "releases/fw.bin", ws, d) == DRN_FWRA_TUF_OK);
            CHECK(drn_fwra_tuf_delegation_authorize((const uint8_t *)hash_json, (size_t)n,
                "vendor-board", "releases/other.bin", ws, d) == DRN_FWRA_TUF_E_PATH);
        }
        CHECK(drn_fwra_tuf_metadata_filename("vendor-board", 12u, 1, name, sizeof(name)) == DRN_FWRA_TUF_OK);
        CHECK(strcmp(name, "12.vendor-board.json") == 0);
        CHECK(drn_fwra_tuf_metadata_filename("../evil", 12u, 1, name, sizeof(name)) == DRN_FWRA_TUF_OK);
        CHECK(strcmp(name, "12.%2E%2E%2Fevil.json") == 0);
        CHECK(drn_fwra_tuf_metadata_filename("group/child", 12u, 1, name, sizeof(name)) == DRN_FWRA_TUF_OK);
        CHECK(strcmp(name, "12.group%2Fchild.json") == 0);
        CHECK(drn_fwra_tuf_metadata_filename("vendor board/βeta", 12u, 0, name, sizeof(name)) == DRN_FWRA_TUF_OK);
        CHECK(strcmp(name, "vendor%20board%2F%CE%B2eta.json") == 0);
        {
            char nested_json[sizeof(json) + 32u];
            const char *from = "vendor-board";
            const char *to = "group/child";
            const char *at = strstr(json, from);
            size_t prefix, suffix;
            CHECK(at != NULL);
            if (at != NULL) {
                prefix = (size_t)(at - json);
                suffix = strlen(at + strlen(from));
                memcpy(nested_json, json, prefix);
                memcpy(nested_json + prefix, to, strlen(to));
                memcpy(nested_json + prefix + strlen(to), at + strlen(from), suffix + 1u);
                CHECK(drn_fwra_tuf_delegation_authorize((const uint8_t *)nested_json,
                    strlen(nested_json), to, "releases/fw.bin", ws, d) == DRN_FWRA_TUF_OK);
                CHECK(strcmp(d->name, to) == 0);
            }
        }
        CHECK(drn_fwra_tuf_metadata_filename("targets", 0u, 1, name, sizeof(name)) == DRN_FWRA_TUF_E_VERSION);
        CHECK(drn_fwra_tuf_metadata_filename("targets", 0u, 0, name, sizeof(name)) == DRN_FWRA_TUF_OK);
        CHECK(strcmp(name, "targets.json") == 0);
        {
            char long_role[DRN_FWRA_TUF_ROLE_NAME_SIZE];
            char long_json[2048];
            size_t z;
            int n;
            for (z = 0u; z < 127u; ++z) long_role[z] = 'r';
            long_role[127] = '\0';
            n = snprintf(long_json, sizeof(long_json),
                "{\"signed\":{\"_type\":\"targets\",\"delegations\":{\"keys\":{\"44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a\":{}},\"roles\":[{\"name\":\"%s\",\"keyids\":[\"44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a\"],\"threshold\":1,\"paths\":[\"releases/*\"]}]}}}", long_role);
            CHECK(n > 0 && (size_t)n < sizeof(long_json));
            CHECK(drn_fwra_tuf_delegation_authorize((const uint8_t *)long_json,
                (size_t)n, long_role, "releases/image.bin", ws, d) == DRN_FWRA_TUF_OK);
            CHECK(strcmp(d->name, long_role) == 0);
            CHECK(drn_fwra_tuf_metadata_filename(long_role, 42u, 1,
                name, sizeof(name)) == DRN_FWRA_TUF_OK);
            CHECK(strlen(name) == 127u + 5u + 3u);
            CHECK(drn_fwra_tuf_metadata_filename(long_role, UINT64_MAX, 1,
                name, sizeof(name)) == DRN_FWRA_TUF_OK);
            CHECK(strlen(name) == 127u + 20u + 1u + 5u);
        }
    }
    free(d); free(ws);
}

static void test_tuf_link_and_target(void) {
    static const uint8_t child[] = "{\"signed\":{\"_type\":\"snapshot\",\"version\":4}}";
    static const uint8_t payload[] = "firmware-payload-for-release";
    uint8_t digest[32];
    char hash_hex[65];
    char parent[1024];
    drn_fwra_tuf_workspace_t *ws = (drn_fwra_tuf_workspace_t *)malloc(sizeof(*ws));
    int n;
    CHECK(ws != NULL);
    if (ws == NULL) return;
    drn_fwra_sha256(child, sizeof(child) - 1u, digest);
    { static const char h[]="0123456789abcdef"; for(size_t i=0u;i<32u;++i){hash_hex[2u*i]=h[digest[i]>>4];hash_hex[2u*i+1u]=h[digest[i]&15u];}hash_hex[64]='\0'; }
    n = snprintf(parent, sizeof(parent),
       "{\"signed\":{\"_type\":\"timestamp\",\"meta\":{\"snapshot.json\":{\"version\":4,\"length\":%zu,\"hashes\":{\"sha256\":\"%s\"}}}}}",
       sizeof(child) - 1u, hash_hex);
    CHECK(n > 0 && (size_t)n < sizeof(parent));
    CHECK(drn_fwra_tuf_verify_metadata_link((const uint8_t *)parent, (size_t)n,
       "snapshot.json", child, sizeof(child)-1u, NULL, NULL, ws) == DRN_FWRA_TUF_OK);
    CHECK(drn_fwra_tuf_verify_metadata_link((const uint8_t *)parent, (size_t)n,
       "../escape.json", child, sizeof(child)-1u, NULL, NULL, ws) == DRN_FWRA_TUF_E_PATH);
    /* Logical TUF metapaths may include hierarchical role names. They are
       looked up raw in signed snapshot metadata; URL/path encoding happens
       separately in drn_fwra_tuf_metadata_filename(). */
    {
        static const uint8_t delegated_child[] =
            "{\"signed\":{\"_type\":\"targets\",\"version\":9}}";
        char hierarchical_parent[1024];
        int hierarchical_n;
        drn_fwra_sha256(delegated_child, sizeof(delegated_child) - 1u, digest);
        { static const char h[] = "0123456789abcdef";
          for (size_t i = 0u; i < 32u; ++i) {
              hash_hex[2u*i] = h[digest[i] >> 4];
              hash_hex[2u*i+1u] = h[digest[i] & 15u];
          }
          hash_hex[64] = '\0'; }
        hierarchical_n = snprintf(hierarchical_parent, sizeof(hierarchical_parent),
            "{\"signed\":{\"_type\":\"snapshot\",\"meta\":{\"group/child.json\":{\"version\":9,\"length\":%zu,\"hashes\":{\"sha256\":\"%s\"}}}}}",
            sizeof(delegated_child) - 1u, hash_hex);
        CHECK(hierarchical_n > 0 && (size_t)hierarchical_n < sizeof(hierarchical_parent));
        CHECK(drn_fwra_tuf_verify_metadata_link((const uint8_t *)hierarchical_parent,
            (size_t)hierarchical_n, "group/child.json", delegated_child,
            sizeof(delegated_child) - 1u, NULL, NULL, ws) == DRN_FWRA_TUF_OK);
    }
    CHECK(drn_fwra_tuf_verify_metadata_link((const uint8_t *)parent, (size_t)n,
       "snapshot.json", child, sizeof(child)-2u, NULL, NULL, ws) == DRN_FWRA_TUF_E_LENGTH);
    {
        uint8_t tampered[sizeof(child)];
        memcpy(tampered, child, sizeof(child));
        tampered[sizeof(child)-3u] ^= 1u;
        CHECK(drn_fwra_tuf_verify_metadata_link((const uint8_t *)parent, (size_t)n,
           "snapshot.json", tampered, sizeof(child)-1u, NULL, NULL, ws) == DRN_FWRA_TUF_E_HASH);
    }
    {
        char targets[1024];
        drn_fwra_sha256(payload, sizeof(payload)-1u, digest);
        { static const char h[]="0123456789abcdef"; for(size_t i=0u;i<32u;++i){hash_hex[2u*i]=h[digest[i]>>4];hash_hex[2u*i+1u]=h[digest[i]&15u];}hash_hex[64]='\0'; }
        n = snprintf(targets, sizeof(targets),
          "{\"signed\":{\"_type\":\"targets\",\"targets\":{\"images/fw.bin\":{\"length\":%zu,\"hashes\":{\"sha256\":\"%s\"}}}}}",
          sizeof(payload)-1u, hash_hex);
        CHECK(n > 0 && (size_t)n < sizeof(targets));
        CHECK(drn_fwra_tuf_verify_target((const uint8_t *)targets, (size_t)n,
          "images/fw.bin", payload, sizeof(payload)-1u, NULL, NULL, ws) == DRN_FWRA_TUF_OK);
        CHECK(drn_fwra_tuf_verify_target((const uint8_t *)targets, (size_t)n,
          "../fw.bin", payload, sizeof(payload)-1u, NULL, NULL, ws) == DRN_FWRA_TUF_E_PATH);
    }
    free(ws);
}

static void test_tuf_end_to_end_repository(void) {
    static const char key_json[] = "{\"keytype\":\"ed25519\",\"keyval\":{\"public\":\"72378e5bc588793e58f81c8533da64a2e8f1565c1fcc7f253496394ffc52542c\"},\"scheme\":\"ed25519\"}";
    static const char payload[] = "DRN-FWRA delegated firmware image";
    uint8_t key_digest[32], payload_digest[32], top_digest[32], delegated_digest[32], snapshot_digest[32];
    char kid[65], payload_hex[65], top_hex[65], delegated_hex[65], snapshot_hex[65];
    char root_json[8192], top_targets[8192], delegated_targets[4096], snapshot[8192], timestamp[4096];
    char top_signed[6144], delegated_signed[2048], snapshot_signed[6144], timestamp_signed[2048];
    drn_fwra_tuf_root_t *root = (drn_fwra_tuf_root_t *)malloc(sizeof(*root));
    drn_fwra_tuf_workspace_t *ws = (drn_fwra_tuf_workspace_t *)malloc(sizeof(*ws));
    drn_fwra_tuf_repository_report_t report;
    drn_fwra_tuf_delegated_metadata_t step;
    drn_fwra_tuf_state_t *persistent_state = NULL;
    drn_fwra_tuf_state_t *candidate_state = NULL;
    drn_fwra_tuf_state_t *decoded_state = NULL;
    uint8_t *state_wire = NULL;
    unsigned verify_calls = 0u;
    int n;
    static const char hex[] = "0123456789abcdef";
    persistent_state = (drn_fwra_tuf_state_t *)malloc(sizeof(*persistent_state));
    candidate_state = (drn_fwra_tuf_state_t *)malloc(sizeof(*candidate_state));
    decoded_state = (drn_fwra_tuf_state_t *)malloc(sizeof(*decoded_state));
    state_wire = (uint8_t *)malloc(DRN_FWRA_TUF_STATE_WIRE_MAX);
    CHECK(root != NULL && ws != NULL && persistent_state != NULL &&
          candidate_state != NULL && decoded_state != NULL && state_wire != NULL);
    if (root == NULL || ws == NULL || persistent_state == NULL ||
        candidate_state == NULL || decoded_state == NULL || state_wire == NULL) {
        /* v1 state records (0.8.0) remain readable and migrate in memory to v2. */
    {
        uint8_t legacy_wire[DRN_FWRA_TUF_STATE_WIRE_MAX];
        size_t legacy_size = 0u;
        uint8_t digest[32];
        CHECK(drn_fwra_tuf_state_init(root, persistent_state) == DRN_FWRA_TUF_OK);
        CHECK(drn_fwra_tuf_state_encode(persistent_state, legacy_wire,
            sizeof(legacy_wire), &legacy_size) == DRN_FWRA_TUF_OK);
        legacy_wire[7] = 1u; /* big-endian wire format version 1 */
        drn_fwra_sha256(legacy_wire, legacy_size - 32u, digest);
        memcpy(legacy_wire + legacy_size - 32u, digest, sizeof(digest));
        CHECK(drn_fwra_tuf_state_decode(legacy_wire, legacy_size,
            decoded_state) == DRN_FWRA_TUF_OK);
        CHECK(decoded_state->format_version == DRN_FWRA_TUF_STATE_FORMAT_VERSION);
    }
    free(root); free(ws); free(persistent_state); free(candidate_state);
        free(decoded_state); free(state_wire); return;
    }

    drn_fwra_sha256((const uint8_t *)key_json, strlen(key_json), key_digest);
    for (size_t i = 0u; i < 32u; ++i) { kid[2u*i] = hex[key_digest[i] >> 4]; kid[2u*i+1u] = hex[key_digest[i] & 15u]; }
    kid[64] = '\0';
    {
        static const char root_tmpl[] =
          "{\"signed\":{\"_type\":\"root\",\"spec_version\":\"1.0.0\",\"version\":1,\"expires\":\"2030-01-01T00:00:00Z\",\"keys\":{\"%s\":%s},\"roles\":{\"root\":{\"keyids\":[\"%s\"],\"threshold\":1},\"targets\":{\"keyids\":[\"%s\"],\"threshold\":1},\"snapshot\":{\"keyids\":[\"%s\"],\"threshold\":1},\"timestamp\":{\"keyids\":[\"%s\"],\"threshold\":1}}},\"signatures\":[{\"keyid\":\"%s\",\"sig\":\"aabb\"}]}";
        n = snprintf(root_json, sizeof(root_json), root_tmpl, kid, key_json, kid, kid, kid, kid, kid);
        CHECK(n > 0 && (size_t)n < sizeof(root_json));
        CHECK(drn_fwra_tuf_root_load((const uint8_t *)root_json, (size_t)n, root, ws) == DRN_FWRA_TUF_OK);
    }

    drn_fwra_sha256((const uint8_t *)payload, sizeof(payload)-1u, payload_digest);
    for (size_t i = 0u; i < 32u; ++i) payload_hex[2u*i] = hex[payload_digest[i] >> 4], payload_hex[2u*i+1u] = hex[payload_digest[i] & 15u];
    payload_hex[64] = '\0';
    n = snprintf(delegated_signed, sizeof(delegated_signed),
        "{\"_type\":\"targets\",\"spec_version\":\"1.0.0\",\"version\":4,\"expires\":\"2030-01-01T00:00:00Z\",\"targets\":{\"firmware/image.bin\":{\"length\":%zu,\"hashes\":{\"sha256\":\"%s\"}}}}",
        sizeof(payload)-1u, payload_hex);
    CHECK(n > 0 && (size_t)n < sizeof(delegated_signed));
    n = snprintf(delegated_targets, sizeof(delegated_targets),
        "{\"signed\":%s,\"signatures\":[{\"keyid\":\"%s\",\"sig\":\"aabb\"}]}", delegated_signed, kid);
    CHECK(n > 0 && (size_t)n < sizeof(delegated_targets));

    n = snprintf(top_signed, sizeof(top_signed),
        "{\"_type\":\"targets\",\"spec_version\":\"1.0.0\",\"version\":3,\"expires\":\"2030-01-01T00:00:00Z\",\"targets\":{},\"delegations\":{\"keys\":{\"%s\":%s},\"roles\":[{\"name\":\"vendor-board\",\"keyids\":[\"%s\"],\"threshold\":1,\"paths\":[\"firmware/*.bin\"],\"terminating\":true}]}}",
        kid, key_json, kid);
    CHECK(n > 0 && (size_t)n < sizeof(top_signed));
    n = snprintf(top_targets, sizeof(top_targets),
        "{\"signed\":%s,\"signatures\":[{\"keyid\":\"%s\",\"sig\":\"aabb\"}]}", top_signed, kid);
    CHECK(n > 0 && (size_t)n < sizeof(top_targets));

    drn_fwra_sha256((const uint8_t *)top_targets, strlen(top_targets), top_digest);
    drn_fwra_sha256((const uint8_t *)delegated_targets, strlen(delegated_targets), delegated_digest);
    for (size_t i = 0u; i < 32u; ++i) {
        top_hex[2u*i] = hex[top_digest[i] >> 4]; top_hex[2u*i+1u] = hex[top_digest[i] & 15u];
        delegated_hex[2u*i] = hex[delegated_digest[i] >> 4]; delegated_hex[2u*i+1u] = hex[delegated_digest[i] & 15u];
    }
    top_hex[64] = delegated_hex[64] = '\0';
    n = snprintf(snapshot_signed, sizeof(snapshot_signed),
        "{\"_type\":\"snapshot\",\"spec_version\":\"1.0.0\",\"version\":5,\"expires\":\"2030-01-01T00:00:00Z\",\"meta\":{\"targets.json\":{\"version\":3,\"length\":%zu,\"hashes\":{\"sha256\":\"%s\"}},\"vendor-board.json\":{\"version\":4,\"length\":%zu,\"hashes\":{\"sha256\":\"%s\"}}}}",
        strlen(top_targets), top_hex, strlen(delegated_targets), delegated_hex);
    CHECK(n > 0 && (size_t)n < sizeof(snapshot_signed));
    n = snprintf(snapshot, sizeof(snapshot),
        "{\"signed\":%s,\"signatures\":[{\"keyid\":\"%s\",\"sig\":\"aabb\"}]}", snapshot_signed, kid);
    CHECK(n > 0 && (size_t)n < sizeof(snapshot));
    drn_fwra_sha256((const uint8_t *)snapshot, strlen(snapshot), snapshot_digest);
    for (size_t i = 0u; i < 32u; ++i) snapshot_hex[2u*i] = hex[snapshot_digest[i] >> 4], snapshot_hex[2u*i+1u] = hex[snapshot_digest[i] & 15u];
    snapshot_hex[64] = '\0';
    n = snprintf(timestamp_signed, sizeof(timestamp_signed),
        "{\"_type\":\"timestamp\",\"spec_version\":\"1.0.0\",\"version\":6,\"expires\":\"2030-01-01T00:00:00Z\",\"meta\":{\"snapshot.json\":{\"version\":5,\"length\":%zu,\"hashes\":{\"sha256\":\"%s\"}}}}",
        strlen(snapshot), snapshot_hex);
    CHECK(n > 0 && (size_t)n < sizeof(timestamp_signed));
    n = snprintf(timestamp, sizeof(timestamp),
        "{\"signed\":%s,\"signatures\":[{\"keyid\":\"%s\",\"sig\":\"aabb\"}]}", timestamp_signed, kid);
    CHECK(n > 0 && (size_t)n < sizeof(timestamp));

    step.role_name = "vendor-board";
    step.json = (const uint8_t *)delegated_targets;
    step.json_size = strlen(delegated_targets);
    step.minimum_version = 4u;
    CHECK(drn_fwra_tuf_verify_repository(root,
        (const uint8_t *)timestamp, strlen(timestamp), 6u,
        (const uint8_t *)snapshot, strlen(snapshot), 5u,
        (const uint8_t *)top_targets, strlen(top_targets), 3u,
        &step, 1u, "firmware/image.bin", (const uint8_t *)payload, sizeof(payload)-1u,
        1790000000ull, accept_signature, &verify_calls, NULL, NULL, ws, &report) == DRN_FWRA_TUF_OK);
    CHECK(report.delegated_roles_verified == 1u && report.leaf_delegated.version == 4u);
    CHECK(verify_calls == 4u);
    CHECK(drn_fwra_tuf_verify_repository(root,
        (const uint8_t *)timestamp, strlen(timestamp), 6u,
        (const uint8_t *)snapshot, strlen(snapshot), 5u,
        (const uint8_t *)top_targets, strlen(top_targets), 3u,
        &step, DRN_FWRA_TUF_MAX_DELEGATION_DEPTH + 1u,
        "firmware/image.bin", (const uint8_t *)payload, sizeof(payload)-1u,
        1790000000ull, accept_signature, &verify_calls, NULL, NULL, ws, &report) == DRN_FWRA_TUF_E_LIMIT);
    {
        drn_fwra_tuf_delegated_metadata_t repeated[2] = { step, step };
        CHECK(drn_fwra_tuf_verify_repository(root,
            (const uint8_t *)timestamp, strlen(timestamp), 6u,
            (const uint8_t *)snapshot, strlen(snapshot), 5u,
            (const uint8_t *)top_targets, strlen(top_targets), 3u,
            repeated, 2u, "firmware/image.bin", (const uint8_t *)payload, sizeof(payload)-1u,
            1790000000ull, accept_signature, &verify_calls, NULL, NULL, ws, &report) == DRN_FWRA_TUF_E_SCHEMA);
    }

    {
        uint8_t tampered_payload[sizeof(payload)];
        memcpy(tampered_payload, payload, sizeof(payload) - 1u);
        tampered_payload[sizeof(payload) - 2u] ^= 1u;
        CHECK(drn_fwra_tuf_verify_repository(root,
            (const uint8_t *)timestamp, strlen(timestamp), 6u,
            (const uint8_t *)snapshot, strlen(snapshot), 5u,
            (const uint8_t *)top_targets, strlen(top_targets), 3u,
            &step, 1u, "firmware/image.bin", tampered_payload, sizeof(payload)-1u,
            1790000000ull, accept_signature, &verify_calls, NULL, NULL, ws, &report) == DRN_FWRA_TUF_E_HASH);
    }

    CHECK(drn_fwra_tuf_verify_repository(root,
        (const uint8_t *)timestamp, strlen(timestamp), 6u,
        (const uint8_t *)snapshot, strlen(snapshot), 5u,
        (const uint8_t *)top_targets, strlen(top_targets), 3u,
        &step, 1u, "firmware/unauthorized.img", (const uint8_t *)payload, sizeof(payload)-1u,
        1790000000ull, accept_signature, &verify_calls, NULL, NULL, ws, &report) == DRN_FWRA_TUF_E_PATH);

    /* Persistent state is advanced only after the full repository check above. */
    CHECK(drn_fwra_tuf_state_init(root, persistent_state) == DRN_FWRA_TUF_OK);
    CHECK(drn_fwra_tuf_state_advance(persistent_state, root,
        (const uint8_t *)timestamp, strlen(timestamp),
        (const uint8_t *)snapshot, strlen(snapshot), 1790000000ull,
        NULL, NULL, ws, candidate_state) == DRN_FWRA_TUF_OK);
    CHECK(candidate_state->timestamp_version == 6u &&
          candidate_state->snapshot_version == 5u &&
          candidate_state->metadata_count == 2u);
    {
        size_t wire_size = 0u;
        CHECK(drn_fwra_tuf_state_wire_size(candidate_state) > 0u);
        CHECK(drn_fwra_tuf_state_encode(candidate_state, state_wire,
            DRN_FWRA_TUF_STATE_WIRE_MAX, &wire_size) == DRN_FWRA_TUF_OK);
        CHECK(wire_size == drn_fwra_tuf_state_wire_size(candidate_state));
        CHECK(drn_fwra_tuf_state_decode(state_wire, wire_size, decoded_state) == DRN_FWRA_TUF_OK);
        CHECK(decoded_state->timestamp_version == 6u && decoded_state->metadata_count == 2u);
        state_wire[wire_size - 1u] ^= 0x01u;
        CHECK(drn_fwra_tuf_state_decode(state_wire, wire_size, decoded_state) == DRN_FWRA_TUF_E_HASH);
        state_wire[wire_size - 1u] ^= 0x01u;
        {
            uint8_t *legacy_wire = (uint8_t *)malloc(DRN_FWRA_TUF_STATE_WIRE_MAX);
            size_t legacy_size = 0u;
            CHECK(legacy_wire != NULL);
            if (legacy_wire != NULL) {
                legacy_size = make_v1_state_wire(candidate_state, legacy_wire,
                    DRN_FWRA_TUF_STATE_WIRE_MAX);
                CHECK(legacy_size > 0u);
                CHECK(drn_fwra_tuf_state_decode(legacy_wire, legacy_size,
                    decoded_state) == DRN_FWRA_TUF_OK);
                CHECK(decoded_state->format_version == DRN_FWRA_TUF_STATE_FORMAT_VERSION &&
                      decoded_state->metadata_count == candidate_state->metadata_count &&
                      strcmp(decoded_state->metadata[0].filename,
                             candidate_state->metadata[0].filename) == 0);
            }
            free(legacy_wire);
        }
        /* A maximum-length 0.9 role filename (127-byte role plus `.json`) survives a
         * state encode/decode round trip. */
        {
            size_t z, long_wire_size = 0u;
            CHECK(drn_fwra_tuf_state_init(root, persistent_state) == DRN_FWRA_TUF_OK);
            persistent_state->metadata_count = 1u;
            for (z = 0u; z < 127u; ++z) persistent_state->metadata[0].filename[z] = 'r';
            persistent_state->metadata[0].filename[127] = '.';
            persistent_state->metadata[0].filename[128] = 'j';
            persistent_state->metadata[0].filename[129] = 's';
            persistent_state->metadata[0].filename[130] = 'o';
            persistent_state->metadata[0].filename[131] = 'n';
            persistent_state->metadata[0].filename[132] = '\0';
            persistent_state->metadata[0].version = 1u;
            CHECK(drn_fwra_tuf_state_encode(persistent_state, state_wire,
                DRN_FWRA_TUF_STATE_WIRE_MAX, &long_wire_size) == DRN_FWRA_TUF_OK);
            CHECK(drn_fwra_tuf_state_decode(state_wire, long_wire_size,
                decoded_state) == DRN_FWRA_TUF_OK);
            CHECK(strlen(decoded_state->metadata[0].filename) == 132u);
        }
        /* A checksum-valid record with a filename lacking NUL termination is
           rejected without an unbounded read past the fixed-size field. */
        if (candidate_state->metadata_count > 0u) {
            uint8_t state_digest[32];
            CHECK(drn_fwra_tuf_state_encode(candidate_state, state_wire,
                DRN_FWRA_TUF_STATE_WIRE_MAX, &wire_size) == DRN_FWRA_TUF_OK);
            memset(state_wire + 164u, 'x', DRN_FWRA_TUF_STATE_NAME_SIZE);
            drn_fwra_sha256(state_wire, wire_size - 32u, state_digest);
            memcpy(state_wire + wire_size - 32u, state_digest, sizeof(state_digest));
            CHECK(drn_fwra_tuf_state_decode(state_wire, wire_size, decoded_state) == DRN_FWRA_TUF_E_SCHEMA);
        }
    }
    CHECK(drn_fwra_tuf_state_advance(candidate_state, root,
        (const uint8_t *)timestamp, strlen(timestamp),
        (const uint8_t *)snapshot, strlen(snapshot), 1790000000ull,
        NULL, NULL, ws, decoded_state) == DRN_FWRA_TUF_E_NO_UPDATE);
    /* Simulate a root already authenticated by the embedding application's
       sequential-rotation flow. A timestamp-role key-set change resets cached
       timestamp/snapshot and targets history, allowing a fast-forward recovery. */
    {
        drn_fwra_tuf_root_t *rotated_root =
            (drn_fwra_tuf_root_t *)malloc(sizeof(*rotated_root));
        uint32_t ri;
        int changed = 0;
        CHECK(rotated_root != NULL);
        if (rotated_root != NULL) {
            memcpy(rotated_root, root, sizeof(*rotated_root));
            rotated_root->version = root->version + 1u;
            for (ri = 0u; ri < rotated_root->role_count; ++ri) {
                if (strcmp(rotated_root->roles[ri].name, "timestamp") == 0 &&
                    rotated_root->roles[ri].key_count > 0u) {
                    rotated_root->roles[ri].keyids[0][0] =
                        rotated_root->roles[ri].keyids[0][0] == '0' ? '1' : '0';
                    changed = 1;
                    break;
                }
            }
            CHECK(changed);
            CHECK(drn_fwra_tuf_state_advance(candidate_state, rotated_root,
                (const uint8_t *)timestamp, strlen(timestamp),
                (const uint8_t *)snapshot, strlen(snapshot), 1790000000ull,
                NULL, NULL, ws, decoded_state) == DRN_FWRA_TUF_OK);
            CHECK(decoded_state->root_version == rotated_root->version &&
                  decoded_state->timestamp_version == 6u &&
                  decoded_state->snapshot_version == 5u &&
                  decoded_state->metadata_count == 2u);
            free(rotated_root);
        }
    }

    /* A strictly newer timestamp that points to a newer snapshot but rolls
       targets.json back must be rejected. */
    {
        char rollback_snapshot_signed[4096], rollback_snapshot[6144];
        char rollback_timestamp_signed[2048], rollback_timestamp[3072];
        uint8_t snap_hash[32]; char snap_hex[65];
        n = snprintf(rollback_snapshot_signed, sizeof(rollback_snapshot_signed),
            "{\"_type\":\"snapshot\",\"spec_version\":\"1.0.0\",\"version\":6,\"expires\":\"2030-01-01T00:00:00Z\",\"meta\":{\"targets.json\":{\"version\":2,\"length\":%zu,\"hashes\":{\"sha256\":\"%s\"}},\"vendor-board.json\":{\"version\":4,\"length\":%zu,\"hashes\":{\"sha256\":\"%s\"}}}}",
            strlen(top_targets), top_hex, strlen(delegated_targets), delegated_hex);
        CHECK(n > 0 && (size_t)n < sizeof(rollback_snapshot_signed));
        n = snprintf(rollback_snapshot, sizeof(rollback_snapshot),
            "{\"signed\":%s,\"signatures\":[{\"keyid\":\"%s\",\"sig\":\"aabb\"}]}",
            rollback_snapshot_signed, kid);
        CHECK(n > 0 && (size_t)n < sizeof(rollback_snapshot));
        drn_fwra_sha256((const uint8_t *)rollback_snapshot, strlen(rollback_snapshot), snap_hash);
        for (size_t z = 0u; z < 32u; ++z) {
            snap_hex[2u*z] = hex[snap_hash[z] >> 4];
            snap_hex[2u*z+1u] = hex[snap_hash[z] & 15u];
        }
        snap_hex[64] = '\0';
        n = snprintf(rollback_timestamp_signed, sizeof(rollback_timestamp_signed),
            "{\"_type\":\"timestamp\",\"spec_version\":\"1.0.0\",\"version\":7,\"expires\":\"2030-01-01T00:00:00Z\",\"meta\":{\"snapshot.json\":{\"version\":6,\"length\":%zu,\"hashes\":{\"sha256\":\"%s\"}}}}",
            strlen(rollback_snapshot), snap_hex);
        CHECK(n > 0 && (size_t)n < sizeof(rollback_timestamp_signed));
        n = snprintf(rollback_timestamp, sizeof(rollback_timestamp),
            "{\"signed\":%s,\"signatures\":[{\"keyid\":\"%s\",\"sig\":\"aabb\"}]}",
            rollback_timestamp_signed, kid);
        CHECK(n > 0 && (size_t)n < sizeof(rollback_timestamp));
        CHECK(drn_fwra_tuf_state_advance(candidate_state, root,
            (const uint8_t *)rollback_timestamp, strlen(rollback_timestamp),
            (const uint8_t *)rollback_snapshot, strlen(rollback_snapshot),
            1790000000ull, NULL, NULL, ws, decoded_state) == DRN_FWRA_TUF_E_VERSION);
    }

    /* Snapshot metadata filenames previously trusted cannot disappear. */
    {
        char removed_snapshot_signed[2048], removed_snapshot[3072];
        char removed_timestamp_signed[1024], removed_timestamp[2048];
        uint8_t snap_hash[32]; char snap_hex[65];
        n = snprintf(removed_snapshot_signed, sizeof(removed_snapshot_signed),
            "{\"_type\":\"snapshot\",\"spec_version\":\"1.0.0\",\"version\":6,\"expires\":\"2030-01-01T00:00:00Z\",\"meta\":{\"targets.json\":{\"version\":3,\"length\":%zu,\"hashes\":{\"sha256\":\"%s\"}}}}",
            strlen(top_targets), top_hex);
        CHECK(n > 0 && (size_t)n < sizeof(removed_snapshot_signed));
        n = snprintf(removed_snapshot, sizeof(removed_snapshot),
            "{\"signed\":%s,\"signatures\":[{\"keyid\":\"%s\",\"sig\":\"aabb\"}]}",
            removed_snapshot_signed, kid);
        CHECK(n > 0 && (size_t)n < sizeof(removed_snapshot));
        drn_fwra_sha256((const uint8_t *)removed_snapshot, strlen(removed_snapshot), snap_hash);
        for (size_t z = 0u; z < 32u; ++z) {
            snap_hex[2u*z] = hex[snap_hash[z] >> 4];
            snap_hex[2u*z+1u] = hex[snap_hash[z] & 15u];
        }
        snap_hex[64] = '\0';
        n = snprintf(removed_timestamp_signed, sizeof(removed_timestamp_signed),
            "{\"_type\":\"timestamp\",\"spec_version\":\"1.0.0\",\"version\":7,\"expires\":\"2030-01-01T00:00:00Z\",\"meta\":{\"snapshot.json\":{\"version\":6,\"length\":%zu,\"hashes\":{\"sha256\":\"%s\"}}}}",
            strlen(removed_snapshot), snap_hex);
        CHECK(n > 0 && (size_t)n < sizeof(removed_timestamp_signed));
        n = snprintf(removed_timestamp, sizeof(removed_timestamp),
            "{\"signed\":%s,\"signatures\":[{\"keyid\":\"%s\",\"sig\":\"aabb\"}]}",
            removed_timestamp_signed, kid);
        CHECK(n > 0 && (size_t)n < sizeof(removed_timestamp));
        CHECK(drn_fwra_tuf_state_advance(candidate_state, root,
            (const uint8_t *)removed_timestamp, strlen(removed_timestamp),
            (const uint8_t *)removed_snapshot, strlen(removed_snapshot),
            1790000000ull, NULL, NULL, ws, decoded_state) == DRN_FWRA_TUF_E_METADATA);
    }

    /* Equal timestamp version with altered bytes, and expired fixed-time
       metadata, are both rejected. */
    {
        char changed_timestamp_signed[2048], changed_timestamp[3072];
        n = snprintf(changed_timestamp_signed, sizeof(changed_timestamp_signed),
            "{\"_type\":\"timestamp\",\"spec_version\":\"1.0.0\",\"version\":6,\"expires\":\"2031-01-01T00:00:00Z\",\"meta\":{\"snapshot.json\":{\"version\":5,\"length\":%zu,\"hashes\":{\"sha256\":\"%s\"}}}}",
            strlen(snapshot), snapshot_hex);
        CHECK(n > 0 && (size_t)n < sizeof(changed_timestamp_signed));
        n = snprintf(changed_timestamp, sizeof(changed_timestamp),
            "{\"signed\":%s,\"signatures\":[{\"keyid\":\"%s\",\"sig\":\"aabb\"}]}",
            changed_timestamp_signed, kid);
        CHECK(n > 0 && (size_t)n < sizeof(changed_timestamp));
        CHECK(drn_fwra_tuf_state_advance(candidate_state, root,
            (const uint8_t *)changed_timestamp, strlen(changed_timestamp),
            (const uint8_t *)snapshot, strlen(snapshot), 1790000000ull,
            NULL, NULL, ws, decoded_state) == DRN_FWRA_TUF_E_VERSION);
        n = snprintf(changed_timestamp_signed, sizeof(changed_timestamp_signed),
            "{\"_type\":\"timestamp\",\"spec_version\":\"1.0.0\",\"version\":7,\"expires\":\"2020-01-01T00:00:00Z\",\"meta\":{\"snapshot.json\":{\"version\":5,\"length\":%zu,\"hashes\":{\"sha256\":\"%s\"}}}}",
            strlen(snapshot), snapshot_hex);
        CHECK(n > 0 && (size_t)n < sizeof(changed_timestamp_signed));
        n = snprintf(changed_timestamp, sizeof(changed_timestamp),
            "{\"signed\":%s,\"signatures\":[{\"keyid\":\"%s\",\"sig\":\"aabb\"}]}",
            changed_timestamp_signed, kid);
        CHECK(n > 0 && (size_t)n < sizeof(changed_timestamp));
        CHECK(drn_fwra_tuf_state_advance(candidate_state, root,
            (const uint8_t *)changed_timestamp, strlen(changed_timestamp),
            (const uint8_t *)snapshot, strlen(snapshot), 1790000000ull,
            NULL, NULL, ws, decoded_state) == DRN_FWRA_TUF_E_EXPIRED);
    }

    free(ws); free(root); free(persistent_state); free(candidate_state);
    free(decoded_state); free(state_wire);
}


static void test_tuf_ordered_delegation_resolution(void) {
    static const char key_json[] = "{\"keytype\":\"ed25519\",\"keyval\":{\"public\":\"72378e5bc588793e58f81c8533da64a2e8f1565c1fcc7f253496394ffc52542c\"},\"scheme\":\"ed25519\"}";
    static const char payload[] = "ordered delegation payload";
    static const char hex[] = "0123456789abcdef";
    uint8_t digest[32], payload_digest[32], empty_digest[32], vendor_digest[32];
    uint8_t top_digest[32], snapshot_digest[32];
    char kid[65], payload_hex[65], empty_hex[65], vendor_hex[65], top_hex[65], snapshot_hex[65];
    char nested_empty_hex[65], nested_snapshot_hex[65];
    char root_json[4096], empty_signed[1024], empty_json[2048];
    char empty_term_signed[1024], empty_term_json[2048];
    char vendor_signed[2048], vendor_json[3072], top_signed[4096], top_json[6144];
    char top_term_signed[4096], top_term_json[6144];
    char snapshot_signed[4096], snapshot_json[6144], timestamp_signed[2048], timestamp_json[3072];
    char snapshot_nested_signed[4096], snapshot_nested_json[6144];
    char timestamp_nested_signed[2048], timestamp_nested_json[3072];
    char snapshot_term_signed[4096], snapshot_term_json[6144], timestamp_term_signed[2048], timestamp_term_json[3072];
    drn_fwra_tuf_root_t *root = (drn_fwra_tuf_root_t *)malloc(sizeof(*root));
    drn_fwra_tuf_workspace_t *ws = (drn_fwra_tuf_workspace_t *)malloc(sizeof(*ws));
    drn_fwra_tuf_repository_report_t report;
    drn_fwra_tuf_delegated_metadata_t catalog[2];
    unsigned calls = 0u;
    int n;
    CHECK(root != NULL && ws != NULL);
    if (root == NULL || ws == NULL) { free(root); free(ws); return; }

    drn_fwra_sha256((const uint8_t *)key_json, strlen(key_json), digest);
    for (size_t i = 0u; i < 32u; ++i) { kid[2u*i] = hex[digest[i] >> 4]; kid[2u*i+1u] = hex[digest[i] & 15u]; }
    kid[64] = '\0';
    n = snprintf(root_json, sizeof(root_json),
        "{\"signed\":{\"_type\":\"root\",\"spec_version\":\"1.0.0\",\"version\":1,\"expires\":\"2030-01-01T00:00:00Z\",\"keys\":{\"%s\":%s},\"roles\":{\"root\":{\"keyids\":[\"%s\"],\"threshold\":1},\"targets\":{\"keyids\":[\"%s\"],\"threshold\":1},\"snapshot\":{\"keyids\":[\"%s\"],\"threshold\":1},\"timestamp\":{\"keyids\":[\"%s\"],\"threshold\":1}}},\"signatures\":[{\"keyid\":\"%s\",\"sig\":\"aabb\"}]}",
        kid, key_json, kid, kid, kid, kid, kid);
    CHECK(n > 0 && (size_t)n < sizeof(root_json));
    CHECK(drn_fwra_tuf_root_load((const uint8_t *)root_json, strlen(root_json), root, ws) == DRN_FWRA_TUF_OK);

    n = snprintf(empty_signed, sizeof(empty_signed),
        "{\"_type\":\"targets\",\"spec_version\":\"1.0.0\",\"version\":4,\"expires\":\"2030-01-01T00:00:00Z\",\"targets\":{},\"delegations\":{\"keys\":{\"%s\":%s},\"roles\":[{\"name\":\"targets\",\"keyids\":[\"%s\"],\"threshold\":1,\"paths\":[\"firmware/*.bin\"],\"terminating\":false}]}}",
        kid, key_json, kid);
    CHECK(n > 0 && (size_t)n < sizeof(empty_signed));
    n = snprintf(empty_json, sizeof(empty_json), "{\"signed\":%s,\"signatures\":[{\"keyid\":\"%s\",\"sig\":\"aabb\"}]}", empty_signed, kid);
    CHECK(n > 0 && (size_t)n < sizeof(empty_json));

    drn_fwra_sha256((const uint8_t *)payload, sizeof(payload)-1u, payload_digest);
    for (size_t i = 0u; i < 32u; ++i) { payload_hex[2u*i] = hex[payload_digest[i] >> 4]; payload_hex[2u*i+1u] = hex[payload_digest[i] & 15u]; }
    payload_hex[64] = '\0';
    n = snprintf(vendor_signed, sizeof(vendor_signed),
        "{\"_type\":\"targets\",\"spec_version\":\"1.0.0\",\"version\":4,\"expires\":\"2030-01-01T00:00:00Z\",\"targets\":{\"firmware/image.bin\":{\"length\":%zu,\"hashes\":{\"sha256\":\"%s\"}}}}",
        sizeof(payload)-1u, payload_hex);
    CHECK(n > 0 && (size_t)n < sizeof(vendor_signed));
    n = snprintf(vendor_json, sizeof(vendor_json), "{\"signed\":%s,\"signatures\":[{\"keyid\":\"%s\",\"sig\":\"aabb\"}]}", vendor_signed, kid);
    CHECK(n > 0 && (size_t)n < sizeof(vendor_json));

    drn_fwra_sha256((const uint8_t *)empty_json, strlen(empty_json), empty_digest);
    drn_fwra_sha256((const uint8_t *)vendor_json, strlen(vendor_json), vendor_digest);
    for (size_t i = 0u; i < 32u; ++i) {
        empty_hex[2u*i] = hex[empty_digest[i] >> 4]; empty_hex[2u*i+1u] = hex[empty_digest[i] & 15u];
        vendor_hex[2u*i] = hex[vendor_digest[i] >> 4]; vendor_hex[2u*i+1u] = hex[vendor_digest[i] & 15u];
    }
    empty_hex[64] = vendor_hex[64] = '\0';

    n = snprintf(top_signed, sizeof(top_signed),
        "{\"_type\":\"targets\",\"spec_version\":\"1.0.0\",\"version\":3,\"expires\":\"2030-01-01T00:00:00Z\",\"targets\":{},\"delegations\":{\"keys\":{\"%s\":%s},\"roles\":[{\"name\":\"preferred\",\"keyids\":[\"%s\"],\"threshold\":1,\"paths\":[\"firmware/*.bin\"],\"terminating\":false},{\"name\":\"vendor\",\"keyids\":[\"%s\"],\"threshold\":1,\"paths\":[\"firmware/*.bin\"],\"terminating\":true}]}}",
        kid, key_json, kid, kid);
    CHECK(n > 0 && (size_t)n < sizeof(top_signed));
    n = snprintf(top_json, sizeof(top_json), "{\"signed\":%s,\"signatures\":[{\"keyid\":\"%s\",\"sig\":\"aabb\"}]}", top_signed, kid);
    CHECK(n > 0 && (size_t)n < sizeof(top_json));
    drn_fwra_sha256((const uint8_t *)top_json, strlen(top_json), top_digest);
    for (size_t i = 0u; i < 32u; ++i) { top_hex[2u*i] = hex[top_digest[i] >> 4]; top_hex[2u*i+1u] = hex[top_digest[i] & 15u]; }
    top_hex[64] = '\0';

    n = snprintf(snapshot_signed, sizeof(snapshot_signed),
        "{\"_type\":\"snapshot\",\"spec_version\":\"1.0.0\",\"version\":5,\"expires\":\"2030-01-01T00:00:00Z\",\"meta\":{\"targets.json\":{\"version\":3,\"length\":%zu,\"hashes\":{\"sha256\":\"%s\"}},\"preferred.json\":{\"version\":4,\"length\":%zu,\"hashes\":{\"sha256\":\"%s\"}},\"vendor.json\":{\"version\":4,\"length\":%zu,\"hashes\":{\"sha256\":\"%s\"}}}}",
        strlen(top_json), top_hex, strlen(empty_json), empty_hex, strlen(vendor_json), vendor_hex);
    CHECK(n > 0 && (size_t)n < sizeof(snapshot_signed));
    n = snprintf(snapshot_json, sizeof(snapshot_json), "{\"signed\":%s,\"signatures\":[{\"keyid\":\"%s\",\"sig\":\"aabb\"}]}", snapshot_signed, kid);
    CHECK(n > 0 && (size_t)n < sizeof(snapshot_json));
    drn_fwra_sha256((const uint8_t *)snapshot_json, strlen(snapshot_json), snapshot_digest);
    for (size_t i = 0u; i < 32u; ++i) { snapshot_hex[2u*i] = hex[snapshot_digest[i] >> 4]; snapshot_hex[2u*i+1u] = hex[snapshot_digest[i] & 15u]; }
    snapshot_hex[64] = '\0';
    n = snprintf(timestamp_signed, sizeof(timestamp_signed),
        "{\"_type\":\"timestamp\",\"spec_version\":\"1.0.0\",\"version\":6,\"expires\":\"2030-01-01T00:00:00Z\",\"meta\":{\"snapshot.json\":{\"version\":5,\"length\":%zu,\"hashes\":{\"sha256\":\"%s\"}}}}",
        strlen(snapshot_json), snapshot_hex);
    CHECK(n > 0 && (size_t)n < sizeof(timestamp_signed));
    n = snprintf(timestamp_json, sizeof(timestamp_json), "{\"signed\":%s,\"signatures\":[{\"keyid\":\"%s\",\"sig\":\"aabb\"}]}", timestamp_signed, kid);
    CHECK(n > 0 && (size_t)n < sizeof(timestamp_json));

    /* Catalog is intentionally reversed: the signed roles array controls priority. */
    catalog[0].role_name = "vendor"; catalog[0].json = (const uint8_t *)vendor_json;
    catalog[0].json_size = strlen(vendor_json); catalog[0].minimum_version = 4u;
    catalog[1].role_name = "preferred"; catalog[1].json = (const uint8_t *)empty_json;
    catalog[1].json_size = strlen(empty_json); catalog[1].minimum_version = 4u;
    CHECK(drn_fwra_tuf_verify_repository_resolved(root,
        (const uint8_t *)timestamp_json, strlen(timestamp_json), 6u,
        (const uint8_t *)snapshot_json, strlen(snapshot_json), 5u,
        (const uint8_t *)top_json, strlen(top_json), 3u,
        catalog, 2u, "firmware/image.bin", (const uint8_t *)payload, sizeof(payload)-1u,
        1790000000ull, 32u, accept_signature, &calls, NULL, NULL, ws, &report) == DRN_FWRA_TUF_OK);
    CHECK(strcmp(report.resolved_role, "vendor") == 0);
    CHECK(report.delegated_roles_verified == 2u && report.roles_visited == 3u);
    CHECK(report.delegation_depth == 1u && strcmp(report.delegation_path[1], "vendor") == 0);
    CHECK(report.roles_considered == 3u);
    CHECK(report.roles_skipped_cycles == 1u);

    /* Both siblings now contain the same target. The first signed delegation
       must win even though the catalog is stored in the reverse order. */
    n = snprintf(snapshot_nested_signed, sizeof(snapshot_nested_signed),
        "{\"_type\":\"snapshot\",\"spec_version\":\"1.0.0\",\"version\":5,\"expires\":\"2030-01-01T00:00:00Z\",\"meta\":{\"targets.json\":{\"version\":3,\"length\":%zu,\"hashes\":{\"sha256\":\"%s\"}},\"preferred.json\":{\"version\":4,\"length\":%zu,\"hashes\":{\"sha256\" : \"%s\"}},\"vendor.json\":{\"version\":4,\"length\":%zu,\"hashes\":{\"sha256\":\"%s\"}}}}",
        strlen(top_json), top_hex, strlen(vendor_json), vendor_hex,
        strlen(vendor_json), vendor_hex);
    CHECK(n > 0 && (size_t)n < sizeof(snapshot_nested_signed));
    n = snprintf(snapshot_nested_json, sizeof(snapshot_nested_json),
        "{\"signed\":%s,\"signatures\":[{\"keyid\":\"%s\",\"sig\":\"aabb\"}]}",
        snapshot_nested_signed, kid);
    CHECK(n > 0 && (size_t)n < sizeof(snapshot_nested_json));
    {
        uint8_t priority_digest[32];
        drn_fwra_sha256((const uint8_t *)snapshot_nested_json, strlen(snapshot_nested_json), priority_digest);
        for (size_t i = 0u; i < 32u; ++i) {
            nested_snapshot_hex[2u*i] = hex[priority_digest[i] >> 4];
            nested_snapshot_hex[2u*i+1u] = hex[priority_digest[i] & 15u];
        }
        nested_snapshot_hex[64] = '\0';
    }
    n = snprintf(timestamp_nested_signed, sizeof(timestamp_nested_signed),
        "{\"_type\":\"timestamp\",\"spec_version\":\"1.0.0\",\"version\":6,\"expires\":\"2030-01-01T00:00:00Z\",\"meta\":{\"snapshot.json\":{\"version\":5,\"length\":%zu,\"hashes\":{\"sha256\":\"%s\"}}}}",
        strlen(snapshot_nested_json), nested_snapshot_hex);
    CHECK(n > 0 && (size_t)n < sizeof(timestamp_nested_signed));
    n = snprintf(timestamp_nested_json, sizeof(timestamp_nested_json),
        "{\"signed\":%s,\"signatures\":[{\"keyid\":\"%s\",\"sig\":\"aabb\"}]}",
        timestamp_nested_signed, kid);
    CHECK(n > 0 && (size_t)n < sizeof(timestamp_nested_json));
    catalog[1].json = (const uint8_t *)vendor_json;
    catalog[1].json_size = strlen(vendor_json);
    CHECK(drn_fwra_tuf_verify_repository_resolved(root,
        (const uint8_t *)timestamp_nested_json, strlen(timestamp_nested_json), 6u,
        (const uint8_t *)snapshot_nested_json, strlen(snapshot_nested_json), 5u,
        (const uint8_t *)top_json, strlen(top_json), 3u,
        catalog, 2u, "firmware/image.bin", (const uint8_t *)payload, sizeof(payload)-1u,
        1790000000ull, 32u, accept_signature, &calls, NULL, NULL, ws, &report) == DRN_FWRA_TUF_OK);
    CHECK(strcmp(report.resolved_role, "preferred") == 0);
    CHECK(report.delegated_roles_verified == 1u && report.roles_considered == 1u);
    catalog[1].json = (const uint8_t *)empty_json;
    catalog[1].json_size = strlen(empty_json);

    /* A path outside every delegation returns NOT_FOUND, not METADATA. */
    CHECK(drn_fwra_tuf_verify_repository_resolved(root,
        (const uint8_t *)timestamp_json, strlen(timestamp_json), 6u,
        (const uint8_t *)snapshot_json, strlen(snapshot_json), 5u,
        (const uint8_t *)top_json, strlen(top_json), 3u,
        catalog, 2u, "release/other.bin", (const uint8_t *)payload, sizeof(payload)-1u,
        1790000000ull, 32u, accept_signature, &calls, NULL, NULL, ws, &report) == DRN_FWRA_TUF_E_NOT_FOUND);

    /* A matching delegated role with no supplied metadata fails closed; the
       resolver must not silently skip it and trust a lower-priority sibling. */
    CHECK(drn_fwra_tuf_verify_repository_resolved(root,
        (const uint8_t *)timestamp_json, strlen(timestamp_json), 6u,
        (const uint8_t *)snapshot_json, strlen(snapshot_json), 5u,
        (const uint8_t *)top_json, strlen(top_json), 3u,
        catalog, 1u, "firmware/image.bin", (const uint8_t *)payload, sizeof(payload)-1u,
        1790000000ull, 32u, accept_signature, &calls, NULL, NULL, ws, &report) == DRN_FWRA_TUF_E_METADATA);

    /* A terminating edge nested below a non-terminating first sibling must
       prune pending siblings from the ancestor DFS frame as well. */
    n = snprintf(empty_term_signed, sizeof(empty_term_signed), "%s", empty_signed);
    CHECK(n > 0 && (size_t)n < sizeof(empty_term_signed));
    {
        char *term = strstr(empty_term_signed, "\"terminating\":false");
        CHECK(term != NULL);
        if (term != NULL) memcpy(term, "\"terminating\":true ", strlen("\"terminating\":true "));
    }
    n = snprintf(empty_term_json, sizeof(empty_term_json),
        "{\"signed\":%s,\"signatures\":[{\"keyid\":\"%s\",\"sig\":\"aabb\"}]}",
        empty_term_signed, kid);
    CHECK(n > 0 && (size_t)n < sizeof(empty_term_json));
    {
        uint8_t nested_digest[32];
        drn_fwra_sha256((const uint8_t *)empty_term_json, strlen(empty_term_json), nested_digest);
        for (size_t i = 0u; i < 32u; ++i) {
            nested_empty_hex[2u*i] = hex[nested_digest[i] >> 4];
            nested_empty_hex[2u*i+1u] = hex[nested_digest[i] & 15u];
        }
        nested_empty_hex[64] = '\0';
    }
    n = snprintf(snapshot_nested_signed, sizeof(snapshot_nested_signed),
        "{\"_type\":\"snapshot\",\"spec_version\":\"1.0.0\",\"version\":5,\"expires\":\"2030-01-01T00:00:00Z\",\"meta\":{\"targets.json\":{\"version\":3,\"length\":%zu,\"hashes\":{\"sha256\":\"%s\"}},\"preferred.json\":{\"version\":4,\"length\":%zu,\"hashes\":{\"sha256\":\"%s\"}},\"vendor.json\":{\"version\":4,\"length\":%zu,\"hashes\":{\"sha256\":\"%s\"}}}}",
        strlen(top_json), top_hex, strlen(empty_term_json), nested_empty_hex,
        strlen(vendor_json), vendor_hex);
    CHECK(n > 0 && (size_t)n < sizeof(snapshot_nested_signed));
    n = snprintf(snapshot_nested_json, sizeof(snapshot_nested_json),
        "{\"signed\":%s,\"signatures\":[{\"keyid\":\"%s\",\"sig\":\"aabb\"}]}",
        snapshot_nested_signed, kid);
    CHECK(n > 0 && (size_t)n < sizeof(snapshot_nested_json));
    {
        uint8_t nested_digest[32];
        drn_fwra_sha256((const uint8_t *)snapshot_nested_json, strlen(snapshot_nested_json), nested_digest);
        for (size_t i = 0u; i < 32u; ++i) {
            nested_snapshot_hex[2u*i] = hex[nested_digest[i] >> 4];
            nested_snapshot_hex[2u*i+1u] = hex[nested_digest[i] & 15u];
        }
        nested_snapshot_hex[64] = '\0';
    }
    n = snprintf(timestamp_nested_signed, sizeof(timestamp_nested_signed),
        "{\"_type\":\"timestamp\",\"spec_version\":\"1.0.0\",\"version\":6,\"expires\":\"2030-01-01T00:00:00Z\",\"meta\":{\"snapshot.json\":{\"version\":5,\"length\":%zu,\"hashes\":{\"sha256\":\"%s\"}}}}",
        strlen(snapshot_nested_json), nested_snapshot_hex);
    CHECK(n > 0 && (size_t)n < sizeof(timestamp_nested_signed));
    n = snprintf(timestamp_nested_json, sizeof(timestamp_nested_json),
        "{\"signed\":%s,\"signatures\":[{\"keyid\":\"%s\",\"sig\":\"aabb\"}]}",
        timestamp_nested_signed, kid);
    CHECK(n > 0 && (size_t)n < sizeof(timestamp_nested_json));
    catalog[1].json = (const uint8_t *)empty_term_json;
    catalog[1].json_size = strlen(empty_term_json);
    CHECK(drn_fwra_tuf_verify_repository_resolved(root,
        (const uint8_t *)timestamp_nested_json, strlen(timestamp_nested_json), 6u,
        (const uint8_t *)snapshot_nested_json, strlen(snapshot_nested_json), 5u,
        (const uint8_t *)top_json, strlen(top_json), 3u,
        catalog, 2u, "firmware/image.bin", (const uint8_t *)payload, sizeof(payload)-1u,
        1790000000ull, 32u, accept_signature, &calls, NULL, NULL, ws, &report) == DRN_FWRA_TUF_E_NOT_FOUND);
    CHECK(report.roles_visited == 2u && report.roles_skipped_cycles == 1u);
    CHECK(report.terminating_stops == 1u && report.roles_considered == 2u);
    catalog[1].json = (const uint8_t *)empty_json;
    catalog[1].json_size = strlen(empty_json);

    /* With the same first role terminating, the matching second sibling must
       not be considered even though its metadata and target are available. */
    n = snprintf(top_term_signed, sizeof(top_term_signed), "%s", top_signed);
    CHECK(n > 0 && (size_t)n < sizeof(top_term_signed));
    {
        char *term = strstr(top_term_signed, "\"terminating\":false");
        CHECK(term != NULL);
        if (term != NULL) memcpy(term, "\"terminating\":true ", strlen("\"terminating\":true "));
    }
    n = snprintf(top_term_json, sizeof(top_term_json), "{\"signed\":%s,\"signatures\":[{\"keyid\":\"%s\",\"sig\":\"aabb\"}]}", top_term_signed, kid);
    CHECK(n > 0 && (size_t)n < sizeof(top_term_json));
    drn_fwra_sha256((const uint8_t *)top_term_json, strlen(top_term_json), top_digest);
    for (size_t i = 0u; i < 32u; ++i) { top_hex[2u*i] = hex[top_digest[i] >> 4]; top_hex[2u*i+1u] = hex[top_digest[i] & 15u]; }
    top_hex[64] = '\0';
    n = snprintf(snapshot_term_signed, sizeof(snapshot_term_signed),
        "{\"_type\":\"snapshot\",\"spec_version\":\"1.0.0\",\"version\":5,\"expires\":\"2030-01-01T00:00:00Z\",\"meta\":{\"targets.json\":{\"version\":3,\"length\":%zu,\"hashes\":{\"sha256\":\"%s\"}},\"preferred.json\":{\"version\":4,\"length\":%zu,\"hashes\":{\"sha256\":\"%s\"}},\"vendor.json\":{\"version\":4,\"length\":%zu,\"hashes\":{\"sha256\":\"%s\"}}}}",
        strlen(top_term_json), top_hex, strlen(empty_json), empty_hex, strlen(vendor_json), vendor_hex);
    CHECK(n > 0 && (size_t)n < sizeof(snapshot_term_signed));
    n = snprintf(snapshot_term_json, sizeof(snapshot_term_json), "{\"signed\":%s,\"signatures\":[{\"keyid\":\"%s\",\"sig\":\"aabb\"}]}", snapshot_term_signed, kid);
    CHECK(n > 0 && (size_t)n < sizeof(snapshot_term_json));
    drn_fwra_sha256((const uint8_t *)snapshot_term_json, strlen(snapshot_term_json), snapshot_digest);
    for (size_t i = 0u; i < 32u; ++i) { snapshot_hex[2u*i] = hex[snapshot_digest[i] >> 4]; snapshot_hex[2u*i+1u] = hex[snapshot_digest[i] & 15u]; }
    snapshot_hex[64] = '\0';
    n = snprintf(timestamp_term_signed, sizeof(timestamp_term_signed),
        "{\"_type\":\"timestamp\",\"spec_version\":\"1.0.0\",\"version\":6,\"expires\":\"2030-01-01T00:00:00Z\",\"meta\":{\"snapshot.json\":{\"version\":5,\"length\":%zu,\"hashes\":{\"sha256\":\"%s\"}}}}",
        strlen(snapshot_term_json), snapshot_hex);
    CHECK(n > 0 && (size_t)n < sizeof(timestamp_term_signed));
    n = snprintf(timestamp_term_json, sizeof(timestamp_term_json), "{\"signed\":%s,\"signatures\":[{\"keyid\":\"%s\",\"sig\":\"aabb\"}]}", timestamp_term_signed, kid);
    CHECK(n > 0 && (size_t)n < sizeof(timestamp_term_json));
    CHECK(drn_fwra_tuf_verify_repository_resolved(root,
        (const uint8_t *)timestamp_term_json, strlen(timestamp_term_json), 6u,
        (const uint8_t *)snapshot_term_json, strlen(snapshot_term_json), 5u,
        (const uint8_t *)top_term_json, strlen(top_term_json), 3u,
        catalog, 2u, "firmware/image.bin", (const uint8_t *)payload, sizeof(payload)-1u,
        1790000000ull, 32u, accept_signature, &calls, NULL, NULL, ws, &report) == DRN_FWRA_TUF_E_NOT_FOUND);
    CHECK(report.terminating_stops == 1u && report.delegated_roles_verified == 1u);
    CHECK(report.roles_considered == 2u && report.roles_skipped_cycles == 1u);

    CHECK(drn_fwra_tuf_verify_repository_resolved(root,
        (const uint8_t *)timestamp_json, strlen(timestamp_json), 6u,
        (const uint8_t *)snapshot_json, strlen(snapshot_json), 5u,
        (const uint8_t *)top_json, strlen(top_json), 3u,
        catalog, 2u, "firmware/image.bin", (const uint8_t *)payload, sizeof(payload)-1u,
        1790000000ull, 1u, accept_signature, &calls, NULL, NULL, ws, &report) == DRN_FWRA_TUF_E_LIMIT);

    free(ws); free(root);
}

int main(void){test_uefi();test_tuf();test_tuf_link_and_target();test_tuf_delegations_and_names();test_tuf_end_to_end_repository();test_tuf_ordered_delegation_resolution();if(failures){fprintf(stderr,"UEFI/TUF tests: %d failure(s)\n",failures);return 1;}puts("UEFI/TUF tests: 6 test groups passed");return 0;}
