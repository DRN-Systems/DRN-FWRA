#include "drn_fwra.h"
#include <stdio.h>
#include <string.h>

static int failures=0;
#define CHECK(x) do { if(!(x)) { printf("FAIL:%d: %s\n",__LINE__,#x); failures++; } } while(0)
static int sig_ok(void *ctx,const uint8_t *m,size_t ml,const uint8_t *s,size_t sl,const char *kid) {
    (void)ctx;(void)m;(void)ml;(void)s;(void)sl;(void)kid; return 1;
}
static int has_code(const drn_fwra_report_t *r,drn_fwra_finding_code_t c) {
    size_t i; for(i=0;i<r->finding_count;i++)if(r->findings[i].code==c)return 1; return 0;
}
static void test_version_string(void) { CHECK(strcmp(drn_fwra_version_string(), "0.19.0") == 0); }
static void test_sha256(void) {
    static const uint8_t want_abc[32]={0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad};
    static const uint8_t want_empty[32]={0xe3,0xb0,0xc4,0x42,0x98,0xfc,0x1c,0x14,0x9a,0xfb,0xf4,0xc8,0x99,0x6f,0xb9,0x24,0x27,0xae,0x41,0xe4,0x64,0x9b,0x93,0x4c,0xa4,0x95,0x99,0x1b,0x78,0x52,0xb8,0x55};
    static const uint8_t want_long[32]={0x24,0x8d,0x6a,0x61,0xd2,0x06,0x38,0xb8,0xe5,0xc0,0x26,0x93,0x0c,0x3e,0x60,0x39,0xa3,0x3c,0xe4,0x59,0x64,0xff,0x21,0x67,0xf6,0xec,0xed,0xd4,0x19,0xdb,0x06,0xc1};
    static const char long_input[] = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    uint8_t got[32]; drn_fwra_sha256((const uint8_t *)"abc",3,got); CHECK(memcmp(got,want_abc,32)==0);
    drn_fwra_sha256((const uint8_t *)0,0,got); CHECK(memcmp(got,want_empty,32)==0);
    drn_fwra_sha256((const uint8_t *)long_input,sizeof(long_input)-1u,got); CHECK(memcmp(got,want_long,32)==0);
}
static void make_valid(drn_fwra_release_t *r,drn_fwra_policy_t *p,drn_fwra_artifact_t *a,
                       uint8_t *container,uint8_t *manifest,uint8_t *signature) {
    size_t i; static const uint8_t payload[]="firmware-payload-v1";
    for(i=0;i<sizeof(payload)-1;i++)container[i]=payload[i];
    a->name="main-image";a->component_id="main";a->target_family="stm32g4-demo";
    a->hardware_revision_min=1;a->hardware_revision_max=4;a->version=7;a->security_counter=9;
    a->payload_offset=0;a->payload_size=sizeof(payload)-1;drn_fwra_sha256(container,a->payload_size,a->expected_sha256);
    a->slot_group="main";a->slot=DRN_FWRA_SLOT_A;a->flags=0;a->dependencies=0;a->dependency_count=0;
    r->container=container;r->container_size=sizeof(payload)-1;r->canonical_manifest=manifest;r->canonical_manifest_size=4;
    r->manifest_signature=signature;r->manifest_signature_size=4;r->manifest_key_id="test-key";r->artifacts=a;r->artifact_count=1;
    p->target_family="stm32g4-demo";p->hardware_revision=2;p->minimum_security_counter=5;
    p->flags=DRN_FWRA_POLICY_F_REQUIRE_SIGNATURE;p->verify_signature=sig_ok;p->signature_context=0;
}
static void test_valid_release(void) {
    drn_fwra_release_t r={0};drn_fwra_policy_t p={0};drn_fwra_artifact_t a={0};drn_fwra_report_t rep;
    uint8_t c[64]={0},m[4]={1,2,3,4},s[4]={5,6,7,8};make_valid(&r,&p,&a,c,m,s);
    CHECK(drn_fwra_audit(&r,&p,&rep)==DRN_FWRA_OK);CHECK(rep.error_count==0);CHECK(rep.verified_payloads==1);CHECK(rep.verified_signatures==1);
}
static void test_hash_mismatch(void) {
    drn_fwra_release_t r={0};drn_fwra_policy_t p={0};drn_fwra_artifact_t a={0};drn_fwra_report_t rep;
    uint8_t c[64]={0},m[4]={1},s[4]={2};make_valid(&r,&p,&a,c,m,s);c[0]^=1;
    drn_fwra_audit(&r,&p,&rep);CHECK(has_code(&rep,DRN_FWRA_F_PAYLOAD_HASH_MISMATCH));
}
static void test_bounds(void) {
    drn_fwra_release_t r={0};drn_fwra_policy_t p={0};drn_fwra_artifact_t a={0};drn_fwra_report_t rep;
    uint8_t c[64]={0},m[4]={1},s[4]={2};make_valid(&r,&p,&a,c,m,s);a.payload_offset=UINT64_MAX-2u;a.payload_size=16;
    drn_fwra_audit(&r,&p,&rep);CHECK(has_code(&rep,DRN_FWRA_F_PAYLOAD_OUT_OF_RANGE));
}
static void test_signature_fail(void) {
    drn_fwra_release_t r={0};drn_fwra_policy_t p={0};drn_fwra_artifact_t a={0};drn_fwra_report_t rep;
    uint8_t c[64]={0},m[4]={1},s[4]={2};make_valid(&r,&p,&a,c,m,s);p.verify_signature=0;
    drn_fwra_audit(&r,&p,&rep);CHECK(has_code(&rep,DRN_FWRA_F_SIGNATURE_VERIFIER_MISSING));
}
static void test_rollback(void) {
    drn_fwra_release_t r={0};drn_fwra_policy_t p={0};drn_fwra_artifact_t a={0};drn_fwra_report_t rep;
    uint8_t c[64]={0},m[4]={1},s[4]={2};make_valid(&r,&p,&a,c,m,s);p.minimum_security_counter=10;
    drn_fwra_audit(&r,&p,&rep);CHECK(has_code(&rep,DRN_FWRA_F_ROLLBACK_INDEX_TOO_LOW));
}
static void test_missing_recovery(void) {
    drn_fwra_release_t r={0};drn_fwra_policy_t p={0};drn_fwra_artifact_t a={0};drn_fwra_report_t rep;
    uint8_t c[64]={0},m[4]={1},s[4]={2};make_valid(&r,&p,&a,c,m,s);p.flags|=DRN_FWRA_POLICY_F_REQUIRE_RECOVERY;
    drn_fwra_audit(&r,&p,&rep);CHECK(has_code(&rep,DRN_FWRA_F_RECOVERY_MISSING));
}
static void test_dependency_and_duplicate(void) {
    drn_fwra_release_t r={0};drn_fwra_policy_t p={0};drn_fwra_artifact_t a[2]={{0}};drn_fwra_report_t rep;
    drn_fwra_dependency_t d={"boot",3,5};uint8_t c[64]={0},m[4]={1},s[4]={2};make_valid(&r,&p,&a[0],c,m,s);
    a[0].dependencies=&d;a[0].dependency_count=1;a[1]=a[0];a[1].name="main-image";a[1].dependencies=0;a[1].dependency_count=0;
    r.artifacts=a;r.artifact_count=2;drn_fwra_audit(&r,&p,&rep);
    CHECK(has_code(&rep,DRN_FWRA_F_DEPENDENCY_MISSING));CHECK(has_code(&rep,DRN_FWRA_F_DUPLICATE_ARTIFACT));
}
static void test_dependency_invalid_id(void) {
    drn_fwra_release_t r={0}; drn_fwra_policy_t p={0};
    drn_fwra_artifact_t a={0}; drn_fwra_dependency_t d={0};
    drn_fwra_report_t rep; uint8_t c[64]={0},m[4]={1},s[4]={2};
    make_valid(&r,&p,&a,c,m,s); a.dependencies=&d; a.dependency_count=1u;
    drn_fwra_audit(&r,&p,&rep);
    CHECK(has_code(&rep,DRN_FWRA_F_METADATA_UNVERIFIABLE));
    CHECK(!has_code(&rep,DRN_FWRA_F_DEPENDENCY_MISSING));
}
static void test_overlap(void) {
    drn_fwra_release_t r={0};drn_fwra_policy_t p={0};drn_fwra_artifact_t a[2]={{0}};drn_fwra_report_t rep;
    uint8_t c[64]={0},m[4]={1},s[4]={2};make_valid(&r,&p,&a[0],c,m,s);
    a[1]=a[0];a[1].name="overlap-image";a[1].component_id="aux";a[1].payload_offset=8;a[1].payload_size=8;
    drn_fwra_sha256(c+8,8,a[1].expected_sha256);r.artifacts=a;r.artifact_count=2;p.flags|=DRN_FWRA_POLICY_F_REJECT_OVERLAP;
    drn_fwra_audit(&r,&p,&rep);CHECK(has_code(&rep,DRN_FWRA_F_PAYLOAD_OVERLAP));
}
static void test_target_and_revision(void) {
    drn_fwra_release_t r={0};drn_fwra_policy_t p={0};drn_fwra_artifact_t a={0};drn_fwra_report_t rep;
    uint8_t c[64]={0},m[4]={1},s[4]={2};make_valid(&r,&p,&a,c,m,s);p.target_family="other-family";p.hardware_revision=9;
    drn_fwra_audit(&r,&p,&rep);CHECK(has_code(&rep,DRN_FWRA_F_TARGET_MISMATCH));CHECK(has_code(&rep,DRN_FWRA_F_HARDWARE_REVISION_MISMATCH));
}
static void test_ab_metadata_missing(void) {
    drn_fwra_release_t r={0};drn_fwra_policy_t p={0};drn_fwra_artifact_t a={0};drn_fwra_report_t rep;
    uint8_t c[64]={0},m[4]={1},s[4]={2};make_valid(&r,&p,&a,c,m,s);a.slot_group=0;a.slot=DRN_FWRA_NO_SLOT;
    p.flags|=DRN_FWRA_POLICY_F_REQUIRE_AB_PAIR;drn_fwra_audit(&r,&p,&rep);CHECK(has_code(&rep,DRN_FWRA_F_AB_SLOT_MISSING));
}
static void test_ab_pair(void) {
    drn_fwra_release_t r={0};drn_fwra_policy_t p={0};drn_fwra_artifact_t a[2]={{0}};drn_fwra_report_t rep;
    uint8_t c[64]={0},m[4]={1},s[4]={2};make_valid(&r,&p,&a[0],c,m,s);a[0].slot=DRN_FWRA_SLOT_A;
    a[1]=a[0];a[1].name="main-image-b";a[1].slot=DRN_FWRA_SLOT_B;r.artifacts=a;r.artifact_count=2;p.flags|=DRN_FWRA_POLICY_F_REQUIRE_AB_PAIR;
    drn_fwra_audit(&r,&p,&rep);CHECK(rep.error_count==0);
    a[1].version=8;drn_fwra_audit(&r,&p,&rep);CHECK(has_code(&rep,DRN_FWRA_F_AB_SLOT_MISMATCH));
}
int main(void) {
    test_version_string();test_sha256();test_valid_release();test_hash_mismatch();test_bounds();test_signature_fail();
    test_rollback();test_missing_recovery();test_dependency_and_duplicate();test_dependency_invalid_id();test_overlap();test_target_and_revision();test_ab_metadata_missing();test_ab_pair();
    if(failures){printf("%d test assertion(s) failed\n",failures);return 1;}
    printf("DRN-FWRA: 14 test groups passed\n");return 0;
}
