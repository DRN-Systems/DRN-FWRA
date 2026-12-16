#include "drn_fwra_elf_abi.h"
#include "drn_fwra_layout.h"
#include "drn_fwra_binary_sbom.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned failures;
#define CHECK(x) do { if (!(x)) { (void)printf("FAIL:%d: %s\n", __LINE__, #x); ++failures; } } while (0)
static void le16(uint8_t *p,uint16_t v){p[0]=(uint8_t)v;p[1]=(uint8_t)(v>>8);}
static void le32(uint8_t *p,uint32_t v){p[0]=(uint8_t)v;p[1]=(uint8_t)(v>>8);p[2]=(uint8_t)(v>>16);p[3]=(uint8_t)(v>>24);}
static void le64(uint8_t *p,uint64_t v){size_t i;for(i=0u;i<8u;++i)p[i]=(uint8_t)(v>>(8u*(unsigned)i));}
static size_t build_elf(uint8_t *b,size_t cap,uint64_t object_size,int changed_name)
{
    static const char names[]="\0exported_fn\0counter\0hidden_fn\0";
    const size_t symoff=64u, symsize=4u*24u, stroff=symoff+symsize, shoff=(stroff+sizeof(names)+7u)&~(size_t)7u;
    const size_t total=shoff+3u*64u; uint8_t *s;
    size_t off_counter=1u+sizeof("exported_fn"); size_t off_hidden=off_counter+sizeof("counter");
    if(cap<total) return 0u;
    memset(b,0,total);
    b[0]=0x7fu;b[1]='E';b[2]='L';b[3]='F';b[4]=2u;b[5]=1u;b[6]=1u;
    le16(b+16u,3u);le16(b+18u,62u);le32(b+20u,1u);le64(b+40u,shoff);
    le16(b+52u,64u);le16(b+58u,64u);le16(b+60u,3u);le16(b+62u,0u);
    s=b+symoff;
    le32(s+24u,1u);s[28]=0x12u;s[29]=0u;le16(s+30u,1u);le64(s+40u,0u);
    le32(s+48u,(uint32_t)off_counter);s[52]=0x11u;s[53]=0u;le16(s+54u,1u);le64(s+64u,object_size);
    le32(s+72u,(uint32_t)off_hidden);s[76]=0x12u;s[77]=2u;le16(s+78u,1u);
    memcpy(b+stroff,names,sizeof(names));
    if(changed_name!=0){static const char alt[]="renamed_fn";memcpy(b+stroff+1u,alt,sizeof(alt));}
    /* Null section. */
    /* .dynsym */
    s=b+shoff+64u;le32(s+4u,11u);le64(s+24u,symoff);le64(s+32u,symsize);le32(s+40u,2u);le64(s+48u,8u);le64(s+56u,24u);
    /* .dynstr */
    s=b+shoff+128u;le32(s+4u,3u);le64(s+24u,stroff);le64(s+32u,sizeof(names));le64(s+48u,1u);
    return total;
}
static void test_elf_abi(void)
{
    uint8_t old_elf[512],new_elf[512];size_t old_n,new_n;
    drn_fwra_elf_abi_workspace_t *ws=(drn_fwra_elf_abi_workspace_t *)malloc(sizeof(*ws));
    drn_fwra_elf_abi_report_t report;
    CHECK(ws!=NULL);if(ws==NULL)return;
    old_n=build_elf(old_elf,sizeof(old_elf),4u,0);new_n=build_elf(new_elf,sizeof(new_elf),4u,0);
    CHECK(old_n!=0u&&new_n==old_n);
    CHECK(drn_fwra_elf_compare_abi(old_elf,old_n,new_elf,new_n,ws,&report)==DRN_FWRA_ELF_OK);
    CHECK(report.comparison_complete==1u&&report.abi_surface_equal==1u);
    CHECK(report.previous_export_count==2u);
    new_n=build_elf(new_elf,sizeof(new_elf),8u,0);
    CHECK(drn_fwra_elf_compare_abi(old_elf,old_n,new_elf,new_n,ws,&report)==DRN_FWRA_ELF_OK);
    CHECK(report.changed_symbols==1u&&report.abi_surface_equal==0u);
    new_n=build_elf(new_elf,sizeof(new_elf),4u,0);
    le16(new_elf+16u,2u); /* ET_EXEC instead of ET_DYN: same exports, different ELF type. */
    CHECK(drn_fwra_elf_compare_abi(old_elf,old_n,new_elf,new_n,ws,&report)==DRN_FWRA_ELF_OK);
    CHECK(report.abi_surface_equal==0u &&
          (report.flags & DRN_FWRA_ELF_ABI_F_ELF_TYPE_MISMATCH)!=0u);
    new_n=build_elf(new_elf,sizeof(new_elf),4u,1);
    CHECK(drn_fwra_elf_compare_abi(old_elf,old_n,new_elf,new_n,ws,&report)==DRN_FWRA_ELF_OK);
    CHECK(report.added_symbols==1u&&report.removed_symbols==1u);
    old_elf[0]=0u;
    CHECK(drn_fwra_elf_compare_abi(old_elf,old_n,new_elf,new_n,ws,&report)==DRN_FWRA_ELF_E_FORMAT);
    free(ws);
}

static uint8_t *read_binary(const char *path,size_t *size)
{
    FILE *f=fopen(path,"rb");long end;uint8_t *data;
    if(f==NULL)return NULL;
    if(fseek(f,0,SEEK_END)!=0){fclose(f);return NULL;}
    end=ftell(f);if(end<=0||end>16L*1024L*1024L){fclose(f);return NULL;}
    if(fseek(f,0,SEEK_SET)!=0){fclose(f);return NULL;}
    data=(uint8_t *)malloc((size_t)end);if(data==NULL){fclose(f);return NULL;}
    if(fread(data,1u,(size_t)end,f)!=(size_t)end){free(data);fclose(f);return NULL;}
    fclose(f);*size=(size_t)end;return data;
}
static int has_versioned_symbol(const drn_fwra_elf_symbol_t *symbols, size_t count,
                                const char *name, const char *version)
{
    size_t i, j;
    for (i = 0u; i < count; ++i) {
        int name_equal = 1, version_equal = 1;
        for (j = 0u; name[j] != '\0' || symbols[i].name[j] != '\0'; ++j) {
            if (name[j] != symbols[i].name[j]) { name_equal = 0; break; }
        }
        for (j = 0u; version[j] != '\0' || symbols[i].version_name[j] != '\0'; ++j) {
            if (version[j] != symbols[i].version_name[j]) { version_equal = 0; break; }
        }
        if (name_equal && version_equal && symbols[i].version_hidden == 0u) return 1;
    }
    return 0;
}

static void test_real_elf_shared_objects(void)
{
#if defined(DRN_FWRA_FIXTURE_V1) && defined(DRN_FWRA_FIXTURE_V2)
    uint8_t *old_elf,*new_elf;size_t old_size=0u,new_size=0u;
    drn_fwra_elf_abi_workspace_t *ws=(drn_fwra_elf_abi_workspace_t *)malloc(sizeof(*ws));
    drn_fwra_elf_abi_report_t report;
    CHECK(ws!=NULL);if(ws==NULL)return;
    old_elf=read_binary(DRN_FWRA_FIXTURE_V1,&old_size);
    new_elf=read_binary(DRN_FWRA_FIXTURE_V2,&new_size);
    CHECK(old_elf!=NULL&&new_elf!=NULL);
    if(old_elf!=NULL&&new_elf!=NULL){
        { drn_fwra_elf_status_t est = drn_fwra_elf_compare_abi(old_elf,old_size,new_elf,new_size,ws,&report);
          if (est != DRN_FWRA_ELF_OK) (void)printf("real ELF compare status=%d\n", (int)est);
          CHECK(est==DRN_FWRA_ELF_OK); }
        CHECK(report.previous_export_count>=2u);
        CHECK(report.added_symbols>=1u);
        CHECK(report.changed_symbols>=1u);
#ifdef DRN_FWRA_TEST_GNU_VERSIONS
        CHECK(report.comparison_complete==1u);
        CHECK(report.previous_versioned_symbols>=2u);
        CHECK(report.candidate_versioned_symbols>=2u);
        CHECK(has_versioned_symbol(ws->previous, report.previous_export_count,
                                   "drn_fwra_fixture_api", "DRN_FWRA_1.0"));
        CHECK(has_versioned_symbol(ws->candidate, report.candidate_export_count,
                                   "drn_fwra_fixture_state", "DRN_FWRA_DATA_1.0"));
        CHECK((report.flags & DRN_FWRA_ELF_ABI_F_VERSION_SECTIONS_PRESENT)!=0u);
        CHECK((report.flags & DRN_FWRA_ELF_ABI_F_DEPENDENCY_VERSION_SECTIONS)==0u);
        CHECK(report.previous_build_id_size==20u && report.candidate_build_id_size==20u);
        CHECK((report.flags & DRN_FWRA_ELF_ABI_F_BUILD_ID_CHANGED)!=0u);
#endif
        {
            drn_fwra_artifact_t artifact = {0};
            drn_fwra_sbom_component_t component = {0};
            drn_fwra_binary_sbom_report_t correlation;
            drn_fwra_sha256(old_elf, old_size, artifact.expected_sha256);
            artifact.component_id = "fixture-lib";
            component.component_id = "fixture-lib";
            component.hash_algorithm = "sha256";
            component.hash = artifact.expected_sha256;
            component.hash_size = DRN_FWRA_SHA256_SIZE;
            CHECK(drn_fwra_correlate_elf_binary_sbom(old_elf, old_size, &artifact,
                &component, ws, &correlation) == DRN_FWRA_BINARY_SBOM_OK);
            CHECK(correlation.correlation_complete == 1u && correlation.consistent == 1u);
            CHECK(correlation.elf_metadata_available == 1u);
            CHECK(correlation.elf_build_id_size == 20u);
            component.hash = new_elf; /* Wrong pointer/length combination must fail closed. */
            component.hash_size = DRN_FWRA_SHA256_SIZE;
            CHECK(drn_fwra_correlate_elf_binary_sbom(old_elf, old_size, &artifact,
                &component, ws, &correlation) == DRN_FWRA_BINARY_SBOM_OK);
            CHECK(correlation.consistent == 0u &&
                  (correlation.flags & DRN_FWRA_BINARY_SBOM_F_SBOM_HASH_MISMATCH) != 0u);
            component.hash = artifact.expected_sha256;
            component.component_id = "wrong-component";
            CHECK(drn_fwra_correlate_elf_binary_sbom(old_elf, old_size, &artifact,
                &component, ws, &correlation) == DRN_FWRA_BINARY_SBOM_OK);
            CHECK((correlation.flags & DRN_FWRA_BINARY_SBOM_F_COMPONENT_ID_MISMATCH) != 0u);
            CHECK(correlation.consistent == 0u);
        }
    }
    free(old_elf);free(new_elf);free(ws);
#endif
}

static void test_imported_symbol_version_requirements(void)
{
#if defined(DRN_FWRA_TEST_IMPORT_VERSIONS) && defined(DRN_FWRA_IMPORT_FIXTURE)
    uint8_t *fixture;
    size_t fixture_size = 0u;
    drn_fwra_elf_abi_workspace_t *ws;
    drn_fwra_elf_abi_report_t report;
    drn_fwra_elf_status_t st;
    fixture = read_binary(DRN_FWRA_IMPORT_FIXTURE, &fixture_size);
    CHECK(fixture != NULL);
    if (fixture == NULL) return;
    ws = (drn_fwra_elf_abi_workspace_t *)malloc(sizeof(*ws));
    CHECK(ws != NULL);
    if (ws != NULL) {
        st = drn_fwra_elf_compare_abi(fixture, fixture_size, fixture, fixture_size, ws, &report);
        CHECK(st == DRN_FWRA_ELF_OK);
        if (st == DRN_FWRA_ELF_OK) {
            CHECK((report.flags & DRN_FWRA_ELF_ABI_F_DEPENDENCY_VERSION_SECTIONS) != 0u);
            CHECK((report.flags & DRN_FWRA_ELF_ABI_F_IMPORT_VERSION_REQUIREMENTS_PRESENT) != 0u);
            CHECK((report.flags & DRN_FWRA_ELF_ABI_F_IMPORT_VERSION_UNRESOLVED) == 0u);
            CHECK(report.comparison_complete == 1u);
            CHECK(report.previous_versioned_imports >= 2u);
            CHECK(report.candidate_versioned_imports >= 2u);
            CHECK(report.added_import_requirements == 0u);
            CHECK(report.removed_import_requirements == 0u);
            CHECK(report.changed_import_requirements == 0u);
            CHECK(strcmp(ws->previous_imports[0].needed_library, "libc.so.6") == 0 ||
                  strcmp(ws->previous_imports[1].needed_library, "libc.so.6") == 0);
            {
                int found_puts = 0;
                for (size_t i = 0u; i < report.previous_versioned_imports; ++i) {
                    if (strcmp(ws->previous_imports[i].name, "puts") == 0 &&
                        strcmp(ws->previous_imports[i].needed_library, "libc.so.6") == 0 &&
                        strcmp(ws->previous_imports[i].version_name, "GLIBC_2.2.5") == 0)
                        found_puts = 1;
                }
                CHECK(found_puts == 1);
            }
        }
        /* A damaged version-name string must fail the Vernaux ELF-hash check. */
        {
            static const char marker[] = "GLIBC_2.2.5";
            size_t k;
            int changed = 0;
            for (k = 0u; k + sizeof(marker) - 1u < fixture_size; ++k) {
                if (memcmp(fixture + k, marker, sizeof(marker) - 1u) == 0) {
                    fixture[k] ^= 1u;
                    changed = 1;
                    break;
                }
            }
            CHECK(changed == 1);
            if (changed && ws != NULL)
                CHECK(drn_fwra_elf_compare_abi(fixture, fixture_size, fixture,
                    fixture_size, ws, &report) == DRN_FWRA_ELF_E_FORMAT);
        }
        free(ws);
    }
    free(fixture);
#endif
}

static void test_import_requirement_delta(void)
{
#if defined(DRN_FWRA_IMPORT_FIXTURE) && defined(DRN_FWRA_IMPORT_FIXTURE_V2)
    uint8_t *old_elf, *new_elf;
    size_t old_size = 0u, new_size = 0u;
    drn_fwra_elf_abi_workspace_t *ws = (drn_fwra_elf_abi_workspace_t *)malloc(sizeof(*ws));
    drn_fwra_elf_abi_report_t report;
    CHECK(ws != NULL);
    if (ws == NULL) return;
    old_elf = read_binary(DRN_FWRA_IMPORT_FIXTURE, &old_size);
    new_elf = read_binary(DRN_FWRA_IMPORT_FIXTURE_V2, &new_size);
    CHECK(old_elf != NULL && new_elf != NULL);
    if (old_elf != NULL && new_elf != NULL) {
        CHECK(drn_fwra_elf_compare_abi(old_elf, old_size, new_elf, new_size,
            ws, &report) == DRN_FWRA_ELF_OK);
        CHECK(report.comparison_complete == 1u);
        CHECK(report.added_import_requirements >= 1u);
        CHECK(report.removed_import_requirements >= 1u);
        CHECK(report.abi_surface_equal == 0u);
        CHECK(memcmp(report.previous_fingerprint, report.candidate_fingerprint,
                     DRN_FWRA_SHA256_SIZE) != 0);
    }
    free(old_elf); free(new_elf); free(ws);
#endif
}

static void test_layout(void)
{
    drn_fwra_partition_t p[3]={{0}};drn_fwra_layout_t layout={0};drn_fwra_layout_report_t report;
    uint8_t container[64]={0};drn_fwra_artifact_t artifact={0};drn_fwra_release_t release={0};
    p[0].partition_id="boot-a";p[0].component_id="boot";p[0].slot_group="boot";p[0].offset=0u;p[0].size=0x2000u;p[0].alignment=0x1000u;p[0].erase_block_size=0x1000u;p[0].slot=DRN_FWRA_SLOT_A;p[0].flags=DRN_FWRA_PARTITION_F_REQUIRED;
    p[1].partition_id="boot-b";p[1].component_id="boot-b";p[1].slot_group="boot";p[1].offset=0x2000u;p[1].size=0x2000u;p[1].alignment=0x1000u;p[1].erase_block_size=0x1000u;p[1].slot=DRN_FWRA_SLOT_B;
    p[2].partition_id="app";p[2].component_id="app";p[2].offset=0x4000u;p[2].size=0x4000u;p[2].alignment=0x1000u;p[2].erase_block_size=0x1000u;
    layout.layout_id="layout-v1";layout.device_size=0x8000u;layout.partitions=p;layout.partition_count=3u;
    layout.flags=DRN_FWRA_LAYOUT_F_REQUIRE_AB_PAIRS;
    CHECK(drn_fwra_audit_flash_layout(&layout,NULL,&report)==DRN_FWRA_OK);
    CHECK(report.layout_valid==1u&&report.error_count==0u);
    p[2].offset=0x3000u;
    CHECK(drn_fwra_audit_flash_layout(&layout,NULL,&report)==DRN_FWRA_OK);
    CHECK(report.layout_valid==0u&&report.error_count!=0u);
    p[2].offset=0x4000u;artifact.component_id="app";artifact.payload_size=0x5000u;release.container=container;release.container_size=sizeof(container);release.artifacts=&artifact;release.artifact_count=1u;
    layout.flags|=DRN_FWRA_LAYOUT_F_REQUIRE_COMPONENT_COVERAGE;
    CHECK(drn_fwra_audit_flash_layout(&layout,&release,&report)==DRN_FWRA_OK);
    CHECK(report.layout_valid==0u); /* Payload too large and required boot partition absent. */
    p[2].offset=0x5000u;p[2].size=0x3000u;
    layout.flags|=DRN_FWRA_LAYOUT_F_REJECT_GAPS;
    CHECK(drn_fwra_audit_flash_layout(&layout,&release,&report)==DRN_FWRA_OK);
    CHECK(report.layout_valid==0u); /* Gap between boot slots and app. */
}
int main(void)
{
    test_elf_abi();test_real_elf_shared_objects();
    test_imported_symbol_version_requirements();
    test_import_requirement_delta();
    test_layout();
    if(failures!=0u)return 1;
    (void)printf("DRN-FWRA binary assurance: 5 test groups passed\n");return 0;
}
