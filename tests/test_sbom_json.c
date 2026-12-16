#include "drn_fwra_sbom_json.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned failures;
#define CHECK(x) do { if (!(x)) { (void)printf("FAIL:%d: %s\n", __LINE__, #x); ++failures; } } while (0)

static const char cyclone[] =
"{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.5\",\"serialNumber\":\"urn:uuid:release-1\","
"\"components\":["
"{\"type\":\"firmware\",\"bom-ref\":\"boot\",\"name\":\"bootloader\",\"version\":\"2.1.3\",\"hashes\":[{\"alg\":\"SHA-256\",\"content\":\"0000000000000000000000000000000000000000000000000000000000000000\"}]},"
"{\"type\":\"firmware\",\"bom-ref\":\"app\",\"name\":\"application\",\"version\":\"7\",\"purl\":\"pkg:generic/application@7\"}],"
"\"dependencies\":[{\"ref\":\"app\",\"dependsOn\":[\"boot\"]}]}";
static const char spdx[] =
"{\"spdxVersion\":\"SPDX-2.3\",\"SPDXID\":\"SPDXRef-DOCUMENT\",\"name\":\"release\","
"\"packages\":["
"{\"name\":\"boot\",\"SPDXID\":\"SPDXRef-Boot\",\"versionInfo\":\"2\",\"checksums\":[{\"algorithm\":\"SHA256\",\"checksumValue\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}]},"
"{\"name\":\"app\",\"SPDXID\":\"SPDXRef-App\",\"versionInfo\":\"3\",\"externalRefs\":[{\"referenceType\":\"purl\",\"referenceCategory\":\"PACKAGE-MANAGER\",\"referenceLocator\":\"pkg:generic/app@3\"}]}],"
"\"relationships\":[{\"spdxElementId\":\"SPDXRef-App\",\"relationshipType\":\"DEPENDS_ON\",\"relatedSpdxElement\":\"SPDXRef-Boot\"}]}";

static void test_cyclonedx(void)
{
    drn_fwra_sbom_json_workspace_t *ws = (drn_fwra_sbom_json_workspace_t *)0;
    const drn_fwra_sbom_t *sbom = NULL;
    drn_fwra_sbom_json_status_t st;
    ws = (drn_fwra_sbom_json_workspace_t *)malloc(sizeof(*ws));
    CHECK(ws != NULL); if (ws == NULL) return;
    st = drn_fwra_sbom_parse_json((const uint8_t *)cyclone, sizeof(cyclone)-1u, ws, &sbom);
    CHECK(st == DRN_FWRA_SBOM_JSON_OK);
    CHECK(sbom != NULL);
    if (sbom != NULL) {
        CHECK(sbom->source_format == DRN_FWRA_SBOM_FORMAT_CYCLONEDX);
        CHECK(sbom->component_count == 2u);
        CHECK(strcmp(sbom->document_id, "urn:uuid:release-1") == 0);
        CHECK(strcmp(sbom->components[0].component_id, "boot") == 0);
        CHECK(sbom->components[0].version == 2001003u);
        CHECK(sbom->components[0].hash_size == 32u);
        CHECK(sbom->components[1].version == 7u);
        CHECK(sbom->components[1].dependency_count == 1u);
        CHECK(strcmp(sbom->components[1].dependencies[0], "boot") == 0);
    }
    free(ws);
}
static void test_spdx(void)
{
    drn_fwra_sbom_json_workspace_t *ws = (drn_fwra_sbom_json_workspace_t *)malloc(sizeof(*ws));
    const drn_fwra_sbom_t *sbom = NULL;
    CHECK(ws != NULL); if (ws == NULL) return;
    CHECK(drn_fwra_sbom_parse_json((const uint8_t *)spdx, sizeof(spdx)-1u, ws, &sbom) == DRN_FWRA_SBOM_JSON_OK);
    CHECK(sbom != NULL);
    if (sbom != NULL) {
        CHECK(sbom->source_format == DRN_FWRA_SBOM_FORMAT_SPDX);
        CHECK(sbom->component_count == 2u);
        CHECK(strcmp(sbom->components[0].component_id, "boot") == 0);
        CHECK(sbom->components[1].version == 3u);
        CHECK(strcmp(sbom->components[1].component_id, "pkg:generic/app@3") == 0);
        CHECK(sbom->components[1].dependency_count == 1u);
        CHECK(strcmp(sbom->components[1].dependencies[0], "boot") == 0);
    }
    free(ws);
}
static void test_rejects_duplicate_and_invalid(void)
{
    static const char duplicate[] = "{\"bomFormat\":\"CycloneDX\",\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.5\",\"components\":[]}";
    static const char bad_syntax[] = "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.5\",\"components\":[}";
    static const char nested[] = "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.5\",\"components\":[{\"type\":\"firmware\",\"name\":\"top\",\"components\":[{\"type\":\"firmware\",\"name\":\"child\"}]}]}";
    static const char short_hash[] = "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.5\",\"components\":[{\"name\":\"x\",\"hashes\":[{\"alg\":\"SHA-256\",\"content\":\"abcd\"}]}]}";
    static const char missing_hash_member[] = "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.5\",\"components\":[{\"name\":\"x\",\"hashes\":[{\"alg\":\"SHA-256\"}]}]}";
    static const char duplicate_hash[] = "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.5\",\"components\":[{\"name\":\"x\",\"hashes\":[{\"alg\":\"SHA-256\",\"content\":\"0000000000000000000000000000000000000000000000000000000000000000\"},{\"alg\":\"SHA-256\",\"content\":\"1111111111111111111111111111111111111111111111111111111111111111\"}]}]}";
    static const char invalid_files_type[] = "{\"spdxVersion\":\"SPDX-2.3\",\"packages\":[],\"files\":{}}";
    static const char missing_component_type[] = "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.5\",\"components\":[{\"name\":\"x\"}]}";
    drn_fwra_sbom_json_workspace_t *ws = (drn_fwra_sbom_json_workspace_t *)malloc(sizeof(*ws));
    const drn_fwra_sbom_t *sbom = NULL;
    CHECK(ws != NULL); if (ws == NULL) return;
    CHECK(drn_fwra_sbom_parse_json((const uint8_t *)duplicate, sizeof(duplicate)-1u, ws, &sbom) == DRN_FWRA_SBOM_JSON_E_SYNTAX);
    CHECK(drn_fwra_sbom_parse_json((const uint8_t *)bad_syntax, sizeof(bad_syntax)-1u, ws, &sbom) == DRN_FWRA_SBOM_JSON_E_SYNTAX);
    CHECK(drn_fwra_sbom_parse_json((const uint8_t *)nested, sizeof(nested)-1u, ws, &sbom) == DRN_FWRA_SBOM_JSON_E_UNSUPPORTED);
    CHECK(drn_fwra_sbom_parse_json((const uint8_t *)short_hash, sizeof(short_hash)-1u, ws, &sbom) == DRN_FWRA_SBOM_JSON_E_SCHEMA);
    CHECK(drn_fwra_sbom_parse_json((const uint8_t *)missing_hash_member, sizeof(missing_hash_member)-1u, ws, &sbom) == DRN_FWRA_SBOM_JSON_E_SCHEMA);
    CHECK(drn_fwra_sbom_parse_json((const uint8_t *)duplicate_hash, sizeof(duplicate_hash)-1u, ws, &sbom) == DRN_FWRA_SBOM_JSON_E_SCHEMA);
    CHECK(drn_fwra_sbom_parse_json((const uint8_t *)invalid_files_type, sizeof(invalid_files_type)-1u, ws, &sbom) == DRN_FWRA_SBOM_JSON_E_SCHEMA);
    CHECK(drn_fwra_sbom_parse_json((const uint8_t *)missing_component_type, sizeof(missing_component_type)-1u, ws, &sbom) == DRN_FWRA_SBOM_JSON_E_SCHEMA);
    CHECK(sbom == NULL);
    free(ws);
}
int main(void)
{
    test_cyclonedx(); test_spdx(); test_rejects_duplicate_and_invalid();
    if (failures != 0u) return 1;
    (void)printf("DRN-FWRA SBOM JSON parser: 3 test groups passed\n"); return 0;
}
