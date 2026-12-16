#include "drn_fwra_dwarf.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned failures;
#define CHECK(x) do { if (!(x)) { (void)printf("FAIL:%d: %s\n", __LINE__, #x); ++failures; } } while (0)

static uint8_t *read_file(const char *path, size_t *size)
{
    FILE *file = fopen(path, "rb");
    long end;
    uint8_t *bytes;
    if (file == NULL) return NULL;
    if (fseek(file, 0, SEEK_END) != 0) { fclose(file); return NULL; }
    end = ftell(file);
    if (end <= 0 || end > 32L * 1024L * 1024L) { fclose(file); return NULL; }
    if (fseek(file, 0, SEEK_SET) != 0) { fclose(file); return NULL; }
    bytes = (uint8_t *)malloc((size_t)end);
    if (bytes == NULL) { fclose(file); return NULL; }
    if (fread(bytes, 1u, (size_t)end, file) != (size_t)end) {
        free(bytes); fclose(file); return NULL;
    }
    fclose(file); *size = (size_t)end; return bytes;
}

static void test_real_dwarf_elf(void)
{
#if defined(DRN_FWRA_DWARF_FIXTURE_V1) && defined(DRN_FWRA_DWARF_FIXTURE_V2)
    uint8_t *old_elf, *new_elf;
    size_t old_size = 0u, new_size = 0u;
    drn_fwra_dwarf_workspace_t *workspace;
    drn_fwra_dwarf_report_t report;
    drn_fwra_dwarf_model_t *model;
    drn_fwra_dwarf_status_t status;
    size_t i;
    int saw_packet = 0, saw_send = 0;

    old_elf = read_file(DRN_FWRA_DWARF_FIXTURE_V1, &old_size);
    new_elf = read_file(DRN_FWRA_DWARF_FIXTURE_V2, &new_size);
    CHECK(old_elf != NULL && new_elf != NULL);
    if (old_elf == NULL || new_elf == NULL) { free(old_elf); free(new_elf); return; }
    workspace = (drn_fwra_dwarf_workspace_t *)malloc(sizeof(*workspace));
    model = (drn_fwra_dwarf_model_t *)malloc(sizeof(*model));
    CHECK(workspace != NULL && model != NULL);
    if (workspace == NULL || model == NULL) { free(workspace); free(model); free(old_elf); free(new_elf); return; }

    status = drn_fwra_dwarf_inspect_elf(old_elf, old_size, model);
    CHECK(status == DRN_FWRA_DWARF_OK);
    CHECK(model->complete == 1u);
    CHECK(model->dwarf_version == 4u);
    for (i = 0u; i < model->type_count; ++i) {
        if (model->types[i].kind == DRN_FWRA_DWARF_TYPE_STRUCT &&
            model->types[i].name[0] != '\0') {
            size_t j;
            for (j = 0u; model->types[i].name[j] != '\0'; ++j) { }
            if (j == 10u) {
                static const char packet_name[] = "DRN_Packet";
                size_t k;
                int equal = 1;
                for (k = 0u; k < sizeof(packet_name); ++k)
                    if (model->types[i].name[k] != packet_name[k]) equal = 0;
                if (equal) {
                    CHECK(model->types[i].member_count == 3u);
                    CHECK(model->types[i].byte_size_known == 1u);
                    saw_packet = 1;
                }
            }
        }
    }
    for (i = 0u; i < model->function_count; ++i) {
        static const char function_name[] = "drn_packet_send";
        size_t k;
        int equal = 1;
        for (k = 0u; k < sizeof(function_name); ++k)
            if (model->functions[i].name[k] != function_name[k]) equal = 0;
        if (equal) {
            CHECK(model->functions[i].parameter_count == 2u);
            CHECK(model->functions[i].prototyped == 1u);
            CHECK(model->functions[i].return_type[0] != '\0');
            saw_send = 1;
        }
    }
    CHECK(saw_packet == 1);
    CHECK(saw_send == 1);

    status = drn_fwra_dwarf_compare_elf(old_elf, old_size, old_elf, old_size,
                                        workspace, &report);
    CHECK(status == DRN_FWRA_DWARF_OK);
    CHECK(report.comparison_complete == 1u);
    CHECK(report.named_type_surface_equal == 1u);
    CHECK(report.external_function_surface_equal == 1u);

    status = drn_fwra_dwarf_compare_elf(old_elf, old_size, new_elf, new_size,
                                        workspace, &report);
    CHECK(status == DRN_FWRA_DWARF_OK);
    CHECK(report.comparison_complete == 1u);
    CHECK(report.changed_types >= 1u);
    CHECK(report.changed_functions >= 1u);
    CHECK(report.added_functions >= 1u);
    CHECK(report.named_type_surface_equal == 0u);
    CHECK(report.external_function_surface_equal == 0u);

    /* Corrupt the DWARF CU version: parser must fail closed, not claim empty/equal. */
    if (old_size > 64u) {
        uint8_t saved0 = old_elf[0];
        old_elf[0] = 0u;
        CHECK(drn_fwra_dwarf_inspect_elf(old_elf, old_size, model) == DRN_FWRA_DWARF_E_ELF);
        old_elf[0] = saved0;
    }
#if defined(DRN_FWRA_DWARF_FIXTURE_TYPES)
    {
        uint8_t *types_elf;
        size_t types_size = 0u;
        types_elf = read_file(DRN_FWRA_DWARF_FIXTURE_TYPES, &types_size);
        CHECK(types_elf != NULL);
        if (types_elf != NULL) {
            CHECK(drn_fwra_dwarf_inspect_elf(types_elf, types_size, model) == DRN_FWRA_DWARF_E_UNSUPPORTED);
            CHECK(model->complete == 0u);
            CHECK((model->flags & DRN_FWRA_DWARF_F_TYPE_UNITS_UNSUPPORTED) != 0u);
            free(types_elf);
        }
    }
#endif
#if defined(DRN_FWRA_DWARF_FIXTURE_REL)
    {
        uint8_t *rel_elf;
        size_t rel_size = 0u;
        rel_elf = read_file(DRN_FWRA_DWARF_FIXTURE_REL, &rel_size);
        CHECK(rel_elf != NULL);
        if (rel_elf != NULL) {
            CHECK(drn_fwra_dwarf_inspect_elf(rel_elf, rel_size, model) == DRN_FWRA_DWARF_E_UNSUPPORTED);
            CHECK(model->complete == 0u);
            CHECK((model->flags & DRN_FWRA_DWARF_F_RELOCATIONS_UNRESOLVED) != 0u);
            free(rel_elf);
        }
    }
#endif
#if defined(DRN_FWRA_DWARF_FIXTURE_V5)
    {
        uint8_t *v5_elf;
        size_t v5_size = 0u;
        v5_elf = read_file(DRN_FWRA_DWARF_FIXTURE_V5, &v5_size);
        CHECK(v5_elf != NULL);
        if (v5_elf != NULL) {
            CHECK(drn_fwra_dwarf_inspect_elf(v5_elf, v5_size, model) == DRN_FWRA_DWARF_OK);
            CHECK(model->complete == 1u);
            CHECK(model->dwarf_version == 5u);
            CHECK(model->type_count > 0u);
            CHECK(model->function_count > 0u);
            free(v5_elf);
        }
    }
#endif
    free(model); free(workspace); free(old_elf); free(new_elf);
#endif
}

#if defined(DRN_FWRA_DWARF_CPP_FIXTURE)
static void test_cpp_inheritance(void)
{
    uint8_t *elf;
    size_t elf_size = 0u, i, j;
    drn_fwra_dwarf_model_t *model;
    int saw_derived = 0, saw_virtual_incomplete = 0;
    elf = read_file(DRN_FWRA_DWARF_CPP_FIXTURE, &elf_size);
    CHECK(elf != NULL);
    if (elf == NULL) return;
    model = (drn_fwra_dwarf_model_t *)malloc(sizeof(*model));
    CHECK(model != NULL);
    if (model == NULL) { free(elf); return; }
    CHECK(drn_fwra_dwarf_inspect_elf(elf, elf_size, model) == DRN_FWRA_DWARF_OK);
    for (i = 0u; i < model->type_count; ++i) {
        const drn_fwra_dwarf_type_t *type = &model->types[i];
        if (strcmp(type->name, "Derived") == 0 && type->kind == DRN_FWRA_DWARF_TYPE_STRUCT) {
            int saw_base = 0;
            saw_derived = 1;
            for (j = 0u; j < type->member_count; ++j) {
                const drn_fwra_dwarf_member_t *member = &type->members[j];
                if (member->is_base_class != 0u) {
                    CHECK(member->offset_known == 1u);
                    CHECK(member->accessibility <= 3u);
                    CHECK(strcmp(member->type_label, "struct Base") == 0);
                    saw_base = 1;
                }
            }
            CHECK(saw_base == 1);
        }
        if (strcmp(type->name, "VirtualDerived") == 0) saw_virtual_incomplete = 1;
    }
    CHECK(saw_derived == 1);
    CHECK(saw_virtual_incomplete == 1);
    CHECK(model->complete == 0u);
    CHECK((model->flags & DRN_FWRA_DWARF_F_UNSUPPORTED_TYPE_CONSTRUCT) != 0u);
    free(model); free(elf);
}
#endif

int main(void)
{
    test_real_dwarf_elf();
#if defined(DRN_FWRA_DWARF_CPP_FIXTURE)
    test_cpp_inheritance();
#endif
    if (failures != 0u) {
        (void)printf("DRN-FWRA DWARF tests: %u failure(s)\n", failures);
        return 1;
    }
    (void)printf("DRN-FWRA DWARF tests: PASS\n");
    return 0;
}
