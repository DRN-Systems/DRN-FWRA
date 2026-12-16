#include "drn_fwra_dwarf.h"
#include <stdio.h>
#include <stdlib.h>

static uint8_t *read_file(const char *path, size_t *size)
{
    FILE *file = fopen(path, "rb");
    long length;
    uint8_t *data;
    if (file == NULL) return NULL;
    if (fseek(file, 0, SEEK_END) != 0) { fclose(file); return NULL; }
    length = ftell(file);
    if (length <= 0 || length > 64L * 1024L * 1024L) { fclose(file); return NULL; }
    if (fseek(file, 0, SEEK_SET) != 0) { fclose(file); return NULL; }
    data = (uint8_t *)malloc((size_t)length);
    if (data == NULL) { fclose(file); return NULL; }
    if (fread(data, 1u, (size_t)length, file) != (size_t)length) {
        free(data); fclose(file); return NULL;
    }
    fclose(file); *size = (size_t)length; return data;
}

int main(int argc, char **argv)
{
    uint8_t *previous, *candidate;
    size_t previous_size = 0u, candidate_size = 0u;
    drn_fwra_dwarf_workspace_t *workspace;
    drn_fwra_dwarf_report_t report;
    drn_fwra_dwarf_status_t status;
    if (argc != 3) {
        (void)fprintf(stderr, "usage: %s previous.elf candidate.elf\n", argv[0]);
        return 2;
    }
    previous = read_file(argv[1], &previous_size);
    candidate = read_file(argv[2], &candidate_size);
    workspace = (drn_fwra_dwarf_workspace_t *)malloc(sizeof(*workspace));
    if (previous == NULL || candidate == NULL || workspace == NULL) {
        (void)fprintf(stderr, "failed to load ELF inputs or allocate workspace\n");
        free(previous); free(candidate); free(workspace); return 2;
    }
    status = drn_fwra_dwarf_compare_elf(previous, previous_size, candidate,
                                        candidate_size, workspace, &report);
    if (status != DRN_FWRA_DWARF_OK) {
        (void)fprintf(stderr, "DWARF comparison status: %d\n", (int)status);
        free(previous); free(candidate); free(workspace); return 1;
    }
    (void)printf("comparison_complete=%u\\n", (unsigned)report.comparison_complete);
    (void)printf("types: added=%zu removed=%zu changed=%zu\\n",
        report.added_types, report.removed_types, report.changed_types);
    (void)printf("functions: added=%zu removed=%zu changed=%zu\\n",
        report.added_functions, report.removed_functions, report.changed_functions);
    free(previous); free(candidate); free(workspace);
    return report.comparison_complete != 0u ? 0 : 3;
}
