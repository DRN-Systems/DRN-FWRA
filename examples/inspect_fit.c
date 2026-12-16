#include "drn_fwra_formats.h"
#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv) {
    FILE *f; long n; unsigned char *buf; drn_fwra_fit_result_t result; uint32_t i;
    if (argc != 2) { fprintf(stderr, "usage: %s image.itb\n", argv[0]); return 2; }
    f = fopen(argv[1], "rb"); if (!f) { perror("fopen"); return 2; }
    if (fseek(f, 0, SEEK_END) != 0 || (n = ftell(f)) < 0 || fseek(f, 0, SEEK_SET) != 0) {
        fclose(f); return 2;
    }
    buf = (unsigned char *)malloc((size_t)n ? (size_t)n : 1u);
    if (!buf) { fclose(f); return 2; }
    if (fread(buf, 1u, (size_t)n, f) != (size_t)n) { free(buf); fclose(f); return 2; }
    fclose(f);
    if (drn_fwra_fit_audit(buf, (size_t)n, &result) != DRN_FWRA_PARSE_OK) {
        fprintf(stderr, "invalid or unsupported FIT/FDT image\n"); free(buf); return 1;
    }
    printf("FIT: %u images, %u configurations, default=%s, audit=0x%08x\n",
           result.image_count, result.config_count,
           result.default_config[0] ? result.default_config : "(missing)", result.audit_flags);
    for (i = 0u; i < result.image_count; ++i)
        printf("  %s: %u bytes, hashes=%u, verified-hashes=%u, embedded=%u, external=%u\n",
               result.images[i].name, result.images[i].data_size,
               result.images[i].hash_count, result.images[i].verified_hash_count,
               result.images[i].has_embedded_data, result.images[i].has_external_data);
    puts("FIT signatures are detected, not cryptographically verified by this API.");
    free(buf);
    return result.audit_flags == 0u ? 0 : 1;
}
