#include "drn_fwra_formats.h"
#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv) {
    FILE *f; long n; unsigned char *buf; drn_fwra_mcuboot_image_t image;
    if (argc != 2) { fprintf(stderr, "usage: %s firmware.bin\n", argv[0]); return 2; }
    f = fopen(argv[1], "rb"); if (!f) { perror("fopen"); return 2; }
    if (fseek(f, 0, SEEK_END) != 0 || (n = ftell(f)) < 0 || fseek(f, 0, SEEK_SET) != 0) {
        fclose(f); return 2;
    }
    buf = (unsigned char *)malloc((size_t)n ? (size_t)n : 1u);
    if (!buf) { fclose(f); return 2; }
    if (fread(buf, 1u, (size_t)n, f) != (size_t)n) { free(buf); fclose(f); return 2; }
    fclose(f);
    if (drn_fwra_mcuboot_parse(buf, (size_t)n, &image) != DRN_FWRA_PARSE_OK) {
        fprintf(stderr, "invalid or unsupported MCUboot image\n"); free(buf); return 1;
    }
    printf("MCUboot image: v%u.%u.%u+%u, load=0x%08x, payload=%u bytes\n",
           image.version_major, image.version_minor, image.version_revision,
           image.version_build, image.load_address, image.image_size);
    printf("SHA-256: %s; signature TLVs: %u; keyhash: %s\n",
           image.sha256_matches ? "matches" : (image.has_sha256 ? "mismatch" : "missing"),
           image.signature_tlv_count, image.has_keyhash ? "present" : "missing");
    printf("security counter: %s, protected=%s, value=%llu\n",
           image.has_security_counter ? "present" : "missing",
           image.security_counter_protected ? "yes" : "no",
           (unsigned long long)image.security_counter);
    printf("audit flags: 0x%08x\n", image.audit_flags);
    free(buf);
    return image.audit_flags == 0u ? 0 : 1;
}
