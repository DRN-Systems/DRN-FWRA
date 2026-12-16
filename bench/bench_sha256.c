#include "drn_fwra.h"
#include <stdio.h>
#include <time.h>

int main(void) {
    static unsigned char input[1024u * 1024u];
    unsigned char digest[DRN_FWRA_SHA256_SIZE];
    const unsigned iterations = 96u;
    clock_t start, end;
    unsigned i;
    for (i = 0u; i < sizeof(input); ++i) input[i] = (unsigned char)(i * 37u);
    start = clock();
    for (i = 0u; i < iterations; ++i)
        drn_fwra_sha256(input, sizeof(input), digest);
    end = clock();
    if (end <= start) { puts("timer resolution too low"); return 1; }
    {
        double seconds = (double)(end - start) / (double)CLOCKS_PER_SEC;
        double mib = (double)sizeof(input) * (double)iterations / (1024.0 * 1024.0);
        printf("SHA-256: %.2f MiB/s (%.2f MiB, %.3f s)\n", mib / seconds, mib, seconds);
    }
    return digest[0] == 0xffu ? 1 : 0;
}
