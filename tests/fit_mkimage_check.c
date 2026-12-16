#include "drn_fwra_openssl.h"
#include "drn_fwra_formats.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FIT_FILE_LIMIT (64u * 1024u * 1024u)
#define PEM_LIMIT (64u * 1024u)

typedef struct key_context {
    const char *path;
    uint8_t pem[PEM_LIMIT];
    size_t pem_size;
} key_context_t;

static int read_file(const char *path, uint8_t **data, size_t *size, size_t limit)
{
    FILE *file;
    long length;
    uint8_t *buffer;
    file = fopen(path, "rb");
    if (file == NULL) return 0;
    if (fseek(file, 0, SEEK_END) != 0 || (length = ftell(file)) < 0 ||
        (unsigned long)length > (unsigned long)limit ||
        fseek(file, 0, SEEK_SET) != 0) {
        fclose(file);
        return 0;
    }
    buffer = (uint8_t *)malloc((size_t)length == 0u ? 1u : (size_t)length);
    if (buffer == NULL) { fclose(file); return 0; }
    if (fread(buffer, 1u, (size_t)length, file) != (size_t)length) {
        free(buffer); fclose(file); return 0;
    }
    fclose(file);
    *data = buffer;
    *size = (size_t)length;
    return 1;
}

static int lookup_key(void *context, const char *hint, const char *algorithm,
                      const uint8_t **pem, size_t *pem_size)
{
    key_context_t *key = (key_context_t *)context;
    if (key == NULL || hint == NULL || algorithm == NULL ||
        strcmp(hint, "dev") != 0 || strcmp(algorithm, "sha256,rsa2048") != 0)
        return 0;
    if (key->pem_size == 0u) {
        uint8_t *data = NULL;
        size_t size = 0u;
        if (!read_file(key->path, &data, &size, sizeof(key->pem))) return 0;
        memcpy(key->pem, data, size);
        key->pem_size = size;
        free(data);
    }
    *pem = key->pem;
    *pem_size = key->pem_size;
    return 1;
}

int main(int argc, char **argv)
{
    uint8_t *fit = NULL;
    size_t fit_size = 0u;
    uint8_t *scratch = NULL;
    key_context_t key;
    drn_fwra_fit_openssl_context_t crypto;
    drn_fwra_fit_verify_result_t result;
    drn_fwra_fit_result_t inventory;
    drn_fwra_parse_status_t status;
    const char *data_mode = argc >= 5 ? argv[4] : "embedded";
    int expect_external = strcmp(data_mode, "embedded") != 0;
    int rc = 1;
    if (argc != 4 && argc != 5) {
        fprintf(stderr, "usage: %s fixture.itb public-key.pem configuration [embedded|external]\n", argv[0]);
        return 2;
    }
    if (strcmp(data_mode, "embedded") != 0 && strcmp(data_mode, "external") != 0) {
        fprintf(stderr, "unknown FIT data mode '%s'\n", data_mode);
        return 2;
    }
    memset(&key, 0, sizeof(key));
    key.path = argv[2];
    if (!read_file(argv[1], &fit, &fit_size, FIT_FILE_LIMIT)) {
        fprintf(stderr, "could not read FIT fixture\n");
        goto done;
    }
    status = drn_fwra_fit_audit(fit, fit_size, &inventory);
    if (status != DRN_FWRA_PARSE_OK || inventory.config_count == 0u ||
        inventory.image_count == 0u) {
        fprintf(stderr, "DRN-FWRA rejected mkimage FIT structure (%d)\n", (int)status);
        goto done;
    }
    {
        uint32_t i;
        for (i = 0u; i < inventory.image_count; ++i) {
            const drn_fwra_fit_image_info_t *image = &inventory.images[i];
            if (image->verified_hash_count == 0u ||
                (expect_external && (!image->has_external_data || image->has_embedded_data)) ||
                (!expect_external && (!image->has_embedded_data || image->has_external_data))) {
                fprintf(stderr, "FIT image '%s' has unexpected data mode/hash state\n",
                        image->name);
                goto done;
            }
        }
    }
    scratch = (uint8_t *)malloc(DRN_FWRA_FIT_SIGNED_MESSAGE_MAX);
    if (scratch == NULL) goto done;
    crypto.lookup_key = lookup_key;
    crypto.lookup_context = &key;
    status = drn_fwra_fit_verify_configuration(fit, fit_size, argv[3],
        drn_fwra_fit_openssl_verify, &crypto, scratch,
        DRN_FWRA_FIT_SIGNED_MESSAGE_MAX, &result);
    if (status != DRN_FWRA_PARSE_OK || !result.signature_verified ||
        !result.image_hashes_valid) {
        fprintf(stderr, "mkimage FIT signature verification failed (%d)\n", (int)status);
        goto done;
    }
    printf("PASS: mkimage FIT configuration '%s', RSA signature verified, %u images (%s data)\n",
           result.configuration, inventory.image_count, data_mode);
    rc = 0;
done:
    free(scratch);
    free(fit);
    return rc;
}
