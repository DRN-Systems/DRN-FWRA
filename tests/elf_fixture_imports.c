#include <stdio.h>

#if defined(__GNUC__) || defined(__clang__)
#define FWRA_EXPORT __attribute__((visibility("default")))
#else
#define FWRA_EXPORT
#endif

FWRA_EXPORT int drn_fwra_fixture_imported_api(const char *message)
{
#if defined(DRN_FWRA_IMPORT_VARIANT) && DRN_FWRA_IMPORT_VARIANT == 2
    (void)message;
    return getchar() < 0 ? -1 : 0;
#else
    return puts(message != NULL ? message : "fixture") >= 0 ? 0 : -1;
#endif
}
