#ifndef DRN_FWRA_FIXTURE_VARIANT
#define DRN_FWRA_FIXTURE_VARIANT 1
#endif

#if defined(__GNUC__) || defined(__clang__)
#define FWRA_EXPORT __attribute__((visibility("default")))
#else
#define FWRA_EXPORT
#endif

FWRA_EXPORT int drn_fwra_fixture_api(int value)
{
    return value + DRN_FWRA_FIXTURE_VARIANT;
}

#if DRN_FWRA_FIXTURE_VARIANT == 1
FWRA_EXPORT unsigned char drn_fwra_fixture_state[4];
#else
FWRA_EXPORT unsigned char drn_fwra_fixture_state[8];
FWRA_EXPORT int drn_fwra_fixture_new_api(int value)
{
    return value * 2;
}
#endif

__attribute__((visibility("hidden"))) int drn_fwra_fixture_hidden(int value)
{
    return value - 1;
}
