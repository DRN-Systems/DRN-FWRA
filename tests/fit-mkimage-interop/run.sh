#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
BUILD=${1:-"$ROOT/build-openssl"}
MKIMAGE=${MKIMAGE:-mkimage}
DTC=${DTC:-dtc}
OPENSSL=${OPENSSL:-openssl}

for tool in "$MKIMAGE" "$DTC" "$OPENSSL"; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "SKIP: required tool '$tool' is not installed" >&2
        exit 77
    fi
done
if [ ! -x "$BUILD/fwra_fit_mkimage_check" ]; then
    echo "ERROR: build fwra_fit_mkimage_check with DRN_FWRA_WITH_OPENSSL=ON first" >&2
    exit 2
fi

MKIMAGE_PATH=$(command -v "$MKIMAGE")
DTC_PATH=$(command -v "$DTC")
OPENSSL_PATH=$(command -v "$OPENSSL")
# mkimage invokes dtc by name; prefer the explicitly selected dtc binary.
PATH="$(dirname -- "$DTC_PATH"):$PATH"
export PATH

echo "FIT interop tools: $("$MKIMAGE_PATH" -V 2>&1 | tr '\n' ' ')"
echo "DTC: $DTC_PATH"
echo "OpenSSL: $("$OPENSSL_PATH" version)"

TMP=${TMPDIR:-/tmp}/drn-fwra-mkimage-interop-$$
trap 'rm -rf "$TMP"' EXIT HUP INT TERM
mkdir -p "$TMP/keys"
cp "$ROOT/tests/fit-mkimage-interop/fit.its" "$TMP/fit.its"
# This deliberately small payload exercises FIT metadata and configuration
# signature reconstruction, not a bootable operating system.
printf 'DRN-FWRA mkimage interoperability kernel fixture\n' > "$TMP/Image"
printf 'DRN-FWRA mkimage interoperability FDT payload\n' > "$TMP/board.dtb"
printf 'DRN-FWRA mkimage interoperability initrd payload\n' > "$TMP/initrd.cpio"
"$OPENSSL_PATH" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$TMP/keys/dev.key" >/dev/null 2>&1
"$OPENSSL_PATH" req -batch -new -x509 -key "$TMP/keys/dev.key" \
    -out "$TMP/keys/dev.crt" -subj '/CN=DRN-FWRA mkimage test/' >/dev/null 2>&1
"$OPENSSL_PATH" pkey -in "$TMP/keys/dev.key" -pubout -out "$TMP/keys/dev.pub" >/dev/null 2>&1
(
    cd "$TMP"
    "$MKIMAGE_PATH" -f fit.its -k keys -r fixture.itb
)
"$BUILD/fwra_fit_mkimage_check" "$TMP/fixture.itb" "$TMP/keys/dev.pub" conf-kernel embedded
"$BUILD/fwra_fit_mkimage_check" "$TMP/fixture.itb" "$TMP/keys/dev.pub" conf-full embedded

# Exercise the two U-Boot external-data encodings as well as embedded data.
"$MKIMAGE_PATH" -E -f fit.its -k keys -r fixture-external-offset.itb
"$BUILD/fwra_fit_mkimage_check" "$TMP/fixture-external-offset.itb" "$TMP/keys/dev.pub" conf-kernel external
"$BUILD/fwra_fit_mkimage_check" "$TMP/fixture-external-offset.itb" "$TMP/keys/dev.pub" conf-full external
"$MKIMAGE_PATH" -E -p 0x4000 -f fit.its -k keys -r fixture-external-position.itb
"$BUILD/fwra_fit_mkimage_check" "$TMP/fixture-external-position.itb" "$TMP/keys/dev.pub" conf-kernel external
"$BUILD/fwra_fit_mkimage_check" "$TMP/fixture-external-position.itb" "$TMP/keys/dev.pub" conf-full external
