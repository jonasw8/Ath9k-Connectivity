#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BUILD=${ATH9K_SUPPLICANT_BUILD:-"${TMPDIR:-/tmp}/ath9k-supplicant-2.12-3.5.9-$(id -u)"}
mkdir -p "$BUILD"
export SDKROOT="${SDKROOT:-$(xcrun --sdk macosx --show-sdk-path)}"
jobs=$(sysctl -n hw.ncpu 2>/dev/null || echo 4)
case "$jobs" in ""|*[!0-9]*|0) jobs=4 ;; esac
expected=603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a
actual=$(shasum -a 256 "$ROOT/Vendor/openssl-3.5.9.tar.gz" | cut -d ' ' -f 1)
[ "$actual" = "$expected" ] || { echo "OpenSSL archive checksum mismatch" >&2; exit 1; }
# Build offline from the audited, bundled upstream archives.
SSL="$BUILD/openssl-3.5.9"
if [ ! -d "$SSL" ]; then tar -xzf "$ROOT/Vendor/openssl-3.5.9.tar.gz" -C "$BUILD"; fi
if [ ! -f "$SSL/.ath9k-static-providers" ]; then
    (cd "$SSL"; CC="$(xcrun --find clang)" ./Configure darwin64-x86_64-cc no-shared no-tests no-docs no-apps no-quic no-module -mmacosx-version-min=11.0; make -j "$jobs" build_libs)
    touch "$SSL/.ath9k-static-providers"
fi
python3 "$ROOT/Supplicant/prepare.py" --output "$BUILD/supplicant-source" --openssl "$SSL"
make -C "$BUILD/supplicant-source/wpa_supplicant" -j "$jobs" CC="$(xcrun --find clang)" wpa_supplicant wpa_cli
"$BUILD/supplicant-source/wpa_supplicant/wpa_supplicant" -h | grep -Eq '^[[:space:]]*ath9kmac[[:space:]]*=' || {
    echo 'The built authenticator does not list the ath9kmac backend; refusing to embed it.' >&2
    exit 1
}
mkdir -p "$ROOT/build/supplicant-bin"
cp "$BUILD/supplicant-source/wpa_supplicant/wpa_supplicant" "$ROOT/build/supplicant-bin/ath9k-supplicant"
cp "$BUILD/supplicant-source/wpa_supplicant/wpa_cli" "$ROOT/build/supplicant-bin/ath9k-supplicant-cli"
