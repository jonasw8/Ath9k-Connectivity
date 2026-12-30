#!/bin/sh
set -eu
[ "$(uname -s)" = Darwin ] || { echo "O serviço requer macOS e Xcode." >&2; exit 1; }
[ "$(id -u)" != 0 ] || { echo "Compile sem sudo." >&2; exit 1; }
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"
mkdir -p build/Release
xcrun --sdk macosx clang -std=gnu17 -arch x86_64 -mmacosx-version-min=11.5 \
    -Wall -Wextra -Werror=implicit-function-declaration -O2 -fstack-protector-strong \
    Prelogin/main.c Tools/Ath9kControlClient.c -framework IOKit -framework Security \
    -framework CoreFoundation -framework SystemConfiguration -o build/Release/prelogin
/usr/bin/codesign --force --sign "${ATH9K_SIGN_IDENTITY:--}" --timestamp=none \
    --identifier br.com.jonasw8.ath9k.prelogin build/Release/prelogin
/usr/bin/codesign --verify --strict build/Release/prelogin
/usr/bin/plutil -lint Prelogin/br.com.jonasw8.ath9k.prelogin.plist
