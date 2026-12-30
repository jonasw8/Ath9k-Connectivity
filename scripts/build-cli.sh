#!/bin/sh
set -eu
project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
[ "$(uname -s)" = Darwin ] || { printf 'Este build requer macOS e Xcode.\n' >&2; exit 1; }
sdk_path=$(xcrun --sdk macosx --show-sdk-path)
out="$project_dir/build/Release"
mkdir -p "$out/CLIObjects"
xcrun --sdk macosx clang -std=gnu17 -arch x86_64 -isysroot "$sdk_path" -mmacosx-version-min=11.5 \
    -c "$project_dir/Tools/Ath9kControlClient.c" -o "$out/CLIObjects/Ath9kControlClient.o"
xcrun --sdk macosx clang -fobjc-arc -fmodules -arch x86_64 -isysroot "$sdk_path" -mmacosx-version-min=11.5 \
    "$project_dir/Tools/ath9kctl.m" "$project_dir/Bridge/Ath9kModel.m" "$out/CLIObjects/Ath9kControlClient.o" \
    -framework Foundation -framework CoreFoundation -framework IOKit -framework Security -o "$out/ath9kctl"
printf '\nCLI: %s\n' "$out/ath9kctl"
