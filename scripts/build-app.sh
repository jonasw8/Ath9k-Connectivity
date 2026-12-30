#!/bin/sh
set -eu
project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
[ "$(uname -s)" = Darwin ] || { printf 'Este build requer macOS e Xcode.\n' >&2; exit 1; }
configuration=${1:-Release}
case "$configuration" in Debug|Release) ;; *) printf 'Uso: sh scripts/build-app.sh [Debug|Release]\n' >&2; exit 1;; esac
feed_url=${ATH9K_UPDATE_FEED_URL:-}
public_key=${ATH9K_SPARKLE_PUBLIC_KEY:-}
sign_identity=${ATH9K_SIGN_IDENTITY:--}

xcodebuild -project "$project_dir/Ath9k Connectivity.xcodeproj" -scheme "Ath9k Connectivity" \
    -configuration "$configuration" -sdk macosx ARCHS=x86_64 ONLY_ACTIVE_ARCH=NO CODE_SIGNING_ALLOWED=NO \
    -derivedDataPath "$project_dir/build/DerivedData" \
    CONFIGURATION_BUILD_DIR="$project_dir/build/$configuration" \
    ATH9K_UPDATE_FEED_URL="$feed_url" ATH9K_SPARKLE_PUBLIC_KEY="$public_key" build

app="$project_dir/build/$configuration/Ath9k Connectivity.app"
sparkle="$app/Contents/Frameworks/Sparkle.framework"
framework_version="$sparkle/Versions/Current"
[ -f "$sparkle/Sparkle" ] || { printf 'O build não incorporou o Sparkle.framework.\n' >&2; exit 1; }

# Include the bundled components' notices before sealing the app.
notices="$app/Contents/Resources/ThirdPartyNotices"
mkdir -p "$notices"
cp "$project_dir/Vendor/wpa_supplicant/README" "$notices/wpa_supplicant.txt"
tar -xOzf "$project_dir/Vendor/openssl-3.5.9.tar.gz" openssl-3.5.9/LICENSE.txt > "$notices/OpenSSL.txt"
test -s "$notices/OpenSSL.txt"
for license in "$project_dir"/build/DerivedData/SourcePackages/checkouts/[Ss]parkle/LICENSE*; do
    [ -f "$license" ] || continue
    cp "$license" "$notices/Sparkle-$(basename "$license")"
done

sign_code() {
    if [ "$sign_identity" = "-" ]; then
        /usr/bin/codesign --force --sign - --timestamp=none "$@"
    else
        /usr/bin/codesign --force --sign "$sign_identity" --options runtime --timestamp "$@"
    fi
}

for service in "$framework_version"/XPCServices/*.xpc; do
    [ -d "$service" ] || continue
    sign_code --preserve-metadata=entitlements "$service"
done
sign_code --preserve-metadata=entitlements "$framework_version/Autoupdate"
sign_code --preserve-metadata=entitlements "$framework_version/Updater.app"
sign_code "$sparkle"
sign_code "$app/Contents/MacOS/ath9k-supplicant"
sign_code "$app/Contents/MacOS/ath9k-supplicant-cli"
sign_code "$app"
/usr/bin/codesign --verify --deep --strict "$app"
printf '\nApp: %s\n' "$app"
