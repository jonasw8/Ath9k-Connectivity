#!/bin/sh
set -eu
project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
build_dir=$(mktemp -d)
trap 'rm -rf "$build_dir"' EXIT HUP INT TERM
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -pedantic -I"$project_dir/tests/user_shims" \
    "$project_dir/Tools/Ath9kControlClient.c" "$project_dir/tests/test_control_client.c" -o "$build_dir/test-client"
"$build_dir/test-client"
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -pedantic \
    "$project_dir/tests/test_scan_results.c" -o "$build_dir/test-scan-results"
"$build_dir/test-scan-results"
sh "$project_dir/tests/test_scan_diagnostics.sh"
"${CC:-cc}" -std=gnu17 -Wall -Wextra -Werror "$project_dir/tests/test_prelogin.c" -o "$build_dir/test-prelogin"
"$build_dir/test-prelogin"
python3 "$project_dir/tests/test_prelogin_install.py"
if [ "$(uname -s)" = Darwin ]; then
    xcrun --sdk macosx swiftc "$project_dir/Ath9k Connectivity/ConnectionPolicy.swift" \
        "$project_dir/tests/test_connection_policy.swift" -o "$build_dir/test-connection-policy"
    "$build_dir/test-connection-policy"
    xcrun --sdk macosx clang -fobjc-arc -fmodules -fsyntax-only "$project_dir/Bridge/Ath9kService.m"
    xcrun --sdk macosx clang -fobjc-arc -fmodules "$project_dir/Bridge/Ath9kModel.m" \
        "$project_dir/tests/test_scan_model.m" -framework Foundation -framework Security \
        -framework IOKit -o "$build_dir/test-scan-model"
    "$build_dir/test-scan-model"
fi
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -pedantic -D__APPLE__ -I"$project_dir/tests/user_shims" \
    "$project_dir/Supplicant/Ath9kAdvancedClient.c" "$project_dir/tests/test_advanced_client.c" -o "$build_dir/test-advanced"
"$build_dir/test-advanced"
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -pedantic \
    "$project_dir/Tools/Ath9kAuthDiagnostics.c" "$project_dir/tests/test_auth_diagnostics.c" -o "$build_dir/test-auth-diagnostics"
"$build_dir/test-auth-diagnostics"
python3 "$project_dir/tests/test_supplicant_registration.py"
python3 "$project_dir/tests/test_sme_preparation.py"
"${CC:-cc}" -std=gnu11 -Wall -Wextra -Werror -DCONFIG_DRIVER_ATH9KMAC \
    -I"$project_dir/Shared" \
    -isystem "$project_dir/Vendor/wpa_supplicant/src" -isystem "$project_dir/Vendor/wpa_supplicant/src/utils" \
    -isystem "$project_dir/Vendor/wpa_supplicant/src/drivers" -I"$project_dir/Supplicant" \
    "$project_dir/tests/test_sme_preparation.c" -o "$build_dir/test-sme-preparation"
"$build_dir/test-sme-preparation"
"${CC:-cc}" -std=gnu11 -Wall -Wextra -Werror \
    -isystem "$project_dir/Vendor/wpa_supplicant/src" -isystem "$project_dir/Vendor/wpa_supplicant/src/utils" \
    -isystem "$project_dir/Vendor/wpa_supplicant/src/l2_packet" \
    "$project_dir/Supplicant/l2_packet_ath9kmac.c" "$project_dir/tests/test_l2_identity.c" -o "$build_dir/test-l2-identity"
"$build_dir/test-l2-identity"
mkdir -p "$build_dir/src/Shared" "$build_dir/wpa_supplicant"
cp "$project_dir/Shared/Ath9kChannels.h" "$build_dir/src/Shared/"
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -pedantic -I"$build_dir/wpa_supplicant" \
    "$project_dir/tests/test_auto_ft.c" -o "$build_dir/auto-ft"
"$build_dir/auto-ft"
