#!/bin/sh
set -eu
dir=$(CDPATH= cd -- "$(dirname -- "$0")/../scripts" && pwd)
output=$(awk -f "$dir/scan-diagnostics.awk" <<'DATA'
  |   "Ath9kDriverVersion" = "0.1.10"
  |   "Ath9kStationLink" = Yes
  |   "Ath9kControlLastError" = ""
  |   "Ath9kForegroundScanVisitedMask" = 8191
  |   "Ath9kForegroundScanHeardMask" = 1025
  |   "Ath9kForegroundScanFreshBSSCount" = 3
  |   "Ath9kForegroundScanMissingChannel" = 7
  |   "Ath9kBackgroundScanAdjacentChannel" = 5
  |   "Ath9kFamilyBackgroundProbes" = 2
  |   "Ath9kFamilyBackgroundPassiveFallbacks" = 1
  |   "Ath9kBackgroundScanRevisitMask" = 0x420
  |   "Ath9kBackgroundScanProbeTXMask" = 0
  |   "Ath9kPassiveRXBSSCount" = 3
  |   "Ath9kFamilyScanRequestedMask" = 8191
  |   "Ath9kStationBSSID" = "private"
  |   "Ath9kForegroundScanSSID" = "private"
  |   "Ath9kBackgroundScanSerial" = 3, "Ath9kStationPSK" = "private"
DATA
)
[ "$(printf '%s\n' "$output" | wc -l)" -eq 14 ]
case "$output" in *private*) exit 1 ;; esac
for line in '8191  [canais 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13]' \
            '1025  [canais 1, 11]' '0x420  [canais 6, 11]' '0  [nenhum canal]' \
            '"Ath9kControlLastError" = ""' '"Ath9kFamilyScanRequestedMask" = 8191'; do
    printf '%s\n' "$output" | grep -F "$line" >/dev/null
done
if printf '%s\n' '  "Ath9kStationSSID" = "private"' | awk -f "$dir/scan-diagnostics.awk"; then exit 1; fi
printf '%s\n' 'Scan diagnostics: channel masks, legacy snapshots, empty input and private fields passed'
