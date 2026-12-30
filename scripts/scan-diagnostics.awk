# POSIX awk, including the version supplied by macOS. No SSIDs, BSSIDs,
# raw dictionaries or credentials. Only AR9287 masks cover channels 1..13.
BEGIN {
    FS = "\""
    radio = "DriverVersion|Chipset|Control(ABI|PreparedRXMask|PreparedTXMask|LastScanResult|LastScanDetail|ScanSerial|BSSEvictions|LastError)"
    scan = "Background(Scan|FastSwitches|DMAFallbacks|LastDMAFallback|DMAFallbackChannel)|External(ScanSerial|ScanDoneEvents|BSSDrops)|StationLink|PassiveRX(Beacons|BSSCount|BSSOverflow)"
    recovery = "RecoveryState|IntegratedINIPowerCycleRequired|DevicePMRegistered|PassiveRX(BuffersRetainedForSafety|FailureOperation|StopCommand|StopDMAStatus|StopObservation)"
    dma = "RXDMAReset(Reason|ProofVerified|Restarts)|ControlDMAReset(Attempts|Proofs|Failures)"
    family = "Family(ScanRequestedMask|ScanCompletedMask|BSSCount|Beacons|MissingChannel|AdjacentChannel|BSSEvictions|BackgroundProbes|BackgroundPassiveFallbacks)"
    coverage = "(Foreground|Background)Scan(Serial|Result|DurationMs|VisitedMask|HeardMask|ProbeTXMask|ProbeTimeoutMask|RevisitMask|Beacons|ProbeResponses|Rejected|MissingChannel|AdjacentChannel|MalformedBeacons|CacheCount|FreshBSSCount)"
    allowed = "^Ath9k(" radio "|" scan "|" recovery "|" dma "|" family "|" coverage ")$"
}
function channels(mask,    ch,value,joined,i) {
    if (mask ~ /^0[xX][[:xdigit:]]+$/) {
        value = 0
        for (i = 3; i <= length(mask); ++i)
            value = value * 16 + index("0123456789abcdef", tolower(substr(mask, i, 1))) - 1
    } else value = mask + 0
    if (value > 8191) return ""
    for (ch = 1; ch <= 13; ++ch) {
        if (value % 2) joined = joined (joined ? ", " : "") ch
        value = int(value / 2)
    }
    return joined ? "  [canais " joined "]" : "  [nenhum canal]"
}
$2 ~ allowed && $1 ~ /^[|[:space:]]*$/ {
    if (NF == 5 && $3 ~ /^[[:space:]]*=[[:space:]]*$/ && $5 ~ /^[[:space:]]*$/)
        value = "\"" $4 "\""
    else if (NF == 3 && $3 ~ /^[[:space:]]*=[[:space:]]*(Yes|No|[0-9]+|0[xX][[:xdigit:]]+)[[:space:]]*$/) {
        value = $3
        gsub(/[=[:space:]]/, "", value)
    } else next
    suffix = ""
    if ($2 ~ /^Ath9k(Foreground|Background)Scan.*Mask$/ && value ~ /^(0[xX][[:xdigit:]]+|[0-9]+)$/)
        suffix = channels(value)
    print "\"" $2 "\" = " value suffix
    ++found
}
END { if (!found) exit 1 }
