#!/bin/sh
set -eu
printf 'Último diagnóstico do autenticador externo (se utilizado):\n'
log="$HOME/Library/Logs/Ath9kConnectivity/authenticator.log"
if [ -f "$log" ]; then
    cat "$log"
else
    printf 'Nenhum diagnóstico do autenticador externo.\n'
fi
printf '\nVersão carregada da Ath9kMac:\n'
/usr/bin/kmutil showloaded | /usr/bin/grep -i ath9kmac || true
printf '\nEstado da associação e da troca de chaves:\n'
metadata='DriverVersion|ControlABI|External[A-Za-z0-9]*|RecoveryState|RXDMAResetReason|BackgroundScan|ControlLastError|ControlInitialRadioFailure|DisconnectTXStatus|LastPeerActivityTimeout'
radio='IntegratedINI(Status|CalibrationResult|IQ(Valid|Pending|Completions|Timeouts|RetryPending|ElapsedMs|LastRaw)|PowerCycleRequired|RFKillBlocked)|PassiveRX(Active|IQAttempts|BuffersRetainedForSafety)'
station='Station(State|Configured|Link|WPA2Authorized|WPA2Authorizations|SecurityStatus|RejectedBeacons|APProbe(Requests|sACKed|sWithoutACK|Responses)|TXSubmitted|TXACKed|TXFailed|Last(AssociatedAID|AssociationStatus|DisconnectReason|SecurityFailure|TXFailure))'
/usr/sbin/ioreg -r -l -w 0 -c Ath9kPCIDevice | /usr/bin/grep -E "\"Ath9k(${metadata}|${radio}|${station})\"" || true
