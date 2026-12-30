#!/bin/sh
# Leitura local. O filtro só imprime as propriedades de diagnóstico previstas.
set -eu
dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
/usr/sbin/ioreg -r -l -w 0 -c Ath9kPCIDevice |
    /usr/bin/awk -f "$dir/scan-diagnostics.awk" || {
        printf '%s\n' 'Não foi possível consultar o estado da busca da Ath9kMac.' >&2
        exit 1
    }
