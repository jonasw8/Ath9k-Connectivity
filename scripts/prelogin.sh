#!/bin/sh
# Compile as a regular user. Only the requested installation needs sudo.
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
unset CDPATH
[ "$(uname -s)" = Darwin ] || { echo "Este serviço requer macOS." >&2; exit 1; }
label=br.com.jonasw8.ath9k.prelogin
dir=/Library/PrivilegedHelperTools/$label
plist=/Library/LaunchDaemons/$label.plist
result=/private/var/run/$label.status
root=$(cd -- "$(dirname -- "$0")/.." && pwd)
cmd=${1:-status}
die(){ printf '%s\n' "$1" >&2; exit 1; }
if [ "$cmd" = verify ]; then
    [ -f "$result" ] || die "Nenhuma tentativa registrada na tela de login."
    boot=$(sysctl -n kern.boottime | awk -F'[=,]' '{gsub(/ /,"",$2);print $2}')
    line=$(sudo cat "$result")
    case "$line" in
    "boot=$boot time="*" state=linked-ipv4") echo "Pré-login confirmado nesta inicialização com link protegido e IPv4.";;
    *) die "Sem comprovação de IPv4 antes do login nesta inicialização. Consulte status.";;
    esac
    exit 0
fi
if [ "$cmd" = status ]; then
    summary=$(launchctl print "system/$label") || die "Serviço indisponível."
    printf '%s\n' "$summary" | awk '/state = |last exit code = /'
    if [ -e "$result" ]; then sudo cat "$result"; fi
    exit 0
fi
case "$cmd" in install|upgrade|configure|remove) ;; *) die "Use install [pasta-dos-certificados], upgrade, configure, status, verify ou remove.";; esac
if [ "$(id -u)" != 0 ]; then
    if [ "$cmd" = install ] || [ "$cmd" = upgrade ]; then
        sh "$root/scripts/build-prelogin.sh"
        [ -x "$root/build/Release/Ath9k Connectivity.app/Contents/MacOS/ath9k-supplicant" ] ||
            die "Execute sh scripts/build-app.sh Release antes de instalar."
        if [ "$cmd" = install ]; then
            printf '%s\n' "Será instalado um serviço de sistema. A credencial será gravada no Chaveiro do Sistema."
        else
            printf '%s\n' "Atualizando o serviço existente. O perfil e os certificados serão preservados."
        fi
    fi
    exec sudo /bin/sh "$root/scripts/prelogin.sh" "$@"
fi
umask 077
[ ! -L "$dir" ] && [ ! -L "$plist" ] || die "Destino inesperado."
if [ -e "$dir" ]; then
    [ -d "$dir" ] && [ "$(stat -f '%u:%Lp' "$dir")" = 0:700 ] || die "Permissões incorretas no diretório do serviço."
fi
stop_job(){
    if launchctl print "system/$label" >/dev/null 2>&1; then
        launchctl bootout "system/$label"
    fi
}
remove_files(){
    rm -f "$plist" "$dir/prelogin" "$dir/ath9k-supplicant" "$dir/ca.pem" "$dir/client.pem" "$dir/key.pem" "$result" "/private/var/run/$label.active"
    rmdir "$dir"
}
case "$cmd" in
remove)
    [ -x "$dir/prelogin" ] || die "Serviço ausente."
    stop_job
    "$dir/prelogin" --forget || die "O perfil não pôde ser removido do Chaveiro. Arquivos mantidos."
    remove_files
    echo "Serviço e perfil removidos."
    exit 0;;
upgrade)
    [ "$#" = 1 ] || die "Use somente upgrade."
    [ -f "$plist" ] && [ -d "$dir" ] || die "Serviço ausente."
    stage=$(mktemp -d "$dir/.upgrade.XXXXXX")
    replacing=no
    running=no
    if launchctl print "system/$label" >/dev/null 2>&1; then running=yes; fi
    rollback_upgrade(){
        if [ "$replacing" = yes ]; then
            stop_job || return 1
            for name in prelogin ath9k-supplicant; do
                mv -f "$stage/$name.old" "$dir/$name" || return 1
            done
            if [ "$running" = yes ]; then launchctl bootstrap system "$plist" || return 1; fi
        fi
        rm -rf "$stage"
    }
    trap rollback_upgrade EXIT
    trap 'exit 1' HUP INT TERM
    for name in prelogin ath9k-supplicant; do
        from="$root/build/Release/prelogin"
        if [ "$name" = ath9k-supplicant ]; then
            from="$root/build/Release/Ath9k Connectivity.app/Contents/MacOS/$name"
        fi
        [ -f "$from" ] && [ ! -L "$from" ] && [ -x "$dir/$name" ] &&
            [ ! -L "$dir/$name" ] || die "Executável ausente ou inesperado."
        install -m 700 -o root -g wheel "$from" "$stage/$name"
        codesign --verify --strict "$stage/$name"
        cp -p "$dir/$name" "$stage/$name.old"
    done
    stop_job
    replacing=yes
    for name in prelogin ath9k-supplicant; do mv -f "$stage/$name" "$dir/$name"; done
    # The helper reads the previous record without rewriting it. An unreadable
    # profile (including a Keychain ACL denial) triggers rollback.
    "$dir/prelogin" --check
    if [ "$running" = yes ]; then launchctl bootstrap system "$plist"; fi
    replacing=no
    trap - EXIT HUP INT TERM
    rm -rf "$stage"
    echo "Pré-login atualizado. Use configure para selecionar outro limite de potência."
    exit 0;;
configure)
    [ -x "$dir/prelogin" ] && [ -f "$plist" ] || die "Serviço ausente."
    "$dir/prelogin" --configure
    "$dir/prelogin" --check
    stop_job;;
install)
    [ "$#" -le 2 ] || die "Forneça somente a pasta de certificados, se necessária."
    [ ! -e "$dir" ] && [ ! -e "$plist" ] || die "Use configure para mudar o perfil ou remove para reinstalar."
    binary="$root/build/Release/Ath9k Connectivity.app/Contents/MacOS/ath9k-supplicant"
    helper="$root/build/Release/prelogin"
    template="$root/Prelogin/$label.plist"
    for file in "$helper" "$binary" "$template"; do
        [ -f "$file" ] && [ ! -L "$file" ] || die "Arquivos de build incompletos."
    done
    if [ ! -d /Library/PrivilegedHelperTools ]; then install -d -m 755 -o root -g wheel /Library/PrivilegedHelperTools; fi
    mkdir -m 700 "$dir"
    saved=no
    cleanup(){
        if [ "$saved" = yes ]; then
            "$dir/prelogin" --forget || { echo "Remova o perfil com $dir/prelogin --forget" >&2; return; }
        fi
        remove_files
    }
    trap cleanup EXIT
    trap 'exit 1' HUP INT TERM
    install -m 700 -o root -g wheel "$helper" "$dir/prelogin"
    install -m 700 -o root -g wheel "$binary" "$dir/ath9k-supplicant"
    for name in prelogin ath9k-supplicant; do codesign --verify --strict "$dir/$name"; done
    if [ "$#" = 2 ]; then
        [ -d "$2" ] || die "Informe a pasta com ca.pem e, para TLS, client.pem e key.pem."
        for name in ca.pem client.pem key.pem; do
            if [ "$name" != ca.pem ] && [ ! -e "$2/$name" ]; then continue; fi
            [ -f "$2/$name" ] && [ ! -L "$2/$name" ] || die "Arquivo de certificado inválido."
            install -m 600 -o root -g wheel "$2/$name" "$dir/$name"
        done
    fi
    "$dir/prelogin" --configure
    saved=yes
    "$dir/prelogin" --check
    install -m 644 -o root -g wheel "$template" "$plist"
    plutil -lint "$plist";;
esac
launchctl enable "system/$label"
launchctl bootstrap system "$plist"
trap - EXIT HUP INT TERM
echo "Serviço registrado. A autenticação ocorre na tela de login do macOS."
