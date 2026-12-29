#!/bin/sh
# Lifecycle hook for the isolated easywrt-addon-admins pilot package.
# Embedded into package scripts with EASYWRT_PILOT_ACTION set.
# Actions: install, upgrade, pre-upgrade, remove, post-remove.
# EASYWRT_ROOT is only for host tests; on a router it is empty.
# EASYWRT_PILOT_EMBED_LIB
if [ -z "${EASYWRT_PILOT_HOOK_LIB:-}" ]; then
    . "${EASYWRT_PILOT_LIB:-$(dirname "$0")/hook-lib.sh}"
fi
if [ -n "${IPKG_INSTROOT:-}" ]; then
    return 0 2>/dev/null || exit 0
fi

ROOT=${EASYWRT_ROOT:-}
action=${EASYWRT_PILOT_ACTION:-${1:-}}
say() { echo "EasyWRT: $*" >&2; }

config="$ROOT/etc/config/easywrt-admins"
backup="$ROOT/var/run/easywrt/.easywrt-admins-config"

backup_config() {
    [ -f "$config" ] || return 0
    if [ -L "$backup" ] || ! _easywrt_private_dir; then
        say 'could not preserve administrator metadata'
        return 0
    fi
    # Account metadata can include disabled password hashes; keep every copy root-only.
    ( umask 077; cp "$config" "$backup" ) 2>/dev/null || say 'could not preserve administrator metadata'
}

restore_config() {
    [ -f "$backup" ] && [ ! -L "$backup" ] || return 0
    if [ -f "$config" ]; then
        chmod 600 "$config" 2>/dev/null || :
        rm -f "$backup" 2>/dev/null || :
        return 0
    fi
    mkdir -p "${config%/*}" 2>/dev/null || :
    tmp="$config.easywrt.$$"
    rm -f "$tmp" 2>/dev/null || :
    if ( umask 077; cp "$backup" "$tmp" ) 2>/dev/null; then
        chmod 600 "$tmp" 2>/dev/null || :
        if mv -f "$tmp" "$config" 2>/dev/null; then
            rm -f "$backup" 2>/dev/null || :
            return 0
        fi
    fi
    rm -f "$tmp" 2>/dev/null || :
    say "could not restore administrator metadata; backup kept at $backup"
}

activate() {
    mode=$1
    restore_config
    [ -f "$config" ] && chmod 600 "$config" 2>/dev/null || :
    [ "$mode" = upgrade ] && say 'Admins add-on updated'
    reload_luci
}

remove_addon() {
    backup_config
}

case "$action" in
    install) activate install ;;
    upgrade) activate upgrade ;;
    pre-upgrade) : ;;
    remove) remove_addon ;;
    post-remove) restore_config; reload_luci ;;
    *) say "unknown action: $action"; exit 2 ;;
esac
