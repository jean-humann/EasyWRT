#!/bin/sh
# Lifecycle hook for the isolated easywrt-addon-members pilot package.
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

init="$ROOT/etc/init.d/easywrt-members"
cli="$ROOT/usr/sbin/easywrt-members"
config="$ROOT/etc/config/easywrt-members"
backup="$ROOT/var/run/easywrt/.easywrt-members-config"
crontab_file="$ROOT/etc/crontabs/root"

backup_config() {
    [ -f "$config" ] || return 0
    if [ -L "$backup" ] || ! _easywrt_private_dir; then
        say 'could not preserve people settings'
        return 0
    fi
    ( umask 077; cp "$config" "$backup" ) 2>/dev/null || say 'could not preserve people settings'
}

restore_config() {
    [ -f "$backup" ] && [ ! -L "$backup" ] || return 0
    if [ -f "$config" ]; then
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
    say "could not restore people settings; backup kept at $backup"
}

remove_cron_tag() {
    if [ -z "$ROOT" ]; then
        if [ ! -f /etc/crontabs/root ] || ! grep -q '# easywrt-members[[:space:]]*$' /etc/crontabs/root; then
            return 0
        fi
        if command -v ucode >/dev/null 2>&1 && [ -r /usr/share/ucode/cortex/common.uc ]; then
            ucode -e 'import { crontab_update } from "cortex.common"; const r = crontab_update(null, "# easywrt-members"); exit(r.ok ? 0 : 1);' >/dev/null 2>&1 && return 0
        fi
        if command -v awk >/dev/null 2>&1 && command -v crontab >/dev/null 2>&1; then
            tmp=$(mktemp /tmp/easywrt-members-cron.XXXXXX) || return 0
            awk '!/# easywrt-members[[:space:]]*$/' /etc/crontabs/root > "$tmp" 2>/dev/null && crontab - < "$tmp" 2>/dev/null || :
            rm -f "$tmp"
        fi
        return 0
    fi
    if [ ! -f "$crontab_file" ] || ! grep -q '# easywrt-members[[:space:]]*$' "$crontab_file"; then
        return 0
    fi
    tmp=$(mktemp "$crontab_file.easywrt.XXXXXX") || return 0
    if awk '!/# easywrt-members[[:space:]]*$/' "$crontab_file" > "$tmp" 2>/dev/null; then
        if ! cmp -s "$crontab_file" "$tmp" 2>/dev/null; then
            mv "$tmp" "$crontab_file" 2>/dev/null || rm -f "$tmp"
        else
            rm -f "$tmp"
        fi
    else
        rm -f "$tmp"
    fi
}

cleanup_nft() {
    nft_bin=${EASYWRT_MEMBERS_NFT:-}
    if [ -z "$nft_bin" ]; then
        [ -z "$ROOT" ] || return 0
        nft_bin=$(command -v nft 2>/dev/null || :)
    fi
    [ -n "$nft_bin" ] && [ -x "$nft_bin" ] || return 0
    "$nft_bin" flush set inet fw4 paused_macs >/dev/null 2>&1 || :
    "$nft_bin" delete chain inet fw4 easywrt_members_forward >/dev/null 2>&1 || :
    "$nft_bin" delete set inet fw4 paused_macs >/dev/null 2>&1 || :
}

activate() {
    mode=$1
    restore_config
    if [ -x "$init" ]; then
        "$init" enable >/dev/null 2>&1 || say 'people service could not be enabled'
        if grep -Eq '^[[:space:]]*config[[:space:]]+member([[:space:]]|$)' "$config" 2>/dev/null; then
            "$init" restart >/dev/null 2>&1 || say 'people service not started'
        fi
    fi
    [ "$mode" = upgrade ] && say 'People add-on updated'
    reload_luci
}

remove_addon() {
    backup_config
    if [ -x "$cli" ]; then
        "$cli" adguard-cleanup >/dev/null 2>&1 || :
    fi
    if [ -x "$init" ]; then
        "$init" stop >/dev/null 2>&1 || :
        "$init" disable >/dev/null 2>&1 || :
    fi
    remove_cron_tag
    cleanup_nft
    rm -rf "$ROOT/var/run/easywrt-members" 2>/dev/null || :
}

case "$action" in
    install) activate install ;;
    upgrade) activate upgrade ;;
    pre-upgrade) : ;;
    remove) remove_addon ;;
    post-remove) restore_config; remove_cron_tag; reload_luci ;;
    *) say "unknown action: $action"; exit 2 ;;
esac
