#!/bin/sh
# Lifecycle hook for the isolated easywrt-wifi pilot package.
# Embedded into package scripts with EASYWRT_PILOT_ACTION set.
# Actions: install, upgrade, pre-upgrade, remove, post-remove.
# EASYWRT_ROOT is only for host tests; on a router it is empty.
# Never modify router wireless settings.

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

init="$ROOT/etc/init.d/easywrt-wifi-schedule"
sched="$ROOT/usr/sbin/easywrt-wifi-schedule"
crontab_file="$ROOT/etc/crontabs/root"

remove_cron_tag() {
    if [ -z "$ROOT" ]; then
        if [ ! -f /etc/crontabs/root ] || ! grep -q '# easywrt-wifi-schedule[[:space:]]*$' /etc/crontabs/root; then
            return 0
        fi
        if command -v ucode >/dev/null 2>&1 && [ -r /usr/share/ucode/cortex/common.uc ]; then
            if ! ucode -e 'import { crontab_update } from "cortex.common"; const r = crontab_update(null, "# easywrt-wifi-schedule"); exit(r.ok ? 0 : 1);'; then
                say 'could not update the root crontab for Wi-Fi schedules'
                return 1
            fi
            return 0
        fi
        if ! command -v awk >/dev/null 2>&1 || ! command -v crontab >/dev/null 2>&1; then
            say 'could not update the Wi-Fi schedule: crontab tools are missing'
            return 1
        fi
        lock=/var/lock/cortex-crontab.lock
        mkdir -p /var/lock 2>/dev/null || :
        i=0
        while ! mkdir "$lock" 2>/dev/null; do
            i=$((i + 1))
            if [ "$i" -ge 50 ]; then
                say 'could not lock root crontab for Wi-Fi schedules'
                return 1
            fi
            sleep 1
        done
        tmp="/tmp/easywrt-wifi-cron.$$"
        rc=0
        if ! awk '!/# easywrt-wifi-schedule[[:space:]]*$/' /etc/crontabs/root > "$tmp" || ! crontab - < "$tmp"; then
            say 'could not update the root crontab for Wi-Fi schedules'
            rc=1
        fi
        rm -f "$tmp"
        rmdir "$lock" 2>/dev/null || :
        return "$rc"
    fi
    if [ ! -f "$crontab_file" ] || ! grep -q '# easywrt-wifi-schedule[[:space:]]*$' "$crontab_file"; then
        return 0
    fi
    tmp="$crontab_file.easywrt.$$"
    if ! awk '!/# easywrt-wifi-schedule[[:space:]]*$/' "$crontab_file" > "$tmp"; then
        rm -f "$tmp"
        say 'could not update the Wi-Fi schedule'
        return 1
    fi
    if cmp -s "$crontab_file" "$tmp"; then
        rm -f "$tmp"
        return 0
    fi
    if ! mv "$tmp" "$crontab_file"; then
        rm -f "$tmp"
        say 'could not update the root crontab for Wi-Fi schedules'
        return 1
    fi
    return 0
}

activate() {
    mode=$1
    if [ -x "$init" ]; then
        "$init" enable >/dev/null 2>&1 || say 'Wi-Fi schedule service could not be enabled'
        if [ -x "$sched" ]; then
            "$sched" sync >/dev/null 2>&1 || say 'Wi-Fi schedule crontab could not be updated'
            "$init" start >/dev/null 2>&1 || say 'Wi-Fi schedule service could not be started'
        fi
    fi
    [ "$mode" = upgrade ] && say 'Wi-Fi add-on updated'
    reload_luci
}

remove_addon() {
    status=0
    if [ -x "$init" ]; then
        "$init" stop >/dev/null 2>&1 || :
        "$init" disable >/dev/null 2>&1 || :
    fi
    remove_cron_tag || status=1
    reload_luci
    return "$status"
}

case "$action" in
    install) activate install ;;
    upgrade) activate upgrade ;;
    pre-upgrade) : ;;
    remove) remove_addon ;;
    post-remove) remove_cron_tag || :; reload_luci ;;
    *) say "unknown action: $action"; exit 2 ;;
esac
