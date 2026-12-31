#!/bin/sh
# Lifecycle hook for the isolated easywrt-addon-history pilot package.
# Embedded into package scripts with EASYWRT_PILOT_ACTION set.
# Actions: install, upgrade, pre-upgrade, remove, post-remove.
# EASYWRT_ROOT is only for host tests; on a router it is empty.
# Reuse the installer's uplink detection even on routers installed from packages.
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

# EASYWRT_EMBED_HISTORY
case "$action" in
    install|upgrade)
        if command -v write_history_hook >/dev/null && write_history_hook "$ROOT/etc/hotplug.d" &&
            [ -z "$ROOT" ] &&
            [ -x /etc/init.d/luci_statistics ] && /etc/init.d/luci_statistics enabled; then
            ACTION=setup sh /etc/hotplug.d/iface/95-easywrt-history || say 'Check traffic history in Statistics.'
        fi
        [ "$action" != upgrade ] || say 'History add-on updated'
        reload_luci
        ;;
    pre-upgrade) : ;;
    remove|post-remove) reload_luci ;;
    *) say "unknown action: $action"; exit 2 ;;
esac
