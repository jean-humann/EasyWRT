#!/bin/sh
# Run over SSH on persistent OpenWrt. No firmware or board changes.
set -eu

version=1.1.0-r27
if [ "${1:-}" = --version ]; then
    echo "$version"
    exit 0
fi

fail() { echo "EasyWRT: $*" >&2; exit 1; }

installed() {
    if [ "$pm" = apk ]; then
        apk info -e "$1" >/dev/null 2>&1
    else
        opkg status "$1" | grep -q '^Status: .* installed$'
    fi
}

core_packages='ucode-mod-uloop ucode-mod-socket ucode-mod-rtnl ucode-mod-digest ucode-mod-nl80211 curl ca-bundle'
feeds_refreshed=0

missing_packages() {
    missing=
    for pkg in "$@"; do
        installed "$pkg" || missing="${missing:+$missing }$pkg"
    done
    printf '%s' "$missing"
}

feature_packages() {
    case "$1" in
        live) echo 'ucode-mod-uloop' ;;
        clients) echo 'ucode-mod-socket ucode-mod-uloop ucode-mod-rtnl ucode-mod-digest' ;;
        activity) echo 'nlbwmon luci-app-nlbwmon' ;;
        history) echo 'luci-app-statistics rrdtool1 collectd-mod-interface collectd-mod-rrdtool' ;;
        measurements) echo 'ucode-mod-socket curl' ;;
        channels) echo 'ucode-mod-uloop ucode-mod-nl80211' ;;
        adguard) echo 'adguardhome ucode-mod-socket curl' ;;
        adguard_signin) echo 'python3-light python3-bcrypt coreutils-stat' ;;
    esac
}

feature_label() {
    case "$1" in
        live) echo 'Live traffic stream' ;;
        clients) echo 'Client identification' ;;
        activity) echo 'Activity and Data Usage' ;;
        history) echo 'Historical throughput' ;;
        measurements) echo 'Speed tests and latency' ;;
        channels) echo 'Channel AI' ;;
        adguard) echo 'AdGuard Home connection' ;;
        adguard_signin) echo 'AdGuard Home router sign-in' ;;
    esac
}

feature_summary() {
    report=
    if command -v ubus >/dev/null 2>&1; then
        report=$(ubus call easywrt dependencies 2>/dev/null) || report=
    fi
    compact=$(printf '%s' "$report" | tr -d '\r\n\t ')
    report_ok=0
    case "$compact" in *'"missing"'*'{'*) report_ok=1 ;; esac
    unavailable=0
    for feature in live clients activity history measurements channels; do
        case "$compact" in
            *"\"$feature\":"*) report_has=1 ;;
            *) report_has=0 ;;
        esac
        if [ "$report_ok" = 1 ] && [ "$report_has" = 1 ]; then
            missing=$(printf '%s\n' "$compact" | sed -n 's/.*"'"$feature"'":\[\([^]]*\)\].*/\1/p' |
                tr ',' '\n' | sed -n 's/^[[:space:]]*"\([^"]*\)"[[:space:]]*$/\1/p' | tr '\n' ' ')
            missing=${missing% }
        else
            missing=$(missing_packages $(feature_packages "$feature"))
        fi
        if [ -n "$missing" ]; then
            echo "EasyWRT: Unavailable $(feature_label "$feature"): missing $missing"
            unavailable=1
        fi
    done
    for feature in adguard adguard_signin; do
        missing=$(missing_packages $(feature_packages "$feature"))
        if [ -n "$missing" ]; then
            echo "EasyWRT: Unavailable $(feature_label "$feature"): missing $missing"
            unavailable=1
        fi
    done
    if [ "$unavailable" = 1 ]; then
        echo 'EasyWRT: Recovery: install the missing packages with the OpenWrt package manager (Settings > Management > Feature dependencies), or re-run with EASYWRT_FULL=1 for optional monitoring packages.'
    else
        echo 'EasyWRT: All optional feature dependencies are installed.'
    fi
}

ensure_core_deps() {
    missing=$(missing_packages $core_packages)
    [ -n "$missing" ] || return 0
    echo "EasyWRT: Installing missing core runtime packages: $missing"
    if [ "$feeds_refreshed" != 1 ]; then
        if "$pm" update; then
            feeds_refreshed=1
        else
            echo "EasyWRT: Could not refresh $pm feeds. Continuing without missing runtime packages: $missing" >&2
            return 0
        fi
    fi
    changed_module=0
    for pkg in $missing; do
        if [ "$pm" = apk ]; then
            apk add "$pkg" || { echo "EasyWRT: Core runtime package unavailable: $pkg" >&2; continue; }
        else
            opkg install "$pkg" || { echo "EasyWRT: Core runtime package unavailable: $pkg" >&2; continue; }
        fi
        case "$pkg" in ucode-mod-*) changed_module=1 ;; esac
    done
    if [ "$changed_module" = 1 ]; then
        rm -f /tmp/luci-indexcache* /tmp/luci-modulecache/* 2>/dev/null || :
        if [ -x /etc/init.d/rpcd ] && /etc/init.d/rpcd reload; then
            echo 'EasyWRT: Reloaded rpcd. Refresh the router web interface.'
        else
            echo 'EasyWRT: Could not reload rpcd. Run /etc/init.d/rpcd reload or restart the router, then refresh.'
        fi
    fi
}

bootstrap_files() {
    for asset in /usr/share/ucode/luci/template/themes/bootstrap/header.ut \
        /usr/share/ucode/luci/template/themes/bootstrap/footer.ut \
        /www/luci-static/bootstrap/cascade.css /www/luci-static/resources/menu-bootstrap.js; do
        [ -s "$asset" ] || return 1
    done
}

ensure_bootstrap() {
    pkg=luci-theme-bootstrap
    if ! installed "$pkg" || ! bootstrap_files; then
        echo "EasyWRT: Installing or repairing Bootstrap through $pm..."
        "$pm" update || fail "Could not refresh $pm feeds. Check network, clock and feed settings."
        feeds_refreshed=1
        if installed "$pkg"; then
            if [ "$pm" = apk ]; then apk fix --reinstall "$pkg"; else opkg --force-reinstall install "$pkg"; fi
        else
            if [ "$pm" = apk ]; then apk add "$pkg"; else opkg install "$pkg"; fi
        fi || fail "Could not install $pkg from the configured feeds."
    fi
    installed "$pkg" && bootstrap_files || fail 'Bootstrap is incomplete. Modern ucode LuCI is required.'
    if [ "$(uci -q get luci.themes.Bootstrap)" != /luci-static/bootstrap ]; then
        uci -q get luci.themes >/dev/null || uci set luci.themes=internal
        uci set luci.themes.Bootstrap=/luci-static/bootstrap
        uci commit luci
    fi
}

# Keep the standalone installer usable with existing History packages too.
setup_history() (
    hook=/etc/hotplug.d/iface/95-easywrt-history
    if [ -e "$hook" ] && ! grep -qx '# Managed by EasyWRT' "$hook"; then return 1; fi
    tmp=$(mktemp /etc/hotplug.d/.history.XXXXXX) || return 1
    trap 'rm -f "$tmp"' EXIT
    cat > "$tmp" <<'HISTORY' || return 1
# Managed by EasyWRT
(
    case "${ACTION:-}" in install|ifup|ifupdate|ifdown) ;; *) exit 0 ;; esac
    [ -f /www/luci-static/resources/cortex/history.js ] || exit 0
    service=/etc/init.d/luci_statistics
    [ -x "$service" ] || exit 0
    set -f
    devices=$({ ip -4 route show default; ip -6 route show default; } 2>/dev/null |
        awk '$1 == "default" {for (i=2;i<NF;i++) if ($i=="dev") print $(i+1)}')
    [ -n "$devices" ] || { echo 'EasyWRT: Waiting for an Internet route.'; exit 0; }
    bridge=
    lan=$(ubus call network.interface.lan status 2>/dev/null | jsonfilter -e '@.l3_device' -e '@.device' 2>/dev/null | head -n 1)
    if [ -n "$lan" ] && [ "${devices%%[[:space:]]*}" = "$lan" ]; then
        # Like the dashboard, prefer the physical port only when exactly one is up.
        ports=$(ubus call luci getBuiltinEthernetPorts 2>/dev/null | jsonfilter -e '@.result[*].device' 2>/dev/null)
        if [ -z "$ports" ]; then
            ports=$(ls /sys/class/net | grep -E '^(lan|wan)[0-9]*$')
            [ -n "$ports" ] || ports=$(ls /sys/class/net | grep -E '^(eth[0-9]+|en[opsx][[:alnum:]_]+)$')
        fi
        up=
        for port in $ports; do
            case "$port" in *[!a-zA-Z0-9_.-]*) continue ;; esac
            [ "$(cat "/sys/class/net/$port/carrier" 2>/dev/null)" = 1 ] || continue
            if [ -n "$up" ]; then up=; break; fi
            up=$port
        done
        if [ -n "$up" ]; then
            devices="$up $devices"
            bridge=$lan
        fi
    fi
    key=luci_statistics.collectd_interface
    [ -z "$(uci changes luci_statistics)" ] || exit 1
    [ "$(uci -q get "$key.enable")" = 1 ] || exit 1
    [ "$(uci -q get luci_statistics.collectd_rrdtool.enable)" = 1 ] || exit 1
    [ "$(uci -q get luci_statistics.collectd_rrdtool.DataDir)" = /tmp/rrd ] || exit 1
    old=$(uci -q get "$key.Interfaces") || old=
    list=$old
    first=
    ignore=$(uci -q get "$key.IgnoreSelected") || ignore=0
    for dev in $devices; do
        case "$dev" in ''|*[!a-zA-Z0-9_.-]*) continue ;; esac
        first=${first:-$dev}
        # An empty list collects all interfaces. Never override an exclusion list.
        [ -n "$old" ] || continue
        case "$ignore" in 0|false|no|off) ;; *) continue ;; esac
        case " $list " in *" $dev "*) ;; *) list="${list:+$list }$dev" ;; esac
    done
    [ -n "${first:-}" ] || exit 1
    if [ "$old" != "$list" ]; then
        uci set "$key.Interfaces=$list" && uci commit luci_statistics || exit 1
        "$service" restart || exit 1
    elif [ "$ACTION" = install ] && ! /etc/init.d/collectd running; then
        "$service" start || exit 1
    fi
    [ "$ACTION" = install ] || exit 0
    "$service" enabled || "$service" enable || exit 1
    archive_ready() {
        rrdtool fetch "/tmp/rrd/$(uname -n)/interface-$1/if_octets.rrd" AVERAGE -s -1h -r 60 2>/dev/null |
            awk -v now="$(date +%s)" '$1+0 >= now-180 && $2 ~ /^[0-9]/ && $3 ~ /^[0-9]/ {n++} END {exit n < 3}'
    }
    echo "EasyWRT: Checking traffic samples on ${first}..."
    for attempt in 1 2 3 4 5 6; do
        if archive_ready "$first" && { [ -z "$bridge" ] || archive_ready "$bridge"; }; then
            echo "EasyWRT: Traffic history verified on $first."
            exit 0
        fi
        [ "$attempt" = 6 ] || sleep 30
    done
    exit 1
)
HISTORY
    if ! cmp -s "$tmp" "$hook"; then
        chmod 644 "$tmp" && mv "$tmp" "$hook" || return 1
    fi
    ACTION=install sh "$hook"
)

# Keep the router's own feeds and signature checks.
extras() {
    set -- "$(feature_packages history)"
    if [ "${EASYWRT_FULL:-0}" = 1 ]; then
        set -- "$@" 'ucode-mod-uloop ucode-mod-socket curl ca-bundle' \
            'ucode-mod-rtnl ucode-mod-digest' 'ucode-mod-nl80211' 'nlbwmon luci-app-nlbwmon'
    fi
    for group do
        missing=$(missing_packages $group)
        [ -n "$missing" ] || continue
        if [ "$feeds_refreshed" != 1 ]; then
            if "$pm" update; then
                feeds_refreshed=1
            else
                echo 'EasyWRT: optional feed refresh failed; core installation retained.' >&2
                feature_summary
                return 0
            fi
        fi
        if [ "$pm" = apk ]; then apk add $missing; else opkg install $missing; fi ||
            echo "EasyWRT: optional group unavailable: $missing" >&2
    done
    if [ -f /www/luci-static/resources/cortex/history.js ] && [ -z "$(missing_packages $(feature_packages history))" ]; then
        setup_history || echo 'EasyWRT: History not verified. Check interface collection under LuCI Statistics.' >&2
    fi
    if [ "${EASYWRT_FULL:-0}" = 1 ]; then
        /usr/libexec/easywrt-services start
        /etc/init.d/rpcd reload
    fi
    feature_summary
}

installed_at() {
    if [ "$pm" = apk ]; then
        installed "$1=$2"
    else
        installed "$1" && opkg status "$1" | grep -Fxq "Version: $2"
    fi
}

download() {
    if ! wget -T 40 -O "$dir/$1" "https://raw.githubusercontent.com/wpfyorg/EasyWRT/v$2/packages/$1"; then
        rm -f "$dir/$1"
        wget -T 40 -O "$dir/$1" "https://github.com/wpfyorg/EasyWRT/releases/download/v$2/$1" ||
            fail 'Both downloads failed. Use the manual installation instructions.'
    fi
    sum=$(sha256sum "$dir/$1")
    [ "${sum%% *}" = "$3" ] || fail 'Checksum mismatch. Installation stopped.'
}

install_easywrt() {
    [ "$(id -u)" = 0 ] || fail 'Run as root over SSH.'
    [ -r /etc/openwrt_release ] || fail 'OpenWrt is required.'
    if command -v apk >/dev/null && apk info -e luci-base >/dev/null 2>&1; then
        pm=apk
    elif command -v opkg >/dev/null; then
        pm=opkg
    else
        fail 'Requires OpenWrt with APK or OPKG and luci-base.'
    fi
    for cmd in uci ucode ubus jsonfilter wget mktemp sha256sum; do
        command -v "$cmd" >/dev/null || fail "Missing $cmd. Requires modern LuCI."
    done
    fs=$(ubus call system board | jsonfilter -e '@.rootfs_type') || fail 'Cannot identify root filesystem.'
    case "$fs" in
        ''|initramfs|tmpfs|ramfs|rootfs) fail 'Persistent storage required. Do not install in recovery mode.' ;;
    esac
    if grep -q ' /overlay ' /proc/mounts; then
        grep -Eq ' /overlay (ext[234]|f2fs|jffs2|ubifs|btrfs|xfs|bcachefs) rw[, ]' /proc/mounts || fail 'No writable persistent overlay.'
    else
        grep -Eq ' / (ext[234]|f2fs|jffs2|ubifs|btrfs|xfs|bcachefs) rw[, ]' /proc/mounts || fail 'No writable persistent root filesystem.'
    fi
    for dep in luci-base luci-mod-status luci-app-package-manager rpcd-mod-ucode uhttpd-mod-ubus usign; do
        installed "$dep" || fail "Missing OpenWrt package: $dep"
    done
    for path in /www/luci-static/resources/luci.js /www/luci-static/resources/view/package-manager.js \
        /usr/libexec/package-manager-call /usr/share/ucode/luci/template/header.ut; do
        [ -s "$path" ] || fail "Incompatible LuCI installation: missing $path"
    done
    [ -z "$(uci changes luci)" ] || fail 'Apply or revert pending LuCI settings first.'
    for conflict in luci-app-cortex luci-theme-cortex cortex-common cortex-clientid cortex-speedtest cortex-latency cortex-chanai; do
        if installed "$conflict"; then fail "Existing $conflict installation; refusing to replace its files."; fi
    done
    bundled=false
    if installed_at luci-theme-easywrt "$version"; then
        echo 'EasyWRT is already installed. Manage individual modules in Add-ons.'
        extras
        return 0
    fi
    if installed_at luci-theme-easywrt 1.1.0-r19 && ! installed easywrt-pilot-catalog; then
        bundled=true
    elif installed luci-theme-easywrt; then
        old=
        for release in 1.1.0-r23 1.1.0-r24 1.1.0-r25 1.1.0-r26; do
            if installed_at luci-theme-easywrt "$release"; then old=$release; fi
        done
        [ -n "$old" ] || fail 'Unsupported version. See the migration instructions.'
        for pkg in easywrt-wifi easywrt-multiap easywrt-pilot-catalog \
            easywrt-addon-speedtest easywrt-addon-adguard easywrt-addon-usteer easywrt-addon-traffic \
            easywrt-addon-latency easywrt-addon-clientid easywrt-addon-chanai easywrt-addon-dns-activity \
            easywrt-addon-history easywrt-addon-cloud easywrt-addon-storage easywrt-addon-sqm; do
            installed_at "$pkg" "$old" || fail "Restore the matching $pkg before upgrading."
        done
        if [ "$old" = 1.1.0-r25 ] || [ "$old" = 1.1.0-r26 ] || installed easywrt-addon-analytics; then
            installed_at easywrt-addon-analytics "$old" || fail 'Restore the matching analytics module first.'
        fi
    fi
    if [ "$pm" = apk ]; then
        file=easywrt-$version-apk.tar.gz
        digest=72fb520bb9bd8fcc5c894cafd8b13e9b955ddf8e85926b1a6d47bc46698cb9f2
        rollback=luci-theme-easywrt-1.1.0-r19.apk
        rollback_digest=51f5fd593049ec4c809e165504304ea38616fa220d449ab13aae772c32ac0f4f
    else
        file=easywrt-$version-ipk.tar.gz
        digest=70ccd0c43b9d9cace9ed23589cbcae87fef6b813dc8634d70a3af793adabb154
        rollback=luci-theme-easywrt_1.1.0-r19_all.ipk
        rollback_digest=63f0a3d992ffffd144ff2de934b25cd4a3a31eca719328bcd6537f33c0e36a9d
    fi
    dir=$(mktemp -d /tmp/easywrt.XXXXXX) || fail 'Cannot create temporary directory.'
    trap 'rm -rf "$dir"' EXIT
    download "$file" "$version" "$digest"
    tar -xzf "$dir/$file" -C "$dir"
    (cd "$dir" && sha256sum -c SHA256SUMS) || fail 'Package checksum mismatch.'
    rm "$dir/$file"
    set --
    if [ "$bundled" = true ]; then
        mkdir "$dir/old"
        download "$rollback" 1.1.0-r19 "$rollback_digest"
        mv "$dir/$rollback" "$dir/old/"
        set -- --bundled "$dir/old/$rollback"
    fi
    ensure_bootstrap
    ensure_core_deps
    helper=$dir/stage-install.sh
    sh "$helper" stage --artifacts "$dir" --stage "$dir/stage" --mode full --pm "$pm" "$@"
    if [ "$bundled" = true ]; then
        trap - EXIT
        echo "Before reboot, roll back to r19 with: sh $helper rollback-bundled --stage $dir/stage --pm $pm --confirm"
    fi
    sh "$helper" apply --stage "$dir/stage" --pm "$pm" --confirm
    installed_at luci-theme-easywrt "$version" || fail 'Core upgrade incomplete.'
    [ "$(uci -q get luci.main.mediaurlbase)" = /luci-static/easywrt ] || fail 'Theme not activated. See recovery instructions.'
    extras
    echo 'EasyWRT installed. Sign out and reload the router web interface.'
    echo 'See Settings > Management for optional feature dependencies.'
    echo 'Manage individual modules in Settings > Add-ons.'
}

install_easywrt
