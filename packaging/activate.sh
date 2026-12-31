#!/bin/sh
# Offline image builds leave activation to first boot.
[ -z "${IPKG_INSTROOT:-}" ] || exit 0
[ -x /sbin/uci ] || exit 0
migrate=/etc/uci-defaults/97-easywrt-menu-acl
if [ -f "$migrate" ]; then
	/bin/sh "$migrate" || exit 1
	rm -f "$migrate"
fi
defaults=/etc/uci-defaults/99-easywrt
/bin/sh "$defaults" || exit 1
rm -f "$defaults" /tmp/luci-indexcache* /tmp/luci-modulecache/*
/etc/init.d/rpcd reload
[ ! -x /etc/init.d/ucitrack ] || /etc/init.d/ucitrack reload 2>/dev/null || :
