// SPDX-License-Identifier: GPL-2.0-only
// cortex.wol: Wake-on-LAN helper using etherwake when already installed.
'use strict';

import * as fs from 'fs';

export const DEFAULT_BINS = [ '/usr/bin/etherwake', '/usr/sbin/etherwake' ];

function list_values(v) {
	if (type(v) == 'array')
		return filter(v, (x) => type(x) == 'string' && length(trim(x)) > 0);
	if (type(v) == 'string')
		return filter(split(trim(v), /\s+/), (x) => length(x) > 0);
	return [];
}

function is_executable(path, opts) {
	const st_fn = opts?.stat ?? fs.stat;
	const acc_fn = opts?.access;
	try {
		const st = st_fn(path);
		if (!st || st.type != 'file') return false;
		if (acc_fn) return !!acc_fn(path, 'x');
		if (opts?.stat) return st.mode == null ? true : !!(st.mode & 0o111);
		return !!fs.access(path, 'x');
	} catch (e) {
		return false;
	}
}

export function find_binary(opts) {
	const bins = opts?.bins ?? DEFAULT_BINS;
	for (let p in bins) {
		if (type(p) == 'string' && is_executable(p, opts))
			return p;
	}
	return null;
};

export function status(opts) {
	return { available: find_binary(opts) != null };
};

export function normalize_mac(raw) {
	if (type(raw) != 'string')
		return null;
	if (!match(raw, /^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$/))
		return null;
	const mac = lc(raw);
	if (mac == '00:00:00:00:00:00' || mac == 'ff:ff:ff:ff:ff:ff')
		return null;
	if ((hex(substr(mac, 0, 2)) & 1) != 0)
		return null;
	return mac;
};

function read_uci_topology(opts) {
	const out = { lan_dev: null, wan_devs: {} };
	let cur = opts?.uci;
	if (!cur) {
		try { cur = require('uci').cursor(); } catch (e) { cur = null; }
	}
	if (!cur) {
		try {
			const load = loadstring("import * as u from 'uci'; return u;");
			const mod = type(load) == 'function' ? load() : null;
			if (type(mod) == 'object' && type(mod.cursor) == 'function')
				cur = mod.cursor();
		} catch (e) { cur = null; }
	}
	if (!cur) return out;

	const nets = {};
	try {
		cur.foreach('network', 'interface', (s) => {
			if (type(s) != 'object' || type(s['.name']) != 'string') return;
			nets[s['.name']] = s;
		});
	} catch (e) {}

	let lan = nets['lan'];
	if (!lan) {
		try { lan = cur.get_all('network', 'lan'); } catch (e) { lan = null; }
	}
	if (type(lan) == 'object') {
		const cand = list_values(lan.device ?? lan.ifname)[0];
		if (cand) out.lan_dev = cand;
	}

	const wan_nets = {};
	for (let name, s in nets) {
		if (match(lc(name), /^(wan|wwan)/))
			wan_nets[name] = true;
	}
	try {
		cur.foreach('firewall', 'zone', (z) => {
			if (type(z) != 'object') return;
			const zname = lc(type(z.name) == 'string' ? z.name : '');
			if (zname == 'wan' || match(zname, /^wan/) || (z.masq == '1' && zname != 'lan')) {
				for (let n in list_values(z.network))
					wan_nets[n] = true;
			}
		});
	} catch (e) {}

	function add_wan_devs(net_name, depth) {
		if (depth > 3 || type(net_name) != 'string' || !length(net_name)) return;
		out.wan_devs[net_name] = true;
		const s = nets[net_name];
		if (!s) return;
		if (s.proto == 'pppoe' || s.proto == 'ppp') {
			out.wan_devs[`pppoe-${net_name}`] = true;
			out.wan_devs[`ppp-${net_name}`] = true;
		}
		for (let d in [ ...list_values(s.device), ...list_values(s.ifname) ]) {
			if (substr(d, 0, 1) == '@')
				add_wan_devs(substr(d, 1), depth + 1);
			else
				out.wan_devs[d] = true;
		}
	}

	for (let name in keys(wan_nets))
		add_wan_devs(name, 0);

	return out;
}

export function resolve_iface(raw_iface, opts) {
	const topo = read_uci_topology(opts);
	let iface;
	if (raw_iface == null || raw_iface == '') {
		iface = topo.lan_dev ?? 'br-lan';
	} else {
		if (type(raw_iface) != 'string')
			return { ok: false, error: 'Invalid interface name.' };
		iface = raw_iface;
	}

	if (!match(iface, /^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$/) || index(iface, '..') >= 0)
		return { ok: false, error: 'Invalid interface name.' };
	if (iface == 'lo')
		return { ok: false, error: 'Loopback interface is not allowed.' };
	if (topo.wan_devs[iface] || match(lc(iface), /^(wan|wwan|pppoe-)/))
		return { ok: false, error: 'WAN interface is not allowed.' };

	const sys_net = opts?.sys_net ?? '/sys/class/net';
	const st_fn = opts?.stat ?? fs.stat;
	let st = null;
	try { st = st_fn(`${sys_net}/${iface}`); } catch (e) { st = null; }
	if (!st || (st.type != null && st.type != 'directory'))
		return { ok: false, error: 'Interface does not exist.' };

	return { ok: true, iface };
};

export function wake(args, opts) {
	const bin = find_binary(opts);
	if (!bin)
		return { ok: false, error: 'Wake-on-LAN (etherwake) is not installed.' };

	const mac = normalize_mac(args?.mac);
	if (!mac)
		return { ok: false, error: 'Invalid MAC address.' };

	const resolved = resolve_iface(args?.iface, opts);
	if (!resolved.ok)
		return { ok: false, error: resolved.error };

	const run = opts?.system ?? system;
	let rc = -1;
	try {
		rc = run([ bin, '-i', resolved.iface, mac ]);
	} catch (e) {
		return { ok: false, error: 'Failed to send Wake-on-LAN packet.' };
	}

	if (type(rc) != 'int' || rc != 0)
		return { ok: false, error: 'Failed to send Wake-on-LAN packet.' };

	return { ok: true, mac, iface: resolved.iface };
};
