'use strict';
'require baseclass';
'require dom';
'require fs';
'require rpc';
'require uci';
'require cortex.set as set';
'require cortex.data as data';
// Modified by EasyWRT on 2026-12-28; based on luci-cortex by dtechterminal.

/*
 * WireGuard helpers for Settings > VPN: keys through luci-proto-wireguard's
 * rpc (luci.wireguard), the UCI model of servers and their clients, free
 * subnets and addresses, and the client configuration (text, download,
 * copy, QR code drawn with luci-lib-uqr, MIT). A client's private key is
 * never stored: it only exists in the configuration shown on creation.
 * Licensed to the public under the Apache License 2.0.
 */

const callKeys = rpc.declare({ object: 'luci.wireguard', method: 'generateKeyPair', expect: { keys: {} } });
const callPub = rpc.declare({ object: 'luci.wireguard', method: 'getPublicAndPrivateKeyFromPrivate', params: [ 'privkey' ], expect: { keys: {} } });
const callPsk = rpc.declare({ object: 'luci.wireguard', method: 'generatePsk', expect: { psk: '' } });
const callProtos = rpc.declare({ object: 'network', method: 'get_proto_handlers', expect: { '': {} } });
const callInst = rpc.declare({ object: 'luci.wireguard', method: 'getWgInstances', expect: { '': {} } });
const callDependencies = rpc.declare({ object: 'easywrt', method: 'dependencies', params: [ 'pairing' ], expect: { modules: {} } });

const KEY = /^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$/;

/* a server's clients are sections of type wireguard_<iface> */
const PROTO = 'wireguard';
const peerType = (iface) => `${PROTO}_${iface}`;

/* the first port offered to a new server */
const PORT = 51820;

/* new servers get 192.168.<n>.1/24, from n = SUBNET_FIRST up */
const SUBNET_FIRST = 7;
const subnetAt = (n) => `192.168.${n}.1/24`;

/* the firewall rule that opens a server's port from the WAN, found by name */
const RULE = (n) => `Allow-WireGuard-${n}`;

/* "a.b.c.d/n" (or a bare address, /32) -> [ first, size ] of the network, or null */
function range(cidr) {
	const m = /^([0-9.]+)(?:\/([0-9]+))?$/.exec(cidr || '');
	const n = m && data.ip2n(m[1]);

	if (n == null || (m[2] != null && +m[2] > 32))
		return null;

	const b = m[2] == null ? 32 : +m[2];

	return [ data.netOf(n, b), 2 ** (32 - b) ];
}

function maskRange(addr, mask) {
	const m = /^([0-9.]+)(?:\/([0-9]{1,2}))?$/.exec(String(addr || '').trim());

	if (!m || !data.IP4.test(m[1]))
		return null;

	const bits = m[2] != null ? +m[2] : (mask != null ? set.mask2bits(String(mask)) : 32);

	if (bits == null || bits < 8 || bits > 32)
		return null;

	return [ data.netOf(m[1], bits), 2 ** (32 - bits) ];
}

const overlap = (a, b) => a && b && a[0] < b[0] + b[1] && b[0] < a[0] + a[1];

const MAC = /^([0-9A-F]{2}:){5}[0-9A-F]{2}$/i;
const RESERVED_TABLES = [ 0, 253, 254, 255 ].concat(Array.from({ length: 8 }, (_, i) => 201 + i));
const FAILOVER_PRIO = [ 32600, 32699 ];

const fail = (msg) => { throw new Error(msg); };
const list = (v) => Array.isArray(v) ? v : (v == null || v === '' ? [] : String(v).split(/[\s,]+/).filter(Boolean));
const normMac = (m) => String(m || '').toUpperCase();

function v4Cidr(s) {
	const m = /^([^/]+)(?:\/(\d+))?$/.exec(String(s).trim());
	if (!m || !data.IP4.test(m[1])) return null;
	if (m[2] != null && (!/^(0|[1-9]\d?)$/.test(m[2]) || +m[2] > 32)) return null;
	const bits = m[2] == null ? 32 : +m[2];
	return { ip: m[1], bits };
}

function v6Cidr(s) {
	const m = /^([^/]+)(?:\/(\d+))?$/.exec(String(s).trim());
	if (!m || !data.isIp6(m[1])) return null;
	if (m[2] != null && (!/^(0|[1-9]\d{0,2})$/.test(m[2]) || +m[2] > 128)) return null;
	const bits = m[2] == null ? 128 : +m[2];
	return { ip: m[1], bits };
}

function endpoint(v) {
	const s = String(v || '').trim();
	let host, port;
	let m = /^\[([^\]]+)\]:(\d+)$/.exec(s);
	if (m) {
		host = m[1];
		port = m[2];
		if (!data.isIp6(host)) fail(_('The endpoint address is not a valid IPv6 address.'));
	}
	else {
		m = /^([^:]+):(\d+)$/.exec(s);
		if (!m) fail(_('The endpoint must be a host name or address with a port, e.g. vpn.example.com:51820.'));
		host = m[1];
		port = m[2];
		if (!data.isIp(host) && !/^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$/.test(host) || host.indexOf('..') >= 0)
			fail(_('The endpoint host name is not valid.'));
	}
	if (!/^[1-9]\d{0,4}$/.test(port) || +port > 65535) fail(_('The endpoint port must be between 1 and 65535.'));
	return { host, port: String(+port) };
}

function parseConfig(text) {
	if (typeof text !== 'string' || !text.trim())
		fail(_('Paste a WireGuard configuration or choose a .conf file.'));

	const lines = text.replace(/\r\n?/g, '\n').split('\n');
	let sec = null;
	const iface = {}, peers = [];

	for (let i = 0; i < lines.length; i++) {
		/* no accepted value contains #, so the rest of the line is a comment */
		const raw = lines[i].split('#')[0].trim();
		if (!raw || raw[0] == ';') continue;
		const h = /^\[([^\]]+)\]$/.exec(raw);
		if (h) {
			const name = h[1].toLowerCase();
			if (name == 'interface') {
				if (sec == 'interface') fail(_('Only one [Interface] section is supported.'));
				if (peers.length) fail(_('The [Interface] section must come before [Peer].'));
				sec = 'interface';
			}
			else if (name == 'peer') {
				if (!sec) fail(_('The configuration must start with [Interface].'));
				if (peers.length) fail(_('Only one peer is supported.'));
				sec = 'peer';
				peers.push({});
			}
			else fail(_('Unsupported section [%s].').format(h[1]));
			continue;
		}
		if (!sec) fail(_('The configuration must start with [Interface].'));
		const eq = raw.indexOf('=');
		if (eq < 1) fail(_('Invalid line in the configuration.'));
		const key = raw.slice(0, eq).trim().toLowerCase();
		const val = raw.slice(eq + 1).trim();
		if (!key || !val) fail(_('Invalid line in the configuration.'));
		const target = sec == 'interface' ? iface : peers[peers.length - 1];
		if (Object.prototype.hasOwnProperty.call(target, key))
			fail(_('%s has more than one %s.').format(sec == 'interface' ? '[Interface]' : '[Peer]', key));
		if (/^(preup|postup|predown|postdown)$/.test(key))
			fail(_('This configuration contains commands (%s), which EasyWRT never runs. Remove that line and import again.').format(key));
		target[key] = val;
	}

	if (!sec || sec != 'peer') fail(_('The configuration needs one [Peer] section.'));

	const ifaceKeys = [ 'privatekey', 'address', 'dns', 'mtu', 'listenport' ];
	for (const k of Object.keys(iface))
		if (ifaceKeys.indexOf(k) < 0) fail(_('Unsupported option "%s" in [Interface].').format(k));
	const peerKeys = [ 'publickey', 'presharedkey', 'endpoint', 'allowedips', 'persistentkeepalive' ];
	const peer = peers[0];
	for (const k of Object.keys(peer))
		if (peerKeys.indexOf(k) < 0) fail(_('Unsupported option "%s" in [Peer].').format(k));

	if (!iface.privatekey) fail(_('The configuration is missing PrivateKey.'));
	if (!KEY.test(iface.privatekey)) fail(_('The private key is not valid.'));
	if (!peer.publickey) fail(_('The configuration is missing the peer PublicKey.'));
	if (!KEY.test(peer.publickey)) fail(_('The peer public key is not valid.'));
	if (peer.presharedkey && !KEY.test(peer.presharedkey)) fail(_('The preshared key is not valid.'));

	if (!iface.address) fail(_('The configuration is missing Address.'));
	const addresses = list(iface.address);
	const v4 = [], v6 = [];
	for (const a of addresses) {
		const c4 = v4Cidr(a);
		const c6 = c4 ? null : v6Cidr(a);
		if (c4) v4.push(`${c4.ip}/${c4.bits}`);
		else if (c6) v6.push(`${c6.ip}/${c6.bits}`);
		else fail(_('Address "%s" is not a valid IP address.').format(a));
	}
	if (!v4.length) fail(_('The tunnel needs an IPv4 address; IPv6-only tunnels are not supported.'));

	const dns = [];
	for (const a of list(iface.dns)) {
		if (!data.isIp(a)) fail(_('DNS "%s" is not a valid IP address.').format(a));
		if (dns.indexOf(a) < 0) dns.push(a);
	}

	let mtu = null;
	if (iface.mtu != null) {
		if (!/^\d+$/.test(iface.mtu) || +iface.mtu < 576 || +iface.mtu > 1500) fail(_('MTU must be between 576 and 1500.'));
		mtu = String(+iface.mtu);
	}
	let listenPort = null;
	if (iface.listenport != null) {
		if (!/^[1-9]\d{0,4}$/.test(iface.listenport) || +iface.listenport > 65535) fail(_('ListenPort must be between 1 and 65535.'));
		listenPort = String(+iface.listenport);
	}

	if (!peer.endpoint) fail(_('The configuration is missing Endpoint.'));
	const ep = endpoint(peer.endpoint);

	if (!peer.allowedips) fail(_('The configuration is missing AllowedIPs.'));
	const allowed = [];
	let full4 = false;
	for (const a of list(peer.allowedips)) {
		const c4 = v4Cidr(a);
		const c6 = c4 ? null : v6Cidr(a);
		if (c4) {
			const cidr = `${c4.ip}/${c4.bits}`;
			if (cidr == '0.0.0.0/0') full4 = true;
			if (allowed.indexOf(cidr) < 0) allowed.push(cidr);
		}
		else if (c6) {
			const cidr = `${c6.ip}/${c6.bits}`;
			if (allowed.indexOf(cidr) < 0) allowed.push(cidr);
		}
		else fail(_('AllowedIPs "%s" is not a valid IP network.').format(a));
	}
	if (!full4) fail(_('The configuration must send all IPv4 traffic through the tunnel (AllowedIPs must include 0.0.0.0/0).'));

	let keepalive = 25;
	if (peer.persistentkeepalive != null) {
		if (!/^\d+$/.test(peer.persistentkeepalive) || +peer.persistentkeepalive > 65535) fail(_('PersistentKeepalive must be between 0 and 65535.'));
		keepalive = +peer.persistentkeepalive;
	}

	return {
		privateKey: iface.privatekey,
		addresses: v4.concat(v6),
		v4, v6, dns, mtu, listenPort,
		peer: { publicKey: peer.publickey, presharedKey: peer.presharedkey || '', endpointHost: ep.host,
			endpointPort: ep.port, allowedIps: allowed, keepalive }
	};
}

function v4Subnets(s) {
	const ips = list(s?.ipaddr);
	const masks = list(s?.netmask);
	const out = [];
	ips.forEach((v, i) => {
		if (v.indexOf('/') > 0) {
			const c = v4Cidr(v);
			if (c) out.push(`${data.n2ip(data.netOf(c.ip, c.bits))}/${c.bits}`);
			return;
		}
		if (!data.IP4.test(v)) return;
		const bits = set.mask2bits(masks[i] ?? masks[0] ?? '255.255.255.0');
		if (bits == null || bits < 0 || bits > 32) return;
		out.push(`${data.n2ip(data.netOf(v, bits))}/${bits}`);
	});
	return [ ...new Set(out) ];
}

function clientIfaces() {
	return uci.sections('network', 'interface').filter((s) => s.cortex_vpn === s['.name']);
}

function peersOf(id) {
	return uci.sections('network').filter((s) => s['.type'] === 'wireguard_' + id);
}

function hostsOf(mac) {
	const m = normMac(mac);
	return uci.sections('dhcp', 'host').filter((h) => list(h.mac).map(normMac).indexOf(m) >= 0);
}

function hostFor(mac) {
	return hostsOf(mac)[0];
}

function isCovered(ip, cidrs) {
	return cidrs.some((c) => data.inCidr(ip, c));
}

/* every table with a name in rt_tables counts as used: rules may name it instead of
 * its number */
let namedTables = [];
const loadTables = () => Promise.resolve().then(() => fs.read('/etc/iproute2/rt_tables')).then((t) => {
	namedTables = String(t || '').split('\n').map((l) => /^\s*(\d+)\s+[^\s#]/.exec(l)?.[1]).filter(Boolean).map((n) => String(+n));
}, () => {});

function usedTables(self) {
	const used = new Set(RESERVED_TABLES.map(String).concat(namedTables));
	const add = (v) => { list(v).forEach((t) => { if (/^\d+$/.test(String(t))) used.add(String(+t)); }); };
	for (const s of uci.sections('network')) {
		if (s.cortex_vpn === self) continue;
		if (s['.type'] == 'interface') { add(s.ip4table); add(s.ip6table); }
		if (s['.type'] == 'route' || s['.type'] == 'route6') add(s.table);
		if (s['.type'] == 'rule' || s['.type'] == 'rule6') add(s.lookup);
	}
	return used;
}

function usedPrios(self) {
	const used = new Set();
	for (let p = FAILOVER_PRIO[0]; p <= FAILOVER_PRIO[1]; p++) used.add(p);
	used.add(32766);
	for (const s of uci.sections('network')) {
		if (s.cortex_vpn === self) continue;
		if ((s['.type'] == 'rule' || s['.type'] == 'rule6') && s.priority != null && /^\d+$/.test(String(s.priority)))
			used.add(+s.priority);
	}
	return used;
}

function allocTable(self, prefer) {
	const used = usedTables(self);
	const p = /^\d+$/.test(String(prefer ?? '')) ? +prefer : null;
	if (p && !used.has(String(p))) return p;
	let t = 300;
	while (used.has(String(t))) t++;
	return t;
}

function allocPrio(self, prefer) {
	const used = usedPrios(self);
	const ok = (p) => {
		if (!/^\d+$/.test(String(p ?? ''))) return false;
		p = +p;
		if (p <= 0 || p >= FAILOVER_PRIO[0]) return false;
		return !used.has(p) && !used.has(p + 1) && !used.has(p + 2);
	};
	if (ok(prefer)) return +prefer;
	for (const step of [ 10, 1 ])
		for (let p = 31000; p < FAILOVER_PRIO[0]; p += step)
			if (ok(p)) return p;
	return fail(_('There is no free routing rule priority for this VPN client. Remove unused routing rules first.'));
}

function removeClient(id) {
	for (const c of [ 'network', 'firewall', 'dhcp' ]) {
		for (const s of [ ...uci.sections(c) ]) {
			if (s.cortex_vpn === id || (c == 'network' && s['.type'] === 'wireguard_' + id))
				uci.remove(c, s['.name']);
		}
	}
}

function nextId() {
	/* also skip an id whose interface is gone but whose rules still protect its devices */
	const taken = new Set([ 'network', 'firewall', 'dhcp' ].flatMap((c) => uci.sections(c))
		.flatMap((s) => [ s['.name'], s.cortex_vpn, s['.type'].replace(/^wireguard_/, '') ]));
	for (let n = 1; ; n++)
		if (!taken.has(`ewvpn_${n}`)) return `ewvpn_${n}`;
}

function saveClient(o) {
	let parsed = o.parsed;
	if (!parsed && o.text != null) parsed = parseConfig(o.text);
	const name = String(o.name || '').trim();
	if (!name) fail(_('Enter a name.'));

	let id = o.id;
	if (id) {
		const cur = uci.get('network', id);
		if (!cur || cur.cortex_vpn !== id || cur['.type'] != 'interface')
			fail(_('This VPN client no longer exists.'));
		if (!parsed) {
			const peer = peersOf(id)[0];
			if (!peer || !cur.private_key || !peer.public_key)
				fail(_('This VPN client is incomplete. Remove it and import the configuration again.'));
			parsed = {
				privateKey: cur.private_key,
				addresses: list(cur.addresses),
				v4: list(cur.addresses).filter((a) => data.IP4.test(a.split('/')[0])),
				v6: list(cur.addresses).filter((a) => !data.IP4.test(a.split('/')[0])),
				dns: list(cur.cortex_dns), mtu: cur.mtu || null, listenPort: cur.listen_port || null,
				peer: { publicKey: peer.public_key, presharedKey: peer.preshared_key || '',
					endpointHost: peer.endpoint_host, endpointPort: String(peer.endpoint_port),
					allowedIps: list(peer.allowed_ips), keepalive: +(peer.persistent_keepalive || 0) }
			};
		}
	}
	else {
		if (!parsed) fail(_('Paste a WireGuard configuration or choose a .conf file.'));
		id = nextId();
	}

	const networks = [ ...new Set(list(o.networks)) ];
	const rawDevices = Array.isArray(o.devices) ? o.devices : list(o.devices);
	const devices = [];
	const seenMac = new Set();
	for (const d of rawDevices) {
		const obj = typeof d == 'string' ? { mac: d } : (d || {});
		const mac = normMac(obj.mac);
		if (!MAC.test(mac)) fail(_('A selected device has no valid MAC address.'));
		if (seenMac.has(mac)) continue;
		seenMac.add(mac);
		devices.push({ mac, ip: obj.ip || '', name: String(obj.name || '').trim() });
	}
	if (!networks.length && !devices.length)
		fail(_('Choose at least one network or device to use the VPN.'));

	const killswitch = o.killswitch !== false && o.killswitch !== '0';
	const enabled = o.enabled !== false && o.enabled !== '0';

	const others = clientIfaces().filter((s) => s['.name'] != id);
	const otherNets = new Set(others.flatMap((s) => list(s.cortex_networks)));
	const otherMacs = new Set(others.flatMap((s) => list(s.cortex_devices)).map(normMac));
	const otherHosts = new Set(others.flatMap((s) => uci.sections('dhcp', 'host').filter((h) => h.cortex_vpn === s['.name']).flatMap((h) => list(h.mac).map(normMac))));

	const otherIps = new Set([ ...otherMacs, ...otherHosts ].map((m) => String(hostFor(m)?.ip || '')).filter(Boolean));

	const netInfo = [], allSubnets = [], zoneNames = new Set();
	for (const n of networks) {
		if (otherNets.has(n)) fail(_('Network "%s" is already selected in another VPN client.').format(n));
		const s = uci.get('network', n);
		if (!s || s['.type'] != 'interface') fail(_('Network "%s" was not found.').format(n));
		const subnets = v4Subnets(s);
		if (!subnets.length) fail(_('Network "%s" has no IPv4 address to route.').format(n));
		const zone = set.zoneOf(n);
		if (!zone) fail(_('Network "%s" is not in a firewall zone.').format(n));
		netInfo.push({ name: n, iface: s, subnets, zone });
		subnets.forEach((c) => allSubnets.push(c));
		zoneNames.add(zone.name);
	}

	const localIfaces = uci.sections('network', 'interface').filter((s) => s['.name'] != 'loopback');
	const localIps = new Set(localIfaces.flatMap((s) => list(s.ipaddr).map((v) => v.split('/')[0])));
	const localSubnets = localIfaces.flatMap((s) => v4Subnets(s));
	const allHosts = uci.sections('dhcp', 'host');

	/* a new tunnel must not share addresses with a local network or a VPN server */
	if (!o.id) {
		const servers = localIfaces.filter((s) => s.proto == PROTO && !s.cortex_vpn);
		const used = localSubnets.concat(servers.flatMap((s) => list(s.addresses))).map(range).filter(Boolean);
		const hit = parsed.v4.find((a) => used.some((u) => overlap(range(a), u)));
		if (hit) fail(_('The tunnel address %s overlaps a network on this router. Change that network\'s address range first.').format(hit));
	}
	for (const mac of new Set([ ...otherMacs, ...otherHosts ])) {
		const ip = String(hostFor(mac)?.ip || '');
		if (data.IP4.test(ip) && isCovered(ip, allSubnets))
			fail(_('Device %s in a selected network is already selected in another VPN client.').format(mac));
	}

	/* sections of a VPN client whose interface was deleted outside EasyWRT */
	const live = new Set(clientIfaces().map((s) => s['.name']));
	const orphan = (s) => !!s.cortex_vpn && s.cortex_vpn !== id && !live.has(s.cortex_vpn);

	const devInfo = [], seenIp = new Set();
	for (const d of devices) {
		if (otherMacs.has(d.mac) || otherHosts.has(d.mac))
			fail(_('Device %s is already selected in another VPN client.').format(d.mac));
		const host = hostFor(d.mac);
		let ip = '';
		let createHost = false;
		if (host) {
			if (!host.ip || !data.IP4.test(String(host.ip)))
				fail(_('The DHCP reservation for %s has no IPv4 address. Give it one in DHCP first.').format(d.name || d.mac));
			ip = String(host.ip);
			createHost = host.cortex_vpn === id || (orphan(host) && list(host.mac).length == 1);
		}
		else {
			ip = String(d.ip || '');
			if (!data.IP4.test(ip))
				fail(_('No IPv4 address is known for %s. Connect it once so it gets a lease, then try again.').format(d.name || d.mac));
			if (localIps.has(ip)) fail(_('The address %s is used by the router.').format(ip));
			if (allHosts.some((h) => String(h.ip || '') == ip && list(h.mac).map(normMac).indexOf(d.mac) < 0))
				fail(_('The address %s is already reserved for another device.').format(ip));
			if (!isCovered(ip, localSubnets))
				fail(_('The address %s is not in a local network.').format(ip));
			createHost = true;
		}
		const net = localIfaces.find((s) => isCovered(ip, v4Subnets(s)));
		if (net && otherNets.has(net['.name']))
			fail(_('The network of %s is already selected in another VPN client.').format(d.name || d.mac));
		if (otherIps.has(ip)) fail(_('The address %s is already used by a device in another VPN client.').format(ip));
		if (seenIp.has(ip)) fail(_('Two selected devices have the same address %s. Reconnect them, then try again.').format(ip));
		seenIp.add(ip);
		const zone = net ? set.zoneOf(net['.name']) : null;
		if (!zone) fail(_('The device %s is not in a firewall zone.').format(d.name || d.mac));
		const covered = isCovered(ip, allSubnets);
		/* an existing reservation keeps its own name, or none; the picker label is not one */
		devInfo.push({ ...d, hostName: host ? String(host.name || '') : d.name, ip, host, createHost, zone, covered });
		zoneNames.add(zone.name);
	}

	/* A zone-wide IPv6 reject is only safe when the zone holds just the selected networks. */
	for (const n of netInfo)
		n.wholeZone = list(n.zone.network).every((m) => networks.indexOf(m) >= 0);

	const cur = o.id ? uci.get('network', o.id) : null;
	const table = allocTable(id, cur?.cortex_table);
	const prio = allocPrio(id, cur?.cortex_prio);
	const oldZone = uci.sections('firewall', 'zone').find((z) => z.cortex_vpn === id)?.name;

	removeClient(id);

	/* Leftover rules of a deleted client would run first and block what this client
	 * selects, so it takes them over. The rest stay: they still protect their devices, and
	 * a reservation that lists several devices is left as it is. */
	const macs = devInfo.map((d) => d.mac), srcs = devInfo.map((d) => `${d.ip}/32`);
	/* a network's IPv6 reject names its device, or only the zone when all of it is selected */
	const net6 = (s) => s.family == 'ipv6' && !s.src_mac &&
		netInfo.some((n) => s.src == n.zone.name && (s.device ? s.device == n.iface.device : n.wholeZone));
	for (const c of [ 'network', 'firewall', 'dhcp' ])
		for (const s of uci.sections(c).filter(orphan))
			if ((c == 'firewall' && net6(s)) || networks.indexOf(s['in']) >= 0 || srcs.indexOf(s.src) >= 0 || allSubnets.indexOf(s.src_ip) >= 0 ||
			    list(s.src_mac).concat(c == 'dhcp' && list(s.mac).length == 1 ? list(s.mac) : []).some((m) => macs.indexOf(normMac(m)) >= 0))
				uci.remove(c, s['.name']);

	const put = (conf, sid, k, v) => set.put(conf, sid, k, v);

	/* Tunnel interface: no default route, no router DNS. */
	uci.add('network', 'interface', id);
	put('network', id, 'proto', 'wireguard');
	put('network', id, 'private_key', parsed.privateKey);
	put('network', id, 'addresses', parsed.addresses);
	put('network', id, 'mtu', parsed.mtu);
	put('network', id, 'listen_port', parsed.listenPort);
	put('network', id, 'peerdns', '0');
	put('network', id, 'defaultroute', '0');
	put('network', id, 'cortex_vpn', id);
	put('network', id, 'cortex_name', name);
	put('network', id, 'cortex_networks', networks);
	put('network', id, 'cortex_devices', devices.map((d) => d.mac));
	put('network', id, 'cortex_dns', parsed.dns);
	put('network', id, 'cortex_table', String(table));
	put('network', id, 'cortex_prio', String(prio));
	put('network', id, 'cortex_killswitch', killswitch ? '1' : '0');
	put('network', id, 'disabled', enabled ? null : '1');

	/* The one peer. route_allowed_ips=0 keeps the tunnel off the main table. */
	uci.add('network', 'wireguard_' + id);
	const peerSid = uci.sections('network').filter((s) => s['.type'] === 'wireguard_' + id).slice(-1)[0]['.name'];
	put('network', peerSid, 'description', name);
	put('network', peerSid, 'public_key', parsed.peer.publicKey);
	put('network', peerSid, 'preshared_key', parsed.peer.presharedKey);
	put('network', peerSid, 'endpoint_host', parsed.peer.endpointHost);
	put('network', peerSid, 'endpoint_port', parsed.peer.endpointPort);
	put('network', peerSid, 'allowed_ips', parsed.peer.allowedIps);
	put('network', peerSid, 'persistent_keepalive', parsed.peer.keepalive ? String(parsed.peer.keepalive) : null);
	put('network', peerSid, 'route_allowed_ips', '0');
	put('network', peerSid, 'cortex_vpn', id);

	/* Default route only in this client's table. */
	uci.add('network', 'route');
	const routeSid = uci.sections('network', 'route').slice(-1)[0]['.name'];
	put('network', routeSid, 'target', '0.0.0.0');
	put('network', routeSid, 'netmask', '0.0.0.0');
	put('network', routeSid, 'interface', id);
	put('network', routeSid, 'table', String(table));
	put('network', routeSid, 'cortex_vpn', id);

	/* Networks match by incoming interface, never by subnet: a subnet would also
	 * match the router's own replies and lock people out. In order: known local
	 * routes, the tunnel, then the kill switch. */
	const addRule = (type, match, prioN, opts) => {
		uci.add('network', type);
		const rs = uci.sections('network', type).slice(-1)[0]['.name'];
		for (const [ k, v ] of Object.entries({ ...match, ...opts, priority: String(prioN), cortex_vpn: id }))
			put('network', rs, k, v);
	};
	const LOCAL = { lookup: 'main', suppress_prefixlength: '0' };
	const BLOCK = { action: 'unreachable' };
	const matches = networks.map((n) => ({ 'in': n }))
		.concat(devInfo.filter((d) => !d.covered).map((d) => ({ src: `${d.ip}/32` })));
	const block6 = enabled || killswitch;

	for (const m of matches) {
		addRule('rule', m, prio, LOCAL);
		addRule('rule', m, prio + 1, { lookup: String(table) });
		if (killswitch) addRule('rule', m, prio + 2, BLOCK);
	}
	if (block6) {
		for (const n of networks) {
			addRule('rule6', { 'in': n }, prio, LOCAL);
			addRule('rule6', { 'in': n }, prio + 2, BLOCK);
		}
	}

	/* Per-client firewall zone with NAT out of the tunnel. */
	const suffix = id.replace(/^ewvpn_/, '').replace(/[^A-Za-z0-9_]/g, '').slice(0, 6) || '1';
	/* An edit keeps its zone name, so the user's own rules still match. A new client
	 * never takes a name that leftover rules mention: they would open its tunnel. */
	const zoneRefs = new Set(uci.sections('firewall').flatMap((s) => [ s.name, s.src, s.dest ]));
	let zoneName = oldZone || `vpn_${suffix}`;
	for (let k = 2; !oldZone && zoneRefs.has(zoneName); k++)
		zoneName = `${`vpn_${suffix}`.slice(0, set.ZONE_NAME_MAX - 1 - String(k).length)}_${k}`;
	uci.add('firewall', 'zone');
	const fz = uci.sections('firewall', 'zone').slice(-1)[0]['.name'];
	put('firewall', fz, 'name', zoneName);
	put('firewall', fz, 'network', [ id ]);
	put('firewall', fz, 'input', 'REJECT');
	put('firewall', fz, 'output', 'ACCEPT');
	put('firewall', fz, 'forward', 'REJECT');
	put('firewall', fz, 'masq', '1');
	put('firewall', fz, 'mtu_fix', '1');
	put('firewall', fz, 'cortex_vpn', id);

	for (const z of zoneNames) {
		if (z == zoneName) continue;
		uci.add('firewall', 'forwarding');
		const fs = uci.sections('firewall', 'forwarding').slice(-1)[0]['.name'];
		put('firewall', fs, 'src', z);
		put('firewall', fs, 'dest', zoneName);
		put('firewall', fs, 'cortex_vpn', id);
	}

	/* fw4 needs a source zone: without one a rule filters the router's own
	 * traffic, not the clients'. First in the list, so no earlier rule accepts. */
	const firstRule = uci.sections('firewall', 'rule')[0]?.['.name'];
	let rn = 0;
	const reject = (family, src, match) => {
		uci.add('firewall', 'rule');
		const sid = uci.sections('firewall', 'rule').slice(-1)[0]['.name'];
		const opts = { name: `${id}_${family == 'ipv4' ? 'v4' : 'v6'}_${++rn}`, src, dest: set.WAN_ZONE,
			family, proto: 'all', ...match, target: 'REJECT', cortex_vpn: id };
		for (const [ k, v ] of Object.entries(opts)) put('firewall', sid, k, v);
		if (firstRule) uci.move('firewall', sid, firstRule, false);
	};

	for (const n of netInfo) {
		if (killswitch) for (const cidr of n.subnets) reject('ipv4', n.zone.name, { src_ip: cidr });
		/* in a shared zone, match the network's device: the other networks keep IPv6 */
		if (block6 && n.wholeZone) reject('ipv6', n.zone.name, {});
		else if (block6 && n.iface.device) reject('ipv6', n.zone.name, { device: n.iface.device, direction: 'in' });
	}
	for (const d of devInfo.filter((x) => !x.covered)) {
		if (killswitch) reject('ipv4', d.zone.name, { src_mac: d.mac });
		if (block6) reject('ipv6', d.zone.name, { src_mac: d.mac });
	}

	/* Address reservation for selected devices; existing reservations stay untouched. */
	const dns4 = parsed.dns.filter((a) => data.IP4.test(a));
	for (const d of devInfo) {
		if (!d.createHost) continue;
		uci.add('dhcp', 'host');
		const hs = uci.sections('dhcp', 'host').slice(-1)[0]['.name'];
		put('dhcp', hs, 'mac', d.mac);
		put('dhcp', hs, 'ip', d.ip);
		/* dnsmasq rejects a host name like "iPad Air" */
		if (data.HOSTNAME.test(d.hostName)) put('dhcp', hs, 'name', d.hostName);
		/* OpenWrt ignores a host's dhcp_option unless it has a networkid. With the
		 * client and kill switch both off, the VPN's DNS server is out of reach. */
		if (dns4.length && block6) {
			put('dhcp', hs, 'networkid', id);
			put('dhcp', hs, 'dhcp_option', [ `6,${dns4.join(',')}` ]);
		}
		put('dhcp', hs, 'cortex_vpn', id);
	}

	return id;
}


return baseclass.extend({
	KEY, PORT, SUBNET_FIRST, range, subnetAt, RULE,
	parseConfig, v4Subnets, clientIfaces, peersOf: peersOf, hostFor, hostsOf,
	loadTables, removeClient, nextId, saveClient, allocTable, allocPrio,
	clientNetworks: () => set.lans().map((s) => ({ name: s['.name'], subnets: v4Subnets(s), zone: set.zoneOf(s['.name']) })),
	dnsNote: _('Selected devices receive the VPN DNS server from DHCP when EasyWRT creates their address reservation. Whole-network selection and existing reservations leave the router\'s DNS as it is, so dnsmasq still forwards DNS over WAN. Browser DNS-over-HTTPS and AdGuard are separate.'),

	/* required packages this router lacks */
	missing: () => set.quiet(callDependencies(false), {}).then((m) => L.toArray(m?.vpn?.missing)),

	/* a failed call gets the same plain sentence as a bad answer */
	keys() {
		const no = () => new Error(_('The router could not generate a WireGuard key pair.'));

		return callKeys().then((k) => {
			if (!KEY.test(k?.priv || '') || !KEY.test(k?.pub || ''))
				throw no();

			return k;
		}, () => { throw no(); });
	},

	psk() {
		const no = () => new Error(_('The router could not generate a preshared key.'));

		return callPsk().then((k) => {
			if (!KEY.test(k || ''))
				throw no();

			return k;
		}, () => { throw no(); });
	},

	pub: (priv) => set.quiet(callPub(priv), {}).then((k) => KEY.test(k?.pub || '') ? k.pub : ''),
	instances: () => set.quiet(callInst(), {}),
	/* netifd reads protocol handlers only when it starts, so a new install needs a restart */
	needsRestart: () => set.quiet(callProtos(), {}).then((p) => Object.keys(p || {}).length > 0 && !p.wireguard),

	/* WireGuard interfaces that listen on a port (tunnels only dial out) */
	servers: () => uci.sections('network', 'interface').filter((s) => s.proto == PROTO && s.listen_port && !s.cortex_vpn),
	peers: (iface) => uci.sections('network', peerType(iface)),
	v4: (s) => L.toArray(s?.addresses).filter((a) => a.indexOf(':') < 0)[0] || '',

	/* "192.168.7.0/24" for "192.168.7.1/24" */
	net(cidr) {
		const r = range(cidr);

		return r ? `${data.n2ip(r[0])}/${32 - Math.log2(r[1])}` : null;
	},

	/* error text when cidr overlaps a local network, VPN, static route or live interface/route */
	clash(cidr, skip, ifaces) {
		const r = range(cidr);

		if (!r)
			return null;

		const ifaceRanges = (s) => [
			...L.toArray(s.ipaddr).map((ip) => maskRange(ip, s.netmask || '255.255.255.0')),
			...L.toArray(s.addresses).map((ip) => maskRange(ip, 32))
		].filter(Boolean);
		const lan = set.lans().filter((s) => s.proto == 'static' && s['.name'] != skip &&
			ifaceRanges(s).some((x) => overlap(r, x)))[0];

		if (lan) return _('This subnet overlaps the network %s.').format(data.netLabel(lan['.name']));

		const vpn = uci.sections('network', 'interface').filter((s) => s.proto == PROTO && s['.name'] != skip &&
			ifaceRanges(s).some((x) => overlap(r, x)))[0];

		if (vpn) return _('This subnet overlaps the VPN %s.').format(vpn['.name']);

		const other = uci.sections('network', 'interface').filter((s) => s['.name'] != 'loopback' && s['.name'] != skip &&
			s.proto != PROTO && ifaceRanges(s).some((x) => overlap(r, x)))[0];

		if (other) return _('This subnet overlaps the network %s.').format(data.netLabel(other['.name']));

		const route = uci.sections('network', 'route').filter((rt) => rt.target && rt.target != '0.0.0.0' &&
			overlap(r, maskRange(rt.target, rt.netmask || '255.255.255.255')))[0];

		if (route) return _('This subnet overlaps a configured route (%s).').format(route.target);

		const live = (ifaces || []).filter((i) => i?.interface != 'loopback' && i?.interface != skip && (
			(i?.['ipv4-address'] || []).some((a) => overlap(r, maskRange(a?.address, a?.mask))) ||
			(i?.route || []).some((rt) => rt?.target && rt.target != '0.0.0.0' && overlap(r, maskRange(rt.target, rt.mask)))
		))[0];

		if (live) return _('This subnet overlaps the network %s.').format(data.netLabel(live.interface));

		return null;
	},

	/* validate a server gateway CIDR: valid prefix, host address (not network/broadcast) and no overlap */
	vAddr(v, skip, ifaces) {
		const bad = set.vCidr(v);

		if (bad)
			return bad;

		const r = range(v);
		const ip = data.ip2n(String(v).split('/')[0]);

		if (!r || ip == null || ip <= r[0] || ip >= r[0] + r[1] - 1)
			return _('Enter a host address inside the subnet, not the network or broadcast address.');

		return this.clash(v, skip, ifaces);
	},

	freeSubnet(ifaces) {
		for (let i = SUBNET_FIRST; i < 255; i++)
			if (!this.clash(subnetAt(i), null, ifaces))
				return subnetAt(i);

		for (let i = 2; i < SUBNET_FIRST; i++)
			if (!this.clash(subnetAt(i), null, ifaces))
				return subnetAt(i);

		for (let a = 16; a <= 31; a++)
			for (let b = 0; b < 255; b++)
				if (!this.clash(`172.${a}.${b}.1/24`, null, ifaces))
					return `172.${a}.${b}.1/24`;

		for (let a = 0; a < 255; a++)
			for (let b = 0; b < 255; b++)
				if (!this.clash(`10.${a}.${b}.1/24`, null, ifaces))
					return `10.${a}.${b}.1/24`;

		return '';
	},

	freeName: () => set.nextIfName('wg'),

	/* is the port taken by a server other than skip? */
	portUsed(port, skip) {
		return this.servers().some((s) => s['.name'] != skip && String(s.listen_port) == String(port));
	},

	/* the first port from PORT up that no server uses */
	freePort() {
		let p = PORT;

		while (p < 65535 && this.portUsed(p)) p++;

		return String(p);
	},

	/* a server's listen port: one port, not taken by another server */
	vPort(v, skip) {
		return set.vPort(v, true) || (String(v).indexOf('-') >= 0 ? _('Enter one port.') : null) ||
			(this.portUsed(v, skip) ? _('Another VPN server uses this port.') : null);
	},

	/* the server's WAN rule */
	rule: (n) => uci.sections('firewall', 'rule').filter((r) => r.name == RULE(n))[0],

	/* the zones a server can join: never the WAN's */
	zones: () => uci.sections('firewall', 'zone').filter((z) => z.name && !set.isWanZone(z)).map((z) => z.name),

	/* make zone (a name, or null for none) the only one iface is in */
	setZone(iface, zone) {
		uci.sections('firewall', 'zone').forEach((z) => {
			const nets = L.toArray(z.network), has = nets.indexOf(iface) >= 0;

			if (has && z.name != zone)
				set.put('firewall', z['.name'], 'network', nets.filter((n) => n != iface));
			else if (!has && z.name == zone)
				set.put('firewall', z['.name'], 'network', nets.concat(iface));
		});
	},

	/*
	 * Stage a server: v { name, enabled, port, addr, zone, dns, endpoint }. A
	 * new one (s unset) also gets a key pair from the router and the rule that
	 * opens its UDP port from the WAN; nothing is staged when that fails.
	 * v.addr is left out once clients have addresses in the subnet.
	 */
	async saveServer(s, v) {
		const sid = s ? s['.name'] : v.name;

		if (!s) {
			if (!set.wanZone()) throw new Error(_('Create a wan firewall zone before adding a VPN server.'));
			const k = await this.keys();

			uci.add('network', 'interface', sid);
			uci.set('network', sid, 'proto', PROTO);
			uci.set('network', sid, 'private_key', k.priv);

			if (!this.rule(sid)) {
				const r = uci.add('firewall', 'rule');

				[ [ 'name', RULE(sid) ], [ 'src', set.WAN_ZONE ], [ 'proto', 'udp' ], [ 'target', 'ACCEPT' ] ]
					.forEach(([ key, val ]) => uci.set('firewall', r, key, val));
			}
		}

		const rule = this.rule(sid);

		set.put('network', sid, 'listen_port', v.port);
		if (v.addr && v.addr != this.v4(s))
			set.put('network', sid, 'addresses', [ v.addr ].concat(L.toArray(s?.addresses).filter((a) => a.indexOf(':') >= 0)));
		set.put('network', sid, 'cortex_dns', v.dns);
		set.put('network', sid, 'cortex_endpoint', v.endpoint);
		set.put('network', sid, 'disabled', v.enabled ? null : '1');
		if (rule) {
			set.put('firewall', rule['.name'], 'dest_port', v.port);
			set.put('firewall', rule['.name'], 'enabled', v.enabled ? null : '0');
		}
		this.setZone(sid, v.zone);
	},

	/* stage the removal of a server, its clients, WAN rule and zone membership */
	removeServer(name) {
		this.peers(name).forEach((p) => uci.remove('network', p['.name']));
		uci.remove('network', name);
		uci.sections('firewall', 'rule').filter((r) => r.name == RULE(name))
			.forEach((r) => uci.remove('firewall', r['.name']));
		this.setZone(name, null);
	},

	/*
	 * Stage a new client of the server section srv: v { name, enabled, usePsk }.
	 * Nothing is staged when a key cannot be made. Returns { sid, priv, address,
	 * psk } for its configuration; the private key is not stored.
	 */
	async createPeer(srv, v) {
		const ip = this.nextIp(srv);

		if (!ip)
			throw new Error(_('The server\'s subnet has no free address.'));

		const k = await this.keys();
		const psk = v.usePsk ? await this.psk() : '';
		const sid = uci.add('network', peerType(srv['.name']));

		uci.set('network', sid, 'description', v.name);
		uci.set('network', sid, 'public_key', k.pub);
		uci.set('network', sid, 'allowed_ips', [ `${ip}/32` ]);
		if (psk) uci.set('network', sid, 'preshared_key', psk);
		if (!v.enabled) uci.set('network', sid, 'disabled', '1');

		return { sid, priv: k.priv, address: `${ip}/32`, psk };
	},

	/* a client's latest handshake (Unix time) as text */
	handshake: (t) => +(t || 0) ? _('%t ago').format(Math.max(0, Date.now() / 1000 - +t)) : _('Never'),

	/* the first address of the server's subnet nobody has, or null */
	nextIp(srv) {
		const r = range(this.v4(srv));

		if (!r)
			return null;

		const self = data.ip2n(this.v4(srv).split('/')[0]);
		const used = (self != null ? [ [ self, 1 ] ] : []).concat(
			...this.peers(srv['.name']).map((p) => L.toArray(p.allowed_ips)
				.map((a) => range(a))
				.filter((pr) => pr && pr[1] < 2 ** 32))
		);

		for (let n = r[0] + 1; n < r[0] + r[1] - 1; n++)
			if (!used.some((u) => overlap([ n, 1 ], u)))
				return data.n2ip(n);

		return null;
	},

	/* the client's wg-quick configuration */
	conf(o) {
		return [
			'[Interface]',
			`PrivateKey = ${o.priv}`,
			`Address = ${o.address}`,
			`DNS = ${o.dns}`,
			'',
			'[Peer]',
			`PublicKey = ${o.pub}`,
			o.psk ? `PresharedKey = ${o.psk}` : null,
			'AllowedIPs = 0.0.0.0/0, ::/0',
			`Endpoint = ${o.host.indexOf(':') >= 0 ? `[${o.host}]` : o.host}:${o.port}`,
			'PersistentKeepalive = 25',
			''
		].filter((l) => l != null).join('\n');
	},

	/* the configuration with its QR code, Download and Copy */
	confNode(text, file) {
		const ta = E('textarea', { 'class': 'u-mono', 'readonly': '', 'rows': 11, 'spellcheck': 'false',
			'aria-label': _('Client configuration'), 'style': 'width:100%;font-size:11px' }, [ text ]);
		const qr = E('div', { 'style': 'max-width:240px;margin:12px auto;background:#fff;padding:8px;border-radius:4px' });
		const msg = E('span', { 'class': 'u-muted', 'role': 'status' });

		L.require('uqr').then((uqr) => {
			const svg = E(uqr.renderSVG(text, { pixelSize: 4, whiteColor: 'white', blackColor: 'black' }));

			svg.setAttribute('style', 'width:100%;height:auto;display:block');
			svg.setAttribute('role', 'img');
			svg.setAttribute('aria-label', _('QR code of the configuration'));
			dom.content(qr, svg);
		}).catch(() => qr.remove());

		return E('div', {}, [
			qr,
			ta,
			E('div', { 'class': 'u-slinks' }, [
				E('button', { 'type': 'button', 'class': 'u-link', 'click': () => {
					const url = URL.createObjectURL(new Blob([ text ], { type: 'text/plain' }));
					const a = E('a', { 'href': url, 'download': file });

					document.body.appendChild(a);
					a.click();
					a.remove();
					setTimeout(() => URL.revokeObjectURL(url), 1000);
				} }, [ _('Download') ]),
				E('button', { 'type': 'button', 'class': 'u-link', 'click': () => {
					const done = () => dom.content(msg, _('Copied'));

					if (navigator.clipboard && window.isSecureContext)
						return navigator.clipboard.writeText(text).then(done);

					ta.select();
					if (document.execCommand('copy')) done();
				} }, [ _('Copy') ]),
				msg
			])
		]);
	}
});
