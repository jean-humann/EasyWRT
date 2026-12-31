// NODE_PATH=.work/tests/node_modules node --test tests/vpn-client.test.cjs
// WireGuard client import, generated UCI, kill switch and cleanup.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { JSDOM } = require('jsdom');

const resources = path.join(__dirname, '../overlay/www/luci-static/resources');
const tick = () => new Promise((resolve) => setImmediate(resolve));
const key = (c) => `${c.repeat(42)}A=`;
const PRIV = key('P'), PUB = key('Q'), PSK = key('K');
const CONFIG = `[Interface]
PrivateKey = ${PRIV}
Address = 10.7.0.2/32, fd00:7::2/128
DNS = 1.1.1.1, 2606:4700:4700::1111
MTU = 1420

[Peer]
PublicKey = ${PUB}
PresharedKey = ${PSK}
Endpoint = vpn.example.com:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
`;
const MAC = 'AA:BB:CC:DD:EE:01';

const format = function (...args) { return this.replace(/%[sdt]/g, () => args.shift()); };
String.prototype.format ||= format;

const base = () => ({
	network: [
		{ '.name': 'lan', '.type': 'interface', proto: 'static', device: 'br-lan', ipaddr: '192.168.7.1', netmask: '255.255.255.0' },
		{ '.name': 'wan', '.type': 'interface', proto: 'dhcp' }
	],
	dhcp: [
		{ '.name': 'host1', '.type': 'host', name: 'Laptop', mac: MAC, ip: '192.168.7.50' }
	],
	firewall: [
		{ '.name': 'zlan', '.type': 'zone', name: 'lan', network: [ 'lan' ] },
		{ '.name': 'zwan', '.type': 'zone', name: 'wan', network: [ 'wan' ] },
		{ '.name': 'fwd', '.type': 'forwarding', src: 'lan', dest: 'wan' },
		{ '.name': 'keep', '.type': 'rule', name: 'Keep me', src: 'lan', dest: 'wan', target: 'ACCEPT' }
	]
});

function world(confs, opts = {}) {
	const { window } = new JSDOM('<!doctype html><body></body>', { url: 'https://router.test/cgi-bin/luci/admin/settings/vpn' });
	const { document } = window;
	let nid = 0;
	window.String.prototype.format = format;
	window.matchMedia = () => ({ matches: true, addEventListener() {} });
	window.Element.prototype.scrollIntoView = () => {};

	const append = (el, kids) => [ kids ].flat(Infinity).forEach((k) => { if (k != null) el.append(k); });
	const E = (tag, attrs, kids) => {
		if (tag.startsWith('<')) return new window.DOMParser().parseFromString(tag, 'text/html').body.firstChild;
		const el = document.createElement(tag);
		for (const [ k, v ] of Object.entries(attrs || {})) {
			if (typeof v === 'function') el.addEventListener(k, v);
			else if (v != null) el.setAttribute(k, v);
		}
		append(el, kids);
		return el;
	};
	const dom = { content: (el, kids) => { el.replaceChildren(); append(el, kids); return el; } };
	const L = { env: { media: '/luci-static/easywrt', resource: '/luci-static/resources' }, resource: (x) => x, url: (...p) => `/cgi-bin/luci/${p.join('/')}`,
		toArray: (v) => v == null || v === '' ? [] : Array.isArray(v) ? v : String(v).split(/\s+/).filter(Boolean),
		require: () => Promise.reject(new Error('no')) };
	const find = (c, sid) => (confs[c] || []).find((s) => s['.name'] === sid);
	const uci = {
		load: () => Promise.resolve(), save: () => Promise.resolve(),
		sections: (c, ty) => (confs[c] || []).filter((s) => !ty || s['.type'] === ty),
		get: (c, sid, o) => o == null ? find(c, sid) : find(c, sid)?.[o],
		set: (c, sid, o, v) => { find(c, sid)[o] = v; },
		unset: (c, sid, o) => { delete find(c, sid)[o]; },
		add: (c, ty, name) => { const sid = name || `new${++nid}`; (confs[c] ||= []).push({ '.name': sid, '.type': ty }); return sid; },
		move: (c, sid, other, after) => { const l = confs[c], s = find(c, sid); l.splice(l.indexOf(s), 1); l.splice(l.indexOf(find(c, other)) + (after ? 1 : 0), 0, s); },
		remove: (c, sid) => { confs[c] = (confs[c] || []).filter((s) => s['.name'] !== sid); }
	};
	const answers = {
		getWgInstances: () => opts.live || {},
		get_proto_handlers: () => opts.protos || {},
		dependencies: () => ({ vpn: { installed: true, missing: [] } })
	};
	const rpc = { declare: ({ method }) => (...args) => Promise.resolve().then(() => answers[method]?.(...args) ?? {}) };
	const ui = { showModal: (title, kids) => { document.querySelector('#modal')?.remove(); document.body.append(E('div', { id: 'modal' }, [ E('h4', {}, title), kids ])); },
		hideModal: () => document.querySelector('#modal')?.remove(), addNotification: () => {}, changes: { init: async () => {}, apply: () => {} } };
	const cui = { drawer: (title, build) => { document.querySelector('#drawer')?.remove(); document.body.append(E('div', { id: 'drawer' }, build(() => document.querySelector('#drawer')?.remove()))); } };
	const baseclass = { extend: (o) => { const C = function (...a) { this.__init__?.(...a); }; C.prototype = o; return Object.assign(C, o); } };
	const env = { fs: { read: async () => opts.tables || '' }, L, E, _: (s) => s, dom, uci, rpc, ui, cui, baseclass, view: { extend: (o) => o }, poll: {}, window, document,
		navigator: window.navigator, location: window.location, HTMLElement: window.HTMLElement, Event: window.Event, TextEncoder,
		console: { warn: () => {} } };
	const load = (file) => Function(...Object.keys(env), fs.readFileSync(path.join(resources, file), 'utf8'))(...Object.values(env));

	env.data = load('cortex/data.js');
	env.data.useStyles = env.data.loadCss = async () => {};
	env.data.ifaces = async () => [ { interface: 'wan', up: true, 'ipv4-address': [ { address: '203.0.113.9', mask: 24 } ] } ];
	if (opts.known) env.data.knownClients = async () => opts.known;
	env.set = load('cortex/set.js');
	env.wan = {};
	const wg = env.wg = load('cortex/wg.js');
	const view = load('view/cortex/set/vpn.js');

	return { confs, wg, uci, document, window, load,
		async open() { document.body.append(view.render(await view.load())); },
		text: () => document.body.textContent,
		button: (label, n = 0) => [ ...document.querySelectorAll('button') ].filter((b) => b.textContent === label)[n],
		field(label) { return [ ...document.querySelectorAll('#drawer input, #drawer select, #drawer textarea') ].find((i) => i.getAttribute('aria-label') === label); },
		checkbox(text) { return [ ...document.querySelectorAll('#drawer label') ].find((l) => l.textContent === text)?.querySelector('input'); },
		type(label, v) { const i = this.field(label); i.value = v; i.dispatchEvent(new window.Event(i.tagName === 'SELECT' ? 'change' : 'input')); },
		async click(label, n) { this.button(label, n).click(); for (let i = 0; i < 15; i++) await tick(); },
		sec: (c, name) => (confs[c] || []).find((s) => s['.name'] === name),
		owned: (id) => [ 'network', 'firewall', 'dhcp' ].flatMap((c) => (confs[c] || []).filter((s) => s.cortex_vpn === id))
	};
}

test('parser accepts a valid config and keeps keys only in the parsed object', () => {
	const w = world(base());
	const p = w.wg.parseConfig(CONFIG);
	const v6 = w.wg.parseConfig(CONFIG.replace('Endpoint = vpn.example.com:51820', 'Endpoint = [2001:db8::1]:51820'));
	assert.equal(v6.peer.endpointHost, '2001:db8::1');
	assert.equal(p.privateKey, PRIV);
	assert.equal(p.peer.publicKey, PUB);
	assert.equal(p.peer.presharedKey, PSK);
	assert.equal(p.peer.endpointHost, 'vpn.example.com');
	assert.equal(p.peer.endpointPort, '51820');
	assert.deepEqual(p.addresses, [ '10.7.0.2/32', 'fd00:7::2/128' ]);
	assert.deepEqual(p.dns, [ '1.1.1.1', '2606:4700:4700::1111' ]);
	assert.equal(p.mtu, '1420');
	assert.ok(p.peer.allowedIps.includes('0.0.0.0/0'));
});

test('parser rejects bad, multi-peer, IPv6-only, hook and unsupported configs with plain reasons', () => {
	const w = world(base());
	const bad = (text, re) => assert.throws(() => w.wg.parseConfig(text), (e) => {
		assert.match(e.message, re);
		assert.ok(!e.message.includes(PRIV) && !e.message.includes(PSK), 'error does not echo keys');
		return true;
	});
	bad(CONFIG + `\n[Peer]\nPublicKey = ${PUB}\nEndpoint = a.example:1\nAllowedIPs = 0.0.0.0/0\n`, /Only one peer/);
	bad(CONFIG.replace(`PrivateKey = ${PRIV}`, 'PrivateKey = nope'), /private key is not valid/);
	bad(CONFIG.replace('Address = 10.7.0.2/32, fd00:7::2/128', 'Address = fd00:7::2/128'), /IPv4 address/);
	bad(CONFIG.replace('AllowedIPs = 0.0.0.0/0, ::/0', 'AllowedIPs = 10.0.0.0/8'), /0\.0\.0\.0\/0/);
	bad(CONFIG.replace('[Peer]', 'PostUp = touch /tmp/x\n[Peer]'), /never runs/);
	bad(CONFIG.replace('Endpoint = vpn.example.com:51820', 'Endpoint = vpn.example.com'), /endpoint/);
	bad(CONFIG.replace('Endpoint = vpn.example.com:51820', 'Endpoint = [not-ip]:51820'), /valid IPv6/);
	bad(CONFIG.replace(`PresharedKey = ${PSK}`, 'PresharedKey = bad'), /preshared key/);
	bad(CONFIG.replace('MTU = 1420', 'MTU = 9999'), /MTU/);
	bad(CONFIG.replace('PersistentKeepalive = 25', 'SaveConfig = true'), /Unsupported option/);
});

test('saving a client generates the tunnel, table route, rules, zone, forwarding and blocks', () => {
	const w = world(base());
	const id = w.wg.saveClient({ name: 'Provider', text: CONFIG, networks: [ 'lan' ], devices: [], enabled: true, killswitch: true });
	assert.equal(id, 'ewvpn_1');
	const s = w.sec('network', id);
	assert.equal(s.proto, 'wireguard');
	assert.equal(s.private_key, PRIV);
	assert.equal(s.defaultroute, '0');
	assert.equal(s.peerdns, '0');
	assert.deepEqual(s.addresses, [ '10.7.0.2/32', 'fd00:7::2/128' ]);
	assert.equal(s.cortex_vpn, id);
	const peer = w.confs.network.find((x) => x['.type'] === 'wireguard_ewvpn_1');
	assert.equal(peer.public_key, PUB);
	assert.equal(peer.preshared_key, PSK);
	assert.equal(peer.endpoint_host, 'vpn.example.com');
	assert.equal(peer.endpoint_port, '51820');
	assert.equal(peer.route_allowed_ips, '0');
	assert.ok(peer.allowed_ips.includes('0.0.0.0/0'));
	const table = s.cortex_table, prio = +s.cortex_prio;
	const route = w.confs.network.find((x) => x['.type'] === 'route' && x.cortex_vpn === id);
	assert.equal(route.interface, id);
	assert.equal(route.table, table);
	assert.equal(route.target, '0.0.0.0');
	assert.equal(route.netmask, '0.0.0.0');
	assert.ok(table !== 'main' && table !== '254');
	const rules = w.confs.network.filter((x) => x['.type'] === 'rule' && x.cortex_vpn === id);
	const lookup = rules.find((r) => r.lookup === table);
	const block = rules.find((r) => r.action === 'unreachable');
	/* by incoming interface: a subnet match would also catch the router's replies */
	assert.ok(rules.every((r) => r.in === 'lan' && r.src == null));
	const local = rules.find((r) => r.lookup === 'main');
	assert.equal(local.suppress_prefixlength, '0');
	assert.deepEqual([ local, lookup, block ].map((r) => +r.priority), [ prio, prio + 1, prio + 2 ]);
	const zone = w.confs.firewall.find((x) => x['.type'] === 'zone' && x.cortex_vpn === id);
	assert.equal(zone.name, 'vpn_1');
	assert.equal(zone.masq, '1');
	assert.deepEqual(zone.network, [ id ]);
	const fwd = w.confs.firewall.find((x) => x['.type'] === 'forwarding' && x.cortex_vpn === id);
	assert.equal(fwd.src, 'lan');
	assert.equal(fwd.dest, 'vpn_1');
	const fw = w.confs.firewall.filter((x) => x['.type'] === 'rule' && x.cortex_vpn === id);
	assert.ok(fw.some((r) => r.family === 'ipv4' && r.src_ip === '192.168.7.0/24' && r.dest === 'wan' && r.target === 'REJECT'));
	assert.ok(fw.some((r) => r.family === 'ipv6' && r.src === 'lan' && r.dest === 'wan' && r.target === 'REJECT'));
	/* fw4 filters router output when src is missing, and TCP/UDP only without proto */
	assert.ok(fw.every((r) => r.src === 'lan' && r.proto === 'all'));
	const order = w.confs.firewall.filter((x) => x['.type'] === 'rule');
	assert.equal(order[order.length - 1]['.name'], 'keep');
	assert.ok(!w.confs.network.some((x) => x['.type'] === 'route' && x.table === 'main'));
});

test('device selection reserves an address with VPN DNS and blocks IPv4 and IPv6 by MAC', () => {
	const confs = base();
	confs.dhcp = [];
	const w = world(confs);
	const id = w.wg.saveClient({ name: 'Provider', text: CONFIG, networks: [], enabled: true, killswitch: true,
		devices: [ { mac: MAC, ip: '192.168.7.60', name: 'Phone' } ] });
	const host = w.confs.dhcp.find((h) => h.cortex_vpn === id);
	assert.equal(host.mac, MAC);
	assert.equal(host.ip, '192.168.7.60');
	assert.deepEqual(host.dhcp_option, [ '6,1.1.1.1' ]);
	/* without it OpenWrt never sends the option */
	assert.equal(host.networkid, id);
	const rules = w.confs.network.filter((x) => x['.type'] === 'rule' && x.cortex_vpn === id);
	assert.ok(rules.some((r) => r.src === '192.168.7.60/32' && r.lookup === w.sec('network', id).cortex_table));
	assert.ok(rules.some((r) => r.src === '192.168.7.60/32' && r.action === 'unreachable'));
	const fw = w.confs.firewall.filter((x) => x['.type'] === 'rule' && x.cortex_vpn === id);
	assert.ok(fw.some((r) => r.family === 'ipv4' && r.src_mac === MAC && r.dest === 'wan' && r.target === 'REJECT'));
	assert.ok(fw.some((r) => r.family === 'ipv6' && r.src_mac === MAC && r.dest === 'wan' && r.target === 'REJECT'));
	assert.ok(fw.every((r) => r.src === 'lan' && r.proto === 'all'));
	assert.ok(rules.some((r) => r.src === '192.168.7.60/32' && r.lookup === 'main' && r.suppress_prefixlength === '0'));
});

test('kill switch stays when the tunnel is disabled or its interface is missing', () => {
	const w = world(base());
	const id = w.wg.saveClient({ name: 'Provider', text: CONFIG, networks: [ 'lan' ], enabled: true, killswitch: true });
	const iface = w.sec('network', id);
	const table = iface.cortex_table, prio = +iface.cortex_prio;
	/* disabled */
	w.wg.saveClient({ id, name: 'Provider', networks: [ 'lan' ], enabled: false, killswitch: true });
	assert.equal(w.sec('network', id).disabled, '1');
	assert.ok(w.confs.network.some((r) => r['.type'] === 'rule6' && r.action === 'unreachable' && r.in === 'lan'));
	assert.ok(w.confs.firewall.some((r) => r['.type'] === 'rule' && r.cortex_vpn === id && r.dest === 'wan' && r.family === 'ipv6'));
	assert.ok(w.confs.network.some((r) => r['.type'] === 'rule' && r.action === 'unreachable' && r.in === 'lan'));
	assert.ok(w.confs.firewall.some((r) => r['.type'] === 'rule' && r.cortex_vpn === id && r.dest === 'wan' && r.family === 'ipv4'));
	/* interface and its route vanish, as when the tunnel fails to come up */
	w.confs.network = w.confs.network.filter((s) => s['.name'] !== id && s['.type'] !== 'wireguard_' + id &&
		!(s['.type'] === 'route' && s.cortex_vpn === id));
	assert.ok(!w.confs.network.some((r) => r['.type'] === 'route' && r.cortex_vpn === id));
	const rules = w.confs.network.filter((r) => r['.type'] === 'rule' && r.cortex_vpn === id);
	assert.ok(rules.some((r) => r.action === 'unreachable' && r.in === 'lan' && r.priority === String(prio + 2)));
	assert.ok(w.confs.firewall.some((r) => r['.type'] === 'rule' && r.cortex_vpn === id && r.family === 'ipv4' && r.dest === 'wan' && r.target === 'REJECT'));
	assert.ok(!w.confs.network.some((r) => r['.type'] === 'route' && r.table === table));
});

test('IPv6 is blocked for a network in a mixed zone by an incoming-interface rule', () => {
	const confs = base();
	confs.firewall[0].network = [ 'lan', 'iot' ];
	confs.network.push({ '.name': 'iot', '.type': 'interface', proto: 'static', device: 'br-iot', ipaddr: '192.168.8.1', netmask: '255.255.255.0' });
	const w = world(confs);
	const id = w.wg.saveClient({ name: 'Provider', text: CONFIG, networks: [ 'lan' ], enabled: true, killswitch: true });
	const r6 = w.confs.network.filter((x) => x['.type'] === 'rule6' && x.cortex_vpn === id);
	/* netifd wants the network name, not the device */
	assert.ok(r6.length === 2 && r6.every((r) => r.in === 'lan'));
	assert.equal(r6[0].suppress_prefixlength, '0');
	assert.equal(r6[1].action, 'unreachable');
	/* routes to the WAN other than the default need the firewall; only this network's device matches */
	const fw6 = w.confs.firewall.filter((x) => x['.type'] === 'rule' && x.cortex_vpn === id && x.family === 'ipv6');
	assert.deepEqual(fw6.map((r) => [ r.src, r.dest, r.device, r.direction, r.target ]), [ [ 'lan', 'wan', 'br-lan', 'in', 'REJECT' ] ]);
});

test('IPv6 is left alone when both the client and its kill switch are off', () => {
	const w = world(base());
	const id = w.wg.saveClient({ name: 'Provider', text: CONFIG, networks: [ 'lan' ], enabled: false, killswitch: false });
	assert.ok(!w.confs.network.some((x) => x['.type'] === 'rule6' && x.cortex_vpn === id));
	assert.ok(!w.confs.firewall.some((x) => x['.type'] === 'rule' && x.cortex_vpn === id));
});

test('VPN DNS is not handed out when both the client and its kill switch are off', () => {
	const confs = base();
	confs.dhcp = [];
	const w = world(confs);
	w.wg.saveClient({ name: 'Provider', text: CONFIG, networks: [], enabled: false, killswitch: false,
		devices: [ { mac: MAC, ip: '192.168.7.60', name: 'Phone' } ] });
	assert.equal(w.confs.dhcp[0].ip, '192.168.7.60');
	assert.equal(w.confs.dhcp[0].dhcp_option, undefined);
	assert.equal(w.confs.dhcp[0].networkid, undefined);
});

test('the page asks for a restart until netifd knows WireGuard', async () => {
	const before = world(base(), { protos: { static: {}, dhcp: {} } });
	await before.open();
	assert.match(before.text(), /stay down until you restart the router/);
	const after = world(base(), { protos: { static: {}, wireguard: {} } });
	await after.open();
	assert.doesNotMatch(after.text(), /restart the router/);
});

test('removing a client deletes only owned sections and keeps unowned config', () => {
	const confs = base();
	confs.network.push({ '.name': 'wg0', '.type': 'interface', proto: 'wireguard', listen_port: '51820' });
	confs.network.push({ '.name': 'pbr', '.type': 'rule', src: '192.168.7.0/24', lookup: '100', priority: '31000' });
	confs.dhcp.push({ '.name': 'other', '.type': 'host', name: 'TV', mac: 'AA:BB:CC:DD:EE:99', ip: '192.168.7.90' });
	const w = world(confs);
	const id = w.wg.saveClient({ name: 'Provider', text: CONFIG, networks: [ 'lan' ], enabled: true, killswitch: true });
	assert.ok(w.owned(id).length > 0);
	w.wg.removeClient(id);
	assert.equal(w.owned(id).length, 0);
	assert.ok(w.sec('network', 'lan'));
	assert.ok(w.sec('network', 'wg0'));
	assert.ok(w.sec('network', 'pbr'));
	assert.ok(w.sec('dhcp', 'host1'));
	assert.ok(w.sec('dhcp', 'other'));
	assert.ok(w.sec('firewall', 'keep'));
	assert.ok(w.sec('firewall', 'fwd'));
	assert.ok(w.sec('firewall', 'zlan'));
});

test('existing unowned DHCP reservation is reused and not removed', () => {
	const w = world(base());
	const id = w.wg.saveClient({ name: 'Provider', text: CONFIG, networks: [], enabled: true, killswitch: true,
		devices: [ { mac: MAC, ip: '', name: 'Laptop' } ] });
	assert.equal(w.confs.dhcp.filter((h) => h.mac === MAC).length, 1);
	assert.equal(w.sec('dhcp', 'host1').cortex_vpn, undefined);
	w.wg.removeClient(id);
	assert.ok(w.sec('dhcp', 'host1'));
});

test('priority and table allocation avoids existing rules, policy routes and failover ranges', () => {
	const confs = base();
	confs.network.push({ '.name': 'pbr', '.type': 'rule', src: '192.168.7.0/24', lookup: '100', priority: '31000' });
	confs.network.push({ '.name': 'pbr2', '.type': 'rule', src: '192.168.7.0/24', lookup: '101', priority: '31001' });
	confs.network.push({ '.name': 'fw', '.type': 'rule', src: '0.0.0.0/0', lookup: '201', priority: '32650' });
	confs.network.push({ '.name': 't300', '.type': 'route', target: '0.0.0.0', netmask: '0.0.0.0', table: '300' });
	const w = world(confs);
	const id = w.wg.saveClient({ name: 'Provider', text: CONFIG, networks: [ 'lan' ], enabled: true, killswitch: true });
	const s = w.sec('network', id);
	const prio = +s.cortex_prio, table = +s.cortex_table;
	assert.ok(![ 31000, 31001, 32650, 32600, 32766 ].includes(prio));
	assert.ok(prio !== 31001 + 1);
	assert.ok(table !== 300 && table !== 201 && ![ 201, 202, 203, 204, 205, 206, 207, 208 ].includes(table));
	const mine = w.confs.network.filter((x) => x['.type'] === 'rule' && x.cortex_vpn === id).map((r) => +r.priority);
	assert.ok(!mine.includes(31000) && !mine.includes(31001) && !mine.includes(32650));
});

test('page lists clients, imports in a drawer, hides keys on edit and warns on removal', async () => {
	const w = world(base(), { live: { ewvpn_1: { peers: [ { public_key: PUB, latest_handshake: 0 } ] } } });
	w.wg.saveClient({ name: 'Provider', text: CONFIG, networks: [ 'lan' ], enabled: true, killswitch: true });
	await w.open();
	assert.match(w.text(), /Provider/);
	assert.match(w.text(), /vpn\.example\.com:51820/);
	assert.match(w.text(), /No handshake yet/);
	await w.click('Import VPN');
	assert.ok(w.field('WireGuard configuration'), 'paste field exists');
	assert.equal(w.checkbox('Kill switch').checked, true, 'kill switch is on by default');
	assert.match(w.text(), /DNS-over-HTTPS and AdGuard are separate/);
	/* edit existing: no private key or config field is shown */
	[ ...w.document.querySelectorAll('tr') ].find((tr) => tr.textContent.includes('Provider')).click();
	for (let i = 0; i < 15; i++) await tick();
	assert.ok(!w.field('WireGuard configuration'));
	assert.ok(!w.text().includes(PRIV) && !w.text().includes(PSK) && !w.text().includes(PUB));
	assert.match(w.text(), /Private and preshared keys are not shown/);
	/* removal text says clients return to WAN */
	const remove = [ ...w.document.querySelectorAll('button') ].find((b) => b.textContent === 'Remove VPN Client');
	remove.click();
	await tick();
	assert.match(w.document.body.textContent, /will use the WAN again/);
});

test('editing a client keeps its owned reservation and replaces only its owned sections', () => {
	const confs = base();
	confs.dhcp = [];
	const w = world(confs);
	const id = w.wg.saveClient({ name: 'Provider', text: CONFIG, networks: [], enabled: true, killswitch: true,
		devices: [ { mac: MAC, ip: '192.168.7.60', name: 'Phone' } ] });
	const hostSid = w.confs.dhcp.find((h) => h.cortex_vpn === id)['.name'];
	const id2 = w.wg.saveClient({ id, name: 'Provider 2', networks: [ 'lan' ], devices: [], enabled: true, killswitch: true });
	assert.equal(id2, id);
	assert.ok(!w.confs.dhcp.some((h) => h.mac === MAC), 'old owned reservation removed with the old device selection');
	assert.equal(w.sec('network', id).cortex_name, 'Provider 2');
	assert.ok(w.confs.network.some((r) => r['.type'] === 'rule' && r.in === 'lan' && r.cortex_vpn === id));
	assert.ok(!w.confs.network.some((r) => r['.type'] === 'rule' && r.src === '192.168.7.60/32'));
	assert.ok(w.sec('dhcp', hostSid) === undefined);
});

const save = (w, o) => w.wg.saveClient({ name: 'Provider', text: CONFIG, networks: [], devices: [], enabled: true, killswitch: true, ...o });
const MAC2 = 'AA:BB:CC:DD:EE:02';

test('parser drops comments after a value', () => {
	const p = world(base()).wg.parseConfig(CONFIG.replace(`PublicKey = ${PUB}`, `PublicKey = ${PUB} # US server`));
	assert.equal(p.peer.publicKey, PUB);
});

test('a tunnel address inside a local network or VPN server network is refused', () => {
	const confs = base();
	confs.network.push({ '.name': 'wg0', '.type': 'interface', proto: 'wireguard', listen_port: '51820', addresses: [ '192.168.9.1/24' ] });
	for (const a of [ '192.168.7.5/24', '192.168.7.5/32', '192.168.9.5/32' ]) {
		const w = world(confs);
		assert.throws(() => save(w, { networks: [ 'lan' ], text: CONFIG.replace('10.7.0.2/32', a) }), /overlaps a network/);
		assert.equal(w.owned('ewvpn_1').length, 0);
	}
	/* providers give every customer the same address, so two clients may share one */
	const w = world(base());
	w.confs.network.push({ '.name': 'iot', '.type': 'interface', proto: 'static', ipaddr: '192.168.8.1', netmask: '255.255.255.0' });
	w.confs.firewall[0].network.push('iot');
	save(w, { networks: [ 'lan' ] });
	assert.equal(save(w, { networks: [ 'iot' ] }), 'ewvpn_2');
});

test('a device and its network cannot be in two VPN clients', () => {
	const a = world(base());
	save(a, { networks: [ 'lan' ] });
	assert.throws(() => save(a, { devices: [ { mac: MAC } ] }), /network of .* already selected/);
	const b = world(base());
	save(b, { devices: [ { mac: MAC } ] });
	assert.throws(() => save(b, { networks: [ 'lan' ] }), /already selected in another VPN client/);
});

test('two devices with one address are refused and nothing is staged', () => {
	const w = world({ ...base(), dhcp: [] });
	assert.throws(() => save(w, { devices: [ { mac: MAC, ip: '192.168.7.60' }, { mac: MAC2, ip: '192.168.7.60' } ] }), /same address/);
	assert.equal(w.owned('ewvpn_1').length, 0);
});

test('a client with ListenPort is not listed as a VPN server', () => {
	const w = world(base());
	const id = save(w, { networks: [ 'lan' ], text: CONFIG.replace('MTU = 1420', 'ListenPort = 51821') });
	assert.equal(w.sec('network', id).listen_port, '51821');
	assert.deepEqual(w.wg.servers(), []);
});

test('only a valid host name goes into the reservation', () => {
	const w = world({ ...base(), dhcp: [] });
	save(w, { devices: [ { mac: MAC, ip: '192.168.7.60', name: 'iPad Air' }, { mac: MAC2, ip: '192.168.7.61', name: 'Phone' } ] });
	assert.deepEqual(w.confs.dhcp.map((h) => [ h.ip, h.name ]), [ [ '192.168.7.60', undefined ], [ '192.168.7.61', 'Phone' ] ]);
});

test('a zone name that leftover rules mention is not reused, and an edit keeps its own', () => {
	const w = world(base());
	const id = save(w, { networks: [ 'lan' ] });
	const zone = () => w.confs.firewall.find((x) => x['.type'] === 'zone' && x.cortex_vpn)?.name;
	w.confs.firewall.push({ '.name': 'mine', '.type': 'forwarding', src: 'vpn_1', dest: 'lan' });
	w.wg.saveClient({ id, name: 'Renamed', networks: [ 'lan' ], enabled: true, killswitch: true });
	assert.equal(zone(), 'vpn_1');
	w.wg.removeClient(id);
	save(w, { networks: [ 'lan' ] });
	assert.equal(zone(), 'vpn_1_2');
});

test('IPv6 endpoints are shown in brackets, and a handshake means Up', async () => {
	const w = world(base(), { live: { ewvpn_1: { peers: [ { public_key: PUB, latest_handshake: 1700000000 } ] } } });
	save(w, { networks: [ 'lan' ], text: CONFIG.replace('vpn.example.com:51820', '[2001:db8::1]:51820') });
	await w.open();
	assert.match(w.text(), /\[2001:db8::1\]:51820/);
	assert.match(w.text(), /Up/);
	assert.doesNotMatch(w.text(), /No handshake yet/);
});

test('moving the LAN moves the VPN rules with the reservations', () => {
	const w = world({ ...base(), dhcp: [] });
	const id = save(w, { devices: [ { mac: MAC, ip: '192.168.7.60', name: 'Phone' } ] });
	w.load('cortex/wifiwan.js').stageMove('lan', { offset: 256, address: '192.168.8.1', cidr: '192.168.8.0/24', netmask: '255.255.255.0' });
	assert.equal(w.confs.dhcp[0].ip, '192.168.8.60');
	const src = w.confs.network.filter((r) => r['.type'] === 'rule' && r.cortex_vpn === id).map((r) => r.src);
	assert.ok(src.length >= 3 && src.every((s) => s === '192.168.8.60/32'));
});

test('named routing tables count as used', async () => {
	const w = world(base(), { tables: '# reserved\n254\tmain\n300 custom\n #302 off\n301\tother # note\n' });
	await w.wg.loadTables();
	assert.equal(w.wg.allocTable('ewvpn_1'), 302);
});

test('a full priority range ends with a message, and gaps are found', () => {
	const w = world(base());
	const rule = (p) => w.confs.network.push({ '.name': `r${p}`, '.type': 'rule', priority: String(p) });
	for (let p = 31000; p < 32600; p += 10) rule(p);
	assert.equal(w.wg.allocPrio('ewvpn_1'), 31001);
	for (let p = 31001; p < 32600; p += 2) rule(p);
	assert.throws(() => save(w, { networks: [ 'lan' ] }), /no free routing rule priority/);
	assert.equal(w.owned('ewvpn_1').length, 0);
});

test('rules left without their tunnel are kept when another client is imported', () => {
	const w = world(base());
	const id = save(w, { devices: [ { mac: MAC } ] });
	w.confs.network = w.confs.network.filter((s) => s['.name'] !== id);
	const left = w.owned(id).length;
	assert.equal(save(w, { devices: [ { mac: MAC2, ip: '192.168.7.61' } ] }), 'ewvpn_2');
	assert.equal(w.owned(id).length, left);
});

test('a new client takes over leftover rules of a deleted client for the same device', () => {
	const w = world({ ...base(), dhcp: [] });
	const dev = { mac: MAC, ip: '192.168.7.60', name: 'Phone' }, dev2 = { mac: MAC2, ip: '192.168.7.61' };
	const id = save(w, { devices: [ dev, dev2 ] });
	w.confs.network = w.confs.network.filter((s) => s['.name'] !== id);
	assert.equal(save(w, { devices: [ dev ] }), 'ewvpn_2');
	const old = w.owned(id);
	assert.ok(!old.some((s) => s.src === '192.168.7.60/32' || s.src_mac === MAC || s.mac === MAC));
	assert.ok(old.some((s) => s.src === '192.168.7.61/32') && old.some((s) => s.src_mac === MAC2) && old.some((s) => s.mac === MAC2));
	assert.equal(w.confs.dhcp.filter((h) => h.mac === MAC).length, 1);
	assert.equal(w.confs.dhcp.find((h) => h.mac === MAC).networkid, 'ewvpn_2');
});

test('one reserved address cannot be in two VPN clients', () => {
	const confs = base();
	confs.dhcp[0].mac = [ MAC, MAC2 ];
	const w = world(confs);
	save(w, { devices: [ { mac: MAC } ] });
	assert.throws(() => save(w, { devices: [ { mac: MAC2 } ] }), /already used by a device in another VPN client/);
});

test('a reservation without a name shows the known device name', async () => {
	const confs = base();
	delete confs.dhcp[0].name;
	const w = world(confs, { known: [ { mac: MAC, display: 'Living room TV', ipaddrs: [ '192.168.7.50' ] } ] });
	await w.open();
	await w.click('Import VPN');
	assert.match(w.document.querySelector('#drawer').textContent, /Living room TV — 192\.168\.7\.50/);
});

test('taking over a leftover reservation keeps the other devices it lists', () => {
	const confs = base();
	confs.dhcp = [ { '.name': 'old', '.type': 'host', mac: [ MAC, MAC2 ], ip: '192.168.7.60', cortex_vpn: 'ewvpn_1' } ];
	const w = world(confs);
	assert.equal(save(w, { devices: [ { mac: MAC } ] }), 'ewvpn_2');
	assert.deepEqual(w.confs.dhcp.map((h) => [ h['.name'], h.mac, h.ip ]), [ [ 'old', [ MAC, MAC2 ], '192.168.7.60' ] ]);
	assert.ok(w.confs.network.some((r) => r.cortex_vpn === 'ewvpn_2' && r.src === '192.168.7.60/32'));
});

test('editing a client does not name an unnamed reservation', () => {
	const w = world({ ...base(), dhcp: [] });
	const dev = { mac: MAC, ip: '192.168.7.60', name: 'Phone' };
	const id = save(w, { devices: [ dev ] });
	assert.equal(w.confs.dhcp[0].name, 'Phone');
	w.confs.dhcp[0].name = null;
	w.wg.saveClient({ id, name: 'Provider', networks: [], devices: [ dev ], enabled: true, killswitch: true });
	assert.equal(w.confs.dhcp.length, 1);
	assert.equal(w.confs.dhcp[0].name, undefined);
});

test('taking over a network removes the leftover IPv6 block of that network only', () => {
	for (const shared of [ true, false ]) {
		const confs = base();
		confs.network.push({ '.name': 'iot', '.type': 'interface', proto: 'static', device: 'br-iot', ipaddr: '192.168.8.1', netmask: '255.255.255.0' });
		if (shared) confs.firewall[0].network = [ 'lan', 'iot' ];
		else confs.firewall.push({ '.name': 'ziot', '.type': 'zone', name: 'iot', network: [ 'iot' ] });
		const w = world(confs);
		save(w, { networks: [ 'lan' ] });
		save(w, { networks: [ 'iot' ] });
		w.confs.network = w.confs.network.filter((s) => s['.name'] !== 'ewvpn_1' && s['.name'] !== 'ewvpn_2');
		const id = save(w, { networks: [ 'lan' ] });
		w.wg.saveClient({ id, name: 'Provider', networks: [ 'lan' ], enabled: false, killswitch: false });
		const v6 = w.confs.firewall.filter((r) => r['.type'] === 'rule' && r.family === 'ipv6');
		assert.deepEqual(v6.map((r) => [ r.cortex_vpn, r.src, r.device ]), [ [ 'ewvpn_2', shared ? 'lan' : 'iot', shared ? 'br-iot' : undefined ] ]);
	}
});
