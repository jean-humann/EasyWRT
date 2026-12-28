// NODE_PATH=.work/tests/node_modules node --test tests/vpn.test.cjs
// Settings > VPN with the real data.js, set.js, wg.js and view on an in-memory UCI.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { JSDOM } = require('jsdom');

const resources = path.join(__dirname, '../overlay/www/luci-static/resources');
const tick = () => new Promise((resolve) => setImmediate(resolve));
const key = (c) => `${c.repeat(42)}A=`;
const ROUTER = key('R'), ROUTER_PUB = key('S'), PEER = key('P'), PEER_PUB = key('Q'), PSK = key('K');

const format = function (...args) { return this.replace(/%[sdt]/g, () => args.shift()); };
String.prototype.format ||= format;

const base = () => ({
	network: [
		{ '.name': 'lan', '.type': 'interface', proto: 'static', ipaddr: '192.168.7.1', netmask: '255.255.255.0' },
		{ '.name': 'wan', '.type': 'interface', proto: 'dhcp' }
	],
	firewall: [
		{ '.name': 'zlan', '.type': 'zone', name: 'lan', network: [ 'lan' ] },
		{ '.name': 'zguest', '.type': 'zone', name: 'guest', network: 'guest' },
		{ '.name': 'zwan', '.type': 'zone', name: 'wan', network: [ 'wan' ] }
	]
});
const withServer = (o) => {
	const c = base();

	c.network.push(Object.assign({ '.name': 'wg0', '.type': 'interface', proto: 'wireguard', private_key: ROUTER,
		listen_port: '51820', addresses: [ '192.168.8.1/24' ] }, o));
	c.firewall[0].network = [ 'lan', 'wg0' ];
	c.firewall.push({ '.name': 'r0', '.type': 'rule', name: 'Allow-WireGuard-wg0', src: 'wan', proto: 'udp', dest_port: '51820', target: 'ACCEPT' });
	return c;
};

function world(confs, opts = {}) {
	const { window } = new JSDOM('<!doctype html><body></body>', { url: 'https://router.test/cgi-bin/luci/admin/settings/vpn' });
	const { document } = window;
	const log = [], calls = [];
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
		require: (n) => n === 'uqr' && opts.uqr !== false ? Promise.resolve({ renderSVG: (t) => { calls.push([ 'qr', t ]); return '<svg></svg>'; } }) : Promise.reject(new Error(n)) };
	const find = (c, sid) => (confs[c] || []).find((s) => s['.name'] === sid);
	const uci = {
		load: () => Promise.resolve(),
		save: () => { log.push('save'); return opts.saveFails?.() ? Promise.reject(new Error('save failed')) : Promise.resolve(); },
		sections: (c, ty) => (confs[c] || []).filter((s) => !ty || s['.type'] === ty),
		get: (c, sid, o) => o == null ? find(c, sid) : find(c, sid)?.[o],
		set: (c, sid, o, v) => { find(c, sid)[o] = v; },
		unset: (c, sid, o) => { delete find(c, sid)[o]; },
		add: (c, ty, name) => { const sid = name || `new${++nid}`; confs[c].push({ '.name': sid, '.type': ty }); return sid; },
		remove: (c, sid) => { confs[c] = confs[c].filter((s) => s['.name'] !== sid); }
	};
	const answers = {
		generateKeyPair: () => confs.network.some((s) => s['.name'] === 'wg0') ? { priv: PEER, pub: PEER_PUB } : { priv: ROUTER, pub: ROUTER_PUB },
		getPublicAndPrivateKeyFromPrivate: (k) => ({ priv: k, pub: k === ROUTER ? ROUTER_PUB : '' }),
		generatePsk: () => PSK,
		getWgInstances: () => opts.live || {},
		dependencies: () => ({ vpn: { installed: true, missing: opts.missing || [] } })
	};
	const rpc = { declare: ({ method }) => (...args) => {
		calls.push([ method, ...args ]);
		return Promise.resolve().then(() => {
			if (opts.fail === method) throw new Error('raw rpc error');
			return answers[method]?.(...args) ?? {};
		});
	} };
	const ui = {
		showModal: (title, kids) => { log.push('modal'); document.querySelector('#modal')?.remove(); document.body.append(E('div', { id: 'modal' }, [ E('h4', {}, title), kids ])); },
		hideModal: () => document.querySelector('#modal')?.remove(),
		addNotification: () => {},
		changes: { init: async () => {}, apply: () => { log.push('apply'); } }
	};
	const cui = { drawer: (title, build) => { document.querySelector('#drawer')?.remove(); document.body.append(E('div', { id: 'drawer' }, build(() => document.querySelector('#drawer')?.remove()))); } };
	const baseclass = { extend: (o) => { const C = function (...a) { this.__init__?.(...a); }; C.prototype = o; return Object.assign(C, o); } };
	const env = { L, E, _: (s) => s, dom, uci, rpc, ui, cui, baseclass, view: { extend: (o) => o }, poll: {}, window, document,
		navigator: window.navigator, location: window.location, HTMLElement: window.HTMLElement, Event: window.Event, TextEncoder,
		console: { warn: (...a) => log.push([ 'warn', ...a ]) } };
	const load = (file) => Function(...Object.keys(env), fs.readFileSync(path.join(resources, file), 'utf8'))(...Object.values(env));

	env.data = load('cortex/data.js');
	env.data.useStyles = env.data.loadCss = async () => {};
	env.data.ifaces = async () => [ { interface: 'wan', up: true, 'ipv4-address': opts.wan === null ? [] : [ { address: opts.wan || '203.0.113.9', mask: 24 } ] } ];
	env.set = load('cortex/set.js');
	const wg = env.wg = load('cortex/wg.js');
	const view = load('view/cortex/set/vpn.js');

	return { confs, log, calls, wg, uci, document, window,
		async open() { document.body.append(view.render(await view.load())); },
		text: () => document.body.textContent,
		button: (label, n = 0) => [ ...document.querySelectorAll('button') ].filter((b) => b.textContent === label)[n],
		field(label) { return [ ...document.querySelectorAll('#drawer input, #drawer select') ].find((i) => i.getAttribute('aria-label') === label); },
		checkbox: (text) => [ ...document.querySelectorAll('#drawer label') ].find((l) => l.textContent === text).querySelector('input'),
		type(label, v) { const i = this.field(label); i.value = v; i.dispatchEvent(new window.Event(i.tagName === 'SELECT' ? 'change' : 'input')); },
		async click(label, n) { this.button(label, n).click(); for (let i = 0; i < 12; i++) await tick(); },
		sec: (c, name) => confs[c].find((s) => s['.name'] === name),
		rule: () => confs.firewall.find((s) => s.name === 'Allow-WireGuard-wg0') };
}

test('creates a server in the chosen zone with a visible WAN port rule', async () => {
	const w = world(base());
	await w.open();
	await w.click('Create New');

	assert.deepEqual([ ...w.field('Firewall Zone').options ].map((o) => o.value), [ 'lan', 'guest' ], 'the WAN zone is not offered');
	assert.equal(w.field('Firewall Zone').value, 'lan');
	assert.match(w.text(), /A firewall rule opens this port to the Internet/);
	assert.match(w.text(), /same access as devices in this zone/);
	w.type('Firewall Zone', 'guest');
	w.type('UDP Port', '51900');
	await w.click('Create');

	const s = w.sec('network', 'wg0');
	assert.equal(s.proto, 'wireguard');
	assert.equal(s.private_key, ROUTER);
	assert.equal(s.listen_port, '51900');
	assert.deepEqual(s.addresses, [ '192.168.8.1/24' ], 'skips the subnet the LAN uses');
	assert.equal(s.disabled, undefined);
	assert.deepEqual(w.sec('firewall', 'zguest').network, [ 'guest', 'wg0' ]);
	assert.deepEqual(w.sec('firewall', 'zlan').network, [ 'lan' ]);
	const { '.name': sid, '.type': type, ...rule } = w.rule();
	assert.deepEqual(rule, { name: 'Allow-WireGuard-wg0', src: 'wan', proto: 'udp', target: 'ACCEPT', dest_port: '51900' });
	assert.deepEqual(w.log, [ 'save', 'apply' ]);
});

test('missing WAN zone cannot create a source-less allow rule', async () => {
	const confs = base();
	confs.firewall.pop();
	const w = world(confs);
	await assert.rejects(w.wg.saveServer(null, { name: 'wg0' }), /wan firewall zone/);
	assert.deepEqual(w.log, []);
});

test('stages nothing when the router cannot make a key', async () => {
	for (const [ confs, open, fail ] of [ [ base(), 0, 'generateKeyPair' ], [ withServer(), 1, 'generatePsk' ] ]) {
		const w = world(confs, { fail }), before = JSON.stringify(confs);
		await w.open();
		await w.click('Create New', open);
		if (open) w.type('Name', 'Phone');
		await w.click('Create');
		assert.equal(JSON.stringify(w.confs), before);
		assert.match(w.text(), /The router could not generate a/);
		assert.doesNotMatch(w.text(), /raw rpc error/);
		assert.deepEqual(w.log, []);
	}
});

test('shows a client configuration once, before applying, and never stores its private key', async () => {
	const w = world(withServer({ cortex_endpoint: 'vpn.example.com' }));
	await w.open();
	await w.click('Create New', 1);
	w.type('Name', 'My phone/1');
	await w.click('Create');

	assert.deepEqual(w.log, [ 'modal' ], 'nothing is saved or applied until the user continues');
	const conf = w.document.querySelector('#modal textarea').textContent;
	assert.equal(conf, `[Interface]\nPrivateKey = ${PEER}\nAddress = 192.168.8.2/32\nDNS = 192.168.8.1\n\n[Peer]\n` +
		`PublicKey = ${ROUTER_PUB}\nPresharedKey = ${PSK}\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = vpn.example.com:51820\nPersistentKeepalive = 25\n`);
	assert.ok(w.document.querySelector('#modal svg[aria-label]'));
	assert.deepEqual(w.calls.filter((c) => c[0] === 'qr'), [ [ 'qr', conf ] ]);

	let link;
	w.window.URL.createObjectURL = () => 'blob:x';
	globalThis.URL.createObjectURL = () => 'blob:x';
	w.window.HTMLAnchorElement.prototype.click = function () { link = this; };
	await w.click('Download');
	assert.equal(link.getAttribute('download'), 'My_phone_1.conf');
	assert.equal(link.getAttribute('href'), 'blob:x');

	await w.click('Continue');
	assert.deepEqual(w.log, [ 'modal', 'save', 'apply' ]);
	const peer = w.confs.network.find((s) => s['.type'] === 'wireguard_wg0');
	assert.deepEqual(peer, { '.name': 'new1', '.type': 'wireguard_wg0', description: 'My phone/1', public_key: PEER_PUB, allowed_ips: [ '192.168.8.2/32' ], preshared_key: PSK });
	assert.equal(JSON.stringify(w.confs).includes(PEER), false);
	assert.equal(w.document.documentElement.outerHTML.includes(PEER), false);
	assert.equal(w.document.documentElement.outerHTML.includes(ROUTER), false, 'the router key is never shown');
	assert.equal(JSON.stringify(w.log).includes(PEER), false);
	assert.equal(w.window.location.href.includes('='), false);
});

test('a retry after a failed save leaves one client', async () => {
	let fails = 1;
	const w = world(withServer(), { saveFails: () => fails-- > 0 });
	await w.open();
	await w.click('Create New', 1);
	w.type('Name', 'Phone');
	await w.click('Create');
	await w.click('Continue');
	assert.match(w.text(), /save failed/);
	await w.click('Create');
	await w.click('Continue');
	assert.equal(w.confs.network.filter((s) => s['.type'] === 'wireguard_wg0').length, 1);
});

test('a client can go without a preshared key, and the configuration without a QR library', async () => {
	const w = world(withServer(), { uqr: false });
	await w.open();
	await w.click('Create New', 1);
	w.type('Name', 'Old device');
	w.checkbox('Use a preshared key').click();
	await w.click('Create');
	const conf = w.document.querySelector('#modal textarea').textContent;
	assert.doesNotMatch(conf, /PresharedKey/);
	assert.match(conf, /Endpoint = 203\.0\.113\.9:51820/);
	assert.equal(w.document.querySelector('#modal svg'), null);
	assert.equal(w.calls.some((c) => c[0] === 'generatePsk'), false);
});

test('explains CGNAT and private WAN addresses and requires a public address there', async () => {
	for (const [ wan, notice ] of [ [ '100.72.1.5', /100\.72\.1\.5 is shared by your ISP \(CGNAT\)/ ], [ '192.168.178.20', /192\.168\.178\.20 is private\. Forward/ ], [ '10.1.2.3', /is private/ ] ]) {
		const w = world(withServer(), { wan });
		await w.open();
		assert.match(w.text(), notice);
		await w.click('Create New', 1);
		w.type('Name', 'Phone');
		await w.click('Create');
		assert.match(w.text(), /Enter a public address for this server first/);
		assert.equal(w.calls.some((c) => c[0] === 'generateKeyPair'), false);
		await w.click('Create New', 0);
		await w.click('Create');
		assert.match(w.text(), /Enter the public address or host name/);
		assert.deepEqual(w.log, []);
	}
	const w = world(withServer());
	await w.open();
	assert.doesNotMatch(w.text(), /cannot reach this router/);
});

test('editing a server moves its zone, port and rule together', async () => {
	const w = world(withServer());
	await w.open();
	w.document.querySelector('tbody tr').click();
	assert.equal(w.field('Firewall Zone').value, 'lan');
	w.type('Firewall Zone', 'guest');
	w.type('UDP Port', '443');
	w.checkbox('Enabled').click();
	await w.click('Apply Changes');
	assert.deepEqual(w.sec('firewall', 'zlan').network, [ 'lan' ]);
	assert.deepEqual(w.sec('firewall', 'zguest').network, [ 'guest', 'wg0' ]);
	assert.equal(w.sec('network', 'wg0').listen_port, '443');
	assert.equal(w.sec('network', 'wg0').disabled, '1');
	assert.equal(w.sec('network', 'wg0').private_key, ROUTER);
	assert.equal(w.rule().dest_port, '443');
	assert.equal(w.rule().enabled, '0', 'a disabled server keeps no open port');
	assert.equal(w.document.documentElement.outerHTML.includes(ROUTER), false);
});

test('a server without an EasyWRT rule or zone says so', async () => {
	const c = withServer();
	c.firewall = c.firewall.filter((s) => s['.type'] === 'zone');
	c.firewall[0].network = [ 'lan' ];
	const w = world(c);
	await w.open();
	assert.match(w.document.querySelector('tbody').textContent, /None/);
	w.document.querySelector('tbody tr').click();
	assert.equal(w.field('Firewall Zone').value, '');
	assert.match(w.text(), /No rule named Allow-WireGuard-wg0 opens this port/);
});

test('removing a server removes its clients, rule and zone membership', () => {
	const c = withServer();
	c.network.push({ '.name': 'p1', '.type': 'wireguard_wg0', allowed_ips: [ '192.168.8.2/32' ] });
	const w = world(c);
	w.wg.removeServer('wg0');
	assert.deepEqual(w.confs.network.map((s) => s['.name']), [ 'lan', 'wan' ]);
	assert.equal(w.rule(), undefined);
	assert.deepEqual(w.sec('firewall', 'zlan').network, [ 'lan' ]);
});

test('a client with a stored key from LuCI is editable without showing it', async () => {
	const c = withServer();
	c.network.push({ '.name': 'p1', '.type': 'wireguard_wg0', description: 'Laptop', public_key: PEER_PUB, private_key: PEER, preshared_key: PSK, allowed_ips: [ '192.168.8.2/32' ] });
	const w = world(c, { live: { wg0: { peers: [ { public_key: PEER_PUB, latest_handshake: 0 } ] } } });
	await w.open();
	assert.match(w.text(), /Never/);
	w.document.querySelectorAll('tbody')[1].querySelector('tr').click();
	const html = w.document.documentElement.outerHTML;
	assert.equal(html.includes(PEER) || html.includes(PSK), false);
	w.type('Name', 'Work laptop');
	await w.click('Apply Changes');
	assert.equal(w.sec('network', 'p1').description, 'Work laptop');
	assert.equal(w.sec('network', 'p1').preshared_key, PSK);
});

test('ports, subnets and addresses avoid the ones in use', () => {
	const c = withServer({ addresses: [ '192.168.8.1/30' ] });
	const { wg, confs } = world(c);
	const srv = confs.network[2];
	assert.equal(wg.freePort(), '51821');
	assert.equal(wg.vPort('51820'), 'Another VPN server uses this port.');
	assert.equal(wg.vPort('51820', 'wg0'), null);
	assert.ok(wg.vPort('1-5'));
	assert.equal(wg.freeSubnet(), '192.168.9.1/24');
	assert.match(wg.clash('192.168.7.9/24'), /overlaps the network LAN/);
	assert.match(wg.clash('192.168.8.1/24'), /overlaps the VPN wg0/);
	assert.equal(wg.nextIp(srv), '192.168.8.2');
	confs.network.push({ '.name': 'p1', '.type': 'wireguard_wg0', allowed_ips: [ '192.168.8.2/32' ] });
	assert.equal(wg.nextIp(srv), null, 'the broadcast address is not given out');
	assert.match(wg.conf({ host: '2001:db8::1', port: '51820' }), /Endpoint = \[2001:db8::1\]:51820/);
});

test('nextIp skips full CIDR ranges in peer allowed_ips without blocking on 0.0.0.0/0', () => {
	const c = withServer({ addresses: [ '192.168.8.1/24' ] });
	c.network.push(
		{ '.name': 'p_site', '.type': 'wireguard_wg0', allowed_ips: [ '192.168.8.0/29', 'fd00::/64' ] },
		{ '.name': 'p_def', '.type': 'wireguard_wg0', allowed_ips: [ '0.0.0.0/0' ] }
	);
	const { wg, confs } = world(c);
	const srv = confs.network[2];
	assert.equal(wg.nextIp(srv), '192.168.8.8', 'skips .0-.7 covered by peer CIDR');
});

test('subnet collision checks cover live WAN, static/live routes, and network/broadcast host IPs', async () => {
	const c = base();
	c.network.push({ '.name': 'r_corp', '.type': 'route', target: '192.168.9.0', netmask: '255.255.255.0' });
	const live = [
		{ interface: 'wan', up: true, 'ipv4-address': [ { address: '192.168.8.20', mask: 24 } ],
		  route: [ { target: '0.0.0.0', mask: 0 }, { target: '192.168.10.0', mask: 24 } ] }
	];
	const { wg } = world(c);
	assert.match(wg.clash('192.168.8.1/24', null, live), /overlaps the network WAN/);
	assert.match(wg.clash('192.168.9.1/24', null, live), /overlaps a configured route/);
	assert.match(wg.clash('192.168.10.1/24', null, live), /overlaps the network WAN/);
	assert.equal(wg.freeSubnet(live), '192.168.11.1/24');
	assert.match(wg.vAddr('192.168.11.0/24', null, live), /not the network or broadcast/);
	assert.match(wg.vAddr('192.168.11.255/24', null, live), /not the network or broadcast/);
	assert.equal(wg.vAddr('192.168.11.1/24', null, live), null);
});
