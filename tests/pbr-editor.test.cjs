// NODE_PATH=.work/tests/node_modules node --test tests/pbr-editor.test.cjs
// The routing rule editor of the Policy Table, with the real form, table and UCI diffing code.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { JSDOM } = require('jsdom');

const resources = path.join(__dirname, '../overlay/www/luci-static/resources');
const tick = () => new Promise(setImmediate);

const NETS = [ { '.type': 'interface', '.name': 'lan' }, { '.type': 'interface', '.name': 'iot' }, { '.type': 'interface', '.name': 'vpn', ip4table: '100' } ];

function setup(sections = []) {
	const { window } = new JSDOM('<!doctype html><body></body>', { url: 'https://router.test/admin/settings/policy/table#rules', runScripts: 'outside-only' });
	const { document } = window;
	window.HTMLElement.prototype.scrollIntoView = () => {};
	window.String.prototype.format = function (...args) { return this.replace(/%[sd]/g, () => args.shift()); };

	function E(tag, attrs, children = []) {
		const el = document.createElement(tag);
		for (const [ key, val ] of Object.entries(attrs || {})) {
			if (typeof val === 'function') el.addEventListener(key, val);
			else if (val != null) el.setAttribute(key, val);
		}
		el.append(...[ children ].flat());
		return el;
	}

	const store = NETS.concat(sections).map((s, i) => ({ '.name': `cfg${i}`, ...s }));
	const find = (sid) => store.find((s) => s['.name'] === sid);
	const writes = [];
	const uci = {
		load: async () => {}, save: async () => {},
		sections: (conf, type) => conf === 'network' ? store.filter((s) => s['.type'] === type).map((s) => ({ ...s })) : [],
		get: (conf, sid, opt) => opt ? find(sid)?.[opt] : find(sid),
		set: (conf, sid, opt, val) => { writes.push(opt); find(sid)[opt] = val; },
		unset: (conf, sid, opt) => { writes.push(opt); delete find(sid)[opt]; },
		add: (conf, type) => { const sid = `new${store.length}`; store.push({ '.type': type, '.name': sid }); return sid; },
		remove: (conf, sid) => store.splice(store.indexOf(find(sid)), 1)
	};

	const modal = document.createElement('dialog');
	const drawer = document.createElement('aside');
	document.body.append(modal, drawer);

	const env = {
		E, uci, _: (s) => s, view: { extend: (x) => x }, rpc: { declare: () => async () => ({}) }, poll: {}, models: {},
		baseclass: { extend: (x) => x.__init__ ? Object.assign(function (...args) { x.__init__.apply(this, args); }, { prototype: x }) : x },
		dom: { content: (el, children) => el.replaceChildren(...[ children ].flat()) },
		ui: { changes: { init: async () => {}, apply: () => {} }, addNotification: () => {},
			showModal: (title, children) => modal.replaceChildren(title, ...children), hideModal: () => modal.replaceChildren() },
		L: { url: (s) => `/${s}`, env: {}, toArray: (v) => v == null ? [] : Array.isArray(v) ? v : [ v ] },
		cui: { icon: () => '', group: () => '', check: () => '',
			drawer: (title, build) => drawer.replaceChildren(build(() => drawer.replaceChildren())) },
		fw: { hitsHead: () => 'Hits', PROTO: [], ACTION: {}, on: () => true, pager: (rows) => [ rows, '' ] }
	};
	const load = (name) => window.Function(...Object.keys(env), fs.readFileSync(path.join(resources, `${name}.js`), 'utf8'))(...Object.values(env));

	/* data.js needs the whole LuCI runtime; take its pure address helpers as they are */
	const source = fs.readFileSync(path.join(resources, 'cortex/data.js'), 'utf8');
	const pick = (re) => { const m = re.exec(source); assert.ok(m, String(re)); return m[0]; };
	env.data = window.Function('L', [ pick(/^const IP4 = .*$/m), pick(/^function isIp6[\s\S]*?^}/m), pick(/^const isIp = .*$/m),
		pick(/^const splitList = .*$/m), pick(/^const isMainTable = .*$/m), pick(/^function ip2n[\s\S]*?^}/m), pick(/^function n2ip[\s\S]*?^}/m)
	].join('\n') + '\nreturn { IP4, isIp6, isIp, splitList, isMainTable, ip2n, n2ip };')(env.L);
	Object.assign(env.data, { icon: () => '', netLabel: (n) => String(n ?? '').toUpperCase(), store: () => null });
	env.set = load('cortex/set');

	const page = load('view/cortex/set/policytable');
	document.body.append(page.render({ policies: () => [], zones: () => [], counterNameCounts: () => ({}) }));

	const rules = () => store.filter((s) => /^rule6?$/.test(s['.type']));
	const button = (root, text) => [ ...root.querySelectorAll('button') ].find((b) => b.textContent === text);
	const row = (label) => [ ...drawer.querySelectorAll('.u-frow') ].find((r) => r.querySelector('.u-flabel')?.textContent === label);
	const radio = (value) => drawer.querySelector(`input[type=radio][value="${value}"]`);
	const change = (el) => el.dispatchEvent(new window.Event(el.tagName === 'INPUT' && el.type === 'text' ? 'input' : 'change', { bubbles: true }));

	return {
		window, document, page, modal, drawer, rules, writes, button, row, radio,
		cells: () => [ ...page.root.querySelectorAll('tbody tr') ].map((r) => [ ...r.children ].map((c) => c.textContent)),
		create: () => button(page.root, 'Create Routing Rule').click(),
		open: (i = 0) => page.root.querySelectorAll('tbody tr')[i].click(),
		fill(values) {
			for (const [ label, value ] of Object.entries(values)) {
				const el = row(label).querySelector('input, select');
				el.value = value;
				assert.equal(el.value, value, `${label} offers ${value}`);
				change(el);
			}
		},
		choose(value) { radio(value).checked = true; change(radio(value)); },
		toggle() { const c = row('Enabled').querySelector('input'); c.checked = !c.checked; change(c); },
		async apply() {
			[ ...drawer.querySelectorAll('.u-ebar button') ].at(-1).click();
			await tick();
			return [ ...drawer.querySelectorAll('.u-invalid .u-ferr') ].map((e) => e.textContent);
		}
	};
}

const options = (s) => Object.fromEntries(Object.entries(s).filter(([ k ]) => k[0] !== '.'));

test('creates an IPv4 rule with every field', async () => {
	const t = setup();
	t.create();
	t.fill({ Name: 'IoT via VPN', 'Incoming interface': 'iot', Source: '192.168.20.0/24', Destination: '203.0.113.7',
		'Routing table': '100', Priority: '1000', 'Firewall mark': '0x1/0xff', 'Outgoing interface': 'vpn' });
	assert.deepEqual(await t.apply(), []);
	assert.equal(t.rules()[0]['.type'], 'rule');
	assert.deepEqual(options(t.rules()[0]), { name: 'IoT via VPN', in: 'iot', src: '192.168.20.0/24', dest: '203.0.113.7',
		lookup: '100', priority: '1000', mark: '0x1/0xff', out: 'vpn' });
	assert.equal(t.drawer.children.length, 0, 'the drawer closes');
	assert.deepEqual(t.cells()[0].slice(0, 3), [ '1000', 'IoT via VPN', 'IPv4' ]);
});

test('creates an IPv6 block rule without a table', async () => {
	const t = setup();
	t.create();
	t.choose('rule6');
	t.choose('blackhole');
	t.fill({ Source: '2001:db8:20::/64', Priority: '1001' });
	assert.equal(t.row('Routing table').hidden, true);
	assert.deepEqual(await t.apply(), []);
	assert.equal(t.rules()[0]['.type'], 'rule6');
	assert.deepEqual(options(t.rules()[0]), { src: '2001:db8:20::/64', action: 'blackhole', priority: '1001' });
});

test('takes a table that is not listed', async () => {
	const t = setup();
	t.create();
	t.fill({ 'Routing table': '+' });
	for (const bad of [ '', '0', '010', '4294967296', '1 2', '10x' ]) {
		t.fill({ 'Table number or name': bad });
		assert.equal((await t.apply()).length, 1, `table "${bad}"`);
	}
	t.fill({ 'Table number or name': 'vpn_table' });
	assert.deepEqual(await t.apply(), []);
	assert.deepEqual(options(t.rules()[0]), { lookup: 'vpn_table' });
});

test('offers the tables already used by routes, rules and interfaces once', () => {
	const t = setup([ { '.type': 'route', table: '200' }, { '.type': 'route6', table: '254' }, { '.type': 'rule', lookup: 'guest', priority: '1' },
		{ '.type': 'rule6', lookup: '200' } ]);
	t.create();
	assert.deepEqual([ ...t.row('Routing table').querySelectorAll('option') ].map((o) => o.value), [ '', 'main', '200', 'guest', '100', '+' ]);
});

test('an edit writes only what changed and keeps options without a field', async () => {
	const extra = { invert: '1', tos: '16', suppress_prefixlength: '0', uidrange: '1000-1005', ipproto: '17', dport: '53', vendor_opt: 'x' };
	const t = setup([ { '.type': 'rule', name: 'Old', in: 'gone', lookup: '100', action: 'unicast', priority: '40000', mark: '0x2', disabled: '0', ...extra } ]);
	t.open();
	assert.match(t.row('Other options').textContent, /invert: 1, tos: 16/);
	assert.equal(t.row('Firewall mark').hidden, false, 'a mark in use is not folded away');
	t.fill({ Name: 'New' });
	assert.deepEqual(await t.apply(), []);
	assert.deepEqual(t.writes, [ 'name' ]);
	assert.deepEqual(options(t.rules()[0]), { name: 'New', in: 'gone', lookup: '100', action: 'unicast', priority: '40000', mark: '0x2', disabled: '0', ...extra });
});

test('clearing a field removes the option', async () => {
	const t = setup([ { '.type': 'rule6', src: '2001:db8::/32', in: 'lan', lookup: '100', priority: '5' } ]);
	t.open();
	t.fill({ Source: '', Priority: '', 'Incoming interface': '' });
	assert.deepEqual(await t.apply(), []);
	assert.deepEqual(options(t.rules()[0]), { lookup: '100' });
});

test('an existing rule keeps its IP version', async () => {
	const t = setup([ { '.type': 'rule6', in: 'lan', lookup: '100' } ]);
	t.open();
	assert.equal(t.radio('rule6').checked, true);
	assert.ok(t.radio('rule').disabled && t.radio('rule6').disabled);
	t.fill({ Source: '192.168.1.0/24' });
	assert.deepEqual(await t.apply(), [ 'An IPv6 rule needs an IPv6 address.' ]);
});

test('goto and no-op rules survive an edit; another action replaces goto', async () => {
	const t = setup([ { '.type': 'rule', in: 'lan', goto: '500', priority: '1' }, { '.type': 'rule', priority: '500' }, { '.type': 'rule', in: 'iot', action: 'throw', priority: '600' } ]);
	for (const i of [ 0, 1, 2 ]) {
		t.open(i);
		t.fill({ Name: `r${i}` });
		assert.deepEqual(await t.apply(), []);
	}
	assert.deepEqual(t.rules().map(options), [ { in: 'lan', goto: '500', priority: '1', name: 'r0' }, { priority: '500', name: 'r1' },
		{ in: 'iot', action: 'throw', priority: '600', name: 'r2' } ]);
	t.open(0);
	t.choose('prohibit');
	assert.deepEqual(await t.apply(), []);
	assert.deepEqual(options(t.rules()[0]), { in: 'lan', priority: '1', name: 'r0', action: 'prohibit' });
});

test('switches between a table and a block action', async () => {
	const t = setup([ { '.type': 'rule', in: 'lan', action: 'unreachable' } ]);
	t.open();
	t.choose('unicast');
	assert.deepEqual(await t.apply(), [ 'Select a routing table.' ]);
	t.fill({ 'Routing table': 'main' });
	assert.deepEqual(await t.apply(), []);
	assert.deepEqual(options(t.rules()[0]), { in: 'lan', lookup: 'main' });
});

test('a block action clears the table; an untouched block rule keeps its own', async () => {
	const t = setup([ { '.type': 'rule', in: 'lan', lookup: 'vpn_table' }, { '.type': 'rule', in: 'iot', action: 'blackhole', lookup: '100' } ]);
	t.open(0);
	t.choose('blackhole');
	assert.deepEqual(await t.apply(), []);
	assert.deepEqual(options(t.rules()[0]), { in: 'lan', action: 'blackhole' });
	t.open(1);
	t.fill({ Name: 'Kept' });
	assert.deepEqual(await t.apply(), []);
	assert.deepEqual(options(t.rules()[1]), { in: 'iot', action: 'blackhole', lookup: '100', name: 'Kept' });
});

test('clearing priority checks the enabled position within the IP family', async () => {
	for (const target of [ '2', '3', '4' ]) {
		const t = setup([ { '.type': 'rule6', lookup: 'main' }, { '.type': 'rule', disabled: '1', lookup: 'main' },
			{ '.type': 'rule', priority: '10', lookup: 'main' }, { '.type': 'rule', priority: '11', lookup: 'main' },
			{ '.type': 'rule', priority: '1', goto: target } ]);
		t.open(t.cells().findIndex((cells) => cells.join().includes('Go to rule')));
		t.fill({ Priority: '' });
		assert.equal((await t.apply()).length, +target <= 3 ? 1 : 0, `goto ${target}`);
	}
});

test('enabling a rule cannot shift an automatic goto onto its target', async () => {
	const t = setup([ { '.type': 'rule', name: 'Off', disabled: '1', lookup: 'main' }, { '.type': 'rule', goto: '2' } ]);
	t.open(t.cells().findIndex(row => row.join().includes('Off')));
	t.toggle();
	assert.equal((await t.apply()).length, 1);
	assert.equal(t.rules()[0].disabled, '1');
});

test('a catch-all block cannot jump ahead of other rules', async () => {
	const t = setup([ { '.type': 'rule', action: 'blackhole', priority: '300' } ]);
	t.open();
	t.fill({ Priority: '1' });
	assert.equal((await t.apply()).length, 1);
});

test('a goto rule only jumps forward', async () => {
	const t = setup([ { '.type': 'rule', in: 'lan', goto: '500', priority: '1' } ]);
	t.open();
	for (const bad of [ '500', '501' ]) {
		t.fill({ Priority: bad });
		assert.equal((await t.apply()).length, 1, `priority ${bad}`);
	}
	t.fill({ Priority: '499' });
	assert.deepEqual(await t.apply(), []);
	assert.deepEqual(options(t.rules()[0]), { in: 'lan', goto: '500', priority: '499' });
	t.open();
	t.choose('prohibit');
	t.fill({ Priority: '600' });
	assert.deepEqual(await t.apply(), []);
	assert.deepEqual(options(t.rules()[0]), { in: 'lan', priority: '600', action: 'prohibit' });
});

test('disables, enables and removes a rule', async () => {
	const t = setup([ { '.type': 'rule', name: 'A', in: 'lan', lookup: '100' } ]);
	t.open();
	t.toggle();
	await t.apply();
	assert.equal(t.rules()[0].disabled, '1');
	assert.equal(t.cells()[0][1], 'A · Disabled');
	t.open();
	t.toggle();
	await t.apply();
	assert.equal('disabled' in t.rules()[0], false);
	t.open();
	t.button(t.drawer, 'Remove Policy').click();
	assert.equal(t.rules().length, 1, 'removal asks first');
	t.button(t.modal, 'Remove Policy').click();
	await tick();
	assert.equal(t.rules().length, 0);
	assert.match(t.page.root.textContent, /No routing rules configured/);
});

test('refuses values the router would drop or misread', async () => {
	const cases = [
		[ 'rule', 'Source', [ '2001:db8::1', '2001:db8::/32', '192.168.1.0/33', '192.168.1.0/', '192.168.1', '192.168.1.0/24/1', 'lan', '10.0.0.0/8 10.1.0.0/16',
			'10.0.0.0/08', '10.0.0.0/024', '10.0.0.0/1.2.3.4', '10.0.0.0/255.0.255.0' ],
			[ '192.168.1.1', '0.0.0.0/0', '10.0.0.0/8', '10.0.0.0/255.0.0.0', '192.168.1.0/255.255.255.0', '192.168.1.1/255.255.255.255' ] ],
		[ 'rule6', 'Destination', [ '192.168.1.0/24', '2001:db8::/129', '2001:db8::/ffff::', '2001:db8', '2001:db8::/064', '2001:db8::/255.255.255.0' ], [ '2001:db8::1', '::/0', 'fd00::/8' ] ],
		[ 'rule', 'Priority', [ '-1', '32766', '1.5', '010', 'x' ], [ '0', '32765' ] ],
		[ 'rule', 'Firewall mark', [ 'x', '0x', '0x100000000', '0x1/', '/0xff', '0x1/0x1/0x1', '010', '-1' ], [ '1', '0x0/0x1', '0xffffffff' ] ]
	];
	for (const [ family, label, bad, good ] of cases) {
		for (const value of bad) {
			const t = setup();
			t.create();
			t.choose(family);
			t.fill({ 'Routing table': 'main', [label]: value });
			assert.equal((await t.apply()).length, 1, `${family} ${label} "${value}"`);
			assert.equal(t.rules().length, 0);
		}
		for (const value of good) {
			const t = setup();
			t.create();
			t.choose(family);
			t.fill({ 'Routing table': 'main', [label]: value });
			assert.deepEqual(await t.apply(), [], `${family} ${label} "${value}"`);
		}
	}
});

test('unrestricted prefixes and zero masks cannot qualify a block on their own', async () => {
	for (const fields of [ { Source: '0.0.0.0/0' }, { Source: '10.0.0.0/0' }, { Destination: '0.0.0.0/0.0.0.0' }, { Destination: '192.168.1.1/0.0.0.0' },
		{ Source: '::/0' }, { Source: '0:0::/0' }, { 'Firewall mark': '0/0' }, { 'Firewall mark': '0x0/0x0' }, { 'Firewall mark': '0x1/0' },
		{ 'Firewall mark': '1/0x0' }, { 'Firewall mark': '0' }, { 'Firewall mark': '0x0' } ]) {
		const t = setup();
		t.create();
		if (fields.Source?.includes(':')) t.choose('rule6');
		t.choose('blackhole');
		t.fill(fields);
		assert.match((await t.apply()).join(), /Add a condition/, JSON.stringify(fields));
		t.fill({ 'Incoming interface': 'lan' });
		assert.deepEqual(await t.apply(), [], JSON.stringify(fields));
	}
	for (const mark of [ '0x1', '0x0/0x1' ]) {
		const t = setup();
		t.create();
		t.choose('blackhole');
		t.fill({ 'Firewall mark': mark });
		assert.deepEqual(await t.apply(), [], `mark ${mark}`);
	}
});

test('needs a table for a lookup and a condition for a block', async () => {
	const t = setup();
	t.create();
	assert.deepEqual(await t.apply(), [ 'Select a routing table.' ]);
	for (const action of [ 'blackhole', 'unreachable', 'prohibit' ]) {
		t.choose(action);
		assert.match((await t.apply()).join(), /Add a condition to match/);
	}
	t.fill({ 'Incoming interface': 'lan' });
	assert.deepEqual(await t.apply(), []);
	t.open();
	t.fill({ 'Incoming interface': '' });
	assert.match((await t.apply()).join(), /Add a condition to match/);
});

test('conditions without a field count, and an existing catch-all block stays editable', async () => {
	for (const s of [ { action: 'blackhole', uidrange: '1000' }, { action: 'blackhole', priority: '300' } ]) {
		const t = setup([ { '.type': 'rule', ...s } ]);
		t.open();
		t.fill({ Name: 'Kept' });
		assert.deepEqual(await t.apply(), []);
		assert.deepEqual(options(t.rules()[0]), { ...s, name: 'Kept' });
	}
});

test('lists rules in the order netifd runs them, with the IP version', () => {
	const t = setup([ { '.type': 'rule', name: 'numbered', priority: '100', lookup: '100', action: 'unicast' }, { '.type': 'rule', name: 'off', disabled: '1', lookup: 'main' },
		{ '.type': 'rule', name: 'auto', lookup: 'main' }, { '.type': 'rule', name: 'first', priority: '1', lookup: 'main' }, { '.type': 'rule6', name: 'six', action: 'unreachable' } ]);
	const rows = t.cells();
	assert.deepEqual(rows.map((r) => r[1]), [ 'first', 'off · Disabled', 'auto', 'numbered', 'six' ]);
	assert.deepEqual(rows.map((r) => r[2]), [ 'IPv4', 'IPv4', 'IPv4', 'IPv4', 'IPv6' ]);
	assert.deepEqual(rows.map((r) => r[6]), [ 'Main table', 'Main table', 'Main table', 'Table 100', 'Unreachable' ]);
});

test('an empty or invalid priority sorts by position', () => {
	const t = setup([ { '.type': 'rule', name: 'one', priority: '1', lookup: 'main' }, { '.type': 'rule', name: 'a', lookup: 'main' },
		{ '.type': 'rule', name: 'empty', priority: '', lookup: 'main' }, { '.type': 'rule', name: 'bad', priority: 'x', lookup: 'main' }, { '.type': 'rule', name: 'two', priority: '2', lookup: 'main' } ]);
	assert.deepEqual(t.cells().map((r) => r[1]), [ 'one', 'a', 'two', 'empty', 'bad' ]);
});

test('create and edit stay on the page; LuCI is only a footer link', () => {
	const t = setup([ { '.type': 'rule', name: 'A', in: 'lan', lookup: '100' } ]);
	t.create();
	assert.equal(t.drawer.querySelector('h2').textContent, 'Create Routing Rule');
	t.open();
	assert.equal(t.drawer.querySelector('h2').textContent, 'A');
	t.page.create();
	t.button(t.modal, 'Routing Rule').click();
	assert.equal(t.drawer.querySelector('h2').textContent, 'Create Routing Rule');
	assert.equal(t.button(t.page.root, 'Edit rules in LuCI'), undefined);
	assert.deepEqual([ ...t.page.root.querySelectorAll('a[href="/admin/network/routes"]') ].map((a) => a.parentElement.className), [ 'u-slinks' ]);
});
