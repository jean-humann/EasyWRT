const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const source = fs.readFileSync(path.join(__dirname, '../overlay/www/luci-static/resources/cortex/fw.js'), 'utf8');
String.prototype.format ||= function (...args) { return this.replace(/%[sd]/g, () => args.shift()); };

function firewall(forward, forwardings = []) {
	const sections = [
		{ '.type': 'defaults', '.name': 'defaults', forward },
		...[ 'lan', 'wan', 'iot' ].map((name) => ({ '.type': 'zone', '.name': name + '_zone', name, input: 'ACCEPT', output: 'ACCEPT', forward: 'ACCEPT' })),
		...forwardings.map(([ src, dest ], i) => ({ '.type': 'forwarding', '.name': 'fwd' + i, src, dest }))
	];
	const changes = [];
	const uci = {
		sections: (config, type) => sections.filter((s) => s['.type'] == type),
		get: () => null,
		add: (config, type) => { changes.push([ 'add', type ]); return 'new'; },
		set: (config, sid, key, value) => changes.push([ 'set', sid, key, value ]),
		remove: (config, sid) => changes.push([ 'remove', sid ]),
		save: async () => {}
	};
	let form = null;
	const set = { ZONE_NAME_MAX: 11, VPN_PROTO: /^wireguard$/, put: uci.set, Form: class {
		radios(key, label, value, choices) { form = { value, choices }; }
		values() { return { v: form.value }; }
		refresh() {}
	} };
	const E = (tag, attrs, children) => ({ tag, attrs, children });
	const extend = (o) => Object.assign(function () { this.ifaces = []; }, o, { prototype: o });
	const fw = new Function('baseclass', 'dom', 'uci', 'ui', 'data', 'set', 'cui', 'E', '_', 'L', 'location', 'rpc', source)(
		{ extend }, {}, uci, { changes: { init() {} } }, { splitList: () => [], netLabel: (n) => n }, set, {}, E, (s) => s, {}, { hostname: '' }, { declare: () => async () => ({}) });
	const find = (n, tag) => !n || typeof n != 'object' ? null : n.tag == tag ? n : (n.children || []).map((c) => find(c, tag)).find(Boolean);
	return { open(src, dest) {
		form = null;
		const node = fw.pairForm(new fw.Model(), src, dest, () => {});
		const save = find(node, 'button');
		return { node, choices: form?.choices, value: form?.value, save: save && (async (value) => {
			form.value = value;
			await save.attrs.click();
			return changes.splice(0);
		}) };
	} };
}

test('a pair cannot offer Block All when the router allows traffic between zones', () => {
	for (const forwardings of [ [], [ [ 'lan', 'iot' ] ] ]) {
		const pair = firewall('ACCEPT', forwardings).open('lan', 'iot');
		assert.equal(pair.choices, undefined);
		assert.ok(!pair.save);
		assert.match(pair.node.children[0], /To block Internal → iot, create a policy below/);
	}
});

test('Block All removes the forwarding and Allow All adds it when the default blocks', async () => {
	for (const forward of [ 'REJECT', 'DROP', undefined ]) {
		const block = forward || 'REJECT';
		let pair = firewall(forward).open('lan', 'iot');
		assert.deepEqual(pair.choices, [ [ 'ACCEPT', 'Allow All' ], [ block, 'Block All' ] ]);
		assert.equal(pair.value, block);
		assert.deepEqual(await pair.save('ACCEPT'), [ [ 'add', 'forwarding' ], [ 'set', 'new', 'src', 'lan' ], [ 'set', 'new', 'dest', 'iot' ] ]);

		pair = firewall(forward, [ [ 'lan', 'iot' ], [ 'lan', 'wan' ] ]).open('lan', 'iot');
		assert.equal(pair.value, 'ACCEPT');
		assert.deepEqual(await pair.save('ACCEPT'), []);
		assert.deepEqual(await pair.save(block), [ [ 'remove', 'fwd0' ] ]);
	}
});

test('Gateway and same-zone pairs keep every choice whatever the default', async () => {
	for (const forward of [ 'ACCEPT', 'REJECT' ])
		for (const [ src, dest, key ] of [ [ 'iot', '@gw', 'input' ], [ '@gw', 'iot', 'output' ], [ 'iot', 'iot', 'forward' ] ]) {
			const pair = firewall(forward).open(src, dest);
			assert.deepEqual(pair.choices.map(([ v ]) => v), [ 'ACCEPT', 'REJECT', 'DROP' ]);
			assert.deepEqual(await pair.save('DROP'), [ [ 'set', 'iot_zone', key, 'DROP' ] ]);
		}
});
