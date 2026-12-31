// NODE_PATH=.work/tests/node_modules node --test tests/fw-matrix.test.cjs
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const { JSDOM } = require('jsdom');

function load() {
	const { window } = new JSDOM('<!doctype html><html><body></body></html>');
	const { document } = window;
	function E(tag, attrs = {}, children = []) {
		const el = document.createElement(tag);
		for (const [k, v] of Object.entries(attrs || {})) {
			if (typeof v === 'function') el.addEventListener(k, v);
			else if (v != null) el.setAttribute(k, v);
		}
		for (const child of [children].flat(Infinity)) {
			if (child == null || child === false) continue;
			el.append(typeof child === 'string' || typeof child === 'number' ? String(child) : child);
		}
		return el;
	}
	const sections = {
		zone: [{ name: 'lan' }, { name: 'wan' }],
		forwarding: [],
		rule: [{ '.name': 'r1', name: 'Allow DNS', src: 'lan', dest: 'wan', target: 'ACCEPT' }],
		redirect: [],
		defaults: [{ forward: 'REJECT' }]
	};
	const fmt = function(...args) { return String(this).replace(/%[sd]/g, () => args.shift()); };
	String.prototype.format = fmt;
	window.String.prototype.format = fmt;
	const env = {
		baseclass: { extend: (o) => { function C(...args) { if (o.__init__) o.__init__.apply(this, args); } Object.assign(C, o); Object.assign(C.prototype, o); return C; } }, dom: {}, ui: {},
		uci: { sections: (cfg, type) => cfg === 'firewall' ? (sections[type] || []) : [], get: () => null },
		data: { splitList: (v) => v == null ? [] : (Array.isArray(v) ? v : String(v).split(/[\s,]+/).filter(Boolean)) },
		set: { ZONE_NAME_MAX: 15, VPN_PROTO: /^(wireguard|openvpn|tailscale)$/ },
		cui: {}, L: { toArray: (v) => v == null ? [] : (Array.isArray(v) ? v : [v]), env: {} },
		E, _: (s) => s, window, document, location: window.location,
		rpc: { declare: () => async () => null }
	};
	const code = fs.readFileSync(`${__dirname}/../overlay/www/luci-static/resources/cortex/fw.js`, 'utf8');
	const fw = window.Function(...Object.keys(env), code)(...Object.values(env));
	return { fw, document };
}

test('Zones matrix All Policies count matches the policy table including built-ins', () => {
	const { fw } = load();
	const m = new fw.Model([]);
	const all = m.policies();
	assert.ok(all.some((p) => p.kind === 'builtin'));
	const matrix = fw.matrix(m, { sel: [], pick() {} });
	const allButton = matrix.querySelector('.u-zc-all');
	assert.equal(allButton.textContent, `All Policies (${all.length})`);
	const cell = matrix.querySelector('tbody tr:nth-child(1) td:nth-of-type(2) button');
	const expected = all.filter((p) => m.hit([ p.src, p.dest ], 'lan', 'wan')).length;
	assert.ok(expected >= 2, 'pair includes a built-in verdict and the custom rule');
	assert.equal(cell.querySelector('.u-zc-n').textContent, `(${expected})`);
});
