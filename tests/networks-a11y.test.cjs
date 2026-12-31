const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const { JSDOM } = require('jsdom');

const source = fs.readFileSync(require.resolve('../overlay/www/luci-static/resources/view/cortex/set/networks.js'), 'utf8');

function makeEnv() {
	const dom = new JSDOM('<!doctype html><body></body>', { url: 'https://router.test/admin/settings/networks' });
	const { window } = dom;
	const { document } = window;
	window.String.prototype.format = function (...args) { return this.replace(/%[sd]/g, () => args.shift()); };
	function E(tag, attrs, children = []) {
		const el = document.createElement(tag);
		for (const [key, val] of Object.entries(attrs || {})) {
			if (typeof val === 'function') el.addEventListener(key, val);
			else if (val != null && val !== false) {
				el.setAttribute(key, val === true ? '' : val);
				if (key === 'checked' || key === 'disabled') el[key] = val !== false && val != null;
			}
		}
		const add = (item) => {
			if (item == null || item === false) return;
			if (Array.isArray(item)) return item.forEach(add);
			if (item instanceof window.Node) return el.appendChild(item);
			el.appendChild(document.createTextNode(String(item)));
		};
		add(children);
		return el;
	}
	const set = {
		table: (_cols, rows, onclick) => E('div', { class: 'u-stbl-wrap' }, E('table', { class: 'u-stbl' }, [
			E('tbody', {}, rows.map((r) => E('tr', { class: 'u-click', tabindex: 0, click: () => onclick && onclick(r) },
				E('td', { class: 'u-nwc-n' }, [ r['.name'] ]))))
		])),
		box: (_a, _b, content) => E('div', { class: 'u-sbox' }, [ content ]),
		status: (_on, txt) => txt,
		dhcpOf: () => null,
		links: () => '',
		info: () => ''
	};
	const data = { netLabel: (n) => n, netOf: () => 0, maskOf: () => 0, portLabel: (p) => p };
	const uci = { sections: () => [], get: () => null };
	const vlan = { model: () => null, lanBridge: () => ({}) };
	const content = (node, children) => {
		node.replaceChildren();
		const add = (item) => {
			if (item == null || item === false) return;
			if (Array.isArray(item)) return item.forEach(add);
			node.appendChild(item instanceof window.Node ? item : document.createTextNode(String(item)));
		};
		add(children);
	};
	const env = {
		E, _: (s) => s, view: { extend: (x) => x }, dom: { content }, uci, set, data, vlan,
		vui: { io: { sections: () => [] }, remote: () => '' }, cui: { drawer: () => null }, L: { url: (p) => '/' + p, toArray: (v) => v == null ? [] : Array.isArray(v) ? v : [ v ] },
		history: { replaceState: () => {} }, location: window.location, document, window
	};
	const view = window.Function(...Object.keys(env), source)(...Object.values(env));
	return { window, document, E, view, set, uci, vlan, data, env };
}

test('network rows expose an edit button role and open on Space', () => {
	const { document, view } = makeEnv();
	view.root = document.createElement('div');
	document.body.appendChild(view.root);
	view.nets = () => [ { '.name': 'lan' } ];
	view.live = { lan: { up: true } };
	view.sub = () => ({ cidr: '192.168.1.0/24' });
	view.pool = () => ({ used: 1, size: 100 });
	view.tail = () => null;
	let opened = 0;
	view.edit = () => { opened++; };
	view.list();
	const row = view.root.querySelector('tbody tr.u-click');
	assert.equal(row.getAttribute('role'), 'button');
	assert.equal(row.getAttribute('aria-label'), 'Edit lan');
	row.dispatchEvent(new view.root.ownerDocument.defaultView.KeyboardEvent('keydown', { key: ' ', bubbles: true }));
	assert.equal(opened, 1);
});

test('read-only global settings explain why they are disabled', () => {
	const { view } = makeEnv();
	const node = view.globals();
	const note = node.querySelector('#u-nw-glob-note');
	assert.ok(note);
	assert.match(note.textContent, /read-only here/);
	const inputs = [...node.querySelectorAll('input')];
	assert.ok(inputs.length > 0);
	for (const input of inputs) {
		assert.equal(input.disabled, true);
		assert.equal(input.getAttribute('aria-describedby'), 'u-nw-glob-note');
	}
	assert.equal(node.querySelector('a[aria-label="Create New port profile"]')?.textContent, 'Create New');
});

test('network editor drawer is a named dialog that traps and restores focus', () => {
	const { document, E, view } = makeEnv();
	const opener = E('button', {}, [ 'Open' ]);
	document.body.appendChild(opener);
	opener.focus();
	const title = E('div', {}, [ 'Edit lan' ]);
	const closeBtn = E('button', {}, [ 'Close' ]);
	const first = E('input', { type: 'text' });
	const last = E('button', {}, [ 'Apply' ]);
	const node = E('aside', {}, [ E('header', { class: 'u-pnl-head' }, [ title, closeBtn ]), E('div', {}, [ first, last ]) ]);
	document.body.appendChild(node);
	const panel = { node, title, isOpen: true, close() { this.isOpen = false; } };
	view.setupDrawer(panel);
	assert.equal(node.getAttribute('role'), 'dialog');
	assert.equal(node.getAttribute('aria-modal'), 'true');
	assert.equal(node.getAttribute('aria-labelledby'), title.id);
	assert.equal(document.activeElement, first);
	last.focus();
	node.dispatchEvent(new document.defaultView.KeyboardEvent('keydown', { key: 'Tab', bubbles: true }));
	assert.equal(document.activeElement, closeBtn);
	closeBtn.focus();
	node.dispatchEvent(new document.defaultView.KeyboardEvent('keydown', { key: 'Tab', shiftKey: true, bubbles: true }));
	assert.equal(document.activeElement, last);
	node.dispatchEvent(new document.defaultView.KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
	assert.equal(panel.isOpen, false);
	assert.equal(document.activeElement, opener);
});
