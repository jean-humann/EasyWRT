// NODE_PATH=.work/tests/node_modules node --test tests/internet-targets.test.cjs
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const { JSDOM } = require('jsdom');
const source = fs.readFileSync('overlay/www/luci-static/resources/view/cortex/set/internet.js', 'utf8');
const tick = () => new Promise(setImmediate);

function mount(hash, { speedtest = true, latency = true } = {}) {
	const { window } = new JSDOM('<!doctype html><html><body></body></html>', {
		url: 'https://router.test/cgi-bin/luci/admin/settings/internet' + hash, runScripts: 'outside-only'
	});
	const { document } = window;
	const scrolled = [];
	window.HTMLElement.prototype.scrollIntoView = function () { scrolled.push(this.id); };
	window.String.prototype.format = function (...args) { return this.replace(/%[sd]/g, () => args.shift()); };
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
	const set = {
		PROTO_LABEL: {}, EDITABLE_PROTO: {},
		box: (title) => E('div', { class: 'u-box' }, [ title ]),
		table: () => E('div', { class: 'u-table' }),
		links: (items) => {
			const box = E('div', { class: 'u-links' });
			for (const [title, action] of items)
				box.append(typeof action === 'function'
					? E('button', { type: 'button', click: action }, [ title ])
					: E('a', { href: action }, [ title ]));
			return box;
		},
		info: (text) => E('div', { class: 'u-info' }, [ text ]),
		status: (up, label) => E('span', {}, [ label ]),
		loadOpt: async () => []
	};
	const env = {
		view: { extend: x => x }, dom: { content: (el, kids) => el.replaceChildren(...[kids].flat()) },
		uci: { get: () => null, sections: () => [] },
		data: { icon: () => E('span'), netLabel: x => x, fmtDuration: () => '', isLinkLocal: () => false, bandOf: () => '', BAND: {} },
		set, vui: {}, wan: { wans: () => [], baseDev: d => d, wanZone: () => '', downWhy: () => null },
		wanform: { load: async () => {}, portLabel: d => d }, chart: {}, cui: {},
		ui: { changes: { init: () => {} }, menu: { load: async () => ({ children: {} }) } },
		rpc: { declare: () => null }, L: { url: s => '/' + s, require: () => Promise.reject(new Error('missing')) },
		E, _: s => s, window, document, location: window.location, history: window.history,
		requestAnimationFrame: fn => window.queueMicrotask(fn)
	};
	const view = window.Function(...Object.keys(env), source)(...Object.values(env));
	view.latency = latency ? { status: async () => ({}), settings: () => E('div') } : null;
	const speed = speedtest ? { schedule: async () => ({ enabled: false }), history: async () => [], settings: () => E('div') } : null;
	const root = view.render([, , [], [], {}, speed ? { enabled: false } : null, [], latency ? { targets: [] } : null, null, speed]);
	document.body.append(root);
	return { window, document, view, root, scrolled, tick };
}

test('speedtest and latency hashes reveal and scroll to their visible sections', async () => {
	const speed = mount('#speedtest');
	await tick();
	const adv = speed.root.querySelector('.u-it-adv');
	assert.ok(adv);
	assert.equal(adv.hidden, false);
	assert.equal(speed.root.querySelector('.u-fold').getAttribute('aria-expanded'), 'true');
	assert.ok(speed.root.querySelector('#u-speedtest'));
	assert.ok(speed.scrolled.includes('u-speedtest'));

	const latency = mount('#latency');
	await tick();
	assert.equal(latency.root.querySelector('.u-it-adv').hidden, false);
	assert.equal(latency.root.querySelector('.u-fold').getAttribute('aria-expanded'), 'true');
	assert.ok(latency.root.querySelector('#u-latency'));
	assert.ok(latency.scrolled.includes('u-latency'));
});

test('in-page links reveal Advanced sections without the hash', async () => {
	const page = mount('');
	await tick();
	const adv = page.root.querySelector('.u-it-adv');
	assert.equal(adv.hidden, true);
	assert.equal(page.scrolled.length, 0);
	const link = [...page.root.querySelectorAll('.u-links button')].find(b => b.textContent === 'Speed Test');
	assert.ok(link);
	link.click();
	await tick();
	assert.equal(adv.hidden, false);
	assert.equal(page.root.querySelector('.u-fold').getAttribute('aria-expanded'), 'true');
	assert.ok(page.scrolled.includes('u-speedtest'));
});

test('hash does not reveal sections whose modules are unavailable', async () => {
	const page = mount('#speedtest', { speedtest: false, latency: false });
	await tick();
	assert.equal(page.root.querySelector('.u-it-adv').hidden, true);
	assert.equal(page.root.querySelector('.u-fold').getAttribute('aria-expanded'), 'false');
	assert.equal(page.scrolled.length, 0);
	assert.equal(page.root.querySelector('.u-links').children.length, 0);
});
