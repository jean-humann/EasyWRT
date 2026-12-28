const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const source = fs.readFileSync(
	path.join(__dirname, '../overlay/www/luci-static/resources/view/cortex/clients.js'),
	'utf8'
);

const formatOrig = String.prototype.format;

function textOf(node) {
	if (node == null || node === false) return '';
	if (typeof node !== 'object') return String(node);
	return [].concat(node.children || []).flat(Infinity).map(textOf).join(' ');
}

async function setupView(opts = {}) {
	String.prototype.format = function (...a) {
		let i = 0;
		return this.replace(/%[sd]/g, () => a[i++]);
	};
	globalThis.L = { toArray: (v) => (v == null ? [] : [].concat(v)), url: (p) => `/${p}` };

	const E = (tag, attrs, children) => ({
		tag,
		attrs: attrs || {},
		children: children || [],
		setAttribute(k, v) { this.attrs[k] = v; },
		classList: { toggle(name, on) { this.attrs = this.attrs || {}; this.attrs.class = on ? name : ''; } }
	});
	const dom = {
		content(node, children) { node.children = Array.isArray(children) ? children : [ children ]; }
	};

	const rpcCalls = [];
	const rpc = {
		declare(spec) {
			if (spec.object === 'easywrt' && spec.method === 'wol_status') {
				if (opts.wolStatusMissing) return undefined;
				return async () => {
					rpcCalls.push([ 'wol_status' ]);
					if (opts.wolStatusError) throw opts.wolStatusError;
					return opts.wolStatusResponse ?? { available: false };
				};
			}
			if (spec.object === 'easywrt' && spec.method === 'wake') {
				return async (mac, iface) => {
					rpcCalls.push([ 'wake', mac, iface ]);
					if (opts.wakeError) throw opts.wakeError;
					return opts.wakeResponse ?? { ok: true, mac: mac.toLowerCase(), iface };
				};
			}
			return async () => null;
		}
	};

	const modals = [];
	let hiddenModals = 0;
	const tree = {
		children: {
			admin: {
				children: {
					clients: { satisfied: true, readonly: !!opts.readonly },
					ports: { satisfied: true },
					network: { children: { dhcp: { satisfied: true, readonly: !!opts.readonly } } },
					settings: { children: { wifi: { satisfied: true }, accesspoints: { satisfied: false } } }
				}
			}
		}
	};

	const ui = {
		menu: { load: async () => tree },
		showModal(title, body) { modals.push({ title, body }); },
		hideModal() { hiddenModals++; },
		changes: { async init() {} }
	};

	const uci = {
		load: async () => {},
		sections: () => [],
		add() { return 's1'; },
		set() {},
		remove() {},
		move() {},
		save: async () => {}
	};

	const quickTiles = [];
	let openedTabs = null;
	const cui = {
		Table: class {
			constructor(cols) { this.cols = cols; }
			update(rows) { this.rows = rows; }
			select() {}
		},
		Panel: class {
			open(title, tabs) { openedTabs = tabs; }
			close() {}
			draw() {}
		},
		cap: () => E('div'),
		group: () => E('div'),
		check: () => E('div'),
		search: () => ({ querySelector: () => ({}) }),
		links: () => E('div'),
		side: () => E('div'),
		toggle: () => E('div'),
		store: () => null,
		dot: () => E('span'),
		client: () => E('span'),
		section: (title, body) => ({ tag: 'section', title, children: body }),
		kv: () => [],
		cardAction: () => E('button'),
		quick: (icon, label, fn, disabled, tip) => {
			const tile = { icon, label, fn, disabled, tip };
			quickTiles.push(tile);
			return tile;
		},
		danger: () => E('div')
	};

	const snap = opts.snap || {
		clients: [
			{ mac: '02:AA:BB:CC:DD:EE', display: 'Workstation', online: false, network: 'LAN' }
		],
		llonly: [],
		lan: { interface: 'lan', l3_device: 'br-lan' },
		ifaces: [
			{ interface: 'lan', l3_device: 'br-lan' },
			{ interface: 'iot', l3_device: 'br-iot' },
			{ interface: 'wan', l3_device: 'eth1' }
		],
		wans: [ { interface: 'wan' } ]
	};

	const data = {
		CLASS_GROUP: {},
		useStyles() {},
		poll() {},
		icon() {},
		experience: () => 'Good',
		fmtBytes: (n) => `${n} B`,
		signalBars: () => null,
		signalLevel: () => ({ word: 'Good', tone: 'ok' }),
		netLabel: (n) => ({ iot: 'IoT' }[String(n).toLowerCase()] || String(n).toUpperCase()),
		load: async () => snap
	};

	const view = new Function(
		'view', 'data', 'accesspoints', 'rpc', 'cui', 'dom', 'E', '_', 'window', 'nlbw', 'uci', 'ui',
		source
	)(
		{ extend: (x) => x }, data, { snapshot: async () => ({ aps: [] }) }, rpc, cui, dom, E, (s) => s,
		{ addEventListener() {}, setTimeout() {} }, undefined, uci, ui
	);

	const loaded = await view.load();
	view.render(loaded);
	return {
		view,
		rpcCalls,
		modals,
		quickTiles,
		getHiddenModals: () => hiddenModals,
		getOpenedTabs: () => openedTabs,
		cleanup() {
			delete globalThis.L;
			String.prototype.format = formatOrig;
		}
	};
}

test('Wake button is omitted when etherwake is absent', async () => {
	const ctx = await setupView({ wolStatusResponse: { available: false } });
	try {
		assert.deepEqual(ctx.rpcCalls, [ [ 'wol_status' ] ]);
		ctx.view.actions({ mac: '02:AA:BB:CC:DD:EE', display: 'Workstation' });
		assert.equal(ctx.quickTiles.some((t) => t.label === 'Wake'), false);
		assert.equal(ctx.quickTiles.some((t) => t.label === 'Disconnect'), true);
	} finally { ctx.cleanup(); }
});

test('Wake button is omitted cleanly when wol_status RPC fails or is denied', async () => {
	const ctxDenied = await setupView({ wolStatusError: new Error('Access denied') });
	try {
		assert.equal(ctxDenied.view.wolAvailable, false);
		ctxDenied.view.actions({ mac: '02:AA:BB:CC:DD:EE', display: 'Workstation' });
		assert.equal(ctxDenied.quickTiles.some((t) => t.label === 'Wake'), false);
	} finally { ctxDenied.cleanup(); }

	const ctxMissing = await setupView({ wolStatusMissing: true });
	try {
		assert.equal(ctxMissing.view.wolAvailable, false);
		ctxMissing.view.actions({ mac: '02:AA:BB:CC:DD:EE', display: 'Workstation' });
		assert.equal(ctxMissing.quickTiles.some((t) => t.label === 'Wake'), false);
	} finally { ctxMissing.cleanup(); }
});

test('Wake button and Settings tab are omitted for read-only sessions', async () => {
	const ctx = await setupView({ wolStatusResponse: { available: true }, readonly: true });
	try {
		ctx.view.open('02:AA:BB:CC:DD:EE');
		assert.equal(ctx.getOpenedTabs().some((t) => t.id === 'settings'), false);
		ctx.view.actions({ mac: '02:AA:BB:CC:DD:EE', display: 'Workstation' });
		assert.equal(ctx.quickTiles.some((t) => t.label === 'Wake'), false);
	} finally { ctx.cleanup(); }
});

test('Wake button is hidden for invalid, multicast, broadcast, zero, missing MAC, or gateway', async () => {
	const ctx = await setupView({ wolStatusResponse: { available: true } });
	try {
		const clients = [
			{ mac: '00:00:00:00:00:00', display: 'Zero' },
			{ mac: 'FF:FF:FF:FF:FF:FF', display: 'Broadcast' },
			{ mac: '01:00:5E:00:00:01', display: 'Multicast4' },
			{ mac: '33:33:00:00:00:01', display: 'Multicast6' },
			{ mac: 'not-a-mac', display: 'Bad' },
			{ display: 'Missing' },
			{ mac: '02:AA:BB:CC:DD:01', display: 'Gateway', gateway: true }
		];
		for (const c of clients) {
			ctx.quickTiles.length = 0;
			ctx.view.actions(c);
			assert.equal(ctx.quickTiles.some((t) => t.label === 'Wake'), false, `Unexpected Wake for ${c.display}`);
		}
	} finally { ctx.cleanup(); }
});

test('Wake opens confirmation modal, sends easywrt.wake, and shows inline success feedback', async () => {
	const ctx = await setupView({ wolStatusResponse: { available: true } });
	try {
		const client = { mac: '02:AA:BB:CC:DD:EE', display: 'Media PC', network: 'IoT' };
		const nodes = ctx.view.actions(client);
		const status = nodes.at(-1);
		const wakeTile = ctx.quickTiles.find((t) => t.label === 'Wake');
		assert.ok(wakeTile);
		assert.equal(wakeTile.icon, 'power');

		wakeTile.fn();
		assert.equal(ctx.modals.length, 1);
		assert.equal(ctx.modals[0].title, 'Wake Media PC?');
		const bodyText = textOf({ children: ctx.modals[0].body });
		assert.match(bodyText, /02:AA:BB:CC:DD:EE/);
		assert.match(bodyText, /br-iot/);

		const actionsRow = ctx.modals[0].body.at(-1);
		const [ cancelBtn, , confirmBtn ] = actionsRow.children;
		cancelBtn.attrs.click();
		assert.equal(ctx.getHiddenModals(), 1);
		assert.equal(ctx.rpcCalls.filter((c) => c[0] === 'wake').length, 0);

		await confirmBtn.attrs.click();
		assert.equal(ctx.getHiddenModals(), 2);
		assert.deepEqual(ctx.rpcCalls.filter((c) => c[0] === 'wake'), [
			[ 'wake', '02:AA:BB:CC:DD:EE', 'br-iot' ]
		]);
		assert.equal(textOf(status), 'Magic packet sent to 02:AA:BB:CC:DD:EE.');
		assert.equal(status.className, 'u-acts-msg u-ok');
	} finally { ctx.cleanup(); }
});

test('Wake falls back to br-lan and surfaces backend or RPC errors inline', async () => {
	const ctxErr = await setupView({
		wolStatusResponse: { available: true },
		wakeResponse: { ok: false, error: 'WAN interface is not allowed.' }
	});
	try {
		const nodes = ctxErr.view.actions({ mac: '02:AA:BB:CC:DD:EF', display: 'NAS' });
		const status = nodes.at(-1);
		const wakeTile = ctxErr.quickTiles.find((t) => t.label === 'Wake');
		assert.ok(wakeTile);
		wakeTile.fn();
		assert.match(textOf({ children: ctxErr.modals[0].body }), /br-lan/);
		await ctxErr.modals[0].body.at(-1).children.at(-1).attrs.click();
		assert.deepEqual(ctxErr.rpcCalls.filter((c) => c[0] === 'wake'), [
			[ 'wake', '02:AA:BB:CC:DD:EF', 'br-lan' ]
		]);
		assert.equal(textOf(status), 'WAN interface is not allowed.');
		assert.equal(status.className, 'u-acts-msg u-bad');
	} finally { ctxErr.cleanup(); }

	const ctxReject = await setupView({
		wolStatusResponse: { available: true },
		wakeError: new Error('RPC timeout')
	});
	try {
		const nodes = ctxReject.view.actions({ mac: '02:AA:BB:CC:DD:EF', display: 'NAS' });
		const status = nodes.at(-1);
		ctxReject.quickTiles.find((t) => t.label === 'Wake').fn();
		await ctxReject.modals[0].body.at(-1).children.at(-1).attrs.click();
		assert.equal(textOf(status), 'RPC timeout');
		assert.equal(status.className, 'u-acts-msg u-bad');
	} finally { ctxReject.cleanup(); }
});
