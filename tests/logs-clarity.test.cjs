const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { JSDOM } = require('jsdom');

const resources = path.join(__dirname, '../overlay/www/luci-static/resources');
const read = file => fs.readFileSync(path.join(resources, file), 'utf8');
String.prototype.format ||= function (...args) { return this.replace(/%[sd]/g, () => args.shift()); };

function setup(text) {
	const { window } = new JSDOM('<!doctype html><body></body>');
	const { document } = window;
	const E = (name, attrs = {}, children = []) => {
		const el = document.createElement(name);
		for (const [k, v] of Object.entries(attrs || {})) {
			if (typeof v === 'function') el.addEventListener(k, v);
			else if (v != null && v !== false) el.setAttribute(k, v);
		}
		el.append(...[].concat(children).flat(Infinity).filter(x => x != null && x !== false));
		return el;
	};
	const content = (node, children) => node.replaceChildren(...[].concat(children).flat(Infinity).filter(x => x != null));
	const modal = E('div', { class: 'modal' });
	let modalOpen = false;
	const ui = {
		showModal: (title, children) => { modal.replaceChildren(E('h2', {}, [title]), ...children); document.body.appendChild(modal); modalOpen = true; },
		hideModal: () => { modal.remove(); modalOpen = false; }
	};
	class Table {
		constructor(cols, opts) {
			this.cols = cols;
			this.opts = opts;
			this.rows = [];
			this.page = 0;
			this.node = E('div');
			this.foot = E('div');
		}
		update(rows, filtered) { this.rows = rows; this.filtered = filtered; }
		customize() {}
	}
	const cui = {
		Table,
		parseLog: line => {
			const m = /^\w{3} (\w{3}) +(\d+) (\d\d):(\d\d):(\d\d) (\d{4}) (\w+)\.(\w+) ([^:]+?): ?(.*)$/.exec(line);
			if (!m) return null;
			const mon = ['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'].indexOf(m[1]);
			return { t: new Date(+m[6], mon, +m[2], +m[3], +m[4], +m[5]), fac: m[7], prio: m[8], tag: m[9], msg: m[10] };
		},
		search: () => E('div', {}, [E('input', { type: 'search' })]),
		side: children => E('div', {}, children),
		links: items => E('div', {}, items.filter(Boolean).map(([label, fn]) => E('button', { type: 'button', click: fn }, [label]))),
		group: (id, title, body) => E('section', {}, [title, body]),
		check: (name, count, checked, click) => E('label', {}, [E('input', { type: 'checkbox', onchange: ev => click(ev.target.checked) }), `${name} ${count}`]),
		kv: rows => rows.map(([k, v]) => E('p', {}, [`${k}: `, v])),
		downloadCSV: () => {}
	};
	const data = {
		useStyles: async () => {}, poll: () => {}, TIMEOFDAY: {},
		fmtDateTime: () => '12:00', load: async () => ({})
	};
	globalThis.location = { href: '' };
	globalThis.fs = { exec_direct: async () => text };
	cui.logRead = async () => text;
	const env = {
		view: { extend: x => x }, dom: { content }, fs: globalThis.fs, ui, data, cui, E, _: x => x,
		L: { url: p => '/luci/' + p, resolveDefault: (p, f) => Promise.resolve(p).catch(() => f) },
		location: globalThis.location, document
	};
	const view = new Function(...Object.keys(env), read('view/cortex/logs.js'))(...Object.values(env));
	return { view, E, document, window, modal, isModalOpen: () => modalOpen };
}

const line = (time, prog, prio, msg) => `Mon Dec  8 ${time} 2026 daemon.${prio} ${prog}: ${msg}`;

test('repetitive events collapse with a repeat count, expand on demand, and reconcile retained totals', async () => {
	const many = Array.from({ length: 1201 }, (_, i) => line('03:12:45', 'netifd', 'notice', 'No default route present')).join('\n');
	let ctx = setup(many);
	const text = await ctx.view.load();
	const root = ctx.view.render(text);
	assert.match(ctx.view.summary.textContent, /Showing newest 500 of 1201 retained events/);
	assert.match(ctx.view.note.textContent, /newest 500 events/);
	assert.match(ctx.view.note.textContent, /all 1201 retained events/);
	assert.match(ctx.view.note.textContent, /last 1000 lines/);
	assert.equal(ctx.view.table.rows.length, 1);
	const grouped = ctx.view.table.rows[0];
	assert.equal(grouped.count, 1201);
	const cell = ctx.view.msgCell(grouped);
	assert.match(cell.textContent, /No default route present/);
	assert.match(cell.textContent, /1201 repeats/);
	const toggle = cell.querySelector('button');
	assert.equal(toggle.getAttribute('aria-expanded'), 'false');
	toggle.click();
	assert.equal(ctx.view.table.rows.length, 500);
	assert.equal(ctx.view.msgCell(ctx.view.table.rows[0]).querySelector('button').getAttribute('aria-expanded'), 'true');
	assert.match(root.textContent, /Download CSV/);

	const small = [0, 1, 2].map(() => line('03:12:45', 'netifd', 'notice', 'No default route present')).join('\n');
	ctx = setup(small);
	ctx.view.render(await ctx.view.load());
	assert.equal(ctx.view.table.rows.length, 1);
	ctx.view.msgCell(ctx.view.table.rows[0]).querySelector('button').click();
	assert.equal(ctx.view.table.rows.length, 3);
});

test('events show severity text, address family context, related links and modal Escape focus return', async () => {
	const text = [
		line('03:12:45', 'netifd', 'warn', 'IPv6 default route changed'),
		line('03:12:46', 'dnsmasq-dhcp[99]', 'info', 'DHCPv4 ACK for 10.0.0.5')
	].join('\n');
	const ctx = setup(text);
	const root = ctx.view.render(await ctx.view.load());
	const levelCol = ctx.view.table.cols.find(c => c.key === 'level');
	const sev = levelCol.render({ level: 3 });
	assert.match(sev.textContent, /Warning/);
	assert.equal(sev.querySelector('[role=img]').getAttribute('aria-label'), 'Warning');
	assert.ok(root.querySelector('select[aria-label="Severity"]'));
	assert.ok(root.querySelector('select[aria-label="Time range"]'));

	const opener = ctx.E('button', {}, ['opener']);
	ctx.document.body.appendChild(opener);
	opener.focus();
	ctx.view.detail({ event: 'Address assignment', prog: 'dnsmasq-dhcp', facility: 'daemon', level: 2,
		family: 'IPv4', msg: 'DHCPv4 ACK for 10.0.0.5', t: new Date() });
	assert.ok(ctx.isModalOpen());
	assert.match(ctx.modal.textContent, /Address family: IPv4/);
	assert.match(ctx.modal.textContent, /Severity: Notice/);
	const link = ctx.modal.querySelector('a');
	assert.equal(link.getAttribute('href'), '/luci/admin/settings/activity');
	assert.equal(link.textContent, 'DNS Activity');
	ctx.document.dispatchEvent(new ctx.window.KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }));
	assert.equal(ctx.isModalOpen(), false);
	assert.equal(ctx.document.activeElement, opener);

	const buttons = [...ctx.view.render(await ctx.view.load()).querySelectorAll('button')];
	const click = label => buttons.find(b => b.textContent === label).click();
	click('DNS Activity');
	assert.equal(globalThis.location.href, '/luci/admin/settings/activity');
	click('System Log');
	assert.equal(globalThis.location.href, '/luci/admin/status/logs/syslog');
	click('Kernel Log');
	assert.equal(globalThis.location.href, '/luci/admin/status/logs/dmesg');
});
