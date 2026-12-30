const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { JSDOM } = require('jsdom');

const resources = path.join(__dirname, '../overlay/www/luci-static/resources');
const read = file => fs.readFileSync(path.join(resources, file), 'utf8');

test('Dashboard Widgets drawer is a labeled modal dialog with focus trap, Escape and focus restore', () => {
	const { window } = new JSDOM('<!doctype html><body></body>');
	const { document } = window;
	const E = (name, attrs = {}, children = []) => {
		const el = document.createElement(name);
		for (const [k, v] of Object.entries(attrs || {})) {
			if (typeof v === 'function') el.addEventListener(k, v);
			else if (v != null) el.setAttribute(k, v);
		}
		el.append(...[].concat(children).flat(Infinity).filter(x => x != null));
		return el;
	};
	const content = (node, children) => node.replaceChildren(...[].concat(children).flat(Infinity).filter(x => x != null));
	class Panel {
		constructor(opts) {
			this.opts = opts;
			this.title = E('div');
			this.body = E('div');
			this.closeButton = E('button', { type: 'button', class: 'u-iconbtn u-pnl-x', 'aria-label': 'Close', click: () => this.close() });
			this.node = E('aside', { class: 'u-pnl', 'aria-hidden': 'true' }, [this.closeButton, this.title, this.body]);
			document.body.appendChild(this.node);
			document.addEventListener('keydown', ev => { if (ev.key === 'Escape' && this.isOpen) this.close(); });
			this.isOpen = false;
		}
		open(title, tabs, active) {
			this.tabs = tabs;
			this.active = active;
			this.title.textContent = title;
			this.draw();
			this.isOpen = true;
			this.node.setAttribute('aria-hidden', 'false');
		}
		draw() {
			const tab = this.tabs.find(t => t.id === this.active) || this.tabs[0];
			content(this.body, tab.render());
		}
		close() {
			if (!this.isOpen) return;
			this.isOpen = false;
			this.node.setAttribute('aria-hidden', 'true');
			this.opts.onclose?.();
		}
	}
	const env = {
		baseclass: { extend: x => x }, E, L: { url: x => x }, _: x => x, window, document,
		dom: { content },
		data: { BAND: {}, svgEl: (name, attrs) => E(name, attrs) },
		cui: { Panel, icon: () => E('svg'), store: () => null, section: (title, children) => E('div', {}, children), note: text => E('p', {}, [text]) },
		recognition: {}, dnsActivity: {}, rpc: { declare: () => async () => ({}) },
		marks: {}, brands: {}
	};
	const widgets = new Function(...Object.keys(env), read('cortex/dashw.js'))(...Object.values(env));
	const trigger = E('button', { id: 'u-dash-widgets', type: 'button', 'aria-controls': 'u-dashw-panel', 'aria-expanded': 'false' });
	document.body.appendChild(trigger);
	trigger.focus();

	const view = { snap: { clients: [], radios: [] }, widgets: E('div'), activityAvailable: false, trafficAvailable: false };
	widgets.customize(view);

	const panel = document.getElementById('u-dashw-panel');
	assert.ok(panel);
	assert.equal(panel.getAttribute('role'), 'dialog');
	assert.equal(panel.getAttribute('aria-modal'), 'true');
	const labelId = panel.getAttribute('aria-labelledby');
	assert.ok(labelId && document.getElementById(labelId));
	assert.equal(trigger.getAttribute('aria-expanded'), 'true');
	assert.equal(document.activeElement, panel.querySelector('.u-pnl-x'));

	const focusables = () => [...panel.querySelectorAll('button, input, select, a[href], [tabindex]:not([tabindex="-1"])')]
		.filter(el => !el.disabled && !el.hidden);
	const inputs = [...panel.querySelectorAll('input[type=checkbox]')];
	assert.ok(inputs.length > 0);
	for (const input of inputs) assert.ok(input.getAttribute('aria-label') || input.closest('label')?.textContent.trim());
	assert.equal(focusables()[0], panel.querySelector('.u-pnl-x'), 'Close is early in tab order');

	const last = focusables()[focusables().length - 1];
	last.focus();
	document.dispatchEvent(new window.KeyboardEvent('keydown', { key: 'Tab', bubbles: true, cancelable: true }));
	assert.equal(document.activeElement, focusables()[0], 'Tab wraps from last to first');
	document.dispatchEvent(new window.KeyboardEvent('keydown', { key: 'Tab', shiftKey: true, bubbles: true, cancelable: true }));
	assert.equal(document.activeElement, last, 'Shift+Tab wraps from first to last');

	panel.querySelector('.u-pnl-x').focus();
	document.dispatchEvent(new window.KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }));
	assert.equal(trigger.getAttribute('aria-expanded'), 'false');
	assert.equal(document.activeElement, trigger, 'focus returns to the trigger');

	const dashboard = read('view/cortex/dashboard.js');
	assert.match(dashboard, /'aria-controls': 'u-dashw-panel'/);
	assert.match(dashboard, /'aria-expanded': 'false'/);
});
