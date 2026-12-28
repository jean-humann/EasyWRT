// NODE_PATH=.work/tests/node_modules node --test tests/ap-helper-v2-ui.test.cjs
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { JSDOM } = require('jsdom');

const resources = path.join(__dirname, '../overlay/www/luci-static/resources');
const format = function (...args) {
  let i = 0;
  return this.replace(/%[sd]/g, () => args[i++]);
};
String.prototype.format ||= format;

function makeDom(url = 'https://router.test/admin/devices') {
  const dom = new JSDOM('<!doctype html><body></body>', { url });
  const { window } = dom;
  const { document } = window;
  window.String.prototype.format = format;
  function E(tag, attrs, children = []) {
    const el = document.createElement(tag);
    for (const [key, val] of Object.entries(attrs || {})) {
      if (typeof val === 'function') el.addEventListener(key, val);
      else if (val != null) el.setAttribute(key, val);
    }
    el.append(...[children].flat(Infinity).filter(x => x != null && x !== false));
    return el;
  }
  return { window, document, E };
}

async function loadDevices({ withAp = true, writable = true, ap = null } = {}) {
  const { window, document, E } = makeDom();
  const kicked = [];
  let modal = null;
  const apMod = withAp ? {
    snapshot: async () => ({ aps: ap ? [ap] : [], ready: true, inventory: true }),
    kickClient: async (apMac, clientMac) => { kicked.push([apMac, clientMac]); return { ok: true, kicked: true }; }
  } : null;
  const ui = {
    menu: { load: async () => ({ children: { admin: { children: { settings: { children:
      withAp ? { accesspoints: { satisfied: true, readonly: !writable } } : {} } } } } }) },
    showModal: (title, body) => { modal = E('div', { 'data-title': title }, body); },
    hideModal: () => { modal = null; }
  };
  const L = {
    url: s => '/' + s,
    require: async (name) => name === 'cortex.accesspoints' ? apMod : null
  };
  const data = {
    BAND: { '2g': '2.4 GHz', '5g': '5 GHz', '6g': '6 GHz' },
    useStyles: async () => {},
    load: async () => ({ board: { hostname: 'Gateway' }, clients: [], radios: [], ports: [], devices: {} }),
    fmtBytes: String, fmtDuration: String, linkSpeed: n => n ? `${n} Mb/s` : null,
    ago: t => `${t}s ago`, signalLevel: () => ({ word: 'Good', tone: 'ok' })
  };
  const cui = {
    section: (title, body) => E('section', {}, [title ? E('h3', {}, [title]) : '', body]),
    kv: rows => rows.filter(r => r[1] != null).map(([k, v]) => E('div', {}, [k, ': ', v])),
    note: t => E('p', {}, [t])
  };
  const source = fs.readFileSync(path.join(resources, 'view/cortex/devices.js'), 'utf8');
  const view = Function('view', 'ui', 'releases', 'dom', 'data', 'cui', 'chart', 'uci', 'set', 'vui', '_', 'L', 'E', 'window', 'document', source)(
    { extend: x => x }, ui, {}, { content: (el, c) => el.replaceChildren(...[c].flat(Infinity).filter(Boolean)) },
    data, cui, {}, {}, {}, {}, s => s, L, E, window, document);
  const snap = await view.load();
  view.snap = snap;
  return { view, snap, kicked, getModal: () => modal };
}

test('devices.js enables Disconnect on CTL 2 AP and calls kickClient on confirm', async () => {
  const ap = {
    id: '02aabbccddee', mac: '02:AA:BB:CC:DD:EE', name: 'Office AP', address: '192.168.1.5', port: 22,
    source: 'native', online: true, manage: true, ctl: 2, radios: [], ports: [],
    clients: [{ mac: '02:11:22:33:44:55', name: 'Phone', ssid: 'Office', channel: 6, signal: -55 }]
  };
  const { view, kicked, getModal } = await loadDevices({ withAp: true, writable: true, ap });
  const sections = view.apOverview({ id: 'ap:' + ap.id, ap, online: true, name: ap.name, ip: ap.address });
  const clientsSection = sections[2];
  const btn = [...clientsSection.querySelectorAll('button')].find(b => b.textContent === 'Disconnect');
  assert.ok(btn, 'Disconnect button missing on CTL 2 AP');
  assert.equal(btn.disabled, false);
  assert.equal(clientsSection.textContent.includes('helper (v2)'), false);

  btn.click();
  const modal = getModal();
  assert.ok(modal);
  assert.match(modal.getAttribute('data-title'), /Disconnect Phone/);
  const confirmBtn = [...modal.querySelectorAll('button')].find(b => b.textContent === 'Disconnect');
  confirmBtn.click();
  await new Promise(r => setImmediate(r));
  assert.deepEqual(kicked, [['02:AA:BB:CC:DD:EE', '02:11:22:33:44:55']]);
});

test('devices.js disables Disconnect with helper v2 prompt on CTL 1 AP', async () => {
  const ap = {
    id: '02aabbccddee', mac: '02:AA:BB:CC:DD:EE', name: 'Legacy AP', address: '192.168.1.6', port: 22,
    source: 'native', online: true, manage: true, ctl: 1, radios: [], ports: [],
    clients: [{ mac: '02:11:22:33:44:55', name: 'Phone', ssid: 'Office', channel: 6, signal: -55 }]
  };
  const { view, kicked } = await loadDevices({ withAp: true, writable: true, ap });
  const sections = view.apOverview({ id: 'ap:' + ap.id, ap, online: true, name: ap.name, ip: ap.address });
  const clientsSection = sections[2];
  const btn = [...clientsSection.querySelectorAll('button')].find(b => b.textContent === 'Disconnect');
  assert.ok(btn, 'Disabled Disconnect button missing on CTL 1 AP');
  assert.equal(btn.disabled, true);
  assert.match(btn.getAttribute('title'), /helper \(v2\)/i);
  assert.match(clientsSection.textContent, /helper \(v2\)/i);
  btn.click();
  assert.deepEqual(kicked, []);
});

test('devices.js has zero bleed when easywrt-multiap is absent', async () => {
  const { view, snap } = await loadDevices({ withAp: false });
  assert.equal(view.apRoute, false);
  assert.equal(view.manageAPs, false);
  assert.deepEqual(snap.aps, []);
});

async function loadClientsActions({ withAp = true, apWritable = true, ap = null, localClient = null } = {}) {
  const { window, document, E } = makeDom('https://router.test/admin/clients');
  const kicked = [];
  const localKicked = [];
  let modal = null;
  const apMod = withAp ? {
    snapshot: async () => ({ aps: ap ? [ap] : [], ready: true, inventory: true }),
    kickClient: async (apMac, clientMac) => { kicked.push([apMac, clientMac]); return { ok: true, kicked: true }; }
  } : null;
  const ui = {
    menu: { load: async () => ({ children: { admin: { children: {
      clients: { satisfied: true, readonly: false },
      ports: { satisfied: true },
      network: { children: { dhcp: { satisfied: true, readonly: false } } },
      settings: { children: {
        wifi: { satisfied: true },
        ...(withAp ? { accesspoints: { satisfied: true, readonly: !apWritable } } : {})
      } }
    } } } }) },
    showModal: (title, body) => { modal = E('div', { 'data-title': title }, body); },
    hideModal: () => { modal = null; },
    changes: { init: async () => {} }
  };
  const L = {
    url: s => '/' + s,
    toArray: v => Array.isArray(v) ? v : (v ? [v] : []),
    require: async (name) => name === 'cortex.accesspoints' ? apMod : null
  };
  const data = {
    CLASS_GROUP: {}, IP4: /^\d+\.\d+\.\d+\.\d+$/, HOSTNAME: /^[a-z0-9-]+$/i,
    useStyles: async () => {}, poll() {}, experience: () => 'Good',
    load: async () => ({ board: { hostname: 'Gateway' }, clients: localClient ? [localClient] : [] }),
    kick: async (ifname, mac) => { localKicked.push([ifname, mac]); }
  };
  const quickCalls = [];
  const cui = {
    section: (title, body) => E('section', {}, [title ? E('h3', {}, [title]) : '', body]),
    quick: (icon, label, fn, disabled, why) => {
      quickCalls.push({ label, fn, disabled, why });
      return E('button', { type: 'button', disabled: disabled ? '' : null, title: why || null, click: () => !disabled && fn() }, [label]);
    },
    danger: () => E('div')
  };
  const uci = { sections: () => [], save: async () => {} };
  const source = fs.readFileSync(path.join(resources, 'view/cortex/clients.js'), 'utf8');
  const view = Function('view', 'dom', 'uci', 'ui', 'data', 'cui', 'rpc', 'fs', 'chart', '_', 'L', 'E', 'window', 'document', source)(
    { extend: x => x }, { content: (el, c) => el.replaceChildren(...[c].flat(Infinity).filter(Boolean)) },
    uci, ui, data, cui, { declare: () => () => {} }, {}, {}, s => s, L, E, window, document);
  const snap = await view.load();
  view.snap = snap;
  return { view, snap, quickCalls, kicked, localKicked, getModal: () => modal };
}

test('clients.js enables remote Disconnect for CTL 2 AP clients and prompts helper v2 for CTL 1', async () => {
  const apV2 = {
    id: '02aabbccddee', mac: '02:AA:BB:CC:DD:EE', name: 'Office AP', online: true, manage: true, ctl: 2,
    clients: [{ mac: '02:11:22:33:44:55', name: 'Phone', ssid: 'Office', channel: 6, signal: -55 }]
  };
  let ctx = await loadClientsActions({ withAp: true, apWritable: true, ap: apV2 });
  ctx.view.actions(ctx.snap.clients[0]);
  assert.equal(ctx.quickCalls[0].disabled, false);
  assert.equal(ctx.quickCalls[0].why, null);
  ctx.quickCalls[0].fn();
  const confirmBtn = [...ctx.getModal().querySelectorAll('button')].find(b => b.textContent === 'Disconnect');
  confirmBtn.click();
  await new Promise(r => setImmediate(r));
  assert.deepEqual(ctx.kicked, [['02:AA:BB:CC:DD:EE', '02:11:22:33:44:55']]);

  const apV1 = { ...apV2, ctl: 1 };
  ctx = await loadClientsActions({ withAp: true, apWritable: true, ap: apV1 });
  ctx.view.actions(ctx.snap.clients[0]);
  assert.equal(ctx.quickCalls[0].disabled, true);
  assert.match(ctx.quickCalls[0].why, /helper \(v2\)/i);
});

test('clients.js keeps local Disconnect working with zero AP bleed when easywrt-multiap is absent', async () => {
  const local = {
    mac: '02:22:33:44:55:66', display: 'Laptop', online: true,
    wireless: { iface: { ifname: 'wlan0', ssid: 'Home' }, sta: {} }
  };
  const ctx = await loadClientsActions({ withAp: false, localClient: local });
  ctx.view.actions(ctx.snap.clients[0]);
  assert.equal(ctx.quickCalls[0].disabled, false);
  ctx.quickCalls[0].fn();
  const confirmBtn = [...ctx.getModal().querySelectorAll('button')].find(b => b.textContent === 'Disconnect');
  confirmBtn.click();
  await new Promise(r => setImmediate(r));
  assert.deepEqual(ctx.localKicked, [['wlan0', '02:22:33:44:55:66']]);
  assert.deepEqual(ctx.kicked, []);
});

test('set/accesspoints.js prompts helper v2 upgrade only for CTL 1 managed APs', () => {
  const source = fs.readFileSync(path.join(resources, 'view/cortex/set/accesspoints.js'), 'utf8');
  const runManage = (ap) => {
    let modal;
    const E = (tag, attrs = {}, children = []) => ({ tag, value: '', checked: false, ...attrs, style: {}, children });
    const set = { links: () => [], box: () => [], status: (_, t) => t,
      table: (cols, rows) => rows.map(row => cols.map(([, render]) => render(row))) };
    const ui = { showModal: (_, body) => { modal = body; }, hideModal: () => { modal = null; } };
    const snap = { inventory: true, ready: true, aps: [ap], candidates: [] };
    const view = Function('view', 'ui', 'dom', 'set', 'accesspoints', 'E', '_', 'L', source)(
      { extend: v => v }, ui, { content: (n, c) => { n.children = c; } }, set, { snapshot: async () => snap }, E, s => s, { url: s => s });
    const page = view.render([null, snap]);
    const walk = n => Array.isArray(n) ? n.flatMap(walk) : [n, ...(n?.children ? walk(n.children) : [])];
    walk(page).find(n => n?.tag === 'button' && n.children?.[0] === 'Manage').click();
    return JSON.stringify(modal);
  };
  const base = { mac: '02:11:22:33:44:55', name: 'Office', address: '192.168.1.2', source: 'native', online: true, manage: true };
  assert.match(runManage({ ...base, ctl: 1 }), /Helper v2 is available/);
  assert.doesNotMatch(runManage({ ...base, ctl: 2 }), /Helper v2 is available/);
});
