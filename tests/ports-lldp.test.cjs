// NODE_PATH=.work/tests/node_modules node --test tests/ports-lldp.test.cjs
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { JSDOM } = require('jsdom');

const resources = path.join(__dirname, '../overlay/www/luci-static/resources');
const read = (rel) => fs.readFileSync(path.join(resources, rel), 'utf8');
const tick = async () => { for (let i = 0; i < 6; i++) await new Promise(setImmediate); };

if (!String.prototype.format)
  String.prototype.format = function (...args) { return this.replace(/%[sd]/g, () => args.shift()); };

function makeDom(url = 'https://router.test/admin/ports#ports') {
  const dom = new JSDOM('<!doctype html><body></body>', { url });
  const { window } = dom;
  const { document } = window;
  window.String.prototype.format = String.prototype.format;
  window.matchMedia = () => ({ matches: false, addEventListener() {} });
  window.requestAnimationFrame = () => 0;
  window.HTMLElement.prototype.scrollIntoView = () => {};
  function E(tag, attrs, children = []) {
    const el = document.createElement(tag);
    for (const [key, val] of Object.entries(attrs || {})) {
      if (typeof val === 'function') el.addEventListener(key, val);
      else if (val != null && val !== false) {
        el.setAttribute(key, val === true ? '' : val);
        if (key === 'checked' || key === 'disabled' || key === 'selected') el[key] = val !== false && val != null;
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
  const content = (el, children) => el.replaceChildren(...[children].flat(Infinity).filter(x => x != null && x !== false));
  const svgEl = (tag, attrs) => {
    const el = document.createElementNS('http://www.w3.org/2000/svg', tag);
    for (const [k, v] of Object.entries(attrs || {})) if (v != null) el.setAttribute(k, v);
    return el;
  };
  return { window, document, E, content, svgEl };
}

function makeTable(E, content) {
  return class Table {
    constructor(cols, opts = {}) {
      this.cols = cols; this.opts = opts; this.rows = [];
      this.node = E('div', { class: 'u-tbl-wrap' });
      this.foot = E('div');
      this.status = E('div');
    }
    visible(c) { return c.fixed || !c.hidden; }
    value(c, r) {
      const v = c.value ? c.value(r) : r[c.key];
      return (v == null || v === '') ? null : v;
    }
    update(rows, filtered = false) {
      this.rows = rows; this.filtered = filtered;
      const cols = this.cols.filter((c) => this.visible(c));
      const head = E('tr', {}, cols.map((c) => E('th', { 'data-col': c.key }, [c.title || ''])));
      const body = rows.map((r) => E('tr', { 'data-key': r[this.opts.rowKey || 'id'] }, cols.map((c) => {
        const v = c.render ? c.render(r) : this.value(c, r);
        return E('td', { 'data-col': c.key }, [v == null || v === '' ? '-' : v]);
      })));
      content(this.node, E('table', { class: 'u-tbl' }, [E('thead', {}, head), E('tbody', {}, body)]));
    }
    customize() {}
    select(k) { this.selected = k; }
  };
}

function makePanel(E, content) {
  return class Panel {
    constructor(opts = {}) {
      this.opts = opts; this.node = E('aside'); this.isOpen = false; this.tabs = []; this.active = null;
    }
    open(title, tabs, active) {
      this.title = title; this.tabs = tabs; this.active = active || tabs[0]?.id; this.isOpen = true;
      const t = tabs.find((x) => x.id === this.active) || tabs[0];
      content(this.node, E('div', { 'data-tab': t?.id || '' }, [typeof t?.render === 'function' ? t.render() : '']));
    }
    close() { if (!this.isOpen) return; this.isOpen = false; this.opts.onclose?.(); }
  };
}

function makeCui(env) {
  const { E, content } = env;
  return {
    store: () => null,
    svgEl: env.svgEl,
    icon: () => env.svgEl('svg'),
    client: (c) => E('span', {}, [c.display || c.mac]),
    Table: makeTable(E, content),
    Panel: makePanel(E, content),
    side: (items) => E('div', { class: 'u-side-inline' }, items),
    links: (items) => E('div', {}, items.filter(Boolean).map(([label]) => E('button', {}, [label]))),
    toggle: (label) => E('label', {}, [label]),
    search: () => E('div', {}, [E('input')]),
    group: (id, title, children) => E('div', { 'data-group': id }, [title, ...children]),
    check: (label, count) => E('label', {}, [E('input', { type: 'checkbox' }), label, String(count)]),
    section: (title, body) => E('section', { class: 'u-psec' }, [
      title ? E('div', { class: 'u-psec-t' }, [title]) : '',
      E('div', { class: 'u-psec-b' }, body)
    ]),
    note: (text) => E('p', {}, [text]),
    kv: (rows) => rows.filter((r) => r && r[1] != null && r[1] !== '').map(([k, v]) =>
      E('div', { class: 'u-kv' }, [E('span', {}, [k]), E('span', {}, [v])])),
    card: (children) => E('div', {}, children),
    ident: () => E('div')
  };
}

function baseSnap() {
  return {
    board: { hostname: 'Gateway', model: 'Router', release: { version: '25.12.6' } },
    info: { uptime: 100 },
    ports: [
      {
        device: 'lan1', label: 'LAN 1', role: 'lan', up: true, speed: 1000, duplex: 'full',
        stats: { tx_bytes: 1000, rx_bytes: 2000, tx_errors: 0, rx_errors: 0, tx_dropped: 0, rx_dropped: 0 },
        clients: []
      },
      {
        device: 'lan2', label: 'LAN 2', role: 'lan', up: true, speed: 1000, duplex: 'full',
        stats: { tx_bytes: 500, rx_bytes: 600, tx_errors: 0, rx_errors: 0, tx_dropped: 0, rx_dropped: 0 },
        clients: []
      }
    ],
    radios: [], wifaces: [], clients: [], devices: {}, netcfg: {}
  };
}

function routeTree() {
  return {
    children: {
      admin: {
        children: {
          settings: { children: { accesspoints: { satisfied: true } } }
        }
      }
    }
  };
}

async function mountPorts(opts = {}) {
  const dom = makeDom(opts.url || 'https://router.test/admin/ports#ports');
  const { window, document, E, content, svgEl } = dom;
  const env = { window, document, E, content, svgEl, _: (s) => s };
  const lldpCalls = [];
  const rpcDeclared = [];
  const rpc = {
    declare(spec) {
      rpcDeclared.push(spec);
      return async () => {
        lldpCalls.push(spec);
        if (opts.lldpError) throw opts.lldpError;
        return typeof opts.lldp === 'function' ? opts.lldp() : opts.lldp;
      };
    }
  };
  const apModule = opts.aps ? { snapshot: async () => ({ aps: opts.aps }) } : null;
  const L = {
    url: (...parts) => '/cgi-bin/luci/' + parts.join('/'),
    resolveDefault: (p, fallback) => Promise.resolve(p).catch(() => fallback),
    async require(name) {
      if (name === 'cortex.accesspoints') return apModule;
      throw new Error('missing ' + name);
    }
  };
  const data = {
    svgEl,
    useStyles: async () => {},
    icon: (name) => svgEl('svg', { 'data-icon': name }),
    linkSpeed: (n) => n >= 1000 ? `${n / 1000} GbE` : `${n} Mbps`,
    fmtBytes: (n) => `${n || 0} B`,
    fmtRate: (n) => `${n || 0} bps`,
    ago: () => 'just now',
    rrdPath: (h, d) => `/rrd/${h}/${d}`,
    devStatus: async () => null,
    load: async () => opts.snap || baseSnap(),
    poll: () => {}
  };
  const cui = makeCui(env);
  const chart = { card: () => { const el = E('div'); el.resume = () => {}; return el; }, rrd: async () => null };
  const vui = { fromSnap: () => ({ bridge: { ports: [] } }), summary: () => null, portForm: () => E('div') };
  const ui = { menu: { load: async () => routeTree() } };
  const viewEnv = {
    view: { extend: (o) => o },
    ui, dom: { content }, rpc, data, cui, chart, vui, L, E, _: env._,
    window, document, location: window.location, history: window.history
  };
  const view = Function(...Object.keys(viewEnv), read('view/cortex/ports.js'))(...Object.values(viewEnv));
  const loaded = await view.load();
  const root = view.render(loaded);
  document.body.append(root, view.panel.node);
  await tick();
  return { view, root, document, lldpCalls, rpcDeclared };
}

test('declares cortex.hw lldp RPC and hides Neighbor column & drawer block when unavailable', async () => {
  const { view, root, rpcDeclared } = await mountPorts({
    lldp: { available: false, neighbors: {} }
  });
  assert.deepEqual(rpcDeclared, [{ object: 'cortex.hw', method: 'lldp', expect: {} }]);
  assert.equal(root.querySelector('th[data-col="lldp"]'), null);
  assert.equal(root.textContent.includes('Neighbor'), false);

  view.open('lan1', false, 'overview');
  await tick();
  assert.equal(view.panel.node.textContent.includes('LLDP Neighbor'), false);
});

test('handles cortex.hw lldp RPC failure cleanly with zero clutter', async () => {
  const { view, root } = await mountPorts({
    lldpError: new Error('Object not found')
  });
  assert.equal(root.querySelector('th[data-col="lldp"]'), null);
  view.open('lan1', false, 'overview');
  await tick();
  assert.equal(view.panel.node.textContent.includes('LLDP Neighbor'), false);
});

test('hides Neighbor column when lldp is available but no main-router port has a neighbor', async () => {
  const { root } = await mountPorts({
    lldp: {
      available: true,
      neighbors: {
        eth99: [{ sysname: 'UnrelatedSwitch', port_id: 'p1', port_desc: '', chassis_id: '', sysdescr: '', mgmt_ips: [], capabilities: [] }]
      }
    }
  });
  assert.equal(root.querySelector('th[data-col="lldp"]'), null);
});

test('renders Neighbor column and Port Detail Overview LLDP Neighbor block safely', async () => {
  const { view, root } = await mountPorts({
    lldp: {
      available: true,
      neighbors: {
        lan1: [{
          sysname: 'switch-core',
          sysdescr: 'Cisco IOS C2960X',
          chassis_id: 'aa:bb:cc:dd:ee:ff',
          port_id: 'Gi1/0/1',
          port_desc: 'Uplink',
          mgmt_ips: ['192.168.1.2', 'fe80::1'],
          capabilities: ['Bridge', 'Router']
        }],
        lan2: [{
          sysname: '',
          sysdescr: '',
          chassis_id: '<img src=x onerror=alert(1)>',
          port_id: 'eth0',
          port_desc: 'eth0',
          mgmt_ips: [],
          capabilities: []
        }]
      }
    }
  });

  const th = root.querySelector('th[data-col="lldp"]');
  assert.ok(th, 'Neighbor column header should exist');
  assert.equal(th.textContent, 'Neighbor');

  const lan1Cell = root.querySelector('tr[data-key="lan1"] td[data-col="lldp"]');
  assert.ok(lan1Cell);
  assert.match(lan1Cell.textContent, /switch-core/);
  assert.match(lan1Cell.textContent, /Gi1\/0\/1 · Uplink/);

  // Fallback to chassis_id when sysname is empty, and render HTML payloads strictly as text nodes.
  const lan2Cell = root.querySelector('tr[data-key="lan2"] td[data-col="lldp"]');
  assert.ok(lan2Cell);
  assert.equal(lan2Cell.querySelector('img'), null, 'must never interpret LLDP fields as HTML');
  assert.match(lan2Cell.textContent, /<img src=x onerror=alert\(1\)>/);
  assert.match(lan2Cell.textContent, /eth0/);
  assert.equal(lan2Cell.textContent.includes('eth0 · eth0'), false, 'must not duplicate identical port_id and port_desc');

  // Port Detail Overview tab for lan1 shows all populated fields.
  view.open('lan1', false, 'overview');
  await tick();
  const panelText = view.panel.node.textContent;
  assert.match(panelText, /LLDP Neighbor/);
  assert.match(panelText, /System Name.*switch-core/);
  assert.match(panelText, /Remote Port.*Gi1\/0\/1 · Uplink/);
  assert.match(panelText, /Management IP.*192\.168\.1\.2, fe80::1/);
  assert.match(panelText, /Chassis ID.*aa:bb:cc:dd:ee:ff/);
  assert.match(panelText, /Capabilities.*Bridge, Router/);
  assert.match(panelText, /Description.*Cisco IOS C2960X/);

  // Port Detail Overview tab for lan2 omits empty fields (System Name, Management IP, Capabilities, Description).
  view.open('lan2', false, 'overview');
  await tick();
  const lan2Panel = view.panel.node.textContent;
  assert.match(lan2Panel, /LLDP Neighbor/);
  assert.match(lan2Panel, /Remote Port.*eth0/);
  assert.match(lan2Panel, /Chassis ID.*<img src=x onerror=alert\(1\)>/);
  assert.equal(view.panel.node.querySelector('img'), null);
  assert.equal(lan2Panel.includes('System Name'), false);
  assert.equal(lan2Panel.includes('Management IP'), false);
  assert.equal(lan2Panel.includes('Capabilities'), false);
  assert.equal(lan2Panel.includes('Description'), false);
});

test('renders multiple LLDP neighbors on one port in table and Port Detail drawer', async () => {
  const { view, root } = await mountPorts({
    lldp: {
      available: true,
      neighbors: {
        lan1: [
          {
            sysname: 'sw-edge',
            sysdescr: '',
            chassis_id: '00:11:22:33:44:55',
            port_id: 'Gi0/1',
            port_desc: '',
            mgmt_ips: ['192.168.1.3'],
            capabilities: ['Bridge']
          },
          {
            sysname: 'voip-phone',
            sysdescr: 'Desk Phone',
            chassis_id: '00:11:22:33:44:66',
            port_id: 'eth0',
            port_desc: '',
            mgmt_ips: [],
            capabilities: ['Tel']
          }
        ]
      }
    }
  });

  const cell = root.querySelector('tr[data-key="lan1"] td[data-col="lldp"]');
  assert.match(cell.textContent, /sw-edge \+1/);

  view.open('lan1', false, 'overview');
  await tick();
  const text = view.panel.node.textContent;
  assert.match(text, /LLDP Neighbor 1/);
  assert.match(text, /sw-edge/);
  assert.match(text, /LLDP Neighbor 2/);
  assert.match(text, /voip-phone/);
  assert.match(text, /Desk Phone/);
});

test('does NOT leak main-router LLDP neighbors onto paired AP ports with matching port names', async () => {
  const { view, root } = await mountPorts({
    lldp: {
      available: true,
      neighbors: {
        lan1: [{
          sysname: 'MainRouterSwitch',
          sysdescr: 'Main-only switch',
          chassis_id: 'aa:bb:cc:dd:ee:01',
          port_id: 'Gi1/0/24',
          port_desc: 'Router Link',
          mgmt_ips: ['192.168.1.2'],
          capabilities: ['Bridge']
        }]
      }
    },
    aps: [
      {
        id: 'ap-office',
        name: 'Office AP',
        online: true,
        pending: false,
        ports: [
          { device: 'lan1', label: 'LAN 1', up: true, speed: 1000, duplex: 'full', rx_bytes: 10, tx_bytes: 20 }
        ]
      }
    ]
  });

  // Main router shows Neighbor column and MainRouterSwitch.
  assert.ok(root.querySelector('th[data-col="lldp"]'));
  assert.match(root.textContent, /MainRouterSwitch/);

  // Switch to paired AP whose port is ALSO named `lan1`.
  view.setScope('ap-office');
  await tick();
  assert.equal(root.querySelector('th[data-col="lldp"]'), null, 'AP port table must not show main-router Neighbor column');
  assert.equal(root.textContent.includes('MainRouterSwitch'), false, 'AP table must never leak main-router LLDP neighbor');
  assert.equal(root.textContent.includes('Gi1/0/24'), false);

  // Opening AP `lan1` port drawer must not show main-router LLDP neighbor.
  view.open('lan1', false, 'overview');
  await tick();
  assert.equal(view.panel.node.textContent.includes('MainRouterSwitch'), false);
  assert.equal(view.panel.node.textContent.includes('LLDP Neighbor'), false);
  assert.match(view.panel.node.textContent, /AP port · Read only/);

  // Switching back to Main restores main-router LLDP display.
  view.setScope(null);
  await tick();
  assert.ok(root.querySelector('th[data-col="lldp"]'));
  assert.match(root.textContent, /MainRouterSwitch/);
});
