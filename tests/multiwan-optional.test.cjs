// NODE_PATH=.work/tests/node_modules node --test tests/multiwan-optional.test.cjs
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { JSDOM } = require('jsdom');

const resources = path.join(__dirname, '../overlay/www/luci-static/resources');
const internetSrc = fs.readFileSync(path.join(resources, 'view/cortex/set/internet.js'), 'utf8');
const multiwanSrc = fs.readFileSync(path.join(resources, 'cortex/multiwan.js'), 'utf8');
const tick = () => new Promise((r) => setImmediate(r));

function format(...args) {
  return this.replace(/%[sd]/g, () => args.shift());
}
String.prototype.format ||= format;

function makeDom(hash = '') {
  const dom = new JSDOM('<!doctype html><body></body>', { url: `https://router.test/admin/settings/internet${hash}` });
  const { window } = dom;
  const { document } = window;
  window.matchMedia = () => ({ matches: true, addEventListener() {} });
  window.requestAnimationFrame = (fn) => { fn(); return 0; };
  window.String.prototype.format = format;
  function E(tag, attrs, children = []) {
    const el = document.createElement(tag);
    for (const [key, val] of Object.entries(attrs || {})) {
      if (typeof val === 'function') el.addEventListener(key, val);
      else if (val != null && val !== false) el.setAttribute(key, val);
    }
    el.append(...[children].flat(Infinity).filter((x) => x != null && x !== false));
    return el;
  }
  return { window, document, E };
}

async function mountInternet({ present = false, malformed = false, statusData = null, setImpl = null, hash = '' } = {}) {
  const { window, document, E } = makeDom(hash);
  const calls = { required: [], uciLoad: [], rpc: [], wanSave: [] };

  const rpc = {
    declare: ({ object, method }) => (...args) => {
      calls.rpc.push([object, method, ...args]);
      if (object === 'cortex.multiwan' && method === 'status') {
        if (typeof statusData === 'function') return Promise.resolve().then(() => statusData());
        return Promise.resolve(statusData);
      }
      if (object === 'cortex.multiwan' && method === 'set') {
        return setImpl ? Promise.resolve().then(() => setImpl(...args)) : Promise.resolve({ ok: true });
      }
      return Promise.resolve({});
    },
  };
  const dom = {
    content: (el, children) => el.replaceChildren(...[children].flat(Infinity).filter((x) => x != null && x !== false)),
  };
  const data = {
    load: async () => ({ board: { hostname: 'router' }, uplink: { iface: { interface: 'wan' } }, ports: [] }),
    isp: async () => ({ enabled: false }),
    icon: (name) => E('span', { class: `icon-${name}` }),
    netLabel: (n) => n === 'wan' ? 'WAN' : n.toUpperCase(),
    fmtDuration: (s) => `${s}s`,
    splitList: (s) => String(s || '').split(/[,\s]+/).filter(Boolean),
    IP4: /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/,
    isLinkLocal: () => false,
    rrdPath: () => '',
    fmtMbit: (v) => `${v} Mbit/s`,
    linkSpeed: (v) => `${v}`,
  };
  const set = {
    PROTO_LABEL: { dhcp: 'DHCP', static: 'Static IP' },
    EDITABLE_PROTO: ['dhcp', 'static'],
    useStyles: async () => {},
    quiet: async (p, fb) => { try { return await p; } catch { return fb; } },
    ifaces: async () => [
      { interface: 'wan', up: true, device: 'eth0', 'ipv4-address': [{ address: '1.0.0.2' }] },
      { interface: 'wan2', up: true, device: 'eth1', 'ipv4-address': [{ address: '2.0.0.2' }] },
    ],
    ports: async () => [{ device: 'eth0' }, { device: 'eth1' }],
    loadOpt: async () => [],
    chip: (text, cls) => E('span', { class: `chip ${cls || ''}` }, [text]),
    status: (ok, text) => E('span', { class: ok ? 'status-up' : 'status-down' }, [text]),
    box: (title, _icon, body) => E('section', { class: 'u-box' }, [E('h3', {}, [title]), body]),
    table: (cols, rows, onClick, empty) => {
      if (!rows.length) return E('div', { class: 'empty' }, [empty || '']);
      return E('table', {}, [
        E('tbody', {}, rows.map((r) => E('tr', { click: onClick ? () => onClick(r) : null },
          cols.map(([, fn]) => E('td', {}, [fn(r)]))))),
      ]);
    },
    info: (text) => E('div', { class: 'u-info' }, [text]),
    links: () => E('div'),
    editor: (o) => E('div', { class: 'u-editor' }, [
      E('button', { type: 'button', class: 'fake-save', click: () => o.save({ proto: 'dhcp', device: 'eth0' }) }, ['Apply']),
    ]),
  };
  const uci = {
    load: async (names) => { calls.uciLoad.push(names); },
    sections: () => [],
    get: () => null,
  };
  const wan = {
    wanZone: () => null,
    wans: () => [
      { '.name': 'wan', proto: 'dhcp', device: 'eth0', metric: '10' },
      { '.name': 'wan2', proto: 'static', device: 'eth1', metric: '20' },
    ],
    bridge: () => null,
    downWhy: () => null,
    baseDev: (d) => d || '',
    remove: () => {},
  };
  const wanform = {
    have: { sqm: false },
    load: async () => {},
    portLabel: (d) => d,
    build: () => ({ form: {}, before: { proto: 'dhcp' } }),
    save: (...args) => { calls.wanSave.push(args); },
    removeExtras: () => {},
  };
  const cui = {
    drawer: (_title, renderFn) => {
      const node = renderFn(() => {});
      document.body.append(node);
    },
  };

  let multiwanMod = null;
  if (present) {
    if (malformed) {
      multiwanMod = { broken: true };
    } else {
      const mEnv = { baseclass: { extend: (o) => o }, dom, rpc, data, E, window, document, _: (s) => s };
      multiwanMod = Function(...Object.keys(mEnv), multiwanSrc)(...Object.values(mEnv));
    }
  }

  const L = {
    url: (p) => '/' + p,
    toArray: (v) => Array.isArray(v) ? v : (v ? [v] : []),
    resolveDefault: (p, fb) => Promise.resolve(p).catch(() => fb),
    env: { apply_rollback: 90 },
    require: (name) => {
      calls.required.push(name);
      if (name === 'cortex.multiwan') {
        return present
          ? Promise.resolve(multiwanMod)
          : Promise.reject(new Error(`HTTP error 404 while loading class file "${name}"`));
      }
      return Promise.reject(new Error(`optional module "${name}" absent`));
    },
  };
  window.L = L;

  const view = { extend: (o) => o };
  const env = {
    view, dom, uci, data, set,
    vui: { wanGuard: () => null },
    wan, wanform,
    chart: { rrd: async () => null },
    cui,
    ui: { menu: { load: async () => ({}) }, changes: { init() {} } },
    rpc, L, E, _: (s) => s,
    window, document,
    location: window.location,
    history: window.history,
    requestAnimationFrame: window.requestAnimationFrame,
  };
  const page = Function(...Object.keys(env), internetSrc)(...Object.values(env));
  const loaded = await page.load();
  const root = page.render(loaded);
  document.body.append(root);
  return { page, root, calls, window, document };
}

test('internet.js has no top-level cortex.multiwan require and degrades cleanly when absent', async () => {
  assert.doesNotMatch(internetSrc, /^'require cortex\.multiwan\b/m);

  const { root, calls } = await mountInternet({ present: false });
  assert.ok(calls.required.includes('cortex.multiwan'));
  assert.equal(root.querySelector('#u-multiwan'), null);
  assert.equal(root.textContent.includes('WAN Failover'), false);
  assert.equal(calls.rpc.some(([obj]) => obj === 'cortex.multiwan'), false);
  assert.equal(calls.uciLoad.flat().includes('cortex-multiwan'), false);

  // Core WAN table & UCI staging via drawer still work
  const wanRow = root.querySelector('tbody tr');
  assert.ok(wanRow);
  wanRow.click();
  const applyBtn = root.ownerDocument.querySelector('.fake-save');
  assert.ok(applyBtn);
  applyBtn.click();
  assert.equal(calls.wanSave.length, 1);
  assert.equal(calls.wanSave[0][0], 'wan');
});

test('internet.js renders WAN Failover, shows probe RTT for backup WAN, and reloads on save', async () => {
  let mode = 'failover';
  let statusCalls = 0;
  const { root, calls, window } = await mountInternet({
    present: true,
    statusData: () => {
      statusCalls++;
      return {
        running: mode === 'failover',
        mode,
        targets: ['1.1.1.1', '8.8.8.8'],
        interval: 10,
        down: 3,
        up: 3,
        steering: mode === 'failover',
        active: mode === 'failover' ? 'wan' : null,
        conflicts: [],
        wans: [
          { name: 'wan', priority: 1, enabled: true, exists: true, up: true, healthy: true, rtt: 11.2, share: mode === 'failover' ? 100 : 0 },
          { name: 'wan2', priority: 2, enabled: true, exists: true, up: true, healthy: true, rtt: 26.8, share: 0 },
        ],
        candidates: [],
      };
    },
    setImpl: (nextMode) => {
      mode = nextMode;
      return { ok: true };
    },
  });

  const box = root.querySelector('#u-multiwan');
  assert.ok(box);
  assert.match(box.textContent, /WAN Failover/);
  assert.match(box.textContent, /Active WAN: WAN/);
  // Backup WAN (non-uplink) shows its probe RTT in the main WAN table
  assert.match(root.textContent, /27 ms/);

  // Turn failover off through the UI and verify RPC + re-render
  const modeSel = box.querySelector('select[aria-label="Failover Mode"]');
  modeSel.value = 'off';
  modeSel.dispatchEvent(new window.Event('change'));
  box.querySelector('button.cbi-button-action').click();
  await tick();
  await tick();

  assert.ok(calls.rpc.some(([o, m, arg0]) => o === 'cortex.multiwan' && m === 'set' && arg0 === 'off'));
  assert.equal(statusCalls, 2);
  assert.match(root.querySelector('#u-multiwan').textContent, /Off\. Traffic follows interface route metrics/);
});

test('internet.js tolerates malformed multiwan module or rejected status RPC', async () => {
  const m1 = await mountInternet({ present: true, malformed: true });
  assert.equal(m1.root.querySelector('#u-multiwan'), null);
  assert.equal(m1.calls.rpc.some(([o]) => o === 'cortex.multiwan'), false);

  const m2 = await mountInternet({
    present: true,
    statusData: () => Promise.reject(new Error('rpcd offline')),
  });
  assert.equal(m2.root.querySelector('#u-multiwan'), null);
});
