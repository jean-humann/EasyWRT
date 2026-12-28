// NODE_PATH=.work/tests/node_modules node --test tests/multiwan.test.cjs
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { JSDOM } = require('jsdom');

const resources = path.join(__dirname, '../overlay/www/luci-static/resources');
const source = fs.readFileSync(path.join(resources, 'cortex/multiwan.js'), 'utf8');
const tick = () => new Promise((r) => setImmediate(r));

function format(...args) {
  return this.replace(/%[sd]/g, () => args.shift());
}
String.prototype.format ||= format;

function makeDom() {
  const dom = new JSDOM('<!doctype html><body></body>', { url: 'https://router.test/admin/settings/internet' });
  const { window } = dom;
  const { document } = window;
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

function loadMultiwan({ status, setImpl } = {}) {
  const { window, document, E } = makeDom();
  const calls = [];
  const impl = {
    status: status || (() => Promise.resolve({ mode: 'off', wans: [], candidates: [] })),
    set: setImpl || (() => Promise.resolve({ ok: true })),
  };
  const rpc = {
    declare: ({ object, method }) => {
      calls.push(['declare', object, method]);
      return (...args) => {
        calls.push(['call', object, method, ...args]);
        return Promise.resolve().then(() => impl[method](...args));
      };
    },
  };
  const dom = {
    content: (el, children) => el.replaceChildren(...[children].flat(Infinity).filter((x) => x != null && x !== false)),
  };
  const data = {
    icon: (name) => E('span', { class: `icon-${name}` }),
    netLabel: (n) => n === 'wan' ? 'WAN' : n.toUpperCase(),
    splitList: (s) => String(s || '').split(/[,\s]+/).filter(Boolean),
    IP4: /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/,
  };
  const set = {
    chip: (text, cls) => E('span', { class: `chip ${cls || ''}` }, [text]),
    status: (ok, text) => E('span', { class: ok ? 'status-up' : 'status-down' }, [text]),
    table: (cols, rows, _click, empty) => {
      if (!rows.length) return E('div', { class: 'empty' }, [empty || '']);
      return E('table', {}, [
        E('tbody', {}, rows.map((r) => E('tr', {}, cols.map(([, fn]) => E('td', {}, [fn(r)]))))),
      ]);
    },
  };
  const baseclass = { extend: (o) => o };
  const env = { baseclass, dom, rpc, data, E, window, document, _: (s) => s };
  const mod = Function(...Object.keys(env), source)(...Object.values(env));
  return { mod, set, calls, window, document };
}

test('multiwan helper only declares cortex.multiwan RPCs and handles malformed status', async () => {
  const { mod, calls } = loadMultiwan();
  assert.deepEqual(calls.map((c) => c.slice(1)), [
    ['cortex.multiwan', 'status'],
    ['cortex.multiwan', 'set'],
  ]);
  assert.doesNotMatch(source, /\b(fetch|XMLHttpRequest|sendBeacon)\s*\(/);

  for (const bad of [null, undefined, [], 'bad', {}]) {
    const ctx = loadMultiwan({ status: () => Promise.resolve(bad) });
    assert.equal(await ctx.mod.status(), null, JSON.stringify(bad));
  }
  const errCtx = loadMultiwan({ status: () => Promise.reject(new Error('offline')) });
  assert.equal(await errCtx.mod.status(), null);
});

test('failover-only v1 UI omits load balance and states IPv4-only scope honestly', () => {
  const { mod, set } = loadMultiwan();
  const node = mod.settings(set, {
    running: false,
    mode: 'off',
    targets: ['1.1.1.1', '8.8.8.8'],
    interval: 10,
    down: 3,
    up: 3,
    steering: false,
    active: null,
    conflicts: [],
    wans: [{ name: 'wan', priority: 1, enabled: true, exists: true, up: true, healthy: null, rtt: null, share: 0 }],
    candidates: ['wan2'],
  });

  const modeSel = node.querySelector('select[aria-label="Failover Mode"]');
  const options = Array.from(modeSel.options).map((o) => o.value);
  assert.deepEqual(options, ['off', 'failover']);
  assert.doesNotMatch(node.textContent, /Load Balance/i);
  assert.doesNotMatch(node.textContent, /\bWeight\b/);
  assert.match(node.textContent, /IPv4 only; IPv6 continues to follow interface route metrics/);
  assert.match(node.textContent, /Off\. Traffic follows interface route metrics/);
});

test('conflict banner warns clearly, blocks enabling failover, and still allows saving off', async () => {
  let setArgs = null;
  const { mod, set, window } = loadMultiwan({
    setImpl: (...args) => { setArgs = args; return Promise.resolve({ ok: true }); },
  });
  let reloaded = 0;
  const node = mod.settings(set, {
    running: false,
    mode: 'off',
    targets: ['1.1.1.1'],
    interval: 10,
    down: 3,
    up: 3,
    steering: false,
    active: null,
    conflicts: [{ service: 'mwan3', reason: 'mwan3 is enabled. Disable mwan3 before enabling WAN Failover.' }],
    wans: [{ name: 'wan', priority: 1, enabled: true, exists: true, up: true }],
    candidates: [],
  }, () => { reloaded++; });

  assert.ok(node.querySelector('.u-sinfo.warn'));
  assert.match(node.textContent, /Disable mwan3 before enabling WAN Failover/);

  const modeSel = node.querySelector('select[aria-label="Failover Mode"]');
  const saveBtn = node.querySelector('button.cbi-button-action');
  assert.equal(saveBtn.disabled, false);

  // Switching dropdown to failover disables Save
  modeSel.value = 'failover';
  modeSel.dispatchEvent(new window.Event('change'));
  assert.equal(saveBtn.disabled, true);

  // Switching back to off re-enables Save and saves cleanly
  modeSel.value = 'off';
  modeSel.dispatchEvent(new window.Event('change'));
  assert.equal(saveBtn.disabled, false);
  saveBtn.click();
  await tick();
  assert.equal(setArgs[0], 'off');
  assert.equal(reloaded, 1);
});

test('priority reorder, candidate add, IPv4 validation and active failover save work', async () => {
  let setArgs = null;
  let reloaded = 0;
  const { mod, set, window } = loadMultiwan({
    setImpl: (...args) => { setArgs = args; return Promise.resolve({ ok: true }); },
  });
  const node = mod.settings(set, {
    running: true,
    mode: 'failover',
    targets: ['1.1.1.1', '8.8.8.8'],
    interval: 10,
    down: 3,
    up: 3,
    steering: true,
    active: 'wan',
    conflicts: [],
    wans: [{ name: 'wan', priority: 1, enabled: true, exists: true, up: true, healthy: true, rtt: 14.4, share: 100 }],
    candidates: ['wan2'],
  }, () => { reloaded++; });

  assert.match(node.textContent, /Active WAN: WAN/);
  assert.match(node.textContent, /Healthy · 14 ms/);

  // Add candidate wan2
  const addSel = node.querySelector('select[aria-label="Add a WAN"]');
  addSel.value = 'wan2';
  addSel.dispatchEvent(new window.Event('change'));
  assert.equal(node.querySelectorAll('tbody tr').length, 2);

  // Move wan2 up to priority 1
  const upBtns = node.querySelectorAll('button[title="Higher priority"]');
  upBtns[1].click();
  const rows = Array.from(node.querySelectorAll('tbody tr'));
  assert.match(rows[0].textContent, /WAN2/);
  assert.match(rows[1].textContent, /WAN/);

  // Bad target rejected without calling RPC
  const targetsInput = node.querySelector('input[aria-label="Health Check Targets"]');
  targetsInput.value = 'not-an-ip';
  const saveBtn = node.querySelector('button.cbi-button-action');
  saveBtn.click();
  await tick();
  assert.equal(setArgs, null);
  assert.match(node.querySelector('.u-ebar-msg').textContent, /IPv4 addresses/);

  // Valid targets save with reordered WANs
  targetsInput.value = '1.1.1.1, 9.9.9.9';
  saveBtn.click();
  await tick();
  assert.equal(setArgs[0], 'failover');
  assert.deepEqual(setArgs[1], ['1.1.1.1', '9.9.9.9']);
  assert.equal(setArgs[2], 10);
  assert.deepEqual(setArgs[5], [
    { name: 'wan2', enabled: true },
    { name: 'wan', enabled: true },
  ]);
  assert.equal(reloaded, 1);
});

test('warns before saving when every connected WAN has Use turned off and surfaces steering errors', () => {
  const { mod, set, window } = loadMultiwan();
  const node = mod.settings(set, {
    running: true,
    mode: 'failover',
    targets: ['1.1.1.1'],
    interval: 10,
    down: 3,
    up: 3,
    steering: false,
    active: null,
    error: 'nft failed: syntax error',
    conflicts: [],
    wans: [
      { name: 'wan', priority: 1, enabled: true, exists: true, up: true, healthy: true, rtt: 10, share: 0 },
      { name: 'wan2', priority: 2, enabled: false, exists: true, up: false, healthy: false, rtt: null, share: 0 },
    ],
    candidates: [],
  });

  // Top status banner shows steering error
  assert.match(node.textContent, /Failover steering error: nft failed: syntax error/);

  // Before toggling wan off, no all-off alert
  const alertBox = node.querySelector('[role="alert"]');
  assert.equal(alertBox.textContent, '');

  // Toggling the only connected WAN's Use switch off immediately shows the warning
  const toggles = node.querySelectorAll('input[aria-label="Use"]');
  toggles[0].checked = false;
  toggles[0].dispatchEvent(new window.Event('change'));
  assert.match(alertBox.textContent, /Every connected WAN has Use turned off/);
  assert.match(alertBox.textContent, /block LAN Internet access/);

  // Switching mode to off clears the warning
  const modeSel = node.querySelector('select[aria-label="Failover Mode"]');
  modeSel.value = 'off';
  modeSel.dispatchEvent(new window.Event('change'));
  assert.equal(alertBox.textContent, '');
});
