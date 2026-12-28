// NODE_PATH=.work/tests/node_modules node --test tests/bridge-globals.test.cjs
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { JSDOM } = require('jsdom');

const resources = path.join(__dirname, '../overlay/www/luci-static/resources');
const tick = () => new Promise((resolve) => setImmediate(resolve));
const format = function (...args) { return this.replace(/%[sd]/g, () => args.shift()); };
String.prototype.format ||= format;

function makeDom() {
  const dom = new JSDOM('<!doctype html><body></body>', {
    url: 'https://router.test/cgi-bin/luci/admin/settings/networks',
  });
  const { window } = dom;
  const { document } = window;
  window.String.prototype.format = format;
  window.HTMLElement.prototype.scrollIntoView = () => {};
  function E(tag, attrs, children = []) {
    const el = document.createElement(tag);
    for (const [key, val] of Object.entries(attrs || {})) {
      if (typeof val === 'function') el.addEventListener(key, val);
      else if (val != null) el.setAttribute(key, val);
    }
    el.append(...[children].flat(Infinity).filter((x) => x != null && x !== false));
    return el;
  }
  const domHelper = {
    content: (el, children) => el.replaceChildren(...[children].flat(Infinity).filter((x) => x != null && x !== false)),
  };
  return { window, document, E, dom: domHelper };
}

function makeUci(initial = {}, opts = {}) {
  const store = {};
  const ops = [];
  let seq = 0;
  let saves = 0;
  for (const [cfg, secs] of Object.entries(initial)) {
    store[cfg] = secs.map((s, idx) => ({ ...s, '.index': idx }));
  }
  const list = (cfg) => (store[cfg] ||= []);
  const find = (cfg, sid) => list(cfg).find((s) => s['.name'] === sid);

  return {
    store,
    ops,
    get saves() { return saves; },
    async load(cfgs) { return [].concat(cfgs); },
    sections(cfg, type) {
      return list(cfg).filter((s) => !type || s['.type'] === type);
    },
    get(cfg, sid, opt) {
      const s = find(cfg, sid);
      if (!s) return null;
      return opt == null ? s : (s[opt] ?? null);
    },
    set(cfg, sid, opt, val) {
      const s = find(cfg, sid);
      if (!s) throw new Error(`Missing section ${cfg}.${sid}`);
      ops.push(['set', cfg, sid, opt, val]);
      s[opt] = Array.isArray(val) ? val.slice() : val;
    },
    unset(cfg, sid, opt) {
      const s = find(cfg, sid);
      ops.push(['unset', cfg, sid, opt]);
      if (s) delete s[opt];
    },
    add(cfg, type, name) {
      const sid = name || `cfg${String(++seq).padStart(6, '0')}`;
      list(cfg).push({ '.type': type, '.name': sid, '.index': list(cfg).length });
      return sid;
    },
    remove(cfg, sid) {
      const arr = list(cfg);
      const idx = arr.findIndex((s) => s['.name'] === sid);
      if (idx >= 0) arr.splice(idx, 1);
    },
    async save() {
      if (opts.failSave) throw new Error(opts.failSave);
      saves += 1;
    },
  };
}

function makeBaseclass() {
  return {
    extend(proto) {
      if (typeof proto.__init__ === 'function') {
        function Ctor(...args) { proto.__init__.apply(this, args); }
        Object.assign(Ctor.prototype, proto);
        return Ctor;
      }
      return proto;
    },
  };
}

function evalModule(relPath, env) {
  const source = fs.readFileSync(path.join(resources, relPath), 'utf8');
  return Function(...Object.keys(env), source)(...Object.values(env));
}

async function makeHarness({
  bridge = { '.type': 'device', '.name': 'br_lan_dev', name: 'br-lan', type: 'bridge', ports: ['lan1', 'lan2'], igmp_snooping: '1', macaddr: '02:00:00:00:00:01' },
  readOnly = false,
  hasViewPermission = null,
  failSave = null,
  failChangesInit = false,
} = {}) {
  const { window, document, E, dom } = makeDom();
  const baseclass = makeBaseclass();
  const network = [
    { '.type': 'interface', '.name': 'loopback', device: 'lo', proto: 'static', ipaddr: '127.0.0.1', netmask: '255.0.0.0' },
    ...(bridge ? [bridge] : []),
    { '.type': 'interface', '.name': 'lan', device: bridge ? bridge.name : 'eth1', proto: 'static', ipaddr: '192.168.1.1', netmask: '255.255.255.0' },
    { '.type': 'interface', '.name': 'wan', device: 'eth0', proto: 'dhcp' },
  ];
  const uci = makeUci({
    network,
    dhcp: [{ '.type': 'dhcp', '.name': 'lan', interface: 'lan', start: '100', limit: '150', leasetime: '12h' }],
    firewall: [
      { '.type': 'zone', '.name': 'z_lan', name: 'lan', network: ['lan'], input: 'ACCEPT', output: 'ACCEPT', forward: 'ACCEPT' },
      { '.type': 'zone', '.name': 'z_wan', name: 'wan', network: ['wan'], input: 'REJECT', output: 'ACCEPT', forward: 'REJECT' },
    ],
    system: [{ '.type': 'system', '.name': '@system[0]', hostname: 'Router' }],
  }, { failSave });

  const IP4 = /^(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])){3}$/;
  const ip2n = (ip) => (IP4.test(ip) ? String(ip).split('.').reduce((n, o) => n * 256 + +o, 0) : null);
  const n2ip = (n) => [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
  const maskOf = (bits) => (bits > 0 ? (0xffffffff << (32 - Math.min(32, bits))) >>> 0 : 0);
  const netOf = (ip, bits) => {
    const n = typeof ip === 'number' ? ip : ip2n(ip);
    return n == null ? null : (n & maskOf(bits)) >>> 0;
  };
  const inCidr = (ip, cidr) => {
    const m = /^([0-9.]+)\/([0-9]{1,2})$/.exec(String(cidr || ''));
    const n = typeof ip === 'number' ? ip : ip2n(ip);
    return !!m && n != null && +m[2] <= 32 && ip2n(m[1]) != null && netOf(n, +m[2]) === netOf(m[1], +m[2]);
  };
  const data = {
    IP4,
    HOSTNAME: /^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/,
    RELAY_PROTO: 'relay',
    TAILNET4: '100.64.0.0/10',
    TAILNET6: 'fd7a:115c:a1e0::/48',
    ip2n, n2ip, maskOf, netOf, inCidr,
    isIp6: () => false,
    isIp: (a) => IP4.test(a),
    isLinkLocal: () => false,
    v6expand: () => '',
    splitList: (v) => String(v || '').split(/[\s,]+/).filter(Boolean),
    netLabel: (n) => n.toUpperCase(),
    portLabel: (p) => p,
    chip: (t) => E('span', { class: 'u-chip' }, [t]),
    icon: (name) => E('span', { class: `i-${name}` }),
    loadCss: async () => {},
    useStyles: async () => {},
    loadOpt: async () => [],
    ifaces: async () => [{ interface: 'lan', up: true, 'ipv4-address': [{ address: '192.168.1.1', mask: 24 }] }],
    leases: async () => ({ dhcp_leases: [] }),
    netDevices: async () => ({}),
    radios: async () => ({}),
    ports: async () => [],
  };

  const L = {
    env: { sessionid: 'test', token: 'tok' },
    url: (s) => `/cgi-bin/luci/${s}`,
    toArray: (v) => (v == null ? [] : Array.isArray(v) ? v : [v]),
    ...(hasViewPermission ? { hasViewPermission } : {}),
  };

  const calls = { changesInit: 0 };
  const ui = {
    menu: {
      load: async () => ({
        children: {
          admin: {
            children: {
              settings: {
                children: {
                  networks: { satisfied: true, readonly: readOnly },
                },
              },
            },
          },
        },
      }),
    },
    changes: {
      init: async () => {
        if (failChangesInit) throw new Error('rpc timeout');
        calls.changesInit += 1;
      },
    },
    addNotification: () => {},
    showModal: () => {},
    hideModal: () => {},
  };
  const rpc = { declare: () => async () => [] };

  const set = evalModule('cortex/set.js', {
    baseclass, dom, uci, ui, rpc, data, L, E, _: (s) => s, window, document,
    HTMLElement: window.HTMLElement, Event: window.Event, TextEncoder,
  });
  const vlan = evalModule('cortex/vlan.js', { baseclass });
  const vui = evalModule('cortex/vlanui.js', {
    baseclass, dom, uci, ui, data, set, vlan, L, E, _: (s) => s, window, document, location: window.location,
  });
  const netView = evalModule('view/cortex/set/networks.js', {
    view: { extend: (o) => o },
    dom, uci, ui, set, data, vlan, vui,
    cui: { drawer: () => {} },
    L, E, _: (s) => s, window, document, location: window.location, history: window.history,
  });

  const loaded = await netView.load();
  const root = netView.render(loaded);
  document.body.appendChild(root);

  const glob = root.querySelector('.u-nw-glob');
  const rowByLabel = (txt) => Array.from(glob.querySelectorAll('.u-frow'))
    .find((r) => r.querySelector('.u-flabel')?.textContent.trim() === txt);
  const stpRadio = (val) => glob.querySelector(`input[type="radio"][name="nw-stp"][value="${val}"]`);
  const jumboRow = () => rowByLabel('Jumbo Frames');
  const jumboCheck = () => jumboRow().querySelector('input[type="checkbox"]');
  const mtuInput = () => jumboRow().querySelector('input.u-nw-mtu');
  const mtuWrap = () => jumboRow().querySelector('.u-nw-mtu-wrap');
  const jumboErr = () => jumboRow().querySelector('.u-ferr');
  const saveBtn = () => Array.from(glob.querySelectorAll('button')).find((b) => b.textContent.trim() === 'Save');
  const statusMsg = () => glob.querySelector('.u-ebar-msg');

  return {
    window, document, uci, calls, netView, root, glob,
    rowByLabel, stpRadio, jumboRow, jumboCheck, mtuInput, mtuWrap, jumboErr, saveBtn, statusMsg,
  };
}

function selectRadio(el, window) {
  el.checked = true;
  el.dispatchEvent(new window.Event('change', { bubbles: true }));
}

function toggleCheck(el, checked, window) {
  el.checked = checked;
  el.dispatchEvent(new window.Event('change', { bubbles: true }));
}

function typeValue(el, val, window) {
  el.value = val;
  el.dispatchEvent(new window.Event('input', { bubbles: true }));
}

test('reads current stp and mtu from br-lan config device', async () => {
  const h1 = await makeHarness();
  assert.equal(h1.stpRadio('stp').checked, false);
  assert.equal(h1.stpRadio('stp').disabled, false);
  assert.equal(h1.stpRadio('off').checked, true);
  assert.equal(h1.stpRadio('off').disabled, false);
  assert.equal(h1.stpRadio('rstp').disabled, true);
  assert.equal(
    h1.stpRadio('rstp').closest('label').getAttribute('data-tip'),
    "OpenWrt's Linux bridge implements STP; RSTP is not available here."
  );
  assert.equal(h1.jumboCheck().checked, false);
  assert.equal(h1.jumboCheck().disabled, false);
  assert.match(h1.jumboRow().textContent, /MTU 1500/);
  assert.equal(h1.mtuWrap().hidden, true);
  assert.equal(h1.saveBtn().disabled, true);
  assert.match(
    h1.glob.textContent,
    /Changing STP or MTU briefly interrupts LAN connections\. All switches and devices on the LAN must support the configured MTU\./
  );

  const h2 = await makeHarness({
    bridge: { '.type': 'device', '.name': 'br_lan_dev', name: 'br-lan', type: 'bridge', ports: ['lan1'], stp: '1', mtu: '4088' },
  });
  assert.equal(h2.stpRadio('stp').checked, true);
  assert.equal(h2.stpRadio('off').checked, false);
  assert.equal(h2.jumboCheck().checked, true);
  assert.equal(h2.mtuWrap().hidden, false);
  assert.equal(h2.mtuInput().value, '4088');
  assert.equal(h2.saveBtn().disabled, true);
});

test('enabling and disabling STP stages network.<br>.stp without touching unrelated bridge options', async () => {
  const h = await makeHarness();

  selectRadio(h.stpRadio('stp'), h.window);
  assert.equal(h.saveBtn().disabled, false);

  h.saveBtn().click();
  await tick();

  assert.equal(h.uci.get('network', 'br_lan_dev', 'stp'), '1');
  assert.deepEqual(h.uci.ops, [['set', 'network', 'br_lan_dev', 'stp', '1']]);
  assert.equal(h.uci.saves, 1);
  assert.equal(h.calls.changesInit, 1);
  assert.deepEqual(h.uci.get('network', 'br_lan_dev', 'ports'), ['lan1', 'lan2']);
  assert.equal(h.uci.get('network', 'br_lan_dev', 'igmp_snooping'), '1');
  assert.equal(h.uci.get('network', 'br_lan_dev', 'macaddr'), '02:00:00:00:00:01');
  assert.equal(h.uci.get('network', 'br_lan_dev', 'mtu'), null);
  assert.equal(h.saveBtn().disabled, true);
  assert.match(h.statusMsg().textContent, /Saved/);

  h.uci.ops.length = 0;
  selectRadio(h.stpRadio('off'), h.window);
  assert.equal(h.saveBtn().disabled, false);

  h.saveBtn().click();
  await tick();

  assert.equal(h.uci.get('network', 'br_lan_dev', 'stp'), null);
  assert.deepEqual(h.uci.ops, [['unset', 'network', 'br_lan_dev', 'stp']]);
  assert.equal(h.uci.saves, 2);
  assert.deepEqual(h.uci.get('network', 'br_lan_dev', 'ports'), ['lan1', 'lan2']);
  assert.equal(h.uci.get('network', 'br_lan_dev', 'igmp_snooping'), '1');
  assert.equal(h.uci.get('network', 'br_lan_dev', 'macaddr'), '02:00:00:00:00:01');
  assert.equal(h.saveBtn().disabled, true);
});

test('enabling Jumbo Frames stages default 9000 and custom 4088, disabling clears mtu', async () => {
  const h = await makeHarness();

  toggleCheck(h.jumboCheck(), true, h.window);
  assert.equal(h.mtuWrap().hidden, false);
  assert.equal(h.mtuInput().value, '9000');
  assert.equal(h.saveBtn().disabled, false);

  h.saveBtn().click();
  await tick();

  assert.equal(h.uci.get('network', 'br_lan_dev', 'mtu'), '9000');
  assert.deepEqual(h.uci.ops, [['set', 'network', 'br_lan_dev', 'mtu', '9000']]);
  assert.equal(h.uci.saves, 1);
  assert.equal(h.saveBtn().disabled, true);

  h.uci.ops.length = 0;
  typeValue(h.mtuInput(), '4088', h.window);
  assert.equal(h.saveBtn().disabled, false);

  h.saveBtn().click();
  await tick();

  assert.equal(h.uci.get('network', 'br_lan_dev', 'mtu'), '4088');
  assert.deepEqual(h.uci.ops, [['set', 'network', 'br_lan_dev', 'mtu', '4088']]);
  assert.equal(h.uci.saves, 2);
  assert.equal(h.saveBtn().disabled, true);

  h.uci.ops.length = 0;
  toggleCheck(h.jumboCheck(), false, h.window);
  assert.equal(h.mtuWrap().hidden, true);
  assert.match(h.jumboRow().textContent, /MTU 1500/);
  assert.equal(h.saveBtn().disabled, false);

  h.saveBtn().click();
  await tick();

  assert.equal(h.uci.get('network', 'br_lan_dev', 'mtu'), null);
  assert.deepEqual(h.uci.ops, [['unset', 'network', 'br_lan_dev', 'mtu']]);
  assert.equal(h.uci.saves, 3);
  assert.equal(h.saveBtn().disabled, true);
});

test('validation rejects < 1501, > 9000, non-integers, empty, and NaN/badInput', async () => {
  const h = await makeHarness();
  toggleCheck(h.jumboCheck(), true, h.window);

  for (const bad of ['1500', '1280', '0', '-9000', '9001', '10000', '4088.5', '1501.1', 'NaN', 'abc', '']) {
    typeValue(h.mtuInput(), bad, h.window);
    assert.equal(h.saveBtn().disabled, false, `Save enabled for invalid value "${bad}" so user gets feedback`);
    h.saveBtn().click();
    await tick();

    assert.equal(h.jumboRow().classList.contains('u-invalid'), true, `row marked invalid for "${bad}"`);
    assert.match(h.jumboErr().textContent, /1501.*9000/, `error message shown for "${bad}"`);
    assert.equal(h.uci.ops.length, 0, `no UCI ops staged for "${bad}"`);
    assert.equal(h.uci.saves, 0, `no uci.save for "${bad}"`);
  }

  // Also test browser badInput state (e.g. "12e" in number input)
  Object.defineProperty(h.mtuInput(), 'validity', { value: { badInput: true }, configurable: true });
  h.saveBtn().click();
  await tick();
  assert.equal(h.jumboRow().classList.contains('u-invalid'), true);
  assert.equal(h.uci.ops.length, 0);

  // Fixing to a valid boundary value clears error and saves cleanly
  Object.defineProperty(h.mtuInput(), 'validity', { value: { badInput: false }, configurable: true });
  typeValue(h.mtuInput(), '1501', h.window);
  assert.equal(h.jumboRow().classList.contains('u-invalid'), false);
  assert.equal(h.jumboErr().textContent, '');

  h.saveBtn().click();
  await tick();
  assert.equal(h.uci.get('network', 'br_lan_dev', 'mtu'), '1501');
  assert.equal(h.uci.saves, 1);
});

test('preserves pre-existing sub-1500 MTU (1400) when only toggling STP', async () => {
  const h = await makeHarness({
    bridge: { '.type': 'device', '.name': 'br_lan_dev', name: 'br-lan', type: 'bridge', ports: ['lan1', 'lan2'], mtu: '1400' },
  });

  assert.equal(h.jumboCheck().checked, false);
  assert.equal(h.mtuWrap().hidden, true);
  assert.match(h.jumboRow().textContent, /MTU 1400/);

  // Toggle STP only and save -> MTU 1400 must remain untouched
  selectRadio(h.stpRadio('stp'), h.window);
  h.saveBtn().click();
  await tick();

  assert.equal(h.uci.get('network', 'br_lan_dev', 'stp'), '1');
  assert.equal(h.uci.get('network', 'br_lan_dev', 'mtu'), '1400');
  assert.deepEqual(h.uci.ops, [['set', 'network', 'br_lan_dev', 'stp', '1']]);
  assert.match(h.jumboRow().textContent, /MTU 1400/);

  // Toggling Jumbo on then back off without saving preserves MTU 1400 and stays clean
  h.uci.ops.length = 0;
  toggleCheck(h.jumboCheck(), true, h.window);
  assert.equal(h.mtuInput().value, '9000');
  assert.equal(h.saveBtn().disabled, false);
  toggleCheck(h.jumboCheck(), false, h.window);
  assert.equal(h.saveBtn().disabled, true);
  assert.match(h.jumboRow().textContent, /MTU 1400/);
  assert.equal(h.uci.ops.length, 0);

  // Explicitly enabling Jumbo Frames and saving replaces MTU with 9000
  toggleCheck(h.jumboCheck(), true, h.window);
  h.saveBtn().click();
  await tick();
  assert.equal(h.uci.get('network', 'br_lan_dev', 'mtu'), '9000');
  assert.deepEqual(h.uci.ops, [['set', 'network', 'br_lan_dev', 'mtu', '9000']]);
});

test('stages nothing when unchanged', async () => {
  const h = await makeHarness({
    bridge: { '.type': 'device', '.name': 'br_lan_dev', name: 'br-lan', type: 'bridge', ports: ['lan1'], stp: '0', mtu: '4088' },
  });

  assert.equal(h.saveBtn().disabled, true);
  // Even if forced clickable, handler is a no-op
  h.saveBtn().disabled = false;
  h.saveBtn().click();
  await tick();
  assert.equal(h.uci.ops.length, 0);
  assert.equal(h.uci.saves, 0);

  // Toggle STP on then back off -> returns to clean, stages nothing
  selectRadio(h.stpRadio('stp'), h.window);
  assert.equal(h.saveBtn().disabled, false);
  selectRadio(h.stpRadio('off'), h.window);
  assert.equal(h.saveBtn().disabled, true);

  // Uncheck Jumbo then re-check -> keeps 4088, returns to clean, stages nothing
  toggleCheck(h.jumboCheck(), false, h.window);
  assert.equal(h.saveBtn().disabled, false);
  toggleCheck(h.jumboCheck(), true, h.window);
  assert.equal(h.mtuInput().value, '4088');
  assert.equal(h.saveBtn().disabled, true);
  assert.equal(h.uci.ops.length, 0);
  assert.equal(h.uci.saves, 0);
});

test('read-only session disables controls cleanly with no Save button', async () => {
  const h = await makeHarness({
    bridge: { '.type': 'device', '.name': 'br_lan_dev', name: 'br-lan', type: 'bridge', ports: ['lan1'], stp: '1', mtu: '9000' },
    readOnly: true,
  });

  assert.equal(h.stpRadio('stp').checked, true);
  assert.equal(h.stpRadio('stp').disabled, true);
  assert.equal(h.stpRadio('rstp').disabled, true);
  assert.equal(h.stpRadio('off').disabled, true);
  assert.equal(h.jumboCheck().checked, true);
  assert.equal(h.jumboCheck().disabled, true);
  assert.match(h.jumboRow().textContent, /MTU 9000/);
  assert.equal(h.mtuInput(), null);
  assert.equal(h.saveBtn(), undefined);

  // Also check L.hasViewPermission() === false
  const h2 = await makeHarness({
    bridge: { '.type': 'device', '.name': 'br_lan_dev', name: 'br-lan', type: 'bridge', ports: ['lan1'], mtu: '1400' },
    readOnly: false,
    hasViewPermission: () => false,
  });
  assert.equal(h2.stpRadio('stp').disabled, true);
  assert.equal(h2.jumboCheck().disabled, true);
  assert.match(h2.jumboRow().textContent, /MTU 1400/);
  assert.equal(h2.saveBtn(), undefined);
});

test('missing LAN bridge disables controls cleanly with zero errors and no Save button', async () => {
  const h = await makeHarness({ bridge: null });

  assert.equal(h.stpRadio('off').checked, true);
  assert.equal(h.stpRadio('stp').disabled, true);
  assert.equal(h.stpRadio('rstp').disabled, true);
  assert.equal(h.stpRadio('off').disabled, true);
  assert.equal(h.jumboCheck().checked, false);
  assert.equal(h.jumboCheck().disabled, true);
  assert.match(h.jumboRow().textContent, /MTU 1500/);
  assert.equal(h.mtuInput(), null);
  assert.equal(h.saveBtn(), undefined);
});

test('surfaces save errors cleanly and keeps state dirty for retry', async () => {
  const h = await makeHarness({ failSave: 'disk full' });

  selectRadio(h.stpRadio('stp'), h.window);
  h.saveBtn().click();
  await tick();

  assert.match(h.statusMsg().textContent, /disk full/);
  assert.equal(h.statusMsg().classList.contains('u-bad'), true);
  assert.equal(h.saveBtn().disabled, false);

  const h2 = await makeHarness({ failChangesInit: true });
  selectRadio(h2.stpRadio('stp'), h2.window);
  h2.saveBtn().click();
  await tick();

  assert.equal(h2.uci.saves, 1);
  assert.match(h2.statusMsg().textContent, /Reload this page/);
  assert.equal(h2.saveBtn().disabled, true);
});
