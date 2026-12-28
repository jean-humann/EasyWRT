// NODE_PATH=.work/tests/node_modules node --test tests/network-bandwidth.test.cjs
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { JSDOM } = require('jsdom');

const resources = path.join(__dirname, '../overlay/www/luci-static/resources');
const tick = () => new Promise((resolve) => setImmediate(resolve));
const format = function (...args) {
  return this.replace(/%(?:\.\d+)?[sd]|%\.\d+f/g, (m) => {
    const v = args.shift();
    if (m.endsWith('f')) return Number(v).toFixed(Number(m.match(/\.(\d+)f/)[1]));
    return v;
  });
};
String.prototype.format ||= format;

function makeDom() {
  const dom = new JSDOM('<!doctype html><body></body>', {
    url: 'https://router.test/cgi-bin/luci/admin/settings/networks',
  });
  const { window } = dom;
  const { document } = window;
  window.String.prototype.format = format;
  window.requestAnimationFrame = (fn) => { fn(); return 0; };
  window.HTMLElement.prototype.scrollIntoView = () => {};
  function E(tag, attrs, children = []) {
    const el = document.createElement(tag);
    for (const [key, val] of Object.entries(attrs || {})) {
      if (typeof val === 'function') el.addEventListener(key, val);
      else if (val != null && val !== false) el.setAttribute(key, val);
    }
    el.append(...[children].flat(Infinity).filter((x) => x != null && x !== false));
    return el;
  }
  const domHelper = {
    content: (el, children) => el.replaceChildren(...[children].flat(Infinity).filter((x) => x != null && x !== false)),
  };
  return { window, document, E, dom: domHelper };
}

function makeUci(initial = {}) {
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
    async load(cfgs) {
      ops.push(['load', cfgs]);
      return [].concat(cfgs);
    },
    sections(cfg, type) {
      ops.push(['sections', cfg, type]);
      return list(cfg).filter((s) => !type || s['.type'] === type);
    },
    get(cfg, sid, opt) {
      ops.push(['get', cfg, sid, opt]);
      const s = find(cfg, sid);
      if (!s) return null;
      return opt == null ? s : (s[opt] ?? null);
    },
    set(cfg, sid, opt, val) {
      ops.push(['set', cfg, sid, opt, val]);
      const s = find(cfg, sid);
      if (!s) throw new Error(`Missing section ${cfg}.${sid}`);
      s[opt] = Array.isArray(val) ? val.slice() : val;
    },
    unset(cfg, sid, opt) {
      ops.push(['unset', cfg, sid, opt]);
      const s = find(cfg, sid);
      if (s) delete s[opt];
    },
    add(cfg, type, name) {
      const sid = name || `cfg${String(++seq).padStart(6, '0')}`;
      ops.push(['add', cfg, type, sid]);
      list(cfg).push({ '.type': type, '.name': sid, '.index': list(cfg).length });
      return sid;
    },
    remove(cfg, sid) {
      ops.push(['remove', cfg, sid]);
      const arr = list(cfg);
      const idx = arr.findIndex((s) => s['.name'] === sid);
      if (idx >= 0) arr.splice(idx, 1);
    },
    async save() {
      saves += 1;
    },
  };
}

function evalModule(relPath, env) {
  const source = fs.readFileSync(path.join(resources, relPath), 'utf8');
  return Function(...Object.keys(env), source)(...Object.values(env));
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

function makeHarness({
  sqmPresent = true,
  haveSqmConfig = true,
  uciData,
  ifaces = [],
  devs = {},
} = {}) {
  const { window, document, E, dom } = makeDom();
  const baseclass = makeBaseclass();
  const uci = makeUci(uciData || {
    system: [{ '.type': 'system', '.name': 'cfg01', hostname: 'Gateway' }],
    network: [
      { '.type': 'interface', '.name': 'loopback', device: 'lo', proto: 'static', ipaddr: '127.0.0.1', netmask: '255.0.0.0' },
      { '.type': 'device', '.name': 'br_lan_dev', name: 'br-lan', type: 'bridge', ports: ['lan1', 'lan2', 'lan3', 'lan4'] },
      { '.type': 'device', '.name': 'br_guest_dev', name: 'br-guest', type: 'bridge', bridge_empty: '1' },
      { '.type': 'interface', '.name': 'lan', device: 'br-lan', proto: 'static', ipaddr: '192.168.1.1', netmask: '255.255.255.0' },
      { '.type': 'interface', '.name': 'guest', device: 'br-guest', proto: 'static', ipaddr: '192.168.10.1', netmask: '255.255.255.0' },
      { '.type': 'interface', '.name': 'iot', device: 'br-lan.20', proto: 'static', ipaddr: '192.168.20.1', netmask: '255.255.255.0' },
      { '.type': 'interface', '.name': 'wan', device: 'eth0', proto: 'dhcp' },
      { '.type': 'bridge-vlan', '.name': 'bv_1', device: 'br-lan', vlan: '1', ports: ['lan1:u*', 'lan2:u*'], local_pvid: '1' },
      { '.type': 'bridge-vlan', '.name': 'bv_20', device: 'br-lan', vlan: '20', ports: ['lan1:t', 'lan2:t'] },
    ],
    dhcp: [
      { '.type': 'dhcp', '.name': 'lan', interface: 'lan', start: '100', limit: '150', leasetime: '12h' },
      { '.type': 'dhcp', '.name': 'guest', interface: 'guest', start: '100', limit: '150', leasetime: '1h' },
    ],
    firewall: [
      { '.type': 'zone', '.name': 'z_lan', name: 'lan', network: ['lan'], input: 'ACCEPT', output: 'ACCEPT', forward: 'ACCEPT' },
      { '.type': 'zone', '.name': 'z_guest', name: 'net_guest', network: ['guest'], input: 'REJECT', output: 'ACCEPT', forward: 'REJECT' },
      { '.type': 'zone', '.name': 'z_iot', name: 'net_20', network: ['iot'], input: 'REJECT', output: 'ACCEPT', forward: 'REJECT' },
      { '.type': 'zone', '.name': 'z_wan', name: 'wan', network: ['wan'], input: 'REJECT', output: 'ACCEPT', forward: 'REJECT' },
    ],
    sqm: [],
  });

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

  const calls = { required: [], loadOpt: [], apply: [], modal: null };
  const data = {
    IP4,
    MAC: /^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$/,
    HOSTNAME: /^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/,
    RELAY_PROTO: 'relay',
    TAILNET4: '100.64.0.0/10',
    TAILNET6: 'fd7a:115c:a1e0::/48',
    ip2n, n2ip, maskOf, netOf, inCidr,
    isIp6: (a) => typeof a === 'string' && a.includes(':'),
    isIp: (a) => IP4.test(a) || (typeof a === 'string' && a.includes(':')),
    isLinkLocal: () => false,
    v6expand: () => '',
    splitList: (v) => (Array.isArray(v) ? v : String(v || '').split(/[\s,]+/)).map((s) => String(s).trim()).filter(Boolean),
    netLabel: (n) => (n === 'lan' ? 'Default' : n),
    portLabel: (p) => p,
    chip: (t) => E('span', {}, [t]),
    icon: (name) => E('span', { class: `i-${name}` }),
    loadCss: async () => {},
    useStyles: async () => {},
    loadOpt: async (names) => {
      calls.loadOpt.push(names.slice());
      return haveSqmConfig ? names.slice() : names.filter((n) => n !== 'sqm');
    },
    ifaces: async () => ifaces,
    leases: async () => ({ dhcp_leases: [] }),
    netDevices: async () => devs,
  };

  let sqmMod = null;
  const L = {
    env: { sessionid: 'test', token: 'tok', resource: '/luci-static/resources' },
    url: (s) => `/cgi-bin/luci/${s}`,
    toArray: (v) => (v == null ? [] : Array.isArray(v) ? v : [v]),
    resolveDefault: (p, fb) => Promise.resolve(p).catch(() => fb),
    require(name) {
      calls.required.push(name);
      if (name === 'cortex.sqm') {
        return sqmPresent
          ? Promise.resolve(sqmMod)
          : Promise.reject(new Error(`HTTP error 404 while loading class file "${name}"`));
      }
      return Promise.reject(new Error(`missing ${name}`));
    },
  };

  let drawerState = null;
  const cui = {
    icon: (name) => E('span', { 'data-icon': name }),
    drawer(title, build) {
      const box = E('div', { class: 'u-drawer' });
      const close = () => { drawerState.closed = true; box.remove(); };
      const body = build(close);
      box.appendChild(body);
      document.body.appendChild(box);
      drawerState = { title, box, closed: false };
      return box;
    },
  };

  const ui = {
    changes: {
      init: async () => {},
      apply: (checked) => { calls.apply.push(checked); },
    },
    addNotification: () => {},
    showModal: (title, body) => { calls.modal = { title, body }; },
    hideModal: () => { calls.modal = null; },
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
  sqmMod = evalModule('cortex/sqm.js', {
    baseclass, uci, set, cui, L, E, _: (s) => s, window, document,
  });

  const networks = evalModule('view/cortex/set/networks.js', {
    view: { extend: (o) => o },
    dom, uci, set, data, vlan, vui, cui, L, E, _: (s) => s, window, document,
    location: window.location,
    history: { replaceState() {} },
  });

  async function mount() {
    const loaded = await networks.load();
    const root = networks.render(loaded);
    document.body.appendChild(root);
    return root;
  }

  return {
    window, document, uci, set, sqm: sqmMod, networks, calls,
    get drawer() { return drawerState; },
    mount,
  };
}

function setInput(el, value) {
  el.value = value;
  el.dispatchEvent(new el.ownerDocument.defaultView.Event('input', { bubbles: true }));
}

function setCheck(el, checked) {
  el.checked = checked;
  el.dispatchEvent(new el.ownerDocument.defaultView.Event('change', { bubbles: true }));
}

function findRow(box, labelText) {
  return [...box.querySelectorAll('.u-frow')].find((r) => r.querySelector('.u-flabel')?.textContent.trim() === labelText);
}

function findButton(box, text) {
  return [...box.querySelectorAll('button')].find((b) => b.textContent.trim() === text);
}

test('networks.js has no top-level cortex.sqm import and compiles when sqm.js is physically absent', () => {
  const source = fs.readFileSync(path.join(resources, 'view/cortex/set/networks.js'), 'utf8');
  assert.doesNotMatch(source, /^'require cortex\.sqm\b/m);
  assert.match(source, /require\('cortex\.sqm'\)/);

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'easywrt-net-bw-'));
  try {
    const copy = path.join(tmp, 'resources');
    fs.cpSync(resources, copy, { recursive: true });
    fs.rmSync(path.join(copy, 'cortex/sqm.js'), { force: true });
    const netSource = fs.readFileSync(path.join(copy, 'view/cortex/set/networks.js'), 'utf8');
    assert.doesNotThrow(() => Function(netSource));
    for (const match of netSource.matchAll(/'require (cortex\.[^']+?)(?: as [^']+)?'/g)) {
      assert.ok(fs.existsSync(path.join(copy, match[1].replaceAll('.', '/') + '.js')), `missing ${match[1]}`);
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('sqm.netIface resolves local devices, falls back to br-<name> for staged static nets, and skips VPN/Tailscale/unmanaged', () => {
  const { sqm } = makeHarness();

  assert.equal(sqm.netIface({ '.name': 'lan', proto: 'static', device: 'br-lan' }, 'lan'), 'br-lan');
  assert.equal(sqm.netIface({ '.name': 'guest', proto: 'static', device: 'br-guest' }, 'guest'), 'br-guest');
  assert.equal(sqm.netIface({ '.name': 'iot', proto: 'static', device: 'br-lan.20' }, 'iot'), 'br-lan.20');
  assert.equal(sqm.netIface({ '.name': 'wifi_only', proto: 'static' }, 'wifi_only'), 'br-wifi_only');
  assert.equal(sqm.netIface({ '.name': 'very_long_network', proto: 'static' }, 'very_long_network'), 'br-very_long_ne');

  // Skipped interfaces
  assert.equal(sqm.netIface(null, null), null);
  assert.equal(sqm.netIface({ '.name': 'loopback', proto: 'static', device: 'lo' }, 'loopback'), null);
  assert.equal(sqm.netIface({ '.name': 'ts', proto: 'none', device: 'tailscale0' }, 'ts'), null);
  assert.equal(sqm.netIface({ '.name': 'ts2', proto: 'static', device: 'tailscale0' }, 'ts2'), null);
  assert.equal(sqm.netIface({ '.name': 'unmanaged', proto: 'none' }, 'unmanaged'), null);
  assert.equal(sqm.netIface({ '.name': 'wg0', proto: 'wireguard', device: 'wg0' }, 'wg0'), null);
  assert.equal(sqm.netIface({ '.name': 'awg0', proto: 'amneziawg', device: 'awg0' }, 'awg0'), null);
  assert.equal(sqm.netIface({ '.name': 'ovpn', proto: 'openvpn', device: 'tun0' }, 'ovpn'), null);
  assert.equal(sqm.netIface({ '.name': 'gre0', proto: 'gre', device: 'gre-gre0' }, 'gre0'), null);
  assert.equal(sqm.netIface({ '.name': 'rel', proto: 'relay' }, 'rel'), null);
  assert.equal(sqm.netIface({ '.name': 'alias', proto: 'static', device: '@lan' }, 'alias'), null);
  assert.equal(sqm.netIface({ '.name': 'wan', proto: 'dhcp', device: 'eth0' }, 'wan'), null);
  assert.equal(sqm.netIface({ '.name': 'wan', proto: 'pppoe', device: 'eth0' }, 'wan'), null);
});

test('LAN direction inversion: bwDown maps to UCI upload (egress) and bwUp maps to UCI download (ingress)', async () => {
  const h = makeHarness();
  await h.mount();

  const guest = h.uci.get('network', 'guest');
  h.networks.edit(guest);

  // Open Advanced fold
  findButton(h.drawer.box, 'Advanced').click();

  const bwRow = findRow(h.drawer.box, 'Bandwidth Limit');
  assert.ok(bwRow, 'Bandwidth Limit row is rendered');
  assert.match(bwRow.textContent, /Caps shared speed for devices on this network using Smart Queues \(cake\)\./);
  assert.match(bwRow.textContent, /Hardware flow offloading skips software queues, so offloaded flows are not capped\./);

  const toggle = bwRow.querySelector('input[type="checkbox"]');
  const downInput = findRow(h.drawer.box, 'Download limit (Mbit/s)').querySelector('input');
  const upInput = findRow(h.drawer.box, 'Upload limit (Mbit/s)').querySelector('input');
  assert.equal(toggle.checked, false);
  assert.equal(findRow(h.drawer.box, 'Download limit (Mbit/s)').hidden, true);
  assert.equal(findRow(h.drawer.box, 'Upload limit (Mbit/s)').hidden, true);

  setCheck(toggle, true);
  assert.equal(findRow(h.drawer.box, 'Download limit (Mbit/s)').hidden, false);
  assert.equal(findRow(h.drawer.box, 'Upload limit (Mbit/s)').hidden, false);

  setInput(downInput, '25.5');
  setInput(upInput, '10');
  findButton(h.drawer.box, 'Apply Changes').click();
  await tick();

  const q = h.uci.get('sqm', 'br_guest');
  assert.ok(q, 'sqm queue created for br-guest');
  assert.equal(q.qdisc, 'cake');
  assert.equal(q.script, 'piece_of_cake.qos');
  assert.equal(q.interface, 'br-guest');
  assert.equal(q.enabled, '1');
  assert.equal(q.upload, '25500', 'client Download (egress on LAN bridge) -> UCI upload');
  assert.equal(q.download, '10000', 'client Upload (ingress on LAN bridge) -> UCI download');

  // Re-reading via netExtras inverts back accurately
  assert.deepEqual(h.sqm.netExtras(guest, 'guest'), {
    q: 'br_guest',
    bwLimit: true,
    bwDown: '25.5',
    bwUp: '10',
  });
});

test('asymmetric / single-direction caps store 0 for unlimited and read back blank', async () => {
  const h = makeHarness();
  await h.mount();
  const guest = h.uci.get('network', 'guest');

  // Download-only cap (upload blank -> '0')
  h.networks.edit(guest);
  findButton(h.drawer.box, 'Advanced').click();
  setCheck(findRow(h.drawer.box, 'Bandwidth Limit').querySelector('input'), true);
  setInput(findRow(h.drawer.box, 'Download limit (Mbit/s)').querySelector('input'), '30');
  findButton(h.drawer.box, 'Apply Changes').click();
  await tick();

  assert.equal(h.uci.get('sqm', 'br_guest', 'upload'), '30000');
  assert.equal(h.uci.get('sqm', 'br_guest', 'download'), '0');
  assert.deepEqual(h.sqm.netExtras(guest, 'guest'), {
    q: 'br_guest',
    bwLimit: true,
    bwDown: '30',
    bwUp: '',
  });

  // Switch to upload-only cap (download blank -> '0', upload -> '5000')
  h.networks.edit(guest);
  findButton(h.drawer.box, 'Advanced').click();
  setInput(findRow(h.drawer.box, 'Download limit (Mbit/s)').querySelector('input'), '');
  setInput(findRow(h.drawer.box, 'Upload limit (Mbit/s)').querySelector('input'), '5');
  findButton(h.drawer.box, 'Apply Changes').click();
  await tick();

  assert.equal(h.uci.get('sqm', 'br_guest', 'upload'), '0');
  assert.equal(h.uci.get('sqm', 'br_guest', 'download'), '5000');
  assert.deepEqual(h.sqm.netExtras(guest, 'guest'), {
    q: 'br_guest',
    bwLimit: true,
    bwDown: '',
    bwUp: '5',
  });
});

test('edit preserves untouched SQM options, stages nothing when unchanged, disables on toggle off, and cleans up on delete', async () => {
  const h = makeHarness();
  h.uci.store.sqm = [
    {
      '.type': 'queue', '.name': 'custom_guest', interface: 'br-guest',
      enabled: '1', upload: '40000', download: '15000',
      qdisc: 'fq_codel', script: 'simple.qos', linklayer: 'ethernet', overhead: '44',
    },
    {
      '.type': 'queue', '.name': 'wan_q', interface: 'eth0',
      enabled: '1', upload: '20000', download: '100000',
    },
  ];
  await h.mount();

  const guest = h.uci.get('network', 'guest');

  // 1. Edit unrelated field (lease time) -> zero sqm writes!
  h.networks.edit(guest);
  h.uci.ops.length = 0;
  setInput(findRow(h.drawer.box, 'Lease Time').querySelector('input'), '2h');
  findButton(h.drawer.box, 'Apply Changes').click();
  await tick();
  assert.equal(
    h.uci.ops.some(([op, cfg]) => (op === 'set' || op === 'unset' || op === 'add' || op === 'remove') && cfg === 'sqm'),
    false,
    'unchanged bandwidth limit stages nothing to sqm'
  );

  // 2. Edit only Download limit -> untouched options and download rate preserved
  h.networks.edit(guest);
  findButton(h.drawer.box, 'Advanced').click();
  h.uci.ops.length = 0;
  setInput(findRow(h.drawer.box, 'Download limit (Mbit/s)').querySelector('input'), '50');
  findButton(h.drawer.box, 'Apply Changes').click();
  await tick();

  const q = h.uci.get('sqm', 'custom_guest');
  assert.equal(q.upload, '50000');
  assert.equal(q.download, '15000');
  assert.equal(q.qdisc, 'fq_codel');
  assert.equal(q.script, 'simple.qos');
  assert.equal(q.linklayer, 'ethernet');
  assert.equal(q.overhead, '44');
  assert.deepEqual(
    h.uci.ops.filter(([op, cfg]) => op === 'set' && cfg === 'sqm'),
    [['set', 'sqm', 'custom_guest', 'upload', '50000']]
  );

  // 3. Toggle off -> disables queue without deleting rates
  h.networks.edit(guest);
  findButton(h.drawer.box, 'Advanced').click();
  setCheck(findRow(h.drawer.box, 'Bandwidth Limit').querySelector('input'), false);
  findButton(h.drawer.box, 'Apply Changes').click();
  await tick();

  assert.equal(h.uci.get('sqm', 'custom_guest', 'enabled'), '0');
  assert.equal(h.uci.get('sqm', 'custom_guest', 'upload'), '50000');
  assert.equal(h.uci.get('sqm', 'custom_guest', 'download'), '15000');

  // 4. Re-enable, then delete network -> disables guest queue, leaves WAN queue active
  h.networks.edit(guest);
  findButton(h.drawer.box, 'Advanced').click();
  setCheck(findRow(h.drawer.box, 'Bandwidth Limit').querySelector('input'), true);
  findButton(h.drawer.box, 'Apply Changes').click();
  await tick();
  assert.equal(h.uci.get('sqm', 'custom_guest', 'enabled'), '1');

  h.networks.remove('guest');
  assert.equal(h.uci.get('sqm', 'custom_guest', 'enabled'), '0');
  assert.equal(h.uci.get('sqm', 'wan_q', 'enabled'), '1', 'unrelated WAN queue untouched');
});

test('VLAN device rename migrates sqm queue interface (both enabled and disabled) and works with DHCP/IPv6 off', async () => {
  const h = makeHarness();
  h.uci.store.sqm = [
    { '.type': 'queue', '.name': 'br_lan_20', interface: 'br-lan.20', enabled: '1', upload: '20000', download: '5000' },
  ];
  await h.mount();

  // iot has no DHCP section and no IPv6 -> triggers early return after network staging in save()
  const iot = h.uci.get('network', 'iot');
  h.networks.edit(iot);
  setInput(findRow(h.drawer.box, 'VLAN ID').querySelector('input'), '30');
  findButton(h.drawer.box, 'Apply Changes').click();
  await tick();

  assert.equal(h.uci.get('network', 'iot', 'device'), 'br-lan.30');
  assert.equal(h.uci.get('sqm', 'br_lan_20', 'interface'), 'br-lan.30');
  assert.equal(h.uci.get('sqm', 'br_lan_20', 'enabled'), '1');
  assert.equal(h.uci.get('sqm', 'br_lan_20', 'upload'), '20000');

  // Also migrate interface when queue is disabled and VLAN changes again (30 -> 40)
  h.uci.set('sqm', 'br_lan_20', 'enabled', '0');
  h.networks.edit(h.uci.get('network', 'iot'));
  setInput(findRow(h.drawer.box, 'VLAN ID').querySelector('input'), '40');
  findButton(h.drawer.box, 'Apply Changes').click();
  await tick();

  assert.equal(h.uci.get('network', 'iot', 'device'), 'br-lan.40');
  assert.equal(h.uci.get('sqm', 'br_lan_20', 'interface'), 'br-lan.40');
  assert.equal(h.uci.get('sqm', 'br_lan_20', 'enabled'), '0');
});

test('creating a new network with Bandwidth Limit stages the queue on its resolved device', async () => {
  const h = makeHarness();
  await h.mount();

  h.networks.edit(null);
  setInput(findRow(h.drawer.box, 'Name').querySelector('input'), 'kids');
  setInput(findRow(h.drawer.box, 'Gateway IP/Subnet').querySelector('input'), '192.168.30.1/24');
  setInput(findRow(h.drawer.box, 'VLAN ID').querySelector('input'), '30');
  findButton(h.drawer.box, 'Advanced').click();
  setCheck(findRow(h.drawer.box, 'Bandwidth Limit').querySelector('input'), true);
  setInput(findRow(h.drawer.box, 'Download limit (Mbit/s)').querySelector('input'), '15');
  setInput(findRow(h.drawer.box, 'Upload limit (Mbit/s)').querySelector('input'), '5');
  findButton(h.drawer.box, 'Create').click();
  await tick();

  assert.equal(h.uci.get('network', 'kids', 'device'), 'br-lan.30');
  const q = h.uci.get('sqm', 'br_lan_30');
  assert.ok(q);
  assert.equal(q.interface, 'br-lan.30');
  assert.equal(q.upload, '15000');
  assert.equal(q.download, '5000');
  assert.equal(q.enabled, '1');
});

test('validation rejects blank pair, zero, negative, out-of-range, and invalid strings; accepts 0.1..10000', async () => {
  const h = makeHarness();
  await h.mount();

  h.networks.edit(h.uci.get('network', 'guest'));
  findButton(h.drawer.box, 'Advanced').click();

  const toggle = findRow(h.drawer.box, 'Bandwidth Limit').querySelector('input');
  const downRow = findRow(h.drawer.box, 'Download limit (Mbit/s)');
  const upRow = findRow(h.drawer.box, 'Upload limit (Mbit/s)');
  const downInput = downRow.querySelector('input');
  const upInput = upRow.querySelector('input');
  const apply = findButton(h.drawer.box, 'Apply Changes');

  setCheck(toggle, true);

  // 1. Both blank -> rejected
  apply.click();
  await tick();
  assert.equal(h.uci.saves, 0);
  assert.ok(downRow.classList.contains('u-invalid'));
  assert.match(downRow.querySelector('.u-ferr').textContent, /at least one/i);

  // 2. Invalid rate values -> rejected
  for (const bad of ['0', '0.05', '-10', '10000.1', '10001', 'abc', '25m', '1.2345']) {
    setInput(downInput, bad);
    setInput(upInput, '');
    apply.click();
    await tick();
    assert.equal(h.uci.saves, 0, `expected "${bad}" to fail validation`);
    assert.ok(downRow.classList.contains('u-invalid'), `expected u-invalid for "${bad}"`);
  }

  // 3. Lower bound 0.1 and upper bound 10000 -> accepted
  setInput(downInput, '0.1');
  setInput(upInput, '10000');
  apply.click();
  await tick();
  assert.equal(h.uci.saves, 1);
  assert.equal(h.uci.get('sqm', 'br_guest', 'upload'), '100');
  assert.equal(h.uci.get('sqm', 'br_guest', 'download'), '10000000');
});

test('gracefully hides Bandwidth Limit when cortex.sqm is absent, sqm config missing, or interface is Tailscale', async () => {
  // 1. cortex.sqm physically absent
  const absent = makeHarness({ sqmPresent: false });
  await absent.mount();
  assert.equal(absent.networks.haveSqm, false);
  assert.equal(absent.networks.sqm, null);
  assert.equal(absent.calls.loadOpt.some((names) => names.includes('sqm')), false);

  absent.networks.edit(absent.uci.get('network', 'guest'));
  assert.equal(findRow(absent.drawer.box, 'Bandwidth Limit'), undefined);
  setInput(findRow(absent.drawer.box, 'Lease Time').querySelector('input'), '3h');
  findButton(absent.drawer.box, 'Apply Changes').click();
  await tick();
  absent.networks.remove('guest');
  assert.equal(absent.uci.ops.some(([, cfg]) => cfg === 'sqm'), false, 'zero sqm UCI calls when absent');

  // 2. cortex.sqm present, but /etc/config/sqm missing
  const noCfg = makeHarness({ sqmPresent: true, haveSqmConfig: false });
  await noCfg.mount();
  assert.equal(noCfg.networks.haveSqm, false);
  assert.equal(noCfg.networks.sqm, null);
  noCfg.networks.edit(noCfg.uci.get('network', 'guest'));
  assert.equal(findRow(noCfg.drawer.box, 'Bandwidth Limit'), undefined);

  // 3. Tailscale / unmanaged interface hidden even when sqm is available
  const ts = makeHarness({ sqmPresent: true, haveSqmConfig: true });
  ts.uci.store.network.push({ '.type': 'interface', '.name': 'tailscale', proto: 'none', device: 'tailscale0' });
  await ts.mount();
  assert.equal(ts.networks.haveSqm, true);
  ts.networks.edit(ts.uci.get('network', 'tailscale'));
  assert.equal(findRow(ts.drawer.box, 'Bandwidth Limit'), undefined);
});

test('Dashboard sqm.widget() isolates WAN queues from Guest/LAN bandwidth caps', async () => {
  // 1. Only a Guest LAN cap active -> Dashboard card shows Off (not mislabeled as WAN)
  const guestOnly = makeHarness();
  guestOnly.uci.store.sqm = [
    { '.type': 'queue', '.name': 'br_guest', interface: 'br-guest', enabled: '1', upload: '25000', download: '10000' },
  ];
  await guestOnly.sqm.load();
  const dashSnap = {
    wans: [{ interface: 'wan', proto: 'dhcp', device: 'eth0', l3_device: 'eth0', up: true }],
    lan: { interface: 'lan', device: 'br-lan', l3_device: 'br-lan' },
    ifaces: [
      { interface: 'wan', proto: 'dhcp', device: 'eth0', l3_device: 'eth0' },
      { interface: 'lan', proto: 'static', device: 'br-lan', l3_device: 'br-lan' },
      { interface: 'guest', proto: 'static', device: 'br-guest', l3_device: 'br-guest' },
    ],
    netcfg: {
      wan: { '.type': 'interface', '.name': 'wan', proto: 'dhcp', device: 'eth0' },
      lan: { '.type': 'interface', '.name': 'lan', proto: 'static', device: 'br-lan' },
      guest: { '.type': 'interface', '.name': 'guest', proto: 'static', device: 'br-guest' },
    },
  };
  const offCard = guestOnly.sqm.widget({ haveSqm: true, snap: dashSnap });
  assert.match(offCard.textContent, /Off/);
  assert.match(offCard.textContent, /Turn on Smart Queues/);
  assert.doesNotMatch(offCard.textContent, /br-guest/);

  // 2. Guest LAN cap listed FIRST + WAN PPPoE queue listed SECOND -> picks WAN queue
  const both = makeHarness();
  both.uci.store.sqm = [
    { '.type': 'queue', '.name': 'br_guest', interface: 'br-guest', enabled: '1', upload: '25000', download: '10000' },
    { '.type': 'queue', '.name': 'pppoe_wan', interface: 'pppoe-wan', enabled: '1', download: '100000', upload: '20000' },
  ];
  await both.sqm.load();
  const pppSnap = {
    wans: [{ interface: 'wan', proto: 'pppoe', device: 'eth0', l3_device: 'pppoe-wan', up: true }],
    ifaces: [
      { interface: 'wan', proto: 'pppoe', device: 'eth0', l3_device: 'pppoe-wan' },
      { interface: 'guest', proto: 'static', device: 'br-guest', l3_device: 'br-guest' },
    ],
    netcfg: {
      wan: { '.type': 'interface', '.name': 'wan', proto: 'pppoe', device: 'eth0' },
      guest: { '.type': 'interface', '.name': 'guest', proto: 'static', device: 'br-guest' },
    },
  };
  const wanCard = both.sqm.widget({ haveSqm: true, snap: pppSnap });
  assert.match(wanCard.textContent, /Active/);
  assert.match(wanCard.textContent, /Smart Queues on pppoe-wan: ↓ 100, ↑ 20 Mbit\/s/);

  // 3. Non-bridge LAN device (eth2 static) capped, no WAN queue -> Dashboard card shows Off
  const ethLan = makeHarness({
    uciData: {
      network: [
        { '.type': 'interface', '.name': 'wan', proto: 'dhcp', device: 'eth0' },
        { '.type': 'interface', '.name': 'iot', proto: 'static', device: 'eth2' },
      ],
      firewall: [
        { '.type': 'zone', '.name': 'z_wan', name: 'wan', network: ['wan'] },
      ],
      sqm: [
        { '.type': 'queue', '.name': 'eth2', interface: 'eth2', enabled: '1', upload: '15000', download: '5000' },
      ],
    },
  });
  await ethLan.sqm.load();
  const ethLanCard = ethLan.sqm.widget({ haveSqm: true });
  assert.match(ethLanCard.textContent, /Off/);
  assert.doesNotMatch(ethLanCard.textContent, /eth2/);

  // 4. Bridged WAN (br-wan) with SQM enabled -> still recognized as WAN Active
  const bridgedWan = makeHarness({
    uciData: {
      network: [],
      firewall: [],
      sqm: [
        { '.type': 'queue', '.name': 'br_guest', interface: 'br-guest', enabled: '1', upload: '10000', download: '5000' },
        { '.type': 'queue', '.name': 'br_wan', interface: 'br-wan', enabled: '1', download: '200000', upload: '50000' },
      ],
    },
  });
  await bridgedWan.sqm.load();
  const brWanCard = bridgedWan.sqm.widget({
    haveSqm: true,
    snap: {
      wans: [{ interface: 'wan', proto: 'dhcp', device: 'br-wan', l3_device: 'br-wan', up: true }],
      ifaces: [],
      netcfg: {},
    },
  });
  assert.match(brWanCard.textContent, /Active/);
  assert.match(brWanCard.textContent, /Smart Queues on br-wan: ↓ 200, ↑ 50 Mbit\/s/);
});
