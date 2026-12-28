// NODE_PATH=.work/tests/node_modules node --test tests/fw-selectors.test.cjs
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { JSDOM } = require('jsdom');

const resources = path.join(__dirname, '../overlay/www/luci-static/resources');
const format = function (...args) { return this.replace(/%[sd]/g, () => args.shift()); };
String.prototype.format ||= format;

const TV = 'aa:bb:cc:dd:ee:ff';
const NETWORKS = [
  { '.name': 'loopback', proto: 'static', ipaddr: '127.0.0.1', netmask: '255.0.0.0' },
  { '.name': 'lan', proto: 'static', ipaddr: '192.168.10.1', netmask: '255.255.255.0' },
  { '.name': 'iot', proto: 'static', ipaddr: [ '192.168.20.1/24' ], ip6addr: [ '2001:DB8:0:21ff::1/60', 'fe80::1/64' ] },
  { '.name': 'wan', proto: 'dhcp' }
];
const HINTS = {
  'AA:BB:CC:DD:EE:FF': { name: 'Apple TV', ipaddrs: [ '192.168.10.5' ] },
  '02:00:00:00:00:09': { ipaddrs: [ '192.168.10.9' ] },
  '02:00:00:00:00:01': { name: 'router', ipaddrs: [ '192.168.10.1' ] }
};

/* fw.js on the real data.js and set.js, over an in-memory uci */
function setup({ networks = NETWORKS, hints = HINTS, leases = {}, ident, rules = [], ipsets = [] } = {}) {
  const { window } = new JSDOM('<!doctype html><body></body>', { url: 'https://router.test/' });
  const { document } = window;
  window.HTMLElement.prototype.scrollIntoView = () => {};
  function E(tag, attrs, children = []) {
    const el = document.createElement(tag);
    for (const [ key, val ] of Object.entries(attrs || {})) {
      if (typeof val === 'function') el.addEventListener(key, val);
      else if (val != null) el.setAttribute(key, val);
    }
    el.append(...[ children ].flat(Infinity).filter((x) => x != null && x !== false));
    return el;
  }
  const db = {
    network: networks.map((s) => ({ '.type': 'interface', ...s })),
    firewall: [
      { '.type': 'zone', '.name': 'z1', name: 'lan', network: [ 'lan' ] },
      { '.type': 'zone', '.name': 'z2', name: 'iot', network: [ 'iot' ] },
      { '.type': 'zone', '.name': 'z3', name: 'wan', network: [ 'wan' ] },
      ...ipsets.map((s, i) => ({ '.type': 'ipset', '.name': `set${i}`, ...s })),
      ...rules.map((s, i) => ({ '.type': 'rule', '.name': `rule${i}`, name: `Rule ${i}`, src: 'lan', dest: 'wan', ...s }))
    ]
  };
  const find = (conf, sid) => db[conf].find((s) => s['.name'] == sid);
  const uci = {
    load: async () => {}, save: async () => {},
    sections: (conf, type) => (db[conf] || []).filter((s) => !type || s['.type'] == type),
    get: (conf, sid, opt) => opt ? find(conf, sid)?.[opt] : find(conf, sid),
    set: (conf, sid, opt, val) => { find(conf, sid)[opt] = val; },
    unset: (conf, sid, opt) => { delete find(conf, sid)[opt]; },
    add: (conf, type) => { db[conf].push({ '.type': type, '.name': 'new' }); return 'new'; }
  };
  const calls = [];
  const rpc = { declare: ({ object, method }) => async () => {
    calls.push(`${object}.${method}`);
    if (method == 'getHostHints') { if (hints instanceof Error) throw hints; return hints; }
    if (method == 'getDHCPLeases') return leases;
    if (method == 'getNetworkDevices') return { 'br-lan': { mac: '02:00:00:00:00:01' } };
    if (method == 'dump') return [];
    if (object == 'session') return { access: !!ident };
    if (object == 'cortex.clientid') return { clients: ident };
    return {};
  } };
  /* LuCI's Class.extend, as far as these modules use it */
  const baseclass = { extend: (proto) => proto.__init__ ? function (...args) { const o = Object.create(proto); o.__init__(...args); return o; } : proto };
  const L = { toArray: (v) => v == null || v === '' ? [] : Array.isArray(v) ? v : [ v ], url: (s) => `/${s}` };
  const ui = { changes: { init: async () => {}, apply() {} }, addNotification() {}, hideModal() {} };
  const base = { baseclass, dom: { content: (n, c) => n.replaceChildren(...[ c ].flat(Infinity).filter((x) => x != null)) }, uci, ui, rpc, poll: {}, L, E, _: (s) => s,
    window, document, location: window.location, sessionStorage: window.sessionStorage, Event: window.Event, HTMLElement: window.HTMLElement, models: { lookup: () => null } };
  const module = (file, env) => Function(...Object.keys(env), fs.readFileSync(path.join(resources, `cortex/${file}.js`), 'utf8'))(...Object.values(env));
  const data = module('data', base);
  data.icon = () => '';
  const set = module('set', { ...base, data });
  const drawer = {};
  const cui = module('ui', { ...base, data, fs: {}, recognition: {}, cchart: {} });
  cui.formDrawer = { open: (title, tabs) => { drawer.title = title; drawer.node = tabs[0].render(); }, close() {} };
  const editor = set.editor;
  set.editor = (o) => { drawer.o = o; return editor.call(set, o); };
  const fw = module('fw', { ...base, data, set, cui });
  const m = new fw.Model([]);

  return {
    db, calls, fw, m, data, cui, drawer,
    async open(rule) {
      await fw.editRule(null, m, rule == null ? null : find('firewall', `rule${rule}`), null, () => {});
      const form = drawer.o.form;
      const field = (key) => form.rows.find((f) => f.key == key);
      return {
        form, field,
        value: (key) => form.values()[key],
        radio: (key, v) => field(key).ctl.querySelector(`input[value="${v}"]`),
        pick(key, v) { this.radio(key, v).checked = true; form.changed(); },
        choose(key, v) { field(key).ctl.value = v; form.changed(); },
        options: (key) => [ ...field(key).ctl.options ].map((o) => [ o.value, o.textContent ]),
        error(key) { form.validate(); return field(key).err.textContent; },
        async save() {
          assert.equal(form.validate(), true, form.node.textContent);
          await drawer.o.save(form.values());
          return find('firewall', rule == null ? 'new' : `rule${rule}`);
        }
      };
    }
  };
}

test('a device policy stores src_mac and reopens as the same device', async () => {
  const t = setup();
  let d = await t.open();
  assert.deepEqual(d.options('src_dev'), [ [ '02:00:00:00:00:09', '192.168.10.9 (02:00:00:00:00:09)' ], [ TV, `Apple TV (${TV})` ] ], 'sorted, without the router itself');
  d.form.rows.find((f) => f.key == 'name').ctl.value = 'TV';
  d.pick('src_kind', 'device');
  assert.equal(d.field('src_dev').row.hidden, false);
  assert.equal(d.field('src_net').row.hidden, true);
  d.choose('src_dev', TV);
  d.choose('src', '@gw');
  assert.match(d.error('src_dev'), /Gateway/);
  d.choose('src', 'lan');
  const rule = await d.save();
  assert.deepEqual(rule.src_mac, [ TV ]);
  assert.equal('src_ip' in rule || 'ipset' in rule, false);

  rule['.name'] = 'rule0';
  d = await t.open(0);
  assert.equal(d.value('src_kind'), 'device');
  assert.equal(d.value('src_dev'), TV);
  assert.equal(d.form.dirty(), false);
});

test('switching to a device clears the source address and the source object', async () => {
  const t = setup({ ipsets: [ { name: 'cams', match: [ 'src_mac' ] } ], rules: [ { src_ip: '192.168.10.7' }, { ipset: 'cams src' } ] });
  for (const [ i, kind ] of [ [ 0, 'ip' ], [ 1, 'object' ] ]) {
    const d = await t.open(i);
    assert.equal(d.value('src_kind'), kind);
    d.pick('src_kind', 'device');
    d.choose('src_dev', TV);
    const rule = await d.save();
    assert.deepEqual(rule.src_mac, [ TV ]);
    assert.equal('src_ip' in rule || 'ipset' in rule, false);
  }
});

test('only one known, plain MAC opens as a device; the rest stays as typed', async () => {
  const t = setup({ ipsets: [ { name: 'cams', match: [ 'src_mac' ] } ], rules: [
    { src_mac: TV.toUpperCase() }, { src_mac: '02:00:00:00:00:77' }, { src_mac: [ TV, '02:00:00:00:00:09' ] }, { src_mac: `!${TV}` },
    { src_mac: TV, src_ip: '192.168.10.5' }, { src_mac: TV, ipset: '!cams src' }
  ] });
  const kinds = [ 'device', 'mac', 'mac', 'mac', 'both', 'mac' ];
  for (const [ i, kind ] of kinds.entries()) {
    const before = structuredClone(t.db.firewall.find((s) => s['.name'] == `rule${i}`));
    const d = await t.open(i);
    assert.equal(d.value('src_kind'), kind, `rule${i}`);
    if (i) assert.deepEqual(await d.save(), before, `rule${i} is unchanged by a save`);
    else assert.equal(d.value('src_dev'), TV);
  }
});

test('network policies store the subnet, not the router address, and reopen as networks', async () => {
  const t = setup();
  let d = await t.open();
  const nets = [ [ '192.168.20.0/24', 'IoT (192.168.20.0/24)' ], [ '2001:db8:0:21f0::/60', 'IoT (2001:db8:0:21f0::/60)' ], [ '192.168.10.0/24', 'LAN (192.168.10.0/24)' ] ];
  assert.deepEqual(d.options('src_net'), nets);
  assert.deepEqual(d.options('dest_net'), nets);
  d.field('name').ctl.value = 'Nets';
  d.pick('src_kind', 'network');
  d.choose('src_net', '192.168.10.0/24');
  d.pick('dest_kind', 'network');
  d.choose('dest_net', '192.168.20.0/24');
  const rule = await d.save();
  assert.deepEqual([ rule.src_ip, rule.dest_ip ], [ [ '192.168.10.0/24' ], [ '192.168.20.0/24' ] ]);
  assert.equal('src_mac' in rule || 'ipset' in rule, false);

  rule['.name'] = 'rule0';
  d = await t.open(0);
  assert.deepEqual([ 'src_kind', 'src_net', 'dest_kind', 'dest_net' ].map(d.value), [ 'network', '192.168.10.0/24', 'network', '192.168.20.0/24' ]);
  assert.equal(d.form.dirty(), false);
});

test('switching to a network clears the MAC and the object', async () => {
  const t = setup({ ipsets: [ { name: 'nas', match: [ 'dest_ip' ] } ], rules: [ { src_mac: TV, ipset: 'nas dest' } ] });
  const d = await t.open(0);
  assert.deepEqual([ d.value('src_kind'), d.value('dest_kind') ], [ 'device', 'object' ]);
  d.pick('src_kind', 'network');
  d.pick('dest_kind', 'network');
  const rule = await d.save();
  assert.equal('src_mac' in rule || 'ipset' in rule, false);
  assert.deepEqual([ rule.src_ip, rule.dest_ip ], [ [ '192.168.20.0/24' ], [ '192.168.20.0/24' ] ]);
});

test('hosts, several, negated and unknown subnets stay in IP mode unchanged', async () => {
  const values = [ '192.168.20.1/24', '192.168.20.7', [ '192.168.10.0/24', '192.168.20.0/24' ], '!192.168.20.0/24', '10.9.0.0/16' ];
  const t = setup({ rules: values.map((v) => ({ src_ip: v, dest_ip: v })) });
  for (const i of values.keys()) {
    const before = structuredClone(t.db.firewall.find((s) => s['.name'] == `rule${i}`));
    const d = await t.open(i);
    assert.deepEqual([ d.value('src_kind'), d.value('dest_kind') ], [ 'ip', 'ip' ], String(values[i]));
    assert.deepEqual(await d.save(), before);
  }
});

test('IP version is checked against the chosen networks', async () => {
  const d = await setup().open();
  d.field('name').ctl.value = 'Family';
  d.pick('src_kind', 'network');
  d.choose('src_net', '192.168.20.0/24');
  d.pick('family', 'ipv6');
  assert.equal(d.error('family'), 'IPv4 addresses in an IPv6 policy.');
  d.pick('family', 'ipv4');
  assert.equal(d.error('family'), '');
  d.pick('dest_kind', 'network');
  d.choose('dest_net', '2001:db8:0:21f0::/60');
  assert.equal(d.error('family'), 'IPv6 addresses in an IPv4 policy.');
  d.pick('family', 'any');
  assert.equal(d.error('family'), 'Source and destination addresses are of different IP versions.');
  /* a network left behind under another choice does not count */
  d.pick('src_kind', 'device');
  d.pick('family', 'ipv6');
  assert.equal(d.error('family'), '');
});

test('choices fw4 cannot match stay disabled and Device is source-only', async () => {
  const d = await setup().open();
  assert.equal(d.radio('src_kind', 'device').disabled, false);
  assert.equal(d.radio('src_kind', 'network').disabled, false);
  assert.equal(d.radio('dest_kind', 'network').disabled, false);
  assert.equal(d.radio('dest_kind', 'device'), null);
  for (const [ key, v ] of [ [ 'dest_kind', 'app' ], [ 'dest_kind', 'domain' ], [ 'dest_kind', 'region' ], [ 'src_pk', 'list' ], [ 'dest_pk', 'list' ] ])
    assert.equal(d.radio(key, v).disabled, true, `${key} ${v}`);
});

test('without devices or networks their choices are disabled and rules still open', async () => {
  for (const hints of [ {}, new Error('denied') ]) {
    const t = setup({ networks: [ { '.name': 'wan', proto: 'dhcp', ipaddr: '192.168.1.2' } ], hints, rules: [ { src_mac: TV, dest_ip: '192.168.20.0/24' } ] });
    const d = await t.open(0);
    for (const [ key, v ] of [ [ 'src_kind', 'device' ], [ 'src_kind', 'network' ], [ 'dest_kind', 'network' ] ])
      assert.equal(d.radio(key, v).disabled, true, `${key} ${v}`);
    assert.deepEqual([ d.value('src_kind'), d.value('dest_kind') ], [ 'mac', 'ip' ]);
  }
});

test('networks that share a subnet share one choice', async () => {
  const d = await setup({ networks: [ { '.name': 'lan', proto: 'static', ipaddr: '10.0.0.1/24' }, { '.name': 'iot', proto: 'static', ipaddr: '10.0.0.2/24' } ] }).open();
  assert.deepEqual(d.options('src_net'), [ [ '10.0.0.0/24', 'LAN, IoT (10.0.0.0/24)' ] ]);
});

test('devices are read once, on the first drawer, and prefer the alias', async () => {
  const t = setup({ ident: { [TV]: { name: 'AppleTV', alias: { name: 'Living room' } } }, leases: { dhcp_leases: [ { macaddr: '02:00:00:00:00:0A', hostname: 'printer', ipaddr: '192.168.10.10' } ] } });
  assert.deepEqual(t.calls, []);
  const d = await t.open();
  assert.deepEqual(d.options('src_dev').map((o) => o[1]), [ '192.168.10.9 (02:00:00:00:00:09)', `Living room (${TV})`, 'printer (02:00:00:00:00:0a)' ]);
  await t.open();
  assert.equal(t.calls.filter((c) => c == 'luci-rpc.getHostHints').length, 1);
  assert.equal(t.calls.some((c) => /Wireless|iwinfo|file\./.test(c)), false);
});

test('a malformed interface address offers no network and does not block the editor', async () => {
  const bad = [ '2001:db8:::1/64', '2001:db8::1/255.255.255.0', '2001:db8::1/64/extra', '2001:db8::1/', '2001:db8::1/129' ];
  const d = await setup({ networks: [
    { '.name': 'lan', proto: 'static', ipaddr: [ '192.168.1.1/24/extra', '192.168.2.1/24', '192.168.3.1/255.0.255.0', '192.168.4.1/0.0.0.1' ], ip6addr: [ ...bad, '2001:db8:1::1/64' ] },
    { '.name': 'badmask', proto: 'static', ipaddr: '192.168.5.1', netmask: '255.0.255.0' }
  ] }).open();
  assert.deepEqual(d.options('src_net').map((o) => o[0]), [ '192.168.2.0/24', '2001:db8:1::/64' ]);
});

test('IPv6-only, static-host, and link-local-only clients are handled properly', async () => {
  const v6Only = '02:00:00:00:00:0b';
  const staticHost = '02:00:00:00:00:0c';
  const llOnly = '02:00:00:00:00:0d';
  const t = setup({ hints: {
    [v6Only.toUpperCase()]: { ip6addrs: [ '2001:db8::5' ] },
    [staticHost.toUpperCase()]: { name: 'NAS' },
    [llOnly.toUpperCase()]: { ip6addrs: [ 'fe80::1' ] }
  } });
  const d = await t.open();
  assert.deepEqual(d.options('src_dev'), [
    [ v6Only, v6Only ],
    [ staticHost, `NAS (${staticHost})` ]
  ]);
});

test('switching between Device, Network, IP, and Any clears stale UCI fields', async () => {
  const t = setup({ rules: [ { src_mac: TV, dest_ip: '192.168.20.0/24' } ] });
  let d = await t.open(0);
  d.pick('src_kind', 'network');
  d.choose('src_net', '192.168.10.0/24');
  d.pick('dest_kind', 'any');
  let rule = await d.save();
  assert.deepEqual(rule.src_ip, [ '192.168.10.0/24' ]);
  assert.equal('src_mac' in rule, false);
  assert.equal('dest_ip' in rule, false);

  d = await t.open(0);
  d.pick('src_kind', 'any');
  rule = await d.save();
  assert.equal('src_ip' in rule, false);
  assert.equal('src_mac' in rule, false);
});

test('an upper-case MAC or IPv6 subnet reopens as its choice, unchanged', async () => {
  const t = setup({ rules: [ { src_mac: TV.toUpperCase() }, { src_ip: '2001:DB8:0:21F0::/60', dest_ip: '2001:db8:0:21F0::/60' } ] });
  let d = await t.open(0);
  assert.deepEqual([ d.value('src_kind'), d.value('src_dev'), d.form.dirty() ], [ 'device', TV, false ]);
  d = await t.open(1);
  assert.deepEqual([ 'src_kind', 'src_net', 'dest_kind', 'dest_net' ].map(d.value), [ 'network', '2001:db8:0:21f0::/60', 'network', '2001:db8:0:21f0::/60' ]);
  assert.equal(d.form.dirty(), false);
});

test('devices are asked for again after a failure', async () => {
  let t = setup();
  const known = t.data.knownClients;
  t.data.knownClients = async () => { throw new Error('timeout'); };
  assert.equal((await t.open()).radio('src_kind', 'device').disabled, true);
  t.data.knownClients = known;
  assert.equal((await t.open()).radio('src_kind', 'device').disabled, false);

  /* knownClients() turns a failed request into an empty list */
  t = setup({ hints: new Error('timeout') });
  await t.open();
  await t.open();
  assert.equal(t.calls.filter((c) => c == 'luci-rpc.getHostHints').length, 2);
});

test('a policy that is still loading does not replace a newer drawer', async () => {
  const t = setup({ rules: [ {}, {} ] });
  let done;
  t.data.knownClients = () => new Promise((resolve) => { done = resolve; });
  const edit = (i) => t.fw.editRule(null, t.m, t.db.firewall.find((s) => s['.name'] == `rule${i}`), null, () => {});

  let first = edit(0);
  t.cui.drawer('Port Forward', () => 'form');
  done([]);
  await first;
  assert.equal(t.drawer.title, 'Port Forward');

  const titles = [];
  const open = t.cui.formDrawer.open;
  t.cui.formDrawer.open = (title, tabs) => { titles.push(title); open(title, tabs); };
  first = edit(0);
  const second = edit(1);
  done([]);
  await Promise.all([ first, second ]);
  assert.deepEqual(titles, [ 'Rule 1' ]);
});
