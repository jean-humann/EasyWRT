const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { JSDOM } = require('jsdom');

const RES = path.join(__dirname, '..', 'overlay', 'www', 'luci-static', 'resources');

function createHarness({ firewall = {}, dhcp = {}, network = {}, countersResult = { available: true, counters: {} }, countersReject = false } = {}) {
  const dom = new JSDOM('<!doctype html><html><body><div id="root"></div></body></html>', {
    url: 'http://192.168.1.1/cgi-bin/luci/admin/settings/policy/table'
  });
  const { window } = dom;
  const { document } = window;

  window.String.prototype.format = function (...args) {
    let i = 0;
    return this.replace(/%[sd]/g, () => String(args[i++] ?? ''));
  };

  function E(tag, attrs, children) {
    const el = document.createElement(tag);
    if (attrs && typeof attrs === 'object') {
      for (const [k, v] of Object.entries(attrs)) {
        if (v == null || v === false) continue;
        if (typeof v === 'function') el.addEventListener(k, v);
        else el.setAttribute(k, v === true ? '' : String(v));
      }
    }
    const append = (child) => {
      if (child == null || child === '' || child === false) return;
      if (Array.isArray(child)) child.forEach(append);
      else if (child instanceof window.Node) el.appendChild(child);
      else el.appendChild(document.createTextNode(String(child)));
    };
    append(children);
    return el;
  }

  const domMod = {
    content(node, children) {
      node.textContent = '';
      const append = (child) => {
        if (child == null || child === '' || child === false) return;
        if (Array.isArray(child)) child.forEach(append);
        else if (child instanceof window.Node) node.appendChild(child);
        else node.appendChild(document.createTextNode(String(child)));
      };
      append(children);
      return node;
    }
  };

  const store = {
    firewall: structuredClone(firewall),
    dhcp: structuredClone(dhcp),
    network: structuredClone(network)
  };
  let nextSid = 1;
  const uciOps = [];

  const uci = {
    load: async () => {},
    save: async () => {},
    sections(cfg, type) {
      const bucket = store[cfg] || {};
      if (type) return (bucket[type] || []).map((s) => s);
      return Object.values(bucket).flat();
    },
    get(cfg, sid, opt) {
      const all = this.sections(cfg);
      const sec = all.find((s) => s['.name'] === sid);
      if (!sec) return null;
      return opt == null ? sec : (sec[opt] ?? null);
    },
    add(cfg, type) {
      const sid = `cfg_new_${nextSid++}`;
      store[cfg] = store[cfg] || {};
      store[cfg][type] = store[cfg][type] || [];
      store[cfg][type].push({ '.name': sid, '.type': type });
      uciOps.push(['add', cfg, type, sid]);
      return sid;
    },
    set(cfg, sid, opt, val) {
      const sec = this.get(cfg, sid);
      if (sec) sec[opt] = val;
      uciOps.push(['set', cfg, sid, opt, val]);
    },
    unset(cfg, sid, opt) {
      const sec = this.get(cfg, sid);
      if (sec) delete sec[opt];
      uciOps.push(['unset', cfg, sid, opt]);
    },
    remove(cfg, sid) {
      const bucket = store[cfg] || {};
      for (const k of Object.keys(bucket))
        bucket[k] = bucket[k].filter((s) => s['.name'] !== sid);
      uciOps.push(['remove', cfg, sid]);
    }
  };

  const L = {
    toArray: (v) => v == null ? [] : Array.isArray(v) ? v : [v],
    url: (p) => `/cgi-bin/luci/${p}`,
    resolveDefault(promise, fallback) {
      return Promise.resolve(promise).then((v) => v ?? fallback, () => fallback);
    }
  };

  const rpcCalls = [];
  const rpc = {
    declare({ object, method }) {
      return () => {
        rpcCalls.push([object, method]);
        if (object === 'cortex.fw' && method === 'counters') {
          return countersReject ? Promise.reject(new Error('Object not found')) : Promise.resolve(countersResult);
        }
        return Promise.resolve({});
      };
    }
  };

  const data = {
    knownClients: async () => [],
    IP4: /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/,
    MAC: /^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$/,
    isIp: () => true,
    isIp6: () => false,
    ip2n: () => null,
    n2ip: () => '0.0.0.0',
    v6expand: (s) => s,
    netOf: () => null,
    splitList: (v) => L.toArray(v).join(' ').split(/[ \t\r\n,]+/).filter(Boolean),
    netLabel: (n) => n,
    isMainTable: (t) => t == null || ['main', '254'].includes(String(t)),
    icon: (name) => E('span', { class: `icon-${name}` }),
    chip: (text, cls) => E('span', { class: `u-chip ${cls || ''}` }, [text]),
    ifaces: async () => [],
    leases: async () => [],
    radios: async () => [],
    ports: async () => [],
    loadOpt: async () => {},
    fmtBytes(n) {
      n = +n || 0;
      const u = ['B', 'KB', 'MB', 'GB', 'TB'];
      let i = 0;
      while (n >= 1000 && i < u.length - 1) { n /= 1000; i++; }
      return `${n >= 100 || i === 0 ? n.toFixed(0) : n.toFixed(1)} ${u[i]}`;
    }
  };

  const baseclass = {
    extend(proto) {
      function Cls(...args) {
        if (typeof this.__init__ === 'function') this.__init__(...args);
      }
      Cls.prototype = Object.assign(Object.create(null), proto);
      return Object.assign(Cls, proto);
    }
  };

  let lastDrawer = null;
  const cui = {
    drawerTurn: 0,
    chip: (text, cls) => E('span', { class: `u-chip ${cls || ''}` }, [text]),
    icon: (name) => E('span', { class: `icon-${name}` }),
    check: (label, count, checked, onchange) => E('label', {}, [
      E('input', { type: 'checkbox', checked: checked ? '' : null, change: (ev) => onchange(ev.target.checked) }),
      label
    ]),
    group: (_id, title, body) => E('div', { class: 'u-group' }, [E('h3', {}, [title]), body]),
    drawer(title, renderFn) {
      const close = () => {};
      const node = renderFn(close);
      lastDrawer = { title, node };
      document.body.appendChild(node);
      return node;
    }
  };

  const ui = {
    changes: { init: async () => {}, apply: () => {} },
    addNotification: () => {},
    showModal: () => {},
    hideModal: () => {}
  };

  function evalModule(rel, extraEnv) {
    const code = fs.readFileSync(path.join(RES, rel), 'utf8');
    const env = {
      window, document, HTMLElement: window.HTMLElement, Event: window.Event, Node: window.Node,
      location: window.location, URLSearchParams: window.URLSearchParams, CSS: { escape: (s) => s },
      E, L, _: (s) => s, dom: domMod, uci, ui, rpc, data, cui, baseclass,
      view: { extend: (x) => Object.create(x) },
      ...extraEnv
    };
    return window.Function(...Object.keys(env), code)(...Object.values(env));
  }

  const set = evalModule('cortex/set.js', {});
  set.useStyles = async () => {};
  const fw = evalModule('cortex/fw.js', { set });
  const policytable = evalModule('view/cortex/set/policytable.js', { set, fw });

  return { dom, window, document, uci, uciOps, rpcCalls, set, fw, policytable, getDrawer: () => lastDrawer };
}

test('Policy Table and Zones fw.table render real hit counters with fw4 default-on semantics', async () => {
  const h = createHarness({
    firewall: {
      zone: [
        { '.name': 'z_lan', name: 'lan', input: 'ACCEPT', output: 'ACCEPT', forward: 'ACCEPT', network: 'lan' },
        { '.name': 'z_wan', name: 'wan', input: 'REJECT', output: 'ACCEPT', forward: 'REJECT', network: 'wan' }
      ],
      rule: [
        { '.name': 'r1', name: 'Allow-Ping', src: 'wan', proto: 'icmp', target: 'ACCEPT' },
        { '.name': 'r2', name: 'Block-Telnet', src: 'lan', dest: 'wan', dest_port: '23', target: 'DROP', counter: '1' },
        { '.name': 'r3', name: 'Allow-DHCP', src: 'wan', proto: 'udp', target: 'ACCEPT', counter: '0' },
        { '.name': 'r4', name: 'Staged-Rule', src: 'lan', dest: 'wan', target: 'ACCEPT' }
      ],
      nat: [
        { '.name': 'n1', name: 'SNAT-DefaultOn', src: 'wan', target: 'SNAT', snat_ip: '198.51.100.1' },
        { '.name': 'n2', name: 'SNAT-Off', src: 'wan', target: 'SNAT', snat_ip: '198.51.100.2', counter: '0' }
      ]
    },
    countersResult: {
      available: true,
      counters: {
        'Allow-Ping': { packets: 1234, bytes: 103656, rules: 2 },
        'Block-Telnet': { packets: 0, bytes: 0, rules: 1 },
        'SNAT-DefaultOn': { packets: 77, bytes: 6160, rules: 1 }
      }
    }
  });

  const m = await h.fw.load();
  assert.deepEqual(h.rpcCalls, [['cortex.fw', 'counters'], ['uci', 'changes']]);

  // Zones table (fw.table)
  const zonesTable = h.fw.table(m, { f: { builtin: false }, redraw: () => {}, edit: () => {} });
  const zoneHeaders = [...zonesTable.querySelectorAll('thead th')].map((th) => th.textContent.trim());
  assert.ok(zoneHeaders.includes('Hits'));
  assert.ok(!zoneHeaders.includes('Last Hit'), 'Last Hit placeholder column must be removed');

  const hitsHeaderTip = zonesTable.querySelector('thead th [data-tip]')?.getAttribute('data-tip') || '';
  assert.match(hitsHeaderTip, /last firewall reload/i);
  assert.match(hitsHeaderTip, /new connections/i);
  assert.match(hitsHeaderTip, /established\/related/i);

  const zoneRows = [...zonesTable.querySelectorAll('tbody tr')];
  const hitColIdx = zoneHeaders.indexOf('Hits');
  const zoneHitsByName = Object.fromEntries(zoneRows.map((tr) => [
    tr.querySelector('strong').textContent,
    {
      text: tr.children[hitColIdx].textContent.trim(),
      tip: tr.children[hitColIdx].querySelector('[data-tip]')?.getAttribute('data-tip') || ''
    }
  ]));
  assert.equal(zoneHitsByName['Allow-Ping'].text, `${(1234).toLocaleString()} (104 KB)`);
  assert.match(zoneHitsByName['Allow-Ping'].tip, /last firewall reload/i);
  assert.equal(zoneHitsByName['Block-Telnet'].text, '0 (0 B)');
  assert.equal(zoneHitsByName['Allow-DHCP'].text, '—');
  assert.equal(zoneHitsByName['Allow-DHCP'].tip, 'Hit counting is off for this policy.');
  assert.equal(zoneHitsByName['Staged-Rule'].text, '—');
  assert.match(zoneHitsByName['Staged-Rule'].tip, /apply changes/i);

  // Policy Table view
  const root = h.policytable.render(m);
  const ptHeaders = [...root.querySelectorAll('thead th')].map((th) => th.textContent.trim());
  assert.ok(ptHeaders.includes('Hits'));
  assert.ok(!ptHeaders.includes('Last Hit'));

  const ptHitIdx = ptHeaders.indexOf('Hits');
  const ptRows = [...root.querySelectorAll('tbody tr')];
  const ptHitsByName = Object.fromEntries(ptRows.map((tr) => [
    tr.children[0].textContent.trim(),
    {
      text: tr.children[ptHitIdx].textContent.trim(),
      tip: tr.children[ptHitIdx].querySelector('[data-tip]')?.getAttribute('data-tip') || ''
    }
  ]));
  assert.equal(ptHitsByName['Allow-Ping'].text, `${(1234).toLocaleString()} (104 KB)`);
  assert.equal(ptHitsByName['Block-Telnet'].text, '0 (0 B)');
  assert.equal(ptHitsByName['Allow-DHCP'].text, '—');
  assert.equal(ptHitsByName['Allow-DHCP'].tip, 'Hit counting is off for this policy.');
  assert.equal(ptHitsByName['Staged-Rule'].text, '—');
  assert.match(ptHitsByName['Staged-Rule'].tip, /apply changes/i);
  assert.equal(ptHitsByName['SNAT-DefaultOn'].text, '77 (6.2 KB)');
  assert.equal(ptHitsByName['SNAT-Off'].text, '—');
  assert.equal(ptHitsByName['SNAT-Off'].tip, 'Hit counting is off for this policy.');
});

test('staged firewall changes hide positional counters until reload', async () => {
  const h = createHarness({ countersResult: { available: true, counters: { '@rule[0]': { packets: 10 } } } });
  h.set.pending = async () => 1;
  const m = await h.fw.load();
  assert.equal(m.hitCounter('@rule[0]', true, true).state, 'pending');
  h.set.pending = async () => 0;
  assert.equal((await h.fw.load()).hitCounter('@rule[0]', true, true).packets, 10);
});

test('fw4Name matches named sections without option name, anonymous sections, and names with double quotes', async () => {
  const h = createHarness({
    firewall: {
      zone: [
        { '.name': 'z_lan', name: 'lan', input: 'ACCEPT', output: 'ACCEPT', forward: 'ACCEPT', network: 'lan' },
        { '.name': 'z_wan', name: 'wan', input: 'REJECT', output: 'ACCEPT', forward: 'REJECT', network: 'wan' }
      ],
      rule: [
        { '.name': 'guest_dns', '.anonymous': false, src: 'lan', dest: 'wan', target: 'ACCEPT' },
        { '.name': 'cfg0292bd', '.anonymous': true, src: 'lan', dest: 'wan', target: 'DROP' },
        { '.name': 'r_tv', '.anonymous': true, name: 'Jean "TV"', src: 'lan', dest: 'wan', target: 'DROP' }
      ],
      nat: [
        { '.name': 'lan_nat', '.anonymous': false, src: 'wan', target: 'SNAT', snat_ip: '198.51.100.10' },
        { '.name': 'cfg0399aa', '.anonymous': true, src: 'wan', target: 'SNAT', snat_ip: '198.51.100.11' },
        { '.name': 'n_quote', '.anonymous': true, name: 'Lab "DMZ"', src: 'wan', target: 'SNAT', snat_ip: '198.51.100.12' }
      ]
    },
    countersResult: {
      available: true,
      counters: {
        'guest_dns': { packets: 19, bytes: 1520, rules: 1 },
        '@rule[1]': { packets: 4, bytes: 320, rules: 1 },
        "Jean 'TV'": { packets: 88, bytes: 7040, rules: 1 },
        'lan_nat': { packets: 25, bytes: 2000, rules: 1 },
        '@nat[1]': { packets: 9, bytes: 720, rules: 1 },
        "Lab 'DMZ'": { packets: 33, bytes: 2640, rules: 1 }
      }
    }
  });

  // Direct helper unit assertions
  assert.equal(h.fw.fw4Name({ '.name': 'guest_dns', '.anonymous': false }, 'rule', 0), 'guest_dns');
  assert.equal(h.fw.fw4Name({ '.name': 'cfg0292bd', '.anonymous': true }, 'rule', 1), '@rule[1]');
  assert.equal(h.fw.fw4Name({ '.name': 'r_tv', name: 'Jean "TV"' }, 'rule', 2), "Jean 'TV'");

  const m = await h.fw.load();

  // Zones table
  const zonesTable = h.fw.table(m, { f: { builtin: false }, redraw: () => {}, edit: () => {} });
  const zHeaders = [...zonesTable.querySelectorAll('thead th')].map((th) => th.textContent.trim());
  const zHitIdx = zHeaders.indexOf('Hits');
  const zHits = Object.fromEntries([...zonesTable.querySelectorAll('tbody tr')].map((tr) => [
    tr.querySelector('strong').textContent,
    tr.children[zHitIdx].textContent.trim()
  ]));
  assert.equal(zHits['guest_dns'], '19 (1.5 KB)');
  assert.equal(zHits['cfg0292bd'], '4 (320 B)');
  assert.equal(zHits['Jean "TV"'], '88 (7.0 KB)');

  // Policy Table (rules + NATs)
  const root = h.policytable.render(m);
  const ptHeaders = [...root.querySelectorAll('thead th')].map((th) => th.textContent.trim());
  const ptHitIdx = ptHeaders.indexOf('Hits');
  const ptHits = Object.fromEntries([...root.querySelectorAll('tbody tr')].map((tr) => [
    tr.children[0].textContent.trim(),
    tr.children[ptHitIdx].textContent.trim()
  ]));
  assert.equal(ptHits['guest_dns'], '19 (1.5 KB)');
  assert.equal(ptHits['cfg0292bd'], '4 (320 B)');
  assert.equal(ptHits['Jean "TV"'], '88 (7.0 KB)');
  assert.equal(ptHits['lan_nat'], '25 (2.0 KB)');
  assert.equal(ptHits['cfg0399aa'], '9 (720 B)');
  assert.equal(ptHits['Lab "DMZ"'], '33 (2.6 KB)');
});

test('graceful fallback when cortex.fw RPC rejects or reports unavailable', async () => {
  for (const opts of [{ countersReject: true }, { countersResult: { available: false, counters: {} } }, { countersResult: null }]) {
    const h = createHarness({
      firewall: {
        zone: [{ '.name': 'z_lan', name: 'lan', input: 'ACCEPT', output: 'ACCEPT', forward: 'ACCEPT', network: 'lan' }],
        rule: [{ '.name': 'r1', name: 'Allow-Ping', src: 'lan', target: 'ACCEPT' }]
      },
      ...opts
    });
    const m = await h.fw.load();
    assert.equal(m.counters.available, false);
    const root = h.policytable.render(m);
    const headers = [...root.querySelectorAll('thead th')].map((th) => th.textContent.trim());
    const hitIdx = headers.indexOf('Hits');
    const ruleRow = [...root.querySelectorAll('tbody tr')].find((tr) => tr.children[0].textContent.trim() === 'Allow-Ping');
    assert.equal(ruleRow.children[hitIdx].textContent.trim(), '—');
    assert.match(ruleRow.children[hitIdx].querySelector('[data-tip]').getAttribute('data-tip'), /unavailable/i);
  }
});

test('duplicate policy names are flagged honestly without false Shared on disabled or counter=0 rules', async () => {
  const h = createHarness({
    firewall: {
      zone: [
        { '.name': 'z_lan', name: 'lan', input: 'ACCEPT', output: 'ACCEPT', forward: 'ACCEPT', network: 'lan' },
        { '.name': 'z_wan', name: 'wan', input: 'REJECT', output: 'ACCEPT', forward: 'REJECT', network: 'wan' }
      ],
      rule: [
        { '.name': 'r1', name: 'Block-IoT', src: 'lan', dest: 'wan', target: 'DROP' },
        { '.name': 'r2', name: 'Block-IoT', src: 'lan', dest: 'wan', proto: 'udp', target: 'DROP', counter: '1' },
        { '.name': 'r3', name: 'Allow-DNS', src: 'lan', dest: 'wan', target: 'ACCEPT' },
        { '.name': 'r4', name: 'Allow-DNS', src: 'lan', dest: 'wan', target: 'ACCEPT', enabled: '0' },
        { '.name': 'r5', name: 'Allow-NTP', src: 'lan', dest: 'wan', target: 'ACCEPT' },
        { '.name': 'r6', name: 'Allow-NTP', src: 'lan', dest: 'wan', target: 'ACCEPT', counter: '0' }
      ]
    },
    countersResult: {
      available: true,
      counters: {
        'Block-IoT': { packets: 50, bytes: 4000, rules: 2 },
        'Allow-DNS': { packets: 12, bytes: 960, rules: 1 },
        'Allow-NTP': { packets: 21, bytes: 1680, rules: 1 }
      }
    }
  });

  const m = await h.fw.load();
  const tbl = h.fw.table(m, { f: { builtin: false }, redraw: () => {}, edit: () => {} });
  const headers = [...tbl.querySelectorAll('thead th')].map((th) => th.textContent.trim());
  const hitIdx = headers.indexOf('Hits');
  const rows = [...tbl.querySelectorAll('tbody tr')];

  // Both enabled, counted Block-IoT rules show Shared instead of attributing 50 packets to each.
  assert.equal(rows[0].children[hitIdx].textContent.trim(), 'Shared');
  assert.equal(rows[1].children[hitIdx].textContent.trim(), 'Shared');
  assert.match(rows[0].children[hitIdx].querySelector('[data-tip]').getAttribute('data-tip'), /50 packets.*4\.0 KB.*2 policies/i);

  // One enabled + one disabled Allow-DNS rule: enabled rule gets its count, disabled rule shows —.
  assert.equal(rows[2].children[hitIdx].textContent.trim(), '12 (960 B)');
  assert.equal(rows[3].children[hitIdx].textContent.trim(), '—');
  assert.equal(rows[3].children[hitIdx].querySelector('[data-tip]').getAttribute('data-tip'), 'Policy is disabled.');

  // One counted + one explicit counter='0' Allow-NTP rule: counted rule gets its own count (no false Shared).
  assert.equal(rows[4].children[hitIdx].textContent.trim(), '21 (1.7 KB)');
  assert.equal(rows[5].children[hitIdx].textContent.trim(), '—');
  assert.equal(rows[5].children[hitIdx].querySelector('[data-tip]').getAttribute('data-tip'), 'Hit counting is off for this policy.');
});

test('fw.editRule toggles option counter with fw4 default-on semantics on create and edit', async () => {
  const h = createHarness({
    firewall: {
      zone: [
        { '.name': 'z_lan', name: 'lan', input: 'ACCEPT', output: 'ACCEPT', forward: 'ACCEPT', network: 'lan' },
        { '.name': 'z_wan', name: 'wan', input: 'REJECT', output: 'ACCEPT', forward: 'REJECT', network: 'wan' }
      ],
      rule: [
        { '.name': 'r_unset', name: 'DefaultOn', src: 'lan', dest: 'wan', target: 'DROP', proto: 'all' },
        { '.name': 'r_one', name: 'ExplicitOne', src: 'lan', dest: 'wan', target: 'DROP', proto: 'all', counter: '1' },
        { '.name': 'r_zero', name: 'ExplicitZero', src: 'lan', dest: 'wan', target: 'DROP', proto: 'all', counter: '0' }
      ]
    }
  });

  const m = await h.fw.load();
  const findCounterBox = (drawer) => [...drawer.querySelectorAll('.u-frow')]
    .find((row) => row.querySelector('.u-flabel')?.textContent.trim() === 'Hit Counter')
    ?.querySelector('input[type="checkbox"]');
  const findNameInput = (drawer) => [...drawer.querySelectorAll('.u-frow')]
    .find((row) => row.querySelector('.u-flabel')?.textContent.trim() === 'Name')
    ?.querySelector('input');
  const clickBtn = async (drawer, label) => {
    const btn = [...drawer.querySelectorAll('button')].find((b) => b.textContent.trim() === label);
    btn.click();
    await new Promise((r) => setTimeout(r, 10));
  };

  // 1. Existing rule with unset counter: starts checked; unchecking stores counter='0'.
  await h.fw.editRule(h.document.body, m, h.uci.get('firewall', 'r_unset'), null, () => {});
  let drawer = h.getDrawer().node;
  const box1 = findCounterBox(drawer);
  assert.ok(box1, 'Hit Counter checkbox should be rendered in fw.editRule');
  assert.equal(box1.checked, true);
  box1.checked = false;
  box1.dispatchEvent(new h.window.Event('change'));
  await clickBtn(drawer, 'Apply Changes');
  assert.equal(h.uci.get('firewall', 'r_unset', 'counter'), '0');

  // 2. Existing rule with counter='1': starts checked; saving without unchecking keeps '1' untouched.
  h.uciOps.length = 0;
  await h.fw.editRule(h.document.body, m, h.uci.get('firewall', 'r_one'), null, () => {});
  drawer = h.getDrawer().node;
  assert.equal(findCounterBox(drawer).checked, true);
  const name1 = findNameInput(drawer);
  name1.value = 'ExplicitOneRenamed';
  name1.dispatchEvent(new h.window.Event('input'));
  await clickBtn(drawer, 'Apply Changes');
  assert.equal(h.uci.get('firewall', 'r_one', 'counter'), '1');
  assert.ok(!h.uciOps.some((op) => op[3] === 'counter'), 'should not touch unchanged counter=1');

  // 3. Existing rule with counter='0': starts unchecked; checking and saving unsets counter (back to default on).
  await h.fw.editRule(h.document.body, m, h.uci.get('firewall', 'r_zero'), null, () => {});
  drawer = h.getDrawer().node;
  const box3 = findCounterBox(drawer);
  assert.equal(box3.checked, false);
  box3.checked = true;
  box3.dispatchEvent(new h.window.Event('change'));
  await clickBtn(drawer, 'Apply Changes');
  assert.equal(h.uci.get('firewall', 'r_zero', 'counter'), null);

  // 4. New rule starts checked and writes NO counter option when left checked.
  h.uciOps.length = 0;
  await h.fw.editRule(h.document.body, m, null, { src: 'lan', dest: 'wan' }, () => {});
  drawer = h.getDrawer().node;
  const newCounter = findCounterBox(drawer);
  assert.equal(newCounter.checked, true);
  const newName = findNameInput(drawer);
  newName.value = 'NewDefaultOnRule';
  newName.dispatchEvent(new h.window.Event('input'));
  await clickBtn(drawer, 'Add Policy');
  const createdOn = h.uci.sections('firewall', 'rule').find((r) => r.name === 'NewDefaultOnRule');
  assert.ok(createdOn);
  assert.equal(createdOn.counter, undefined);
  assert.ok(!h.uciOps.some((op) => op[3] === 'counter'), 'should not write counter option on new rule when left checked');

  // 5. New rule unchecked writes counter='0'.
  await h.fw.editRule(h.document.body, m, null, { src: 'lan', dest: 'wan' }, () => {});
  drawer = h.getDrawer().node;
  const offCounter = findCounterBox(drawer);
  assert.equal(offCounter.checked, true);
  offCounter.checked = false;
  offCounter.dispatchEvent(new h.window.Event('change'));
  const offName = findNameInput(drawer);
  offName.value = 'NewUncountedRule';
  offName.dispatchEvent(new h.window.Event('input'));
  await clickBtn(drawer, 'Add Policy');
  const createdOff = h.uci.sections('firewall', 'rule').find((r) => r.name === 'NewUncountedRule');
  assert.ok(createdOff);
  assert.equal(createdOff.counter, '0');
});
