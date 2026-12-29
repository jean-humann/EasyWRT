// NODE_PATH=.work/tests/node_modules node --test tests/members-ui.test.cjs
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { JSDOM } = require('jsdom');

const RESOURCES = path.join(__dirname, '../overlay/www/luci-static/resources');
const MEMBERS_SRC = fs.readFileSync(path.join(RESOURCES, 'cortex/members.js'), 'utf8');
const CLIENTS_SRC = fs.readFileSync(path.join(RESOURCES, 'view/cortex/clients.js'), 'utf8');
const tick = () => new Promise((resolve) => setImmediate(resolve));

String.prototype.format ||= function (...args) {
  return this.replace(/%[sd]/g, () => args.shift());
};

function makeDom(remoteIp = '192.168.1.50') {
  const meta = remoteIp ? `<meta name="cx-remote" content="${remoteIp}">` : '';
  const dom = new JSDOM(`<!doctype html><html><head>${meta}</head><body></body></html>`, {
    url: 'https://router.test/admin/clients'
  });
  const { window } = dom;
  const { document } = window;
  window.String.prototype.format = String.prototype.format;
  window.matchMedia = () => ({ matches: true, addEventListener() {} });
  window.requestAnimationFrame = () => 0;

  function E(tag, attrs, children = []) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (typeof v === 'function') el.addEventListener(k, v);
      else if (v != null && v !== false) el.setAttribute(k, v === true ? '' : String(v));
    }
    el.append(...[children].flat(Infinity).filter((x) => x != null && x !== false));
    return el;
  }

  const domApi = {
    content(el, children) {
      el.replaceChildren(...[children].flat(Infinity).filter((x) => x != null && x !== false));
    }
  };

  return { dom, window, document, E, domApi };
}

function makeEnv({
  withMembers = true,
  canWrite = true,
  clientsWritable = true,
  listResponse = null,
  listFails = false,
  onRpc = null,
  remoteIp = '192.168.1.50'
} = {}) {
  const { window, document, E, domApi } = makeDom(remoteIp);
  const calls = [];
  let modalEl = null;

  const rpc = {
    declare({ object, method }) {
      return async (...args) => {
        calls.push([object, method, ...args]);
        if (onRpc) {
          const custom = await onRpc(object, method, args);
          if (custom !== undefined) return custom;
        }
        if (object === 'session' && method === 'access') {
          return { access: canWrite };
        }
        if (object === 'easywrt.members' && method === 'list') {
          if (listFails) throw new Error('Object not found');
          return listResponse || { members: [], paused_macs: [], clock_valid: true, cron_ok: true, now: 1704621600 };
        }
        if (object === 'easywrt' && method === 'wol_status') {
          return { available: false };
        }
        return { ok: true };
      };
    }
  };

  const ui = {
    menu: {
      async load() {
        return {
          children: {
            admin: {
              children: {
                clients: { satisfied: true, readonly: !clientsWritable },
                ports: { satisfied: true },
                network: { children: { dhcp: { satisfied: true, readonly: !clientsWritable } } },
                settings: { children: { wifi: { satisfied: true }, accesspoints: { satisfied: false } } }
              }
            }
          }
        };
      }
    },
    showModal(title, body) {
      document.body.classList.add('modal-overlay-active');
      modalEl = E('div', { 'class': 'modal', 'data-title': title }, [
        E('h4', {}, [ title ]),
        ...([body].flat(Infinity).filter(Boolean))
      ]);
      document.body.append(modalEl);
    },
    hideModal() {
      document.body.classList.remove('modal-overlay-active');
      if (modalEl) { modalEl.remove(); modalEl = null; }
    },
    changes: { init: async () => {} }
  };

  const cui = {
    Table: class {
      constructor(cols, opts) {
        this.cols = cols;
        this.opts = opts;
        this.rows = [];
        this.selected = null;
        this.node = E('div', { 'class': 'u-tbl-wrap' });
        this.foot = E('div', { 'class': 'u-tbl-foot' });
      }
      update(rows) { this.rows = rows; }
      select(k) { this.selected = k; }
      customize() {}
    },
    Panel: class {
      constructor(opts) {
        this.opts = opts;
        this.isOpen = false;
        this.active = 'overview';
        this.node = E('div', { 'class': 'u-pnl' });
      }
      open(title, tabs, active) {
        this.isOpen = true;
        this.tabs = tabs;
        this.active = active || 'overview';
        this.draw();
        if (!this.node.isConnected) document.body.append(this.node);
      }
      draw() {
        const tab = (this.tabs || []).find((t) => t.id === this.active) || (this.tabs || [])[0];
        if (tab) domApi.content(this.node, tab.render());
      }
      close() {
        this.isOpen = false;
        this.node.remove();
      }
    },
    cap(items, current, onchange) {
      const box = E('div', { 'class': 'u-cap' }, items.map((it) => {
        const b = E('button', {
          'type': 'button',
          'data-cap-id': it.id,
          'aria-pressed': String(it.id === current),
          'click': () => {
            box.querySelectorAll('button').forEach((other) => other.setAttribute('aria-pressed', String(other === b)));
            onchange(it.id);
          }
        }, [ it.label ]);
        return b;
      }));
      return box;
    },
    side: (ch) => E('div', { 'class': 'u-side' }, ch),
    links: () => E('div'),
    search: () => E('div', {}, [ E('input', { type: 'search' }) ]),
    group: () => E('div'),
    check: () => E('label'),
    toggle: () => E('label'),
    dot: () => E('span'),
    client: () => E('span'),
    section(title, body) {
      return E('section', { 'class': 'u-psec' }, [ title ? E('h5', {}, [ title ]) : '', ...([body].flat(Infinity).filter(Boolean)) ]);
    },
    kv(rows) {
      return rows.filter(([, v]) => v != null && v !== '').map(([k, v]) => E('div', { 'class': 'u-kv' }, [ E('span', {}, [ k ]), E('span', {}, [ v ]) ]));
    },
    cardAction: (icon, label, click) => E('button', { type: 'button', click }, [ label ]),
    note: (t) => E('p', {}, [ t ]),
    quick: (i, l, c) => E('button', { type: 'button', click: c }, [ l ]),
    danger: () => E('div'),
    store: () => null
  };

  const snap = {
    board: { hostname: 'EasyWRT' },
    clients: [
      { mac: '00:11:22:33:44:01', display: 'Kid iPad', online: true, ipaddrs: ['192.168.1.70'], ip6addrs: [] },
      { mac: '02:11:22:33:44:02', display: 'Kid Phone', online: false, ipaddrs: ['192.168.1.71'], ip6addrs: [] },
      { mac: '00:11:22:33:44:03', display: 'Work Laptop', online: true, ipaddrs: ['192.168.1.72'], ip6addrs: [] }
    ],
    llonly: [],
    ifaces: [],
    wans: [],
    netcfg: {}
  };

  const data = {
    SIGNAL_TIERS: [],
    CLASS_GROUP: {},
    CLASS_NAME: {},
    classes: [],
    useStyles: async () => {},
    load: async () => snap,
    poll() {},
    ip2n: (ip) => ip,
    fmtRate: String,
    fmtBytes: String,
    fmtDuration: String,
    isULA: () => false,
    signalLevel: () => null,
    signalBars: () => E('span'),
    svgEl: (t) => E(t),
    icon: () => E('span'),
    devImage: () => null
  };

  let membersMod = null;
  if (withMembers) {
    const mEnv = {
      baseclass: { extend: (x) => x },
      dom: domApi,
      rpc,
      ui,
      cui,
      _: (s) => s,
      E,
      window,
      document
    };
    membersMod = Function(...Object.keys(mEnv), MEMBERS_SRC)(...Object.values(mEnv));
  }

  const L = {
    url: (s) => '/' + s,
    toArray: (v) => Array.isArray(v) ? v : (v ? [v] : []),
    resolveDefault: (p, fb) => Promise.resolve(p).catch(() => fb),
    async require(name) {
      if (name === 'cortex.members' && membersMod) return membersMod;
      throw new Error(`Module not found: ${name}`);
    }
  };

  const cEnv = {
    view: { extend: (x) => x },
    dom: domApi,
    uci: { load: async () => {}, sections: () => [], save: async () => {} },
    ui,
    data,
    cui,
    rpc,
    fs: { exec_direct: async () => '' },
    chart: { card: () => E('div') },
    _: (s) => s,
    E,
    L,
    window,
    document,
    location: window.location,
    history: window.history,
    navigator: window.navigator
  };

  const clientsView = Function(...Object.keys(cEnv), CLIENTS_SRC)(...Object.values(cEnv));
  return { clientsView, membersMod, document, calls, snap, getModal: () => modalEl };
}

test('clients hides People UI and makes zero easywrt.members calls when add-on is absent', async () => {
  const { clientsView, document, calls } = makeEnv({ withMembers: false });
  const snap = await clientsView.load();
  const root = clientsView.render(snap);
  document.body.append(root);
  await tick();

  assert.equal(clientsView.membersAvailable, false);
  assert.equal(root.querySelector('.u-members-tabs'), null);
  assert.equal(root.querySelector('.u-members-view'), null);
  assert.equal(calls.some((c) => c[0] === 'easywrt.members'), false);

  clientsView.open('00:11:22:33:44:01');
  assert.equal(document.body.textContent.includes('Assign to person'), false);
});

test('clients hides People UI cleanly when easywrt.members.list RPC fails', async () => {
  const { clientsView, document } = makeEnv({ withMembers: true, listFails: true });
  const snap = await clientsView.load();
  const root = clientsView.render(snap);
  document.body.append(root);
  await tick();

  assert.equal(clientsView.membersAvailable, false);
  assert.equal(root.querySelector('.u-members-tabs'), null);
});

test('People tab renders profiles, private MAC hint, non-default status badges, Pause menu, Resume, and anti-lockout errors', async () => {
  let members = [
    {
      id: 'alice', name: 'Alice', kind: 'child',
      macs: ['00:11:22:33:44:01', '02:11:22:33:44:02'],
      paused: false, reason: 'active', pause_until: 0,
      schedules: [{ id: 's1', label: 'Bedtime', enabled: true, days: [0, 1, 2, 3, 4], pause_start: '21:00', pause_end: '07:00' }]
    },
    {
      id: 'bob', name: 'Bob', kind: 'adult',
      macs: ['00:11:22:33:44:03'],
      paused: true, reason: 'manual', pause_until: 0,
      schedules: []
    },
    {
      id: 'guest', name: 'Guest', kind: 'guest',
      macs: [],
      paused: true, reason: 'schedule', pause_until: 0,
      schedules: [{ id: 's2', label: '', enabled: true, days: [0, 6], pause_start: '22:00', pause_end: '06:00' }]
    }
  ];
  let refusePause = false;

  const { clientsView, document, calls } = makeEnv({
    withMembers: true,
    canWrite: true,
    onRpc: async (object, method, args) => {
      if (object === 'easywrt.members' && method === 'list') {
        return { members, paused_macs: ['00:11:22:33:44:03'], clock_valid: false, cron_ok: true, now: 1704621600 };
      }
      if (object === 'easywrt.members' && method === 'pause') {
        if (refusePause) {
          return { ok: false, error: 'protected_device', kind: 'session', reason: 'Cannot pause your current management session.' };
        }
        members = members.map((m) => m.id === args[0] ? { ...m, paused: true, reason: args[1] ? 'timed' : 'manual', pause_until: args[1] ? 1704622500 : 0 } : m);
        return { ok: true };
      }
      if (object === 'easywrt.members' && method === 'resume') {
        members = members.map((m) => m.id === args[0] ? { ...m, paused: false, reason: 'active', pause_until: 0 } : m);
        return { ok: true };
      }
      return undefined;
    }
  });

  const snap = await clientsView.load();
  const root = clientsView.render(snap);
  document.body.append(root);
  await tick();

  assert.equal(clientsView.membersAvailable, true);
  const peopleBtn = root.querySelector('[data-cap-id="people"]');
  assert.ok(peopleBtn);
  peopleBtn.click();
  await tick();

  // Clock sync note shown when clock_valid === false and enabled schedules exist
  assert.match(root.textContent, /Waiting for clock sync/);

  const aliceRow = root.querySelector('tr[data-member-id="alice"]');
  const bobRow = root.querySelector('tr[data-member-id="bob"]');
  const guestRow = root.querySelector('tr[data-member-id="guest"]');
  assert.ok(aliceRow && bobRow && guestRow);

  // Alice has 1 online / 2 devices and private MAC hint; normal Active state has NO .u-chip badge!
  assert.match(aliceRow.textContent, /1 online \/ 2 devices/);
  assert.match(aliceRow.textContent, /Includes private MAC/);
  assert.match(aliceRow.textContent, /Bedtime · 21:00–07:00/);
  assert.equal(aliceRow.querySelector('.u-chip'), null);

  // Bob is manually paused (bad chip), has NO private MAC hint; Guest is scheduled (warn chip)
  assert.equal(bobRow.querySelector('.u-chip.bad')?.textContent, 'Paused');
  assert.doesNotMatch(bobRow.textContent, /Includes private MAC/);
  assert.equal(guestRow.querySelector('.u-chip.warn')?.textContent, 'Scheduled');

  // Open Pause menu on Alice and test anti-lockout error surfacing
  const pauseBtn = [ ...aliceRow.querySelectorAll('button') ].find((b) => b.textContent === 'Pause');
  const menu = aliceRow.querySelector('.u-members-pmenu');
  assert.equal(menu.hidden, true);
  pauseBtn.click();
  assert.equal(menu.hidden, false);

  refusePause = true;
  const min15Btn = [ ...menu.querySelectorAll('button') ].find((b) => b.textContent === '15 min');
  min15Btn.click();
  await tick();
  await tick();
  assert.match(root.querySelector('.u-acts-msg.u-bad')?.textContent || '', /Cannot pause your current management session/);

  // Now allow timed pause -> passes minutes=15 and caller_ip='192.168.1.50'
  refusePause = false;
  min15Btn.click();
  await tick();
  await tick();
  const pauseCall = calls.filter((c) => c[0] === 'easywrt.members' && c[1] === 'pause').slice(-1)[0];
  assert.equal(pauseCall[2], 'alice');
  assert.equal(pauseCall[3], 15);
  assert.equal(pauseCall[5], '192.168.1.50');

  // Resume Bob
  const bobRow2 = root.querySelector('tr[data-member-id="bob"]');
  const resumeBtn = [ ...bobRow2.querySelectorAll('button') ].find((b) => b.textContent === 'Resume');
  resumeBtn.click();
  await tick();
  await tick();
  assert.ok(calls.some((c) => c[0] === 'easywrt.members' && c[1] === 'resume' && c[2] === 'bob'));
});

test('Add/Edit/Delete modal creates profiles with devices & schedules and confirms delete', async () => {
  const members = [
    {
      id: 'alice', name: 'Alice', kind: 'child',
      macs: ['00:11:22:33:44:01'],
      paused: false, reason: 'active', pause_until: 0,
      schedules: []
    }
  ];
  const { clientsView, document, calls, getModal } = makeEnv({
    withMembers: true,
    canWrite: true,
    listResponse: { members, paused_macs: [], clock_valid: true, cron_ok: true, now: 1704621600 }
  });

  const snap = await clientsView.load();
  const root = clientsView.render(snap);
  document.body.append(root);
  root.querySelector('[data-cap-id="people"]').click();
  await tick();

  // Open Add person modal
  const addBtn = [ ...root.querySelectorAll('button') ].find((b) => b.textContent === 'Add person');
  addBtn.click();
  const modal = getModal();
  assert.ok(modal);
  assert.match(modal.textContent, /Currently: Alice/);
  assert.match(modal.textContent, /Private MAC/);

  // Fill name, pick child, add schedule, click Save
  const nameIn = modal.querySelector('input[aria-label="Name"]');
  nameIn.value = 'Sam';
  const kindSel = modal.querySelector('select[aria-label="Profile type"]');
  kindSel.value = 'child';
  const addSched = [ ...modal.querySelectorAll('button') ].find((b) => b.textContent === 'Add schedule');
  addSched.click();
  const saveBtn = [ ...modal.querySelectorAll('button') ].find((b) => b.textContent === 'Save');
  saveBtn.click();
  await tick();
  await tick();

  const saveCall = calls.find((c) => c[0] === 'easywrt.members' && c[1] === 'save');
  assert.ok(saveCall);
  assert.equal(saveCall[2], null);
  assert.equal(saveCall[3], 'Sam');
  assert.equal(saveCall[4], 'child');
  assert.equal(saveCall[6].length, 1);
  assert.equal(saveCall[6][0].pause_start, '21:00');
  assert.equal(saveCall[6][0].pause_end, '07:00');

  // Open Edit modal on Alice and test two-step delete confirmation
  const editBtn = [ ...root.querySelector('tr[data-member-id="alice"]').querySelectorAll('button') ].find((b) => b.textContent === 'Edit');
  editBtn.click();
  const editModal = getModal();
  const delBtn = [ ...editModal.querySelectorAll('button') ].find((b) => b.textContent === 'Delete');
  delBtn.click();
  assert.equal(calls.some((c) => c[1] === 'delete'), false);
  assert.equal(delBtn.textContent, 'Confirm delete');
  delBtn.click();
  await tick();
  await tick();
  assert.ok(calls.some((c) => c[0] === 'easywrt.members' && c[1] === 'delete' && c[2] === 'alice'));
});

test('Client drawer Assign to person updates membership and read-only mode hides all write controls', async () => {
  const members = [
    { id: 'alice', name: 'Alice', kind: 'child', macs: ['00:11:22:33:44:01'], paused: false, reason: 'active', pause_until: 0, schedules: [] },
    { id: 'bob', name: 'Bob', kind: 'adult', macs: [], paused: false, reason: 'active', pause_until: 0, schedules: [] }
  ];

  // Writable drawer assignment
  const w = makeEnv({
    withMembers: true,
    canWrite: true,
    listResponse: { members, paused_macs: [], clock_valid: true, cron_ok: true, now: 1704621600 }
  });
  const snapW = await w.clientsView.load();
  w.document.body.append(w.clientsView.render(snapW));
  w.clientsView.open('00:11:22:33:44:01');
  const sel = w.document.querySelector('select[aria-label="Assign to person"]');
  assert.ok(sel);
  assert.equal(sel.value, 'alice');
  sel.value = 'bob';
  sel.dispatchEvent(new w.document.defaultView.Event('change'));
  await tick();
  await tick();
  const saveCall = w.calls.find((c) => c[0] === 'easywrt.members' && c[1] === 'save');
  assert.ok(saveCall);
  assert.equal(saveCall[2], 'bob');
  assert.deepEqual(saveCall[5], ['00:11:22:33:44:01']);

  // Read-only mode: view allowed, NO write controls in People tab or Client drawer
  const ro = makeEnv({
    withMembers: true,
    canWrite: false,
    listResponse: { members, paused_macs: [], clock_valid: true, cron_ok: true, now: 1704621600 }
  });
  const snapRO = await ro.clientsView.load();
  const rootRO = ro.clientsView.render(snapRO);
  ro.document.body.append(rootRO);
  rootRO.querySelector('[data-cap-id="people"]').click();
  await tick();
  assert.match(rootRO.textContent, /Alice/);
  assert.equal([ ...rootRO.querySelectorAll('button') ].some((b) => [ 'Add person', 'Pause', 'Resume', 'Edit' ].includes(b.textContent)), false);
  ro.clientsView.open('00:11:22:33:44:01');
  assert.equal(ro.document.querySelector('select[aria-label="Assign to person"]'), null);
  assert.match(ro.clientsView.panel.node.textContent, /Alice/);
});

test('DNS Filtering controls are completely hidden when AdGuard Home is absent or unpaired', async () => {
  const members = [
    {
      id: 'alice', name: 'Alice', kind: 'child', dns_preset: 'kids',
      macs: ['00:11:22:33:44:01'],
      paused: false, reason: 'active', pause_until: 0,
      schedules: []
    }
  ];

  for (const adguard of [undefined, { installed: false, paired: false, available: false }, { installed: true, paired: false, available: false }]) {
    const { clientsView, document, getModal } = makeEnv({
      withMembers: true,
      canWrite: true,
      listResponse: { members, paused_macs: [], clock_valid: true, cron_ok: true, now: 1704621600, ...(adguard ? { adguard } : {}) }
    });
    const snap = await clientsView.load();
    const root = clientsView.render(snap);
    document.body.append(root);
    root.querySelector('[data-cap-id="people"]').click();
    await tick();

    const aliceRow = root.querySelector('tr[data-member-id="alice"]');
    assert.equal(aliceRow.querySelector('[data-dns-preset]'), null);
    assert.equal(aliceRow.querySelector('.u-chip'), null);

    const addBtn = [ ...root.querySelectorAll('button') ].find((b) => b.textContent === 'Add person');
    addBtn.click();
    const modal = getModal();
    assert.equal(modal.querySelector('select[aria-label="DNS Filtering"]'), null);
    assert.equal(modal.textContent.includes('DNS Filtering'), false);
  }
});

test('DNS Filtering selector shows when AdGuard is paired, submits dns_preset, renders calm preset badges, and shows non-blocking sync warning', async () => {
  let members = [
    {
      id: 'alice', name: 'Alice', kind: 'child', dns_preset: 'kids',
      macs: ['00:11:22:33:44:01'],
      paused: false, reason: 'active', pause_until: 0,
      schedules: []
    },
    {
      id: 'bob', name: 'Bob', kind: 'adult', dns_preset: 'off',
      macs: ['00:11:22:33:44:03'],
      paused: false, reason: 'active', pause_until: 0,
      schedules: []
    }
  ];
  let syncFails = false;

  const { clientsView, document, calls, getModal } = makeEnv({
    withMembers: true,
    canWrite: true,
    onRpc: async (object, method, args) => {
      if (object === 'easywrt.members' && method === 'list') {
        return {
          members,
          paused_macs: [],
          clock_valid: true,
          cron_ok: true,
          now: 1704621600,
          adguard: { installed: true, paired: true, available: !syncFails }
        };
      }
      if (object === 'easywrt.members' && method === 'save') {
        const [ id, name, kind, macs, schedules, dnsPreset ] = args;
        if (id) {
          members = members.map((m) => m.id === id ? { ...m, name, kind, macs, schedules, dns_preset: dnsPreset || 'off' } : m);
        } else {
          members = [ ...members, { id: 'm_new', name, kind, macs, schedules, dns_preset: dnsPreset || 'off', paused: false, reason: 'active', pause_until: 0 } ];
        }
        return {
          ok: true,
          adguard_sync: syncFails
            ? { installed: true, paired: true, available: false, synced: false, error: 'offline' }
            : { installed: true, paired: true, available: true, synced: true, added: 0, updated: 1, deleted: 0, preserved: 0 }
        };
      }
      return undefined;
    }
  });

  const snap = await clientsView.load();
  const root = clientsView.render(snap);
  document.body.append(root);
  root.querySelector('[data-cap-id="people"]').click();
  await tick();

  const aliceRow = root.querySelector('tr[data-member-id="alice"]');
  const bobRow = root.querySelector('tr[data-member-id="bob"]');
  assert.equal(aliceRow.querySelector('[data-dns-preset="kids"]')?.textContent, 'Kids');
  assert.equal(bobRow.querySelector('.u-chip'), null);

  const editBtn = [ ...aliceRow.querySelectorAll('button') ].find((b) => b.textContent === 'Edit');
  editBtn.click();
  const modal = getModal();
  const dnsSel = modal.querySelector('select[aria-label="DNS Filtering"]');
  assert.ok(dnsSel);
  assert.equal(dnsSel.value, 'kids');
  dnsSel.value = 'strict';

  syncFails = true;
  const saveBtn = [ ...modal.querySelectorAll('button') ].find((b) => b.textContent === 'Save');
  saveBtn.click();
  await tick();
  await tick();

  const saveCall = calls.filter((c) => c[0] === 'easywrt.members' && c[1] === 'save').slice(-1)[0];
  assert.equal(saveCall[7], 'strict');

  assert.equal(getModal(), null);
  assert.equal(root.querySelector('tr[data-member-id="alice"] [data-dns-preset="strict"]')?.textContent, 'Strict');
  assert.match(root.querySelector('.u-acts-msg.u-warn')?.textContent || '', /AdGuard Home could not be reached/);

  syncFails = false;
  const editBtn2 = [ ...root.querySelector('tr[data-member-id="alice"]').querySelectorAll('button') ].find((b) => b.textContent === 'Edit');
  editBtn2.click();
  const saveBtn2 = [ ...getModal().querySelectorAll('button') ].find((b) => b.textContent === 'Save');
  saveBtn2.click();
  await tick();
  await tick();
  assert.equal(root.querySelector('.u-acts-msg.u-warn'), null);

  const ro = makeEnv({
    withMembers: true,
    canWrite: false,
    listResponse: {
      members, paused_macs: [], clock_valid: true, cron_ok: true, now: 1704621600,
      adguard: { installed: true, paired: true, available: true }
    }
  });
  const snapRO = await ro.clientsView.load();
  const rootRO = ro.clientsView.render(snapRO);
  ro.document.body.append(rootRO);
  rootRO.querySelector('[data-cap-id="people"]').click();
  await tick();
  assert.equal(rootRO.querySelector('tr[data-member-id="alice"] [data-dns-preset="strict"]')?.textContent, 'Strict');
  assert.equal([ ...rootRO.querySelectorAll('button') ].some((b) => [ 'Add person', 'Pause', 'Resume', 'Edit' ].includes(b.textContent)), false);
});
