// NODE_PATH=.work/tests/node_modules node --test tests/parental.test.cjs
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { JSDOM } = require('jsdom');

const root = path.join(__dirname, '..');
const viewPath = path.join(root, 'overlay/www/luci-static/resources/view/cortex/set/parental.js');
const tick = async (n = 10) => { for (let i = 0; i < n; i++) await new Promise(setImmediate); };

if (!String.prototype.format) {
  String.prototype.format = function (...args) {
    return this.replace(/%[sd]/g, (m) => m === '%d' ? Number(args.shift()) : args.shift());
  };
}

function makeDom() {
  const dom = new JSDOM('<!doctype html><body></body>', { url: 'https://router.test/admin/settings/parental' });
  const { window } = dom;
  const { document } = window;
  window.__intervals = [];
  window.setInterval = (fn, ms) => { window.__intervals.push({ fn, ms, active: true }); return window.__intervals.length; };
  window.clearInterval = (id) => { if (window.__intervals[id - 1]) window.__intervals[id - 1].active = false; };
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
  return { window, document, E };
}

function baseStatus(over = {}) {
  return {
    present: true, enabled: true, generation: 'abc', coverage: 'network',
    config: { profiles: [{ id: 'kids', name: 'Kids Wi-Fi', network: 'kids' }],
      windows: [{ id: 'school', profile: 'kids', days: ['mon', 'tue'], start: '22:00', end: '07:00', enabled: true }] },
    networks: [{ name: 'lan', device: 'br-lan' }, { name: 'kids', device: 'br-lan.20' }],
    active: [], paused: [], active_networks: [], pauses: {},
    runtime: { last_ok: 1, last_error: null, active: [], generation: 'abc', updated: 1 },
    offload: { software: false, hardware: false, live: false, active: false },
    blockers: [], table: { exists: true, owned: true, error: null }, cron: { present: true },
    time: 1767652200, clock: { hour: 22, min: 30, wday: 1, mday: 5, mon: 1, year: 2026 },
    ...over
  };
}

function setup({ status = baseStatus(), review, readonly = false, handlers: extra = {} } = {}) {
  const { window, document, E } = makeDom();
  const calls = [];
  let current = status;
  const handlers = {
    status: async () => { calls.push(['status']); return current; },
    review: async (config, enabled) => {
      calls.push(['review', config, enabled]);
      if (review) return review;
      return { ok: true, fingerprint: 'f'.repeat(64), blockers: [],
        draft: { enabled, profiles: config.profiles, windows: config.windows },
        changes: { profiles: config.profiles.length, windows: config.windows.length } };
    },
    apply: async (config, enabled, confirm, fingerprint) => {
      calls.push(['apply', config, enabled, confirm, fingerprint]);
      current = { ...current, enabled, config: { profiles: config.profiles, windows: config.windows } };
      return { ok: true, ...current };
    },
    pause: async (profile, minutes, confirm) => {
      calls.push(['pause', profile, minutes, confirm]);
      const exp = current.time + minutes * 60;
      current = { ...current, pauses: { ...current.pauses, [profile]: exp },
        active: [{ profile, reasons: ['manual'], manual_expires: exp, schedule: false }], paused: [profile] };
      return { ok: true, ...current };
    },
    resume: async (profile, confirm, minutes) => {
      calls.push(['resume', profile, confirm, minutes]);
      current.allows = minutes ? { [profile]: current.time + minutes * 60 } : {};
      current = { ...current, pauses: {}, active: [], paused: [], still_paused: false };
      return { ok: true, ...current, resumed_profile: profile, still_paused: false };
    },
    disable: async (confirm) => {
      calls.push(['disable', confirm]);
      current = { ...current, enabled: false, table: { exists: false, owned: false, error: null }, cron: { present: false } };
      return { ok: true, ...current };
    },
    recover: async () => { calls.push(['recover']); return { ok: true, ...current }; }
  };
  Object.assign(handlers, extra);
  const tree = { children: { admin: { children: { settings: { children: {
    parental: { satisfied: true, readonly }
  } } } } } };
  const ui = {
    menu: { load: async () => tree },
    showModal(title, children) { document.body.append(E('div', { class: 'test-modal' }, children)); },
    hideModal() { document.querySelectorAll('.test-modal').forEach((n) => n.remove()); }
  };
  const env = {
    window, document, E, _: (s) => s, view: { extend: (x) => x },
    rpc: { declare: ({ method }) => handlers[method] || (async () => ({ ok: true })) },
    ui, set: { useStyles: async () => {} },
    L: { url: (s) => '/' + s }
  };
  const source = fs.readFileSync(viewPath, 'utf8');
  const mod = window.Function(...Object.keys(env), source)(...Object.values(env));
  const mount = async () => {
    const loaded = await mod.load();
    const node = mod.render(loaded);
    document.body.replaceChildren(node);
    await tick();
    return node;
  };
  const find = (sel) => document.querySelector(sel);
  const buttons = () => [...document.querySelectorAll('button')];
  const click = async (label, scope = document) => {
    const btn = [...scope.querySelectorAll('button')].find((b) => b.textContent.trim() === label || b.textContent.includes(label));
    assert.ok(btn, `missing button ${label}; buttons: ${buttons().map((b) => b.textContent).join('|')}`);
    btn.click();
    await tick(15);
  };
  return { mod, document, calls, handlers, mount, find, click, buttons, getStatus: () => current, setStatus: (s) => { current = s; }, text: () => document.body.textContent };
}

test('static contract: ACL is narrow, menu path matches view, helper and init are executable', () => {
  const acl = JSON.parse(fs.readFileSync(path.join(root, 'overlay/usr/share/rpcd/acl.d/easywrt-parental.json'), 'utf8'));
  const rule = acl['easywrt-parental'];
  assert.ok(rule);
  assert.deepEqual(rule.read.ubus['easywrt.parental'], ['status', 'review']);
  assert.deepEqual(rule.write.ubus['easywrt.parental'], ['apply', 'pause', 'resume', 'disable', 'recover']);
  assert.equal(rule.write.uci, undefined);
  assert.equal(rule.write.file, undefined);
  const menu = JSON.parse(fs.readFileSync(path.join(root, 'overlay/usr/share/luci/menu.d/easywrt-parental.json'), 'utf8'));
  assert.equal(menu['admin/settings/parental'].action.path, 'cortex/set/parental');
  assert.deepEqual(menu['admin/settings/parental'].depends.acl, ['luci-app-cortex', 'easywrt-parental']);
  const rpcd = fs.readFileSync(path.join(root, 'overlay/usr/share/rpcd/ucode/easywrt-parental.uc'), 'utf8');
  for (const m of ['status', 'review', 'apply', 'pause', 'resume', 'disable', 'recover'])
    assert.match(rpcd, new RegExp(`\\b${m}:`));
  assert.ok(fs.statSync(path.join(root, 'overlay/usr/libexec/easywrt-parental')).mode & 0o111);
  assert.ok(fs.statSync(path.join(root, 'overlay/etc/init.d/easywrt-parental')).mode & 0o111);
  const init = fs.readFileSync(path.join(root, 'overlay/etc/init.d/easywrt-parental'), 'utf8');
  assert.match(init, /easywrt-parental stop/);
  assert.doesNotMatch(init, /procd_open_instance/);
});

test('absent add-on renders an honest unavailable message', async () => {
  const c = setup({ status: null });
  await c.mount();
  assert.match(c.text(), /not available on this router/);
  assert.equal(c.find('button'), null);
});

test('profile, router time, offload warning and read-only mode render without write controls', async () => {
  const off = baseStatus({ offload: { software: true, hardware: false, live: false, active: true } });
  const c = setup({ status: off, readonly: true });
  await c.mount();
  assert.equal(c.find('.ew-parental-profile input').value, 'Kids Wi-Fi');
  assert.match(c.text(), /Router time: Monday 22:30/);
  assert.match(c.text(), /Flow offloading is on/);
  assert.match(c.text(), /Read-only access/);
  assert.equal(c.find('button'), null);
  assert.match(c.find('select').outerHTML, /kids \(br-lan\.20\)/);
});

test('review and confirmation apply the draft with a fingerprint', async () => {
  const c = setup({ status: baseStatus({ enabled: false, config: { profiles: [{ id: 'kids', name: 'Kids Wi-Fi', network: 'kids' }], windows: [] }, table: { exists: false, owned: false, error: null }, cron: { present: false } }) });
  await c.mount();
  const on = c.find('input[type=checkbox]');
  assert.ok(on);
  on.checked = true;
  on.dispatchEvent(new c.document.defaultView.Event('change'));
  await tick();
  await c.click('Review changes');
  assert.equal(c.calls.filter((x) => x[0] === 'review').length, 1);
  assert.match(c.text(), /Review/);
  assert.match(c.text(), /Turn on parental controls for 1 network profile\(s\) and 0 schedule\(s\)/);
  await c.click('Turn on parental controls');
  const apply = c.calls.find((x) => x[0] === 'apply');
  assert.ok(apply);
  assert.equal(apply[1].profiles[0].id, 'kids');
  assert.equal(apply[2], true);
  assert.equal(apply[3], true);
  assert.equal(apply[4], 'f'.repeat(64));
  assert.match(c.text(), /Parental controls are on/);
});

test('review blockers are shown and no confirm button appears', async () => {
  const c = setup({ review: { ok: false, blockers: [{ code: 'offload', message: 'Turn off flow offloading in Firewall settings before using parental controls.' }], draft: {}, changes: {} } });
  await c.mount();
  await c.click('Review changes');
  assert.match(c.text(), /Turn off flow offloading/);
  assert.ok(!c.buttons().some((b) => b.textContent === 'Turn on parental controls'));
  assert.ok(!c.calls.some((x) => x[0] === 'apply'));
});

test('manual pause and resume require confirmation and explain a remaining schedule', async () => {
  const c = setup();
  await c.mount();
  const page = c.document.querySelector('.u-set');
  await c.click('Pause', page);
  const modal = c.find('.test-modal');
  assert.ok(modal);
  assert.match(modal.textContent, /Pause routed traffic on Kids Wi-Fi for 60 minutes/);
  await c.click('Pause', modal);
  const pause = c.calls.find((x) => x[0] === 'pause');
  assert.deepEqual(pause, ['pause', 'kids', 60, true]);
  await tick(10);
  assert.match(c.text(), /Manual pause, about 60 min left/);
  await c.click('Resume', c.document.querySelector('.u-set'));
  const modal2 = c.find('.test-modal');
  assert.match(modal2.textContent, /If a schedule is active/);
  await c.click('Confirm', modal2);
  assert.deepEqual(c.calls.find((x) => x[0] === 'resume'), ['resume', 'kids', true, 0]);
  assert.match(c.text(), /Resumed Kids Wi-Fi/);
});

test('a scheduled profile allows temporary access only after confirmation', async () => {
  const c = setup({ status: baseStatus({ active: [{ profile: 'kids', reasons: ['schedule'], schedule: true }] }) });
  await c.mount();
  await c.click('Allow temporarily');
  assert.ok(!c.calls.some(([op]) => op === 'resume'));
  await c.click('Allow', c.find('.test-modal'));
  assert.deepEqual(c.calls.find(([op]) => op === 'resume'), ['resume', 'kids', true, 60]);
  assert.match(c.text(), /Allowed for 60 more minutes/);
});

test('device enrolment stays a limited, explicit scope through review', async () => {
  const c = setup();
  c.document.defaultView.location.hash = '#device=02%3A00%3A00%3A00%3A00%3A01';
  await c.mount();
  c.find('[aria-label="New profile name"]').value = 'Tablet';
  await c.click('Add profile');
  assert.match(c.text(), /Device coverage is limited/);
  await c.click('Review changes');
  const profile = c.calls.find((x) => x[0] === 'review')[1].profiles.at(-1);
  assert.equal(profile.scope, 'devices');
  assert.equal(profile.macs[0], '02:00:00:00:00:01');
  assert.ok(!c.calls.some((x) => x[0] === 'apply'));
});

test('turn off requires confirmation and keeps profiles visible', async () => {
  const c = setup();
  await c.mount();
  await c.click('Turn off', c.document.querySelector('.u-set'));
  const modal = c.find('.test-modal');
  assert.match(modal.textContent, /Saved profiles and schedules are kept/);
  await c.click('Turn off', modal);
  assert.deepEqual(c.calls.find((x) => x[0] === 'disable'), ['disable', true]);
  assert.match(c.text(), /Parental controls are off/);
  assert.equal(c.find('.ew-parental-profile input').value, 'Kids Wi-Fi');
});

test('editing profile fields removes the rendered review without moving focus', async () => {
  const c = setup();
  await c.mount();
  const ev = (name) => new c.document.defaultView.Event(name, { bubbles: true });
  const editAndCheck = async (selector, mutate) => {
    await c.click('Review changes');
    assert.ok(c.find('.ew-parental-review'));
    const el = c.find(selector);
    el.focus();
    mutate(el);
    assert.equal(c.find('.ew-parental-review'), null);
    assert.equal(c.document.activeElement, el);
  };
  await editAndCheck('[aria-label="Profile name"]', (el) => { el.value = 'Edited'; el.dispatchEvent(ev('input')); });
  await editAndCheck('[aria-label="Network"]', (el) => { el.value = 'lan'; el.dispatchEvent(ev('change')); });
  await editAndCheck('[aria-label="Start time"]', (el) => { el.value = '23:00'; el.dispatchEvent(ev('input')); });
  await editAndCheck('.ew-days input[type=checkbox]', (el) => { el.checked = !el.checked; el.dispatchEvent(ev('change')); });
  const scope = c.find('[aria-label="Applies to"]');
  scope.value = 'devices';
  scope.dispatchEvent(ev('change'));
  await tick();
  await editAndCheck('[aria-label="Device MAC addresses"]', (el) => { el.value = '02:00:00:00:00:01'; el.dispatchEvent(ev('input')); });
});

test('delayed review response does not restore confirmation after draft changes', async () => {
  let resolveReview;
  const c = setup({
    handlers: {
      review: (config, enabled) => {
        c.calls.push(['review', config, enabled]);
        return new Promise((resolve) => { resolveReview = resolve; });
      }
    }
  });
  await c.mount();
  const name = c.find('[aria-label="Profile name"]');
  name.value = 'First';
  name.dispatchEvent(new c.document.defaultView.Event('input', { bubbles: true }));
  await c.click('Review changes');
  const edited = c.find('[aria-label="Profile name"]');
  edited.value = 'Second';
  edited.dispatchEvent(new c.document.defaultView.Event('input', { bubbles: true }));
  resolveReview({ ok: true, fingerprint: 'f'.repeat(64), blockers: [],
    draft: { enabled: true, profiles: [{ id: 'kids', name: 'Second', network: 'kids' }], windows: [] },
    changes: { profiles: 1, windows: 0 } });
  await tick(20);
  assert.equal(c.find('.ew-parental-review'), null);
  assert.equal(c.find('[aria-label="Profile name"]').value, 'Second');
});

test('prototype-named profile IDs render as ordinary profiles', async () => {
  const c = setup({ status: baseStatus({
    config: { profiles: [{ id: 'constructor', name: 'Constructor', network: 'kids' }], windows: [] },
    active: []
  }) });
  await c.mount();
  assert.equal(c.find('.ew-parental-profile input').value, 'Constructor');
  assert.match(c.text(), /Not paused/);
  assert.doesNotMatch(c.text(), /function Object/);
});

test('status refresh preserves unsaved draft after rejected apply and pause', async () => {
  const c = setup({
    handlers: {
      apply: async (...args) => {
        c.calls.push(['apply', ...args]);
        return { ok: false, blockers: [{ code: 'write', message: 'Could not save' }] };
      }
    }
  });
  await c.mount();
  const name = c.find('[aria-label="Profile name"]');
  name.value = 'Unsaved';
  name.dispatchEvent(new c.document.defaultView.Event('input', { bubbles: true }));
  await c.click('Review changes');
  await c.click('Turn on parental controls');
  assert.equal(c.find('[aria-label="Profile name"]').value, 'Unsaved');
  await c.click('Pause', c.document.querySelector('.u-set'));
  await c.click('Pause', c.find('.test-modal'));
  await tick(20);
  assert.equal(c.find('[aria-label="Profile name"]').value, 'Unsaved');
});

test('periodic status refresh keeps draft and focus, then updates observed state on blur', async () => {
  const c = setup();
  await c.mount();
  const input = c.find('[aria-label="Profile name"]');
  input.value = 'Unsaved';
  input.dispatchEvent(new c.document.defaultView.Event('input', { bubbles: true }));
  input.focus();
  assert.equal(c.document.activeElement, input);
  const win = c.document.defaultView;
  const timer = win.__intervals.at(-1);
  assert.ok(timer && timer.ms <= 60000);
  const exp = 1767652260 + 3600;
  c.setStatus(baseStatus({
    time: 1767652260,
    pauses: { kids: exp },
    active: [{ profile: 'kids', reasons: ['manual'], manual_expires: exp, schedule: false }]
  }));
  await timer.fn();
  await tick(10);
  assert.equal(c.document.activeElement, input);
  assert.equal(c.find('[aria-label="Profile name"]').value, 'Unsaved');
  input.blur();
  await new Promise((resolve) => setTimeout(resolve, 10));
  await tick(10);
  assert.equal(c.find('[aria-label="Profile name"]').value, 'Unsaved');
  assert.match(c.text(), /Manual pause, about 60 min left/);
});
