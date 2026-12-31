// NODE_PATH=.work/tests/node_modules node --test tests/admins-header.test.cjs
const test = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { JSDOM } = require('jsdom');

const read = file => readFileSync(`${__dirname}/../overlay/${file}`, 'utf8');
const source = read('www/luci-static/resources/menu-easywrt.js');
const header = read('usr/share/ucode/luci/template/themes/easywrt/header.ut');
const prefix = '/cgi-bin/luci/';

function baseTree() {
  const node = (name, title, children = [], satisfied = true) => ({ name, title, children, satisfied });
  const tree = node('', '', [node('admin', 'Administration', [
    node('dashboard', 'Dashboard'),
    node('logout', 'Log out')
  ])]);
  const index = n => {
    for (const c of n.children) {
      n.children[c.name] = c;
      index(c);
    }
  };
  index(tree);
  return tree;
}

async function mountHeader({ whoamiImpl, changePwImpl } = {}) {
  const tree = baseTree();
  const { window } = new JSDOM(header.replace(/{[%#{][\s\S]*?[%#}]}/g, ''), {
    url: `https://router.test${prefix}admin/dashboard`,
    runScripts: 'outside-only'
  });
  const { document } = window;
  window.matchMedia = () => ({ matches: false, addEventListener() {} });
  window.String.prototype.format = function (...args) { return this.replace(/%[sd]/g, () => args.shift()); };

  const notifications = [];
  let modal = null;
  const ui = {
    menu: {
      load: async () => tree,
      getChildren: (n = tree) => n.children.filter(c => c.satisfied && c.title)
    },
    addNotification: (_, msg, kind) => notifications.push({ text: msg.textContent, kind }),
    showModal: (title, body) => {
      const box = document.createElement('div');
      box.className = 'modal';
      box.dataset.title = title;
      box.append(...[body].flat());
      document.body.appendChild(box);
      modal = box;
      return box;
    },
    hideModal: () => {
      if (modal) {
        modal.remove();
        modal = null;
      }
    }
  };

  function E(tag, attrs = {}, content = []) {
    const el = document.createElement(tag);
    for (const [key, value] of Object.entries(attrs || {})) {
      if (typeof value === 'function') el.addEventListener(key, value);
      else if (value != null) el.setAttribute(key, value);
    }
    el.append(...[content].flat());
    return el;
  }

  const L = {
    env: { dispatchpath: ['admin', 'dashboard'], media: '/luci-static/easywrt' },
    url: (...parts) => prefix + parts.join('/')
  };

  const rpc = {
    declare: ({ object, method }) => {
      if (object === 'easywrt.admins' && method === 'whoami') return whoamiImpl || null;
      if (object === 'easywrt.admins' && method === 'change_my_password') return changePwImpl || null;
      return null;
    }
  };

  const mod = window.Function('baseclass', 'ui', 'L', 'E', '_', 'rpc', source)(
    { extend: obj => obj }, ui, L, E, s => s, rpc
  );
  await mod.__init__();
  await new Promise(resolve => setImmediate(resolve));
  await new Promise(resolve => setImmediate(resolve));

  return {
    document,
    window,
    notifications,
    getModal: () => modal
  };
}

test('header stays completely unchanged when easywrt-addon-admins is absent', async () => {
  const { document, notifications } = await mountHeader({
    whoamiImpl: async () => { throw new Error('Object not found'); },
    changePwImpl: async () => ({ ok: false })
  });
  assert.equal(document.querySelector('.u-um-user'), null);
  assert.equal(document.querySelector('.u-um-pw'), null);
  assert.deepEqual(notifications, []);
});

test('header displays username and role and runs self-service password modal for Network Admin', async () => {
  const calls = [];
  const { document, notifications, getModal } = await mountHeader({
    whoamiImpl: async () => ({
      ok: true,
      username: 'alice',
      role: 'network_admin',
      role_label: 'Network Admin',
      display_name: 'Alice Ops',
      is_root: false,
      can_manage_admins: false
    }),
    changePwImpl: async (cur, next) => {
      calls.push([cur, next]);
      if (cur === 'WrongPass1!') return { ok: false, error: 'invalid_password' };
      return { ok: true, revoked_sessions: 1 };
    }
  });

  const userEl = document.querySelector('#u-usermenu .u-um-head .u-um-user');
  assert.ok(userEl);
  assert.equal(userEl.textContent, 'alice · Network Admin');

  const pwBtn = document.querySelector('#u-usermenu .u-um-pw');
  assert.ok(pwBtn);
  assert.equal(pwBtn.textContent, 'Change password');
  assert.ok(pwBtn.nextElementSibling.classList.contains('u-um-logout'));

  pwBtn.click();
  const modal = getModal();
  assert.ok(modal);
  assert.match(modal.dataset.title, /Change password.*alice/);

  const cur = modal.querySelector('#u-pw-cur');
  const next = modal.querySelector('#u-pw-new');
  const cfm = modal.querySelector('#u-pw-confirm');
  assert.equal(next.hasAttribute('minlength'), false);
  assert.equal(cfm.hasAttribute('minlength'), false);
  const err = modal.querySelector('.u-pw-err');
  const form = modal.querySelector('form');

  // Client validation: short password & mismatch block RPC.
  cur.value = 'OldPass123!';
  next.value = 'short';
  cfm.value = 'short';
  form.dispatchEvent(new modal.ownerDocument.defaultView.Event('submit', { cancelable: true }));
  assert.equal(err.hidden, false);
  assert.match(err.textContent, /at least 8 characters/);
  assert.equal(calls.length, 0);

  next.value = 'NewPass123!';
  cfm.value = 'Different123!';
  form.dispatchEvent(new modal.ownerDocument.defaultView.Event('submit', { cancelable: true }));
  assert.match(err.textContent, /do not match/);
  assert.equal(calls.length, 0);

  // Wrong current password displays backend error and keeps modal open.
  cur.value = 'WrongPass1!';
  next.value = 'NewPass123!';
  cfm.value = 'NewPass123!';
  form.dispatchEvent(new modal.ownerDocument.defaultView.Event('submit', { cancelable: true }));
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(calls.length, 1);
  assert.ok(getModal());
  assert.equal(err.textContent, 'Current password is incorrect.');
  assert.equal(cur.value, '');

  // Valid submission updates password, closes modal, and notifies user.
  cur.value = 'OldPass123!';
  form.dispatchEvent(new modal.ownerDocument.defaultView.Event('submit', { cancelable: true }));
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(calls[1], ['OldPass123!', 'NewPass123!']);
  assert.equal(getModal(), null);
  assert.deepEqual(notifications, [{ text: 'Password updated.', kind: 'info' }]);
});

test('password modal closes and warns when password changed but sessions could not be revoked', async () => {
  for (const error of ['session_list_failed', 'session_destroy_failed']) {
    const { document, notifications, getModal } = await mountHeader({
      whoamiImpl: async () => ({
        ok: true, username: 'alice', role: 'network_admin', role_label: 'Network Admin',
        display_name: '', is_root: false, can_manage_admins: false
      }),
      changePwImpl: async () => ({ ok: false, error, saved: true })
    });
    document.querySelector('#u-usermenu .u-um-pw').click();
    const modal = getModal();
    modal.querySelector('#u-pw-cur').value = 'OldPass123!';
    modal.querySelector('#u-pw-new').value = 'NewPass123!';
    modal.querySelector('#u-pw-confirm').value = 'NewPass123!';
    modal.querySelector('form').dispatchEvent(new modal.ownerDocument.defaultView.Event('submit', { cancelable: true }));
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(getModal(), null);
    assert.equal(modal.querySelector('#u-pw-cur').value, '');
    assert.equal(modal.querySelector('#u-pw-new').value, '');
    assert.equal(modal.querySelector('#u-pw-confirm').value, '');
    assert.deepEqual(notifications, [{ text: 'Password changed, but some sessions may still be signed in.', kind: 'warning' }]);
  }
});

test('password modal stays open when a session error was not saved', async () => {
  const { document, notifications, getModal } = await mountHeader({
    whoamiImpl: async () => ({
      ok: true, username: 'alice', role: 'network_admin', role_label: 'Network Admin',
      display_name: '', is_root: false, can_manage_admins: false
    }),
    changePwImpl: async () => ({ ok: false, error: 'session_list_failed' })
  });
  document.querySelector('#u-usermenu .u-um-pw').click();
  const modal = getModal();
  modal.querySelector('#u-pw-cur').value = 'OldPass123!';
  modal.querySelector('#u-pw-new').value = 'NewPass123!';
  modal.querySelector('#u-pw-confirm').value = 'NewPass123!';
  modal.querySelector('form').dispatchEvent(new modal.ownerDocument.defaultView.Event('submit', { cancelable: true }));
  await new Promise(resolve => setImmediate(resolve));
  assert.ok(getModal());
  assert.equal(notifications.length, 0);
});

test('password modal clears fields on cancel and success', async () => {
  const { document, getModal } = await mountHeader({
    whoamiImpl: async () => ({
      ok: true, username: 'alice', role: 'network_admin', role_label: 'Network Admin',
      display_name: '', is_root: false, can_manage_admins: false
    }),
    changePwImpl: async () => ({ ok: true })
  });
  document.querySelector('#u-usermenu .u-um-pw').click();
  let modal = getModal();
  let cur = modal.querySelector('#u-pw-cur');
  let next = modal.querySelector('#u-pw-new');
  let cfm = modal.querySelector('#u-pw-confirm');
  cur.value = 'OldPass123!';
  next.value = 'NewPass123!';
  cfm.value = 'NewPass123!';
  modal.querySelector('button[type="button"]').click();
  assert.equal(getModal(), null);
  assert.equal(cur.value, '');
  assert.equal(next.value, '');
  assert.equal(cfm.value, '');

  document.querySelector('#u-usermenu .u-um-pw').click();
  modal = getModal();
  cur = modal.querySelector('#u-pw-cur');
  next = modal.querySelector('#u-pw-new');
  cfm = modal.querySelector('#u-pw-confirm');
  cur.value = 'OldPass123!';
  next.value = 'NewPass123!';
  cfm.value = 'NewPass123!';
  modal.querySelector('form').dispatchEvent(new modal.ownerDocument.defaultView.Event('submit', { cancelable: true }));
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(getModal(), null);
  assert.equal(cur.value, '');
  assert.equal(next.value, '');
  assert.equal(cfm.value, '');
});

test('password modal ignores a second submit while the first is pending', async () => {
  const calls = [];
  let release;
  const { document, getModal } = await mountHeader({
    whoamiImpl: async () => ({
      ok: true, username: 'alice', role: 'network_admin', role_label: 'Network Admin',
      display_name: '', is_root: false, can_manage_admins: false
    }),
    changePwImpl: (cur, next) => {
      calls.push([cur, next]);
      return new Promise((resolve) => { release = resolve; });
    }
  });
  document.querySelector('#u-usermenu .u-um-pw').click();
  const modal = getModal();
  modal.querySelector('#u-pw-cur').value = 'OldPass123!';
  modal.querySelector('#u-pw-new').value = 'NewPass123!';
  modal.querySelector('#u-pw-confirm').value = 'NewPass123!';
  const form = modal.querySelector('form');
  form.dispatchEvent(new modal.ownerDocument.defaultView.Event('submit', { cancelable: true }));
  await new Promise(resolve => setImmediate(resolve));
  form.dispatchEvent(new modal.ownerDocument.defaultView.Event('submit', { cancelable: true }));
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(calls.length, 1);
  release({ ok: true });
  await new Promise(resolve => setImmediate(resolve));
});

test('header displays Viewer identity and offers Change password', async () => {
  const { document } = await mountHeader({
    whoamiImpl: async () => ({
      ok: true,
      username: 'bob',
      role: 'viewer',
      role_label: 'Viewer',
      display_name: '',
      is_root: false,
      can_manage_admins: false
    }),
    changePwImpl: async () => ({ ok: true })
  });

  const userEl = document.querySelector('#u-usermenu .u-um-head .u-um-user');
  assert.equal(userEl.textContent, 'bob · Viewer');
  assert.ok(document.querySelector('#u-usermenu .u-um-pw'));
});

test('password modal only closes itself after a stale submission', async () => {
  let finish;
  const { document, getModal } = await mountHeader({
    whoamiImpl: async () => ({
      ok: true,
      username: 'alice',
      role: 'network_admin',
      role_label: 'Network Admin',
      display_name: '',
      is_root: false,
      can_manage_admins: false
    }),
    changePwImpl: () => new Promise(resolve => { finish = resolve; })
  });

  const pwBtn = document.querySelector('#u-usermenu .u-um-pw');
  pwBtn.click();
  const first = getModal();
  const form = first.querySelector('form');
  first.querySelector('#u-pw-cur').value = 'OldPass123!';
  first.querySelector('#u-pw-new').value = 'NewPass123!';
  first.querySelector('#u-pw-confirm').value = 'NewPass123!';
  form.dispatchEvent(new first.ownerDocument.defaultView.Event('submit', { cancelable: true }));
  await new Promise(resolve => setImmediate(resolve));

  first.remove();
  pwBtn.click();
  const second = getModal();
  assert.notEqual(second, first);
  finish({ ok: true });
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(getModal(), second);
});
