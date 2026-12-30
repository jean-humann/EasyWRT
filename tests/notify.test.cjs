// NODE_PATH=.work/tests/node_modules node --test tests/notify.test.cjs
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { JSDOM } = require('jsdom');

const resources = path.join(__dirname, '../overlay/www/luci-static/resources');
const source = file => fs.readFileSync(path.join(resources, file), 'utf8');
const tick = () => new Promise(resolve => setImmediate(resolve));
const format = function (...args) { return this.replace(/%[sd]/g, () => args.shift()); };
String.prototype.format ||= format;

const STATUS = {
  enabled: true, url: 'https://hooks.example/x', has_secret: false, curl: true, queued: 0, last: null,
  events: { wan_restored: true, ap_offline: true, new_device: false, update_failed: true }
};

// The real settings form helper with a stubbed router.
async function page(replies) {
  const { window } = new JSDOM('<!doctype html><body></body>', { url: 'https://router.test/admin/settings/notify' });
  const { document } = window;
  window.String.prototype.format = format;
  window.HTMLElement.prototype.scrollIntoView = () => {};
  const calls = [];
  const E = (tag, attrs, children = []) => {
    const el = document.createElement(tag);
    for (const [key, val] of Object.entries(attrs || {})) {
      if (typeof val === 'function') el.addEventListener(key, val);
      else if (val != null && val !== false) el.setAttribute(key, val);
    }
    el.append(...[children].flat(Infinity).filter(x => x != null && x !== false));
    return el;
  };
  const env = {
    window, document, E, _: s => s, Event: window.Event, HTMLElement: window.HTMLElement,
    view: { extend: x => x },
    baseclass: { extend: x => x.__init__ ? Object.assign(function (...args) { x.__init__.apply(this, args); }, { prototype: x }) : x },
    dom: { content: (el, children) => el.replaceChildren(...[children].flat(Infinity).filter(x => x != null)) },
    rpc: { declare: ({ object, method, params = [] }) => async (...args) => {
      calls.push([ `${object}.${method}`, Object.fromEntries(params.map((p, i) => [ p, args[i] ])) ]);
      const reply = replies[method];
      if (reply instanceof Error) throw reply;
      return typeof reply === 'function' ? reply(calls.at(-1)[1]) : reply;
    } },
    data: { icon: () => '', store: () => null, loadCss: async () => {}, useStyles: async () => {} },
    uci: {}, ui: {}, L: {}
  };
  env.set = Function(...Object.keys(env), source('cortex/set.js'))(...Object.values(env));
  const view = Function(...Object.keys(env), source('view/cortex/set/notify.js'))(...Object.values(env));
  const root = view.render(await view.load());
  document.body.append(root);
  const button = text => [ ...root.querySelectorAll('button') ].find(b => b.textContent === text);
  return {
    root, calls, button,
    message: () => root.querySelector('[role=status]'),
    field: label => root.querySelector(`input[aria-label="${label}"]`),
    check: text => [ ...root.querySelectorAll('label') ].find(l => l.textContent === text)?.querySelector('input'),
    type(el, value) { el.value = value; el.dispatchEvent(new window.Event('input')); },
    toggle(el) { el.checked = !el.checked; el.dispatchEvent(new window.Event('change')); },
    async click(text) { button(text).click(); await tick(); await tick(); },
    saves: () => calls.filter(c => c[0] === 'easywrt.notify.save').map(c => c[1]),
    tests: () => calls.filter(c => c[0] === 'easywrt.notify.test').length
  };
}

test('a missing or denied backend shows a short message and no form', async () => {
  const p = await page({ status: new Error('Object not found') });
  assert.match(p.root.textContent, /Notifications are not available\./);
  assert.equal(p.root.querySelector('input, button'), null);
});

test('loads the saved settings without a token and only reads status', async () => {
  const p = await page({ status: { ...STATUS, has_secret: true, queued: 2,
    last: { time: 1766900000, event: 'ap_offline', ok: false, status: 500, error: 'http' } } });
  assert.deepEqual(p.calls.map(c => c[0]), [ 'easywrt.notify.status' ]);
  assert.equal(p.check('Send notifications').checked, true);
  assert.equal(p.field('Webhook URL').value, STATUS.url);
  assert.equal(p.field('Access token').value, '');
  assert.equal(p.field('Access token').type, 'password');
  assert.match(p.field('Access token').placeholder, /Leave blank to keep/);
  assert.deepEqual([ 'Internet restored', 'Access point offline', 'New device', 'EasyWRT update failed' ].map(t => p.check(t).checked),
    [ true, true, false, true ]);
  assert.match(p.root.textContent, /Access point offline · The server rejected the request\. \(HTTP 500\)/);
  assert.match(p.root.textContent, /Waiting to be sent: 2/);
});

test('validates the URL and token before saving', async () => {
  const p = await page({ status: { ...STATUS, enabled: false, url: '' }, save: { ok: true, ...STATUS } });
  p.toggle(p.check('Send notifications'));
  for (const [ url, error ] of [ [ '', /Enter a webhook URL/ ], [ 'file:///etc/shadow', /full https/ ], [ 'hooks.example', /full https/ ] ]) {
    p.type(p.field('Webhook URL'), url);
    await p.click('Save');
    assert.match(p.root.querySelector('.u-invalid').textContent, error);
  }
  p.type(p.field('Webhook URL'), 'http://192.168.1.5:8123/hook');
  p.type(p.field('Access token'), 'bad"token');
  await p.click('Save');
  assert.match(p.root.querySelector('.u-invalid').textContent, /characters that cannot be used/);
  assert.equal(p.saves().length, 0);
  p.type(p.field('Access token'), '');
  await p.click('Save');
  assert.equal(p.saves().length, 1);
});

test('keeps, replaces and clears the saved token', async () => {
  const p = await page({ status: { ...STATUS, has_secret: true },
    save: a => ({ ok: true, ...STATUS, url: a.url, has_secret: !a.clear_secret }) });
  p.toggle(p.check('New device'));
  await p.click('Save');
  assert.deepEqual(p.saves()[0], { enabled: true, url: STATUS.url, secret: '', clear_secret: false,
    wan_restored: true, ap_offline: true, new_device: true, update_failed: true });
  assert.equal(p.message().textContent, 'Saved.');
  assert.ok(p.message().classList.contains('u-ok'));

  p.type(p.field('Access token'), 'tk_new');
  await p.click('Save');
  assert.equal(p.saves()[1].secret, 'tk_new');
  assert.equal(p.saves()[1].clear_secret, false);
  assert.equal(p.field('Access token').value, '');
  assert.doesNotMatch(p.root.innerHTML, /tk_new/);

  p.type(p.field('Access token'), 'typed');
  p.toggle(p.check('Remove the saved token'));
  assert.equal(p.field('Access token').closest('.u-frow').hidden, true);
  await p.click('Save');
  assert.equal(p.saves()[2].secret, '');
  assert.equal(p.saves()[2].clear_secret, true);
  assert.equal(p.check('Remove the saved token'), undefined);
  assert.equal(p.field('Access token').placeholder, 'Optional');
});

test('a refused or failed save keeps the form and explains why', async () => {
  let reply = { ok: false, error: 'insecure' };
  const p = await page({ status: STATUS, save: () => { if (!reply) throw new Error('timeout'); return reply; } });
  p.type(p.field('Webhook URL'), 'http://hooks.example/x');
  await p.click('Save');
  assert.match(p.message().textContent, /Use https/);
  assert.ok(p.message().classList.contains('u-bad'));
  assert.equal(p.field('Webhook URL').value, 'http://hooks.example/x');
  reply = null;
  await p.click('Save');
  assert.equal(p.message().textContent, 'The router did not answer.');
  assert.equal(p.button('Save').disabled, false);
});

test('Send test reports the result and refreshes the last delivery', async () => {
  let reply = { ok: true, status: 204 }, last = null;
  const p = await page({ status: () => ({ ...STATUS, last }),
    test: () => { last = { time: 1766900000, event: 'test', ...reply }; return reply; } });
  assert.match(p.root.textContent, /Nothing sent yet/);
  await p.click('Send test');
  assert.equal(p.message().textContent, 'Test delivered (HTTP 204).');
  assert.ok(p.message().classList.contains('u-ok'));
  assert.match(p.root.textContent, /Test · Delivered \(HTTP 204\)/);

  for (const [ next, text ] of [
    [ { ok: false, status: 401, error: 'http' }, 'The server rejected the request. (HTTP 401)' ],
    [ { ok: false, status: 302, error: 'redirect' }, 'The server redirected the request. Enter the final address. (HTTP 302)' ],
    [ { ok: false, error: 'dns' }, 'The host name was not found.' ]
  ]) {
    reply = next;
    await p.click('Send test');
    assert.equal(p.message().textContent, text);
    assert.ok(p.message().classList.contains('u-bad'));
  }
});

test('Send test needs saved settings', async () => {
  const p = await page({ status: STATUS, test: { ok: true, status: 200 } });
  p.type(p.field('Webhook URL'), 'https://other.example/');
  await p.click('Send test');
  assert.match(p.message().textContent, /Save your changes/);
  const empty = await page({ status: { ...STATUS, enabled: false, url: '' }, test: { ok: true, status: 200 } });
  await empty.click('Send test');
  assert.match(empty.message().textContent, /Enter a webhook URL/);
  assert.equal(p.tests() + empty.tests(), 0);
});

test('says when curl is missing', async () => {
  const p = await page({ status: { ...STATUS, curl: false } });
  assert.match(p.root.textContent, /Install the curl package/);
});
