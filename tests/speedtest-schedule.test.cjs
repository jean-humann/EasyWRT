// NODE_PATH=.work/tests/node_modules node --test tests/speedtest-schedule.test.cjs
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { JSDOM } = require('jsdom');

const source = fs.readFileSync(path.join(__dirname, '../overlay/www/luci-static/resources/cortex/speedtest.js'), 'utf8');
String.prototype.format ||= function (...args) { return this.replace(/%[sd]/g, () => args.shift()); };

function load(serverSchedule) {
  const { window } = new JSDOM('<!doctype html><body></body>');
  const { document } = window;
  const E = (tag, attrs, children = []) => {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) if (v != null) el.setAttribute(k, v);
    el.append(...[children].flat(Infinity).filter((x) => x != null && x !== false));
    return el;
  };
  const staged = [];
  const impl = {
    get_schedule: () => serverSchedule(),
    set_schedule: (...args) => { staged.push(args); return { ok: true, staged: true }; }
  };
  const rpc = { declare: ({ method }) => (...args) => Promise.resolve().then(() => impl[method]?.(...args)) };
  const dom = { content: (el, c) => el.replaceChildren(...[c].flat().filter((x) => x != null)) };
  const baseclass = { extend: (o) => o };
  const data = { fmtMbit: String, ago: String, fmtDateTime: String, vHHMM: () => true };
  const mod = Function('baseclass', 'dom', 'rpc', 'data', 'E', '_', 'window', 'document', source)(
    baseclass, dom, rpc, data, E, (s) => s, window, document);
  /* a minimal stand-in for cortex.set Form: values can be changed by the test */
  class Form {
    constructor() { this.v = {}; this.node = E('div'); }
    check(k, _l, v) { this.v[k] = v; }
    select(k, _l, v) { this.v[k] = v; }
    input(k, _l, v) { this.v[k] = v; }
    values() { return { ...this.v }; }
    validate() { return true; }
    refresh() {}
  }
  let form;
  const set = { Form: class extends Form { constructor() { super(); form = this; } }, info: () => E('div'), table: () => E('div') };
  return { mod, set, staged, form: () => form, document };
}

const flush = () => new Promise((r) => setTimeout(r, 0));
const base = { enabled: true, interval: 'daily', hours: 6, time: '05:30', weekday: 0 };

test('Save stages the schedule when the router still has the loaded one', async () => {
  const t = load(() => ({ ...base }));
  const nodes = t.mod.settings(t.set, { ...base }, [], () => {});
  t.form().v.time = '09:00';
  const row = nodes.find((n) => n && n.querySelector && n.querySelector('button'));
  const btn = row.querySelector('button');
  btn.click();
  await flush(); await flush();
  assert.equal(t.staged.length, 1);
  assert.equal(t.staged[0][3], '09:00');
});

test('Save refuses to overwrite a schedule changed in another tab', async () => {
  const t = load(() => ({ ...base, time: '08:00' }));
  const nodes = t.mod.settings(t.set, { ...base }, [], () => {});
  t.form().v.time = '09:00';
  const row = nodes.find((n) => n && n.querySelector && n.querySelector('button'));
  const btn = row.querySelector('button');
  btn.click();
  await flush(); await flush();
  assert.equal(t.staged.length, 0);
  assert.match(row.textContent, /changed somewhere else/);
});

test('a damaged settings file is reported and Save does not stage over it', async () => {
  const t = load(() => ({ ...base, damaged: true }));
  const nodes = t.mod.settings(t.set, { ...base, damaged: true }, [], () => {});
  assert.match(nodes[0].textContent, /cannot be read/);
  t.form().v.time = '09:00';
  nodes.find((n) => n && n.querySelector && n.querySelector('button')).querySelector('button').click();
  await flush(); await flush();
  assert.equal(t.staged.length, 0);
  assert.match(nodes.find((n) => n && n.querySelector && n.querySelector('button')).textContent, /cannot be saved/);
});
