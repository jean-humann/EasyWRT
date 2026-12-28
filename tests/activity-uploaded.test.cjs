// NODE_PATH=.work/tests/node_modules node --test tests/activity-uploaded.test.cjs
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const source = fs.readFileSync(path.join(__dirname, '../overlay/www/luci-static/resources/cortex/activity.js'), 'utf8');

function load(local, uploaded) {
  const impl = { snapshot: () => local, uploaded: () => uploaded };
  const rpc = { declare: ({ method }) => () => Promise.resolve().then(() => {
    const v = impl[method]?.();
    if (v instanceof Error) throw v;
    return v;
  }) };
  const baseclass = { extend: (o) => o };
  return Function('baseclass', 'rpc', '_', 'E', source)(baseclass, rpc, (s) => s, () => null);
}

const local = { available: true, total: 100, source: 'adguard', guard: { queries: 5 }, apps: [ { name: 'A', queries: 100 } ], sites: [], domains: [] };
const up = { available: true, uploaded: true, total: 900, matched: 800, apps: [ { name: 'B', queries: 800 } ], sites: [ { name: 'b.com', queries: 800 } ], domains: [ { name: 'b.com', queries: 800 } ] };

test('uploaded history replaces the rankings after a restart and keeps local fields', async () => {
  const s = await load(local, up).withUploaded();
  assert.equal(s.total, 900);
  assert.equal(s.apps[0].name, 'B');
  assert.equal(s.uploaded, true);
  assert.deepEqual(s.guard, { queries: 5 });
  assert.equal(s.source, 'adguard');
});

test('the local log is kept when it has more, or uploaded history is missing or failing', async () => {
  assert.equal((await load({ ...local, total: 1000 }, up).withUploaded()).apps[0].name, 'A');
  assert.equal((await load(local, { available: false }).withUploaded()).apps[0].name, 'A');
  assert.equal((await load(local, new Error('denied')).withUploaded()).apps[0].name, 'A');
  const stale = { ...local, stale: true };
  assert.equal(await load(stale, up).withUploaded(), stale);
});

test('totals-only uploaded history keeps the local rankings', async () => {
  const totalsOnly = { available: true, uploaded: true, total: 900, matched: 0, apps: [], sites: [], domains: [] };
  const s = await load(local, totalsOnly).withUploaded();
  assert.equal(s.total, 100);
  assert.equal(s.apps[0].name, 'A');
  assert.equal(s.uploaded, undefined);
});
