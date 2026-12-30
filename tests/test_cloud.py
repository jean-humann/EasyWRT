import json
import os
from pathlib import Path
import secrets
import sqlite3
import subprocess
import tempfile
import unittest
import uuid

ROOT = Path(__file__).resolve().parents[1]
BUILDS = sorted(ROOT.glob('.work/ctest*/ucode'))


@unittest.skipUnless(BUILDS, 'requires local ucode with fs.so')
class CloudTest(unittest.TestCase):
    def test_cloud_service_lifecycle(self):
        for binary in BUILDS:
            with self.subTest(binary=binary), tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                (base / 'cortex').mkdir()
                (base / 'cortex/cloud.uc').write_text('export function usage_extra() {};')
                (base / 'cortex/prepare.uc').write_text('export function preparation() {};')
                (base / 'cortex/storage.uc').write_text('''
export function storage(action) {
    print(action, "\\n");
    if (getenv('FAIL') == action) return { error: 'credentials' };
    return { ok: true, stopped: action == 'save' };
};''')
                service = base / 'service'
                service.write_text('''#!/bin/sh
echo "$1" >> calls
if [ "$1" = enabled ]; then [ "$ENABLED" = yes ]; else [ "$1" != "$FAIL" ]; fi
''')
                service.chmod(0o755)
                for plugin in ('cloud', 'storage'):
                    src = (ROOT / f'overlay/usr/share/rpcd/ucode/easywrt-{plugin}.uc').read_text()
                    (base / f'{plugin}.uc').write_text(src.replace('/etc/init.d/easywrt-cloud', str(service)))

                def run(method, fail='', enabled='no'):
                    plugin = 'storage' if method == 'save' else 'cloud'
                    (base / 'calls').write_text('')
                    expr = f'''let p = loadfile('{plugin}.uc')()['easywrt.{plugin}'];
                        print(p.{method}.call({{ args: {{ mode: 'ram' }} }}));'''
                    out = subprocess.check_output([binary, '-L', str(binary.parent / '*.so'), '-L', str(base / '*.uc'),
                        '-e', expr], cwd=base, env=dict(os.environ, FAIL=fail, ENABLED=enabled), text=True, timeout=3)
                    return (base / 'calls').read_text().split(), out

                self.assertEqual(run('connect')[0], ['enabled', 'enable', 'start'])
                self.assertEqual(run('connect', 'connect')[0], [])
                for failure, calls in [('enable', ['enabled', 'enable']), ('start', ['enabled', 'enable', 'start', 'disable'])]:
                    actual, out = run('connect', failure)
                    self.assertEqual(actual, calls)
                    self.assertIn('cloudDisconnect', out)
                    self.assertIn('service', out)
                self.assertEqual(run('connect', 'start', 'yes')[0], ['enabled', 'start'])
                self.assertEqual(run('disconnect', 'cloudDisconnect')[0], [])
                for method in ('disconnect', 'save'):
                    self.assertEqual(run(method)[0], ['stop', 'disable'])
                    calls, out = run(method, 'stop')
                    self.assertEqual(calls, ['stop', 'disable'])
                    self.assertIn('service_stop', out)

    def test_cloud(self):
        for binary in BUILDS:
            with self.subTest(binary=binary), tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                conf = base / 'conf/config.json'
                curl = base / 'curl'
                calls = base / 'calls'
                response = base / 'response'
                code = base / 'code'
                token = secrets.token_hex(32)
                origin = 'https://my-worker.my-account.workers.dev'
                creds = dict(origin=origin, token=token)
                module = (ROOT / 'overlay/usr/share/ucode/cortex/cloud.uc').read_text()
                (base / 'cloud.uc').write_text(module.replace('/usr/bin/curl', str(curl))
                    .replace('/etc/easywrt-cloud', str(conf.parent))
                    .replace('/tmp/easywrt-cloud-', str(base / 'ram-'))
                    .replace('/proc/sys/kernel/random/uuid', str(base / 'id'))
                    .replace('st.uid == 0', f'st.uid == {os.getuid()}')
                    .replace('st.uid != 0', f'st.uid != {os.getuid()}'))

                def run(action, **args):
                    (base / 'id').write_text(str(uuid.uuid4()))
                    (base / 'args').write_text(json.dumps(args))
                    expr = ('import {cloud} from "cloud"; import * as fs from "fs"; '
                            f'print(cloud("{action}", json(fs.readfile("args"))));')
                    out = subprocess.check_output([binary, '-L', str(binary.parent / '*.so'),
                        '-L', str(base / '*.uc'), '-e', expr], cwd=base, timeout=5)
                    self.assertFalse(list(base.glob('ram-*')))
                    self.assertNotIn(token, out.decode())
                    return json.loads(out)

                self.assertEqual(run('status'), {'configured': False, 'provider': 'cloudflare',
                    'interval': 30, 'origin': '', 'url': '', 'curl': False})
                (base / 'expected').write_text(token)
                curl.write_text('''#!/usr/bin/env python3
import sys
from pathlib import Path
a = sys.argv[1:]
t = Path('expected').read_text()
assert t not in ' '.join(a) and a[0] == '-q' and '-k' not in a and '-L' not in a
assert a[a.index('--proto')+1] == '=https'
assert a[a.index('--max-time')+1] == ('20' if '-X' in a else '4')
f = Path(a[a.index('--config')+1])
assert f.stat().st_mode & 0o777 == 0o600 and f.parent.stat().st_mode & 0o777 == 0o700
assert 'Authorization: Bearer ' + t in f.read_text()
if '-X' in a:
    assert a[a.index('-X')+1] == 'PUT'
    Path('received').write_bytes(Path(a[a.index('--data-binary')+1][1:]).read_bytes())
with open('calls', 'a') as log: print(a[-1], file=log)
Path(a[a.index('-o')+1]).write_bytes(Path('response').read_bytes())
print(Path('code').read_text(), end='')
''')
                curl.chmod(0o700)
                response.write_text('{"ok":true}')
                code.write_text('200')
                for bad in [origin+'/', origin+'?x', origin+'.evil', origin+'\n', origin+'\0evil',
                            origin.replace('https:', 'http:'), origin.replace('//', '//a@')]:
                    self.assertIn('error', run('connect', origin=bad, token=token))
                self.assertIn('error', run('connect', origin=origin, token='A'*64))
                self.assertFalse(calls.exists())
                self.assertEqual(run('connect', **creds), {'ok': True})
                self.assertEqual(conf.stat().st_mode & 0o777, 0o600)
                self.assertEqual(run('status'), {'configured': True, 'provider': 'cloudflare',
                    'interval': 30, 'origin': origin, 'url': '', 'curl': True})
                self.assertEqual(calls.read_text(), origin+'/v1/status\n')
                code.write_text('302')
                self.assertIn('error', run('connect', origin=origin.replace('my-', 'other-'), token=token))
                code.write_text('200')
                self.assertIn('error', run('upload', snapshot={'x': 'x'*600000}))
                self.assertEqual(run('upload', snapshot={'x': 1}), {'ok': True})
                self.assertEqual(json.loads((base/'received').read_text()), {'x': 1})
                self.assertIn('error', run('history', days=2))
                self.assertEqual(len(calls.read_text().splitlines()), 3)
                data = dict(days=7, windows=1, total=4, dropped=0, domains=[dict(name='example.org', queries=4)])
                response.write_text(json.dumps(dict(data, extra=token)))
                self.assertEqual(run('history', days=7), data)
                self.assertTrue(calls.read_text().endswith(origin+'/v1/history?days=7\n'))
                for bad in [dict(days=1), dict(total=-1), dict(domains=[dict(name='<img>', queries=1)])]:
                    response.write_text(json.dumps(dict(data, **bad)))
                    self.assertEqual(run('history', days=7), {'error': 'invalid_response'})
                response.write_text('{"ok":1}')
                self.assertEqual(run('upload', snapshot={'x': 1}), {'error': 'invalid_response'})
                response.write_text('not JSON')
                self.assertEqual(run('connect', origin=origin.replace('my-', 'other-'), token=token),
                                 {'error': 'invalid_response'})
                self.assertEqual(json.loads(conf.read_text()),
                                 dict(provider='cloudflare', interval=30, **creds))
                self.assertEqual(run('disconnect'), {'ok': True})
                self.assertFalse(conf.exists())
                self.assertIn('error', run('history', days=7))
                response.write_text('{"ok":true}')
                self.assertEqual(run('connect', origin=origin, token=token, interval=None), {'ok': True})
                self.assertEqual(run('status')['interval'], 30)
                self.assertEqual(run('disconnect'), {'ok': True})
                response.write_text('not JSON')

                # Exercise the actual storage state machine and RAM outbox with the
                # same fake curl. No router, resolver or Cloudflare is contacted.
                import time
                modules = base/'cortex'
                modules.mkdir()
                (modules/'cloud.uc').write_bytes((base/'cloud.uc').read_bytes())
                local, ram = base/'local', base/'ram'
                local.mkdir(mode=0o700)
                ram.mkdir(mode=0o700)
                for name in ['storage', 'sync', 'usb']:
                    src = (ROOT/'overlay/usr/share/ucode/cortex'/f'{name}.uc').read_text()
                    (modules/f'{name}.uc').write_text(src.replace('/tmp/easywrt-activity', str(ram))
                        .replace('/etc/easywrt-activity', str(local))
                        .replace('/proc/sys/kernel/random/uuid', str(base/'id'))
                        .replace("fs.stat('/etc').uid", str(os.getuid())))

                def store(action, mode=None):
                    (base/'id').write_text(str(uuid.uuid4()))
                    (base/'args').write_text(json.dumps(mode))
                    script = ('import {storage} from "cortex.storage"; import * as fs from "fs"; '
                              f'print(storage("{action}", json(fs.readfile("args"))));')
                    out = subprocess.check_output([binary, '-L', str(binary.parent/'*.so'),
                        '-L', str(base/'*.uc'), '-e', script], cwd=base, timeout=5)
                    self.assertNotIn(token, out.decode())
                    return json.loads(out)

                calls.unlink()
                now = int(time.time())
                (local/'enabled').write_text('adguard')
                counts = dict(since=now-360, ts=now, domains={'example.org':3}, dropped=0, position=789,
                              guard={'blocked':1}, client='sensitive')
                state = ram/'state.json'
                state.write_text(json.dumps(counts))
                self.assertIn('error', store('save', 'cloud'))
                self.assertTrue(store('sync')['idle'])
                self.assertFalse(calls.exists())
                self.assertIn('error', store('connect', creds))
                self.assertFalse(conf.exists())
                response.write_text('{"ok":true}')
                self.assertTrue(store('save','flash')['ok'])
                self.assertTrue(store('checkpoint')['ok'])
                self.assertIn('error', store('connect',dict(creds,scope='raw')))
                self.assertTrue(store('connect',dict(creds,scope='domains'))['ok'])
                self.assertEqual(store('cloudStatus')['scope'],'domains')
                self.assertFalse(list(local.glob('counts-*')))
                self.assertTrue(store('cloudStatus')['active'])
                self.assertIn('error',store('connect',creds))
                self.assertEqual(store('checkpoint'), {})
                self.assertTrue(store('sync')['ok'])
                first = json.loads((base/'received').read_text())
                self.assertEqual(set(first), {'id','since','at','domains','dropped'})
                self.assertEqual(first['domains'], counts['domains'])
                self.assertTrue(store('sync')['idle'])
                counts['domains']['example.org'] = 10
                state.write_text(json.dumps(counts))
                code.write_text('503')
                self.assertTrue(store('seal')['ok'])
                self.assertFalse(store('sync')['ok'])
                self.assertTrue(store('cloudStatus')['lastError'])
                counts.update(since=now, domains={'next.example':1})
                state.write_text(json.dumps(counts))
                code.write_text('200')
                drained = store('sync')
                self.assertTrue(drained['ok'])
                self.assertFalse(drained['pending'])
                final = json.loads((base/'received').read_text())
                self.assertEqual(final['id'],first['id'])
                self.assertEqual(final['domains'], {'example.org':10})
                self.assertTrue(store('sync')['ok'])
                self.assertNotEqual(json.loads((base/'received').read_text())['id'],first['id'])
                self.assertIsNone(store('cloudStatus')['lastError'])
                self.assertTrue(store('seal')['ok'])
                self.assertIn('error', store('cloudScope','raw'))
                self.assertTrue(store('cloudScope','totals')['ok'])
                self.assertEqual(store('cloudStatus')['scope'],'totals')
                drained = store('sync')
                self.assertTrue(drained['ok'])
                self.assertFalse(drained['pending'])
                self.assertNotIn('next.example', (base/'received').read_text())
                self.assertTrue(store('sync')['idle'])
                hidden = json.loads((base/'received').read_text())
                self.assertEqual(hidden['scope'],'totals')
                self.assertEqual(hidden['domains'],{})
                self.assertEqual(hidden['total'],1)
                self.assertTrue(store('sync')['idle'])
                response.write_text(json.dumps(data))
                self.assertEqual(store('history', {'days':7}), data)
                (local/'enabled').unlink()
                self.assertFalse(store('cloudStatus')['active'])
                self.assertTrue(store('sync')['idle'])
                self.assertTrue(store('cloudDisconnect')['ok'])
                self.assertFalse(conf.exists())
                self.assertEqual(store('status')['mode'],'ram')
                self.assertFalse((ram/'pending.json').exists())
                self.assertNotIn('example.org', (local/'storage.json').read_text())
                self.assertIn('error',store('history',{'days':7}))

    def test_turso(self):
        import time
        for binary in BUILDS:
            with self.subTest(binary=binary), tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                conf = base / 'conf/config.json'
                curl = base / 'curl'
                calls = base / 'calls'
                response = base / 'response'
                code = base / 'code'
                token = 'aaa.bbb.ccc'
                host = 'my-db.turso.io'
                origin = 'https://my-worker.my-account.workers.dev'
                module = (ROOT / 'overlay/usr/share/ucode/cortex/cloud.uc').read_text()
                (base / 'cloud.uc').write_text(module.replace('/usr/bin/curl', str(curl))
                    .replace('/etc/easywrt-cloud', str(conf.parent))
                    .replace('/tmp/easywrt-cloud-', str(base / 'ram-'))
                    .replace('/proc/sys/kernel/random/uuid', str(base / 'id'))
                    .replace('st.uid == 0', f'st.uid == {os.getuid()}')
                    .replace('st.uid != 0', f'st.uid != {os.getuid()}'))

                def run(action, **args):
                    (base / 'id').write_text(str(uuid.uuid4()))
                    (base / 'args').write_text(json.dumps(args))
                    expr = ('import {cloud} from "cloud"; import * as fs from "fs"; '
                            f'print(cloud("{action}", json(fs.readfile("args"))));')
                    out = subprocess.check_output([binary, '-L', str(binary.parent / '*.so'),
                        '-L', str(base / '*.uc'), '-e', expr], cwd=base, timeout=5)
                    self.assertFalse(list(base.glob('ram-*')))
                    self.assertNotIn(token, out.decode())
                    return json.loads(out)

                (base / 'expected').write_text(token)
                curl.write_text('''#!/usr/bin/env python3
import sys
from pathlib import Path
a = sys.argv[1:]
t = Path('expected').read_text()
assert t not in ' '.join(a) and a[0] == '-q' and '-k' not in a and '-L' not in a
assert a[a.index('--proto')+1] == '=https'
f = Path(a[a.index('--config')+1])
assert f.stat().st_mode & 0o777 == 0o600 and f.parent.stat().st_mode & 0o777 == 0o700
assert 'Authorization: Bearer ' + t in f.read_text()
with open('calls', 'a') as log: log.write(a[-1] + '\\n')
if '--data-binary' in a:
    Path('last_body').write_bytes(Path(a[a.index('--data-binary')+1][1:]).read_bytes())
Path(a[a.index('-o')+1]).write_bytes(Path('response').read_bytes())
print(Path('code').read_text(), end='')
''')
                curl.chmod(0o700)
                code.write_text('200')
                response.write_text('{"results": []}')

                creds = dict(provider='turso', url='libsql://' + host, token=token)
                bad_urls = ['http://' + host, 'https://' + host + '/x', 'https://' + host + '.evil',
                            'https://bad-.turso.io', 'https://' + 'a' * 64 + '.turso.io',
                            'https://x.turso.io.evil', 'https://x@y.turso.io']
                for bad in bad_urls:
                    self.assertIn('error', run('connect', **dict(creds, url=bad)))
                for bad_token in ['abc', 'a.b', 'a.b.c.d', token + '!', 'a' * 2046 + '.b.c', token + '\n', token + '\0']:
                    self.assertIn('error', run('connect', **dict(creds, token=bad_token)))
                self.assertIn('error', run('connect', **dict(creds, provider='other')))
                self.assertIn('error', run('connect', **dict(creds, interval=2)))
                self.assertFalse(calls.exists())
                self.assertFalse(conf.exists())

                conf.parent.mkdir(mode=0o700)
                conf.write_text(json.dumps(dict(origin=origin, token='a' * 64)))
                conf.chmod(0o600)
                self.assertEqual(run('status'), {'configured': True, 'provider': 'cloudflare',
                    'interval': 5, 'origin': origin, 'url': '', 'curl': True})
                conf.unlink()

                connect_reply = {'results': [
                    {'type': 'ok', 'response': {'type': 'execute', 'result': {'cols': [], 'rows': []}}},
                    {'type': 'ok', 'response': {'type': 'execute', 'result': {'cols': [], 'rows': []}}},
                    {'type': 'ok', 'response': {'type': 'execute', 'result': {'cols': [], 'rows': []}}},
                    {'type': 'ok', 'response': {'type': 'execute', 'result': {'cols': [], 'rows': []}}},
                    {'type': 'ok', 'response': {'type': 'execute', 'result': {
                        'cols': [{'name': 'windows'}], 'rows': [[{'type': 'integer', 'value': '0'}]]}}},
                    {'type': 'ok', 'response': {'type': 'close'}},
                ]}
                response.write_text(json.dumps(connect_reply))
                self.assertEqual(run('connect', **dict(creds, interval=60)), {'ok': True})
                self.assertEqual(json.loads(conf.read_text()), dict(provider='turso',
                    url='https://' + host, token=token, interval=60))
                self.assertEqual(calls.read_text(), 'https://' + host + '/v2/pipeline\n')
                body = json.loads((base / 'last_body').read_text())
                reqs = body['requests']
                self.assertEqual(len(reqs), 6)
                self.assertTrue(reqs[0]['stmt']['sql'].startswith('CREATE TABLE'))
                self.assertTrue(reqs[1]['stmt']['sql'].startswith('CREATE INDEX'))
                self.assertTrue(reqs[2]['stmt']['sql'].startswith('CREATE INDEX'))
                self.assertTrue(reqs[3]['stmt']['sql'].startswith('CREATE TABLE IF NOT EXISTS usage'))
                self.assertTrue(reqs[4]['stmt']['sql'].startswith('SELECT count(*)'))
                self.assertEqual(reqs[5], {'type': 'close'})
                self.assertEqual(run('status'), {'configured': True, 'provider': 'turso',
                    'interval': 60, 'origin': '', 'url': 'https://' + host, 'curl': True})
                self.assertIn('error', run('interval', interval=7))
                self.assertEqual(run('interval', interval=5), {'ok': True})
                self.assertEqual(run('status')['interval'], 5)
                self.assertIn('error', run('interval', interval=0))

                now = int(time.time())
                upload_reply = {'results': [
                    {'type': 'ok', 'response': {'type': 'execute', 'result': {'cols': [], 'rows': []}}},
                    {'type': 'ok', 'response': {'type': 'execute', 'result': {'cols': [], 'rows': []}}},
                    {'type': 'ok', 'response': {'type': 'close'}},
                ]}
                response.write_text(json.dumps(upload_reply))
                snap = dict(id=str(uuid.uuid4()), since=now - 60, at=now, dropped=0,
                            domains={'example.org': 3})
                before = int(time.time())
                self.assertEqual(run('upload', snapshot=snap), {'ok': True})
                after = int(time.time())
                body = json.loads((base / 'last_body').read_text())
                reqs = body['requests']
                self.assertEqual(len(reqs), 3)
                self.assertIn('INSERT INTO snapshots', reqs[0]['stmt']['sql'])
                upsert = reqs[0]['stmt']['sql']
                args = reqs[0]['stmt']['args']
                self.assertEqual([a['type'] for a in args],
                                 ['text', 'integer', 'integer', 'text', 'integer', 'integer'])
                self.assertEqual(args[0]['value'], snap['id'])
                self.assertEqual(args[1]['value'], str(now - 60))
                self.assertEqual(args[2]['value'], str(now))
                self.assertEqual(json.loads(args[3]['value']), snap['domains'])
                self.assertEqual(args[4]['value'], '3')
                self.assertEqual(args[5]['value'], '0')
                self.assertIn('DELETE FROM snapshots WHERE at < ?', reqs[1]['stmt']['sql'])
                cutoff = int(reqs[1]['stmt']['args'][0]['value'])
                self.assertTrue(before - 365 * 86400 - 2 <= cutoff <= after - 365 * 86400 + 2)
                self.assertEqual(reqs[2], {'type': 'close'})

                totals = dict(snap, scope='totals', total=3, domains={})
                self.assertEqual(run('upload', snapshot=totals), {'ok': True})
                body = json.loads((base / 'last_body').read_text())
                self.assertEqual(body['requests'][0]['stmt']['args'][3]['value'], '{"scope":"totals"}')
                self.assertEqual(body['requests'][0]['stmt']['args'][4]['value'], '3')
                db = sqlite3.connect(':memory:')
                db.executescript((ROOT / 'cloudflare/schema.sql').read_text())
                for values in (args, body['requests'][0]['stmt']['args'], args):
                    db.execute(upsert, [a['value'] for a in values])
                self.assertEqual(db.execute('SELECT domains FROM snapshots').fetchone()[0], '{"scope":"totals"}')
                db.close()
                call_count = len(calls.read_text().splitlines())
                self.assertIn('error', run('upload', snapshot=dict(snap, id='bad')))
                self.assertIn('error', run('upload', snapshot=dict(snap, domains={'bad_host': 1})))
                self.assertIn('error', run('upload', snapshot=dict(snap, since=now + 1)))
                self.assertEqual(len(calls.read_text().splitlines()), call_count)

                history_reply = {'results': [
                    {'type': 'ok', 'response': {'type': 'execute', 'result': {
                        'cols': [{'name': 'windows'}, {'name': 'total'}, {'name': 'dropped'}],
                        'rows': [[{'type': 'integer', 'value': '7'},
                                  {'type': 'integer', 'value': '42'},
                                  {'type': 'integer', 'value': '2'}]]}}},
                    {'type': 'ok', 'response': {'type': 'execute', 'result': {
                        'cols': [{'name': 'name'}, {'name': 'queries'}],
                        'rows': [[{'type': 'text', 'value': 'example.org'}, {'type': 'integer', 'value': '40'}],
                                 [{'type': 'text', 'value': 'a.test'}, {'type': 'integer', 'value': '2'}]]}}},
                    {'type': 'ok', 'response': {'type': 'close'}},
                ]}
                response.write_text(json.dumps(history_reply))
                expected = dict(days=90, windows=7, total=42, dropped=2,
                                domains=[dict(name='example.org', queries=40), dict(name='a.test', queries=2)])
                before = int(time.time())
                self.assertEqual(run('history', days=90), expected)
                after = int(time.time())
                body = json.loads((base / 'last_body').read_text())
                reqs = body['requests']
                self.assertEqual(len(reqs), 3)
                self.assertIn('FROM snapshots WHERE at >= ?', reqs[0]['stmt']['sql'])
                self.assertIn('json_each(s.domains)', reqs[1]['stmt']['sql'])
                self.assertEqual(reqs[0]['stmt']['args'][0]['type'], 'integer')
                cutoff = int(reqs[0]['stmt']['args'][0]['value'])
                self.assertTrue(before - 90 * 86400 <= cutoff <= after - 90 * 86400)
                self.assertEqual(reqs[2], {'type': 'close'})
                self.assertIn('error', run('history', days=2))
                self.assertIn('error', run('history', days=31))
                self.assertIn('error', run('history', days=366))
                bad_reply = json.loads(json.dumps(history_reply))
                bad_reply['results'][0]['response']['result']['rows'][0][1] = {'type': 'text', 'value': '42'}
                response.write_text(json.dumps(bad_reply))
                self.assertEqual(run('history', days=365), {'error': 'invalid_response'})

                self.assertEqual(run('disconnect'), {'ok': True})
                response.write_text(json.dumps({'results': [{'type': 'error'}]}))
                self.assertIn('error', run('connect', **creds))
                self.assertFalse(conf.exists())

    def test_sync_interval_and_queue(self):
        import time
        for binary in BUILDS:
            with self.subTest(binary=binary), tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                conf = base / 'conf/config.json'
                ram = base / 'ram'
                ram.mkdir(mode=0o700)
                curl = base / 'curl'
                calls = base / 'calls'
                uploads = base / 'uploads'
                response = base / 'response'
                code = base / 'code'
                token = secrets.token_hex(32)
                origin = 'https://my-worker.my-account.workers.dev'
                cloud_src = (ROOT / 'overlay/usr/share/ucode/cortex/cloud.uc').read_text()
                sync_src = (ROOT / 'overlay/usr/share/ucode/cortex/sync.uc').read_text()
                modules = base / 'cortex'
                modules.mkdir()
                (modules / 'cloud.uc').write_text(cloud_src.replace('/usr/bin/curl', str(curl))
                    .replace('/etc/easywrt-cloud', str(conf.parent))
                    .replace('/tmp/easywrt-cloud-', str(base / 'ram-cloud-'))
                    .replace('/proc/sys/kernel/random/uuid', str(base / 'id'))
                    .replace('st.uid == 0', f'st.uid == {os.getuid()}')
                    .replace('st.uid != 0', f'st.uid != {os.getuid()}'))
                (modules / 'sync.uc').write_text(sync_src.replace('/tmp/easywrt-activity', str(ram))
                    .replace('/proc/sys/kernel/random/uuid', str(base / 'id'))
                    .replace("fs.stat('/etc').uid", str(os.getuid())))
                conf.parent.mkdir(mode=0o700)
                conf.write_text(json.dumps(dict(provider='cloudflare', origin=origin,
                    token=token, interval=60)))
                conf.chmod(0o600)
                curl.write_text('''#!/usr/bin/env python3
import sys
from pathlib import Path
a = sys.argv[1:]
with open('calls', 'a') as f: f.write(a[-1] + '\\n')
if '--data-binary' in a:
    with open('uploads', 'a') as f:
        f.write(Path(a[a.index('--data-binary')+1][1:]).read_text() + '\\n')
Path(a[a.index('-o')+1]).write_bytes(Path('response').read_bytes())
print(Path('code').read_text(), end='')
''')
                curl.chmod(0o700)
                response.write_text('{"ok": true}')
                code.write_text('200')

                def run(action, counts):
                    (base / 'id').write_text(str(uuid.uuid4()))
                    (base / 'counts.json').write_text(json.dumps(counts))
                    script = ('import {sync} from "cortex.sync"; import * as fs from "fs"; '
                              f'print(sync("{action}", json(fs.readfile("counts.json", 2000000)), "testkey", "domains"));')
                    out = subprocess.check_output([binary, '-L', str(binary.parent / '*.so'),
                        '-L', str(base / '*.uc'), '-e', script], cwd=base, timeout=20)
                    self.assertNotIn(token, out.decode())
                    return json.loads(out)

                def uploaded():
                    if not uploads.exists():
                        return []
                    return [json.loads(line) for line in uploads.read_text().splitlines()]

                def pending():
                    if not (ram / 'pending.json').exists():
                        return []
                    return json.loads((ram / 'pending.json').read_text())['queue']

                now = int(time.time())
                counts = dict(since=now - 100, ts=now, domains={'example.org': 3},
                              dropped=0, total=3)
                first = run('sync', counts)
                self.assertTrue(first['ok'])
                self.assertFalse(first.get('idle'))
                self.assertEqual(len(uploaded()), 1)
                self.assertEqual(uploaded()[-1]['domains'], counts['domains'])
                self.assertTrue(run('sync', counts)['idle'])
                self.assertEqual(len(uploaded()), 1)

                # A queue from another connection or a legacy bare array is discarded.
                foreign = dict(id=str(uuid.uuid4()), since=now - 100, at=now, dropped=0,
                               domains={'stale.example': 1})
                (ram / 'pending.json').write_text(json.dumps({'key': 'otherkey', 'queue': [foreign]}))
                self.assertTrue(run('sync', counts)['idle'])
                self.assertFalse((ram / 'pending.json').exists())
                (ram / 'pending.json').write_text(json.dumps([foreign]))
                self.assertTrue(run('sync', counts)['idle'])
                self.assertFalse((ram / 'pending.json').exists())
                self.assertEqual(len(uploaded()), 1)

                counts.update(total=2003, domains={'example.org': 2003})
                early = run('sync', counts)
                self.assertTrue(early['ok'])
                self.assertFalse(early.get('idle'))
                self.assertEqual(len(uploaded()), 2)
                self.assertEqual(uploaded()[-1]['domains'], counts['domains'])
                counts.update(total=2004, domains={'example.org': 2004})
                self.assertTrue(run('sync', counts)['idle'])
                self.assertEqual(len(uploaded()), 2)

                status = json.loads((ram / 'sync.json').read_text())
                status['lastUpload'] = now - 61 * 60
                (ram / 'sync.json').write_text(json.dumps(status))
                self.assertTrue(run('sync', counts)['ok'])
                self.assertEqual(len(uploaded()), 3)

                # A lastUpload in the future must not suppress uploads.
                status = json.loads((ram / 'sync.json').read_text())
                status['lastUpload'] = now + 3600
                (ram / 'sync.json').write_text(json.dumps(status))
                counts.update(total=2005, domains={'example.org': 2005})
                self.assertTrue(run('sync', counts)['ok'])
                self.assertEqual(len(uploaded()), 4)

                counts.update(since=now, domains={'next.example': 1}, total=1)
                self.assertTrue(run('sync', counts)['ok'])
                self.assertEqual(len(uploaded()), 5)
                self.assertEqual(uploaded()[-1]['domains'], {'next.example': 1})

                # Three queued snapshots upload one per sync call.
                code.write_text('503')
                for i in range(3):
                    counts['since'] = now + 10 + i
                    self.assertTrue(run('seal', counts)['ok'])
                code.write_text('200')
                queue = pending()
                self.assertEqual(len(queue), 3)
                uploads.unlink()
                first = run('sync', counts)
                self.assertTrue(first['ok'])
                self.assertTrue(first['pending'])
                self.assertEqual(len(uploaded()), 1)
                second = run('sync', counts)
                self.assertTrue(second['ok'])
                self.assertTrue(second['pending'])
                self.assertEqual(len(uploaded()), 2)
                third = run('sync', counts)
                self.assertTrue(third['ok'])
                self.assertFalse(third['pending'])
                self.assertEqual([s['id'] for s in uploaded()], [s['id'] for s in queue])
                self.assertFalse((ram / 'pending.json').exists())

                # A permanent rejection drops the queued snapshot; the next one uploads.
                code.write_text('503')
                counts['since'] = now + 20
                self.assertTrue(run('seal', counts)['ok'])
                kept = pending()
                self.assertEqual(len(kept), 1)
                failed = run('sync', counts)
                self.assertFalse(failed['ok'])
                self.assertTrue(failed['pending'])
                self.assertEqual(pending(), kept)
                code.write_text('400')
                counts['since'] = now + 21
                self.assertTrue(run('seal', counts)['ok'])
                queued = pending()
                self.assertEqual(len(queued), 2)
                rejected = run('sync', counts)
                self.assertFalse(rejected['ok'])
                self.assertEqual(rejected['error'], 'rejected')
                self.assertTrue(rejected['pending'])
                self.assertEqual(pending(), [queued[1]])
                self.assertEqual(json.loads((ram / 'sync.json').read_text())['lastError'], 'rejected')
                code.write_text('200')
                uploads.unlink()
                next_upload = run('sync', counts)
                self.assertTrue(next_upload['ok'])
                self.assertFalse(next_upload['pending'])
                self.assertEqual([s['id'] for s in uploaded()], [queued[1]['id']])
                self.assertFalse((ram / 'pending.json').exists())
                counts['since'] = now - 100

                # Nine ~490 KB sealed windows exceed the 4 MB RAM queue cap.
                host = '.'.join(['a' * 60, 'b' * 60, 'c' * 60, 'd' * 40])
                big = {f'{host}.{i}.example.org': 1 for i in range(2000)}
                counts = dict(since=now - 1000, ts=now, domains=big, dropped=0, total=2000)
                sealed = []
                for i in range(9):
                    counts['since'] = now - 1000 + i
                    self.assertTrue(run('seal', counts)['ok'])
                    window = json.loads((ram / 'window.json').read_text())
                    sealed.append(window['id'])
                pending_list = pending()
                self.assertLess(len(pending_list), len(sealed))
                self.assertGreater(len(pending_list), 0)
                self.assertLessEqual((ram / 'pending.json').stat().st_size, 4194304)
                self.assertNotIn(sealed[0], [s['id'] for s in pending_list])
                self.assertEqual([s['id'] for s in pending_list], sealed[-len(pending_list):])

                calls_before = len(calls.read_text().splitlines())
                code.write_text('503')
                failed = run('sync', counts)
                self.assertFalse(failed['ok'])
                self.assertTrue(failed['pending'])
                self.assertEqual(len(calls.read_text().splitlines()), calls_before + 1)
                self.assertEqual([s['id'] for s in pending()],
                                 [s['id'] for s in pending_list])

                code.write_text('200')
                uploads.unlink()
                for i in range(len(pending_list)):
                    result = run('sync', counts)
                    self.assertTrue(result['ok'])
                    self.assertEqual(result['pending'], i < len(pending_list) - 1)
                    self.assertEqual([s['id'] for s in uploaded()], [s['id'] for s in pending_list[:i + 1]])
                self.assertFalse((ram / 'pending.json').exists())


@unittest.skipUnless(BUILDS, 'requires local ucode with fs.so')
class CloudUsageTest(unittest.TestCase):
    """Data usage segments: RAM database restarts, counter resets, a stored database and period changes."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = self.base = Path(self.tmp.name)
        self.token = secrets.token_hex(32)
        conf = base / 'conf'
        conf.mkdir(mode=0o700)
        (conf / 'config.json').write_text(json.dumps(dict(origin='https://w.a.workers.dev', token=self.token)))
        (conf / 'config.json').chmod(0o600)
        (base / 'nlbwmon').write_text('config nlbwmon\n')
        bin_dir = base / 'bin'
        bin_dir.mkdir()
        # fake uci: database_interval and database_directory from files
        (bin_dir / 'uci').write_text('#!/bin/sh\nk=${3##*.}\n[ -f "$EW/uci.$k" ] && cat "$EW/uci.$k"\n')
        # fake nlbw: per-MAC rows from a file
        (base / 'nlbw').write_text('#!/bin/sh\ncat "$EW/nlbw.json"\n')
        # fake curl: record PUT bodies, answer GETs from a file
        (base / 'curl').write_text('#!/bin/sh\nout=; body=; while [ $# -gt 0 ]; do case "$1" in -o) out=$2; shift;; '
                                   '--data-binary) body=${2#@}; shift;; esac; shift; done\n'
                                   '[ -n "$body" ] && cat "$body" >> "$EW/puts" && echo \'{"ok":true}\' > "$out" '
                                   '|| cat "$EW/get.json" > "$out"\nprintf 200\n')
        for f in (bin_dir / 'uci', base / 'nlbw', base / 'curl'):
            f.chmod(0o755)
        module = (ROOT / 'overlay/usr/share/ucode/cortex/cloud.uc').read_text()
        (base / 'cloud.uc').write_text(module.replace('/usr/bin/curl', str(base / 'curl'))
            .replace('/usr/sbin/nlbw', str(base / 'nlbw'))
            .replace('/etc/config/nlbwmon', str(base / 'nlbwmon'))
            .replace('/tmp/easywrt-cloud-usage.json', str(base / 'usage.json'))
            .replace('/etc/easywrt-cloud', str(conf))
            .replace('/tmp/easywrt-cloud-', str(base / 'ram-'))
            .replace('/proc/sys/kernel/random/uuid', str(base / 'id'))
            .replace('st.uid == 0', f'st.uid == {os.getuid()}')
            .replace('st.uid != 0', f'st.uid != {os.getuid()}'))
        self.env = dict(os.environ, EW=str(base), PATH=f'{bin_dir}:/usr/bin:/bin')

    def tearDown(self):
        self.tmp.cleanup()

    def counts(self, rx, tx):
        (self.base / 'nlbw.json').write_text(json.dumps(dict(columns=['mac', 'rx_bytes', 'tx_bytes'],
            data=[['aa', rx - 1, tx - 1], ['bb', 1, 1]])))

    def call(self, fn, now):
        (self.base / 'id').write_text(str(uuid.uuid4()))
        out = subprocess.check_output([BUILDS[0], '-L', str(BUILDS[0].parent / '*.so'), '-L', str(self.base / '*.uc'),
            '-e', f'import {{ {fn} }} from "cloud"; print({fn}({now}));'], cwd=self.base, env=self.env, timeout=5)
        self.assertNotIn(self.token, out.decode())
        return json.loads(out)

    def puts(self):
        f = self.base / 'puts'
        rows = [json.loads(line) for line in f.read_text().replace('}{', '}\n{').splitlines()] if f.exists() else []
        f.unlink(missing_ok=True)
        return rows

    def action(self, name, **args):
        (self.base / 'id').write_text(str(uuid.uuid4()))
        (self.base / 'args').write_text(json.dumps(args))
        expr = ('import { cloud } from "cloud"; import * as fs from "fs"; '
                f'print(cloud("{name}", json(fs.readfile("args"))));')
        out = subprocess.check_output([BUILDS[0], '-L', str(BUILDS[0].parent / '*.so'), '-L', str(self.base / '*.uc'),
            '-e', expr], cwd=self.base, env=self.env, timeout=5)
        self.assertNotIn(self.token, out.decode())
        return json.loads(out)

    def test_ram_database_restart_starts_a_new_segment_from_zero(self):
        import time as t
        now = int(t.mktime((2026, 12, 20, 12, 0, 0, 0, 0, -1)))
        self.counts(1000, 100)
        self.assertEqual(self.call('usage_sync', now), {'ok': True})
        first = self.puts()[0]
        self.assertEqual((first['period'], first['rx'], first['tx']), ('2026-12-01', 1000, 100))
        self.counts(3000, 300)
        self.call('usage_sync', now + 300)
        again = self.puts()[0]
        self.assertEqual((again['segment'], again['rx']), (first['segment'], 3000))
        # nlbwmon restarted and lost its RAM counts: a new segment, counted from zero
        self.counts(50, 5)
        self.call('usage_sync', now + 600)
        reset = self.puts()[0]
        self.assertNotEqual(reset['segment'], first['segment'])
        self.assertEqual((reset['rx'], reset['tx']), (50, 5))
        # a reboot clears /tmp: also a new segment from zero
        (self.base / 'usage.json').unlink()
        self.counts(20, 2)
        self.call('usage_sync', now + 900)
        boot = self.puts()[0]
        self.assertNotIn(boot['segment'], (first['segment'], reset['segment']))
        self.assertEqual(boot['rx'], 20)
        # the dashboard adds the other segments, read from the cloud
        (self.base / 'get.json').write_text(json.dumps(dict(period='2026-12-01', segments=2, rx=3050, tx=305)))
        self.assertEqual(self.call('usage_extra', 0), {'period': '2026-12-01', 'segments': 2, 'extra': 3355})

    def test_stored_database_starts_from_its_counts_and_a_new_period_starts_over(self):
        import time as t
        (self.base / 'conf/config.json').write_text(json.dumps(
            dict(origin='https://w.a.workers.dev', token=self.token, interval=15)))
        (self.base / 'conf/config.json').chmod(0o600)
        (self.base / 'uci.database_directory').write_text('/etc/easywrt/nlbwmon\n')
        (self.base / 'uci.database_interval').write_text('15\n')
        now = int(t.mktime((2026, 12, 20, 12, 0, 0, 0, 0, -1)))
        self.counts(5000, 500)
        self.call('usage_sync', now)
        first = self.puts()[0]
        self.assertEqual((first['period'], first['rx'], first['tx']), ('2026-12-15', 0, 0))
        self.counts(5600, 560)
        # the upload interval is respected: no second upload before it is due
        self.assertEqual(self.call('usage_sync', now + 300), {'idle': True})
        self.assertEqual(self.puts(), [])
        self.call('usage_sync', now + 900)
        self.assertEqual(self.puts()[0]['rx'], 600)
        # earlier boots are already in the stored database: nothing extra
        (self.base / 'get.json').write_text(json.dumps(dict(period='2026-12-15', segments=1, rx=4000, tx=400)))
        self.assertEqual(self.call('usage_extra', 0)['extra'], 0)
        # a database on a USB drive mounted under /tmp is stored, not RAM
        (self.base / 'usage.json').unlink()
        (self.base / 'uci.database_directory').write_text('/tmp/easywrt-log-drive/volume/nlbwmon\n')
        self.counts(7000, 700)
        self.call('usage_sync', now + 600)
        self.assertEqual(self.puts()[0]['rx'], 0)
        later = int(t.mktime((2027, 1, 15, 0, 10, 0, 0, 0, -1)))
        self.call('usage_sync', later)
        nxt = self.puts()[0]
        self.assertEqual(nxt['period'], '2027-01-15')
        self.assertNotEqual(nxt['segment'], first['segment'])

    def test_no_upload_without_cloud_config_or_nlbwmon(self):
        self.counts(10, 10)
        (self.base / 'nlbwmon').unlink()
        self.assertEqual(self.call('usage_sync', 1798000000), {'idle': True})
        (self.base / 'nlbwmon').write_text('config nlbwmon\n')
        (self.base / 'conf/config.json').unlink()
        self.assertEqual(self.call('usage_sync', 1798000000), {'idle': True})
        self.assertEqual(self.puts(), [])

    def test_cloudflare_usage_request_shape_and_reply_parsing(self):
        import time as t
        now = int(t.time())
        seg = str(uuid.uuid4())
        (self.base / 'get.json').write_text(json.dumps(dict(period='2026-12-01', segments=2, rx=150, tx=15)))
        self.assertEqual(self.action('usage_get', period='2026-12-01', exclude=seg),
                         {'period': '2026-12-01', 'segments': 2, 'rx': 150, 'tx': 15})
        usage = dict(period='2026-12-01', segment=seg, at=now, rx=100, tx=10)
        self.assertEqual(self.action('usage_put', usage=usage), {'ok': True})
        self.assertEqual(self.puts()[0], usage)
        (self.base / 'get.json').write_text(json.dumps(dict(period='2026-12-01', segments=-1, rx=1, tx=1)))
        self.assertEqual(self.action('usage_get', period='2026-12-01', exclude=seg), {'error': 'invalid_response'})

    def test_turso_usage_put_and_get_request_shape_and_reply_parsing(self):
        import time as t
        base = self.base
        conf = base / 'conf/config.json'
        conf.write_text(json.dumps(dict(provider='turso', url='https://my-db.turso.io',
                                        token='aaa.bbb.ccc', interval=5)))
        conf.chmod(0o600)
        (base / 'curl').write_text('''#!/usr/bin/env python3
import sys
from pathlib import Path
a = sys.argv[1:]
if '--data-binary' in a:
    Path('last_body').write_bytes(Path(a[a.index('--data-binary')+1][1:]).read_bytes())
Path(a[a.index('-o')+1]).write_bytes(Path('response').read_bytes())
print('200', end='')
''')
        (base / 'curl').chmod(0o755)
        reply = base / 'response'
        now = int(t.time())
        seg = str(uuid.uuid4())

        reply.write_text(json.dumps({'results': [
            {'type': 'ok', 'response': {'type': 'execute', 'result': {'cols': [], 'rows': []}}},
            {'type': 'ok', 'response': {'type': 'execute', 'result': {'cols': [], 'rows': []}}},
            {'type': 'ok', 'response': {'type': 'execute', 'result': {'cols': [], 'rows': []}}},
            {'type': 'ok', 'response': {'type': 'close'}},
        ]}))
        usage = dict(period='2026-12-01', segment=seg, at=now, rx=100, tx=10)
        self.assertEqual(self.action('usage_put', usage=usage), {'ok': True})
        reqs = json.loads((base / 'last_body').read_text())['requests']
        self.assertEqual(len(reqs), 4)
        self.assertTrue(reqs[0]['stmt']['sql'].startswith('CREATE TABLE IF NOT EXISTS usage'))
        self.assertIn('ON CONFLICT(period, segment) DO UPDATE', reqs[1]['stmt']['sql'])
        self.assertIn('WHERE excluded.at > usage.at', reqs[1]['stmt']['sql'])
        args = reqs[1]['stmt']['args']
        self.assertEqual([a['type'] for a in args], ['text', 'text', 'integer', 'integer', 'integer'])
        self.assertEqual([a['value'] for a in args],
                         ['2026-12-01', seg, str(now), '100', '10'])
        self.assertIn('DELETE FROM usage WHERE at < ?', reqs[2]['stmt']['sql'])
        cutoff = int(reqs[2]['stmt']['args'][0]['value'])
        self.assertTrue(now - 400 * 86400 - 2 <= cutoff <= now - 400 * 86400 + 2)
        self.assertEqual(reqs[3], {'type': 'close'})
        bad = dict(usage, period='2026-12')
        # invalid input never reaches the network
        (base / 'last_body').unlink()
        self.assertEqual(self.action('usage_put', usage=bad), {'error': 'invalid_usage'})
        self.assertFalse((base / 'last_body').exists())

        reply.write_text(json.dumps({'results': [
            {'type': 'ok', 'response': {'type': 'execute', 'result': {
                'cols': [], 'rows': [[{'type': 'integer', 'value': '2'},
                                      {'type': 'integer', 'value': '150'},
                                      {'type': 'integer', 'value': '15'}]]}}},
            {'type': 'ok', 'response': {'type': 'close'}},
        ]}))
        self.assertEqual(self.action('usage_get', period='2026-12-01', exclude=seg),
                         {'period': '2026-12-01', 'segments': 2, 'rx': 150, 'tx': 15})
        reqs = json.loads((base / 'last_body').read_text())['requests']
        self.assertEqual(len(reqs), 2)
        self.assertIn('SELECT count(*), coalesce(sum(rx),0), coalesce(sum(tx),0) FROM usage WHERE period = ? AND segment != ?',
                      reqs[0]['stmt']['sql'])
        self.assertEqual([a['value'] for a in reqs[0]['stmt']['args']], ['2026-12-01', seg])
        self.assertEqual(reqs[1], {'type': 'close'})
