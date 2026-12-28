import base64
import json
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
USR = ROOT / 'overlay/usr'
BINS = [p for p in (ROOT / '.work').glob('ctest*/ucode') if p.is_file()]
if binary := shutil.which('ucode'):
    BINS.append(Path(binary))


class ActivityTest(unittest.TestCase):
    def test_acl_and_catalog(self):
        acl = json.loads((USR / 'share/rpcd/acl.d/easywrt-activity.json').read_text())['easywrt-activity']
        self.assertEqual(acl['read'], {'ubus': {'easywrt.activity': ['snapshot']}})
        self.assertEqual(acl['write'], {'ubus': {'easywrt.activity': ['configure', 'uploaded']}})
        subprocess.run(['python3', 'packaging/activity_catalog.py', '--check'], cwd=ROOT, check=True)

    @unittest.skipUnless(BINS, 'ucode required')
    def test_uploaded_ranks_cloud_history_through_a_deferred_call(self):
        src = (USR/'share/rpcd/ucode/easywrt-activity.uc').read_text()
        src = src.replace('/usr/share/easywrt/activity.json', str(USR/'share/easywrt/activity.json'))
        src = src.split("return { 'easywrt.activity':")[0] + (
            "let r = uploaded({ reply: (v) => print('REPLY ', v, '\\n') });\n"
            "if (r != 'deferred') print('DIRECT ', r, '\\n');\n")
        for exe in BINS:
            with self.subTest(exe=exe), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                marker = root/'marker'
                script = root/'run.uc'
                script.write_text(src.replace('/etc/easywrt-activity/enabled', str(marker)))
                def run(reply, enabled=True):
                    if enabled:
                        marker.write_text('adguard')
                    elif marker.exists():
                        marker.unlink()
                    # a stand-in for the ubus module: easywrt.cloud history answers rc and data
                    (root/'ubus.uc').write_text(
                        "return { connect: () => ({ defer: (o, m, a, cb) => { "
                        "if (o != 'easywrt.cloud' || m != 'history' || a.days != 1) return null; "
                        "let x = " + reply + "; cb(x[0], x[1]); return 'deferred'; } }) };\n")
                    out = subprocess.check_output([exe, '-L', str(exe.parent/'*.so'), '-L', str(root/'*.uc'), script],
                                                  timeout=5, text=True).strip()
                    kind, _, body = out.partition(' ')
                    return kind, json.loads(body)
                kind, up = run("[ 0, { days: 1, windows: 2, total: 50, dropped: 0, domains: "
                               "[ { name: 'm.youtube.com', queries: 30 }, { name: 'www.google.com', queries: 15 } ] } ]")
                self.assertEqual(kind, 'REPLY')
                self.assertTrue(up['available'])
                self.assertTrue(up['uploaded'])
                self.assertEqual(up['total'], 50)
                self.assertEqual(up['apps'][0]['name'], 'YouTube')
                self.assertEqual(run("[ 0, { error: 'not_configured' } ]"), ('REPLY', {'available': False}))
                self.assertEqual(run("[ 4, null ]"), ('REPLY', {'available': False}))
                # collection off: no cloud call at all
                self.assertEqual(run("[ 0, { days: 1, windows: 1, total: 9, domains: [ { name: 'x.com', queries: 9 } ] } ]", enabled=False),
                                 ('DIRECT', {'available': False}))

    def test_local_activity(self):
        for exe in BINS:
            with self.subTest(exe=exe), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                log, marker, cache = root/'log', root/'marker', root/'cache'
                helper = (USR/'share/easywrt/device-apps.uc').read_text()
                (root/'device-apps.uc').write_text(helper.replace('/tmp/easywrt-activity', str(cache))
                    .replace('/etc/easywrt-activity/enabled', str(marker))
                    .replace('/sbin/ip neigh show', 'echo 192.168.1.2 dev lan lladdr aa:bb:cc:dd:ee:ff REACHABLE'))
                def run(src, rpc=False, root=root):
                    src = (src.replace('/tmp/lib/adguardhome/data/querylog.json', str(log))
                           .replace('/etc/easywrt-activity/enabled', str(marker))
                           .replace('/usr/share/rpcd/ucode/easywrt-protection.uc', str(root/'protection.uc'))
                           .replace('/usr/share/easywrt/device-apps.uc', str(root/'device-apps.uc'))
                           .replace('/tmp/easywrt-activity', str(cache))
                           .replace('/usr/share/easywrt/activity.json', str(USR/'share/easywrt/activity.json')))
                    if rpc:
                        src = src.split("return { 'easywrt.activity':")[0] + 'print(snapshot());'
                    else:
                        src = src.replace('for (let i = 0; i < 10 && !stopping; i++) sleep(1000);', 'break;')
                    script = root/'run.uc'
                    script.write_text(src)
                    res = subprocess.check_output([exe, '-L', str(exe.parent/'*.so'), script], timeout=5)
                    return json.loads(res) if rpc else None
                def snap():
                    result = run((USR/'share/rpcd/ucode/easywrt-activity.uc').read_text(), True)
                    if not isinstance(result, dict):
                        self.fail('Missing activity snapshot')
                    return result
                def update(): run((USR/'libexec/easywrt-adguard.uc').read_text())
                def record(host, qt='A', blocked=False):
                    return json.dumps(dict(QH=host, QT=qt, IP='private address', Answer='sensitive', Result=dict(IsFiltered=blocked))) + '\n'
                self.assertFalse(snap()['enabled'])
                marker.write_text('garbage')
                self.assertFalse(snap()['enabled'])
                marker.write_text('')
                self.assertFalse(snap()['enabled'])
                marker.write_text('adguard')
                log.write_text('not json\n' + record('cdn.googlevideo.com') + record('music.youtube.com') +
                               record('m.youtube.com', 'AAAA') + record('WWW.YouTube.com.', 'HTTPS') +
                               record('notyoutube.com') + record('a.test.co.in') + record('b.test.co.in') +
                               record('city.kawasaki.jp') + record('ad.doubleclick.net') +
                               record('test.com', blocked=True) + record('host.local') + record('example.com', 'TXT') +
                               record('abc.github.io') + record('abc.def.ck') + record('1.2.3.4') +
                               record('google.com').replace('private address', '127.0.0.1') +
                               record('microsoft.com', 'AAAA').replace('private address', '::1'))
                update(); update()
                state = cache/'state.json'
                self.assertNotIn('sensitive', state.read_text())
                self.assertNotIn('private address', state.read_text())
                self.assertEqual(state.stat().st_mode & 0o777, 0o600)
                doc = snap()
                self.assertTrue(doc['available'], doc)
                self.assertEqual(doc['total'], 11)
                self.assertEqual(doc['guard']['blocked'], 1)
                self.assertEqual(doc['guard']['queries'], 17)
                self.assertNotIn('google.com', state.read_text())
                self.assertNotIn('microsoft.com', state.read_text())
                apps = {r['name']: r['queries'] for r in doc['apps']}
                self.assertEqual(apps['YouTube'], 3)
                self.assertEqual(apps['YouTube Music'], 1)
                sites = {r['name']: r['queries'] for r in doc['sites']}
                self.assertEqual(sites['youtube.com'], 3)
                self.assertEqual(sites['test.co.in'], 2)
                self.assertNotIn('doubleclick.net', sites)
                for domain in ('city.kawasaki.jp', 'notyoutube.com', 'abc.github.io', 'abc.def.ck'):
                    self.assertIn(domain, sites)
                with log.open('a') as f: f.write(record('flipkart.com').rstrip())
                update(); self.assertEqual(snap()['total'], 11)
                with log.open('a') as f: f.write('\n')
                update(); self.assertEqual(snap()['total'], 12)
                log.rename(root/'old'); log.write_text(record('phonepe.com'))
                update(); self.assertEqual(snap()['total'], 13)
                state.unlink(); (cache/'skip').touch(); update(); self.assertEqual(snap()['total'], 0)
                # A compressed DNS response for 8.8.8.8, TTL 300 seconds.
                answer = base64.b64encode(bytes.fromhex('000181800001000100000000 01780000010001 c00c000100010000012c000408080808')).decode()
                with log.open('a') as f:
                    for client, host in [('192.168.1.2', 'googlevideo.com'), ('192.168.1.3', 'youtube.com'), ('192.168.1.3', 'facebook.com')]:
                        f.write(json.dumps({'QH': host, 'QT': 'A', 'IP': client, 'Answer': answer,
                                            'T': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}) + '\n')
                update()
                hints = json.loads((cache/'services.json').read_text())
                self.assertEqual(hints['192.168.1.2|8.8.8.8']['app'], 'YouTube')
                self.assertIsNone(hints['192.168.1.3|8.8.8.8']['app'])
                self.assertNotIn('8.8.8.8', state.read_text())

                # The buffered API is newer than the file. Repeated reads must not count queries.
                row = {'time': time.strftime('%Y-%m-%dT%H:%M:%S.123+05:30', time.gmtime(time.time() + 19800)), 'client': '192.168.1.5',
                       'status': 'NOERROR', 'reason': 'NotFilteredNotFound', 'question': {'name': 'docs.google.com', 'type': 'AAAA'},
                       'answer': [{'type': 'AAAA', 'value': '2001:db8::1', 'ttl': 60}]}
                rows = [row, dict(row, reason='FilteredBlackList', client='192.168.1.6'),
                        dict(row, client='192.168.1.7', time='2000-01-01T00:00:00Z')]
                (root/'protection.uc').write_text('if (this?.activityCollector) return () => ' + json.dumps(rows) + ';')
                before = snap()['total']
                update()
                update()
                hints = json.loads((cache/'services.json').read_text())
                self.assertEqual(list(hints), ['192.168.1.5|2001:db8::1'])
                self.assertEqual(next(iter(hints.values()))['app'], 'Google Docs')
                self.assertEqual(snap()['total'], before)
                self.assertNotIn('docs.google.com', state.read_text())
                mac = 'AA:BB:CC:DD:EE:FF'
                self.assertEqual(snap()['deviceApps'], {mac: ['YouTube']})
                self.assertNotIn(mac, state.read_text())
                self.assertEqual((cache/'requests.json').stat().st_mode & 0o777, 0o600)
                hour = 500000
                clock = root/'clock'
                clock.write_text(str((hour + 1) * 3600 - 1))
                module = root/'device-apps.uc'
                module.write_text(module.read_text().replace('time()', f"int(fs.readfile('{clock}'))"))
                # 40% of both beats either 60% signal alone. Old hours and other devices don't count.
                (cache/'requests.json').write_text(json.dumps({str(hour): {mac+'|YouTube': 6, mac+'|GitHub': 4}}))
                (cache/'bytes.json').write_text(json.dumps({
                    str(hour): {mac+'|Google': 55000, mac+'|Apple': 5000, '11:22:33:44:55:66|Apple': 900000},
                    str(hour-23): {mac+'|GitHub': 40000}, str(hour-24): {mac+'|Netflix': 999999}}))
                self.assertEqual(snap()['deviceApps'][mac], ['GitHub', 'YouTube', 'Google'])
                # A failed publish retries; replacing the directory discards pending bytes.
                script = root/'retry.uc'
                script.write_text('''import * as fs from 'fs';
let w = loadfile('device-apps.uc')().writer('bytes');
let now = int(fs.readfile('clock'));
w.add('192.168.1.2', 'Apple', now, 7);
fs.writefile('clock', '' + (now + 1));
w.add('192.168.1.2', 'Apple', now + 1, 1);
fs.mkdir('cache/bytes.json.new'); w.flush(); fs.rmdir('cache/bytes.json.new'); w.flush();
print(fs.readfile('cache/bytes.json'));
w.add('192.168.1.2', 'Apple', now + 1, 9);
fs.rename('cache', 'previous'); fs.mkdir('cache'); w.flush();
''')
                retried = subprocess.check_output([exe, '-L', str(exe.parent/'*.so'), script], cwd=root)
                counts = json.loads(retried)
                self.assertEqual(counts[str(hour)][mac+'|Apple'], 5007)
                self.assertEqual(counts[str(hour+1)][mac+'|Apple'], 1)
                self.assertFalse((cache/'bytes.json').exists())
                marker.unlink(); self.assertFalse(snap()['available'])

    @unittest.skipUnless(BINS, 'ucode required')
    def test_adguard_opt_in_privacy_and_storage_guard(self):
        for exe in BINS:
            with self.subTest(exe=exe), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                log, marker, cache = root / 'querylog.json', root / 'enabled', root / 'cache'
                storage, preference, cloud = root / 'storage.uc', root / 'storage.json', root / 'cloud.json'
                calls = root / 'calls'
                record = json.dumps(dict(QH='example.com', QT='A', IP='192.168.1.2', Answer='secret',
                                         Result=dict(IsFiltered=False), T='2026-01-01T00:00:00Z')) + '\n'
                log.write_text(record)

                def run(extra=()):
                    src = (USR / 'libexec/easywrt-adguard.uc').read_text()
                    for old, new in (
                        ('/tmp/lib/adguardhome/data/querylog.json', str(log)),
                        ('/etc/easywrt-activity/enabled', str(marker)),
                        ('/etc/easywrt-activity/storage.json', str(preference)),
                        ('/etc/easywrt-cloud/config.json', str(cloud)),
                        ('/usr/libexec/easywrt-storage.uc', str(storage)),
                        ('/tmp/easywrt-activity', str(cache)),
                        ('for (let i = 0; i < 10 && !stopping; i++) sleep(1000);', 'break;'),
                    ):
                        src = src.replace(old, new)
                    for old, new in extra:
                        src = src.replace(old, new)
                    script = root / 'run.uc'
                    script.write_text(src)
                    subprocess.run([exe, '-L', str(exe.parent / '*.so'), script], check=True, timeout=5)

                run()
                self.assertFalse(cache.exists())
                marker.write_text('dnsmasq')
                run()
                self.assertFalse(cache.exists())
                marker.write_text('garbage')
                run()
                self.assertFalse(cache.exists())
                marker.write_text('adguard')
                run()
                state = json.loads((cache / 'state.json').read_text())
                self.assertEqual(state['domains'], {'example.com': 1})
                self.assertNotIn('secret', (cache / 'state.json').read_text())
                self.assertNotIn('192.168.1.2', (cache / 'state.json').read_text())
                self.assertEqual(log.read_text(), record)

                preference.write_text('{}')
                run()
                self.assertTrue((cache / 'state.json').exists())
                self.assertFalse(calls.exists())

                storage.write_text(f'#!/bin/sh\necho "$1" >> "{calls}"\n')
                storage.chmod(0o755)
                run((('let nextSave = time() + 60;', 'let nextSave = 0;'),))
                self.assertIn('restore', calls.read_text().splitlines())
                self.assertIn('checkpoint', calls.read_text().splitlines())

                state['since'] = int(time.time()) - 90000
                (cache / 'state.json').write_text(json.dumps(state))
                cloud.write_text('{}')
                calls.write_text('')
                run((('let nextSave = time() + 60;', 'let nextSave = 0;'),))
                self.assertIn('seal', calls.read_text().splitlines())
                self.assertEqual(log.read_text(), record)
