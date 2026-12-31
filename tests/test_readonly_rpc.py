"""Fixed read-only RPCs: no arguments, bounded output, no leaked secrets."""
import json
import re
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
BUILDS = sorted(list(ROOT.glob('.work/ctest*/ucode')) + list(ROOT.parent.glob('ctest*/ucode')))
RPCD = ROOT / 'overlay/usr/share/rpcd/ucode'
SHARE = ROOT / 'overlay/usr/share/ucode'


class LogRedactionSourceTest(unittest.TestCase):
    def test_log_event_keywords_are_guarded_by_hints(self):
        source = (RPCD / 'easywrt-logs.uc').read_text()
        hints_match = re.search(r"const KEYWORD_HINTS = \[([^\]]+)\]", source)
        self.assertIsNotNone(hints_match)
        hints = re.findall(r"'([^']+)'", hints_match.group(1))
        names = []
        for match in re.finditer(r"\(\^\|\[\^A-Za-z0-9_\]\)\(([^)]+)\)\[", source):
            names.extend(match.group(1).split('|'))
        self.assertTrue(names)
        for name in names:
            with self.subTest(name=name):
                self.assertTrue(any(hint in name.lower() for hint in hints), name)


@unittest.skipUnless(BUILDS, 'requires local ucode builds')
class ReadonlyRpcTest(unittest.TestCase):
    def run_logs(self, binary, base, lines, count=None):
        mock = base / 'logread'
        if count is None:
            mock.write_text('#!/bin/sh\necho "args:$*" > args\ncat log\n')
            (base / 'log').write_text('\n'.join(lines) + '\n')
        else:
            mock.write_text('#!/bin/sh\n' + count)
        mock.chmod(0o700)
        src = (RPCD / 'easywrt-logs.uc').read_text().replace('/sbin/logread', str(mock))
        src = src.replace("return { 'easywrt.logs': {", "let api = { 'easywrt.logs': {", 1)
        src += (
            "\nlet l = api['easywrt.logs'];\n"
            "let raw = l.read.call();\n"
            "let ev = l.events.call();\n"
            "print(sprintf('%J', { raw_ok: raw.ok, raw_text: raw.text, raw_has_token: index(raw.text, 'hunter2') >= 0,"
            " ev_ok: ev.ok, ev: ev.text }));\n")
        script = base / 'logs-test.uc'
        script.write_text(src)
        out = subprocess.run([binary, '-L', str(binary.parent / '*.so'), script],
                             capture_output=True, text=True, check=True, timeout=10, cwd=base)
        return json.loads(out.stdout)

    def test_log_rpc_is_fixed_and_redacts_secrets(self):
        for binary in BUILDS:
            with self.subTest(binary=binary), tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                lines = [
                    'Mon Jan 1 daemon.info app[1]: token=abc123secret password: hunter2',
                    'Mon Jan 1 daemon.info app[2]: url https://user:pw@example.com/hook/SUPERSECRET?token=xyz',
                    'Mon Jan 1 daemon.info app[3]: Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abcdefghijklmnop',
                    'Mon Jan 1 daemon.info app[4]: client aa:bb:cc:dd:ee:ff connected',
                    'Mon Jan 1 daemon.info app[5]: blob ' + 'A' * 64,
                    'Mon Jan 1 daemon.info app[6]: {"password":"S3CRET1","token": "S3CRET2"}',
                    "Mon Jan 1 daemon.info app[7]: 'psk': 'S3CRET3'",
                    'Mon Jan 1 daemon.info app[8]: password S3CRET4',
                    'Mon Jan 1 daemon.info app[9]: WPA: pairwise key handshake completed (RSN)',
                    'Mon Jan 1 daemon.info app[10]: monkey: banana',
                    'Mon Jan 1 daemon.info dnsmasq[11]: DHCPACK(eth0) 192.168.1.20 aa:bb:cc:dd:ee:ff host',
                    'Mon Jan 1 daemon.info hostapd[12]: wlan0: STA aa:bb:cc:dd:ee:ff IEEE 802.11: associated',
                    'Mon Jan 1 daemon.info app[13]: access_token=ACCESSSECRET client_secret: CLIENTSECRET',
                    'Mon Jan 1 daemon.info app[14]: wpa_passphrase=WPASECRET passphrase="PASSPHRASE \\"HIDDEN\\" SECRET"',
                    'Mon Jan 1 daemon.info app[15]: password="ESCAPED \\"TAIL\\" HIDDEN"',
                    'Mon Jan 1 daemon.info app[16]: Bearer ' + 'A' * 36 + '.SHORTTAIL',
                    'Mon Jan 1 daemon.info app[17]: Basic dXNlcjpwYXNzL3dvcmQ=',
                    'Mon Jan 1 daemon.info app[18]: Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c',
                    'Mon Jan 1 daemon.info app[19]: Bearer "abc\\"QUOTEDBEARER"',
                    'Mon Jan 1 daemon.info app[20]: password="Bearer abc\\"PASSWORDHIDDEN"',
                    'Mon Jan 1 daemon.info app[21]: blob QUJDREVGR0hJSktMTU5PUFFSU1RVVldY/MTIzNDU2Nzg5MA==',
                    'Mon Jan 1 daemon.info app[22]: path /usr/share/ucode/cortex/easywrt_analytics_store.uc',
                    'Mon Jan 1 daemon.info app[23]: blob /QUJDREVGR0hJSktMTU5PUFFSU1RVVldYMTIzNDU2Nzg5MA==',
                    'Mon Jan 1 daemon.info app[24]: blob QUJDREVGR0hJSktMTU5PUFFSU1RVVldYMTIzNDU2Nzg5MA==/',
                    'Mon Jan 1 daemon.info app[25]: blob QUJDREVGR0hJSktM//TU5PUFFSU1RVVldYMTIzNDU2Nzg5MA==',
                ]
                got = self.run_logs(binary, base, lines)
                self.assertEqual((base / 'args').read_text().strip(), 'args:-l 5000')
                self.assertTrue(got['raw_ok'])
                self.assertTrue(got['raw_has_token'], 'administrators keep the full log')
                self.assertTrue(got['ev_ok'])
                ev = got['ev']
                for secret in ('abc123secret', 'hunter2', 'user:pw', 'SUPERSECRET', 'token=xyz',
                               'eyJhbGciOiJIUzI1NiJ9', 'A' * 64, 'S3CRET1', 'S3CRET2', 'S3CRET3', 'S3CRET4',
                               'ACCESSSECRET', 'CLIENTSECRET', 'WPASECRET', 'PASSPHRASE', 'HIDDEN',
                               'ESCAPED', 'TAIL', 'SHORTTAIL', 'dXNlcjpwYXNzL3dvcmQ=',
                               'eyJhbGciOiJIUzI1NiJ9', 'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c',
                               'QUOTEDBEARER', 'PASSWORDHIDDEN', 'QUJDREVGR0hJSktMTU5PUFFSU1RVVldY',
                               'QUJDREVGR0hJSktMTU5PUFFSU1RVVldYMTIzNDU2Nzg5MA', 'QUJDREVGR0hJSktM//TU5'):
                    self.assertNotIn(secret, ev)
                self.assertIn('aa:bb:cc:dd:ee:ff', ev)
                self.assertIn('example.com', ev)
                self.assertIn('[redacted]', ev)
                self.assertIn('WPA: pairwise key handshake completed (RSN)', ev)
                self.assertIn('monkey: banana', ev)
                self.assertIn('DHCPACK(eth0) 192.168.1.20 aa:bb:cc:dd:ee:ff host', ev)
                self.assertIn('wlan0: STA aa:bb:cc:dd:ee:ff IEEE 802.11: associated', ev)
                self.assertIn('/usr/share/ucode/cortex/easywrt_analytics_store.uc', ev)
                self.assertIn('example.com/…', ev)

    def test_log_rpc_caps_output(self):
        for binary in BUILDS:
            with self.subTest(binary=binary), tempfile.TemporaryDirectory() as tmp:
                got = self.run_logs(
                    binary, Path(tmp), None,
                    'yes "Mon Jan 1 daemon.info app[1]: line with token=abcdefghijklmnopqrstuvwxyz0123456789" | head -c 500000\n')
                self.assertTrue(got['ev_ok'])
                self.assertLessEqual(len(got['ev']), 262144)
                self.assertNotIn('abcdefghijklmnopqrstuvwxyz0123456789', got['ev'])

    def test_log_rpc_keeps_newest_lines_within_cap(self):
        for binary in BUILDS:
            with self.subTest(binary=binary), tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                lines = [f'Mon Jan 1 daemon.info app[{i}]: line {i} ' + 'x' * 100 for i in range(3000)]
                lines.append('Mon Jan 1 daemon.info app[9999]: NEWEST-LINE-SURVIVES')
                got = self.run_logs(binary, base, lines)
                self.assertTrue(got['ev_ok'])
                self.assertIn('NEWEST-LINE-SURVIVES', got['ev'])
                self.assertLessEqual(len(got['ev'].encode()), 262144)
                self.assertIn('NEWEST-LINE-SURVIVES', got['raw_text'])
                self.assertLessEqual(len(got['raw_text'].encode()), 262144)
                self.assertTrue(got['raw_text'].startswith('Mon Jan 1 daemon.info app['))
                self.assertNotIn('line 0 ', got['raw_text'])
                self.assertTrue(got['raw_text'].endswith('\n'))

    def test_log_rpc_caps_redacted_output_after_expansion(self):
        for binary in BUILDS:
            with self.subTest(binary=binary), tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                lines = [
                    f'Mon Jan 1 daemon.info app[{i}]: ' + 'password=x ' * 8 + 'x' * 40
                    for i in range(4000)
                ]
                lines.append('Mon Jan 1 daemon.info app[9999]: NEWEST-AFTER-REDACT')
                got = self.run_logs(binary, base, lines)
                self.assertTrue(got['ev_ok'])
                self.assertLessEqual(len(got['ev'].encode()), 262144)
                self.assertIn('NEWEST-AFTER-REDACT', got['ev'])
                self.assertNotIn('password=x', got['ev'])
                self.assertIn('password=[redacted]', got['ev'])

    def test_log_events_keeps_only_newest_1000_lines(self):
        for binary in BUILDS:
            with self.subTest(binary=binary), tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                lines = [f'Mon Jan 1 daemon.info app[{i}]: MARK-{i:04d}' for i in range(1201)]
                got = self.run_logs(binary, base, lines)
                self.assertTrue(got['ev_ok'])
                self.assertIn('MARK-0000', got['raw_text'])
                self.assertNotIn('MARK-0200', got['ev'])
                self.assertIn('MARK-0201', got['ev'])
                self.assertIn('MARK-1200', got['ev'])

    def test_log_events_drops_admin_audit_lines_by_tag_before_cap(self):
        for binary in BUILDS:
            with self.subTest(binary=binary), tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                lines = [f'Mon Jan 1 daemon.info app[{i}]: MARK-{i:04d}' for i in range(950)]
                lines += [
                    'Mon Jan 1 daemon.info easywrt-admins[7]: account_created actor=root target=bob',
                    'Mon Jan 1 daemon.notice easywrt-admins: account_deleted actor=root target=bob',
                    'Thu Jan  1 00:00:00 1970 user.notice easywrt-admins[9]: account_updated actor=root',
                ]
                lines += [f'Mon Jan 1 daemon.info easywrt-admins[7]: audit-{i:03d}' for i in range(97)]
                lines.append('Mon Jan 1 daemon.info app[9999]: logger -t easywrt-admins message')
                got = self.run_logs(binary, base, lines)
                self.assertTrue(got['ev_ok'])
                ev = got['ev']
                self.assertIn('MARK-0000', ev)
                self.assertIn('MARK-0949', ev)
                self.assertIn('logger -t easywrt-admins message', ev)
                self.assertNotIn('account_created', ev)
                self.assertNotIn('account_deleted', ev)
                self.assertNotIn('account_updated', ev)
                self.assertNotIn('audit-000', ev)
                self.assertIn('account_created actor=root target=bob', got['raw_text'])
                self.assertIn('audit-096', got['raw_text'])

    def test_log_rpc_reports_failed_logread(self):
        for binary in BUILDS:
            with self.subTest(binary=binary), tempfile.TemporaryDirectory() as tmp:
                got = self.run_logs(binary, Path(tmp), None, 'exit 1\n')
                self.assertFalse(got['raw_ok'])
                self.assertEqual(got['raw_text'], '')
                self.assertFalse(got['ev_ok'])
                self.assertEqual(got['ev'], '')

    def test_wireless_filter_allows_only_non_secret_fields(self):
        raw = {
            'radio0': {
                'up': True, 'disabled': False, 'ifname': 'phy0',
                'config': {
                    'band': '2g', 'channel': 6, 'hwmode': '11g', 'htmode': 'HT20', 'country': 'DE',
                    'key': 'WIFIKEY-SECRET', 'key1': 'WIFIKEY1-SECRET', 'key2': 'WIFIKEY2-SECRET',
                    'key3': 'WIFIKEY3-SECRET', 'key4': 'WIFIKEY4-SECRET', 'sae_password': 'SAE-SECRET',
                    'auth_secret': 'AUTH-SECRET', 'wpa_psk_file': '/etc/wpa-psk-secret', 'private_key': 'PRIVKEY-SECRET',
                    'private_key_password': 'PRIVPASS-SECRET', 'passphrase': 'PASSPHRASE-SECRET',
                },
                'iwinfo': {
                    'channel': 6, 'frequency': 2437, 'txpower': 20, 'htmodes': [ 'HT20', 'HT40' ],
                    'key': 'IWINFO-KEY-SECRET', 'sae_password': 'IWINFO-SAE-SECRET', 'private_key_password': 'IWINFO-PRIVPASS-SECRET',
                },
                'interfaces': [ {
                    'section': 'default_radio0', 'ifname': 'phy0-ap0',
                    'config': {
                        'mode': 'ap', 'ssid': 'Home', 'network': [ 'lan' ], 'disabled': 0,
                        'encryption': 'sae-mixed', 'hidden': 0, 'isolate': 1,
                        'key': 'IFACE-KEY-SECRET', 'key1': 'IFACE-KEY1-SECRET', 'key2': 'IFACE-KEY2-SECRET',
                        'key3': 'IFACE-KEY3-SECRET', 'key4': 'IFACE-KEY4-SECRET', 'sae_password': 'IFACE-SAE-SECRET',
                        'auth_secret': 'IFACE-AUTH-SECRET', 'wpa_psk_file': '/etc/iface-psk-secret',
                        'private_key': 'IFACE-PRIVKEY-SECRET', 'private_key_password': 'IFACE-PRIVPASS-SECRET',
                        'passphrase': 'IFACE-PASSPHRASE-SECRET',
                    },
                    'iwinfo': {
                        'ssid': 'Home', 'mode': 'Master', 'channel': 6, 'signal': -50,
                        'key': 'IFACE-IW-KEY-SECRET', 'sae_password': 'IFACE-IW-SAE-SECRET',
                        'private_key_password': 'IFACE-IW-PRIVPASS-SECRET',
                    },
                } ],
            },
            'radio1': {
                'up': True, 'disabled': False, 'ifname': 'phy1',
                'config': { 'band': '5g', 'channel': 36, 'key': 'RADIO1-KEY-SECRET' },
                'interfaces': [ {
                    'section': 'default_radio1', 'ifname': 'phy1-ap0',
                    'config': { 'mode': 'ap', 'ssid': 'NoIwinfo', 'key': 'NOIWINFO-KEY-SECRET' },
                } ],
            },
        }
        for binary in BUILDS:
            with self.subTest(binary=binary), tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                fixture = base / 'fixture.json'
                fixture.write_text(json.dumps(raw))
                script = base / 'wireless-test.uc'
                script.write_text(
                    "import { readfile } from 'fs';\n"
                    "import { filter } from 'cortex.wireless_status';\n"
                    f"let raw = json(readfile('{fixture}'));\n"
                    "print(sprintf('%J', filter(raw)));\n")
                out = subprocess.run(
                    [binary, '-L', str(binary.parent / '*.so'), '-L', str(SHARE / '*.uc'), script],
                    capture_output=True, text=True, check=True, timeout=10, cwd=base)
                reply = out.stdout
                for secret in ('WIFIKEY-SECRET', 'WIFIKEY1-SECRET', 'WIFIKEY2-SECRET', 'WIFIKEY3-SECRET',
                               'WIFIKEY4-SECRET', 'SAE-SECRET', 'AUTH-SECRET', '/etc/wpa-psk-secret',
                               'PRIVKEY-SECRET', 'PRIVPASS-SECRET', 'PASSPHRASE-SECRET', 'IWINFO-KEY-SECRET',
                               'IWINFO-SAE-SECRET', 'IWINFO-PRIVPASS-SECRET', 'IFACE-KEY-SECRET',
                               'IFACE-KEY1-SECRET', 'IFACE-KEY2-SECRET', 'IFACE-KEY3-SECRET', 'IFACE-KEY4-SECRET',
                               'IFACE-SAE-SECRET', 'IFACE-AUTH-SECRET', '/etc/iface-psk-secret',
                               'IFACE-PRIVKEY-SECRET', 'IFACE-PRIVPASS-SECRET', 'IFACE-PASSPHRASE-SECRET',
                               'IFACE-IW-KEY-SECRET', 'IFACE-IW-SAE-SECRET', 'IFACE-IW-PRIVPASS-SECRET',
                               'RADIO1-KEY-SECRET', 'NOIWINFO-KEY-SECRET'):
                    self.assertNotIn(secret, reply)
                got = json.loads(reply)
                self.assertEqual(got['radio0']['config']['channel'], 6)
                self.assertEqual(got['radio0']['interfaces'][0]['config']['ssid'], 'Home')
                self.assertEqual(got['radio0']['interfaces'][0]['iwinfo']['signal'], -50)
                self.assertNotIn('ifname', got['radio0'])
                self.assertNotIn('iwinfo', got['radio1']['interfaces'][0])
                self.assertEqual(got['radio1']['interfaces'][0]['config']['ssid'], 'NoIwinfo')
