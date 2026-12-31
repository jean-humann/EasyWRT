"""Fixed read-only RPCs: no arguments, bounded output, no leaked secrets."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
BUILDS = sorted(list(ROOT.glob('.work/ctest*/ucode')) + list(ROOT.parent.glob('ctest*/ucode')))
RPCD = ROOT / 'overlay/usr/share/rpcd/ucode'
SHARE = ROOT / 'overlay/usr/share/ucode'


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
            "print(sprintf('%J', { raw_ok: raw.ok, raw_has_token: index(raw.text, 'hunter2') >= 0,"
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
                ]
                got = self.run_logs(binary, base, lines)
                self.assertEqual((base / 'args').read_text().strip(), 'args:')
                self.assertTrue(got['raw_ok'])
                self.assertTrue(got['raw_has_token'], 'administrators keep the full log')
                self.assertTrue(got['ev_ok'])
                ev = got['ev']
                for secret in ('abc123secret', 'hunter2', 'user:pw', 'SUPERSECRET', 'token=xyz',
                               'eyJhbGciOiJIUzI1NiJ9', 'A' * 64):
                    self.assertNotIn(secret, ev)
                self.assertIn('aa:bb:cc:dd:ee:ff', ev)
                self.assertIn('example.com', ev)
                self.assertIn('[redacted]', ev)

    def test_log_rpc_caps_output(self):
        for binary in BUILDS:
            with self.subTest(binary=binary), tempfile.TemporaryDirectory() as tmp:
                got = self.run_logs(
                    binary, Path(tmp), None,
                    'yes "Mon Jan 1 daemon.info app[1]: line with token=abcdefghijklmnopqrstuvwxyz0123456789" | head -c 500000\n')
                self.assertTrue(got['ev_ok'])
                self.assertLessEqual(len(got['ev']), 262144)
                self.assertNotIn('abcdefghijklmnopqrstuvwxyz0123456789', got['ev'])

