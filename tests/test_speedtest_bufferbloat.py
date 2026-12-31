import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BINS = [p / 'ucode' for p in sorted((ROOT / '.work').glob('ctest*'))
        if (p / 'ucode').is_file() and (p / 'fs.so').is_file() and (p / 'socket.so').is_file()]
BIN = BINS[-1] if BINS else None


class SpeedtestBufferbloatTest(unittest.TestCase):
    @unittest.skipIf(BIN is None, 'no native ucode build with socket.so in .work/ctest*')
    def test_bufferbloat_helpers(self):
        assert BIN is not None
        d = BIN.parent
        r = subprocess.run([
            str(BIN), '-L', f'{d}/*.so', '-L', f'{ROOT}/overlay/usr/share/ucode/*.uc',
            str(ROOT / 'tests/speedtest-bufferbloat.uc'),
        ], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('Speedtest bufferbloat fixtures passed', r.stdout)

    @unittest.skipIf(BIN is None, 'no native ucode build with socket.so in .work/ctest*')
    def test_egress_lookup_uses_the_source_address(self):
        # OpenWrt's IPv6 default route is "from <prefix>": without a source, ip finds no route.
        assert BIN is not None
        src = (ROOT / 'overlay/usr/sbin/cortex-speedtest').read_text()
        parts = [src[(a := src.index(f'function {n}(')):src.index('\n}\n', a) + 3] for n in ('shq', 'route')]
        with tempfile.TemporaryDirectory() as tmp:
            ip = Path(tmp) / 'ip'
            ip.write_text('#!/bin/sh\n[ "$5" = from ] || exit 2\n'
                          'echo "$4 from $6 via fe80::1 dev wan proto static"\n')
            ip.chmod(0o755)
            script = Path(tmp) / 'route.uc'
            script.write_text("import * as fs from 'fs';\n" + '\n'.join(parts) +
                              "\nprintf('%J', route('2001:db8::1', '2001:db8:1::2'));\n")
            r = subprocess.run([str(BIN), '-L', f'{BIN.parent}/*.so', str(script)], capture_output=True,
                               text=True, timeout=30, env={**os.environ, 'PATH': f"{tmp}:{os.environ['PATH']}"})
        self.assertEqual(json.loads(r.stdout), {'iface': 'wan', 'gateway': 'fe80::1', 'src': '2001:db8:1::2'}, r.stderr)


if __name__ == '__main__':
    unittest.main()
