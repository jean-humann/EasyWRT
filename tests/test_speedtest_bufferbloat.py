import subprocess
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


if __name__ == '__main__':
    unittest.main()
