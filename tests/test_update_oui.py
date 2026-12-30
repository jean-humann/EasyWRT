from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


class UpdateOuiTest(unittest.TestCase):
    def test_blank_last_registry_preserves_pack(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            script = root / 'tools/update-oui.py'
            script.parent.mkdir()
            shutil.copyfile(Path(__file__).resolve().parents[1] / 'tools/update-oui.py', script)
            pack = root / 'overlay/usr/share/cortex-clientid/oui.gz'
            pack.parent.mkdir(parents=True)
            pack.write_bytes(b'original')
            header = 'Assignment,Organization Name\n'
            for name, key in [('oui', '123456'), ('mam', '1234567'), ('oui36', '123456789')]:
                (root / f'{name}.csv').write_text(header + f'{key},Vendor\n')
            (root / 'iab.csv').write_text(header + '\n')

            result = subprocess.run([sys.executable, script, root], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('iab.csv: no assignments', result.stderr)
            self.assertEqual(pack.read_bytes(), b'original')
