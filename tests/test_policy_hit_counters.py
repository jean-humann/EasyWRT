"""cortex.fw counters: bounded read-only nftables fw4 hit counter parsing."""
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PLUGIN = ROOT / 'overlay/usr/share/rpcd/ucode/cortex-fw.uc'
ACL = ROOT / 'overlay/usr/share/rpcd/acl.d/luci-app-cortex.json'
_seen = set()
BINS = []
for _p in sorted((ROOT / '.work').glob('ctest*/ucode'), reverse=True):
    if _p.is_file() and (_p.parent / 'fs.so').is_file():
        _real = _p.resolve()
        if _real not in _seen:
            _seen.add(_real)
            BINS.append(_p)
if not BINS and (uc := shutil.which('ucode')):
    BINS.append(Path(uc))

NFT_MOCK = """#!/bin/sh
if [ -n "$MOCK_ARGV_FILE" ]; then
    printf '%s\n' "$@" > "$MOCK_ARGV_FILE"
fi
if [ -n "$MOCK_STDERR" ]; then
    printf '%s\n' "$MOCK_STDERR" >&2
fi
if [ -n "$MOCK_OUT_FILE" ]; then
    /bin/cat "$MOCK_OUT_FILE"
fi
exit "${MOCK_EXIT:-0}"
"""


class PolicyHitCountersAclTest(unittest.TestCase):
    def test_acl_is_read_only(self):
        acl = json.loads(ACL.read_text())['luci-app-cortex']
        self.assertEqual(acl['read']['ubus']['cortex.fw'], ['counters'])
        self.assertNotIn('cortex.fw', acl.get('write', {}).get('ubus', {}))


@unittest.skipUnless(BINS, 'requires local ucode build with fs.so')
class PolicyHitCountersRpcTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.tmp = Path(cls._tmp.name)
        cls.bin_dir = cls.tmp / 'bin'
        cls.bin_dir.mkdir()
        nft = cls.bin_dir / 'nft'
        nft.write_text(NFT_MOCK)
        nft.chmod(0o755)

        src = PLUGIN.read_text()
        assert "return { 'cortex.fw': methods };" in src
        src = src.replace("return { 'cortex.fw': methods };", "const obj = { 'cortex.fw': methods };")
        src += "\nprint(sprintf('%J', obj['cortex.fw'].counters.call({})));\n"
        cls.script = cls.tmp / 'cortex-fw-test.uc'
        cls.script.write_text(src)

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def run_plugin(self, exe, use_nft=True, out_text=None, rc=0, stderr_text='', argv_file=None):
        env = {'PATH': str(self.bin_dir) if use_nft else str(self.tmp / 'empty-path')}
        if use_nft:
            env['MOCK_EXIT'] = str(rc)
            if stderr_text:
                env['MOCK_STDERR'] = stderr_text
            if argv_file is not None:
                env['MOCK_ARGV_FILE'] = str(argv_file)
            if out_text is not None:
                out_file = self.tmp / 'payload.out'
                out_file.write_text(out_text)
                env['MOCK_OUT_FILE'] = str(out_file)
        cmd = [str(exe)]
        if (exe.parent / 'fs.so').is_file():
            cmd += ['-L', str(exe.parent / '*.so')]
        cmd.append(str(self.script))
        res = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=10, check=True)
        return json.loads(res.stdout)

    def test_aggregates_single_multi_dualstack_and_skips_uncounted(self):
        fixture = {
            'nftables': [
                {'metainfo': {'version': '1.0.9', 'json_schema_version': 1}},
                {'table': {'family': 'inet', 'name': 'fw4', 'handle': 1}},
                {'chain': {'family': 'inet', 'table': 'fw4', 'name': 'input_wan', 'handle': 2}},
                {
                    'rule': {
                        'family': 'inet', 'table': 'fw4', 'chain': 'input_wan', 'handle': 10,
                        'comment': '!fw4: Allow-Ping',
                        'expr': [
                            {'match': {'op': '==', 'left': {'meta': {'key': 'l4proto'}}, 'right': 'icmp'}},
                            {'counter': {'packets': 12, 'bytes': 1008}},
                            {'accept': None},
                        ],
                    }
                },
                {
                    'rule': {
                        'family': 'inet', 'table': 'fw4', 'chain': 'input_wan', 'handle': 11,
                        'comment': '!fw4: Allow-Ping',
                        'expr': [
                            {'match': {'op': '==', 'left': {'meta': {'key': 'l4proto'}}, 'right': 'icmpv6'}},
                            {'counter': {'packets': 30, 'bytes': 2520}},
                            {'accept': None},
                        ],
                    }
                },
                {
                    'rule': {
                        'family': 'inet', 'table': 'fw4', 'chain': 'forward_lan', 'handle': 12,
                        'comment': '!fw4: Block-Telnet',
                        'expr': [
                            {'counter': {'packets': 0, 'bytes': 0}},
                            {'drop': None},
                        ],
                    }
                },
                {
                    'rule': {
                        'family': 'inet', 'table': 'fw4', 'chain': 'forward_lan', 'handle': 13,
                        'comment': '!fw4: Big-Transfer',
                        'expr': [
                            {'counter': {'packets': 4000000, 'bytes': 5000000000}},
                            {'accept': None},
                        ],
                    }
                },
                {
                    'rule': {
                        'family': 'inet', 'table': 'fw4', 'chain': 'input_wan', 'handle': 14,
                        'comment': '!fw4: Allow-DHCP-Renew',
                        'expr': [{'accept': None}],
                    }
                },
                {
                    'rule': {
                        'family': 'inet', 'table': 'fw4', 'chain': 'forward_lan', 'handle': 15,
                        'comment': 'custom user rule',
                        'expr': [{'counter': {'packets': 99, 'bytes': 9999}}, {'accept': None}],
                    }
                },
                {
                    'rule': {
                        'family': 'inet', 'table': 'other', 'chain': 'input', 'handle': 16,
                        'comment': '!fw4: Wrong-Table',
                        'expr': [{'counter': {'packets': 5, 'bytes': 500}}, {'accept': None}],
                    }
                },
                {
                    'rule': {
                        'family': 'inet', 'table': 'fw4', 'chain': 'forward_iot', 'handle': 17,
                        'comment': '!fw4: Duplicate-Rule',
                        'expr': [{'counter': {'packets': 7, 'bytes': 700}}, {'drop': None}],
                    }
                },
                {
                    'rule': {
                        'family': 'inet', 'table': 'fw4', 'chain': 'forward_guest', 'handle': 18,
                        'comment': '!fw4: Duplicate-Rule',
                        'expr': [{'counter': {'packets': 3, 'bytes': 300}}, {'drop': None}],
                    }
                },
            ]
        }

        for exe in BINS:
            with self.subTest(exe=exe):
                argv_file = self.tmp / 'argv.txt'
                out = self.run_plugin(exe, out_text=json.dumps(fixture), argv_file=argv_file)
                self.assertEqual(argv_file.read_text().splitlines(), ['-j', '--terse', 'list', 'table', 'inet', 'fw4'])
                self.assertTrue(out['available'])
                self.assertEqual(out['counters'], {
                    'Allow-Ping': {'packets': 42, 'bytes': 3528, 'rules': 2},
                    'Block-Telnet': {'packets': 0, 'bytes': 0, 'rules': 1},
                    'Big-Transfer': {'packets': 4000000, 'bytes': 5000000000, 'rules': 1},
                    'Duplicate-Rule': {'packets': 10, 'bytes': 1000, 'rules': 2},
                })

    def test_empty_table_returns_available_empty(self):
        for exe in BINS:
            with self.subTest(exe=exe):
                out = self.run_plugin(exe, out_text='{"nftables": []}')
                self.assertEqual(out, {'available': True, 'counters': {}})

    def test_missing_nft_error_exit_malformed_and_oversized(self):
        oversized = '{' + ' ' * (2 * 1024 * 1024 + 4096) + '}'
        cases = [
            ('missing', dict(use_nft=False)),
            ('nonzero', dict(out_text='', rc=1, stderr_text='Error: No such file or directory')),
            ('malformed', dict(out_text='{not valid json')),
            ('wrong-root', dict(out_text='{"other": []}')),
            ('oversized', dict(out_text=oversized)),
        ]
        for exe in BINS:
            for name, kwargs in cases:
                with self.subTest(exe=exe, case=name):
                    out = self.run_plugin(exe, **kwargs)
                    self.assertEqual(out, {'available': False, 'counters': {}})


if __name__ == '__main__':
    unittest.main()
