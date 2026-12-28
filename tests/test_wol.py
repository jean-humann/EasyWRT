"""Unit tests for Wake-on-LAN helper (cortex/wol.uc), easywrt RPCs, and ACL split."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
OVERLAY = ROOT / 'overlay'
SHARE = OVERLAY / 'usr/share'
WOL_MOD = SHARE / 'ucode/cortex/wol.uc'
EASYWRT_RPC = SHARE / 'rpcd/ucode/easywrt.uc'
CORE_ACL = SHARE / 'rpcd/acl.d/luci-app-cortex.json'


def discover_bins():
    found = []
    seen = set()
    candidates = sorted((ROOT / '.work').glob('ctest*/ucode'))
    env_ucode = os.environ.get('UCODE')
    if env_ucode:
        candidates.append(Path(env_ucode))
    which_ucode = shutil.which('ucode')
    if which_ucode:
        candidates.append(Path(which_ucode))
    for p in candidates:
        try:
            resolved = p.resolve()
        except OSError:
            continue
        if p.is_file() and (p.parent / 'fs.so').is_file() and resolved not in seen:
            seen.add(resolved)
            found.append(p)
    return found


BINS = discover_bins()


class WolAclAndSyntaxTest(unittest.TestCase):
    def test_acl_read_write_split(self):
        acl = json.loads(CORE_ACL.read_text())['luci-app-cortex']
        read_easywrt = acl['read']['ubus']['easywrt']
        write_easywrt = acl['write']['ubus']['easywrt']
        self.assertIn('wol_status', read_easywrt)
        self.assertNotIn('wake', read_easywrt)
        self.assertNotIn('wake', sum(acl['read']['ubus'].values(), []))
        self.assertIn('wake', write_easywrt)
        self.assertNotIn('wol_status', write_easywrt)

    def test_openwrt_24_10_export_function_semicolons(self):
        src = WOL_MOD.read_text()
        # Verify every export function block terminates with '};' at column 0.
        exports = list(re.finditer(r'^export function [a-zA-Z0-9_]+\([^)]*\) \{', src, re.M))
        self.assertGreaterEqual(len(exports), 4)
        for m in exports:
            end = re.search(r'^\}(;?)', src[m.end():], re.M)
            self.assertIsNotNone(end, f'Missing closing brace for {m.group(0)}')
            self.assertEqual(end.group(1), ';', f'Missing trailing semicolon on {m.group(0)}')


@unittest.skipUnless(BINS, 'requires local ucode builds with fs.so')
class WolUcodeTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name).resolve()
        self.sys_net = self.base / 'sys/class/net'
        for iface in ('br-lan', 'br-iot', 'br-home', 'lo', 'wan', 'eth1', 'usb0', 'pppoe-wan'):
            (self.sys_net / iface).mkdir(parents=True)
        self.bin_dir = self.base / 'bin'
        self.bin_dir.mkdir()
        self.argv_log = self.base / 'argv.log'

    def make_etherwake(self, name='etherwake', exit_code=0, executable=True):
        path = self.bin_dir / name
        path.write_text(
            '#!/bin/sh\n'
            f'printf "%s\\n" "$@" > "{self.argv_log}"\n'
            f'exit {exit_code}\n'
        )
        path.chmod(0o755 if executable else 0o644)
        return path

    def run_ucode(self, exe, body, extra_lib=None):
        script = self.base / 'run.uc'
        script.write_text(body)
        cmd = [
            str(exe),
            '-L', str(exe.parent / '*.so'),
            '-L', str(SHARE / 'ucode/*.uc'),
        ]
        if extra_lib:
            cmd.extend(['-L', str(extra_lib / '*.uc')])
        cmd.append(str(script))
        out = subprocess.check_output(cmd, timeout=15)
        return json.loads(out)

    def test_status_missing_and_present_and_non_executable(self):
        for exe in BINS:
            with self.subTest(exe=exe):
                missing = self.bin_dir / 'absent-etherwake'
                res = self.run_ucode(exe, f"""
import * as wol from 'cortex.wol';
print(sprintf('%J', {{
    missing: wol.status({{ bins: [ {json.dumps(str(missing))} ] }}),
    wake_missing: wol.wake({{ mac: '02:aa:bb:cc:dd:ee', iface: 'br-lan' }}, {{
        bins: [ {json.dumps(str(missing))} ],
        sys_net: {json.dumps(str(self.sys_net))}
    }})
}}));
""")
                self.assertEqual(res['missing'], {'available': False})
                self.assertFalse(res['wake_missing']['ok'])
                self.assertIn('not installed', res['wake_missing']['error'])

                non_exec = self.make_etherwake('etherwake-noexec', executable=False)
                present = self.make_etherwake('etherwake-sbin', executable=True)
                res2 = self.run_ucode(exe, f"""
import * as wol from 'cortex.wol';
print(sprintf('%J', {{
    non_exec: wol.status({{ bins: [ {json.dumps(str(non_exec))} ] }}),
    fallback_sbin: wol.status({{ bins: [ {json.dumps(str(missing))}, {json.dumps(str(present))} ] }}),
    found: wol.find_binary({{ bins: [ {json.dumps(str(missing))}, {json.dumps(str(present))} ] }})
}}));
""")
                self.assertEqual(res2['non_exec'], {'available': False})
                self.assertEqual(res2['fallback_sbin'], {'available': True})
                self.assertEqual(res2['found'], str(present))

    def test_valid_unicast_mac_and_argv_execution(self):
        for exe in BINS:
            with self.subTest(exe=exe):
                if self.argv_log.exists():
                    self.argv_log.unlink()
                ew = self.make_etherwake('etherwake-ok', exit_code=0)
                res = self.run_ucode(exe, f"""
import * as wol from 'cortex.wol';
const uci = {{
    foreach: function(conf, sec_type, cb) {{
        if (conf == 'network' && sec_type == 'interface') {{
            cb({{ '.name': 'lan', device: 'br-home' }});
            cb({{ '.name': 'wan', device: 'eth1', proto: 'dhcp' }});
        }}
        if (conf == 'firewall' && sec_type == 'zone') {{
            cb({{ name: 'wan', network: [ 'wan' ], masq: '1' }});
        }}
    }},
    get_all: function() {{ return null; }}
}};
const opts = {{ bins: [ {json.dumps(str(ew))} ], sys_net: {json.dumps(str(self.sys_net))}, uci }};
const explicit = wol.wake({{ mac: 'AA:BB:CC:DD:EE:FF', iface: 'br-iot' }}, opts);
print(sprintf('%J', {{ explicit }}));
""")
                self.assertEqual(res['explicit'], {
                    'ok': True,
                    'mac': 'aa:bb:cc:dd:ee:ff',
                    'iface': 'br-iot',
                })
                self.assertEqual(self.argv_log.read_text().splitlines(),
                                 ['-i', 'br-iot', 'aa:bb:cc:dd:ee:ff'])

                # Default interface from UCI network.lan.device when omitted
                self.argv_log.unlink()
                res_default = self.run_ucode(exe, f"""
import * as wol from 'cortex.wol';
const uci = {{
    foreach: function(conf, sec_type, cb) {{
        if (conf == 'network' && sec_type == 'interface')
            cb({{ '.name': 'lan', device: 'br-home' }});
    }},
    get_all: function() {{ return null; }}
}};
const opts = {{ bins: [ {json.dumps(str(ew))} ], sys_net: {json.dumps(str(self.sys_net))}, uci }};
print(sprintf('%J', wol.wake({{ mac: '02:11:22:33:44:55', iface: '' }}, opts)));
""")
                self.assertEqual(res_default, {
                    'ok': True,
                    'mac': '02:11:22:33:44:55',
                    'iface': 'br-home',
                })
                self.assertEqual(self.argv_log.read_text().splitlines(),
                                 ['-i', 'br-home', '02:11:22:33:44:55'])

                # Fallback to br-lan when UCI has no lan device
                res_fallback = self.run_ucode(exe, f"""
import * as wol from 'cortex.wol';
const uci = {{ foreach: function() {{}}, get_all: function() {{ return null; }} }};
const calls = [];
const opts = {{
    bins: [ {json.dumps(str(ew))} ],
    sys_net: {json.dumps(str(self.sys_net))},
    uci,
    system: function(argv) {{ push(calls, argv); return 0; }}
}};
const out = wol.wake({{ mac: '02:11:22:33:44:55' }}, opts);
print(sprintf('%J', {{ out, calls }}));
""")
                self.assertEqual(res_fallback['out'], {
                    'ok': True,
                    'mac': '02:11:22:33:44:55',
                    'iface': 'br-lan',
                })
                self.assertEqual(res_fallback['calls'],
                                 [[str(ew), '-i', 'br-lan', '02:11:22:33:44:55']])

    def test_rejects_invalid_zero_broadcast_multicast_macs(self):
        bad_macs = [
            '',
            '00:00:00:00:00:00',
            'ff:ff:ff:ff:ff:ff',
            'FF:FF:FF:FF:FF:FF',
            '01:00:5e:00:00:01',
            '33:33:00:00:00:01',
            '03:aa:bb:cc:dd:ee',
            'aa-bb-cc-dd-ee-ff',
            'aa:bb:cc:dd:ee',
            'aa:bb:cc:dd:ee:gg',
            '02:aa:bb:cc:dd:ee;id',
            ' 02:aa:bb:cc:dd:ee ',
        ]
        for exe in BINS:
            with self.subTest(exe=exe):
                ew = self.make_etherwake('etherwake-mac')
                res = self.run_ucode(exe, f"""
import * as wol from 'cortex.wol';
let invoked = 0;
const opts = {{
    bins: [ {json.dumps(str(ew))} ],
    sys_net: {json.dumps(str(self.sys_net))},
    uci: {{ foreach: function() {{}}, get_all: function() {{ return null; }} }},
    system: function() {{ invoked++; return 0; }}
}};
const bad = {json.dumps(bad_macs)};
const results = map(bad, (m) => wol.wake({{ mac: m, iface: 'br-lan' }}, opts));
const non_str = wol.wake({{ mac: 12345, iface: 'br-lan' }}, opts);
print(sprintf('%J', {{ results, non_str, invoked }}));
""")
                self.assertEqual(res['invoked'], 0)
                self.assertFalse(res['non_str']['ok'])
                for mac, r in zip(bad_macs, res['results']):
                    self.assertFalse(r['ok'], f'Expected rejection for MAC {mac!r}')

    def test_rejects_lo_wan_nonexistent_and_injection_interfaces(self):
        bad_ifaces = [
            'lo',
            'wan',
            'eth1',
            'usb0',
            'pppoe-wan',
            'br-missing',
            'br-lan;id',
            '$(id)',
            '`id`',
            '../etc',
            '..',
            '.',
            '-b',
            'br..lan',
            'a' * 16,
            'br-lan\nid',
            'br-lan eth0',
        ]
        for exe in BINS:
            with self.subTest(exe=exe):
                ew = self.make_etherwake('etherwake-if')
                res = self.run_ucode(exe, f"""
import * as wol from 'cortex.wol';
let invoked = 0;
const uci = {{
    foreach: function(conf, sec_type, cb) {{
        if (conf == 'network' && sec_type == 'interface') {{
            cb({{ '.name': 'lan', device: 'br-lan' }});
            cb({{ '.name': 'wan', device: 'eth1', proto: 'dhcp' }});
            cb({{ '.name': 'wan6', device: '@wan', proto: 'dhcpv6' }});
            cb({{ '.name': 'lte_uplink', device: 'usb0', proto: 'dhcp' }});
        }}
        if (conf == 'firewall' && sec_type == 'zone') {{
            cb({{ name: 'wan', network: [ 'wan', 'wan6', 'lte_uplink' ], masq: '1' }});
        }}
    }},
    get_all: function() {{ return null; }}
}};
const opts = {{
    bins: [ {json.dumps(str(ew))} ],
    sys_net: {json.dumps(str(self.sys_net))},
    uci,
    system: function() {{ invoked++; return 0; }}
}};
const bad = {json.dumps(bad_ifaces)};
const results = map(bad, (iface) => wol.wake({{ mac: '02:aa:bb:cc:dd:ee', iface }}, opts));
print(sprintf('%J', {{ results, invoked }}));
""")
                self.assertEqual(res['invoked'], 0)
                for iface, r in zip(bad_ifaces, res['results']):
                    self.assertFalse(r['ok'], f'Expected rejection for iface {iface!r}')

    def test_nonzero_exit_reports_failure(self):
        for exe in BINS:
            with self.subTest(exe=exe):
                ew = self.make_etherwake('etherwake-fail', exit_code=1)
                res = self.run_ucode(exe, f"""
import * as wol from 'cortex.wol';
const opts = {{
    bins: [ {json.dumps(str(ew))} ],
    sys_net: {json.dumps(str(self.sys_net))},
    uci: {{ foreach: function() {{}}, get_all: function() {{ return null; }} }}
}};
print(sprintf('%J', wol.wake({{ mac: '02:aa:bb:cc:dd:ee', iface: 'br-lan' }}, opts)));
""")
                self.assertFalse(res['ok'])
                self.assertIn('Failed', res['error'])

    def test_easywrt_rpcd_exposes_wol_status_and_wake(self):
        for exe in BINS:
            with self.subTest(exe=exe):
                ew = self.make_etherwake('etherwake-rpc', exit_code=0)
                mod_dir = self.base / 'mod'
                (mod_dir / 'cortex').mkdir(parents=True, exist_ok=True)
                # Patch DEFAULT_BINS and /sys/class/net in a temporary copy of cortex/wol.uc
                # so easywrt.uc exercises the real rpcd entry points hermetically.
                wol_copy = (
                    WOL_MOD.read_text()
                    .replace("'/usr/bin/etherwake', '/usr/sbin/etherwake'", json.dumps(str(ew)))
                    .replace("'/sys/class/net'", json.dumps(str(self.sys_net)))
                )
                (mod_dir / 'cortex/wol.uc').write_text(wol_copy)
                (mod_dir / 'uci.uc').write_text("""
export function cursor() {
    return {
        foreach: function(conf, sec_type, cb) {
            if (conf == 'network' && sec_type == 'interface') {
                cb({ '.name': 'lan', device: 'br-lan' });
                cb({ '.name': 'wan', device: 'eth1' });
            }
            if (conf == 'firewall' && sec_type == 'zone')
                cb({ name: 'wan', network: [ 'wan' ], masq: '1' });
        },
        get_all: function() { return null; }
    };
};
""")
                rpc_src = EASYWRT_RPC.read_text().replace(
                    "return { 'easywrt':", "const obj = { 'easywrt':"
                )
                if self.argv_log.exists():
                    self.argv_log.unlink()
                script = self.base / 'rpc_test.uc'
                script.write_text(rpc_src + """
const st = obj['easywrt'].wol_status.call();
const ok = obj['easywrt'].wake.call({ args: { mac: '02:AA:BB:CC:DD:EE', iface: 'br-lan' } });
const bad = obj['easywrt'].wake.call({ args: { mac: '02:AA:BB:CC:DD:EE', iface: 'eth1' } });
print(sprintf('%J', { st, ok, bad, wake_args: obj['easywrt'].wake.args }));
""")
                out = subprocess.check_output(
                    [str(exe), '-L', str(exe.parent / '*.so'), '-L', str(mod_dir / '*.uc'), str(script)],
                    timeout=15)
                res = json.loads(out)
                self.assertEqual(res['st'], {'available': True})
                self.assertEqual(res['ok'], {'ok': True, 'mac': '02:aa:bb:cc:dd:ee', 'iface': 'br-lan'})
                self.assertFalse(res['bad']['ok'])
                self.assertEqual(res['wake_args'], {'mac': '', 'iface': ''})
                self.assertEqual(self.argv_log.read_text().splitlines(),
                                 ['-i', 'br-lan', '02:aa:bb:cc:dd:ee'])


if __name__ == '__main__':
    unittest.main()
