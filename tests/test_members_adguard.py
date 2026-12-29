"""Unit and integration tests for optional AdGuard Home sync in easywrt-addon-members."""
import base64
import copy
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_members import (
    BUILDS, CLI, CORTEX, HOOK, OVERLAY, RPCD,
    MembersCliAndRpcdTest, run_ucode_expr, run_ucode_script,
)

ADGUARD_HELPER = CORTEX / 'members_adguard.uc'
MEMBERS_HELPER = CORTEX / 'members.uc'

BUILDS_WITH_SOCKET = [
    b for b in BUILDS if (b.parent / 'socket.so').exists()
]


class FakeAdGuardHandler(BaseHTTPRequestHandler):
    def _check_auth(self):
        expected = self.server.expected_auth
        if not expected:
            return True
        got = self.headers.get('Authorization', '')
        if got != expected:
            self.send_response(401)
            self.end_headers()
            return False
        return True

    def _reply(self, code, payload=None):
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        if payload is not None:
            self.wfile.write(json.dumps(payload).encode())

    def do_GET(self):
        self.server.requests.append(('GET', self.path, None))
        if self.server.force_status:
            return self._reply(self.server.force_status, {'message': 'forced error'})
        if not self._check_auth():
            return
        if self.path == '/control/status':
            return self._reply(200, {'protection_enabled': True})
        if self.path == '/control/clients':
            clients = None if self.server.clients_null else copy.deepcopy(self.server.clients)
            return self._reply(200, {'clients': clients, 'auto_clients': []})
        if self.path == '/control/blocked_services/all':
            if self.server.catalog is None:
                return self._reply(404, {})
            return self._reply(200, self.server.catalog)
        return self._reply(404, {})

    def do_POST(self):
        length = int(self.headers.get('Content-Length') or 0)
        raw = self.rfile.read(length) if length else b''
        body = json.loads(raw.decode()) if raw else {}
        self.server.requests.append(('POST', self.path, body))
        if self.server.force_status:
            return self._reply(self.server.force_status, {'message': 'forced error'})
        if not self._check_auth():
            return
        if self.path == '/control/clients/add':
            new_ids = set(x.lower() for x in body.get('ids', []))
            for c in self.server.clients:
                if c['name'] == body.get('name'):
                    return self._reply(400, {'message': 'duplicate name'})
                if new_ids & set(x.lower() for x in c.get('ids', [])):
                    return self._reply(400, {'message': 'id already used'})
            self.server.clients.append(copy.deepcopy(body))
            return self._reply(200)
        if self.path == '/control/clients/update':
            target_name = body.get('name')
            data = body.get('data') or {}
            new_ids = set(x.lower() for x in data.get('ids', []))
            idx = None
            for i, c in enumerate(self.server.clients):
                if c['name'] == target_name:
                    idx = i
                elif new_ids & set(x.lower() for x in c.get('ids', [])):
                    return self._reply(400, {'message': 'id already used'})
            if idx is None:
                return self._reply(400, {'message': 'not found'})
            self.server.clients[idx] = copy.deepcopy(data)
            return self._reply(200)
        if self.path == '/control/clients/delete':
            target_name = body.get('name')
            before = len(self.server.clients)
            self.server.clients = [c for c in self.server.clients if c['name'] != target_name]
            if len(self.server.clients) == before:
                return self._reply(400, {'message': 'not found'})
            return self._reply(200)
        return self._reply(404, {})

    def log_message(self, *args):
        pass


class FakeAdGuardServer(HTTPServer):
    def __init__(self, user='admin', password='secret'):
        super().__init__(('127.0.0.1', 0), FakeAdGuardHandler)
        token = base64.b64encode(f'{user}:{password}'.encode()).decode()
        self.expected_auth = f'Basic {token}' if user else ''
        self.clients = []
        self.clients_null = False
        self.catalog = {
            'blocked_services': [
                {'id': 'tiktok', 'name': 'TikTok'},
                {'id': 'instagram', 'name': 'Instagram'},
                {'id': 'discord', 'name': 'Discord'},
                {'id': 'roblox', 'name': 'Roblox'},
                {'id': 'youtube', 'name': 'YouTube'},
            ]
        }
        self.force_status = None
        self.requests = []


def start_fake_adguard(testcase, user='admin', password='secret'):
    srv = FakeAdGuardServer(user=user, password=password)
    t = threading.Thread(target=srv.serve_forever, kwargs={'poll_interval': 0.02}, daemon=True)
    t.start()
    testcase.addCleanup(srv.server_close)
    testcase.addCleanup(srv.shutdown)
    return srv


def unused_loopback_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def write_adguard_env(base: Path, port: int, *, installed=True, paired=True,
                      user='admin', password='secret', host='127.0.0.1',
                      yaml_host=None, yaml_port=None):
    ag_bin = base / 'usr/bin/AdGuardHome'
    ag_init = base / 'etc/init.d/adguardhome'
    ag_cfg = base / 'etc/adguardhome/adguardhome.yaml'
    ag_dir = base / 'etc/easywrt-protection'
    ag_bin.parent.mkdir(parents=True, exist_ok=True)
    ag_init.parent.mkdir(parents=True, exist_ok=True)
    ag_cfg.parent.mkdir(parents=True, exist_ok=True)

    if installed:
        ag_bin.write_text('#!/bin/sh\n')
        ag_bin.chmod(0o755)
        yh = yaml_host if yaml_host is not None else host
        yp = yaml_port if yaml_port is not None else port
        ag_cfg.write_text(f"http:\n  address: {yh}:{yp}\n")

    if paired:
        ag_dir.mkdir(parents=True, exist_ok=True)
        ag_dir.chmod(0o700)
        acc = ag_dir / 'access.json'
        acc.write_text(json.dumps({
            'user': user, 'password': password, 'host': host, 'port': port
        }))
        acc.chmod(0o600)

    return {
        'adguard_bin': str(ag_bin),
        'adguard_init': str(ag_init),
        'config_path': str(ag_cfg),
        'access_dir': str(ag_dir),
    }


class MembersAdguardStaticTest(unittest.TestCase):
    def test_openwrt_24105_export_function_semicolons(self):
        for helper in (MEMBERS_HELPER, ADGUARD_HELPER):
            src = helper.read_text()
            exports = list(re.finditer(r'^export function\s+\w+\s*\(', src, re.M))
            self.assertGreaterEqual(len(exports), 5, str(helper))
            for m in exports:
                tail = src[m.start():]
                close = re.search(r'^\}(.?)$', tail, re.M)
                self.assertIsNotNone(close, f'No closing brace for {m.group(0)} in {helper}')
                self.assertEqual(close.group(1), ';',
                                 f'Missing semicolon after closing brace for {m.group(0)} in {helper}')

    def test_hook_shell_syntax_and_cleanup_call(self):
        res = subprocess.run(['sh', '-n', str(HOOK)], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn('adguard-cleanup', HOOK.read_text())


@unittest.skipUnless(BUILDS, 'ucode runtime with fs.so not found')
class MembersAdguardUnitTest(unittest.TestCase):
    def test_dns_preset_schema_validation(self):
        code = r'''
import * as m from 'cortex.members';
print(sprintf('%J', {
	presets: m.DNS_PRESETS,
	def_off: m.check_member({ name: 'A' }).dns_preset,
	off: m.check_member({ name: 'A', dns_preset: 'off' }).dns_preset,
	standard: m.check_member({ name: 'A', dns_preset: 'standard' }).dns_preset,
	kids: m.check_member({ name: 'A', dns_preset: 'kids' }).dns_preset,
	strict: m.check_member({ name: 'A', dns_preset: 'strict' }).dns_preset,
	bad_val: m.check_member({ name: 'A', dns_preset: 'ultra' }).error,
	bad_nl: m.check_member({ name: 'A', dns_preset: "kids\n" }).error,
	bad_cr: m.check_member({ name: 'A', dns_preset: "kids\r" }).error,
	bad_nul: m.check_member({ name: 'A', dns_preset: "kids\x00" }).error,
	bad_type: m.check_member({ name: 'A', dns_preset: 123 }).error,
}));
'''
        for exe in BUILDS:
            with self.subTest(ucode=str(exe)):
                res = run_ucode_expr(exe, code)
                self.assertEqual(res.returncode, 0, res.stderr)
                out = json.loads(res.stdout)
                self.assertEqual(out['presets'], ['off', 'standard', 'kids', 'strict'])
                self.assertEqual(out['def_off'], 'off')
                self.assertEqual(out['off'], 'off')
                self.assertEqual(out['standard'], 'standard')
                self.assertEqual(out['kids'], 'kids')
                self.assertEqual(out['strict'], 'strict')
                for k in ('bad_val', 'bad_nl', 'bad_cr', 'bad_nul', 'bad_type'):
                    self.assertEqual(out[k], 'dns_preset', k)

    def test_listener_parsing_and_access_security(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            acc_dir = base / 'sec'
            acc_dir.mkdir()
            acc_dir.chmod(0o700)
            target = base / 'target.json'
            target.write_text(json.dumps({'user': 'a', 'password': 'b', 'host': '127.0.0.1', 'port': 3000}))
            os.symlink(target, acc_dir / 'access.json')

            acc_bad_user = base / 'baduser'
            acc_bad_user.mkdir()
            acc_bad_user.chmod(0o700)
            (acc_bad_user / 'access.json').write_text(json.dumps({
                'user': 'ad:min', 'password': 'b', 'host': '127.0.0.1', 'port': 3000
            }))
            (acc_bad_user / 'access.json').chmod(0o600)

            code = f'''
import * as ag from 'cortex.members_adguard';
print(sprintf('%J', {{
	v4: ag.parse_listener("http:\\n  address: 127.0.0.1:3000\\n"),
	any_v4: ag.parse_listener("http:\\n  address: 0.0.0.0:3080\\n"),
	v6_q: ag.parse_listener("http:\\n  address: '[::1]:3081'\\n"),
	legacy: ag.parse_listener("bind_port: 3000\\nhttp:\\n  address: 127.0.0.1:3000\\n"),
	pub_ip: ag.parse_listener("http:\\n  address: 8.8.8.8:3000\\n"),
	pub_v6: ag.parse_listener("http:\\n  address: '[2001:db8::1]:3000'\\n"),
	priv_ok: ag.parse_listener("http:\\n  address: 192.168.1.1:3000\\n", {{ local_address: () => true }}),
	priv_no: ag.parse_listener("http:\\n  address: 192.168.1.1:3000\\n", {{ local_address: () => false }}),
	bad_port: ag.parse_listener("http:\\n  address: 127.0.0.1:70000\\n"),
	symlink_acc: ag.read_access({{ access_dir: {json.dumps(str(acc_dir))}, skip_perm_check: true }}),
	bad_user: ag.read_access({{ access_dir: {json.dumps(str(acc_bad_user))}, skip_perm_check: true }}),
}}));
'''
            for exe in BUILDS:
                with self.subTest(ucode=str(exe)):
                    res = run_ucode_expr(exe, code)
                    self.assertEqual(res.returncode, 0, res.stderr)
                    out = json.loads(res.stdout)
                    self.assertEqual(out['v4'], {'host': '127.0.0.1', 'port': 3000})
                    self.assertEqual(out['any_v4'], {'host': '127.0.0.1', 'port': 3080})
                    self.assertEqual(out['v6_q'], {'host': '::1', 'port': 3081})
                    self.assertIsNone(out['legacy'])
                    self.assertIsNone(out['pub_ip'])
                    self.assertIsNone(out['pub_v6'])
                    self.assertEqual(out['priv_ok'], {'host': '192.168.1.1', 'port': 3000})
                    self.assertIsNone(out['priv_no'])
                    self.assertIsNone(out['bad_port'])
                    self.assertIsNone(out['symlink_acc'])
                    self.assertIsNone(out['bad_user'])

    def test_uninstalled_unpaired_and_missing_socket_are_clean_noops(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            uninst = write_adguard_env(base / 'u', 3000, installed=False, paired=False)
            unpair = write_adguard_env(base / 'p', 3000, installed=True, paired=False)
            mismatch = write_adguard_env(base / 'm', 3000, installed=True, paired=True, yaml_port=3001)
            nosock = write_adguard_env(base / 's', 3000, installed=True, paired=True)

            mod_no_sock = base / 'mod_no_sock'
            mod_no_sock.mkdir()

            code = f'''
import * as ag from 'cortex.members_adguard';
const members = [{{ id: 'kid', name: 'Kid', kind: 'child', dns_preset: 'kids', macs: ['00:11:22:33:44:01'] }}];
print(sprintf('%J', {{
	uninst_probe: ag.probe({json.dumps(uninst)}),
	uninst_sync: ag.sync_members(members, {json.dumps(uninst)}),
	uninst_clean: ag.cleanup_all({json.dumps(uninst)}),
	unpair_probe: ag.probe({json.dumps(unpair)}),
	unpair_sync: ag.sync_members(members, {json.dumps(unpair)}),
	mismatch_probe: ag.probe({{ ...{json.dumps(mismatch)}, skip_perm_check: true }}),
	mismatch_sync: ag.sync_members(members, {{ ...{json.dumps(mismatch)}, skip_perm_check: true }}),
	nosock_probe: ag.probe({{ ...{json.dumps(nosock)}, skip_perm_check: true, socket_mod: null }}),
	nosock_sync: ag.sync_members(members, {{ ...{json.dumps(nosock)}, skip_perm_check: true, socket_mod: null }}),
	nosock_clean: ag.cleanup_all({{ ...{json.dumps(nosock)}, skip_perm_check: true, socket_mod: null }}),
}}));
'''
            for exe in BUILDS:
                with self.subTest(ucode=str(exe)):
                    res = run_ucode_expr(exe, code)
                    self.assertEqual(res.returncode, 0, res.stderr)
                    out = json.loads(res.stdout)
                    self.assertEqual(out['uninst_probe'], {'installed': False, 'paired': False, 'available': False})
                    self.assertEqual(out['uninst_sync'], {'installed': False, 'paired': False, 'available': False, 'synced': False, 'skipped': True})
                    self.assertTrue(out['uninst_clean']['skipped'])
                    self.assertEqual(out['unpair_probe'], {'installed': True, 'paired': False, 'available': False})
                    self.assertEqual(out['unpair_sync'], {'installed': True, 'paired': False, 'available': False, 'synced': False, 'skipped': True})
                    self.assertFalse(out['mismatch_probe']['paired'])
                    self.assertEqual(out['mismatch_probe']['error'], 'listener')
                    self.assertTrue(out['mismatch_sync']['skipped'])
                    self.assertTrue(out['nosock_probe']['paired'])
                    self.assertFalse(out['nosock_probe']['available'])
                    self.assertEqual(out['nosock_probe']['error'], 'dependency')
                    self.assertEqual(out['nosock_sync']['error'], 'dependency')
                    self.assertEqual(out['nosock_clean']['error'], 'dependency')

                    fs_link = mod_no_sock / 'fs.so'
                    if fs_link.exists() or fs_link.is_symlink():
                        fs_link.unlink()
                    os.symlink(exe.parent / 'fs.so', fs_link)
                    cmd = [
                        str(exe), '-L', f'{mod_no_sock}/*.so',
                        '-L', f'{OVERLAY / "usr/share/ucode"}/*.uc',
                        '-e', f"import * as ag from 'cortex.members_adguard'; print(sprintf('%J', ag.probe({{ ...{json.dumps(nosock)}, skip_perm_check: true }})));"
                    ]
                    r2 = subprocess.run(cmd, capture_output=True, text=True)
                    self.assertEqual(r2.returncode, 0, r2.stderr)
                    self.assertEqual(json.loads(r2.stdout)['error'], 'dependency')

    def test_presets_catalog_formats_and_payload_builder(self):
        code = r'''
import * as ag from 'cortex.members_adguard';
const m_off = { id: 'm_off', dns_preset: 'off', macs: ['AA:BB:CC:DD:EE:01'] };
const m_empty = { id: 'm_empty', dns_preset: 'kids', macs: [] };
const m_std = { id: 'm_std', dns_preset: 'standard', macs: ['AA:BB:CC:DD:EE:01'] };
const m_kids = { id: 'm_kids', dns_preset: 'kids', macs: ['AA:BB:CC:DD:EE:02', '00:11:22:33:44:01'] };
const m_strict = { id: 'm_strict', dns_preset: 'strict', macs: ['AA:BB:CC:DD:EE:03'] };

print(sprintf('%J', {
	p_off: ag.build_client_payload(m_off),
	p_empty: ag.build_client_payload(m_empty),
	p_std: ag.build_client_payload(m_std),
	p_kids: ag.build_client_payload(m_kids),
	p_strict_obj: ag.build_client_payload(m_strict, ag.resolve_strict_services({ blocked_services: [{ id: 'tiktok' }, { id: 'roblox' }, { id: 'other' }] })),
	p_strict_arr_obj: ag.resolve_strict_services([{ id: 'discord' }, { id: 'reddit' }]),
	p_strict_arr_str: ag.resolve_strict_services(['instagram', 'twitch']),
	p_strict_fallback: ag.resolve_strict_services(null),
}));
'''
        for exe in BUILDS:
            with self.subTest(ucode=str(exe)):
                res = run_ucode_expr(exe, code)
                self.assertEqual(res.returncode, 0, res.stderr)
                out = json.loads(res.stdout)
                self.assertIsNone(out['p_off'])
                self.assertIsNone(out['p_empty'])

                std = out['p_std']
                self.assertEqual(std['name'], 'easywrt-member:m_std')
                self.assertEqual(std['ids'], ['aa:bb:cc:dd:ee:01'])
                self.assertFalse(std['use_global_settings'])
                self.assertTrue(std['filtering_enabled'])
                self.assertTrue(std['safebrowsing_enabled'])
                self.assertFalse(std['parental_enabled'])
                self.assertEqual(std['safe_search'], {'enabled': False})
                self.assertFalse(std['use_global_blocked_services'])
                self.assertEqual(std['blocked_services'], [])
                self.assertEqual(std['blocked_services_schedule'], {'time_zone': 'UTC'})

                kids = out['p_kids']
                self.assertEqual(kids['ids'], ['00:11:22:33:44:01', 'aa:bb:cc:dd:ee:02'])
                self.assertTrue(kids['parental_enabled'])
                self.assertTrue(kids['safe_search']['enabled'])
                self.assertTrue(kids['safe_search']['youtube'])
                self.assertTrue(kids['safe_search']['google'])
                self.assertEqual(kids['blocked_services'], [])

                self.assertEqual(out['p_strict_obj']['blocked_services'], ['tiktok', 'roblox'])
                self.assertEqual(out['p_strict_arr_obj'], ['discord', 'reddit'])
                self.assertEqual(out['p_strict_arr_str'], ['instagram', 'twitch'])
                self.assertEqual(out['p_strict_fallback'],
                                 ['tiktok', 'instagram', 'snapchat', 'twitch', 'discord', 'reddit', 'roblox'])


@unittest.skipUnless(BUILDS_WITH_SOCKET, 'ucode runtime with fs.so and socket.so not found')
class MembersAdguardHttpAndRpcdTest(unittest.TestCase):
    _make_harness = MembersCliAndRpcdTest._make_harness
    def test_sync_reconcile_preservation_and_cleanup_over_real_http(self):
        for exe in BUILDS_WITH_SOCKET:
            with self.subTest(ucode=str(exe)), tempfile.TemporaryDirectory() as tmp:
                srv = start_fake_adguard(self)
                user_client = {
                    'name': 'Living Room TV',
                    'ids': ['00:99:88:77:66:55'],
                    'use_global_settings': True,
                    'filtering_enabled': False,
                    'safebrowsing_enabled': False,
                    'parental_enabled': False,
                    'safe_search': {'enabled': False},
                    'use_global_blocked_services': True,
                    'blocked_services': [],
                }
                stale_managed = {
                    'name': 'easywrt-member:m_orphan',
                    'ids': ['00:11:22:33:44:99'],
                    'use_global_settings': False,
                    'filtering_enabled': True,
                    'safebrowsing_enabled': True,
                    'parental_enabled': False,
                    'safe_search': {'enabled': False},
                    'use_global_blocked_services': False,
                    'blocked_services': [],
                }
                srv.clients = [copy.deepcopy(user_client), copy.deepcopy(stale_managed)]

                opts = write_adguard_env(Path(tmp), srv.server_port)
                opts['skip_perm_check'] = True

                code1 = f'''
import * as ag from 'cortex.members_adguard';
const opts = {json.dumps(opts)};
const members = [
	{{ id: 'bob', dns_preset: 'kids', macs: ['00:11:22:33:44:01'] }},
	{{ id: 'zoe', dns_preset: 'strict', macs: ['00:11:22:33:44:02', '00:11:22:33:44:03'] }},
	{{ id: 'guest', dns_preset: 'off', macs: ['00:11:22:33:44:04'] }},
	{{ id: 'nomac', dns_preset: 'kids', macs: [] }},
];
const p = ag.probe(opts);
const s1 = ag.sync_members(members, opts);
const s2 = ag.sync_members(members, opts);
print(sprintf('%J', {{ p, s1, s2 }}));
'''
                r1 = run_ucode_expr(exe, code1)
                self.assertEqual(r1.returncode, 0, r1.stderr)
                out1 = json.loads(r1.stdout)
                self.assertEqual(out1['p'], {'installed': True, 'paired': True, 'available': True})
                self.assertEqual(out1['s1'], {
                    'installed': True, 'paired': True, 'available': True, 'synced': True,
                    'added': 2, 'updated': 0, 'deleted': 1, 'preserved': 1,
                })
                self.assertEqual(out1['s2'], {
                    'installed': True, 'paired': True, 'available': True, 'synced': True,
                    'added': 0, 'updated': 0, 'deleted': 0, 'preserved': 1,
                })
                names = [c['name'] for c in srv.clients]
                self.assertIn('Living Room TV', names)
                self.assertIn('easywrt-member:bob', names)
                self.assertIn('easywrt-member:zoe', names)
                self.assertNotIn('easywrt-member:m_orphan', names)
                self.assertNotIn('easywrt-member:guest', names)
                self.assertNotIn('easywrt-member:nomac', names)

                zoe = [c for c in srv.clients if c['name'] == 'easywrt-member:zoe'][0]
                self.assertEqual(zoe['blocked_services'], ['tiktok', 'instagram', 'discord', 'roblox'])

                # Reassign MAC 00:11:22:33:44:02 from zoe to bob (alphabetically earlier!)
                # and verify 404 catalog falls back to curated strict list
                srv.catalog = None
                code2 = f'''
import * as ag from 'cortex.members_adguard';
const opts = {json.dumps(opts)};
const members = [
	{{ id: 'bob', dns_preset: 'standard', macs: ['00:11:22:33:44:01', '00:11:22:33:44:02'] }},
	{{ id: 'zoe', dns_preset: 'strict', macs: ['00:11:22:33:44:03'] }},
];
print(sprintf('%J', ag.sync_members(members, opts)));
'''
                r2 = run_ucode_expr(exe, code2)
                self.assertEqual(r2.returncode, 0, r2.stderr)
                out2 = json.loads(r2.stdout)
                self.assertTrue(out2['synced'])
                self.assertEqual(out2['updated'], 2)
                zoe2 = [c for c in srv.clients if c['name'] == 'easywrt-member:zoe'][0]
                self.assertEqual(zoe2['blocked_services'],
                                 ['tiktok', 'instagram', 'snapchat', 'twitch', 'discord', 'reddit', 'roblox'])
                bob2 = [c for c in srv.clients if c['name'] == 'easywrt-member:bob'][0]
                self.assertEqual(bob2['ids'], ['00:11:22:33:44:01', '00:11:22:33:44:02'])
                self.assertFalse(bob2['parental_enabled'])

                # Reset bob to off and remove all MACs from zoe -> both managed deleted, TV preserved
                code3 = f'''
import * as ag from 'cortex.members_adguard';
const opts = {json.dumps(opts)};
const members = [
	{{ id: 'bob', dns_preset: 'off', macs: ['00:11:22:33:44:01'] }},
	{{ id: 'zoe', dns_preset: 'strict', macs: [] }},
];
print(sprintf('%J', ag.sync_members(members, opts)));
'''
                r3 = run_ucode_expr(exe, code3)
                self.assertEqual(r3.returncode, 0, r3.stderr)
                out3 = json.loads(r3.stdout)
                self.assertTrue(out3['synced'])
                self.assertEqual(out3['deleted'], 2)
                self.assertEqual(out3['preserved'], 1)
                self.assertEqual([c['name'] for c in srv.clients], ['Living Room TV'])

                # Add one managed client back, then run cleanup_all -> removes only managed
                code4 = f'''
import * as ag from 'cortex.members_adguard';
const opts = {json.dumps(opts)};
ag.sync_members([{{ id: 'kid', dns_preset: 'kids', macs: ['00:11:22:33:44:01'] }}], opts);
print(sprintf('%J', ag.cleanup_all(opts)));
'''
                r4 = run_ucode_expr(exe, code4)
                self.assertEqual(r4.returncode, 0, r4.stderr)
                out4 = json.loads(r4.stdout)
                self.assertEqual(out4, {
                    'installed': True, 'paired': True, 'available': True,
                    'cleaned': True, 'deleted': 1, 'preserved': 1,
                })
                self.assertEqual(srv.clients, [user_client])

    def test_rpcd_and_cli_integration_online_and_resilient_on_failures(self):
        for exe in BUILDS_WITH_SOCKET:
            with self.subTest(ucode=str(exe)), tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                h = self._make_harness(base)
                srv = start_fake_adguard(self)
                srv.clients = [{
                    'name': 'User Manual Client',
                    'ids': ['00:99:88:77:66:55'],
                    'use_global_settings': True,
                    'filtering_enabled': True,
                    'safebrowsing_enabled': False,
                    'parental_enabled': False,
                    'safe_search': {'enabled': False},
                    'use_global_blocked_services': True,
                    'blocked_services': [],
                }]
                ag_paths = write_adguard_env(base / 'ag', srv.server_port)

                cli_wrap = base / 'cli-wrap.sh'
                cli_wrap.write_text(
                    '#!/bin/sh\n'
                    f'exec "{exe}" -L "{exe.parent}/*.so" -L "{h["lib_dir"]}/*.uc" '
                    f'-L "{OVERLAY / "usr/share/ucode"}/*.uc" -- "{CLI}" "$@" '
                    f'--nft-bin "{h["fake_nft"]}" --ip-bin "{h["fake_ip"]}" '
                    f'--logger-bin "{h["fake_logger"]}" --conntrack "{h["flush_file"]}" '
                    f'--state-dir "{h["state_dir"]}" --crontab "{h["crontab"]}" --install "{h["fake_install"]}" '
                    f'--lockdir "{h["lockdir"]}" --sys-net "{h["sys_net"]}" '
                    f'--aps-dir "{h["aps_dir"]}" --aps-cache "{h["aps_cache"]}" '
                    f'--lock-path "{h["lock_path"]}" --time 1704621600 --no-cron-init '
                    f'--adguard-config "{ag_paths["config_path"]}" '
                    f'--adguard-access-dir "{ag_paths["access_dir"]}" '
                    f'--adguard-bin "{ag_paths["adguard_bin"]}" '
                    f'--adguard-init "{ag_paths["adguard_init"]}" '
                    '--adguard-skip-perm\n'
                )
                cli_wrap.chmod(0o755)

                rpcd_copy = base / 'rpcd.uc'
                rpcd_src = RPCD.read_text()
                for old, new in [
                    ("'/etc/config/easywrt-members'", repr(str(h['uci_dir'] / 'easywrt-members'))),
                    ("'/usr/sbin/easywrt-members'", repr(str(cli_wrap))),
                    ("'/etc/init.d/cron'", repr(str(h['fake_cron']))),
                    ('const CRONTAB = mem.CRONTAB;', f'const CRONTAB = {str(h["crontab"])!r};'),
                    ("'/usr/bin/logger'", repr(str(h['fake_logger']))),
                    ("'/sys/class/net'", repr(str(h['sys_net']))),
                    ("'/etc/easywrt-aps'", repr(str(h['aps_dir']))),
                    ("'/tmp/easywrt-aps'", repr(str(h['aps_cache']))),
                    ("'/proc/net/arp'", repr(str(h['arp']))),
                    ("'/etc/adguardhome/adguardhome.yaml'", repr(ag_paths['config_path'])),
                    ("'/etc/easywrt-protection'", repr(ag_paths['access_dir'])),
                    ("'/usr/bin/AdGuardHome'", repr(ag_paths['adguard_bin'])),
                    ("'/etc/init.d/adguardhome'", repr(ag_paths['adguard_init'])),
                    ('const ADGUARD_SKIP_PERM = false;', 'const ADGUARD_SKIP_PERM = true;'),
                    ('mem.acquire_lock()', f'mem.acquire_lock({str(h["lock_path"])!r})'),
                ]:
                    self.assertIn(old, rpcd_src)
                    rpcd_src = rpcd_src.replace(old, new)
                rpcd_copy.write_text(rpcd_src)

                env = {
                    'TZ': 'UTC',
                    'MEMBERS_UCI_DIR': str(h['uci_dir']),
                    'MEMBERS_TEST_TIME': '1704621600',
                    'FAKE_NFT_LOG': str(h['nft_log']),
                    'FAKE_LOGGER_LOG': str(h['logger_log']),
                }

                driver = base / 'run_rpcd.uc'
                driver.write_text(f'''
const obj = loadfile({json.dumps(str(rpcd_copy))})();
const api = obj['easywrt.members'];
function call(method, args) {{ return api[method].call({{ args: args ?? {{}} }}); }}
const out = {{}};
out.list0 = call('list', {{}});
out.status0 = call('status', {{}});
out.save_kids = call('save', {{
	name: 'Kids', kind: 'child', dns_preset: 'kids',
	macs: ['00:11:22:33:44:01'],
	schedules: [{{ enabled: true, label: 'Bedtime', days: [0, 1, 2, 3, 4], pause_start: '21:00', pause_end: '07:00' }}]
}});
out.save_keep_preset = call('save', {{
	id: out.save_kids.member.id, name: 'Kids', kind: 'child',
	macs: ['00:11:22:33:44:01', '00:11:22:33:44:02'],
	schedules: [{{ enabled: true, label: 'Bedtime', days: [0, 1, 2, 3, 4], pause_start: '21:00', pause_end: '07:00' }}]
}});
out.save_bad = call('save', {{ name: 'Bad', kind: 'child', dns_preset: 'bogus', macs: [] }});
out.apply_ok = call('apply', {{}});
print(sprintf('%J', out));
''')
                r = run_ucode_script(exe, driver, extra_lib=h['lib_dir'], env=env)
                self.assertEqual(r.returncode, 0, r.stderr)
                out = json.loads(r.stdout)

                self.assertEqual(out['list0']['adguard'], {'installed': True, 'paired': True, 'available': True})
                self.assertEqual(out['status0']['adguard'], {'installed': True, 'paired': True, 'available': True})
                self.assertTrue(out['save_kids']['ok'])
                self.assertEqual(out['save_kids']['member']['dns_preset'], 'kids')
                self.assertTrue(out['save_kids']['adguard_sync']['synced'])
                self.assertEqual(out['save_kids']['adguard_sync']['added'], 1)
                self.assertEqual(out['save_kids']['adguard_sync']['preserved'], 1)

                self.assertTrue(out['save_keep_preset']['ok'])
                self.assertEqual(out['save_keep_preset']['member']['dns_preset'], 'kids')
                self.assertEqual(out['save_keep_preset']['adguard_sync']['updated'], 1)

                self.assertFalse(out['save_bad']['ok'])
                self.assertEqual(out['save_bad']['field'], 'dns_preset')
                self.assertTrue(out['apply_ok']['ok'])
                self.assertTrue(out['apply_ok']['adguard_sync']['synced'])

                uci_text = (h['uci_dir'] / 'easywrt-members').read_text()
                self.assertIn("option dns_preset 'kids'", uci_text)

                kids_id = out['save_kids']['member']['id']
                for mode in ('http500', 'auth401', 'offline'):
                    with self.subTest(failure_mode=mode):
                        if mode == 'http500':
                            srv.force_status = 500
                            expected_err = 'rejected'
                        elif mode == 'auth401':
                            srv.force_status = 401
                            expected_err = 'auth'
                        else:
                            srv.force_status = None
                            dead_port = unused_loopback_port()
                            write_adguard_env(base / 'ag', dead_port)
                            expected_err = 'offline'

                        fail_driver = base / f'fail_{mode}.uc'
                        fail_driver.write_text(f'''
const obj = loadfile({json.dumps(str(rpcd_copy))})();
const api = obj['easywrt.members'];
function call(method, args) {{ return api[method].call({{ args: args ?? {{}} }}); }}
print(sprintf('%J', {{
	save: call('save', {{ id: {json.dumps(kids_id)}, name: 'Kids', kind: 'child', dns_preset: 'strict', macs: ['00:11:22:33:44:01'] }}),
	pause: call('pause', {{ id: {json.dumps(kids_id)}, caller_ip: '192.168.1.50' }}),
	resume: call('resume', {{ id: {json.dumps(kids_id)} }}),
	apply: call('apply', {{}}),
}}));
''')
                        rf = run_ucode_script(exe, fail_driver, extra_lib=h['lib_dir'], env=env)
                        self.assertEqual(rf.returncode, 0, rf.stderr)
                        fout = json.loads(rf.stdout)
                        self.assertTrue(fout['save']['ok'], fout['save'])
                        self.assertTrue(fout['save']['adguard_sync']['paired'])
                        self.assertFalse(fout['save']['adguard_sync']['synced'])
                        self.assertEqual(fout['save']['adguard_sync']['error'], expected_err)
                        self.assertTrue(fout['pause']['ok'], fout['pause'])
                        self.assertEqual(fout['pause']['paused_macs'], ['00:11:22:33:44:01'])
                        self.assertTrue(fout['resume']['ok'], fout['resume'])
                        self.assertEqual(fout['resume']['paused_macs'], [])
                        self.assertTrue(fout['apply']['ok'], fout['apply'])
                        self.assertEqual(fout['apply']['adguard_sync']['error'], expected_err)
                        self.assertIn('# easywrt-members', h['crontab'].read_text())

                # Verify delete still succeeds when AdGuard is offline
                del_driver = base / 'del_offline.uc'
                del_driver.write_text(f'''
const obj = loadfile({json.dumps(str(rpcd_copy))})();
const api = obj['easywrt.members'];
print(sprintf('%J', api.delete.call({{ args: {{ id: {json.dumps(kids_id)} }} }})));
''')
                rd = run_ucode_script(exe, del_driver, extra_lib=h['lib_dir'], env=env)
                self.assertEqual(rd.returncode, 0, rd.stderr)
                dout = json.loads(rd.stdout)
                self.assertTrue(dout['ok'])
                self.assertTrue(dout['deleted'])
                self.assertFalse(dout['adguard_sync']['synced'])

                # Restore live AdGuard port and verify CLI adguard-cleanup removes managed & keeps user client
                srv.force_status = None
                write_adguard_env(base / 'ag', srv.server_port)
                rc = subprocess.run([str(cli_wrap), 'adguard-cleanup'], capture_output=True, text=True, env=env)
                self.assertEqual(rc.returncode, 0, rc.stderr)
                cout = json.loads(rc.stdout)
                self.assertTrue(cout['ok'])
                self.assertEqual(cout['adguard_cleanup']['deleted'], 1)
                self.assertEqual(cout['adguard_cleanup']['preserved'], 1)
                self.assertEqual([c['name'] for c in srv.clients], ['User Manual Client'])


if __name__ == '__main__':
    unittest.main()
