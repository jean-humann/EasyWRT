"""Comprehensive tests for easywrt-addon-admins backend, RBAC roles, and lifecycle hook."""
import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
OVERLAY = ROOT / 'overlay'
CORTEX_DIR = OVERLAY / 'usr/share/ucode/cortex'
RPCD_PLUGIN = OVERLAY / 'usr/share/rpcd/ucode/easywrt-admins.uc'
HOOK = ROOT / 'packaging/pilot/admins-hook.sh'
HOOK_LIB = ROOT / 'packaging/pilot/hook-lib.sh'


def discover_ucode_builds():
    found = []
    seen = set()
    env_bin = os.environ.get('UCODE_BIN')
    if env_bin:
        p = Path(env_bin)
        if p.is_file():
            rp = p.resolve()
            seen.add(rp)
            found.append(p)
    for pattern in ('.work/ctest*/ucode', '.work/ucode-src/build/ucode'):
        for p in sorted(ROOT.glob(pattern)):
            if p.is_file() and (p.parent / 'fs.so').exists():
                rp = p.resolve()
                if rp not in seen:
                    seen.add(rp)
                    found.append(p)
    sys_ucode = shutil.which('ucode')
    if sys_ucode:
        p = Path(sys_ucode)
        rp = p.resolve()
        if rp not in seen:
            seen.add(rp)
            found.append(p)
    return found


BUILDS = discover_ucode_builds()

HARNESS_PRELUDE = r'''
import * as admins from 'cortex.admins';

function fake_crypt(pw, salt) {
	if (type(pw) != 'string' || type(salt) != 'string')
		return null;
	let m = match(salt, /^(\$[0-9a-z]+\$[^$]+\$)/);
	let prefix = m ? m[1] : salt;
	return prefix + admins.sha256_hex(prefix + ':' + pw);
}

function make_store(initial) {
	let data = {};
	for (let cfg, secs in (initial ?? {})) {
		data[cfg] = [];
		for (let sec in secs) {
			let copy = {};
			for (let k, v in sec)
				copy[k] = type(v) == 'array' ? [ ...v ] : v;
			push(data[cfg], copy);
		}
	}
	let seq = 100;
	let committed = [];
	function copy_cfg(cfg) {
		let out = [];
		for (let sec in (data[cfg] ?? [])) {
			let c = {};
			for (let k, v in sec)
				c[k] = type(v) == 'array' ? [ ...v ] : v;
			push(out, c);
		}
		return out;
	}
	let snapshot = {};
	for (let cfg in data)
		snapshot[cfg] = copy_cfg(cfg);
	function ensure_cfg(cfg) {
		data[cfg] ??= [];
		return data[cfg];
	}
	function find_sec(cfg, name) {
		for (let s in ensure_cfg(cfg))
			if (s['.name'] == name) return s;
		return null;
	}
	let fail_commit = { cfg: null };
	let api = {
		data,
		committed,
		fail_commit_box: fail_commit,
		cursor: () => ({
			foreach: (cfg, stype, cb) => {
				for (let s in [ ...ensure_cfg(cfg) ])
					if (!stype || s['.type'] == stype)
						cb({ ...s });
			},
			get: (cfg, name, opt) => {
				let s = find_sec(cfg, name);
				if (!s) return null;
				return opt != null ? s[opt] : s['.type'];
			},
			get_all: (cfg, name) => {
				let s = find_sec(cfg, name);
				return s ? { ...s } : null;
			},
			add: (cfg, stype) => {
				let name = 'cfg' + (seq++);
				push(ensure_cfg(cfg), { '.name': name, '.type': stype });
				return name;
			},
			set: (cfg, name, opt, val) => {
				if (val == null) {
					let s = find_sec(cfg, name);
					if (!s) {
						s = { '.name': name, '.type': opt };
						push(ensure_cfg(cfg), s);
					} else {
						s['.type'] = opt;
					}
					return true;
				}
				let s = find_sec(cfg, name);
				if (!s) return false;
				s[opt] = type(val) == 'array' ? [ ...val ] : val;
				return true;
			},
			delete: (cfg, name, opt) => {
				let arr = ensure_cfg(cfg);
				for (let i = 0; i < length(arr); i++) {
					if (arr[i]['.name'] != name) continue;
					if (opt != null) {
						delete arr[i][opt];
					} else {
						splice(arr, i, 1);
					}
					return true;
				}
				return false;
			},
			revert: (cfg) => {
				data[cfg] = [];
				for (let sec in (snapshot[cfg] ?? [])) {
					let c = {};
					for (let k, v in sec)
						c[k] = type(v) == 'array' ? [ ...v ] : v;
					push(data[cfg], c);
				}
				return true;
			},
			commit: (cfg) => {
				if (fail_commit.cfg == cfg) return false;
				snapshot[cfg] = copy_cfg(cfg);
				push(committed, cfg);
				return true;
			}
		})
	};
	return api;
}

function make_env(opts) {
	opts ??= {};
	let store = make_store(opts.uci ?? {
		rpcd: [
			{ '.name': 'root_login', '.type': 'login', username: 'root', password: '$p$root', read: [ '*' ], write: [ '*' ] }
		],
		'easywrt-admins': []
	});
	let shadow = opts.shadow ?? {
		root: { pwdp: fake_crypt('RootPass123!', '$6$rootsalt00000001$') }
	};
	let sessions = opts.sessions ?? {
		'sid_root_main_000000000000000001': { timeout: 3600, expires: 3500, data: { username: 'root' } }
	};
	let destroyed = [];
	let reloads = 0;
	let dropbear_reloads = 0;
	let chmods = [];
	let audits = [];
	let sys_pw = [];
	let rand_counter = 0;

	let deps = {
		cursor: store.cursor,
		crypt: fake_crypt,
		getspnam: (u) => shadow[u] ?? null,
		urandom: (n) => {
			rand_counter++;
			let s = '';
			for (let i = 0; i < n; i++)
				s += chr((i * 7 + rand_counter * 13) & 0xff);
			return s;
		},
		ubus_call: (obj, method, params) => {
			if (obj == 'session' && method == 'get') {
				let s = sessions[params?.ubus_rpc_session];
				if (!s) return null;
				return { values: { username: s.data?.username } };
			}
			if (obj == 'session' && method == 'list') {
				let copy = {};
				for (let k, v in sessions) copy[k] = v;
				return copy;
			}
			if (obj == 'session' && method == 'destroy') {
				let target = params?.ubus_rpc_session;
				push(destroyed, target);
				delete sessions[target];
				return {};
			}
			return null;
		},
		set_system_password: (u, pw) => {
			push(sys_pw, { user: u, ok: true });
			shadow[u] = { pwdp: fake_crypt(pw, '$6$newsalt000000001$') };
			return true;
		},
		reload_rpcd: () => { reloads++; },
		reload_dropbear: () => {
			dropbear_reloads++;
			if (opts.dropbear_reload_results) {
				let idx = dropbear_reloads - 1;
				return idx < length(opts.dropbear_reload_results) ? opts.dropbear_reload_results[idx] !== false : true;
			}
			return opts.dropbear_reload_ok !== false;
		},
		interface_status: opts.interface_status ?? ((name) => {
			let sec = null;
			for (let s in (store.data.network ?? []))
				if (s['.name'] == name)
					sec = s;
			if (!sec)
				return null;
			let devs = [];
			if (type(sec.device) == 'string' && length(sec.device))
				push(devs, sec.device);
			if (type(sec.ifname) == 'string' && length(sec.ifname))
				push(devs, sec.ifname);
			if (type(sec.type) == 'string' && sec.type == 'bridge')
				push(devs, 'br-' + name);
			if (!length(devs))
				return null;
			return { up: true, 'ipv4-address': [ { address: '192.168.1.1', mask: 24 } ] };
		}),
		dropbear_installed: opts.dropbear_installed ?? true,
		authorized_keys_path: opts.authorized_keys_path ?? '/nonexistent/authorized_keys',
		authorized_keys_uid: opts.authorized_keys_uid ?? 0,
		dropbear_key_types: opts.dropbear_key_types ?? {
			'ssh-ed25519': true, 'ssh-rsa': true,
			'ecdsa-sha2-nistp256': true, 'ecdsa-sha2-nistp384': true, 'ecdsa-sha2-nistp521': true,
			'sk-ssh-ed25519@openssh.com': true, 'sk-ecdsa-sha2-nistp256@openssh.com': true
		},
		chmod_config: (path) => { push(chmods, path); },
		audit: (msg) => { push(audits, msg); },
		now: () => 1700000000
	};
	return {
		store, shadow, sessions, destroyed,
		get_reloads: () => reloads,
		get_dropbear_reloads: () => dropbear_reloads,
		chmods, audits, sys_pw, deps
	};
}
'''


@unittest.skipUnless(BUILDS, 'requires local ucode with fs.so')
class AdminsBackendTest(unittest.TestCase):
    def run_ucode(self, body, exe=None, extra_modules=None):
        exe = exe or BUILDS[0]
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            mod_dir = tmp / 'modules'
            (mod_dir / 'cortex').mkdir(parents=True)
            shutil.copy2(CORTEX_DIR / 'admins.uc', mod_dir / 'cortex/admins.uc')
            if extra_modules:
                for rel, content in extra_modules.items():
                    target = mod_dir / rel
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text(content)
            script = tmp / 'run.uc'
            script.write_text(HARNESS_PRELUDE + '\n' + body + '\n')
            cmd = [str(exe)]
            if (exe.parent / 'fs.so').exists():
                cmd += ['-L', str(exe.parent / '*.so')]
            cmd += ['-L', str(mod_dir / '*.uc'), '--', str(script)]
            res = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f'ucode failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}')
            return json.loads(res.stdout)

    def test_role_acl_mappings_enforce_least_privilege(self):
        out = self.run_ucode('print(sprintf("%J", admins.ROLE_ACLS));')
        self.assertEqual(out['admin'], {'read': ['*'], 'write': ['*']})

        net = out['network_admin']
        expected_net_read = {
            'easywrt-self', 'easywrt-monitoring', 'easywrt-network', 'easywrt-wifi',
            'easywrt-vpn', 'easywrt-sqm', 'easywrt-aps', 'easywrt-profiles',
            'easywrt-protection', 'easywrt-timeline', 'easywrt-activity',
            'easywrt-analytics', 'easywrt-history', 'easywrt-traffic',
            'easywrt-notify', 'easywrt-wol', 'easywrt-members',
            'cortex-chanai', 'cortex-clientid', 'cortex-latency',
            'cortex-multiwan', 'cortex-speedtest', 'luci-base',
        }
        expected_net_write = {
            'easywrt-self', 'easywrt-network', 'easywrt-wifi', 'easywrt-vpn',
            'easywrt-sqm', 'easywrt-aps', 'easywrt-profiles', 'easywrt-protection',
            'easywrt-activity', 'easywrt-notify', 'easywrt-wol', 'easywrt-members',
            'cortex-chanai', 'cortex-clientid', 'cortex-latency',
            'cortex-multiwan', 'cortex-speedtest',
        }
        self.assertEqual(set(net['read']), expected_net_read)
        self.assertEqual(set(net['write']), expected_net_write)

        forbidden_for_net = {
            'easywrt-system', 'easywrt-admins', 'easywrt-backup', 'easywrt-addons',
            'easywrt-storage', 'easywrt-cloud', 'luci-app-cortex', 'luci-mod-system', '*',
        }
        self.assertFalse(set(net['read']) & forbidden_for_net)
        self.assertFalse(set(net['write']) & forbidden_for_net)

        viewer = out['viewer']
        expected_viewer_read = {
            'easywrt-self', 'easywrt-monitoring', 'easywrt-timeline', 'easywrt-history',
            'easywrt-traffic', 'easywrt-members', 'cortex-clientid', 'cortex-latency',
            'cortex-multiwan', 'cortex-speedtest', 'luci-base',
        }
        self.assertEqual(set(viewer['read']), expected_viewer_read)
        self.assertEqual(viewer['write'], ['easywrt-self'])
        self.assertFalse(set(viewer['read']) & (forbidden_for_net | {
            'easywrt-network', 'easywrt-wifi', 'easywrt-vpn', 'easywrt-aps', 'easywrt-notify',
        }))

    def test_validation_hashing_and_constant_time_verification(self):
        out = self.run_ucode(r'''
let env = make_env();
let h = admins.hash_password('StrongPass!42', env.deps);
let sha = admins.sha256_hex('easywrt-session-ref:abc123');
print(sprintf('%J', {
	sha_abc: admins.sha256_hex('abc'),
	hash: h,
	salt_len: length(admins.make_salt(env.deps)),
	verify_ok: admins.verify_password('alice', 'StrongPass!42', { password: h }, {}, env.deps),
	verify_bad: admins.verify_password('alice', 'WrongPass!42', { password: h }, {}, env.deps),
	verify_disabled_meta: admins.verify_password('alice', 'StrongPass!42', { password: h }, { disabled: '1' }, env.deps),
	verify_disabled_bang: admins.verify_password('alice', 'StrongPass!42', { password: '!' }, {}, env.deps),
	verify_plaintext_rejected: admins.verify_password('alice', 'StrongPass!42', { password: 'StrongPass!42' }, {}, env.deps),
	verify_root_shadow_ok: admins.verify_password('root', 'RootPass123!', { password: '$p$root' }, {}, env.deps),
	verify_root_shadow_bad: admins.verify_password('root', 'WrongRoot123!', { password: '$p$root' }, {}, env.deps),
	verify_newline_rejected: admins.verify_password('alice', 'StrongPass!42\n', { password: h }, {}, env.deps),
	ct_eq: admins.ct_equal('abcdef', 'abcdef'),
	ct_neq: admins.ct_equal('abcdef', 'abcdeg'),
	ct_len: admins.ct_equal('abcdef', 'abcde'),
	ct_empty: admins.ct_equal('', ''),
	u_ok: admins.validate_username('net_admin-1', false),
	u_root_create: admins.validate_username('root', false),
	u_root_allow: admins.validate_username('root', true),
	u_upper: admins.validate_username('Alice', false),
	u_short: admins.validate_username('a', false),
	u_reserved: admins.validate_username('nobody', false),
	u_www: admins.validate_username('www-data', false),
	u_trailing_nl: admins.validate_username('alice\n', false),
	u_cr: admins.validate_username('alice\r', false),
	u_nul: admins.validate_username('alice\x00x', false),
	p_short: admins.validate_password('1234567'),
	p_ok: admins.validate_password('12345678'),
	p_long: admins.validate_password(sprintf('%129s', 'x')),
	p_nl: admins.validate_password('ValidPass1\n'),
	p_nul: admins.validate_password('ValidPass1\x00'),
	t_low: admins.validate_timeout(299),
	t_ok: admins.validate_timeout(3600),
	t_str_ok: admins.validate_timeout('300'),
	t_high: admins.validate_timeout(86401),
	t_nl: admins.validate_timeout('3600\n')
}));
''')
        self.assertEqual(out['sha_abc'], hashlib.sha256(b'abc').hexdigest())
        self.assertTrue(out['hash'].startswith('$6$'))
        self.assertEqual(out['salt_len'], 16)
        self.assertTrue(out['verify_ok'])
        self.assertFalse(out['verify_bad'])
        self.assertFalse(out['verify_disabled_meta'])
        self.assertFalse(out['verify_disabled_bang'])
        self.assertFalse(out['verify_plaintext_rejected'])
        self.assertTrue(out['verify_root_shadow_ok'])
        self.assertFalse(out['verify_root_shadow_bad'])
        self.assertFalse(out['verify_newline_rejected'])
        self.assertTrue(out['ct_eq'])
        self.assertFalse(out['ct_neq'])
        self.assertFalse(out['ct_len'])
        self.assertFalse(out['ct_empty'])
        self.assertTrue(out['u_ok']['ok'])
        self.assertFalse(out['u_root_create']['ok'])
        self.assertTrue(out['u_root_allow']['ok'])
        for k in ('u_upper', 'u_short', 'u_reserved', 'u_www', 'u_trailing_nl', 'u_cr', 'u_nul'):
            self.assertFalse(out[k]['ok'], k)
        self.assertFalse(out['p_short']['ok'])
        self.assertTrue(out['p_ok']['ok'])
        self.assertFalse(out['p_long']['ok'])
        self.assertFalse(out['p_nl']['ok'])
        self.assertFalse(out['p_nul']['ok'])
        self.assertFalse(out['t_low']['ok'])
        self.assertTrue(out['t_ok']['ok'])
        self.assertTrue(out['t_str_ok']['ok'])
        self.assertFalse(out['t_high']['ok'])
        self.assertFalse(out['t_nl']['ok'])

    def test_whoami_and_self_service_password_change(self):
        out = self.run_ucode(r'''
let env = make_env({
	sessions: {
		'sid_root_1': { timeout: 3600, expires: 3400, data: { username: 'root' } },
		'sid_root_2': { timeout: 3600, expires: 2900, data: { username: 'root' } },
		'sid_bob_1': { timeout: 3600, expires: 3100, data: { username: 'bob' } },
		'sid_bob_2': { timeout: 3600, expires: 2500, data: { username: 'bob' } }
	}
});
let created = admins.create({
	ubus_rpc_session: 'sid_root_1',
	current_password: 'RootPass123!',
	username: 'bob',
	password: 'BobOldPass1!',
	role: 'viewer',
	display_name: 'Bob Viewer'
}, env.deps);

// Spoofed username in args must be ignored; caller comes only from ubus_rpc_session.
let who_bob = admins.whoami({ ubus_rpc_session: 'sid_bob_1', username: 'root' }, env.deps);
let who_root = admins.whoami({ ubus_rpc_session: 'sid_root_1' }, env.deps);
let who_none = admins.whoami({}, env.deps);

let bad_pw = admins.change_my_password({
	ubus_rpc_session: 'sid_bob_1',
	current_password: 'WrongPassword!',
	new_password: 'BobNewPass2!'
}, env.deps);

let bob_change = admins.change_my_password({
	ubus_rpc_session: 'sid_bob_1',
	current_password: 'BobOldPass1!',
	new_password: 'BobNewPass2!'
}, env.deps);

// Verify bob's stored hash was updated and NOT plaintext.
let bob_login = null;
for (let s in env.store.data.rpcd)
	if (s.username == 'bob') bob_login = s;
let bob_new_ok = admins.verify_password('bob', 'BobNewPass2!', bob_login, {}, env.deps);
let bob_old_ok = admins.verify_password('bob', 'BobOldPass1!', bob_login, {}, env.deps);

let root_change = admins.change_my_password({
	ubus_rpc_session: 'sid_root_1',
	current_password: 'RootPass123!',
	new_password: 'RootNewPass99!'
}, env.deps);

print(sprintf('%J', {
	created_ok: created.ok,
	who_bob,
	who_root,
	who_none,
	bad_pw,
	bob_change,
	bob_hash_is_crypt: substr(bob_login.password, 0, 3) == '$6$',
	bob_new_ok,
	bob_old_ok,
	root_change,
	destroyed: env.destroyed,
	remaining_sids: keys(env.sessions),
	sys_pw: env.sys_pw,
	audits: env.audits
}));
''')
        self.assertTrue(out['created_ok'])
        self.assertEqual(out['who_bob']['username'], 'bob')
        self.assertEqual(out['who_bob']['role'], 'viewer')
        self.assertEqual(out['who_bob']['display_name'], 'Bob Viewer')
        self.assertFalse(out['who_bob']['is_root'])
        self.assertFalse(out['who_bob']['can_manage_admins'])
        self.assertEqual(out['who_bob']['session_expires'], 3100)

        self.assertEqual(out['who_root']['username'], 'root')
        self.assertTrue(out['who_root']['is_root'])
        self.assertTrue(out['who_root']['can_manage_admins'])
        self.assertFalse(out['who_none']['ok'])

        self.assertEqual(out['bad_pw'], {'ok': False, 'error': 'invalid_password'})
        self.assertEqual(out['bob_change'], {'ok': True, 'revoked_sessions': 1})
        self.assertTrue(out['bob_hash_is_crypt'])
        self.assertTrue(out['bob_new_ok'])
        self.assertFalse(out['bob_old_ok'])

        self.assertEqual(out['root_change'], {'ok': True, 'revoked_sessions': 1})
        self.assertEqual(out['destroyed'], ['sid_bob_2', 'sid_root_2'])
        self.assertEqual(set(out['remaining_sids']), {'sid_bob_1', 'sid_root_1'})
        self.assertEqual(out['sys_pw'], [{'user': 'root', 'ok': True}])
        # Passwords must never appear in audit logs.
        audit_blob = '\n'.join(out['audits'])
        for secret in ('RootPass123!', 'RootNewPass99!', 'BobOldPass1!', 'BobNewPass2!', '$6$'):
            self.assertNotIn(secret, audit_blob)

    def test_crud_step_up_anti_lockout_and_session_revocation(self):
        out = self.run_ucode(r'''
let env = make_env({
	sessions: {
		'sid_root': { timeout: 3600, expires: 3500, data: { username: 'root' } },
		'sid_alice_1': { timeout: 3600, expires: 3200, data: { username: 'alice' } },
		'sid_alice_2': { timeout: 3600, expires: 3100, data: { username: 'alice' } },
		'sid_admin2': { timeout: 3600, expires: 3000, data: { username: 'admin2' } }
	}
});

// Step-up password required for create.
let no_stepup = admins.create({
	ubus_rpc_session: 'sid_root',
	username: 'alice',
	password: 'AlicePass123!',
	role: 'network_admin'
}, env.deps);

// Create alice (network_admin) and admin2 (admin).
let c_alice = admins.create({
	ubus_rpc_session: 'sid_root',
	current_password: 'RootPass123!',
	username: 'alice',
	password: 'AlicePass123!',
	role: 'network_admin',
	display_name: 'Alice Ops'
}, env.deps);

let c_admin2 = admins.create({
	ubus_rpc_session: 'sid_root',
	current_password: 'RootPass123!',
	username: 'admin2',
	password: 'Admin2Pass123!',
	role: 'admin',
	display_name: 'Second Admin'
}, env.deps);

// Non-admin (alice) cannot call admin RPCs even directly.
let alice_list = admins.list({ ubus_rpc_session: 'sid_alice_1' }, env.deps);
let alice_create = admins.create({
	ubus_rpc_session: 'sid_alice_1',
	current_password: 'AlicePass123!',
	username: 'hacker',
	password: 'HackerPass123!',
	role: 'admin'
}, env.deps);

// Anti-lockout: root cannot be deleted, disabled, or demoted.
let del_root = admins.remove_account({
	ubus_rpc_session: 'sid_admin2',
	current_password: 'Admin2Pass123!',
	username: 'root'
}, env.deps);
let dis_root = admins.update({
	ubus_rpc_session: 'sid_admin2',
	current_password: 'Admin2Pass123!',
	username: 'root',
	disabled: true
}, env.deps);
let dem_root = admins.update({
	ubus_rpc_session: 'sid_admin2',
	current_password: 'Admin2Pass123!',
	username: 'root',
	role: 'viewer'
}, env.deps);

// Non-root admin cannot reset root's password.
let reset_root_by_admin2 = admins.reset_password({
	ubus_rpc_session: 'sid_admin2',
	current_password: 'Admin2Pass123!',
	username: 'root',
	new_password: 'HijackedRoot123!'
}, env.deps);

// Caller cannot delete, disable, or demote themselves.
let self_del = admins.remove_account({
	ubus_rpc_session: 'sid_admin2',
	current_password: 'Admin2Pass123!',
	username: 'admin2'
}, env.deps);
let self_dis = admins.update({
	ubus_rpc_session: 'sid_admin2',
	current_password: 'Admin2Pass123!',
	username: 'admin2',
	disabled: true
}, env.deps);
let self_dem = admins.update({
	ubus_rpc_session: 'sid_admin2',
	current_password: 'Admin2Pass123!',
	username: 'admin2',
	role: 'network_admin'
}, env.deps);

// Downgrading alice from network_admin -> viewer revokes all alice sessions immediately!
let downgrade_alice = admins.update({
	ubus_rpc_session: 'sid_root',
	current_password: 'RootPass123!',
	username: 'alice',
	role: 'viewer'
}, env.deps);

// Re-add an alice session and test disable + re-enable cycle.
env.sessions['sid_alice_3'] = { timeout: 3600, expires: 2800, data: { username: 'alice' } };
let disable_alice = admins.update({
	ubus_rpc_session: 'sid_root',
	current_password: 'RootPass123!',
	username: 'alice',
	disabled: true
}, env.deps);
let alice_rpcd_when_disabled = null;
for (let s in env.store.data.rpcd)
	if (s.username == 'alice') alice_rpcd_when_disabled = { ...s };

let reenable_alice = admins.update({
	ubus_rpc_session: 'sid_root',
	current_password: 'RootPass123!',
	username: 'alice',
	disabled: false
}, env.deps);
let alice_rpcd_when_enabled = null;
for (let s in env.store.data.rpcd)
	if (s.username == 'alice') alice_rpcd_when_enabled = { ...s };

// Reset alice's password revokes active alice session.
env.sessions['sid_alice_4'] = { timeout: 3600, expires: 2600, data: { username: 'alice' } };
let reset_alice = admins.reset_password({
	ubus_rpc_session: 'sid_root',
	current_password: 'RootPass123!',
	username: 'alice',
	new_password: 'AliceReset99!'
}, env.deps);

// List accounts must NOT leak password hashes or saved_password.
let listed = admins.list({ ubus_rpc_session: 'sid_root' }, env.deps);

// Delete alice revokes any remaining sessions and removes from both configs.
env.sessions['sid_alice_5'] = { timeout: 3600, expires: 2400, data: { username: 'alice' } };
let del_alice = admins.remove_account({
	ubus_rpc_session: 'sid_root',
	current_password: 'RootPass123!',
	username: 'alice'
}, env.deps);

print(sprintf('%J', {
	no_stepup, c_alice, c_admin2,
	alice_list, alice_create,
	del_root, dis_root, dem_root,
	reset_root_by_admin2,
	self_del, self_dis, self_dem,
	downgrade_alice,
	disable_alice,
	alice_rpcd_when_disabled,
	reenable_alice,
	alice_rpcd_when_enabled_has_hash: substr(alice_rpcd_when_enabled.password, 0, 3) == '$6$',
	alice_verify_after_reenable: admins.verify_password('alice', 'AlicePass123!', alice_rpcd_when_enabled, {}, env.deps),
	reset_alice,
	listed,
	del_alice,
	destroyed: env.destroyed,
	reloads: env.get_reloads(),
	chmods: env.chmods
}));
''')
        self.assertEqual(out['no_stepup'], {'ok': False, 'error': 'invalid_password'})
        self.assertTrue(out['c_alice']['ok'])
        self.assertTrue(out['c_admin2']['ok'])
        self.assertEqual(out['alice_list'], {'ok': False, 'error': 'forbidden'})
        self.assertEqual(out['alice_create'], {'ok': False, 'error': 'forbidden'})
        self.assertEqual(out['del_root'], {'ok': False, 'error': 'root_immutable'})
        self.assertEqual(out['dis_root'], {'ok': False, 'error': 'root_immutable'})
        self.assertEqual(out['dem_root'], {'ok': False, 'error': 'root_immutable'})
        self.assertEqual(out['reset_root_by_admin2'], {'ok': False, 'error': 'forbidden_root_reset'})
        self.assertEqual(out['self_del'], {'ok': False, 'error': 'cannot_delete_self'})
        self.assertEqual(out['self_dis'], {'ok': False, 'error': 'cannot_disable_self'})
        self.assertEqual(out['self_dem'], {'ok': False, 'error': 'cannot_demote_self'})

        self.assertTrue(out['downgrade_alice']['ok'])
        self.assertEqual(out['downgrade_alice']['revoked_sessions'], 2)
        self.assertTrue(out['disable_alice']['ok'])
        self.assertEqual(out['disable_alice']['revoked_sessions'], 1)
        self.assertEqual(out['alice_rpcd_when_disabled']['password'], '!')
        self.assertEqual(out['alice_rpcd_when_disabled']['write'], ['easywrt-self'])
        self.assertTrue(out['reenable_alice']['ok'])
        self.assertTrue(out['alice_rpcd_when_enabled_has_hash'])
        self.assertTrue(out['alice_verify_after_reenable'])
        self.assertEqual(out['reset_alice'], {'ok': True, 'revoked_sessions': 1})
        self.assertEqual(out['del_alice'], {'ok': True, 'revoked_sessions': 1})

        listed_str = json.dumps(out['listed'])
        self.assertNotIn('$6$', listed_str)
        self.assertNotIn('saved_password', listed_str)
        self.assertNotIn('password', listed_str)
        self.assertGreater(out['reloads'], 0)
        self.assertIn('/etc/config/easywrt-admins', out['chmods'])
        self.assertIn('/etc/config/rpcd', out['chmods'])

    def test_last_active_admin_protected_when_root_locked(self):
        out = self.run_ucode(r'''
let env = make_env({
	uci: {
		rpcd: [
			{ '.name': 'root_login', '.type': 'login', username: 'root', password: '!', read: [ '*' ], write: [ '*' ] },
			{ '.name': 'adm_login', '.type': 'login', username: 'soleadmin', password: fake_crypt('SolePass123!', '$6$solesalt00000001$'), read: [ '*' ], write: [ '*' ] }
		],
		'easywrt-admins': [
			{ '.name': 'm1', '.type': 'account', username: 'soleadmin', role: 'admin', disabled: '0' }
		]
	},
	sessions: {
		'sid_root_bypass': { timeout: 3600, expires: 3500, data: { username: 'root' } },
		'sid_sole': { timeout: 3600, expires: 3500, data: { username: 'soleadmin' } }
	}
});
// Locked root cannot manage admins.
let locked_root_list = admins.list({ ubus_rpc_session: 'sid_root_bypass' }, env.deps);

// Add a second admin temporarily so we can test deleting/demoting the last admin via another route:
// soleadmin cannot self-demote, and even if root is locked, a second disabled admin does NOT count as active!
let add_dis = admins.create({
	ubus_rpc_session: 'sid_sole',
	current_password: 'SolePass123!',
	username: 'backupadm',
	password: 'BackupPass123!',
	role: 'admin'
}, env.deps);
let dis_backup = admins.update({
	ubus_rpc_session: 'sid_sole',
	current_password: 'SolePass123!',
	username: 'backupadm',
	disabled: true
}, env.deps);
// Now only soleadmin is active. Test an active-count guard directly by making a second caller session for backupadm?
// Wait: backupadm is disabled so blocked; let's verify soleadmin + backupadm active -> can disable backupadm ->
// cannot disable/demote soleadmin!
let self_dem = admins.update({
	ubus_rpc_session: 'sid_sole',
	current_password: 'SolePass123!',
	username: 'soleadmin',
	role: 'viewer'
}, env.deps);

// Also verify last_admin when an admin caller tries to demote/delete another account when only 1 active admin exists
// (e.g. a legacy root with locked rpcd vs sole active admin):
let env2 = make_env({
	uci: {
		rpcd: [
			{ '.name': 'root_login', '.type': 'login', username: 'root', password: '$p$root', read: [ '*' ], write: [ '*' ] },
			{ '.name': 'a1', '.type': 'login', username: 'alpha', password: fake_crypt('AlphaPass123!', '$6$alphasalt0000001$'), read: [ '*' ], write: [ '*' ] }
		],
		'easywrt-admins': [
			{ '.name': 'm1', '.type': 'account', username: 'alpha', role: 'admin', disabled: '0' }
		]
	},
	sessions: {
		'sid_root': { timeout: 3600, expires: 3500, data: { username: 'root' } }
	}
});
// With root active (2 admins), root CAN demote alpha.
let dem_ok = admins.update({
	ubus_rpc_session: 'sid_root',
	current_password: 'RootPass123!',
	username: 'alpha',
	role: 'network_admin'
}, env2.deps);

print(sprintf('%J', { locked_root_list, add_dis, dis_backup, self_dem, dem_ok }));
''')
        self.assertEqual(out['locked_root_list'], {'ok': False, 'error': 'forbidden'})
        self.assertTrue(out['add_dis']['ok'])
        self.assertTrue(out['dis_backup']['ok'])
        self.assertEqual(out['self_dem'], {'ok': False, 'error': 'cannot_demote_self'})
        self.assertTrue(out['dem_ok']['ok'])

    def test_sessions_opaque_refs_revoke_and_timeout(self):
        out = self.run_ucode(r'''
let secret_sid_1 = 'a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4';
let secret_sid_2 = 'ff00ee11dd22cc33bb44aa5599668877';
let secret_sid_3 = '11223344556677889900aabbccddeeff';
let env = make_env({
	sessions: {
		[secret_sid_1]: { timeout: 3600, expires: 3500, data: { username: 'root' } },
		[secret_sid_2]: { timeout: 3600, expires: 2400, data: { username: 'alice' } },
		[secret_sid_3]: { timeout: 3600, expires: 1200, data: { username: 'bob' } },
		'00000000000000000000000000000000': { timeout: 0, expires: 0, data: {} }
	}
});
let s1 = admins.sessions({ ubus_rpc_session: secret_sid_1 }, env.deps);

let cur_ref = null, alice_ref = null;
for (let row in s1.sessions) {
	if (row.is_current) cur_ref = row.session_ref;
	if (row.username == 'alice') alice_ref = row.session_ref;
}

let revoke_cur_blocked = admins.revoke_session({ ubus_rpc_session: secret_sid_1, session_ref: cur_ref }, env.deps);
let revoke_bad_ref = admins.revoke_session({ ubus_rpc_session: secret_sid_1, session_ref: 'bad-ref' }, env.deps);
let revoke_alice = admins.revoke_session({ ubus_rpc_session: secret_sid_1, session_ref: alice_ref }, env.deps);
let revoke_others = admins.revoke_other_sessions({ ubus_rpc_session: secret_sid_1 }, env.deps);

let timeout_bad = admins.set_timeout({ ubus_rpc_session: secret_sid_1, timeout: 60 }, env.deps);
let timeout_ok = admins.set_timeout({ ubus_rpc_session: secret_sid_1, timeout: 1800 }, env.deps);
let listed_after = admins.list({ ubus_rpc_session: secret_sid_1 }, env.deps);

print(sprintf('%J', {
	s1,
	revoke_cur_blocked,
	revoke_bad_ref,
	revoke_alice,
	revoke_others,
	destroyed: env.destroyed,
	remaining_sids: keys(env.sessions),
	timeout_bad,
	timeout_ok,
	session_timeout: listed_after.session_timeout,
	root_timeout: env.store.data.rpcd[0].timeout
}));
''')
        serialized = json.dumps(out['s1'])
        for raw_sid in (
            'a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4',
            'ff00ee11dd22cc33bb44aa5599668877',
            '11223344556677889900aabbccddeeff',
        ):
            self.assertNotIn(raw_sid, serialized)
            self.assertNotIn(raw_sid[:12], serialized)
        self.assertTrue(out['s1']['ok'])
        self.assertEqual(len(out['s1']['sessions']), 3)
        for row in out['s1']['sessions']:
            self.assertRegex(row['session_ref'], r'^s_[0-9a-f]{16}$')
            self.assertNotIn('ubus_rpc_session', row)

        self.assertEqual(out['revoke_cur_blocked'], {'ok': False, 'error': 'cannot_revoke_current'})
        self.assertEqual(out['revoke_bad_ref'], {'ok': False, 'error': 'invalid_session_ref'})
        self.assertEqual(out['revoke_alice'], {'ok': True, 'revoked': 1})
        self.assertEqual(out['revoke_others'], {'ok': True, 'revoked': 1})
        self.assertEqual(out['destroyed'], [
            'ff00ee11dd22cc33bb44aa5599668877',
            '11223344556677889900aabbccddeeff',
        ])
        self.assertIn('a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4', out['remaining_sids'])
        self.assertEqual(out['timeout_bad'], {'ok': False, 'error': 'invalid_timeout'})
        self.assertEqual(out['timeout_ok'], {'ok': True, 'timeout': 1800})
        self.assertEqual(out['session_timeout'], 1800)
        self.assertEqual(out['root_timeout'], '1800')

    def test_audit_log_emits_sanitized_events_without_secrets(self):
        out = self.run_ucode(r'''
let secret_sid_root = 'a1b2c3d4e5f60718293a4b5c6d7e8f90';
let secret_sid_alice_1 = '11223344556677889900aabbccddeeff';
let secret_sid_alice_2 = 'ffeeddccbbaa00998877665544332211';
let secret_sid_bob = '0f1e2d3c4b5a69788796a5b4c3d2e1f0';
let env = make_env({
	sessions: {
		[secret_sid_root]: { timeout: 3600, expires: 3500, data: { username: 'root' } },
		[secret_sid_alice_1]: { timeout: 3600, expires: 3000, data: { username: 'alice' } },
		[secret_sid_alice_2]: { timeout: 3600, expires: 2500, data: { username: 'alice' } },
		[secret_sid_bob]: { timeout: 3600, expires: 2000, data: { username: 'bob' } }
	}
});
let logged = [];
let deps = { ...env.deps, audit_log: (msg) => { push(logged, msg); } };
delete deps.audit;

admins.create({
	ubus_rpc_session: secret_sid_root,
	current_password: 'RootPass123!',
	username: 'alice',
	password: 'AliceSecretPassword99!',
	role: 'network_admin',
	display_name: "Alice\nOps\r\x1b[31m"
}, deps);

admins.update({
	ubus_rpc_session: secret_sid_root,
	current_password: 'RootPass123!',
	username: 'alice',
	role: 'viewer',
	display_name: 'Alice Viewer'
}, deps);

env.sessions[secret_sid_alice_1] = { timeout: 3600, expires: 3000, data: { username: 'alice' } };
env.sessions[secret_sid_alice_2] = { timeout: 3600, expires: 2500, data: { username: 'alice' } };

admins.change_my_password({
	ubus_rpc_session: secret_sid_alice_1,
	current_password: 'AliceSecretPassword99!',
	new_password: 'AliceNextPassword88!'
}, deps);

admins.reset_password({
	ubus_rpc_session: secret_sid_root,
	current_password: 'RootPass123!',
	username: 'alice',
	new_password: 'AliceResetPassword77!'
}, deps);

env.sessions[secret_sid_alice_1] = { timeout: 3600, expires: 3000, data: { username: 'alice' } };
let sres = admins.sessions({ ubus_rpc_session: secret_sid_root }, deps);
let alice_ref = null;
for (let row in sres.sessions)
	if (row.username == 'alice') alice_ref = row.session_ref;

admins.revoke_session({
	ubus_rpc_session: secret_sid_root,
	session_ref: alice_ref
}, deps);

admins.revoke_other_sessions({
	ubus_rpc_session: secret_sid_root
}, deps);

admins.set_timeout({
	ubus_rpc_session: secret_sid_root,
	timeout: 1800
}, deps);

admins.remove_account({
	ubus_rpc_session: secret_sid_root,
	current_password: 'RootPass123!',
	username: 'alice'
}, deps);

print(sprintf('%J', { logged, alice_ref }));
''')
        logged = out['logged']
        self.assertEqual(logged, [
            'account_created actor=root target=alice role=network_admin',
            'account_updated actor=root target=alice role=viewer disabled=0 changed=role,display_name revoked=2',
            'password_changed actor=alice target=alice mode=self revoked=1',
            'password_changed actor=root target=alice mode=reset revoked=1',
            'session_revoked actor=root target=alice',
            'other_sessions_revoked actor=root count=1',
            'session_timeout_changed actor=root timeout=1800',
            'account_deleted actor=root target=alice revoked=0',
        ])
        blob = '\n'.join(logged)
        for secret in (
            'RootPass123!',
            'AliceSecretPassword99!',
            'AliceNextPassword88!',
            'AliceResetPassword77!',
            '$6$',
            'a1b2c3d4e5f6',
            '112233445566',
            'ffeeddccbbaa',
            '0f1e2d3c4b5a',
            out['alice_ref'],
            'ref=',
            '\r',
            '\x1b',
        ):
            self.assertNotIn(secret, blob)
    def test_step_up_password_attempts_are_rate_limited_per_account(self):
        out = self.run_ucode(r'''
let env = make_env();
let created = admins.create({
	ubus_rpc_session: 'sid_root_main_000000000000000001',
	current_password: 'RootPass123!',
	username: 'bob',
	password: 'BobPass123!',
	role: 'viewer'
}, env.deps);
let t = 1700000000;
env.deps.now = () => t;
let failures = [];
for (let i = 0; i < 5; i++)
	push(failures, admins.change_my_password({
		ubus_rpc_session: 'sid_root_main_000000000000000001',
		current_password: 'WrongPass123!',
		new_password: 'NewPass123!'
	}, env.deps));
let limited = admins.change_my_password({
	ubus_rpc_session: 'sid_root_main_000000000000000001',
	current_password: 'RootPass123!',
	new_password: 'NewPass123!'
}, env.deps);
t += 31;
let after_wait = admins.change_my_password({
	ubus_rpc_session: 'sid_root_main_000000000000000001',
	current_password: 'RootPass123!',
	new_password: 'NewPass123!'
}, env.deps);
print(sprintf('%J', { created_ok: created.ok, failures, limited, after_wait }));
''')
        self.assertTrue(out['created_ok'])
        self.assertEqual([r['error'] for r in out['failures']], ['invalid_password'] * 5)
        self.assertEqual(out['limited'], {'ok': False, 'error': 'rate_limited'})
        self.assertEqual(out['after_wait'], {'ok': True, 'revoked_sessions': 0})

    def test_rpcd_plugin_uses_deferred_ubus_without_deadlock(self):
        fake_ubus = r'''
'use strict';
let sessions = {
	'sid_root_a': { timeout: 3600, expires: 3500, data: { username: 'root' } },
	'sid_other_b': { timeout: 3600, expires: 2000, data: { username: 'bob' } }
};
let deferred_calls = [];
let sync_calls = [];
function connect() {
	return {
		call: (obj, method, params) => {
			push(sync_calls, [ obj, method ]);
			return null;
		},
		defer: (obj, method, params, cb) => {
			push(deferred_calls, [ obj, method, params ]);
			if (obj == 'session' && method == 'get') {
				let s = sessions[params?.ubus_rpc_session];
				cb(s ? 0 : 4, s ? { values: { username: s.data.username } } : null);
				return true;
			}
			if (obj == 'session' && method == 'list') {
				cb(0, { ...sessions });
				return true;
			}
			if (obj == 'session' && method == 'destroy') {
				delete sessions[params?.ubus_rpc_session];
				cb(0, {});
				return true;
			}
			cb(1, null);
			return false;
		},
		disconnect: () => {}
	};
}
return { connect, deferred_calls, sync_calls };
'''
        fake_uci = r'''
'use strict';
function cursor() {
	return {
		foreach: (cfg, stype, cb) => {
			if (cfg == 'rpcd' && stype == 'login')
				cb({ '.name': 'cfg01', '.type': 'login', username: 'root', password: '$p$root', read: ['*'], write: ['*'] });
		},
		get: () => null,
		get_all: () => null,
		commit: () => true
	};
}
return { cursor };
'''
        out = self.run_ucode(
            r'''
let fake_ubus = require('ubus');
let plugin = loadfile(__plugin_path__)();
let obj = plugin['easywrt.admins'];

let who_reply = null;
obj.whoami.call({ args: { ubus_rpc_session: 'sid_root_a' }, reply: (r) => { who_reply = r; } });

let revoke_reply = null;
obj.revoke_other_sessions.call({ args: { ubus_rpc_session: 'sid_root_a' }, reply: (r) => { revoke_reply = r; } });

let unauth = obj.whoami.call({ args: {}, reply: () => {} });

print(sprintf('%J', {
	methods: keys(obj),
	who_reply,
	revoke_reply,
	unauth,
	sync_calls: fake_ubus.sync_calls,
	deferred_methods: map(fake_ubus.deferred_calls, (c) => c[0] + '.' + c[1])
}));
'''.replace('__plugin_path__', json.dumps(str(RPCD_PLUGIN))),
            extra_modules={'ubus.uc': fake_ubus, 'uci.uc': fake_uci},
        )
        self.assertEqual(out['sync_calls'], [])
        self.assertIn('session.get', out['deferred_methods'])
        self.assertIn('session.list', out['deferred_methods'])
        self.assertIn('session.destroy', out['deferred_methods'])
        self.assertTrue(out['who_reply']['ok'])
        self.assertEqual(out['who_reply']['username'], 'root')
        self.assertEqual(out['revoke_reply'], {'ok': True, 'revoked': 1})
        self.assertEqual(out['unauth'], {'ok': False, 'error': 'unauthenticated'})
        self.assertEqual(set(out['methods']), {
            'whoami', 'change_my_password', 'list', 'create', 'update',
            'reset_password', 'delete', 'sessions', 'revoke_session',
            'revoke_other_sessions', 'set_timeout',
            'ssh_get', 'ssh_key_add', 'ssh_key_delete', 'ssh_settings_set',
        })

    def test_plugin_reply_is_not_blocked_by_hanging_dropbear_reload(self):
        import time
        fake_ubus = r"""
'use strict';
let sessions = {
    'sid_root_a': { timeout: 3600, expires: 3500, data: { username: 'root' } }
};
let pending = null;
function connect() {
    return {
        call: () => null,
        defer: (obj, method, params, cb) => {
            if (obj == 'session' && method == 'get') {
                let s = sessions[params?.ubus_rpc_session];
                cb(s ? 0 : 4, s ? { values: { username: s.data.username } } : null);
                return true;
            }
            if (obj == 'session' && method == 'list') {
                cb(0, { ...sessions });
                return true;
            }
            if (obj == 'file' && method == 'exec') {
                pending = cb;
                return true;
            }
            cb(1, null);
            return false;
        },
        disconnect: () => {}
    };
}
function finish_pending(rc, res) {
    let cb = pending;
    pending = null;
    if (cb) cb(rc, res);
}
return { connect, finish_pending };
"""
        fake_uci = r"""
'use strict';
let db = {
    rpcd: [ { '.name': 'root_login', '.type': 'login', username: 'root', password: '$p$root', read: ['*'], write: ['*'] } ],
    dropbear: [ { '.name': 'db0', '.type': 'dropbear', PasswordAuth: 'on', RootPasswordAuth: 'on', Interface: 'mgmt' } ],
    network: [ { '.name': 'lan', '.type': 'interface', device: 'br-lan', proto: 'static' } ],
    'easywrt-admins': []
};
function find_sec(cfg, name) {
    for (let s in (db[cfg] ?? []))
        if (s['.name'] == name) return s;
    return null;
}
function cursor() {
    return {
        foreach: (cfg, stype, cb) => {
            for (let s in (db[cfg] ?? []))
                if (!stype || s['.type'] == stype)
                    cb({ ...s });
        },
        get: (cfg, name, opt) => {
            let s = find_sec(cfg, name);
            if (!s) return null;
            return opt != null ? s[opt] : s['.type'];
        },
        get_all: (cfg, name) => {
            let s = find_sec(cfg, name);
            return s ? { ...s } : null;
        },
        add: (cfg, stype) => {
            let n = 'cfg' + ((db[cfg] ??= []).length + 100);
            push(db[cfg], { '.name': n, '.type': stype });
            return n;
        },
        set: (cfg, name, opt, val) => {
            let s = find_sec(cfg, name);
            if (!s) return false;
            s[opt] = val;
            return true;
        },
        delete: (cfg, name, opt) => {
            let arr = db[cfg] ?? [];
            for (let i = 0; i < length(arr); i++) {
                if (arr[i]['.name'] != name) continue;
                if (opt != null) delete arr[i][opt];
                else splice(arr, i, 1);
                return true;
            }
            return false;
        },
        commit: () => true
    };
}
return { cursor };
"""
        fake_luci = r"""
'use strict';
return {
    crypt: (pw, salt) => (pw == 'RootPass123!' && salt == 'stored') ? 'stored' : null,
    getspnam: (u) => u == 'root' ? { pwdp: 'stored' } : null
};
"""
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            mod_dir = tmp / 'modules'
            (mod_dir / 'cortex').mkdir(parents=True)
            admins_src = CORTEX_DIR.joinpath('admins.uc').read_text().replace(
                "return !!(fs.access('/etc/init.d/dropbear', 'x') || fs.access('/usr/sbin/dropbear', 'x'));",
                "return true;"
            )
            (mod_dir / 'cortex/admins.uc').write_text(admins_src)
            (mod_dir / 'ubus.uc').write_text(fake_ubus)
            (mod_dir / 'uci.uc').write_text(fake_uci)
            (mod_dir / 'luci').mkdir()
            (mod_dir / 'luci/core.uc').write_text(fake_luci)
            fake_init = tmp / 'dropbear-init'
            fake_init.write_text('#!/bin/sh\nexec sleep 5\n')
            fake_init.chmod(0o755)
            plugin_src = RPCD_PLUGIN.read_text().replace(
                '/etc/init.d/dropbear', str(fake_init)
            ).replace('], 10000) == 0', '], 150) == 0')
            plugin_path = tmp / 'plugin.uc'
            plugin_path.write_text(plugin_src)
            script = tmp / 'run.uc'
            script.write_text(r"""
let ubus = require('ubus');
let plugin = loadfile(__plugin_path__)();
let obj = plugin['easywrt.admins'];
let reply = null;
obj.ssh_settings_set.call({
    args: {
        ubus_rpc_session: 'sid_root_a',
        current_password: 'RootPass123!',
        enable: false
    },
    reply: (r) => { reply = r; }
});
let first = reply;
ubus.finish_pending(0, { code: 1 });
let second = reply;
ubus.finish_pending(0, { code: 1 });
let third = reply;
print(sprintf('%J', { first, second, third }));
""".replace('__plugin_path__', json.dumps(str(plugin_path))))
            exe = BUILDS[0]
            cmd = [str(exe)]
            if (exe.parent / 'fs.so').exists():
                cmd += ['-L', str(exe.parent / '*.so')]
            cmd += ['-L', str(mod_dir / '*.uc'), '--', str(script)]
            started = time.monotonic()
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            elapsed = time.monotonic() - started
            self.assertEqual(res.returncode, 0, f'{res.stdout}\n{res.stderr}')
            self.assertEqual(json.loads(res.stdout), {
                'first': None,
                'second': None,
                'third': {'ok': False, 'error': 'reload_failed_not_running'}
            })
            self.assertLess(elapsed, 4.0)

    def test_root_password_stdin_pipe_never_leaks_argv(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            fake_passwd = tmp / 'passwd'
            argv_log = tmp / 'argv.txt'
            stdin_log = tmp / 'stdin.txt'
            fake_passwd.write_text(
                f'#!/bin/sh\nprintf "%s\\n" "$*" > "{argv_log}"\ncat > "{stdin_log}"\nexit 0\n'
            )
            fake_passwd.chmod(0o755)
            patched = CORTEX_DIR.joinpath('admins.uc').read_text().replace(
                "'/usr/bin/passwd'", json.dumps(str(fake_passwd))
            )
            exe = BUILDS[0]
            mod_dir = tmp / 'modules'
            (mod_dir / 'cortex').mkdir(parents=True)
            (mod_dir / 'cortex/admins.uc').write_text(patched)
            script = tmp / 'pw.uc'
            script.write_text(HARNESS_PRELUDE + r'''
let env = make_env();
// Remove set_system_password override so default_set_system_password runs against fake passwd.
delete env.deps.set_system_password;
let res = admins.change_my_password({
	ubus_rpc_session: 'sid_root_main_000000000000000001',
	current_password: 'RootPass123!',
	new_password: 'Super$ecret;rm -rf /'
}, env.deps);
print(sprintf('%J', res));
''')
            cmd = [str(exe)]
            if (exe.parent / 'fs.so').exists():
                cmd += ['-L', str(exe.parent / '*.so')]
            cmd += ['-L', str(mod_dir / '*.uc'), '--', str(script)]
            res = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(json.loads(res.stdout), {'ok': True, 'revoked_sessions': 0})
            self.assertEqual(argv_log.read_text().strip(), 'root')
            self.assertNotIn('Super$ecret', argv_log.read_text())
            self.assertEqual(stdin_log.read_text(), 'Super$ecret;rm -rf /\nSuper$ecret;rm -rf /\n')

    @staticmethod
    def _ssh_str(data):
        if isinstance(data, str):
            data = data.encode('ascii')
        return struct.pack('>I', len(data)) + data

    def _make_ssh_key(self, key_type, seed=1, comment='admin@laptop'):
        if key_type == 'ssh-ed25519':
            blob = self._ssh_str(key_type) + self._ssh_str(bytes([(seed * 31 + i) & 0xff for i in range(32)]))
        elif key_type == 'ssh-rsa':
            exp = b'\x01\x00\x01'
            tail = bytearray((seed * 17 + i) & 0xff for i in range(127))
            tail[-1] |= 1
            mod = b'\x00' + bytes([((seed * 17) & 0xff) | 0x80]) + bytes(tail)
            blob = self._ssh_str(key_type) + self._ssh_str(exp) + self._ssh_str(mod)
        elif key_type.startswith('ecdsa-sha2-'):
            curve = key_type.split('-', 2)[2]
            size = {'nistp256': 32, 'nistp384': 48, 'nistp521': 66}[curve]
            point = b'\x04' + bytes([(seed * 13 + i) & 0xff for i in range(size * 2)])
            blob = self._ssh_str(key_type) + self._ssh_str(curve) + self._ssh_str(point)
        elif key_type == 'sk-ssh-ed25519@openssh.com':
            blob = self._ssh_str(key_type) + self._ssh_str(bytes([(seed * 23 + i) & 0xff for i in range(32)])) + self._ssh_str('ssh:')
        else:
            point = b'\x04' + bytes([(seed * 19 + i) & 0xff for i in range(64)])
            blob = self._ssh_str(key_type) + self._ssh_str('nistp256') + self._ssh_str(point) + self._ssh_str('ssh:')
        b64 = base64.b64encode(blob).decode('ascii')
        fp = 'SHA256:' + base64.b64encode(hashlib.sha256(blob).digest()).decode('ascii').rstrip('=')
        line = f'{key_type} {b64}' + (f' {comment}' if comment else '')
        return {'type': key_type, 'blob': blob, 'b64': b64, 'fp': fp, 'line': line}

    def test_ssh_key_parser_fingerprints_and_rejection_rules(self):
        good_types = [
            'ssh-ed25519',
            'ssh-rsa',
            'ecdsa-sha2-nistp256',
            'ecdsa-sha2-nistp384',
            'ecdsa-sha2-nistp521',
            'sk-ssh-ed25519@openssh.com',
            'sk-ecdsa-sha2-nistp256@openssh.com',
        ]
        samples = [self._make_ssh_key(t, seed=i + 1, comment=f'user{i}@host') for i, t in enumerate(good_types)]
        ed = samples[0]
        rsa = samples[1]
        tiny_blob = base64.b64encode(self._ssh_str('ssh-ed25519') + b'1234').decode('ascii')
        oversized_blob = base64.b64encode(self._ssh_str('ssh-ed25519') + b'A' * 17000).decode('ascii')
        # Non-canonical base64 (trailing unused bit set in last char)
        raw_51 = ed['blob']
        non_canon_b64 = ed['b64'][:-1] + ('B' if ed['b64'][-1] == 'A' else 'A')
        if base64.b64encode(base64.b64decode(non_canon_b64)).decode('ascii') == non_canon_b64:
            non_canon_b64 = base64.b64encode(raw_51[:50]).decode('ascii')[:-2] + 'B='

        bad_inputs = {
            'empty': '',
            'multiline': ed['line'] + '\n' + rsa['line'],
            'trailing_nl': ed['line'] + '\n',
            'cr': ed['line'] + '\r',
            'nul': ed['line'] + '\x00extra',
            'tab': 'ssh-ed25519\t' + ed['b64'],
            'ctrl_esc': ed['line'] + '\x1b[31m',
            'option_command': 'command="/bin/sh" ' + ed['line'],
            'option_nopty': 'no-pty,no-port-forwarding ' + ed['line'],
            'unsupported_dsa': 'ssh-dss ' + base64.b64encode(self._ssh_str('ssh-dss') + b'X' * 40).decode('ascii'),
            'bad_b64_chars': 'ssh-ed25519 ' + '!' * 64,
            'bad_b64_len': 'ssh-ed25519 ' + ed['b64'][:-1],
            'tiny_blob': 'ssh-ed25519 ' + tiny_blob,
            'oversized_blob': 'ssh-ed25519 ' + oversized_blob,
            'mismatched_wire_type': 'ssh-ed25519 ' + rsa['b64'],
            'missing_blob': 'ssh-ed25519',
        }

        payload = json.dumps({
            'good': [{'type': s['type'], 'line': s['line'], 'fp': s['fp'], 'b64': s['b64']} for s in samples],
            'bad': bad_inputs,
            'long_comment': 'A' * 200,
            'dirty_comment': 'laptop\n\r\x1b[31m-work\x7f',
            'ed_line': ed['line'],
        })
        out = self.run_ucode(f'''
let data = json({json.dumps(payload)});
let good_res = [];
for (let s in data.good) {{
	let r = admins.parse_ssh_public_key(s.line);
	push(good_res, {{ expected_fp: s.fp, expected_type: s.type, res: r }});
}}
let bad_res = {{}};
for (let k, v in data.bad)
	bad_res[k] = admins.parse_ssh_public_key(v);
let override_long = admins.parse_ssh_public_key(data.ed_line, data.long_comment);
let override_dirty = admins.parse_ssh_public_key(data.ed_line, data.dirty_comment);
print(sprintf('%J', {{ good_res, bad_res, override_long, override_dirty }}));
''')
        for item in out['good_res']:
            self.assertTrue(item['res']['ok'], item)
            self.assertEqual(item['res']['type'], item['expected_type'])
            self.assertEqual(item['res']['fingerprint'], item['expected_fp'])
        for name, res in out['bad_res'].items():
            self.assertFalse(res['ok'], f'expected rejection for {name}: {res}')
            self.assertEqual(res['error'], 'invalid_ssh_key', name)
        self.assertTrue(out['override_long']['ok'])
        self.assertEqual(len(out['override_long']['comment']), 128)
        self.assertTrue(out['override_dirty']['ok'])
        self.assertEqual(out['override_dirty']['comment'], 'laptop[31m-work')

    def test_ssh_keys_atomic_0600_hardening_anti_lockout_and_audit(self):
        k1 = self._make_ssh_key('ssh-ed25519', seed=10, comment='work@laptop')
        k2 = self._make_ssh_key('ssh-rsa', seed=20, comment='backup@desktop')
        with tempfile.TemporaryDirectory() as tmp:
            dropbear_dir = Path(tmp) / 'dropbear'
            auth_keys_path = dropbear_dir / 'authorized_keys'
            script_data = json.dumps({
                'auth_keys_path': str(auth_keys_path),
                'k1': k1['line'],
                'k1_dup': f"{k1['type']} {k1['b64']} different-comment",
                'k1_fp': k1['fp'],
                'k1_b64': k1['b64'],
                'k2': k2['line'],
                'k2_fp': k2['fp'],
                'k2_b64': k2['b64'],
            })
            out = self.run_ucode(f'''
let cfg = json({json.dumps(script_data)});

// 1. Dropbear not installed -> graceful read, error on mutations.
let env_uninstalled = make_env({{ dropbear_installed: false, authorized_keys_path: cfg.auth_keys_path, authorized_keys_uid: {os.getuid()} }});
let get_uninstalled = admins.ssh_get({{ ubus_rpc_session: 'sid_root_main_000000000000000001' }}, env_uninstalled.deps);
let add_uninstalled = admins.ssh_key_add({{
	ubus_rpc_session: 'sid_root_main_000000000000000001',
	current_password: 'RootPass123!',
	key: cfg.k1
}}, env_uninstalled.deps);
let del_uninstalled = admins.ssh_key_delete({{
	ubus_rpc_session: 'sid_root_main_000000000000000001',
	current_password: 'RootPass123!',
	fingerprint: cfg.k1_fp
}}, env_uninstalled.deps);
let set_uninstalled = admins.ssh_settings_set({{
	ubus_rpc_session: 'sid_root_main_000000000000000001',
	current_password: 'RootPass123!',
	enable: false
}}, env_uninstalled.deps);

// 2. Installed Dropbear with custom interface & port, plus non-admin caller.
let env = make_env({{
	dropbear_installed: true,
	authorized_keys_path: cfg.auth_keys_path,
	authorized_keys_uid: {os.getuid()},
	uci: {{
		rpcd: [
			{{ '.name': 'root_login', '.type': 'login', username: 'root', password: '$p$root', read: ['*'], write: ['*'] }},
			{{ '.name': 'net_login', '.type': 'login', username: 'netops', password: fake_crypt('NetPass123!', '$6$netsalt000000001$'), read: ['easywrt-network'], write: ['easywrt-network'] }}
		],
		'easywrt-admins': [
			{{ '.name': 'm_net', '.type': 'account', username: 'netops', role: 'network_admin', disabled: '0' }}
		],
		dropbear: [
			{{ '.name': 'db0', '.type': 'dropbear', PasswordAuth: 'on', RootPasswordAuth: 'on', Port: '2222', Interface: 'mgmt' }}
		]
	}},
	sessions: {{
		'sid_root': {{ timeout: 3600, expires: 3500, data: {{ username: 'root' }} }},
		'sid_net': {{ timeout: 3600, expires: 3500, data: {{ username: 'netops' }} }}
	}}
}});

let non_admin_get = admins.ssh_get({{ ubus_rpc_session: 'sid_net' }}, env.deps);
let unauth_get = admins.ssh_get({{}}, env.deps);
let initial_get = admins.ssh_get({{ ubus_rpc_session: 'sid_root' }}, env.deps);

// Anti-lockout: cannot disable password_auth or root_password_auth with 0 keys.
let lockout_pw = admins.ssh_settings_set({{
	ubus_rpc_session: 'sid_root',
	current_password: 'RootPass123!',
	password_auth: false
}}, env.deps);
let lockout_root_pw = admins.ssh_settings_set({{
	ubus_rpc_session: 'sid_root',
	current_password: 'RootPass123!',
	root_password_auth: false
}}, env.deps);

// Step-up password required on add/delete/settings.
let bad_pw_add = admins.ssh_key_add({{
	ubus_rpc_session: 'sid_root',
	current_password: 'WrongPassword!',
	key: cfg.k1
}}, env.deps);
let bad_pw_set = admins.ssh_settings_set({{
	ubus_rpc_session: 'sid_root',
	current_password: 'WrongPassword!',
	lan_only: true
}}, env.deps);

// Add first key; duplicate key rejected.
let add1 = admins.ssh_key_add({{
	ubus_rpc_session: 'sid_root',
	current_password: 'RootPass123!',
	key: cfg.k1
}}, env.deps);
let add1_dup = admins.ssh_key_add({{
	ubus_rpc_session: 'sid_root',
	current_password: 'RootPass123!',
	key: cfg.k1_dup
}}, env.deps);

// With >= 1 key, CAN disable password_auth and root_password_auth; custom Interface stays untouched.
let harden_ok = admins.ssh_settings_set({{
	ubus_rpc_session: 'sid_root',
	current_password: 'RootPass123!',
	enable: true,
	password_auth: false,
	root_password_auth: false
}}, env.deps);
let uci_after_harden = {{ ...env.store.data.dropbear[0] }};

// Anti-lockout: cannot delete last remaining key while Dropbear enabled & password auth off!
let lockout_last_key = admins.ssh_key_delete({{
	ubus_rpc_session: 'sid_root',
	current_password: 'RootPass123!',
	fingerprint: cfg.k1_fp
}}, env.deps);

// Add second key -> now CAN delete first key.
let add2 = admins.ssh_key_add({{
	ubus_rpc_session: 'sid_root',
	current_password: 'RootPass123!',
	key: cfg.k2
}}, env.deps);
let del1_ok = admins.ssh_key_delete({{
	ubus_rpc_session: 'sid_root',
	current_password: 'RootPass123!',
	fingerprint: cfg.k1_fp
}}, env.deps);

// Still cannot delete k2 (now the last key) while password auth is off.
let lockout_k2 = admins.ssh_key_delete({{
	ubus_rpc_session: 'sid_root',
	current_password: 'RootPass123!',
	fingerprint: cfg.k2_fp
}}, env.deps);

// Re-enable password auth and unset lan_only -> now CAN delete k2.
let relax_ok = admins.ssh_settings_set({{
	ubus_rpc_session: 'sid_root',
	current_password: 'RootPass123!',
	enable: true,
	password_auth: true,
	root_password_auth: true,
	lan_only: false
}}, env.deps);
let uci_after_relax = {{ ...env.store.data.dropbear[0] }};
let del2_ok = admins.ssh_key_delete({{
	ubus_rpc_session: 'sid_root',
	current_password: 'RootPass123!',
	fingerprint: cfg.k2_fp
}}, env.deps);
let final_get = admins.ssh_get({{ ubus_rpc_session: 'sid_root' }}, env.deps);

print(sprintf('%J', {{
	get_uninstalled, add_uninstalled, del_uninstalled, set_uninstalled,
	non_admin_get, unauth_get, initial_get,
	lockout_pw, lockout_root_pw,
	bad_pw_add, bad_pw_set,
	add1, add1_dup,
	harden_ok, uci_after_harden,
	lockout_last_key,
	add2, del1_ok, lockout_k2,
	relax_ok, uci_after_relax, del2_ok,
	final_get,
	dropbear_reloads: env.get_dropbear_reloads(),
	audits: env.audits
}}));
''')
            self.assertEqual(out['get_uninstalled'], {
                'ok': True, 'installed': False, 'available': False, 'keys': [], 'settings': None
            })
            for k in ('add_uninstalled', 'del_uninstalled', 'set_uninstalled'):
                self.assertEqual(out[k], {'ok': False, 'error': 'dropbear_not_installed'}, k)

            self.assertEqual(out['non_admin_get'], {'ok': False, 'error': 'forbidden'})
            self.assertEqual(out['unauth_get'], {'ok': False, 'error': 'unauthenticated'})
            self.assertTrue(out['initial_get']['ok'])
            self.assertEqual(out['initial_get']['settings'], {
                'enable': True,
                'password_auth': True,
                'root_password_auth': True,
                'lan_only': False,
                'interface': '',
                'port': 2222,
                'sections': [{
                    'name': 'db0',
                    'enable': True,
                    'password_auth': True,
                    'root_password_auth': True,
                    'lan_only': False,
                    'interface': '',
                    'port': 2222,
                }],
            })

            self.assertEqual(out['lockout_pw'], {'ok': False, 'error': 'ssh_lockout_no_keys'})
            self.assertEqual(out['lockout_root_pw'], {'ok': False, 'error': 'ssh_lockout_no_keys'})
            self.assertEqual(out['bad_pw_add'], {'ok': False, 'error': 'invalid_password'})
            self.assertEqual(out['bad_pw_set'], {'ok': False, 'error': 'invalid_password'})

            self.assertEqual(out['add1'], {
                'ok': True,
                'key': {'type': 'ssh-ed25519', 'comment': 'work@laptop', 'fingerprint': k1['fp'], 'restricted': False},
                'count': 1,
            })
            self.assertEqual(out['add1_dup'], {'ok': False, 'error': 'duplicate_key'})

            self.assertTrue(out['harden_ok']['ok'])
            self.assertNotIn('enable', out['uci_after_harden'])
            self.assertEqual(out['uci_after_harden']['PasswordAuth'], 'off')
            self.assertEqual(out['uci_after_harden']['RootPasswordAuth'], 'off')
            self.assertEqual(out['uci_after_harden']['Interface'], 'mgmt')

            self.assertEqual(out['lockout_last_key'], {'ok': False, 'error': 'ssh_lockout_last_key'})
            self.assertTrue(out['add2']['ok'])
            self.assertEqual(out['del1_ok'], {'ok': True, 'deleted': k1['fp'], 'count': 1})
            self.assertEqual(out['lockout_k2'], {'ok': False, 'error': 'ssh_lockout_last_key'})

            self.assertTrue(out['relax_ok']['ok'])
            self.assertEqual(out['uci_after_relax']['PasswordAuth'], 'on')
            self.assertEqual(out['uci_after_relax']['RootPasswordAuth'], 'on')
            self.assertEqual(out['uci_after_relax']['Interface'], 'mgmt')
            self.assertEqual(out['del2_ok'], {'ok': True, 'deleted': k2['fp'], 'count': 0})
            self.assertEqual(out['final_get']['keys'], [])
            self.assertEqual(out['dropbear_reloads'], 2)

            # Verify atomic 0600 file permissions, 0700 parent dir, and no leftover temp files.
            self.assertTrue(auth_keys_path.is_file())
            self.assertEqual(stat.S_IMODE(dropbear_dir.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(auth_keys_path.stat().st_mode), 0o600)
            self.assertEqual([p.name for p in dropbear_dir.iterdir()], ['authorized_keys'])

            # Audit log sanitization: exact expected entries, zero raw key blobs or passwords.
            self.assertEqual(out['audits'], [
                f"ssh_key_added actor=root type=ssh-ed25519 fp={k1['fp']}",
                'ssh_settings_updated actor=root enable=1 password_auth=0 root_password_auth=0 lan_only=0 scope=all',
                f"ssh_key_added actor=root type=ssh-rsa fp={k2['fp']}",
                f"ssh_key_deleted actor=root type=ssh-ed25519 fp={k1['fp']}",
                'ssh_settings_updated actor=root enable=1 password_auth=1 root_password_auth=1 lan_only=0 scope=all',
                f"ssh_key_deleted actor=root type=ssh-rsa fp={k2['fp']}",
            ])
            audit_blob = '\n'.join(out['audits'])
            for secret in (k1['b64'], k2['b64'], 'RootPass123!', 'WrongPassword!'):
                self.assertNotIn(secret, audit_blob)

    def test_ssh_preserves_unrecognised_keys_rejects_symlinks_handles_lan_and_reload_failure(self):
        k1 = self._make_ssh_key('ssh-ed25519', seed=31, comment='one@host')
        k2 = self._make_ssh_key('ssh-rsa', seed=32, comment='two@host')
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            dropbear_dir = base / 'dropbear'
            dropbear_dir.mkdir(mode=0o700)
            auth_keys = dropbear_dir / 'authorized_keys'
            comment_line = '# keep this comment'
            option_line = 'command="/bin/true",no-pty ' + k1['line']
            auth_keys.write_text(comment_line + '\n' + option_line + '\n' + k1['line'] + '\n')
            auth_keys.chmod(0o644)

            payload = json.dumps({
                'path': str(auth_keys),
                'k1_line': k1['line'],
                'k1_fp': k1['fp'],
                'k2_line': k2['line'],
                'k2_fp': k2['fp'],
                'comment': comment_line,
                'option': option_line,
            })
            out = self.run_ucode(f'''
import * as fs from 'fs';
let cfg = json({json.dumps(payload)});
let root_sid = 'sid_root_main_000000000000000001';
let env = make_env({{
    authorized_keys_path: cfg.path,
    authorized_keys_uid: {os.getuid()},
    uci: {{
        rpcd: [ {{ '.name': 'root_login', '.type': 'login', username: 'root', password: '$p$root', read: ['*'], write: ['*'] }} ],
        'easywrt-admins': [],
        dropbear: [ {{ '.name': 'db0', '.type': 'dropbear', PasswordAuth: 'on', RootPasswordAuth: 'on' }} ],
        network: [
            {{ '.name': 'loopback', '.type': 'interface', device: 'lo', proto: 'static' }},
            {{ '.name': 'wan', '.type': 'interface', device: 'eth0', proto: 'dhcp' }},
            {{ '.name': 'home', '.type': 'interface', device: 'br-lan', proto: 'static' }}
        ]
    }}
}});
let initial = admins.ssh_get({{ ubus_rpc_session: root_sid }}, env.deps);
let added = admins.ssh_key_add({{
    ubus_rpc_session: root_sid, current_password: 'RootPass123!', key: cfg.k2_line
}}, env.deps);
let after_add = null;
try {{ after_add = fs.readfile(cfg.path); }} catch (e) {{ after_add = ''; }}
let deleted = admins.ssh_key_delete({{
    ubus_rpc_session: root_sid, current_password: 'RootPass123!', fingerprint: cfg.k1_fp
}}, env.deps);
let after_delete = fs.readfile(cfg.path);
let after_delete_get = admins.ssh_get({{ ubus_rpc_session: root_sid }}, env.deps);
let lan_home = admins.ssh_settings_set({{
    ubus_rpc_session: root_sid, current_password: 'RootPass123!', lan_only: true
}}, env.deps);
let db_home = {{ ...env.store.data.dropbear[0] }};

let env_missing = make_env({{
    authorized_keys_path: cfg.path,
    authorized_keys_uid: {os.getuid()},
    uci: {{
        rpcd: [ {{ '.name': 'root_login', '.type': 'login', username: 'root', password: '$p$root', read: ['*'], write: ['*'] }} ],
        'easywrt-admins': [],
        dropbear: [ {{ '.name': 'db0', '.type': 'dropbear', PasswordAuth: 'on', RootPasswordAuth: 'on' }} ],
        network: [
            {{ '.name': 'loopback', '.type': 'interface', device: 'lo', proto: 'static' }},
            {{ '.name': 'wan', '.type': 'interface', device: 'eth0', proto: 'dhcp' }}
        ]
    }}
}});
let lan_missing = admins.ssh_settings_set({{
    ubus_rpc_session: root_sid, current_password: 'RootPass123!', lan_only: true
}}, env_missing.deps);
let db_missing = {{ ...env_missing.store.data.dropbear[0] }};

let env_fail = make_env({{
    authorized_keys_path: cfg.path,
    authorized_keys_uid: {os.getuid()},
    dropbear_reload_ok: false,
    uci: {{
        rpcd: [ {{ '.name': 'root_login', '.type': 'login', username: 'root', password: '$p$root', read: ['*'], write: ['*'] }} ],
        'easywrt-admins': [],
        dropbear: [ {{ '.name': 'db0', '.type': 'dropbear', PasswordAuth: 'on', RootPasswordAuth: 'on', Interface: 'mgmt' }} ],
        network: [ {{ '.name': 'lan', '.type': 'interface', device: 'br-lan', proto: 'static' }} ]
    }}
}});
let reload_fail = admins.ssh_settings_set({{
    ubus_rpc_session: root_sid, current_password: 'RootPass123!',
    enable: false, password_auth: false, root_password_auth: false, lan_only: false
}}, env_fail.deps);
let db_fail = {{ ...env_fail.store.data.dropbear[0] }};

// Symlink authorized_keys must be rejected without touching the target.
let real = cfg.path + '.real';
fs.writefile(real, cfg.k1_line + '\n');
fs.unlink(cfg.path);
fs.symlink(real, cfg.path);
let env_link = make_env({{ authorized_keys_path: cfg.path, authorized_keys_uid: {os.getuid()} }});
let link_get = admins.ssh_get({{ ubus_rpc_session: root_sid }}, env_link.deps);
let link_add = admins.ssh_key_add({{
    ubus_rpc_session: root_sid, current_password: 'RootPass123!', key: cfg.k2_line
}}, env_link.deps);
let target_after = fs.readfile(real);
let link_stat = fs.lstat(cfg.path)?.type;

print(sprintf('%J', {{
    initial, added, after_add, deleted, after_delete, after_delete_get,
    lan_home, db_home, lan_missing, db_missing,
    reload_fail, db_fail,
    link_get, link_add, target_after, link_stat,
    reloads: env.get_dropbear_reloads(),
    fail_reloads: env_fail.get_dropbear_reloads(),
    audits: env.audits
}}));
''')
        self.assertTrue(out['initial']['ok'])
        self.assertEqual(len(out['initial']['keys']), 1)
        self.assertTrue(out['added']['ok'])
        self.assertEqual(out['added']['count'], 2)
        self.assertIn(comment_line, out['after_add'])
        self.assertIn(option_line, out['after_add'])
        self.assertIn(k2['line'], out['after_add'])
        self.assertTrue(out['deleted']['ok'])
        self.assertEqual(out['deleted']['count'], 1)
        self.assertIn(comment_line, out['after_delete'])
        self.assertNotIn(option_line, out['after_delete'])
        self.assertNotIn(k1['line'], out['after_delete'].split('\n'))
        self.assertIn(k2['line'], out['after_delete'])
        self.assertEqual([k['fingerprint'] for k in out['after_delete_get']['keys']], [k2['fp']])
        self.assertTrue(out['lan_home']['ok'])
        self.assertEqual(out['db_home']['Interface'], 'home')
        self.assertEqual(out['lan_home']['settings']['interface'], 'home')
        self.assertTrue(out['lan_home']['settings']['lan_only'])
        self.assertEqual(out['lan_missing'], {'ok': False, 'error': 'lan_interface_missing'})
        self.assertNotIn('Interface', out['db_missing'])
        self.assertEqual(out['reload_fail'], {'ok': False, 'error': 'reload_failed_not_running'})
        self.assertEqual(out['db_fail']['PasswordAuth'], 'on')
        self.assertEqual(out['db_fail']['RootPasswordAuth'], 'on')
        self.assertEqual(out['db_fail']['Interface'], 'mgmt')
        self.assertNotIn('enable', out['db_fail'])
        self.assertEqual(out['fail_reloads'], 2)
        self.assertEqual(out['link_get'], {'ok': False, 'error': 'unsafe_authorized_keys'})
        self.assertEqual(out['link_add'], {'ok': False, 'error': 'unsafe_authorized_keys'})
        self.assertEqual(out['target_after'], k1['line'] + '\n')
        self.assertEqual(out['link_stat'], 'link')
        self.assertEqual(out['reloads'], 1)
        self.assertEqual(out['audits'], [
            f"ssh_key_added actor=root type=ssh-rsa fp={k2['fp']}",
            f"ssh_key_deleted actor=root type=ssh-ed25519 fp={k1['fp']}",
            'ssh_settings_updated actor=root enable=1 password_auth=1 root_password_auth=1 lan_only=1 scope=lan',
        ])

    def test_ssh_lan_only_detection_custom_restrictions_and_reload_recovery(self):
        out = self.run_ucode(r"""
let sid = 'sid_root_main_000000000000000001';
let root_login = { '.name': 'root_login', '.type': 'login', username: 'root', password: '$p$root', read: ['*'], write: ['*'] };
function uci(db, network, firewall) {
    let u = { rpcd: [ root_login ], 'easywrt-admins': [], dropbear: db ? [ db ] : [], network: network };
    if (firewall) u.firewall = firewall;
    return u;
}
let lan_net = [ { '.name': 'lan', '.type': 'interface', device: 'br-lan', proto: 'static' } ];
let wan_net = [
    { '.name': 'lan', '.type': 'interface', device: 'br-lan', proto: 'static' },
    { '.name': 'wan', '.type': 'interface', device: 'eth0', proto: 'dhcp' }
];
let renamed_net = [ { '.name': 'home', '.type': 'interface', device: 'br-lan', proto: 'static' } ];

let env_lan = make_env({ uci: uci({ '.name': 'db0', '.type': 'dropbear', PasswordAuth: 'on', RootPasswordAuth: 'on', Interface: 'lan' }, lan_net) });
let get_lan = admins.ssh_get({ ubus_rpc_session: sid }, env_lan.deps);

let env_renamed = make_env({ uci: uci({ '.name': 'db0', '.type': 'dropbear', PasswordAuth: 'on', RootPasswordAuth: 'on', Interface: 'home' }, renamed_net) });
let get_renamed = admins.ssh_get({ ubus_rpc_session: sid }, env_renamed.deps);

let env_renamed_direct = make_env({ uci: uci({ '.name': 'db0', '.type': 'dropbear', PasswordAuth: 'on', RootPasswordAuth: 'on', DirectInterface: 'br-lan' }, renamed_net) });
let get_renamed_direct = admins.ssh_get({ ubus_rpc_session: sid }, env_renamed_direct.deps);
let env_renamed_direct_logical = make_env({ uci: uci({ '.name': 'db0', '.type': 'dropbear', PasswordAuth: 'on', RootPasswordAuth: 'on', DirectInterface: 'home' }, renamed_net) });
let get_renamed_direct_logical = admins.ssh_get({ ubus_rpc_session: sid }, env_renamed_direct_logical.deps);

let env_wan = make_env({ uci: uci({ '.name': 'db0', '.type': 'dropbear', PasswordAuth: 'on', RootPasswordAuth: 'on', Interface: 'wan' }, wan_net) });
let get_wan = admins.ssh_get({ ubus_rpc_session: sid }, env_wan.deps);
let save_wan_false = admins.ssh_settings_set({
    ubus_rpc_session: sid, current_password: 'RootPass123!',
    enable: true, password_auth: true, root_password_auth: true, lan_only: false
}, env_wan.deps);
let db_wan_false = { ...env_wan.store.data.dropbear[0] };
let wan_on_no_replace = admins.ssh_settings_set({
    ubus_rpc_session: sid, current_password: 'RootPass123!', lan_only: true
}, env_wan.deps);
let db_wan_conflict = { ...env_wan.store.data.dropbear[0] };
let wan_on_replace = admins.ssh_settings_set({
    ubus_rpc_session: sid, current_password: 'RootPass123!', lan_only: true, replace_interface: true
}, env_wan.deps);
let db_wan_replace = { ...env_wan.store.data.dropbear[0] };

let env_wan_direct = make_env({ uci: uci({ '.name': 'db0', '.type': 'dropbear', PasswordAuth: 'on', RootPasswordAuth: 'on', DirectInterface: 'wan' }, wan_net) });
let get_wan_direct = admins.ssh_get({ ubus_rpc_session: sid }, env_wan_direct.deps);
let save_wan_direct_false = admins.ssh_settings_set({
    ubus_rpc_session: sid, current_password: 'RootPass123!', lan_only: false
}, env_wan_direct.deps);
let db_wan_direct_false = { ...env_wan_direct.store.data.dropbear[0] };
let wan_direct_conflict = admins.ssh_settings_set({
    ubus_rpc_session: sid, current_password: 'RootPass123!', lan_only: true
}, env_wan_direct.deps);
let wan_direct_replace = admins.ssh_settings_set({
    ubus_rpc_session: sid, current_password: 'RootPass123!', lan_only: true, replace_interface: true
}, env_wan_direct.deps);
let db_wan_direct_replace = { ...env_wan_direct.store.data.dropbear[0] };

let env_direct_lan = make_env({ uci: uci({ '.name': 'db0', '.type': 'dropbear', PasswordAuth: 'on', RootPasswordAuth: 'on', DirectInterface: 'br-lan' }, lan_net) });
let get_direct_lan = admins.ssh_get({ ubus_rpc_session: sid }, env_direct_lan.deps);
let direct_lan_off = admins.ssh_settings_set({
    ubus_rpc_session: sid, current_password: 'RootPass123!', lan_only: false
}, env_direct_lan.deps);
let db_direct_lan_off = { ...env_direct_lan.store.data.dropbear[0] };

let env_restored = make_env({
    dropbear_reload_results: [ false, true ],
    uci: uci({ '.name': 'db0', '.type': 'dropbear', PasswordAuth: 'on', RootPasswordAuth: 'on', Interface: 'mgmt' }, lan_net)
});
let reload_restored = admins.ssh_settings_set({
    ubus_rpc_session: sid, current_password: 'RootPass123!', enable: false
}, env_restored.deps);
let db_restored = { ...env_restored.store.data.dropbear[0] };

let env_not_running = make_env({
    dropbear_reload_results: [ false, false ],
    uci: uci({ '.name': 'db0', '.type': 'dropbear', PasswordAuth: 'on', RootPasswordAuth: 'on', Interface: 'mgmt' }, lan_net)
});
let reload_not_running = admins.ssh_settings_set({
    ubus_rpc_session: sid, current_password: 'RootPass123!', enable: false
}, env_not_running.deps);
let db_not_running = { ...env_not_running.store.data.dropbear[0] };

let env_rollback_fail = make_env({
    dropbear_reload_results: [ false, false ],
    uci: uci({ '.name': 'db0', '.type': 'dropbear', PasswordAuth: 'on', RootPasswordAuth: 'on', Interface: 'mgmt' }, lan_net)
});
let orig_reload = env_rollback_fail.deps.reload_dropbear;
env_rollback_fail.deps.reload_dropbear = () => {
    env_rollback_fail.store.fail_commit_box.cfg = 'dropbear';
    return orig_reload();
};
let reload_rollback_failed = admins.ssh_settings_set({
    ubus_rpc_session: sid, current_password: 'RootPass123!', enable: false
}, env_rollback_fail.deps);

let env_new_restored = make_env({
    dropbear_reload_results: [ false, true ],
    uci: uci(null, lan_net)
});
let reload_new_restored = admins.ssh_settings_set({
    ubus_rpc_session: sid, current_password: 'RootPass123!', enable: false
}, env_new_restored.deps);
let db_new_restored_len = length(env_new_restored.store.data.dropbear);

print(sprintf('%J', {
    get_lan, get_renamed, get_renamed_direct, get_renamed_direct_logical, get_wan,
    save_wan_false, db_wan_false, wan_on_no_replace, db_wan_conflict, wan_on_replace, db_wan_replace,
    get_wan_direct, save_wan_direct_false, db_wan_direct_false,
    wan_direct_conflict, wan_direct_replace, db_wan_direct_replace,
    get_direct_lan, direct_lan_off, db_direct_lan_off,
    reload_restored, db_restored, restored_reloads: env_restored.get_dropbear_reloads(),
    reload_not_running, db_not_running, not_running_reloads: env_not_running.get_dropbear_reloads(),
    reload_rollback_failed, rollback_reloads: env_rollback_fail.get_dropbear_reloads(),
    reload_new_restored, db_new_restored_len, new_restored_reloads: env_new_restored.get_dropbear_reloads()
}));
""")
        self.assertEqual(out['get_lan']['settings']['lan_only'], True)
        self.assertEqual(out['get_lan']['settings']['interface'], 'lan')
        self.assertEqual(out['get_renamed']['settings']['lan_only'], True)
        self.assertEqual(out['get_renamed']['settings']['interface'], 'home')
        self.assertEqual(out['get_renamed_direct']['settings']['lan_only'], True)
        self.assertEqual(out['get_renamed_direct']['settings']['interface'], 'br-lan')
        self.assertEqual(out['get_renamed_direct_logical']['settings']['lan_only'], True)
        self.assertEqual(out['get_renamed_direct_logical']['settings']['interface'], 'home')
        self.assertEqual(out['get_wan']['settings']['lan_only'], False)
        self.assertEqual(out['get_wan']['settings']['interface'], 'wan')
        self.assertTrue(out['save_wan_false']['ok'])
        self.assertEqual(out['save_wan_false']['settings']['lan_only'], False)
        self.assertEqual(out['save_wan_false']['settings']['interface'], 'wan')
        self.assertEqual(out['db_wan_false']['Interface'], 'wan')
        self.assertEqual(out['wan_on_no_replace'], {'ok': False, 'error': 'custom_interface_conflict'})
        self.assertEqual(out['db_wan_conflict']['Interface'], 'wan')
        self.assertTrue(out['wan_on_replace']['ok'])
        self.assertEqual(out['wan_on_replace']['settings']['lan_only'], True)
        self.assertEqual(out['wan_on_replace']['settings']['interface'], 'lan')
        self.assertEqual(out['db_wan_replace']['Interface'], 'lan')
        self.assertNotIn('DirectInterface', out['db_wan_replace'])
        self.assertEqual(out['get_wan_direct']['settings']['lan_only'], False)
        self.assertEqual(out['get_wan_direct']['settings']['interface'], 'wan')
        self.assertTrue(out['save_wan_direct_false']['ok'])
        self.assertEqual(out['db_wan_direct_false']['DirectInterface'], 'wan')
        self.assertEqual(out['wan_direct_conflict'], {'ok': False, 'error': 'custom_interface_conflict'})
        self.assertTrue(out['wan_direct_replace']['ok'])
        self.assertEqual(out['db_wan_direct_replace']['Interface'], 'lan')
        self.assertNotIn('DirectInterface', out['db_wan_direct_replace'])
        self.assertEqual(out['get_direct_lan']['settings']['lan_only'], True)
        self.assertTrue(out['direct_lan_off']['ok'])
        self.assertEqual(out['direct_lan_off']['settings']['lan_only'], False)
        self.assertEqual(out['direct_lan_off']['settings']['interface'], '')
        self.assertNotIn('Interface', out['db_direct_lan_off'])
        self.assertNotIn('DirectInterface', out['db_direct_lan_off'])

        self.assertEqual(out['reload_restored'], {'ok': False, 'error': 'reload_failed_restored'})
        self.assertEqual(out['restored_reloads'], 2)
        self.assertNotIn('enable', out['db_restored'])
        self.assertEqual(out['db_restored']['Interface'], 'mgmt')
        self.assertEqual(out['db_restored']['PasswordAuth'], 'on')
        self.assertEqual(out['reload_not_running'], {'ok': False, 'error': 'reload_failed_not_running'})
        self.assertEqual(out['not_running_reloads'], 2)
        self.assertEqual(out['db_not_running']['Interface'], 'mgmt')
        self.assertEqual(out['reload_rollback_failed'], {'ok': False, 'error': 'reload_failed_rollback_failed'})
        self.assertEqual(out['rollback_reloads'], 1)
        self.assertEqual(out['reload_new_restored'], {'ok': False, 'error': 'reload_failed_restored'})
        self.assertEqual(out['db_new_restored_len'], 0)
        self.assertEqual(out['new_restored_reloads'], 2)

    def test_ssh_wire_format_line_limit_and_unusable_keys(self):
        ed = self._make_ssh_key('ssh-ed25519', seed=41)
        rsa = self._make_ssh_key('ssh-rsa', seed=42)
        p256 = self._make_ssh_key('ecdsa-sha2-nistp256', seed=43)
        p384 = self._make_ssh_key('ecdsa-sha2-nistp384', seed=44)
        p521 = self._make_ssh_key('ecdsa-sha2-nistp521', seed=45)
        sk_ed = self._make_ssh_key('sk-ssh-ed25519@openssh.com', seed=46)
        sk_ec = self._make_ssh_key('sk-ecdsa-sha2-nistp256@openssh.com', seed=47)

        def b64(blob):
            return base64.b64encode(blob).decode('ascii')

        def wire(*parts):
            return b''.join(self._ssh_str(p) for p in parts)

        bad = {
            'ed_trailing': 'ssh-ed25519 ' + b64(ed['blob'] + b'\x00'),
            'ed_short': 'ssh-ed25519 ' + b64(wire('ssh-ed25519', b'\x01' * 31)),
            'rsa_trailing': 'ssh-rsa ' + b64(rsa['blob'] + b'\x00'),
            'rsa_even_exp': 'ssh-rsa ' + b64(wire('ssh-rsa', b'\x02', b'\x00' + b'\x81' + b'\x00' * 126)),
            'rsa_leading_zero': 'ssh-rsa ' + b64(wire('ssh-rsa', b'\x01\x00\x01', b'\x00\x01' + b'\x00' * 126)),
            'p256_trailing': 'ecdsa-sha2-nistp256 ' + b64(p256['blob'] + b'\x00'),
            'p384_bad_point_len': 'ecdsa-sha2-nistp384 ' + b64(wire('ecdsa-sha2-nistp384', 'nistp384', b'\x04' + b'\x01' * 64)),
            'p521_bad_point_len': 'ecdsa-sha2-nistp521 ' + b64(wire('ecdsa-sha2-nistp521', 'nistp521', b'\x04' + b'\x01' * 130)),
            'ecdsa_wrong_curve': 'ecdsa-sha2-nistp256 ' + b64(wire('ecdsa-sha2-nistp256', 'nistp384', b'\x04' + b'\x01' * 64)),
            'sk_ed_trailing': 'sk-ssh-ed25519@openssh.com ' + b64(sk_ed['blob'] + b'\x00'),
            'sk_ec_trailing': 'sk-ecdsa-sha2-nistp256@openssh.com ' + b64(sk_ec['blob'] + b'\x00'),
        }
        good = [ed, rsa, p256, p384, p521, sk_ed, sk_ec]
        base = ed['line']
        line_4199 = base + ' ' + 'A' * (4199 - len(base) - 1)
        line_4200 = base + ' ' + 'A' * (4200 - len(base) - 1)
        self.assertEqual(len(line_4199), 4199)
        self.assertEqual(len(line_4200), 4200)
        with tempfile.TemporaryDirectory() as tmp:
            auth = Path(tmp) / 'authorized_keys'
            auth.write_text(line_4199 + '\n' + line_4200 + '\n')
            auth.chmod(0o600)
            payload = json.dumps({
                'good': [k['line'] for k in good],
                'bad': bad,
                'line_4199': line_4199,
                'line_4200': line_4200,
                'auth': str(auth),
            })
            out = self.run_ucode(f"""
let cfg = json({json.dumps(payload)});
let good = [];
for (let line in cfg.good)
    push(good, admins.parse_ssh_public_key(line).ok);
let bad = {{}};
for (let name, line in cfg.bad)
    bad[name] = admins.parse_ssh_public_key(line);
let limit = {{
    ok_4199: admins.parse_ssh_public_key(cfg.line_4199).ok,
    ok_4200: admins.parse_ssh_public_key(cfg.line_4200).ok
}};
let env = make_env({{
    authorized_keys_path: cfg.auth,
    authorized_keys_uid: {os.getuid()},
    uci: {{
        rpcd: [ {{ '.name': 'root_login', '.type': 'login', username: 'root', password: '$p$root', read: ['*'], write: ['*'] }} ],
        'easywrt-admins': [],
        dropbear: [ {{ '.name': 'db0', '.type': 'dropbear', PasswordAuth: 'on', RootPasswordAuth: 'on' }} ]
    }}
}});
let got = admins.ssh_get({{ ubus_rpc_session: 'sid_root_main_000000000000000001' }}, env.deps);
let add_long = admins.ssh_key_add({{
    ubus_rpc_session: 'sid_root_main_000000000000000001',
    current_password: 'RootPass123!',
    key: cfg.line_4200
}}, env.deps);
print(sprintf('%J', {{ good, bad, limit, got, add_long }}));
""")
            self.assertTrue(all(out['good']), out['good'])
            for name, res in out['bad'].items():
                self.assertFalse(res['ok'], f'expected rejection for {name}: {res}')
                self.assertEqual(res['error'], 'invalid_ssh_key', name)
            self.assertTrue(out['limit']['ok_4199'])
            self.assertFalse(out['limit']['ok_4200'])
            self.assertTrue(out['got']['ok'])
            self.assertEqual(len(out['got']['keys']), 1)
            self.assertEqual(out['got']['keys'][0]['fingerprint'], ed['fp'])
            self.assertEqual(out['add_long'], {'ok': False, 'error': 'invalid_ssh_key'})

    def test_ssh_key_type_detection_multi_section_lockout_and_disable(self):
        ed = self._make_ssh_key('ssh-ed25519', seed=51, comment='ed@host')
        ec = self._make_ssh_key('ecdsa-sha2-nistp256', seed=52, comment='ec@host')
        sk = self._make_ssh_key('sk-ssh-ed25519@openssh.com', seed=53, comment='sk@host')
        with tempfile.TemporaryDirectory() as tmp:
            auth = Path(tmp) / 'authorized_keys'
            auth.write_text(ed['line'] + '\n' + ec['line'] + '\n' + sk['line'] + '\n')
            auth.chmod(0o600)
            payload = json.dumps({
                'auth': str(auth), 'ed': ed['line'], 'ec': ec['line'], 'sk': sk['line'],
                'ed_fp': ed['fp'], 'ec_fp': ec['fp'], 'sk_fp': sk['fp'],
            })
            out = self.run_ucode(f"""
import * as fs from 'fs';
let cfg = json({json.dumps(payload)});
let sid = 'sid_root_main_000000000000000001';
let root_login = {{ '.name': 'root_login', '.type': 'login', username: 'root', password: '$p$root', read: ['*'], write: ['*'] }};
let env = make_env({{
    authorized_keys_path: cfg.auth,
    authorized_keys_uid: {os.getuid()},
    dropbear_key_types: {{ 'ssh-ed25519': true }},
    uci: {{
        rpcd: [ root_login ], 'easywrt-admins': [],
        dropbear: [
            {{ '.name': 'db0', '.type': 'dropbear', enable: '1', PasswordAuth: 'off', RootPasswordAuth: 'off' }},
            {{ '.name': 'db1', '.type': 'dropbear', enable: '0', PasswordAuth: 'on', RootPasswordAuth: 'on' }}
        ]
    }}
}});
let got = admins.ssh_get({{ ubus_rpc_session: sid }}, env.deps);
let del_ec = admins.ssh_key_delete({{ ubus_rpc_session: sid, current_password: 'RootPass123!', fingerprint: cfg.ec_fp }}, env.deps);
let del_sk = admins.ssh_key_delete({{ ubus_rpc_session: sid, current_password: 'RootPass123!', fingerprint: cfg.sk_fp }}, env.deps);
let del_ed_locked = admins.ssh_key_delete({{ ubus_rpc_session: sid, current_password: 'RootPass123!', fingerprint: cfg.ed_fp }}, env.deps);
let disable = admins.ssh_settings_set({{ ubus_rpc_session: sid, current_password: 'RootPass123!', enable: false }}, env.deps);
let db_after_disable = map(env.store.data.dropbear, (s) => s.enable);
let enable_again = admins.ssh_settings_set({{ ubus_rpc_session: sid, current_password: 'RootPass123!', enable: true }}, env.deps);

fs.writefile(cfg.auth, cfg.ec + '\\n' + cfg.sk + '\\n');
let unsupported_pw_off = admins.ssh_settings_set({{ ubus_rpc_session: sid, current_password: 'RootPass123!', password_auth: false }}, env.deps);
let unsupported_off = admins.ssh_settings_set({{ ubus_rpc_session: sid, current_password: 'RootPass123!', enable: false }}, env.deps);
let after_off = map(env.store.data.dropbear, (s) => s.enable);

let env_fail = make_env({{
    authorized_keys_path: cfg.auth,
    authorized_keys_uid: {os.getuid()},
    dropbear_key_types: {{ 'ssh-ed25519': true }},
    uci: {{
        rpcd: [ root_login ], 'easywrt-admins': [],
        dropbear: [ {{ '.name': 'db0', '.type': 'dropbear', enable: '1', PasswordAuth: 'on', RootPasswordAuth: 'on' }} ]
    }}
}});
env_fail.deps.dropbear_key_types = () => null;
let detect_fail_pw_off = admins.ssh_settings_set({{ ubus_rpc_session: sid, current_password: 'RootPass123!', password_auth: false }}, env_fail.deps);

print(sprintf('%J', {{
    got, del_ec, del_sk, del_ed_locked, disable, db_after_disable, enable_again,
    unsupported_pw_off, unsupported_off, after_off, detect_fail_pw_off
}}));
""")
            keys = {k['fingerprint']: k for k in out['got']['keys']}
            self.assertTrue(keys[ed['fp']]['usable'])
            self.assertFalse(keys[ec['fp']]['usable'])
            self.assertFalse(keys[sk['fp']]['usable'])
            self.assertEqual(out['del_ec'], {'ok': True, 'deleted': ec['fp'], 'count': 2})
            self.assertEqual(out['del_sk'], {'ok': True, 'deleted': sk['fp'], 'count': 1})
            self.assertEqual(out['del_ed_locked'], {'ok': False, 'error': 'ssh_lockout_last_key'})
            self.assertTrue(out['disable']['ok'])
            self.assertEqual(out['db_after_disable'], ['0', '0'])
            self.assertFalse(out['disable']['settings']['enable'])
            self.assertTrue(out['enable_again']['ok'])
            self.assertEqual(out['unsupported_pw_off'], {'ok': False, 'error': 'ssh_lockout_no_keys'})
            self.assertTrue(out['unsupported_off']['ok'])
            self.assertEqual(out['after_off'], ['0', '0'])
            self.assertEqual(out['detect_fail_pw_off'], {'ok': False, 'error': 'ssh_lockout_no_keys'})

    def test_ssh_settings_per_section_changes_and_exact_rollback(self):
        k1 = self._make_ssh_key('ssh-ed25519', seed=51, comment='one@host')
        with tempfile.TemporaryDirectory() as tmp:
            auth_keys = Path(tmp) / 'authorized_keys'
            auth_keys.write_text(k1['line'] + '\n')
            auth_keys.chmod(0o600)
            out = self.run_ucode(f'''
let sid = 'sid_root_main_000000000000000001';
let pw = 'RootPass123!';
let root_login = {{ '.name': 'root_login', '.type': 'login', username: 'root', password: '$p$root', read: ['*'], write: ['*'] }};
let nets = [
    {{ '.name': 'lan', '.type': 'interface', device: 'br-lan', proto: 'static' }},
    {{ '.name': 'wan', '.type': 'interface', device: 'eth0', proto: 'dhcp' }}
];
function env(db, opts) {{
    let o = opts ?? {{}};
    o.authorized_keys_path = {json.dumps(str(auth_keys))};
    o.authorized_keys_uid = {os.getuid()};
    o.uci = {{ rpcd: [ root_login ], 'easywrt-admins': [], dropbear: db, network: nets }};
    return make_env(o);
}}
function snap(e) {{ return sprintf('%J', e.store.data.dropbear); }}
function call(e, extra) {{
    let a = {{ ubus_rpc_session: sid, current_password: pw }};
    for (let k, v in extra) a[k] = v;
    return admins.ssh_settings_set(a, e.deps);
}}

// Two sections: disabled second must never be touched by settings writes.
let e1 = env([
    {{ '.name': 'db0', '.type': 'dropbear', enable: '1', PasswordAuth: 'on', RootPasswordAuth: 'on', Port: '2222' }},
    {{ '.name': 'db1', '.type': 'dropbear', enable: '0', PasswordAuth: 'on', RootPasswordAuth: 'on', Interface: 'wan', Port: '2223' }}
]);
let b1 = snap(e1);
let noop1 = call(e1, {{ enable: true, password_auth: true, root_password_auth: true }});
let a1_noop = snap(e1);
let off_pw = call(e1, {{ password_auth: false }});
let a1_pw = snap(e1);
let off_root = call(e1, {{ root_password_auth: false }});
let a1_root = snap(e1);
let disable1 = call(e1, {{ enable: false }});
let a1_disable = snap(e1);
let db1_after_disable = {{ ...e1.store.data.dropbear[1] }};
let e1_reloads = e1.get_dropbear_reloads();

// Two enabled key-only sections: password_auth/root_password_auth true only touches primary.
let e2 = env([
    {{ '.name': 'db0', '.type': 'dropbear', enable: '1', PasswordAuth: 'off', RootPasswordAuth: 'off', Port: '2222' }},
    {{ '.name': 'db2', '.type': 'dropbear', enable: '1', PasswordAuth: 'off', RootPasswordAuth: 'off', Interface: 'wan', Port: '2224' }}
]);
let b2 = snap(e2);
let pw_on = call(e2, {{ password_auth: true }});
let a2_pw = snap(e2);
let root_on = call(e2, {{ root_password_auth: true }});
let a2_root = snap(e2);

// All disabled: enable=true enables only the first, leaves the rest disabled.
let e3 = env([
    {{ '.name': 'db0', '.type': 'dropbear', enable: '0', PasswordAuth: 'on', RootPasswordAuth: 'on', Port: '2222' }},
    {{ '.name': 'db1', '.type': 'dropbear', enable: '0', PasswordAuth: 'on', RootPasswordAuth: 'on', Interface: 'wan', Port: '2223' }}
]);
let b3 = snap(e3);
let enable_first = call(e3, {{ enable: true }});
let a3 = snap(e3);

// Three sections: custom disabled second, key-only custom second enabled section, LAN replacement.
let e4 = env([
    {{ '.name': 'db0', '.type': 'dropbear', enable: '1', PasswordAuth: 'on', RootPasswordAuth: 'on', Port: '2222' }},
    {{ '.name': 'db1', '.type': 'dropbear', enable: '0', PasswordAuth: 'on', RootPasswordAuth: 'on', Interface: 'wan', Port: '2223' }},
    {{ '.name': 'db2', '.type': 'dropbear', enable: '1', PasswordAuth: 'off', RootPasswordAuth: 'off', Interface: 'wan', Port: '2224' }}
]);
let b4 = snap(e4);
let lan_conflict = call(e4, {{ lan_only: true }});
let a4_conflict = snap(e4);
let lan_replace = call(e4, {{ lan_only: true, replace_interface: true }});
let a4_replace = snap(e4);

// lan_only=false removes LAN restrictions only; custom and disabled sections stay untouched.
let e5 = env([
    {{ '.name': 'db0', '.type': 'dropbear', enable: '1', PasswordAuth: 'on', RootPasswordAuth: 'on', Interface: 'lan', Port: '2222' }},
    {{ '.name': 'db1', '.type': 'dropbear', enable: '0', PasswordAuth: 'on', RootPasswordAuth: 'on', Interface: 'lan', Port: '2223' }},
    {{ '.name': 'db2', '.type': 'dropbear', enable: '1', PasswordAuth: 'on', RootPasswordAuth: 'on', Interface: 'wan', Port: '2224' }}
]);
let b5 = snap(e5);
let lan_off = call(e5, {{ lan_only: false }});
let a5 = snap(e5);

// Reload failure restores exactly the options written, leaving disabled sections untouched.
let e6 = env([
    {{ '.name': 'db0', '.type': 'dropbear', enable: '1', PasswordAuth: 'on', RootPasswordAuth: 'on', Port: '2222' }},
    {{ '.name': 'db1', '.type': 'dropbear', enable: '1', PasswordAuth: 'off', RootPasswordAuth: 'off', Port: '2224' }},
    {{ '.name': 'db2', '.type': 'dropbear', enable: '0', PasswordAuth: 'on', RootPasswordAuth: 'on', Interface: 'wan', Port: '2223' }}
], {{ dropbear_reload_results: [ false, true ] }});
let b6 = snap(e6);
let rollback = call(e6, {{ password_auth: false, root_password_auth: false, lan_only: true, replace_interface: true }});
let a6 = snap(e6);

print(sprintf('%J', {{
    b1, a1_noop, noop1, off_pw, a1_pw, off_root, a1_root, disable1, a1_disable, db1_after_disable, e1_reloads,
    b2, pw_on, a2_pw, root_on, a2_root,
    b3, enable_first, a3,
    b4, lan_conflict, a4_conflict, lan_replace, a4_replace,
    b5, lan_off, a5,
    b6, rollback, a6
}}));
''')
            self.assertTrue(out['noop1']['ok'])
            self.assertEqual(out['b1'], out['a1_noop'])
            self.assertEqual(out['e1_reloads'], 3)
            self.assertTrue(out['off_pw']['ok'])
            cfg1_pw = json.loads(out['a1_pw'])
            self.assertEqual(cfg1_pw[0]['PasswordAuth'], 'off')
            self.assertEqual(cfg1_pw[1], json.loads(out['b1'])[1])
            self.assertTrue(out['off_root']['ok'])
            cfg1_root = json.loads(out['a1_root'])
            self.assertEqual(cfg1_root[0]['RootPasswordAuth'], 'off')
            self.assertEqual(cfg1_root[1], json.loads(out['b1'])[1])
            self.assertTrue(out['disable1']['ok'])
            cfg1_dis = json.loads(out['a1_disable'])
            self.assertEqual(cfg1_dis[0]['enable'], '0')
            self.assertEqual(out['db1_after_disable'], json.loads(out['b1'])[1])

            self.assertTrue(out['pw_on']['ok'])
            cfg2_pw = json.loads(out['a2_pw'])
            self.assertEqual(cfg2_pw[0]['PasswordAuth'], 'on')
            self.assertEqual(cfg2_pw[1]['PasswordAuth'], 'off')
            self.assertTrue(out['root_on']['ok'])
            cfg2_root = json.loads(out['a2_root'])
            self.assertEqual(cfg2_root[0]['RootPasswordAuth'], 'on')
            self.assertEqual(cfg2_root[1]['RootPasswordAuth'], 'off')

            self.assertTrue(out['enable_first']['ok'])
            cfg3 = json.loads(out['a3'])
            self.assertEqual(cfg3[0]['enable'], '1')
            self.assertEqual(cfg3[1], json.loads(out['b3'])[1])

            self.assertEqual(out['lan_conflict'], {'ok': False, 'error': 'custom_interface_conflict'})
            self.assertEqual(out['b4'], out['a4_conflict'])
            self.assertTrue(out['lan_replace']['ok'])
            cfg4 = json.loads(out['a4_replace'])
            self.assertEqual(cfg4[0]['Interface'], 'lan')
            self.assertEqual(cfg4[1], json.loads(out['b4'])[1])
            self.assertEqual(cfg4[2]['Interface'], 'lan')
            self.assertEqual(cfg4[2]['Port'], '2224')

            self.assertTrue(out['lan_off']['ok'])
            cfg5 = json.loads(out['a5'])
            self.assertNotIn('Interface', cfg5[0])
            self.assertEqual(cfg5[1], json.loads(out['b5'])[1])
            self.assertEqual(cfg5[2], json.loads(out['b5'])[2])

            self.assertEqual(out['rollback'], {'ok': False, 'error': 'reload_failed_restored'})
            self.assertEqual(out['b6'], out['a6'])

    def test_ssh_restricted_key_options_not_usable_for_lockout(self):
        k1 = self._make_ssh_key('ssh-ed25519', seed=61, comment='one@host')
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            restricted_only = base / 'restricted_only'
            restricted_only.write_text('command="/bin/true",no-pty ' + k1['line'] + '\n')
            restricted_only.chmod(0o600)
            mixed = base / 'mixed'
            mixed.write_text('restrict,from="192.168.1.10" ' + k1['line'] + '\n' + k1['line'] + '\n')
            mixed.chmod(0o600)
            out = self.run_ucode(f'''
let sid = 'sid_root_main_000000000000000001';
let pw = 'RootPass123!';
let root_login = {{ '.name': 'root_login', '.type': 'login', username: 'root', password: '$p$root', read: ['*'], write: ['*'] }};
function env(path) {{
    return make_env({{
        authorized_keys_path: path,
        authorized_keys_uid: {os.getuid()},
        uci: {{
            rpcd: [ root_login ], 'easywrt-admins': [],
            dropbear: [ {{ '.name': 'db0', '.type': 'dropbear', enable: '1', PasswordAuth: 'off', RootPasswordAuth: 'off', Port: '2222' }} ]
        }}
    }});
}}
let e1 = env({json.dumps(str(restricted_only))});
let get1 = admins.ssh_get({{ ubus_rpc_session: sid }}, e1.deps);
let lock1 = admins.ssh_settings_set({{
    ubus_rpc_session: sid, current_password: pw,
    enable: true, password_auth: false, root_password_auth: false
}}, e1.deps);
let del1 = admins.ssh_key_delete({{
    ubus_rpc_session: sid, current_password: pw, fingerprint: {json.dumps(k1['fp'])}
}}, e1.deps);
let file_after = e1.deps.cursor().get_all ? '' : '';

let e2 = env({json.dumps(str(mixed))});
let get2 = admins.ssh_get({{ ubus_rpc_session: sid }}, e2.deps);
let lock2 = admins.ssh_key_delete({{
    ubus_rpc_session: sid, current_password: pw, fingerprint: {json.dumps(k1['fp'])}
}}, e2.deps);

let e3 = env({json.dumps(str(base / 'missing'))});
e3.deps.authorized_keys_path = {json.dumps(str(base / 'newkeys'))};
let lock3 = admins.ssh_settings_set({{
    ubus_rpc_session: sid, current_password: pw,
    enable: true, password_auth: false, root_password_auth: false
}}, e3.deps);

print(sprintf('%J', {{ get1, lock1, del1, get2, lock2, lock3 }}));
''')
            self.assertTrue(out['get1']['ok'])
            self.assertEqual(len(out['get1']['keys']), 1)
            self.assertTrue(out['get1']['keys'][0]['restricted'])
            self.assertTrue(out['get1']['keys'][0]['usable'])
            self.assertEqual(out['lock1'], {'ok': False, 'error': 'ssh_lockout_no_keys'})
            self.assertTrue(out['del1']['ok'])
            self.assertEqual(out['del1']['deleted'], k1['fp'])

            self.assertTrue(out['get2']['ok'])
            self.assertEqual(len(out['get2']['keys']), 1)
            self.assertFalse(out['get2']['keys'][0]['restricted'])
            self.assertTrue(out['get2']['keys'][0]['usable'])
            self.assertEqual(out['lock2'], {'ok': False, 'error': 'ssh_lockout_last_key'})

            self.assertEqual(out['lock3'], {'ok': False, 'error': 'ssh_lockout_no_keys'})

    def test_ssh_lan_requires_live_interface_address(self):
        out = self.run_ucode(r'''
let sid = 'sid_root_main_000000000000000001';
let root_login = { '.name': 'root_login', '.type': 'login', username: 'root', password: '$p$root', read: ['*'], write: ['*'] };
let nets = [ { '.name': 'lan', '.type': 'interface', device: 'br-lan', proto: 'static' } ];
function env(status) {
    return make_env({
        interface_status: status,
        uci: {
            rpcd: [ root_login ], 'easywrt-admins': [],
            dropbear: [ { '.name': 'db0', '.type': 'dropbear', enable: '1', PasswordAuth: 'on', RootPasswordAuth: 'on', Port: '2222' } ],
            network: nets
        }
    });
}
function call(e) {
    return admins.ssh_settings_set({
        ubus_rpc_session: sid, current_password: 'RootPass123!', lan_only: true
    }, e.deps);
}
function snap(e) { return sprintf('%J', e.store.data.dropbear); }
let e_no_addr = env(() => ({ up: true }));
let b_no_addr = snap(e_no_addr);
let no_addr = call(e_no_addr);
let a_no_addr = snap(e_no_addr);

let e_down = env(() => ({ up: false, 'ipv4-address': [ { address: '192.168.1.1', mask: 24 } ] }));
let b_down = snap(e_down);
let down = call(e_down);
let a_down = snap(e_down);

let e_unavailable = env(() => null);
let b_unavailable = snap(e_unavailable);
let unavailable = call(e_unavailable);
let a_unavailable = snap(e_unavailable);

let e_link_local = env(() => ({ up: true, 'ipv6-address': [ { address: 'fe80::1', prefix: 64 } ] }));
let b_link_local = snap(e_link_local);
let link_local = call(e_link_local);
let a_link_local = snap(e_link_local);

let e_v6 = env(() => ({ up: true, 'ipv6-address': [ { address: 'fd00::1', prefix: 64 } ] }));
let v6 = call(e_v6);
let a_v6 = snap(e_v6);

let e_v4 = env(() => ({ up: true, 'ipv4-address': [ { address: '192.168.1.1', mask: 24 } ] }));
let v4 = call(e_v4);
let a_v4 = snap(e_v4);

print(sprintf('%J', {
    no_addr, b_no_addr, a_no_addr,
    down, b_down, a_down,
    unavailable, b_unavailable, a_unavailable,
    link_local, b_link_local, a_link_local,
    v6, a_v6, v4, a_v4
}));
''')
        for key in ('no_addr', 'down', 'unavailable', 'link_local'):
            self.assertEqual(out[key], {'ok': False, 'error': 'lan_interface_missing'}, key)
            self.assertEqual(out['b_' + key], out['a_' + key], key)
        self.assertTrue(out['v6']['ok'])
        self.assertTrue(out['v6']['settings']['lan_only'])
        self.assertEqual(out['v6']['settings']['interface'], 'lan')
        self.assertTrue(out['v4']['ok'])
        self.assertTrue(out['v4']['settings']['lan_only'])
        self.assertEqual(out['v4']['settings']['interface'], 'lan')

    def test_ssh_lan_detection_refuses_missing_and_preserves_restricted_listener(self):
        out = self.run_ucode(r"""
let sid = 'sid_root_main_000000000000000001';
let root_login = { '.name': 'root_login', '.type': 'login', username: 'root', password: '$p$root', read: ['*'], write: ['*'] };
let env = make_env({
    uci: {
        rpcd: [ root_login ], 'easywrt-admins': [],
        dropbear: [ { '.name': 'db0', '.type': 'dropbear', PasswordAuth: 'on', RootPasswordAuth: 'on', Interface: 'wan' } ],
        network: [
            { '.name': 'wan', '.type': 'interface', device: 'br-wan', proto: 'dhcp' },
            { '.name': 'guest', '.type': 'interface', device: 'br-guest', proto: 'static' }
        ]
    }
});
let res = admins.ssh_settings_set({
    ubus_rpc_session: sid, current_password: 'RootPass123!', lan_only: true, replace_interface: true
}, env.deps);
let db = { ...env.store.data.dropbear[0] };
let env_empty_lan = make_env({
    uci: {
        rpcd: [ root_login ], 'easywrt-admins': [],
        dropbear: [ { '.name': 'db0', '.type': 'dropbear', PasswordAuth: 'on', RootPasswordAuth: 'on' } ],
        network: [ { '.name': 'lan', '.type': 'interface', proto: 'static' } ]
    }
});
let res_empty = admins.ssh_settings_set({
    ubus_rpc_session: sid, current_password: 'RootPass123!', lan_only: true
}, env_empty_lan.deps);
print(sprintf('%J', { res, db, res_empty }));
""")
        self.assertEqual(out['res'], {'ok': False, 'error': 'lan_interface_missing'})
        self.assertEqual(out['db']['Interface'], 'wan')
        self.assertEqual(out['res_empty'], {'ok': False, 'error': 'lan_interface_missing'})

    def test_ssh_multi_section_aggregates_and_enabled_section_guards(self):
        ed = self._make_ssh_key('ssh-ed25519', seed=71)
        with tempfile.TemporaryDirectory() as tmp:
            auth = Path(tmp) / 'authorized_keys'
            auth.write_text(ed['line'] + '\n')
            auth.chmod(0o600)
            payload = json.dumps({'auth': str(auth), 'ed_fp': ed['fp']})
            out = self.run_ucode(f"""
import * as fs from 'fs';
let cfg = json({json.dumps(payload)});
let sid = 'sid_root_main_000000000000000001';
let root_login = {{ '.name': 'root_login', '.type': 'login', username: 'root', password: '$p$root', read: ['*'], write: ['*'] }};
function make(sections) {{
    return make_env({{
        authorized_keys_path: cfg.auth,
        authorized_keys_uid: {os.getuid()},
        uci: {{ rpcd: [ root_login ], 'easywrt-admins': [], dropbear: sections }}
    }});
}}
let all_disabled = make([
    {{ '.name': 'db0', '.type': 'dropbear', enable: '0', PasswordAuth: 'on', RootPasswordAuth: 'on' }},
    {{ '.name': 'db1', '.type': 'dropbear', enable: '0', PasswordAuth: 'on', RootPasswordAuth: 'on' }}
]);
let disabled_get = admins.ssh_get({{ ubus_rpc_session: sid }}, all_disabled.deps);

// Split password auth across two enabled sections must not count as password login available.
let split = make([
    {{ '.name': 'db0', '.type': 'dropbear', enable: '1', PasswordAuth: 'on', RootPasswordAuth: 'off' }},
    {{ '.name': 'db1', '.type': 'dropbear', enable: '1', PasswordAuth: 'off', RootPasswordAuth: 'on' }}
]);
let split_get = admins.ssh_get({{ ubus_rpc_session: sid }}, split.deps);
let split_delete = admins.ssh_key_delete({{ ubus_rpc_session: sid, current_password: 'RootPass123!', fingerprint: cfg.ed_fp }}, split.deps);

// One enabled section with both password logins on allows deleting the last key.
let available = make([
    {{ '.name': 'db0', '.type': 'dropbear', enable: '1', PasswordAuth: 'on', RootPasswordAuth: 'off' }},
    {{ '.name': 'db1', '.type': 'dropbear', enable: '1', PasswordAuth: 'on', RootPasswordAuth: 'on' }}
]);
let available_delete = admins.ssh_key_delete({{ ubus_rpc_session: sid, current_password: 'RootPass123!', fingerprint: cfg.ed_fp }}, available.deps);

print(sprintf('%J', {{ disabled_get, split_get, split_delete, available_delete }}));
""")
            self.assertFalse(out['disabled_get']['settings']['enable'])
            self.assertEqual(len(out['disabled_get']['settings']['sections']), 2)
            self.assertTrue(out['split_get']['settings']['enable'])
            self.assertTrue(out['split_get']['settings']['password_auth'])
            self.assertTrue(out['split_get']['settings']['root_password_auth'])
            self.assertEqual(out['split_delete'], {'ok': False, 'error': 'ssh_lockout_last_key'})
            self.assertEqual(out['available_delete'], {'ok': True, 'deleted': ed['fp'], 'count': 0})

    def test_ssh_settings_commit_failure_removes_new_section(self):
        out = self.run_ucode(r"""
let sid = 'sid_root_main_000000000000000001';
let root_login = { '.name': 'root_login', '.type': 'login', username: 'root', password: '$p$root', read: ['*'], write: ['*'] };
let env = make_env({
    uci: { rpcd: [ root_login ], 'easywrt-admins': [], dropbear: [] }
});
env.store.fail_commit_box.cfg = 'dropbear';
let res = admins.ssh_settings_set({
    ubus_rpc_session: sid, current_password: 'RootPass123!', enable: false
}, env.deps);
print(sprintf('%J', { res, sections: env.store.data.dropbear ?? [] }));
""")
        self.assertEqual(out['res'], {'ok': False, 'error': 'commit_failed'})
        self.assertEqual(out['sections'], [])

    def test_ssh_settings_commit_revert_and_authorized_keys_owner_mode(self):
        k = self._make_ssh_key('ssh-ed25519', seed=61)
        with tempfile.TemporaryDirectory() as tmp:
            auth = Path(tmp) / 'authorized_keys'
            auth.write_text(k['line'] + '\n')
            auth.chmod(0o600)
            payload = json.dumps({'auth': str(auth)})
            out = self.run_ucode(f"""
import * as fs from 'fs';
let cfg = json({json.dumps(payload)});
let sid = 'sid_root_main_000000000000000001';
let root_login = {{ '.name': 'root_login', '.type': 'login', username: 'root', password: '$p$root', read: ['*'], write: ['*'] }};
let env = make_env({{
    authorized_keys_path: cfg.auth,
    authorized_keys_uid: {os.getuid()},
    uci: {{
        rpcd: [ root_login ], 'easywrt-admins': [],
        dropbear: [ {{ '.name': 'db0', '.type': 'dropbear', enable: '1', PasswordAuth: 'on', RootPasswordAuth: 'on' }} ]
    }}
}});
env.store.fail_commit_box.cfg = 'dropbear';
let commit_fail = admins.ssh_settings_set({{ ubus_rpc_session: sid, current_password: 'RootPass123!', enable: false }}, env.deps);
let after = {{ ...env.store.data.dropbear[0] }};
env.store.fail_commit_box.cfg = null;
let good = admins.ssh_get({{ ubus_rpc_session: sid }}, env.deps);
fs.chmod(cfg.auth, 0o666);
let writable = admins.ssh_get({{ ubus_rpc_session: sid }}, env.deps);
fs.chmod(cfg.auth, 0o644);
let readable = admins.ssh_get({{ ubus_rpc_session: sid }}, env.deps);
fs.chmod(cfg.auth, 0o600);
let wrong_owner = make_env({{ authorized_keys_path: cfg.auth, authorized_keys_uid: {os.getuid() + 1}, uci: env.store.data }});
let owner_bad = admins.ssh_get({{ ubus_rpc_session: sid }}, wrong_owner.deps);
print(sprintf('%J', {{ commit_fail, after, good, writable, readable, owner_bad }}));
""")
            self.assertEqual(out['commit_fail'], {'ok': False, 'error': 'commit_failed'})
            self.assertEqual(out['after']['PasswordAuth'], 'on')
            self.assertEqual(out['after']['RootPasswordAuth'], 'on')
            self.assertNotEqual(out['after'].get('enable'), '0')
            self.assertTrue(out['good']['ok'])
            self.assertEqual(out['writable'], {'ok': False, 'error': 'unsafe_authorized_keys'})
            self.assertTrue(out['readable']['ok'])
            self.assertEqual(out['owner_bad'], {'ok': False, 'error': 'unsafe_authorized_keys'})

    def test_ucode_2410_and_2512_export_function_syntax(self):
        for rel in ('admins.uc', 'timeline.uc'):
            lines = (CORTEX_DIR / rel).read_text().splitlines()
            for i, line in enumerate(lines, 1):
                if line.startswith('export function '):
                    for j in range(i, len(lines)):
                        if lines[j].startswith('}'):
                            self.assertEqual(lines[j], '};', f'{rel}:{j + 1} missing trailing semicolon for {line}')
                            break
        for exe in BUILDS:
            with self.subTest(ucode=str(exe)):
                out = self.run_ucode('print(sprintf("%J", { ok: type(admins.ssh_get) == "function" }));', exe=exe)
                self.assertTrue(out['ok'])


class AdminsHookTest(unittest.TestCase):
    def test_hook_shell_syntax(self):
        res = subprocess.run(['sh', '-n', str(HOOK)], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_hook_preserves_root_only_config_across_remove_and_upgrade(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / 'root'
            log = base / 'rpcd.log'
            for d in ('etc/config', 'etc/init.d', 'tmp/luci-modulecache', 'var/lock', 'proc'):
                (root / d).mkdir(parents=True)
            rpcd = root / 'etc/init.d/rpcd'
            rpcd.write_text(f'#!/bin/sh\necho "$1" >> "{log}"\n')
            rpcd.chmod(0o755)
            cfg = root / 'etc/config/easywrt-admins'
            cfg.write_text("config account\n\toption username 'alice'\n\toption role 'network_admin'\n")
            cfg.chmod(0o644)

            env = {
                **os.environ,
                'EASYWRT_ROOT': str(root),
                'EASYWRT_PILOT_LIB': str(HOOK_LIB),
            }

            # Install tightens permissions to 0600 and reloads rpcd.
            r = subprocess.run(['/bin/sh', str(HOOK), 'install'], env=env, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(stat.S_IMODE(cfg.stat().st_mode), 0o600)
            self.assertIn('reload', log.read_text())

            # Remove backs up config root-only; package manager deletes config; post-remove restores 0600.
            r = subprocess.run(['/bin/sh', str(HOOK), 'remove'], env=env, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            backup = root / 'var/run/easywrt/.easywrt-admins-config'
            self.assertTrue(backup.is_file())
            self.assertEqual(stat.S_IMODE(backup.stat().st_mode), 0o600)

            cfg.unlink()
            r = subprocess.run(['/bin/sh', str(HOOK), 'post-remove'], env=env, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertTrue(cfg.is_file())
            self.assertEqual(stat.S_IMODE(cfg.stat().st_mode), 0o600)
            self.assertIn("option username 'alice'", cfg.read_text())
            self.assertFalse(backup.exists())

            # Upgrade preserves config, keeps 0600, logs update notice, reloads rpcd.
            r = subprocess.run(['/bin/sh', str(HOOK), 'upgrade'], env=env, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn('Admins add-on updated', r.stderr)
            self.assertEqual(stat.S_IMODE(cfg.stat().st_mode), 0o600)


if __name__ == '__main__':
    unittest.main()
