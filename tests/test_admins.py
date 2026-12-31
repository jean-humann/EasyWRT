"""Comprehensive tests for easywrt-addon-admins backend, RBAC roles, and lifecycle hook."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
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
            found.append(rp)
    for pattern in ('.work/ctest*/ucode', '.work/ucode-src/build/ucode'):
        for p in sorted(ROOT.glob(pattern)):
            if p.is_file() and (p.parent / 'fs.so').exists():
                rp = p.resolve()
                if rp not in seen:
                    seen.add(rp)
                    found.append(rp)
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
	function ensure_cfg(cfg) {
		data[cfg] ??= [];
		return data[cfg];
	}
	function find_sec(cfg, name) {
		for (let s in ensure_cfg(cfg))
			if (s['.name'] == name) return s;
		return null;
	}
	return {
		data,
		committed,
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
			commit: (cfg) => {
				push(committed, cfg);
				return true;
			},
			revert: (cfg) => true
		})
	};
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
		chmod_config: (path) => { push(chmods, path); },
		audit: (msg) => { push(audits, msg); },
		now: () => 1700000000
	};
	return { store, shadow, sessions, destroyed, get_reloads: () => reloads, chmods, audits, sys_pw, deps };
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
            'easywrt-notify',
            'cortex-chanai', 'cortex-clientid', 'cortex-latency',
            'cortex-multiwan', 'cortex-speedtest', 'luci-base',
        }
        expected_net_write = {
            'easywrt-self', 'easywrt-network', 'easywrt-wifi', 'easywrt-vpn',
            'easywrt-sqm', 'easywrt-aps', 'easywrt-profiles', 'easywrt-protection',
            'easywrt-activity', 'easywrt-notify',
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
            'easywrt-traffic', 'cortex-clientid', 'cortex-latency',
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

    def test_last_admin_guard_uses_real_rpcd_access(self):
        out = self.run_ucode(r'''
let env = make_env({
	uci: {
		rpcd: [
			{ '.name': 'narrow_login', '.type': 'login', username: 'narrow', password: fake_crypt('NarrowPass123!', '$6$narrowsalt0000001$'), read: [ 'easywrt-self' ], write: [ 'easywrt-self' ] },
			{ '.name': 'shadow_login', '.type': 'login', username: 'shadow', password: '$p$ghost', read: [ '*' ], write: [ '*' ] }
		],
		'easywrt-admins': [
			{ '.name': 'narrow_meta', '.type': 'account', username: 'narrow', role: 'admin', disabled: '0' },
			{ '.name': 'shadow_meta', '.type': 'account', username: 'shadow', role: 'admin', disabled: '0' }
		]
	},
	sessions: {
		'sid_root': { timeout: 3600, expires: 3500, data: { username: 'root' } }
	},
	shadow: { root: { pwdp: fake_crypt('RootPass123!', '$6$rootsalt00000001$') }, ghost: { pwdp: '!' } }
});
let listed = admins.list({ ubus_rpc_session: 'sid_root' }, env.deps);
let del_narrow = admins.remove_account({ ubus_rpc_session: 'sid_root', current_password: 'RootPass123!', username: 'narrow' }, env.deps);
let del_shadow = admins.remove_account({ ubus_rpc_session: 'sid_root', current_password: 'RootPass123!', username: 'shadow' }, env.deps);
let roles = {};
for (let a in listed.accounts) roles[a.username] = a.role;
print(sprintf('%J', { roles, del_narrow, del_shadow, remaining: map(env.store.data.rpcd, (s) => s.username) }));
''')
        self.assertEqual(out['roles']['narrow'], 'viewer')
        self.assertTrue(out['del_narrow']['ok'])
        self.assertTrue(out['del_shadow']['ok'])
        self.assertEqual(out['remaining'], [])

    def test_list_reports_last_admin_from_real_rpcd_access(self):
        out = self.run_ucode(r'''
let env = make_env({
	uci: {
		rpcd: [
			{ '.name': 'root_login', '.type': 'login', username: 'root', password: '$p$root', read: [ '*' ], write: [ '*' ] },
			{ '.name': 'bob_login', '.type': 'login', username: 'bob', password: fake_crypt('BobPass123!', '$6$bobsalt000000001$'), read: [ '*' ], write: [ '*' ] },
			{ '.name': 'carol_login', '.type': 'login', username: 'carol', password: '!', read: [ '*' ], write: [ '*' ] },
			{ '.name': 'narrow_login', '.type': 'login', username: 'narrow', password: fake_crypt('NarrowPass123!', '$6$narrowsalt0000001$'), read: [ 'easywrt-self' ], write: [ 'easywrt-self' ] }
		],
		'easywrt-admins': [
			{ '.name': 'bob_meta', '.type': 'account', username: 'bob', role: 'admin', disabled: '0' },
			{ '.name': 'carol_meta', '.type': 'account', username: 'carol', role: 'admin', disabled: '1' },
			{ '.name': 'narrow_meta', '.type': 'account', username: 'narrow', role: 'admin', disabled: '0' }
		]
	},
	sessions: {
		'sid_bob': { timeout: 3600, expires: 3500, data: { username: 'bob' } }
	},
	shadow: { root: { pwdp: '!' } }
});
let first = admins.list({ ubus_rpc_session: 'sid_bob' }, env.deps);
let flags = {};
for (let a in first.accounts) flags[a.username] = a.last_admin;
let env2 = make_env({
	uci: {
		rpcd: [
			{ '.name': 'root_login', '.type': 'login', username: 'root', password: '$p$root', read: [ '*' ], write: [ '*' ] },
			{ '.name': 'bob_login', '.type': 'login', username: 'bob', password: fake_crypt('BobPass123!', '$6$bobsalt000000001$'), read: [ '*' ], write: [ '*' ] }
		],
		'easywrt-admins': [
			{ '.name': 'bob_meta', '.type': 'account', username: 'bob', role: 'admin', disabled: '0' }
		]
	},
	sessions: {
		'sid_root': { timeout: 3600, expires: 3500, data: { username: 'root' } }
	}
});
let both = admins.list({ ubus_rpc_session: 'sid_root' }, env2.deps);
let both_flags = {};
for (let a in both.accounts) both_flags[a.username] = a.last_admin;
let removed = admins.remove_account({ ubus_rpc_session: 'sid_root', current_password: 'RootPass123!', username: 'bob' }, env2.deps);
let after = admins.list({ ubus_rpc_session: 'sid_root' }, env2.deps);
print(sprintf('%J', {
	flags,
	both_flags,
	removed,
	after: after.accounts[0].last_admin,
	demote_denied: admins.update({ ubus_rpc_session: 'sid_root', current_password: 'RootPass123!', username: 'root', role: 'viewer' }, env2.deps)
}));
''')
        self.assertEqual(out['flags'], {'root': False, 'bob': True, 'carol': False, 'narrow': False})
        self.assertEqual(out['both_flags'], {'root': False, 'bob': False})
        self.assertTrue(out['removed']['ok'])
        self.assertTrue(out['after'])
        self.assertEqual(out['demote_denied'], {'ok': False, 'error': 'root_immutable'})

    def test_duplicate_login_sections_all_grant_role_and_last_admin(self):
        out = self.run_ucode(r'''
let env = make_env({
	uci: {
		rpcd: [
			{ '.name': 'root_login', '.type': 'login', username: 'root', password: '!', read: [ '*' ], write: [ '*' ] },
			{ '.name': 'bob_login_1', '.type': 'login', username: 'bob', password: fake_crypt('BobPass123!', '$6$bobsalt00000001$'), read: [ 'easywrt-self' ], write: [] },
			{ '.name': 'bob_login_2', '.type': 'login', username: 'bob', password: fake_crypt('BobPass123!', '$6$bobsalt00000002$'), read: [ '*' ], write: [ '*' ] }
		],
		'easywrt-admins': [
			{ '.name': 'bob_meta', '.type': 'account', username: 'bob', role: 'viewer', display_name: 'Bob', disabled: '0' }
		]
	},
	sessions: {
		'sid_root_1': { timeout: 3600, expires: 3400, data: { username: 'root' } },
		'sid_bob_1': { timeout: 3600, expires: 3100, data: { username: 'bob' } }
	}
});
let listed = admins.list({ ubus_rpc_session: 'sid_bob_1' }, env.deps);
let who = admins.whoami({ ubus_rpc_session: 'sid_bob_1' }, env.deps);
let bob = null;
for (let a in (listed.accounts ?? [])) if (a.username == 'bob') bob = a;
print(sprintf('%J', { ok: listed.ok, error: listed.error, who, bob }));
''')
        self.assertTrue(out['ok'], out)
        self.assertEqual(out['who']['role'], 'admin')
        self.assertTrue(out['who']['can_manage_admins'])
        self.assertEqual(out['bob']['role'], 'admin')
        self.assertTrue(out['bob']['last_admin'])

    def test_reenable_and_duplicate_login_sections(self):
        out = self.run_ucode(r'''
let env = make_env({
	uci: {
		rpcd: [
			{ '.name': 'root_login', '.type': 'login', username: 'root', password: '$p$root', read: [ '*' ], write: [ '*' ] },
			{ '.name': 'bob_login_1', '.type': 'login', username: 'bob', password: fake_crypt('BobOldPass1!', '$6$bobsalt00000001$'), read: [ '*' ], write: [ '*' ] },
			{ '.name': 'bob_login_2', '.type': 'login', username: 'bob', password: fake_crypt('BobOldPass1!', '$6$bobsalt00000002$'), read: [ '*' ], write: [ '*' ] }
		],
		'easywrt-admins': [
			{ '.name': 'bob_meta', '.type': 'account', username: 'bob', role: 'viewer', display_name: 'Bob', disabled: '0' }
		]
	},
	sessions: {
		'sid_root_1': { timeout: 3600, expires: 3400, data: { username: 'root' } },
		'sid_bob_1': { timeout: 3600, expires: 3100, data: { username: 'bob' } }
	}
});
// Fix meta username typo? No, create separate bob account meta via env edit not needed; set correct:
env.store.data['easywrt-admins'][0].username = 'bob';
env.store.data['easywrt-admins'][0].role = 'viewer';

let disable = admins.update({ ubus_rpc_session: 'sid_root_1', current_password: 'RootPass123!', username: 'bob', disabled: true }, env.deps);
let bob_pws_disabled = map(filter(env.store.data.rpcd, (s) => s.username == 'bob'), (s) => s.password);
let reset_disabled = admins.reset_password({ ubus_rpc_session: 'sid_root_1', current_password: 'RootPass123!', username: 'bob', new_password: 'BobNewPass2!' }, env.deps);
let enable = admins.update({ ubus_rpc_session: 'sid_root_1', current_password: 'RootPass123!', username: 'bob', disabled: false }, env.deps);
let bob_pws_enabled = map(filter(env.store.data.rpcd, (s) => s.username == 'bob'), (s) => s.password);
let bob_login_ok = admins.verify_password('bob', 'BobNewPass2!', env.store.data.rpcd[1], {}, env.deps);
let bob_login2_ok = admins.verify_password('bob', 'BobNewPass2!', env.store.data.rpcd[2], {}, env.deps);

let role_change = admins.update({ ubus_rpc_session: 'sid_root_1', current_password: 'RootPass123!', username: 'bob', role: 'network_admin' }, env.deps);
let bob_reads = map(filter(env.store.data.rpcd, (s) => s.username == 'bob'), (s) => s.read);

env.sessions['sid_bob_new'] = { timeout: 3600, expires: 3100, data: { username: 'bob' } };
let self_change = admins.change_my_password({ ubus_rpc_session: 'sid_bob_new', current_password: 'BobNewPass2!', new_password: 'BobNewPass3!' }, env.deps);
let bob_both_new = admins.verify_password('bob', 'BobNewPass3!', env.store.data.rpcd[1], {}, env.deps) &&
	admins.verify_password('bob', 'BobNewPass3!', env.store.data.rpcd[2], {}, env.deps);

print(sprintf('%J', {
	disable, bob_pws_disabled, reset_disabled, enable, bob_pws_enabled,
	bob_login_ok, bob_login2_ok, role_change, bob_reads, self_change, bob_both_new
}));
''')
        self.assertTrue(out['disable']['ok'])
        self.assertEqual(out['bob_pws_disabled'], ['!', '!'])
        self.assertTrue(out['reset_disabled']['ok'])
        self.assertTrue(out['enable']['ok'])
        self.assertEqual(out['bob_pws_enabled'][0], out['bob_pws_enabled'][1])
        self.assertNotEqual(out['bob_pws_enabled'][0], '!')
        self.assertTrue(out['bob_login_ok'])
        self.assertTrue(out['bob_login2_ok'])
        self.assertTrue(out['role_change']['ok'])
        self.assertEqual(out['bob_reads'][0], out['bob_reads'][1])
        self.assertIn('easywrt-network', out['bob_reads'][0])
        self.assertNotIn('*', out['bob_reads'][0])
        self.assertTrue(out['self_change']['ok'], out['self_change'])
        self.assertTrue(out['bob_both_new'])

    def test_atomic_commits_roll_back_on_second_commit_failure(self):
        out = self.run_ucode(r'''
let env = make_env();
let orig_cursor = env.deps.cursor;
let fail_cfg = null;
let fail_once = false;
env.deps.cursor = () => {
	let c = orig_cursor();
	let commit = c.commit;
	c.commit = (cfg) => {
		if (fail_once && cfg == fail_cfg) { fail_once = false; return false; }
		return commit(cfg);
	};
	return c;
};
function arm(cfg) { fail_cfg = cfg; fail_once = true; }
function snapshot() {
	let out = { rpcd: [], admins: [], luci: [] };
	for (let s in env.store.data.rpcd) push(out.rpcd, [ s['.name'], s.username, s.password, s.read ]);
	for (let s in env.store.data['easywrt-admins']) push(out.admins, [ s['.name'], s.username, s.role, s.disabled, s.saved_password ]);
	for (let s in (env.store.data.luci ?? [])) push(out.luci, [ s['.name'], s.sessiontime ]);
	return sprintf('%J', out);
}

arm('easywrt-admins');
let create_fail = admins.create({ ubus_rpc_session: 'sid_root_main_000000000000000001', current_password: 'RootPass123!', username: 'bob', password: 'BobPass123!', role: 'viewer' }, env.deps);
let after_create = snapshot();
let reloads_after_create = env.get_reloads();

// Now create bob cleanly for update/remove tests.
let create_ok = admins.create({ ubus_rpc_session: 'sid_root_main_000000000000000001', current_password: 'RootPass123!', username: 'bob', password: 'BobPass123!', role: 'viewer' }, env.deps);
let before_update = snapshot();
arm('easywrt-admins');
let update_fail = admins.update({ ubus_rpc_session: 'sid_root_main_000000000000000001', current_password: 'RootPass123!', username: 'bob', role: 'network_admin' }, env.deps);
let after_update = snapshot();

let before_remove = snapshot();
arm('easywrt-admins');
let remove_fail = admins.remove_account({ ubus_rpc_session: 'sid_root_main_000000000000000001', current_password: 'RootPass123!', username: 'bob' }, env.deps);
let after_remove = snapshot();

let before_timeout = snapshot();
arm('easywrt-admins');
let timeout_fail = admins.set_timeout({ ubus_rpc_session: 'sid_root_main_000000000000000001', timeout: 1800 }, env.deps);
let after_timeout = snapshot();

print(sprintf('%J', {
	create_fail, after_create, reloads_after_create,
	create_ok, update_fail, update_same: before_update == after_update,
	remove_fail, remove_same: before_remove == after_remove,
	timeout_fail: timeout_fail, timeout_same: before_timeout == after_timeout
}));
''')
        self.assertEqual(out['create_fail'], {'ok': False, 'error': 'commit_failed'})
        self.assertEqual(json.loads(out['after_create']), {'rpcd': [['root_login', 'root', '$p$root', ['*']]], 'admins': [], 'luci': []})
        self.assertEqual(out['reloads_after_create'], 0)
        self.assertTrue(out['create_ok']['ok'])
        self.assertEqual(out['update_fail'], {'ok': False, 'error': 'commit_failed'})
        self.assertTrue(out['update_same'])
        self.assertEqual(out['remove_fail'], {'ok': False, 'error': 'commit_failed'})
        self.assertTrue(out['remove_same'])
        self.assertEqual(out['timeout_fail'], {'ok': False, 'error': 'commit_failed'})
        self.assertTrue(out['timeout_same'])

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
	root_timeout: env.store.data.rpcd[0].timeout,
	luci_sessiontime: env.store.data.luci?.[0]?.sessiontime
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
        self.assertIsNone(out['root_timeout'])
        self.assertEqual(out['luci_sessiontime'], '1800')

    def test_global_timeout_ignores_stale_per_login_option(self):
        out = self.run_ucode(r'''
let env = make_env({
	uci: {
		rpcd: [
			{ '.name': 'root_login', '.type': 'login', username: 'root', password: '$p$root', timeout: '9999', read: [ '*' ], write: [ '*' ] }
		],
		'easywrt-admins': [
			{ '.name': 'main', '.type': 'settings', session_timeout: '1800' }
		]
	}
});
let listed = admins.list({ ubus_rpc_session: 'sid_root_main_000000000000000001' }, env.deps);
print(sprintf('%J', {
	session_timeout: listed.session_timeout,
	root_timeout: listed.accounts[0].timeout
}));
''')
        self.assertEqual(out['session_timeout'], 1800)
        self.assertEqual(out['root_timeout'], 1800)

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

    def test_step_up_rate_limit_persists_and_recovers_from_damage(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / 'stepup.json'
            path_lit = json.dumps(str(state))

            first = self.run_ucode(r'''
let env = make_env();
env.deps.step_up_path = __STATE__;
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
print(sprintf('%J', { failures, limited }));
'''.replace('__STATE__', path_lit))
            self.assertEqual([r['error'] for r in first['failures']], ['invalid_password'] * 5)
            self.assertEqual(first['limited'], {'ok': False, 'error': 'rate_limited'})
            self.assertEqual(stat.S_IMODE(state.stat().st_mode), 0o600)
            saved = json.loads(state.read_text())
            self.assertEqual(saved['root']['count'], 5)
            self.assertEqual(saved['root']['locked_until'], 1700000030)

            # A new process (rpcd reload) must still see the lock, then clear it after expiry.
            second = self.run_ucode(r'''
let env = make_env();
env.deps.step_up_path = __STATE__;
let t = 1700000000;
env.deps.now = () => t;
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
print(sprintf('%J', { limited, after_wait }));
'''.replace('__STATE__', path_lit))
            self.assertEqual(second['limited'], {'ok': False, 'error': 'rate_limited'})
            self.assertEqual(second['after_wait'], {'ok': True, 'revoked_sessions': 0})
            self.assertEqual(json.loads(state.read_text()), {})

            # A damaged state file is ignored and replaced by the next write.
            state.write_text('{not json')
            state.chmod(0o600)
            damaged = self.run_ucode(r'''
let env = make_env();
env.deps.step_up_path = __STATE__;
env.deps.now = () => 1700000000;
let wrong = admins.change_my_password({
	ubus_rpc_session: 'sid_root_main_000000000000000001',
	current_password: 'WrongPass123!',
	new_password: 'NewPass123!'
}, env.deps);
let good = admins.change_my_password({
	ubus_rpc_session: 'sid_root_main_000000000000000001',
	current_password: 'RootPass123!',
	new_password: 'NewPass123!'
}, env.deps);
print(sprintf('%J', { wrong, good }));
'''.replace('__STATE__', path_lit))
            self.assertEqual(damaged['wrong'], {'ok': False, 'error': 'invalid_password'})
            self.assertEqual(damaged['good'], {'ok': True, 'revoked_sessions': 0})
            self.assertEqual(json.loads(state.read_text()), {})
            self.assertEqual(stat.S_IMODE(state.stat().st_mode), 0o600)

            # A missing file is recreated atomically with root-only permissions.
            state.unlink()
            missing = self.run_ucode(r'''
let env = make_env();
env.deps.step_up_path = __STATE__;
env.deps.now = () => 1700000000;
let failures = [];
for (let i = 0; i < 5; i++)
	push(failures, admins.change_my_password({
		ubus_rpc_session: 'sid_root_main_000000000000000001',
		current_password: 'WrongPass123!',
		new_password: 'NewPass123!'
	}, env.deps));
print(sprintf('%J', { failures }));
'''.replace('__STATE__', path_lit))
            self.assertEqual([r['error'] for r in missing['failures']], ['invalid_password'] * 5)
            self.assertEqual(stat.S_IMODE(state.stat().st_mode), 0o600)
            self.assertEqual(json.loads(state.read_text())['root']['count'], 5)

    def test_rpcd_plugin_uses_deferred_ubus_without_deadlock(self):
        fake_ubus = r'''
'use strict';
let sessions = {
	'sid_root_a': { timeout: 3600, expires: 3500, data: { username: 'root' } },
	'sid_other_b': { timeout: 3600, expires: 2000, data: { username: 'bob' } }
};
let deferred_calls = [];
let sync_calls = [];
let fail_list = false;
let fail_destroy = null;
function connect() {
	return {
		call: (obj, method, params) => {
			push(sync_calls, [ obj, method ]);
			return null;
		},
		defer: (obj, method, params, cb, data_cb) => {
			push(deferred_calls, [ obj, method, params ]);
			if (obj == 'session' && method == 'get') {
				let s = sessions[params?.ubus_rpc_session];
				cb(s ? 0 : 4, s ? { values: { username: s.data.username } } : null);
				return true;
			}
			if (obj == 'session' && method == 'list') {
				if (fail_list) { cb(5, null); return true; }
				let first = null;
				for (let sid, s in sessions) {
					let rec = { ubus_rpc_session: sid, ...s };
					if (!first) first = rec;
					if (data_cb) data_cb(rec);
				}
				cb(0, first);
				return true;
			}
			if (obj == 'session' && method == 'destroy') {
				let target = params?.ubus_rpc_session;
				if (fail_destroy && target == fail_destroy) { cb(5, null); return true; }
				delete sessions[target];
				cb(0, {});
				return true;
			}
			cb(1, null);
			return false;
		},
		disconnect: () => {}
	};
}
return { connect, deferred_calls, sync_calls, set_fail_list: (v) => { fail_list = v; }, set_fail_destroy: (v) => { fail_destroy = v; } };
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
        })

    def test_root_password_guard_and_inline_hash_stay_in_sync(self):
        out = self.run_ucode(r'''
let root_hash = fake_crypt('RootPass123!', '$6$rootsalt00000001$');
let env = make_env({
	uci: {
		rpcd: [
			{ '.name': 'root_login', '.type': 'login', username: 'root', password: root_hash, read: [ '*' ], write: [ '*' ] },
			{ '.name': 'bob_login', '.type': 'login', username: 'bob', password: '$p$root', read: [ '*' ], write: [ '*' ] }
		],
		'easywrt-admins': [
			{ '.name': 'root_meta', '.type': 'account', username: 'root', role: 'admin', display_name: 'Root', disabled: '0' },
			{ '.name': 'bob_meta', '.type': 'account', username: 'bob', role: 'admin', display_name: 'Bob', disabled: '0' }
		]
	},
	sessions: {
		'sid_root_1': { timeout: 3600, expires: 3400, data: { username: 'root' } },
		'sid_bob_1': { timeout: 3600, expires: 3100, data: { username: 'bob' } }
	},
	shadow: { root: { pwdp: fake_crypt('RootPass123!', '$6$rootsalt00000001$') } }
});
let shadow_before = env.shadow.root.pwdp;
let reset_root_via_bob = admins.reset_password({
	ubus_rpc_session: 'sid_bob_1', current_password: 'RootPass123!', username: 'bob', new_password: 'BobNewPass2!'
}, env.deps);
let change_root_via_bob = admins.change_my_password({
	ubus_rpc_session: 'sid_bob_1', current_password: 'RootPass123!', new_password: 'BobNewPass2!'
}, env.deps);
let shadow_after_guards = env.shadow.root.pwdp;

let root_change = admins.change_my_password({
	ubus_rpc_session: 'sid_root_1', ubus_rpc_session: 'sid_root_1',
	current_password: 'RootPass123!', new_password: 'RootNewPass99!'
}, env.deps);
let root_login = null;
for (let s in env.store.data.rpcd)
	if (s.username == 'root' && s['.type'] == 'login') root_login = s;
let inline_new_ok = admins.verify_password('root', 'RootNewPass99!', root_login, {}, env.deps);
let inline_old_ok = admins.verify_password('root', 'RootPass123!', root_login, {}, env.deps);
let shadow_new_ok = admins.verify_password('root', 'RootNewPass99!', { password: '$p$root' }, { root: env.shadow.root }, env.deps);

print(sprintf('%J', {
	reset_root_via_bob, change_root_via_bob,
	shadow_unchanged: shadow_before == shadow_after_guards,
	root_change, inline_new_ok, inline_old_ok, shadow_new_ok,
	inline_hash_changed: root_login.password != root_hash,
	sys_pw: env.sys_pw, destroyed: env.destroyed
}));
''')
        self.assertEqual(out['reset_root_via_bob'], {'ok': False, 'error': 'forbidden_root_reset'})
        self.assertEqual(out['change_root_via_bob'], {'ok': False, 'error': 'forbidden_root_reset'})
        self.assertTrue(out['shadow_unchanged'])
        self.assertEqual(out['root_change'], {'ok': True, 'revoked_sessions': 0})
        self.assertTrue(out['inline_new_ok'])
        self.assertFalse(out['inline_old_ok'])
        self.assertTrue(out['shadow_new_ok'])
        self.assertTrue(out['inline_hash_changed'])
        self.assertEqual(out['sys_pw'], [{'user': 'root', 'ok': True}])

    def test_non_root_account_with_dollar_p_root_section_cannot_reset_root(self):
        out = self.run_ucode(r'''
let root_hash = fake_crypt('RootPass123!', '$6$rootsalt00000001$');
let env = make_env({
	uci: {
		rpcd: [
			{ '.name': 'root_login', '.type': 'login', username: 'root', password: root_hash, read: [ '*' ], write: [ '*' ] },
			{ '.name': 'bob_login_1', '.type': 'login', username: 'bob', password: fake_crypt('BobPass123!', '$6$bobsalt00000001$'), read: [ '*' ], write: [ '*' ] },
			{ '.name': 'bob_login_2', '.type': 'login', username: 'bob', password: '$p$root', read: [ '*' ], write: [ '*' ] }
		],
		'easywrt-admins': [
			{ '.name': 'root_meta', '.type': 'account', username: 'root', role: 'admin', display_name: 'Root', disabled: '0' },
			{ '.name': 'bob_meta', '.type': 'account', username: 'bob', role: 'admin', display_name: 'Bob', disabled: '0' }
		]
	},
	sessions: {
		'sid_root_1': { timeout: 3600, expires: 3400, data: { username: 'root' } },
		'sid_bob_1': { timeout: 3600, expires: 3100, data: { username: 'bob' } }
	},
	shadow: { root: { pwdp: fake_crypt('RootPass123!', '$6$rootsalt00000001$') } }
});
let shadow_before = env.shadow.root.pwdp;
let root_hash_before = root_hash;
for (let s in env.store.data.rpcd) if (s.username == 'root') root_hash_before = s.password;
let res = admins.reset_password({
	ubus_rpc_session: 'sid_root_1', current_password: 'RootPass123!', username: 'bob', new_password: 'BobNewPass2!'
}, env.deps);
print(sprintf('%J', {
	res,
	shadow_unchanged: env.shadow.root.pwdp == shadow_before,
	root_hash_unchanged: env.store.data.rpcd[0].password == root_hash_before,
	sys_pw: env.sys_pw
}));
''')
        self.assertEqual(out['res'], {'ok': False, 'error': 'forbidden_root_reset'})
        self.assertTrue(out['shadow_unchanged'])
        self.assertTrue(out['root_hash_unchanged'])
        self.assertEqual(out['sys_pw'], [])

    def test_session_replies_and_failures_never_count_unrevoked(self):
        out = self.run_ucode(r'''
let env = make_env({
	uci: {
		rpcd: [
			{ '.name': 'root_login', '.type': 'login', username: 'root', password: '$p$root', read: [ '*' ], write: [ '*' ] },
			{ '.name': 'bob_login', '.type': 'login', username: 'bob', password: fake_crypt('BobOldPass1!', '$6$bobsalt00000001$'), read: [ 'easywrt-read' ], write: [] }
		],
		'easywrt-admins': [
			{ '.name': 'root_meta', '.type': 'account', username: 'root', role: 'admin', display_name: 'Root', disabled: '0' },
			{ '.name': 'bob_meta', '.type': 'account', username: 'bob', role: 'admin', display_name: 'Bob', disabled: '0' }
		]
	},
	sessions: {
		'sid_root_1': { timeout: 3600, expires: 3400, data: { username: 'root' } },
		'sid_bob_1': { timeout: 3600, expires: 3100, data: { username: 'bob' } },
		'sid_bob_2': { timeout: 3600, expires: 2500, data: { username: 'bob' } }
	},
	shadow: { root: { pwdp: fake_crypt('RootPass123!', '$6$rootsalt00000001$') } }
});
let orig = env.deps.ubus_call;

// Listing failure aborts mutations before they change state.
env.deps.ubus_call = (obj, method, params) => (obj == 'session' && method == 'list') ? null : orig(obj, method, params);
let reset_fail = admins.reset_password({ ubus_rpc_session: 'sid_root_1', current_password: 'RootPass123!', username: 'bob', new_password: 'BobNewPass2!' }, env.deps);
let change_fail = admins.change_my_password({ ubus_rpc_session: 'sid_bob_1', current_password: 'BobOldPass1!', new_password: 'BobNewPass2!' }, env.deps);
let disable_fail = admins.update({ ubus_rpc_session: 'sid_root_1', current_password: 'RootPass123!', username: 'bob', role: 'viewer', disabled: true }, env.deps);
let delete_fail = admins.remove_account({ ubus_rpc_session: 'sid_root_1', current_password: 'RootPass123!', username: 'bob' }, env.deps);
let revoke_fail = admins.revoke_other_sessions({ ubus_rpc_session: 'sid_root_1' }, env.deps);
let bob_disabled_after = null;
for (let s in env.store.data['easywrt-admins'])
	if (s.username == 'bob' && s['.type'] == 'account') bob_disabled_after = s.disabled;
let bob_hash_after = null;
for (let s in env.store.data.rpcd)
	if (s.username == 'bob' && s['.type'] == 'login') bob_hash_after = s.password;
let bob_hash_before = fake_crypt('BobOldPass1!', '$6$bobsalt00000001$');

// Destroy failure is reported and not counted as revoked.
env.deps.ubus_call = (obj, method, params) => (obj == 'session' && method == 'destroy') ? null : orig(obj, method, params);
let revoke_destroy_fail = admins.revoke_other_sessions({ ubus_rpc_session: 'sid_root_1' }, env.deps);
let reset_destroy_fail = admins.reset_password({ ubus_rpc_session: 'sid_root_1', current_password: 'RootPass123!', username: 'bob', new_password: 'BobNewPass2!' }, env.deps);

print(sprintf('%J', {
	reset_fail, change_fail, disable_fail, delete_fail, revoke_fail,
	bob_disabled_after, bob_hash_after, bob_hash_before,
	revoke_destroy_fail, reset_destroy_fail,
	sys_pw: env.sys_pw, destroyed: env.destroyed
}));
''')
        for key in ('reset_fail', 'change_fail', 'disable_fail', 'delete_fail', 'revoke_fail'):
            self.assertEqual(out[key], {'ok': False, 'error': 'session_list_failed'}, key)
        self.assertEqual(out['bob_disabled_after'], '0')
        self.assertEqual(out['bob_hash_after'], out['bob_hash_before'])
        self.assertEqual(out['sys_pw'], [])
        self.assertEqual(out['destroyed'], [])
        self.assertEqual(out['revoke_destroy_fail'], {'ok': False, 'error': 'session_destroy_failed', 'revoked': 0})
        self.assertEqual(out['reset_destroy_fail'], {'ok': False, 'error': 'session_destroy_failed', 'revoked_sessions': 0, 'saved': True})

    def test_session_failure_saved_flag_only_after_writes(self):
        out = self.run_ucode(r"""
function setup() {
	return make_env({
		uci: {
			rpcd: [
				{ '.name': 'root_login', '.type': 'login', username: 'root', password: '$p$root', read: [ '*' ], write: [ '*' ] },
				{ '.name': 'bob_login', '.type': 'login', username: 'bob', password: fake_crypt('BobOldPass1!', '$6$bobsalt00000001$'), read: [ 'easywrt-self' ], write: [ 'easywrt-self' ] }
			],
			'easywrt-admins': [
				{ '.name': 'root_meta', '.type': 'account', username: 'root', role: 'admin', display_name: 'Root', disabled: '0' },
				{ '.name': 'bob_meta', '.type': 'account', username: 'bob', role: 'viewer', display_name: 'Bob', disabled: '0' }
			]
		},
		sessions: {
			'sid_root_1': { timeout: 3600, expires: 3400, data: { username: 'root' } },
			'sid_bob_1': { timeout: 3600, expires: 3100, data: { username: 'bob' } },
			'sid_bob_2': { timeout: 3600, expires: 2500, data: { username: 'bob' } }
		},
		shadow: { root: { pwdp: fake_crypt('RootPass123!', '$6$rootsalt00000001$') } }
	});
}
function has_saved(r) { return type(r) == 'object' && r != null && r.saved === true; }

// First session list fails: nothing was written, so no saved flag.
let envA = setup();
let origA = envA.deps.ubus_call;
envA.deps.ubus_call = (obj, method, params) => (obj == 'session' && method == 'list') ? null : origA(obj, method, params);
let pre = {
	update: admins.update({ ubus_rpc_session: 'sid_root_1', current_password: 'RootPass123!', username: 'bob', role: 'admin', disabled: true }, envA.deps),
	reset: admins.reset_password({ ubus_rpc_session: 'sid_root_1', current_password: 'RootPass123!', username: 'bob', new_password: 'BobNewPass2!' }, envA.deps),
	del: admins.remove_account({ ubus_rpc_session: 'sid_root_1', current_password: 'RootPass123!', username: 'bob' }, envA.deps),
	change: admins.change_my_password({ ubus_rpc_session: 'sid_bob_1', current_password: 'BobOldPass1!', new_password: 'BobNewPass2!' }, envA.deps),
	revoke_other: admins.revoke_other_sessions({ ubus_rpc_session: 'sid_root_1' }, envA.deps),
	revoke_one: admins.revoke_session({ ubus_rpc_session: 'sid_root_1', session_ref: admins.make_session_ref('sid_bob_1') }, envA.deps)
};

// Destroy fails after config/password write: saved is true for account/password changes.
let envB = setup();
let origB = envB.deps.ubus_call;
envB.deps.ubus_call = (obj, method, params) => (obj == 'session' && method == 'destroy') ? null : origB(obj, method, params);
let post = {
	change: admins.change_my_password({ ubus_rpc_session: 'sid_bob_1', current_password: 'BobOldPass1!', new_password: 'BobNewPass2!' }, envB.deps),
	reset: admins.reset_password({ ubus_rpc_session: 'sid_root_1', current_password: 'RootPass123!', username: 'bob', new_password: 'BobNewPass3!' }, envB.deps),
	update: admins.update({ ubus_rpc_session: 'sid_root_1', current_password: 'RootPass123!', username: 'bob', disabled: true }, envB.deps),
	del: admins.remove_account({ ubus_rpc_session: 'sid_root_1', current_password: 'RootPass123!', username: 'bob' }, envB.deps)
};

// Revoke endpoints have no account change, so destroy failure has no saved flag.
let envC = setup();
let origC = envC.deps.ubus_call;
envC.deps.ubus_call = (obj, method, params) => (obj == 'session' && method == 'destroy') ? null : origC(obj, method, params);
let revoke = {
	other: admins.revoke_other_sessions({ ubus_rpc_session: 'sid_root_1' }, envC.deps),
	one: admins.revoke_session({ ubus_rpc_session: 'sid_root_1', session_ref: admins.make_session_ref('sid_bob_1') }, envC.deps)
};

// Second list after password change fails after the write: saved is true.
let envD = setup();
let origD = envD.deps.ubus_call;
let lists = 0;
envD.deps.ubus_call = (obj, method, params) => {
	if (obj == 'session' && method == 'list') {
		lists++;
		if (lists > 1) return null;
	}
	return origD(obj, method, params);
};
let second_list = admins.change_my_password({ ubus_rpc_session: 'sid_root_1', current_password: 'RootPass123!', new_password: 'RootNewPass2!' }, envD.deps);

print(sprintf('%J', { pre, post, revoke, second_list }));
""")
        for key, res in out['pre'].items():
            self.assertEqual(res['error'], 'session_list_failed', key)
            self.assertFalse(res.get('saved') is True, key)
        for key, res in out['post'].items():
            self.assertEqual(res['error'], 'session_destroy_failed', key)
            self.assertTrue(res.get('saved') is True, key)
        for key, res in out['revoke'].items():
            self.assertEqual(res['error'], 'session_destroy_failed', key)
            self.assertFalse(res.get('saved') is True, key)
        self.assertEqual(out['second_list']['error'], 'session_list_failed')
        self.assertTrue(out['second_list'].get('saved') is True)

    def test_revoke_audit_hook_defers_until_real_destroy_result(self):
        out = self.run_ucode(r"""
function setup() {
	return make_env({
		uci: {
			rpcd: [
				{ '.name': 'root_login', '.type': 'login', username: 'root', password: '$p$root', read: [ '*' ], write: [ '*' ] },
				{ '.name': 'bob_login', '.type': 'login', username: 'bob', password: fake_crypt('BobOldPass1!', '$6$bobsalt00000001$'), read: [ 'easywrt-self' ], write: [ 'easywrt-self' ] }
			],
			'easywrt-admins': [
				{ '.name': 'root_meta', '.type': 'account', username: 'root', role: 'admin', display_name: 'Root', disabled: '0' }
			]
		},
		sessions: {
			'sid_root_1': { timeout: 3600, expires: 3400, data: { username: 'root' } },
			'sid_bob_1': { timeout: 3600, expires: 3100, data: { username: 'bob' } },
			'sid_bob_2': { timeout: 3600, expires: 2500, data: { username: 'bob' } }
		},
		shadow: { root: { pwdp: fake_crypt('RootPass123!', '$6$rootsalt00000001$') } }
	});
}

// Deferred hook receives the audit callback and nothing is logged before it runs.
let envOne = setup();
let hooksOne = [];
envOne.deps.defer_audit = (fn) => push(hooksOne, fn);
let one = admins.revoke_session({ ubus_rpc_session: 'sid_root_1', session_ref: admins.make_session_ref('sid_bob_1') }, envOne.deps);
let one_before = slice(envOne.audits, 0);
hooksOne[0](false, 0);
let one_fail_audits = slice(envOne.audits, 0);
hooksOne[0](true, 1);
let one_ok_audits = slice(envOne.audits, 0);

let envOther = setup();
let hooksOther = [];
envOther.deps.defer_audit = (fn) => push(hooksOther, fn);
let other = admins.revoke_other_sessions({ ubus_rpc_session: 'sid_root_1' }, envOther.deps);
let other_before = slice(envOther.audits, 0);
hooksOther[0](false, 0);
let other_fail_audits = slice(envOther.audits, 0);
hooksOther[0](true, 2);
let other_ok_audits = slice(envOther.audits, 0);

// Direct library without the hook logs only real successes, never failed destroys.
let envFail = setup();
let orig = envFail.deps.ubus_call;
envFail.deps.ubus_call = (obj, method, params) => (obj == 'session' && method == 'destroy') ? null : orig(obj, method, params);
let fail_one = admins.revoke_session({ ubus_rpc_session: 'sid_root_1', session_ref: admins.make_session_ref('sid_bob_1') }, envFail.deps);
let fail_other = admins.revoke_other_sessions({ ubus_rpc_session: 'sid_root_1' }, envFail.deps);
let fail_audits = slice(envFail.audits, 0);

print(sprintf('%J', {
	one, one_before, one_fail_audits, one_ok_audits,
	other, other_before, other_fail_audits, other_ok_audits,
	fail_one, fail_other, fail_audits
}));
""")
        self.assertEqual(out['one'], {'ok': True, 'revoked': 1})
        self.assertEqual(out['one_before'], [])
        self.assertEqual(out['one_fail_audits'], [])
        self.assertEqual(out['one_ok_audits'], ['session_revoked actor=root target=bob'])
        self.assertEqual(out['other'], {'ok': True, 'revoked': 2})
        self.assertEqual(out['other_before'], [])
        self.assertEqual(out['other_fail_audits'], [])
        self.assertEqual(out['other_ok_audits'], ['other_sessions_revoked actor=root count=2'])
        self.assertEqual(out['fail_one'], {'ok': False, 'error': 'session_destroy_failed', 'revoked': 0})
        self.assertEqual(out['fail_other'], {'ok': False, 'error': 'session_destroy_failed', 'revoked': 0})
        self.assertEqual(out['fail_audits'], [])

    def test_rpcd_plugin_finishes_deferred_audit_with_real_destroy_counts(self):
        fake_ubus = r'''
'use strict';
let sessions;
let fail_destroy = null;
function reset() {
	sessions = {
		'sid_root': { data: { username: 'root' } },
		'sid_bob_1': { data: { username: 'bob' } },
		'sid_bob_2': { data: { username: 'bob' } }
	};
	fail_destroy = null;
}
reset();
function connect() {
	return {
		defer: (obj, method, params, cb, data_cb) => {
			let sid = params?.ubus_rpc_session;
			if (method == 'get') {
				cb(0, { values: { username: 'root' } });
			} else if (method == 'list') {
				for (let id, s in sessions) data_cb({ ubus_rpc_session: id, ...s });
				cb(0, null);
			} else if (method == 'destroy') {
				if (fail_destroy && sid == fail_destroy) { cb(5, null); return true; }
				delete sessions[sid];
				cb(0, null);
			}
			return true;
		}
	};
}
return { connect, reset, set_fail_destroy: (v) => { fail_destroy = v; } };
'''
        fake_admins = r'''
export function revoke_other_sessions(args, d) {
	let list = d.ubus_call('session', 'list', {});
	let n = 0;
	for (let sid, sess in list)
		if (sess.data?.username == 'bob') {
			d.ubus_call('session', 'destroy', { ubus_rpc_session: sid });
			n++;
		}
	let result = { ok: true, revoked: n };
	d.defer_audit((ok, count) => { result.audit = { ok: ok, count: count }; });
	return result;
};
'''
        out = self.run_ucode(
            r'''
let fake_ubus = require('ubus');
let obj = loadfile(__plugin_path__)()['easywrt.admins'];
let success = null;
obj.revoke_other_sessions.call({ args: { ubus_rpc_session: 'sid_root' }, reply: (r) => { success = r; } });
fake_ubus.reset();
fake_ubus.set_fail_destroy('sid_bob_2');
let failure = null;
obj.revoke_other_sessions.call({ args: { ubus_rpc_session: 'sid_root' }, reply: (r) => { failure = r; } });
print(sprintf('%J', { success, failure }));
'''.replace('__plugin_path__', json.dumps(str(RPCD_PLUGIN))),
            extra_modules={'ubus.uc': fake_ubus, 'cortex/admins.uc': fake_admins},
        )
        self.assertEqual(out['success'], {'ok': True, 'revoked': 2, 'audit': {'ok': True, 'count': 2}})
        self.assertEqual(out['failure'], {'ok': False, 'error': 'session_destroy_failed', 'revoked': 1, 'audit': {'ok': False, 'count': 1}})

    def test_rpcd_plugin_collects_all_session_replies_and_reports_failures(self):
        fake_ubus = r'''
'use strict';
let sessions = {
	'sid_root_a': { timeout: 3600, expires: 3500, data: { username: 'root' } },
	'sid_other_b': { timeout: 3600, expires: 2000, data: { username: 'bob' } },
	'sid_other_c': { timeout: 3600, expires: 1500, data: { username: 'bob' } }
};
let fail_list = false;
let fail_destroy = null;
function connect() {
	return {
		call: () => null,
		defer: (obj, method, params, cb, data_cb) => {
			if (obj == 'session' && method == 'get') {
				let s = sessions[params?.ubus_rpc_session];
				cb(s ? 0 : 4, s ? { values: { username: s.data.username } } : null);
				return true;
			}
			if (obj == 'session' && method == 'list') {
				if (fail_list) { cb(5, null); return true; }
				let first = null;
				for (let sid, s in sessions) {
					let rec = { ubus_rpc_session: sid, ...s };
					if (!first) first = rec;
					if (data_cb) data_cb(rec);
				}
				cb(0, first);
				return true;
			}
			if (obj == 'session' && method == 'destroy') {
				let target = params?.ubus_rpc_session;
				if (fail_destroy && target == fail_destroy) { cb(5, null); return true; }
				delete sessions[target];
				cb(0, {});
				return true;
			}
			cb(1, null);
			return false;
		},
		disconnect: () => {}
	};
}
return {
	connect,
	set_fail_list: (v) => { fail_list = v; },
	set_fail_destroy: (v) => { fail_destroy = v; },
	restore_c: () => { sessions.sid_other_c = { timeout: 3600, expires: 1500, data: { username: 'bob' } }; }
};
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

let all_reply = null;
obj.revoke_other_sessions.call({ args: { ubus_rpc_session: 'sid_root_a' }, reply: (r) => { all_reply = r; } });

fake_ubus.set_fail_list(true);
let list_fail_reply = null;
obj.revoke_other_sessions.call({ args: { ubus_rpc_session: 'sid_root_a' }, reply: (r) => { list_fail_reply = r; } });
fake_ubus.set_fail_list(false);

// Restore one other session and make its destroy fail.
fake_ubus.restore_c();
fake_ubus.set_fail_destroy('sid_other_c');
let destroy_fail_reply = null;
obj.revoke_other_sessions.call({ args: { ubus_rpc_session: 'sid_root_a' }, reply: (r) => { destroy_fail_reply = r; } });

print(sprintf('%J', { all_reply, list_fail_reply, destroy_fail_reply }));
'''.replace('__plugin_path__', json.dumps(str(RPCD_PLUGIN))),
            extra_modules={'ubus.uc': fake_ubus, 'uci.uc': fake_uci},
        )
        self.assertEqual(out['all_reply'], {'ok': True, 'revoked': 2})
        self.assertEqual(out['list_fail_reply'], {'ok': False, 'error': 'session_list_failed'})
        self.assertEqual(out['destroy_fail_reply'], {'ok': False, 'error': 'session_destroy_failed', 'revoked': 0})

    def test_rpcd_plugin_removes_each_session_once_across_two_revoke_passes(self):
        fake_ubus = r'''
'use strict';
let sessions = {
	'sid_me': { data: { username: 'bob' } },
	'sid_old': { data: { username: 'bob' } },
	'sid_expired': { data: { username: 'bob' } }
};
let destroy_calls = [];
function connect() {
	return {
		defer: (obj, method, params, cb, data_cb) => {
			let sid = params?.ubus_rpc_session;
			if (method == 'get') {
				cb(0, { values: { username: 'bob' } });
			} else if (method == 'list') {
				for (let id, s in sessions) data_cb({ ubus_rpc_session: id, ...s });
				// Expires between the list and the removal, as on a router.
				delete sessions.sid_expired;
				cb(0, null);
			} else {
				push(destroy_calls, sid);
				let found = sid in sessions;
				delete sessions[sid];
				cb(found ? 0 : 4, null);
			}
			return true;
		}
	};
}
return { connect, destroy_calls };
'''
        # Same two passes change_my_password makes: before and after the write.
        fake_admins = r'''
function pass(d) {
	let n = 0;
	for (let sid in keys(d.ubus_call('session', 'list', {})))
		if (sid != 'sid_me' && d.ubus_call('session', 'destroy', { ubus_rpc_session: sid }))
			n++;
	return n;
}
export function change_my_password(args, d) {
	let first = pass(d);
	return { ok: true, revoked_sessions: first + pass(d) };
};
'''
        out = self.run_ucode(
            r'''
let fake_ubus = require('ubus');
let obj = loadfile(__plugin_path__)()['easywrt.admins'];
let result = null;
obj.change_my_password.call({ args: { ubus_rpc_session: 'sid_me' }, reply: (r) => { result = r; } });
print(sprintf('%J', { result, destroyed: fake_ubus.destroy_calls }));
'''.replace('__plugin_path__', json.dumps(str(RPCD_PLUGIN))),
            extra_modules={'ubus.uc': fake_ubus, 'cortex/admins.uc': fake_admins},
        )
        self.assertEqual(out['result'], {'ok': True, 'revoked_sessions': 2})
        self.assertEqual(sorted(out['destroyed']), ['sid_expired', 'sid_old'])

    def test_rpcd_plugin_relists_after_commit_and_reports_list_failure(self):
        fake_ubus = r'''
'use strict';
let sessions;
let destroy_calls = [];
let list_calls = 0;
let fail_second_list = false;
let add_race_on_destroy = false;
let fail_destroy = false;
function reset() {
	sessions = {
		'sid_root': { data: { username: 'root' } },
		'sid_me': { data: { username: 'bob' } },
		'sid_old': { data: { username: 'bob' } }
	};
	destroy_calls = [];
	list_calls = 0;
}
reset();
function connect() {
	return {
		defer: (obj, method, params, cb, data_cb) => {
			let sid = params?.ubus_rpc_session;
			if (method == 'get') {
				cb(0, { values: { username: 'bob' } });
			} else if (method == 'list') {
				list_calls++;
				if (fail_second_list && list_calls > 1) { cb(5, null); return true; }
				for (let id, s in sessions) data_cb({ ubus_rpc_session: id, ...s });
				cb(0, null);
			} else if (method == 'destroy') {
				push(destroy_calls, sid);
				if (fail_destroy) { cb(5, null); return true; }
				delete sessions[sid];
				if (add_race_on_destroy && sid == 'sid_old')
					sessions.sid_race = { data: { username: 'bob' } };
				cb(sid in sessions ? 5 : 0, null);
			}
			return true;
		}
	};
}
return { connect, reset, destroy_calls: () => destroy_calls, set_fail: (v) => { fail_second_list = v; }, set_race: (v) => { add_race_on_destroy = v; }, set_fail_destroy: (v) => { fail_destroy = v; } };
'''
        fake_admins = r'''
export function reset_password(args, d) {
	let list = d.ubus_call('session', 'list', {});
	let n = 0;
	for (let sid, sess in list)
		if (sess.data?.username == 'bob') {
			d.ubus_call('session', 'destroy', { ubus_rpc_session: sid });
			n++;
		}
	d.after_revoke({ username: 'bob', keep_sid: null });
	return { ok: true, revoked_sessions: n };
};
export function change_my_password(args, d) {
	let list = d.ubus_call('session', 'list', {});
	let n = 0;
	for (let sid, sess in list)
		if (sid != 'sid_me' && sess.data?.username == 'bob') {
			d.ubus_call('session', 'destroy', { ubus_rpc_session: sid });
			n++;
		}
	d.after_revoke({ username: 'bob', keep_sid: 'sid_me' });
	return { ok: true, revoked_sessions: n };
};
'''
        out = self.run_ucode(
            r'''
let fake_ubus = require('ubus');
let obj = loadfile(__plugin_path__)()['easywrt.admins'];
let race_reply = null;
fake_ubus.set_race(true);
obj.reset_password.call({ args: { ubus_rpc_session: 'sid_root' }, reply: (r) => { race_reply = r; } });
let race_destroyed = fake_ubus.destroy_calls();

fake_ubus.reset();
fake_ubus.set_race(true);
let change_reply = null;
obj.change_my_password.call({ args: { ubus_rpc_session: 'sid_me' }, reply: (r) => { change_reply = r; } });
let change_destroyed = fake_ubus.destroy_calls();

fake_ubus.reset();
fake_ubus.set_fail(true);
let fail_reply = null;
obj.reset_password.call({ args: { ubus_rpc_session: 'sid_root' }, reply: (r) => { fail_reply = r; } });

fake_ubus.reset();
fake_ubus.set_fail_destroy(true);
let destroy_fail_reply = null;
obj.reset_password.call({ args: { ubus_rpc_session: 'sid_root' }, reply: (r) => { destroy_fail_reply = r; } });
print(sprintf('%J', { race_reply, race_destroyed, change_reply, change_destroyed, fail_reply, destroy_fail_reply }));
'''.replace('__plugin_path__', json.dumps(str(RPCD_PLUGIN))),
            extra_modules={'ubus.uc': fake_ubus, 'cortex/admins.uc': fake_admins},
        )
        self.assertEqual(out['race_reply'], {'ok': True, 'revoked_sessions': 3})
        self.assertEqual(out['race_destroyed'], ['sid_me', 'sid_old', 'sid_race'])
        self.assertEqual(out['change_reply'], {'ok': True, 'revoked_sessions': 2})
        self.assertEqual(out['change_destroyed'], ['sid_old', 'sid_race'])
        self.assertEqual(out['fail_reply'], {'ok': False, 'error': 'session_list_failed', 'revoked_sessions': 2, 'saved': True})
        self.assertEqual(out['destroy_fail_reply'], {'ok': False, 'error': 'session_destroy_failed', 'revoked_sessions': 0, 'saved': True})

    def test_account_changes_request_a_second_session_list(self):
        out = self.run_ucode(r'''
let env = make_env({
	uci: {
		rpcd: [
			{ '.name': 'root_login', '.type': 'login', username: 'root', password: '$p$root', read: [ '*' ], write: [ '*' ] },
			{ '.name': 'bob_login', '.type': 'login', username: 'bob', password: fake_crypt('BobOldPass1!', '$6$bobsalt00000001$'), read: [ 'easywrt-self' ], write: [ 'easywrt-self' ] }
		],
		'easywrt-admins': [
			{ '.name': 'bob_meta', '.type': 'admin', username: 'bob', role: 'viewer' }
		]
	},
	sessions: {
		sid_root: { timeout: 3600, expires: 3500, data: { username: 'root' } },
		sid_bob: { timeout: 3600, expires: 3500, data: { username: 'bob' } }
	}
});
let asked = [];
env.deps.after_revoke = (t) => push(asked, t);
let root = { ubus_rpc_session: 'sid_root', current_password: 'RootPass123!', username: 'bob' };
let results = [
	admins.change_my_password({ ubus_rpc_session: 'sid_bob', current_password: 'BobOldPass1!', new_password: 'BobNewPass2!' }, env.deps),
	admins.reset_password({ ...root, new_password: 'BobNewPass3!' }, env.deps),
	admins.update({ ...root, display_name: 'Bob' }, env.deps),
	admins.update({ ...root, disabled: true }, env.deps),
	admins.remove_account(root, env.deps)
];
print(sprintf('%J', { ok: map(results, (r) => r.ok), asked }));
''')
        self.assertEqual(out['ok'], [True] * 5)
        gone = {'username': 'bob', 'keep_sid': None}
        # Renaming does not end sessions, so it asks for nothing.
        self.assertEqual(out['asked'], [{'username': 'bob', 'keep_sid': 'sid_bob'}, gone, gone, gone])

    def test_change_my_password_hash_failure_does_not_revoke_sessions(self):
        out = self.run_ucode(r'''
let env = make_env({
	uci: {
		rpcd: [
			{ '.name': 'root_login', '.type': 'login', username: 'root', password: '$p$root', read: [ '*' ], write: [ '*' ] },
			{ '.name': 'bob_login', '.type': 'login', username: 'bob', password: fake_crypt('BobOldPass1!', '$6$bobsalt00000001$'), read: [ 'easywrt-self' ], write: [] }
		],
		'easywrt-admins': [
			{ '.name': 'bob_meta', '.type': 'account', username: 'bob', role: 'viewer', display_name: 'Bob', disabled: '0' }
		]
	},
	sessions: {
		'sid_bob_1': { timeout: 3600, expires: 3100, data: { username: 'bob' } },
		'sid_bob_2': { timeout: 3600, expires: 3000, data: { username: 'bob' } }
	}
});
let orig_crypt = env.deps.crypt;
env.deps.crypt = (pw, salt) => pw == 'BobNewPass2!' ? null : orig_crypt(pw, salt);
let res = admins.change_my_password({ ubus_rpc_session: 'sid_bob_1', current_password: 'BobOldPass1!', new_password: 'BobNewPass2!' }, env.deps);
print(sprintf('%J', { res, destroyed: env.destroyed, old_ok: admins.verify_password('bob', 'BobOldPass1!', env.store.data.rpcd[1], {}, env.deps) }));
''')
        self.assertEqual(out['res'], {'ok': False, 'error': 'hash_failed'})
        self.assertEqual(out['destroyed'], [])
        self.assertTrue(out['old_ok'])

    def test_non_root_system_account_updates_inline_section_on_change_and_reset(self):
        out = self.run_ucode(r'''
let env = make_env({
	uci: {
		rpcd: [
			{ '.name': 'root_login', '.type': 'login', username: 'root', password: '$p$root', read: [ '*' ], write: [ '*' ] },
			{ '.name': 'bob_system', '.type': 'login', username: 'bob', password: '$p$bob', read: [ 'easywrt-self' ], write: [] },
			{ '.name': 'bob_inline', '.type': 'login', username: 'bob', password: fake_crypt('BobOldPass1!', '$6$bobinline0000001$'), read: [ 'easywrt-self' ], write: [] }
		],
		'easywrt-admins': [
			{ '.name': 'bob_meta', '.type': 'account', username: 'bob', role: 'viewer', display_name: 'Bob', disabled: '0' }
		]
	},
	shadow: {
		root: { pwdp: fake_crypt('RootPass123!', '$6$rootsalt00000001$') },
		bob: { pwdp: fake_crypt('BobOldPass1!', '$6$bobsalt00000001$') }
	},
	sessions: {
		'sid_bob_1': { timeout: 3600, expires: 3100, data: { username: 'bob' } },
		'sid_root_1': { timeout: 3600, expires: 3100, data: { username: 'root' } }
	}
});
let change = admins.change_my_password({ ubus_rpc_session: 'sid_bob_1', current_password: 'BobOldPass1!', new_password: 'BobNewPass2!' }, env.deps);
function find_login(name) { for (let s in env.store.data.rpcd) if (s['.name'] == name) return s; return null; }
let inline_after_change = find_login('bob_inline');
let change_ok = admins.verify_password('bob', 'BobNewPass2!', inline_after_change, {}, env.deps)
	&& !admins.verify_password('bob', 'BobOldPass1!', inline_after_change, {}, env.deps);
let reset = admins.reset_password({ ubus_rpc_session: 'sid_root_1', username: 'bob', current_password: 'RootPass123!', new_password: 'BobResetPass3!' }, env.deps);
let inline_after_reset = find_login('bob_inline');
let reset_ok = admins.verify_password('bob', 'BobResetPass3!', inline_after_reset, {}, env.deps)
	&& !admins.verify_password('bob', 'BobNewPass2!', inline_after_reset, {}, env.deps);
print(sprintf('%J', { change, change_ok, reset, reset_ok }));
''')
        self.assertTrue(out['change']['ok'])
        self.assertTrue(out['change_ok'])
        self.assertTrue(out['reset']['ok'], out['reset'])
        self.assertTrue(out['reset_ok'])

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
