// SPDX-License-Identifier: GPL-2.0-only
// cortex.admins: 3-role RBAC administrator account & session management.
//
// Passwords are hashed and verified in-memory via native luci.core (crypt /
// getspnam). Plaintext passwords are never passed on a command line, written
// to UCI configs, or logged. All mutations validate caller identity from the
// server-side ubus session and enforce anti-lockout invariants.
'use strict';

import * as fs from 'fs';

const ADMINS_CONF = 'easywrt-admins';
const RPCD_CONF = 'rpcd';
const ADMINS_PATH = '/etc/config/easywrt-admins';
const RPCD_PATH = '/etc/config/rpcd';

export const MIN_PASSWORD_LEN = 8;
export const MAX_PASSWORD_LEN = 128;
export const MIN_TIMEOUT = 300;
export const MAX_TIMEOUT = 86400;
export const DEFAULT_TIMEOUT = 3600;
export const STEP_UP_MAX_FAILURES = 5;
export const STEP_UP_LOCK_SECONDS = 30;
const STEP_UP_STATE_PATH = '/var/run/easywrt-admins-stepup.json';
const STEP_UP_STATE_MAX = 8192;

const ZERO_SID = '00000000000000000000000000000000';
const SALT_ALPHABET = './0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';

const RESERVED_USERS = {
	nobody: true,
	daemon: true,
	bin: true,
	sys: true,
	adm: true,
	ubus: true,
	network: true,
	dnsmasq: true,
	ftp: true,
	'www-data': true
};

export const ROLE_RANK = {
	viewer: 1,
	network_admin: 2,
	admin: 3
};

export const ROLE_LABELS = {
	admin: 'Administrator',
	network_admin: 'Network Admin',
	viewer: 'Viewer'
};

export const ROLE_ACLS = {
	admin: {
		read: [ '*' ],
		write: [ '*' ]
	},
	network_admin: {
		read: [
			'easywrt-self',
			'easywrt-monitoring',
			'easywrt-network',
			'easywrt-wifi',
			'easywrt-vpn',
			'easywrt-sqm',
			'easywrt-aps',
			'easywrt-profiles',
			'easywrt-protection',
			'easywrt-timeline',
			'easywrt-activity',
			'easywrt-analytics',
			'easywrt-history',
			'easywrt-traffic',
			'easywrt-notify',
			'cortex-chanai',
			'cortex-clientid',
			'cortex-latency',
			'cortex-multiwan',
			'cortex-speedtest',
			'luci-base'
		],
		write: [
			'easywrt-self',
			'easywrt-network',
			'easywrt-wifi',
			'easywrt-vpn',
			'easywrt-sqm',
			'easywrt-aps',
			'easywrt-profiles',
			'easywrt-protection',
			'easywrt-activity',
			'easywrt-notify',
			'cortex-chanai',
			'cortex-clientid',
			'cortex-latency',
			'cortex-multiwan',
			'cortex-speedtest'
		]
	},
	viewer: {
		read: [
			'easywrt-self',
			'easywrt-monitoring',
			'easywrt-timeline',
			'easywrt-history',
			'easywrt-traffic',
			'cortex-clientid',
			'cortex-latency',
			'cortex-multiwan',
			'cortex-speedtest',
			'luci-base'
		],
		write: [ 'easywrt-self' ]
	}
};

// ---- Pure ucode SHA-256 for opaque session references ----

const SHA256_K = [
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
];

function rotr32(x, n) {
	let v = x & 0xffffffff;
	return ((v >> n) | ((v << (32 - n)) & 0xffffffff)) & 0xffffffff;
}

export function sha256_hex(msg) {
	let s = type(msg) == 'string' ? msg : '';
	let len = length(s);
	let bytes = [];
	for (let i = 0; i < len; i++)
		push(bytes, ord(s, i) & 0xff);
	push(bytes, 0x80);
	while ((length(bytes) % 64) != 56)
		push(bytes, 0);
	let bit_lo = (len * 8) & 0xffffffff;
	let bit_hi = int((len * 8) / 4294967296) & 0xffffffff;
	for (let sh = 24; sh >= 0; sh -= 8) push(bytes, (bit_hi >> sh) & 0xff);
	for (let sh = 24; sh >= 0; sh -= 8) push(bytes, (bit_lo >> sh) & 0xff);

	let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
	let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
	let w = [];

	for (let off = 0; off < length(bytes); off += 64) {
		for (let i = 0; i < 16; i++) {
			let j = off + i * 4;
			w[i] = ((bytes[j] << 24) | (bytes[j + 1] << 16) | (bytes[j + 2] << 8) | bytes[j + 3]) & 0xffffffff;
		}
		for (let i = 16; i < 64; i++) {
			let s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ ((w[i - 15] & 0xffffffff) >> 3);
			let s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ ((w[i - 2] & 0xffffffff) >> 10);
			w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & 0xffffffff;
		}
		let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
		for (let i = 0; i < 64; i++) {
			let S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
			let ch = (e & f) ^ ((~e & 0xffffffff) & g);
			let t1 = (h + S1 + ch + SHA256_K[i] + w[i]) & 0xffffffff;
			let S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
			let maj = (a & b) ^ (a & c) ^ (b & c);
			let t2 = (S0 + maj) & 0xffffffff;
			h = g; g = f; f = e; e = (d + t1) & 0xffffffff;
			d = c; c = b; b = a; a = (t1 + t2) & 0xffffffff;
		}
		h0 = (h0 + a) & 0xffffffff; h1 = (h1 + b) & 0xffffffff;
		h2 = (h2 + c) & 0xffffffff; h3 = (h3 + d) & 0xffffffff;
		h4 = (h4 + e) & 0xffffffff; h5 = (h5 + f) & 0xffffffff;
		h6 = (h6 + g) & 0xffffffff; h7 = (h7 + h) & 0xffffffff;
	}
	return sprintf('%08x%08x%08x%08x%08x%08x%08x%08x', h0, h1, h2, h3, h4, h5, h6, h7);
};

export function make_session_ref(sid) {
	if (type(sid) != 'string' || !length(sid))
		return '';
	return 's_' + substr(sha256_hex('easywrt-session-ref:' + sid), 0, 16);
};

// ---- Constant-time comparison & validators ----

export function ct_equal(a, b) {
	if (type(a) != 'string' || type(b) != 'string')
		return false;
	let la = length(a), lb = length(b);
	if (la == 0)
		return false;
	let diff = la ^ lb;
	for (let i = 0; i < la; i++) {
		let ca = ord(a, i);
		let cb = i < lb ? ord(b, i) : 0;
		diff |= (ca ^ cb);
	}
	return diff === 0;
};

function has_forbidden_ctrl(s) {
	for (let i = 0; i < length(s); i++) {
		let c = ord(s, i);
		if (c === 0 || c === 10 || c === 13)
			return true;
	}
	return false;
}

export function validate_username(val, allow_root) {
	if (type(val) != 'string' || !length(val) || has_forbidden_ctrl(val))
		return { ok: false, error: 'invalid_username' };
	if (val == 'root')
		return allow_root ? { ok: true, value: 'root' } : { ok: false, error: 'reserved_username' };
	let m = match(val, /^[a-z][a-z0-9_-]{1,31}$/);
	if (!m || m[0] != val)
		return { ok: false, error: 'invalid_username' };
	if (RESERVED_USERS[val])
		return { ok: false, error: 'reserved_username' };
	return { ok: true, value: val };
};

export function validate_password(val) {
	if (type(val) != 'string' || has_forbidden_ctrl(val))
		return { ok: false, error: 'invalid_password' };
	let len = length(val);
	if (len < MIN_PASSWORD_LEN)
		return { ok: false, error: 'password_too_short' };
	if (len > MAX_PASSWORD_LEN)
		return { ok: false, error: 'password_too_long' };
	return { ok: true, value: val };
};

export function validate_role(val) {
	if (type(val) != 'string' || !ROLE_ACLS[val])
		return { ok: false, error: 'invalid_role' };
	return { ok: true, value: val };
};

export function validate_timeout(val) {
	let n = null;
	if (type(val) == 'int') {
		n = val;
	} else if (type(val) == 'string' && !has_forbidden_ctrl(val)) {
		let m = match(val, /^[0-9]+$/);
		if (m && m[0] == val)
			n = +val;
	}
	if (n == null || n < MIN_TIMEOUT || n > MAX_TIMEOUT)
		return { ok: false, error: 'invalid_timeout' };
	return { ok: true, value: n };
};

export function clean_display_name(val) {
	if (type(val) != 'string')
		return '';
	let out = '';
	for (let i = 0; i < length(val); i++) {
		let c = ord(val, i);
		if (c < 0x20 || c === 0x7f)
			continue;
		out += substr(val, i, 1);
		if (length(out) >= 64)
			break;
	}
	return trim(out);
};

// ---- Default runtime dependencies (injectable for host tests) ----

function load_luci_core() {
	try { return require('luci.core'); } catch (e) { return null; }
}

function default_urandom(n) {
	let f = fs.open('/dev/urandom', 'r');
	if (!f) return null;
	let data = f.read(n);
	f.close();
	return (type(data) == 'string' && length(data) == n) ? data : null;
}

function default_chmod_config(path) {
	if (!fs.access(path))
		return;
	if (type(fs.chmod) == 'function') {
		fs.chmod(path, 0o600);
	} else {
		system([ '/bin/chmod', '600', path ]);
	}
}

function default_set_system_password(user, password) {
	let v = validate_username(user, true);
	if (!v.ok) return false;
	if (!validate_password(password).ok) return false;
	let bin = fs.access('/usr/bin/passwd', 'x') ? '/usr/bin/passwd' :
		fs.access('/bin/passwd', 'x') ? '/bin/passwd' : null;
	if (!bin) return false;
	let p = fs.popen(bin + ' ' + v.value + ' >/dev/null 2>&1', 'w');
	if (!p) return false;
	let payload = password + '\n' + password + '\n';
	let wrote = p.write(payload);
	let rc = p.close();
	return wrote == length(payload) && rc === 0;
}

function default_reload_rpcd() {
	if (fs.access('/etc/init.d/rpcd', 'x'))
		system('/etc/init.d/rpcd reload >/dev/null 2>&1 </dev/null');
}

function clean_audit_message(val) {
	if (type(val) != 'string')
		return '';
	let out = '';
	for (let i = 0; i < length(val); i++) {
		let c = ord(val, i);
		if (c < 0x20 || c === 0x7f)
			continue;
		out += substr(val, i, 1);
		if (length(out) >= 256)
			break;
	}
	return trim(out);
};

function default_audit(msg) {
	let clean = clean_audit_message(msg);
	if (!length(clean)) return;
	let bin = fs.access('/usr/bin/logger', 'x') ? '/usr/bin/logger' :
		fs.access('/bin/logger', 'x') ? '/bin/logger' : null;
	if (bin)
		system([ bin, '-t', 'easywrt-admins', clean ]);
}

function resolve_deps(overrides) {
	let lc = null;
	let d = overrides ?? {};
	let audit_fn = d.audit_log ?? d.audit ?? default_audit;
	return {
		cursor: d.cursor ?? (() => {
			let uci = require('uci');
			return uci.cursor();
		}),
		crypt: d.crypt ?? ((pw, salt) => {
			lc ??= load_luci_core();
			return lc?.crypt ? lc.crypt(pw, salt) : null;
		}),
		getspnam: d.getspnam ?? ((user) => {
			lc ??= load_luci_core();
			return lc?.getspnam ? lc.getspnam(user) : null;
		}),
		urandom: d.urandom ?? default_urandom,
		ubus_call: d.ubus_call ?? ((obj, method, params) => {
			let u = require('ubus').connect();
			if (!u) return null;
			let res = u.call(obj, method, params ?? {});
			u.disconnect();
			return res;
		}),
		set_system_password: d.set_system_password ?? default_set_system_password,
		reload_rpcd: d.reload_rpcd ?? default_reload_rpcd,
		chmod_config: d.chmod_config ?? default_chmod_config,
		audit: (msg) => {
			let clean = clean_audit_message(msg);
			if (length(clean)) audit_fn(clean);
		},
		// Names the user whose sessions the caller must list again after the write.
		after_revoke: d.after_revoke ?? ((target) => null),
		defer_audit: d.defer_audit ?? null,
		step_up_path: d.step_up_path ?? STEP_UP_STATE_PATH,
		now: d.now ?? (() => time())
	};
}

// ---- Password hashing & verification ----

export function make_salt(overrides) {
	let d = resolve_deps(overrides);
	let raw = d.urandom(16);
	if (type(raw) != 'string' || length(raw) < 16)
		return null;
	let out = '';
	for (let i = 0; i < 16; i++) {
		let idx = ord(raw, i) & 63;
		out += substr(SALT_ALPHABET, idx, 1);
	}
	return out;
};

export function hash_password(password, overrides) {
	let v = validate_password(password);
	if (!v.ok) return null;
	let d = resolve_deps(overrides);
	let salt = make_salt(d);
	if (!salt) return null;
	let h = d.crypt(password, '$6$' + salt + '$');
	if (type(h) != 'string' || substr(h, 0, 3) != '$6$' || length(h) < 40)
		return null;
	return h;
};

function section_list(login) {
	if (type(login) == 'array')
		return login;
	if (type(login) == 'object' && login != null)
		return [ login ];
	return [];
}

function logins_for(state, username) {
	let secs = state?.login_sections?.[username];
	if (type(secs) == 'array' && length(secs))
		return secs;
	let one = state?.logins?.[username];
	return one ? [ one ] : [];
}

export function verify_password(username, candidate, rpcd_login, meta, overrides) {
	if (type(candidate) != 'string' || !length(candidate) || has_forbidden_ctrl(candidate))
		return false;
	if (meta?.disabled === true || meta?.disabled == '1')
		return false;
	let d = resolve_deps(overrides);
	let secs = section_list(rpcd_login);
	if (!length(secs) && username == 'root')
		secs = [ {} ];
	for (let sec in secs) {
		let stored = sec?.password;
		if (stored == null && username == 'root')
			stored = '$p$root';
		if (type(stored) != 'string' || !length(stored))
			continue;
		if (stored == '!' || stored == '*' || stored == 'x' || substr(stored, 0, 1) == '!')
			continue;
		if (substr(stored, 0, 3) == '$p$') {
			let shadow_user = substr(stored, 3);
			if (!validate_username(shadow_user, true).ok)
				continue;
			let sp = d.getspnam(shadow_user);
			let pwdp = sp?.pwdp;
			if (type(pwdp) != 'string' || !length(pwdp) || pwdp == '!' || pwdp == '*' || substr(pwdp, 0, 1) == '!')
				continue;
			let calc = d.crypt(candidate, pwdp);
			if (type(calc) == 'string' && ct_equal(calc, pwdp))
				return true;
			continue;
		}
		if (substr(stored, 0, 1) != '$')
			continue;
		let calc = d.crypt(candidate, stored);
		if (type(calc) == 'string' && ct_equal(calc, stored))
			return true;
	}
	return false;
};

// ---- Config & state readers ----

function as_list(v) {
	if (type(v) == 'array') return v;
	if (type(v) == 'string' && length(v)) return [ v ];
	return [];
}

function list_contains(arr, target) {
	for (let x in arr)
		if (x == target) return true;
	return false;
}

function is_bool_true(v) {
	return v === true || v == 1 || v == '1';
}

function infer_role(username, login, meta) {
	if (username == 'root')
		return 'admin';
	let secs = section_list(login);
	for (let sec in secs) {
		if (list_contains(as_list(sec?.read), '*') && list_contains(as_list(sec?.write), '*'))
			return 'admin';
	}
	if (type(meta?.role) == 'string' && ROLE_ACLS[meta.role] && meta.role != 'admin')
		return meta.role;
	for (let sec in secs) {
		for (let x in as_list(sec?.write))
			if (x != 'easywrt-self')
				return 'network_admin';
	}
	return 'viewer';
}

function section_usable_password(username, login, meta, d) {
	if (type(login) != 'object' || login == null)
		return false;
	let disabled = username == 'root' ? (login.password == '!')
		: (is_bool_true(meta?.disabled) || login.password == '!');
	if (disabled)
		return false;
	let stored = login.password;
	if (stored == null && username == 'root')
		stored = '$p$root';
	if (type(stored) != 'string' || !length(stored))
		return false;
	if (stored == '!' || stored == '*' || stored == 'x' || substr(stored, 0, 1) == '!')
		return false;
	if (substr(stored, 0, 3) == '$p$') {
		let shadow_user = substr(stored, 3);
		if (!validate_username(shadow_user, true).ok)
			return false;
		let pwdp = d.getspnam(shadow_user)?.pwdp;
		return type(pwdp) == 'string' && length(pwdp) && pwdp != '!' && pwdp != '*' &&
			substr(pwdp, 0, 1) != '!';
	}
	return substr(stored, 0, 1) == '$';
}

function has_usable_password(username, login, meta, d) {
	for (let sec in section_list(login))
		if (section_usable_password(username, sec, meta, d))
			return true;
	return false;
}

function has_admin_access(username, login, meta, d) {
	for (let sec in section_list(login)) {
		if (!section_usable_password(username, sec, meta, d))
			continue;
		if (list_contains(as_list(sec?.read), '*') && list_contains(as_list(sec?.write), '*'))
			return true;
	}
	return false;
}

function load_state(c) {
	let logins = {};
	let login_sections = {};
	let metas = {};
	let session_timeout = DEFAULT_TIMEOUT;

	c.foreach(RPCD_CONF, 'login', (s) => {
		let u = s.username;
		if (type(u) != 'string' || !length(u))
			return;
		if (!logins[u])
			logins[u] = s;
		if (!login_sections[u])
			login_sections[u] = [];
		push(login_sections[u], s);
	});
	c.foreach(ADMINS_CONF, 'account', (s) => {
		let u = s.username;
		if (type(u) == 'string' && length(u) && !metas[u])
			metas[u] = s;
	});
	let main = c.get_all(ADMINS_CONF, 'main');
	if (main?.session_timeout != null) {
		let tv = validate_timeout(main.session_timeout);
		if (tv.ok) session_timeout = tv.value;
	}
	return { logins, login_sections, metas, session_timeout };
}

function login_section_names(state, username) {
	let out = [];
	for (let s in (state?.login_sections?.[username] ?? []))
		push(out, s['.name']);
	if (!length(out) && state?.logins?.[username]?.['.name'])
		push(out, state.logins[username]['.name']);
	return out;
}

function login_has_dollar_p_root(state, username) {
	for (let sec in logins_for(state, username))
		if (sec.password == '$p$root')
			return true;
	return false;
}

function inline_password_sections(state, username) {
	let out = [];
	for (let sec in logins_for(state, username)) {
		let pw = sec.password;
		if (type(pw) == 'string' && length(pw) && substr(pw, 0, 3) != '$p$' && substr(pw, 0, 1) == '$')
			push(out, sec['.name']);
	}
	return out;
}

function system_password_users(state, username) {
	let out = [];
	let seen = {};
	for (let sec in logins_for(state, username)) {
		let pw = sec.password;
		if (type(pw) == 'string' && substr(pw, 0, 3) == '$p$') {
			let u = substr(pw, 3);
			if (!seen[u]) { seen[u] = true; push(out, u); }
		}
	}
	if (username == 'root' && !length(out))
		push(out, 'root');
	return out;
}

function copy_section(s) {
	let copy = {};
	for (let k, v in s)
		copy[k] = type(v) == 'array' ? [ ...v ] : v;
	return copy;
}

function snapshot_config(c, cfg) {
	let out = [];
	c.foreach(cfg, null, (s) => push(out, copy_section(s)));
	return out;
}

function restore_config(c, cfg, snap) {
	let names = [];
	c.foreach(cfg, null, (s) => push(names, s['.name']));
	for (let n in names)
		c.delete(cfg, n);
	for (let s in snap) {
		let name = s['.name'];
		let stype = s['.type'] ?? 'section';
		c.set(cfg, name, stype);
		for (let k, v in s) {
			if (k == '.name' || k == '.type')
				continue;
			c.set(cfg, name, k, type(v) == 'array' ? [ ...v ] : v);
		}
	}
}

function commit_configs(c, cfgs, snaps) {
	let done = [];
	for (let cfg in cfgs) {
		if (!c.commit(cfg)) {
			for (let d in done) {
				c.revert(d);
				restore_config(c, d, snaps[d]);
				c.commit(d);
			}
			for (let cfg2 in cfgs) {
				if (list_contains(done, cfg2))
					continue;
				c.revert(cfg2);
				restore_config(c, cfg2, snaps[cfg2]);
			}
			return false;
		}
		push(done, cfg);
	}
	return true;
}

function build_account(username, login, meta, session_counts, current_user, default_timeout) {
	let secs = section_list(login);
	let role = infer_role(username, login, meta);
	let all_disabled = length(secs) > 0;
	for (let sec in secs) {
		if (sec.password != '!') {
			all_disabled = false;
			break;
		}
	}
	let disabled = username == 'root' ? all_disabled :
		(is_bool_true(meta?.disabled) || all_disabled);
	let timeout = default_timeout;
	let created = 0;
	if (meta?.created_at != null && match('' + meta.created_at, /^[0-9]+$/))
		created = +meta.created_at;
	return {
		username: username,
		role: role,
		role_label: ROLE_LABELS[role] ?? role,
		display_name: clean_display_name(meta?.display_name ?? ''),
		disabled: disabled,
		is_root: username == 'root',
		is_current: username == current_user,
		created_at: created,
		timeout: timeout,
		active_sessions: session_counts[username] ?? 0,
		last_admin: false
	};
}

function active_admin_count(accounts, state, d) {
	let n = 0;
	for (let a in accounts) {
		if (a.role != 'admin')
			continue;
		if (!has_admin_access(a.username, logins_for(state, a.username), state?.metas?.[a.username], d))
			continue;
		n++;
	}
	return n;
}

function is_last_admin(username, state, accounts, d) {
	if (!has_admin_access(username, logins_for(state, username), state?.metas?.[username], d))
		return false;
	return active_admin_count(accounts, state, d) <= 1;
}

function all_accounts(state, session_counts, current_user, d) {
	let seen = {};
	let names = [ 'root' ];
	seen['root'] = true;
	for (let u in keys(state.logins)) {
		if (!seen[u]) { push(names, u); seen[u] = true; }
	}
	for (let u in keys(state.metas)) {
		if (!seen[u]) { push(names, u); seen[u] = true; }
	}
	let rest = slice(names, 1);
	sort(rest);
	let ordered = [ 'root', ...rest ];
	let out = [];
	for (let u in ordered)
		push(out, build_account(u, logins_for(state, u), state.metas[u], session_counts, current_user, state.session_timeout));
	for (let a in out)
		a.last_admin = is_last_admin(a.username, state, out, d);
	return out;
}

function find_account(accounts, username) {
	for (let a in accounts)
		if (a.username == username)
			return a;
	return null;
}

// ---- Session helpers ----

function list_all_sessions(d) {
	let res = d.ubus_call('session', 'list', {});
	return type(res) == 'object' && res != null ? res : null;
}

function count_sessions_by_user(sessions_map) {
	let counts = {};
	for (let sid, sess in sessions_map) {
		if (sid == ZERO_SID || type(sess) != 'object')
			continue;
		let u = sess.data?.username;
		if (type(u) == 'string' && length(u))
			counts[u] = (counts[u] ?? 0) + 1;
	}
	return counts;
}

function resolve_caller(args, d) {
	let sid = args?.ubus_rpc_session;
	if (type(sid) != 'string' || !length(sid) || sid == ZERO_SID)
		return null;
	let got = d.ubus_call('session', 'get', { ubus_rpc_session: sid, keys: [ 'username' ] });
	let username = got?.values?.username;
	if (type(username) != 'string' || !length(username))
		return null;
	if (!validate_username(username, true).ok)
		return null;
	return { sid: sid, username: username };
}

function revoke_user_sessions(username, keep_sid, d, sessions_map) {
	let map = sessions_map ?? list_all_sessions(d);
	if (!map)
		return { ok: false, error: 'session_list_failed', revoked: 0 };
	let revoked = 0;
	let failed = 0;
	for (let sid, sess in map) {
		if (sid == ZERO_SID || type(sess) != 'object')
			continue;
		if (keep_sid && sid == keep_sid)
			continue;
		if (sess.data?.username == username) {
			let res = d.ubus_call('session', 'destroy', { ubus_rpc_session: sid });
			if (type(res) == 'object' && res != null)
				revoked++;
			else
				failed++;
		}
	}
	if (failed)
		return { ok: false, error: 'session_destroy_failed', revoked };
	return { ok: true, revoked };
}

function require_admin(args, d, c) {
	let caller = resolve_caller(args, d);
	if (!caller)
		return { ok: false, error: 'unauthenticated' };
	let state = load_state(c);
	let login = logins_for(state, caller.username);
	let meta = state.metas[caller.username];
	let acc = build_account(caller.username, login, meta, {}, caller.username, state.session_timeout);
	if (acc.role != 'admin' || acc.disabled)
		return { ok: false, error: 'forbidden' };
	return { ok: true, caller, state, account: acc, login, meta };
}

function ensure_meta_section(c, state, username) {
	let sec = state.metas[username]?.['.name'];
	if (sec) return sec;
	sec = c.add(ADMINS_CONF, 'account');
	c.set(ADMINS_CONF, sec, 'username', username);
	return sec;
}

function apply_role_acls(c, sec, role) {
	let acls = ROLE_ACLS[role];
	c.set(RPCD_CONF, sec, 'read', acls.read);
	c.set(RPCD_CONF, sec, 'write', acls.write);
}

// ---- Exported RPC operations ----

export function whoami(args, overrides) {
	let d = resolve_deps(overrides);
	let caller = resolve_caller(args, d);
	if (!caller)
		return { ok: false, error: 'unauthenticated' };
	let c = d.cursor();
	let state = load_state(c);
	let acc = build_account(caller.username, logins_for(state, caller.username), state.metas[caller.username],
		{}, caller.username, state.session_timeout);
	let sessions_map = list_all_sessions(d);
	let cur = sessions_map ? sessions_map[caller.sid] : null;
	let expires = type(cur?.expires) == 'int' ? cur.expires : null;
	return {
		ok: true,
		username: acc.username,
		role: acc.role,
		role_label: acc.role_label,
		display_name: acc.display_name,
		is_root: acc.is_root,
		session_expires: expires,
		can_manage_admins: acc.role == 'admin' && !acc.disabled
	};
};

let step_up_failures = {};

function private_step_up_file(st, max, path) {
	if (!st || st.type != 'file' || st.nlink != 1 || st.size > max ||
	    st.perm.group_read || st.perm.group_write ||
	    st.perm.other_read || st.perm.other_write)
		return false;
	if (path == STEP_UP_STATE_PATH && st.uid != 0)
		return false;
	return true;
}

function valid_step_up_entry(e) {
	return type(e) == 'object' && e != null &&
		type(e.first) == 'int' && e.first >= 0 &&
		type(e.count) == 'int' && e.count >= 0 && e.count <= 1000 &&
		type(e.locked_until) == 'int' && e.locked_until >= 0;
}

function load_step_up_state(d) {
	let path = d.step_up_path;
	try {
		let st = fs.lstat(path);
		if (!st || !private_step_up_file(st, STEP_UP_STATE_MAX, path))
			return null;
		let raw = fs.readfile(path, STEP_UP_STATE_MAX + 1);
		if (type(raw) != 'string' || !length(raw) || length(raw) > STEP_UP_STATE_MAX)
			return null;
		let obj = json(raw);
		if (type(obj) != 'object' || obj == null || type(obj) == 'array')
			return null;
		let out = {};
		for (let u, e in obj) {
			if (type(u) != 'string' || !length(u) || length(u) > 128)
				continue;
			if (!valid_step_up_entry(e))
				continue;
			out[u] = { first: e.first, count: e.count, locked_until: e.locked_until };
		}
		return out;
	} catch (e) {
		return null;
	}
}

function save_step_up_state(state, d) {
	let path = d.step_up_path;
	let data;
	try { data = sprintf('%J', state); } catch (e) { return false; }
	if (type(data) != 'string' || length(data) > STEP_UP_STATE_MAX)
		return false;
	for (let attempt = 0; attempt < 16; attempt++) {
		let tmp = path + '.tmp.' + time() + '.' + clock(true)[1] + '.' + attempt;
		try {
			let f = fs.open(tmp, 'wx', 0o600);
			if (!f) continue;
			let ok = f.write(data) == length(data);
			if (ok) f.flush();
			f.close();
			if (ok) fs.chmod(tmp, 0o600);
			let tst = fs.lstat(tmp);
			if (!ok || !private_step_up_file(tst, STEP_UP_STATE_MAX, path) || tst.size != length(data)) {
				fs.unlink(tmp);
				return false;
			}
			let cur = fs.lstat(path);
			if (cur && !private_step_up_file(cur, STEP_UP_STATE_MAX, path)) {
				fs.unlink(tmp);
				return false;
			}
			if (fs.rename(tmp, path))
				return true;
			fs.unlink(tmp);
			return false;
		} catch (e) {
			try { fs.unlink(tmp); } catch (e2) {}
			return false;
		}
	}
	return false;
}

function verify_step_up(username, candidate, login, meta, d) {
	let now = d.now();
	let failures = load_step_up_state(d);
	if (failures == null)
		failures = step_up_failures;
	else
		step_up_failures = failures;
	let st = failures[username];
	let had_st = st != null;
	if (st && st.locked_until > now)
		return { ok: false, error: 'rate_limited' };
	if (st && now - st.first > STEP_UP_LOCK_SECONDS)
		st = null;
	if (!verify_password(username, candidate, login, meta, d)) {
		if (!st)
			st = { first: now, count: 0, locked_until: 0 };
		st.count++;
		if (st.count >= STEP_UP_MAX_FAILURES)
			st.locked_until = now + STEP_UP_LOCK_SECONDS;
		failures[username] = st;
		for (let u, e in failures) {
			if (u == username || type(e) != 'object' || e == null)
				continue;
			if (e.locked_until <= now && now - e.first > STEP_UP_LOCK_SECONDS)
				delete failures[u];
		}
		step_up_failures = failures;
		save_step_up_state(failures, d);
		return { ok: false, error: 'invalid_password' };
	}
	delete failures[username];
	step_up_failures = failures;
	if (had_st)
		save_step_up_state(failures, d);
	return { ok: true };
};

export function change_my_password(args, overrides) {
	let d = resolve_deps(overrides);
	let caller = resolve_caller(args, d);
	if (!caller)
		return { ok: false, error: 'unauthenticated' };
	let pw_check = validate_password(args?.new_password);
	if (!pw_check.ok)
		return { ok: false, error: pw_check.error };
	let c = d.cursor();
	let state = load_state(c);
	let login = logins_for(state, caller.username);
	let meta = state.metas[caller.username];
	if (caller.username != 'root' && login_has_dollar_p_root(state, caller.username))
		return { ok: false, error: 'forbidden_root_reset' };
	let step = verify_step_up(caller.username, args?.current_password, login, meta, d);
	if (!step.ok)
		return { ok: false, error: step.error };

	let pre = list_all_sessions(d);
	if (!pre)
		return { ok: false, error: 'session_list_failed' };

	let sys_users = system_password_users(state, caller.username);
	let inline_secs = inline_password_sections(state, caller.username);
	let rpcd_dirty = false;
	if (length(sys_users)) {
		for (let sys_user in sys_users)
			if (sys_user == 'root' && caller.username != 'root')
				return { ok: false, error: 'forbidden_root_reset' };
		let inline_hash = null;
		if (length(inline_secs)) {
			inline_hash = hash_password(pw_check.value, d);
			if (!inline_hash)
				return { ok: false, error: 'hash_failed' };
		}
		let snaps = null;
		if (inline_hash) {
			snaps = { rpcd: snapshot_config(c, RPCD_CONF) };
			for (let sec in inline_secs)
				c.set(RPCD_CONF, sec, 'password', inline_hash);
			if (!commit_configs(c, [ RPCD_CONF ], snaps))
				return { ok: false, error: 'commit_failed' };
			rpcd_dirty = true;
		}
		for (let sys_user in sys_users) {
			if (!d.set_system_password(sys_user, pw_check.value)) {
				if (rpcd_dirty) {
					c.revert(RPCD_CONF);
					restore_config(c, RPCD_CONF, snaps.rpcd);
					c.commit(RPCD_CONF);
				}
				return { ok: false, error: 'password_update_failed' };
			}
		}
	} else {
		let rpcd_secs = login_section_names(state, caller.username);
		if (!length(rpcd_secs))
			return { ok: false, error: 'not_found' };
		let hashed = hash_password(pw_check.value, d);
		if (!hashed)
			return { ok: false, error: 'hash_failed' };
		let snaps = { rpcd: snapshot_config(c, RPCD_CONF) };
		for (let sec in rpcd_secs)
			c.set(RPCD_CONF, sec, 'password', hashed);
		if (!commit_configs(c, [ RPCD_CONF ], snaps))
			return { ok: false, error: 'commit_failed' };
		rpcd_dirty = true;
	}
	if (rpcd_dirty) {
		d.chmod_config(RPCD_PATH);
		d.reload_rpcd();
	}

	d.after_revoke({ username: caller.username, keep_sid: caller.sid });
	let pre_revoke = revoke_user_sessions(caller.username, caller.sid, d, pre);
	if (!pre_revoke.ok)
		return { ok: false, error: pre_revoke.error, revoked_sessions: pre_revoke.revoked, saved: true };
	let post = list_all_sessions(d);
	let post_revoke = post ? revoke_user_sessions(caller.username, caller.sid, d, post)
		: { ok: false, error: 'session_list_failed', revoked: 0 };
	let revoked = pre_revoke.revoked + post_revoke.revoked;
	d.audit('password_changed actor=' + caller.username + ' target=' + caller.username + ' mode=self revoked=' + revoked);
	if (!post_revoke.ok)
		return { ok: false, error: post_revoke.error, revoked_sessions: revoked, saved: true };
	return { ok: true, revoked_sessions: revoked };
};

export function list(args, overrides) {
	let d = resolve_deps(overrides);
	let c = d.cursor();
	let auth = require_admin(args, d, c);
	if (!auth.ok)
		return { ok: false, error: auth.error };
	let sessions_map = list_all_sessions(d);
	if (!sessions_map)
		return { ok: false, error: 'session_list_failed' };
	let counts = count_sessions_by_user(sessions_map);
	let accounts = all_accounts(auth.state, counts, auth.caller.username, d);
	return {
		ok: true,
		accounts: accounts,
		session_timeout: auth.state.session_timeout,
		current_user: auth.caller.username
	};
};

export function create(args, overrides) {
	let d = resolve_deps(overrides);
	let c = d.cursor();
	let auth = require_admin(args, d, c);
	if (!auth.ok)
		return { ok: false, error: auth.error };
	let step = verify_step_up(auth.caller.username, args?.current_password, auth.login, auth.meta, d);
	if (!step.ok)
		return { ok: false, error: step.error };

	let uv = validate_username(args?.username, false);
	if (!uv.ok)
		return { ok: false, error: uv.error };
	let username = uv.value;
	if (auth.state.logins[username] || auth.state.metas[username])
		return { ok: false, error: 'user_exists' };

	let rv = validate_role(args?.role);
	if (!rv.ok)
		return { ok: false, error: rv.error };
	let pv = validate_password(args?.password);
	if (!pv.ok)
		return { ok: false, error: pv.error };
	let display = clean_display_name(args?.display_name ?? '');

	let hashed = hash_password(pv.value, d);
	if (!hashed)
		return { ok: false, error: 'hash_failed' };

	let now = d.now();
	let snaps = {
		rpcd: snapshot_config(c, RPCD_CONF),
		'easywrt-admins': snapshot_config(c, ADMINS_CONF)
	};
	let rpcd_sec = c.add(RPCD_CONF, 'login');
	c.set(RPCD_CONF, rpcd_sec, 'username', username);
	c.set(RPCD_CONF, rpcd_sec, 'password', hashed);
	apply_role_acls(c, rpcd_sec, rv.value);

	let meta_sec = c.add(ADMINS_CONF, 'account');
	c.set(ADMINS_CONF, meta_sec, 'username', username);
	c.set(ADMINS_CONF, meta_sec, 'role', rv.value);
	c.set(ADMINS_CONF, meta_sec, 'display_name', display);
	c.set(ADMINS_CONF, meta_sec, 'disabled', '0');
	c.set(ADMINS_CONF, meta_sec, 'created_at', '' + now);

	if (!commit_configs(c, [ RPCD_CONF, ADMINS_CONF ], snaps))
		return { ok: false, error: 'commit_failed' };
	d.chmod_config(RPCD_PATH);
	d.chmod_config(ADMINS_PATH);
	d.reload_rpcd();

	d.audit('account_created actor=' + auth.caller.username + ' target=' + username + ' role=' + rv.value);
	return {
		ok: true,
		account: {
			username: username,
			role: rv.value,
			role_label: ROLE_LABELS[rv.value],
			display_name: display,
			disabled: false,
			is_root: false,
			is_current: false,
			created_at: now,
			timeout: auth.state.session_timeout,
			active_sessions: 0
		}
	};
};

export function update(args, overrides) {
	let d = resolve_deps(overrides);
	let c = d.cursor();
	let auth = require_admin(args, d, c);
	if (!auth.ok)
		return { ok: false, error: auth.error };
	let step = verify_step_up(auth.caller.username, args?.current_password, auth.login, auth.meta, d);
	if (!step.ok)
		return { ok: false, error: step.error };

	let uv = validate_username(args?.username, true);
	if (!uv.ok)
		return { ok: false, error: uv.error };
	let username = uv.value;

	let accounts = all_accounts(auth.state, {}, auth.caller.username, d);
	let cur = find_account(accounts, username);
	if (!cur)
		return { ok: false, error: 'not_found' };

	let next_role = cur.role;
	if (args?.role != null && args.role !== '') {
		let rv = validate_role(args.role);
		if (!rv.ok) return { ok: false, error: rv.error };
		next_role = rv.value;
	}
	let next_disabled = cur.disabled;
	if (args?.disabled != null)
		next_disabled = is_bool_true(args.disabled);
	let next_display = type(args?.display_name) == 'string'
		? clean_display_name(args.display_name) : cur.display_name;

	if (username == 'root') {
		if (next_role != 'admin' || next_disabled)
			return { ok: false, error: 'root_immutable' };
	}
	if (username == auth.caller.username) {
		if (next_disabled)
			return { ok: false, error: 'cannot_disable_self' };
		if (next_role != 'admin')
			return { ok: false, error: 'cannot_demote_self' };
	}
	if ((next_role != 'admin' || next_disabled) && is_last_admin(username, auth.state, accounts, d))
		return { ok: false, error: 'last_admin' };

	let downgraded = (ROLE_RANK[next_role] ?? 0) < (ROLE_RANK[cur.role] ?? 0);
	let will_revoke = next_disabled || downgraded;
	let pre_sessions = null;
	if (will_revoke) {
		pre_sessions = list_all_sessions(d);
		if (!pre_sessions)
			return { ok: false, error: 'session_list_failed' };
	}

	let login = auth.state.logins[username];
	let meta = auth.state.metas[username];
	let snaps = {
		rpcd: snapshot_config(c, RPCD_CONF),
		'easywrt-admins': snapshot_config(c, ADMINS_CONF)
	};
	let meta_sec = ensure_meta_section(c, auth.state, username);
	let rpcd_dirty = false;

	if (username != 'root') {
		let rpcd_secs = login_section_names(auth.state, username);
		if (!length(rpcd_secs))
			return { ok: false, error: 'not_found' };

		if (!cur.disabled && next_disabled) {
			if (type(login.password) == 'string' && substr(login.password, 0, 1) == '$')
				c.set(ADMINS_CONF, meta_sec, 'saved_password', login.password);
			for (let sec in rpcd_secs)
				c.set(RPCD_CONF, sec, 'password', '!');
			rpcd_dirty = true;
		} else if (cur.disabled && !next_disabled) {
			let saved = meta?.saved_password;
			if (type(saved) != 'string' || substr(saved, 0, 1) != '$')
				return { ok: false, error: 'password_reset_required' };
			for (let sec in rpcd_secs)
				c.set(RPCD_CONF, sec, 'password', saved);
			c.delete(ADMINS_CONF, meta_sec, 'saved_password');
			rpcd_dirty = true;
		}

		if (next_role != cur.role) {
			for (let sec in rpcd_secs)
				apply_role_acls(c, sec, next_role);
			rpcd_dirty = true;
		}
	}

	c.set(ADMINS_CONF, meta_sec, 'role', next_role);
	c.set(ADMINS_CONF, meta_sec, 'display_name', next_display);
	c.set(ADMINS_CONF, meta_sec, 'disabled', next_disabled ? '1' : '0');

	let cfgs = rpcd_dirty ? [ RPCD_CONF, ADMINS_CONF ] : [ ADMINS_CONF ];
	if (!commit_configs(c, cfgs, snaps))
		return { ok: false, error: 'commit_failed' };
	if (rpcd_dirty) {
		d.chmod_config(RPCD_PATH);
		d.reload_rpcd();
	}
	d.chmod_config(ADMINS_PATH);

	if (will_revoke)
		d.after_revoke({ username: username, keep_sid: null });
	let revoke_result = will_revoke
		? revoke_user_sessions(username, null, d, pre_sessions)
		: { ok: true, revoked: 0 };
	let revoked = revoke_result.revoked;

	let changed = [];
	if (next_role != cur.role) push(changed, 'role');
	if (next_disabled != cur.disabled) push(changed, 'disabled');
	if (next_display != cur.display_name) push(changed, 'display_name');
	d.audit('account_updated actor=' + auth.caller.username + ' target=' + username +
		' role=' + next_role + ' disabled=' + (next_disabled ? '1' : '0') +
		' changed=' + (length(changed) ? join(',', changed) : 'none') + ' revoked=' + revoked);
	if (!revoke_result.ok)
		return { ok: false, error: revoke_result.error, revoked_sessions: revoked, saved: true };
	return {
		ok: true,
		revoked_sessions: revoked,
		account: {
			username: username,
			role: next_role,
			role_label: ROLE_LABELS[next_role],
			display_name: next_display,
			disabled: next_disabled,
			is_root: username == 'root',
			is_current: username == auth.caller.username,
			created_at: cur.created_at,
			timeout: cur.timeout,
			active_sessions: revoked > 0 ? 0 : cur.active_sessions
		}
	};
};

export function reset_password(args, overrides) {
	let d = resolve_deps(overrides);
	let c = d.cursor();
	let auth = require_admin(args, d, c);
	if (!auth.ok)
		return { ok: false, error: auth.error };
	let step = verify_step_up(auth.caller.username, args?.current_password, auth.login, auth.meta, d);
	if (!step.ok)
		return { ok: false, error: step.error };

	let uv = validate_username(args?.username, true);
	if (!uv.ok)
		return { ok: false, error: uv.error };
	let username = uv.value;

	if (username == 'root' && auth.caller.username != 'root')
		return { ok: false, error: 'forbidden_root_reset' };
	if (username != 'root' && login_has_dollar_p_root(auth.state, username))
		return { ok: false, error: 'forbidden_root_reset' };

	let pv = validate_password(args?.new_password);
	if (!pv.ok)
		return { ok: false, error: pv.error };

	let accounts = all_accounts(auth.state, {}, auth.caller.username, d);
	let cur = find_account(accounts, username);
	if (!cur)
		return { ok: false, error: 'not_found' };

	let pre_sessions = list_all_sessions(d);
	if (!pre_sessions)
		return { ok: false, error: 'session_list_failed' };

	let sys_users = system_password_users(auth.state, username);
	let inline_secs = inline_password_sections(auth.state, username);
	let rpcd_dirty = false;
	let admins_dirty = false;
	if (length(sys_users)) {
		for (let sys_user in sys_users)
			if (sys_user == 'root' && auth.caller.username != 'root')
				return { ok: false, error: 'forbidden_root_reset' };
		let inline_hash = null;
		if (length(inline_secs)) {
			inline_hash = hash_password(pv.value, d);
			if (!inline_hash)
				return { ok: false, error: 'hash_failed' };
		}
		let snaps = null;
		if (inline_hash) {
			snaps = { rpcd: snapshot_config(c, RPCD_CONF) };
			for (let sec in inline_secs)
				c.set(RPCD_CONF, sec, 'password', inline_hash);
			if (!commit_configs(c, [ RPCD_CONF ], snaps))
				return { ok: false, error: 'commit_failed' };
			rpcd_dirty = true;
		}
		for (let sys_user in sys_users) {
			if (!d.set_system_password(sys_user, pv.value)) {
				if (rpcd_dirty) {
					c.revert(RPCD_CONF);
					restore_config(c, RPCD_CONF, snaps.rpcd);
					c.commit(RPCD_CONF);
				}
				return { ok: false, error: 'password_update_failed' };
			}
		}
	} else {
		let rpcd_secs = login_section_names(auth.state, username);
		if (!length(rpcd_secs))
			return { ok: false, error: 'not_found' };
		let hashed = hash_password(pv.value, d);
		if (!hashed)
			return { ok: false, error: 'hash_failed' };
		if (cur.disabled) {
			let snaps = { 'easywrt-admins': snapshot_config(c, ADMINS_CONF) };
			let meta_sec = ensure_meta_section(c, auth.state, username);
			c.set(ADMINS_CONF, meta_sec, 'saved_password', hashed);
			if (!commit_configs(c, [ ADMINS_CONF ], snaps))
				return { ok: false, error: 'commit_failed' };
			admins_dirty = true;
		} else {
			let snaps = { rpcd: snapshot_config(c, RPCD_CONF) };
			for (let sec in rpcd_secs)
				c.set(RPCD_CONF, sec, 'password', hashed);
			if (!commit_configs(c, [ RPCD_CONF ], snaps))
				return { ok: false, error: 'commit_failed' };
			rpcd_dirty = true;
		}
	}
	if (rpcd_dirty) {
		d.chmod_config(RPCD_PATH);
		d.reload_rpcd();
	}
	if (admins_dirty)
		d.chmod_config(ADMINS_PATH);

	let keep_sid = username == auth.caller.username ? auth.caller.sid : null;
	d.after_revoke({ username: username, keep_sid: keep_sid });
	let revoke_result = revoke_user_sessions(username, keep_sid, d, pre_sessions);
	let revoked = revoke_result.revoked;
	d.audit('password_changed actor=' + auth.caller.username + ' target=' + username + ' mode=reset revoked=' + revoked);
	if (!revoke_result.ok)
		return { ok: false, error: revoke_result.error, revoked_sessions: revoked, saved: true };
	return { ok: true, revoked_sessions: revoked };
};

export function remove_account(args, overrides) {
	let d = resolve_deps(overrides);
	let c = d.cursor();
	let auth = require_admin(args, d, c);
	if (!auth.ok)
		return { ok: false, error: auth.error };
	let step = verify_step_up(auth.caller.username, args?.current_password, auth.login, auth.meta, d);
	if (!step.ok)
		return { ok: false, error: step.error };

	let uv = validate_username(args?.username, true);
	if (!uv.ok)
		return { ok: false, error: uv.error };
	let username = uv.value;

	if (username == 'root')
		return { ok: false, error: 'root_immutable' };
	if (username == auth.caller.username)
		return { ok: false, error: 'cannot_delete_self' };

	let accounts = all_accounts(auth.state, {}, auth.caller.username, d);
	let cur = find_account(accounts, username);
	if (!cur)
		return { ok: false, error: 'not_found' };
	if (is_last_admin(username, auth.state, accounts, d))
		return { ok: false, error: 'last_admin' };

	let pre_sessions = list_all_sessions(d);
	if (!pre_sessions)
		return { ok: false, error: 'session_list_failed' };

	let snaps = {
		rpcd: snapshot_config(c, RPCD_CONF),
		'easywrt-admins': snapshot_config(c, ADMINS_CONF)
	};
	let rpcd_secs = [];
	c.foreach(RPCD_CONF, 'login', (s) => {
		if (s.username == username) push(rpcd_secs, s['.name']);
	});
	for (let sec in rpcd_secs)
		c.delete(RPCD_CONF, sec);

	let meta_secs = [];
	c.foreach(ADMINS_CONF, 'account', (s) => {
		if (s.username == username) push(meta_secs, s['.name']);
	});
	for (let sec in meta_secs)
		c.delete(ADMINS_CONF, sec);

	let cfgs = [];
	if (length(rpcd_secs)) push(cfgs, RPCD_CONF);
	if (length(meta_secs)) push(cfgs, ADMINS_CONF);
	if (length(cfgs) && !commit_configs(c, cfgs, snaps))
		return { ok: false, error: 'commit_failed' };
	if (length(rpcd_secs)) {
		d.chmod_config(RPCD_PATH);
		d.reload_rpcd();
	}
	if (length(meta_secs))
		d.chmod_config(ADMINS_PATH);

	d.after_revoke({ username: username, keep_sid: null });
	let revoke_result = revoke_user_sessions(username, null, d, pre_sessions);
	let revoked = revoke_result.revoked;
	d.audit('account_deleted actor=' + auth.caller.username + ' target=' + username + ' revoked=' + revoked);
	if (!revoke_result.ok)
		return { ok: false, error: revoke_result.error, revoked_sessions: revoked, saved: true };
	return { ok: true, revoked_sessions: revoked };
};

export function sessions(args, overrides) {
	let d = resolve_deps(overrides);
	let c = d.cursor();
	let auth = require_admin(args, d, c);
	if (!auth.ok)
		return { ok: false, error: auth.error };

	let sessions_map = list_all_sessions(d);
	if (!sessions_map)
		return { ok: false, error: 'session_list_failed' };
	let out = [];
	for (let sid, sess in sessions_map) {
		if (sid == ZERO_SID || type(sess) != 'object')
			continue;
		let username = sess.data?.username;
		if (type(username) != 'string' || !length(username))
			continue;
		let role = infer_role(username, logins_for(auth.state, username), auth.state.metas[username]);
		push(out, {
			session_ref: make_session_ref(sid),
			username: username,
			role: role,
			role_label: ROLE_LABELS[role] ?? role,
			expires: type(sess.expires) == 'int' ? sess.expires : 0,
			timeout: type(sess.timeout) == 'int' ? sess.timeout : auth.state.session_timeout,
			is_current: sid == auth.caller.sid
		});
	}
	sort(out, (a, b) => (a.is_current == b.is_current ? (b.expires - a.expires) : (a.is_current ? -1 : 1)));
	return {
		ok: true,
		sessions: out,
		session_timeout: auth.state.session_timeout
	};
};

export function revoke_session(args, overrides) {
	let d = resolve_deps(overrides);
	let c = d.cursor();
	let auth = require_admin(args, d, c);
	if (!auth.ok)
		return { ok: false, error: auth.error };

	let ref = args?.session_ref;
	if (type(ref) != 'string' || has_forbidden_ctrl(ref))
		return { ok: false, error: 'invalid_session_ref' };
	let m = match(ref, /^s_[0-9a-f]{16}$/);
	if (!m || m[0] != ref)
		return { ok: false, error: 'invalid_session_ref' };

	let sessions_map = list_all_sessions(d);
	if (!sessions_map)
		return { ok: false, error: 'session_list_failed' };
	let matched_sid = null;
	let matched_user = '';
	for (let sid, sess in sessions_map) {
		if (sid == ZERO_SID || type(sess) != 'object')
			continue;
		if (ct_equal(make_session_ref(sid), ref)) {
			matched_sid = sid;
			matched_user = sess.data?.username ?? '';
			break;
		}
	}
	if (!matched_sid)
		return { ok: false, error: 'not_found' };
	if (matched_sid == auth.caller.sid && !is_bool_true(args?.allow_current))
		return { ok: false, error: 'cannot_revoke_current' };

	let destroyed = d.ubus_call('session', 'destroy', { ubus_rpc_session: matched_sid });
	let ok = type(destroyed) == 'object' && destroyed != null;
	let finish_audit = (success) => {
		if (success)
			d.audit('session_revoked actor=' + auth.caller.username + ' target=' + matched_user);
	};
	if (type(d.defer_audit) == 'function')
		d.defer_audit(finish_audit);
	else
		finish_audit(ok);
	if (!ok)
		return { ok: false, error: 'session_destroy_failed', revoked: 0 };
	return { ok: true, revoked: 1 };
};

export function revoke_other_sessions(args, overrides) {
	let d = resolve_deps(overrides);
	let c = d.cursor();
	let auth = require_admin(args, d, c);
	if (!auth.ok)
		return { ok: false, error: auth.error };

	let sessions_map = list_all_sessions(d);
	if (!sessions_map)
		return { ok: false, error: 'session_list_failed' };
	let revoked = 0;
	let failed = 0;
	for (let sid, sess in sessions_map) {
		if (sid == ZERO_SID || type(sess) != 'object')
			continue;
		if (sid == auth.caller.sid)
			continue;
		if (type(sess.data?.username) != 'string' || !length(sess.data.username))
			continue;
		let destroyed = d.ubus_call('session', 'destroy', { ubus_rpc_session: sid });
		if (type(destroyed) == 'object' && destroyed != null)
			revoked++;
		else
			failed++;
	}
	let finish_audit = (success, count) => {
		if (success)
			d.audit('other_sessions_revoked actor=' + auth.caller.username + ' count=' + count);
	};
	if (type(d.defer_audit) == 'function')
		d.defer_audit(finish_audit);
	else
		finish_audit(!failed, revoked);
	if (failed)
		return { ok: false, error: 'session_destroy_failed', revoked: revoked };
	return { ok: true, revoked: revoked };
};

export function set_timeout(args, overrides) {
	let d = resolve_deps(overrides);
	let c = d.cursor();
	let auth = require_admin(args, d, c);
	if (!auth.ok)
		return { ok: false, error: auth.error };

	let tv = validate_timeout(args?.timeout);
	if (!tv.ok)
		return { ok: false, error: tv.error };

	let snaps = {
		luci: snapshot_config(c, 'luci'),
		'easywrt-admins': snapshot_config(c, ADMINS_CONF)
	};
	if (c.get(ADMINS_CONF, 'main') == null)
		c.set(ADMINS_CONF, 'main', 'settings');
	c.set(ADMINS_CONF, 'main', 'session_timeout', '' + tv.value);

	// LuCI passes luci.sauth.sessiontime to rpcd session.login.
	if (c.get('luci', 'sauth') == null)
		c.set('luci', 'sauth', 'internal');
	c.set('luci', 'sauth', 'sessiontime', '' + tv.value);

	if (!commit_configs(c, [ 'luci', ADMINS_CONF ], snaps))
		return { ok: false, error: 'commit_failed' };
	d.chmod_config(ADMINS_PATH);

	d.audit('session_timeout_changed actor=' + auth.caller.username + ' timeout=' + tv.value);
	return { ok: true, timeout: tv.value };
};
