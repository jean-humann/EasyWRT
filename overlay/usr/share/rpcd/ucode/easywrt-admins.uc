// SPDX-License-Identifier: GPL-2.0-only
// rpcd ucode plugin: object "easywrt.admins", administrator account & session management.
//
// Uses ubus.defer() for all calls to rpcd's own "session" object so the
// single-threaded rpcd event loop never deadlocks while serving this plugin.
'use strict';

import * as admins from 'cortex.admins';

let bus;

function get_bus() {
	bus ??= require('ubus').connect();
	return bus;
}

function dispatch(req, fn) {
	let a = req.args ?? {};
	let sid = a.ubus_rpc_session;
	if (type(sid) != 'string' || !length(sid))
		return { ok: false, error: 'unauthenticated' };

	let u = get_bus();
	if (!u)
		return { ok: false, error: 'ubus_unavailable' };

	return u.defer('session', 'get', { ubus_rpc_session: sid, keys: [ 'username' ] }, (rc_get, got) => {
		if (rc_get != 0 || type(got) != 'object')
			return req.reply({ ok: false, error: 'unauthenticated' });

		return u.defer('session', 'list', {}, (rc_list, listed) => {
			let sessions_map = (rc_list == 0 && type(listed) == 'object') ? listed : {};
			let destroys = [];
			let need_reload = false;
			let reply_done = false;
			let result_ready = false;
			let result = null;

			let deps = {
				ubus_call: (obj, method, params) => {
					if (obj == 'session' && method == 'get')
						return params?.ubus_rpc_session == sid ? got : null;
					if (obj == 'session' && method == 'list')
						return sessions_map;
					if (obj == 'session' && method == 'destroy') {
						if (type(params?.ubus_rpc_session) == 'string' && length(params.ubus_rpc_session))
							push(destroys, params.ubus_rpc_session);
						return {};
					}
					return null;
				},
				reload_rpcd: () => { need_reload = true; },
				reload_dropbear_async: (cb) => {
					let called = false;
					let done = (ok) => {
						if (called) return;
						called = true;
						cb(ok);
					};
					let started = u.defer('file', 'exec', {
						command: '/bin/sh',
						params: [ '-c', 'exec /etc/init.d/dropbear reload >/dev/null 2>&1 </dev/null' ]
					}, (rc, res) => {
						done(rc == 0 && res?.code === 0);
					});
					if (started === false)
						done(false);
				}
			};

			let i = 0;

			function finish() {
				if (reply_done || !result_ready)
					return;
				reply_done = true;
				req.reply(result);
				if (need_reload)
					system('(sleep 0; /etc/init.d/rpcd reload) >/dev/null 2>&1 </dev/null &');
			}

			function drain() {
				if (i >= length(destroys))
					return finish();
				let target = destroys[i++];
				return u.defer('session', 'destroy', { ubus_rpc_session: target }, () => drain());
			}

			function complete(res) {
				if (result_ready)
					return;
				result = res;
				result_ready = true;
				drain();
			}

			let ret = fn(a, deps, complete);
			if (ret != null)
				complete(ret);
		});
	});
}

return { 'easywrt.admins': {
	whoami: {
		call: (req) => dispatch(req, (a, d) => admins.whoami(a, d))
	},
	change_my_password: {
		args: { current_password: '', new_password: '' },
		call: (req) => dispatch(req, (a, d) => admins.change_my_password(a, d))
	},
	list: {
		call: (req) => dispatch(req, (a, d) => admins.list(a, d))
	},
	create: {
		args: { username: '', password: '', role: '', display_name: '', current_password: '' },
		call: (req) => dispatch(req, (a, d) => admins.create(a, d))
	},
	update: {
		args: { username: '', role: '', display_name: '', disabled: false, current_password: '' },
		call: (req) => dispatch(req, (a, d) => admins.update(a, d))
	},
	reset_password: {
		args: { username: '', new_password: '', current_password: '' },
		call: (req) => dispatch(req, (a, d) => admins.reset_password(a, d))
	},
	delete: {
		args: { username: '', current_password: '' },
		call: (req) => dispatch(req, (a, d) => admins.remove_account(a, d))
	},
	sessions: {
		call: (req) => dispatch(req, (a, d) => admins.sessions(a, d))
	},
	revoke_session: {
		args: { session_ref: '', allow_current: false },
		call: (req) => dispatch(req, (a, d) => admins.revoke_session(a, d))
	},
	revoke_other_sessions: {
		call: (req) => dispatch(req, (a, d) => admins.revoke_other_sessions(a, d))
	},
	set_timeout: {
		args: { timeout: 0 },
		call: (req) => dispatch(req, (a, d) => admins.set_timeout(a, d))
	},
	ssh_get: {
		call: (req) => dispatch(req, (a, d) => admins.ssh_get(a, d))
	},
	ssh_key_add: {
		args: { key: '', comment: '', current_password: '' },
		call: (req) => dispatch(req, (a, d) => admins.ssh_key_add(a, d))
	},
	ssh_key_delete: {
		args: { fingerprint: '', current_password: '' },
		call: (req) => dispatch(req, (a, d) => admins.ssh_key_delete(a, d))
	},
	ssh_settings_set: {
		args: { enable: true, password_auth: true, root_password_auth: true, lan_only: false, current_password: '', replace_interface: false },
		call: (req) => dispatch(req, (a, d, done) => admins.ssh_settings_set(a, d, done))
	}
} };
