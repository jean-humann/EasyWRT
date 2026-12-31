// SPDX-License-Identifier: GPL-2.0-only
// rpcd ucode plugin: object "easywrt.admins", administrator account & session management.
//
// Uses ubus.defer() for all calls to rpcd's own "session" object so the
// single-threaded rpcd event loop never deadlocks while serving this plugin.
'use strict';

import * as admins from 'cortex.admins';

const UBUS_NOT_FOUND = 4;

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

		let sessions_map = {};
		return u.defer('session', 'list', {}, (rc_list, listed) => {
			let list_ok = rc_list == 0;
			let destroys = [];
			let queued = {};

			// Sessions already queued for removal count as gone, so a second
			// revoke pass in the same request does not destroy them again.
			function live_sessions() {
				let out = {};
				for (let id, sess in sessions_map)
					if (!queued[id])
						out[id] = sess;
				return out;
			}

			let need_reload = false;

			let deps = {
				ubus_call: (obj, method, params) => {
					if (obj == 'session' && method == 'get')
						return params?.ubus_rpc_session == sid ? got : null;
					if (obj == 'session' && method == 'list')
						return list_ok ? live_sessions() : null;
					if (obj == 'session' && method == 'destroy') {
						let id = params?.ubus_rpc_session;
						if (type(id) == 'string' && length(id) && !queued[id]) {
							queued[id] = true;
							push(destroys, id);
						}
						return {};
					}
					return null;
				},
				reload_rpcd: () => { need_reload = true; }
			};

			let result = fn(a, deps);
			let i = 0;
			let destroyed_ok = 0;
			let destroyed_failed = 0;

			function finish() {
				if (destroyed_failed && type(result) == 'object' && result != null) {
					result.ok = false;
					result.error = 'session_destroy_failed';
					if ('revoked_sessions' in result)
						result.revoked_sessions = destroyed_ok;
					if ('revoked' in result)
						result.revoked = destroyed_ok;
				}
				req.reply(result);
				if (need_reload)
					system('(sleep 0; /etc/init.d/rpcd reload) >/dev/null 2>&1 </dev/null &');
			}

			function drain() {
				if (i >= length(destroys))
					return finish();
				let target = destroys[i++];
				return u.defer('session', 'destroy', { ubus_rpc_session: target }, (rc_destroy) => {
					// Not found: the session expired or logged out meanwhile.
					if (rc_destroy == 0 || rc_destroy == UBUS_NOT_FOUND)
						destroyed_ok++;
					else
						destroyed_failed++;
					return drain();
				});
			}

			return drain();
		}, (reply) => {
			if (type(reply) == 'object' && type(reply.ubus_rpc_session) == 'string')
				sessions_map[reply.ubus_rpc_session] = reply;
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
	}
} };
