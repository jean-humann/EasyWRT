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
			let done_ids = {};
			let second_started = false;
			let second_pass = false;
			let second_list_failed = false;
			let extra_ok = 0;

			// Sessions already queued for removal count as gone, so a second
			// revoke pass in the same request does not destroy them again.
			function live_sessions() {
				let out = {};
				for (let id, sess in sessions_map)
					if (!queued[id] && !done_ids[id])
						out[id] = sess;
				return out;
			}

			function queue_destroy(id) {
				if (type(id) != 'string' || !length(id) || done_ids[id] || queued[id])
					return;
				queued[id] = true;
				push(destroys, id);
			}

			let need_reload = false;
			let reply_done = false;
			let result_ready = false;
			let result = null;
			let relist = null;
			let pending_audit = null;

			let deps = {
				ubus_call: (obj, method, params) => {
					if (obj == 'network.interface' && method == 'dump')
						return get_bus().call('network.interface', 'dump', params ?? {});
					if (obj == 'session' && method == 'get')
						return params?.ubus_rpc_session == sid ? got : null;
					if (obj == 'session' && method == 'list')
						return list_ok ? live_sessions() : null;
					if (obj == 'session' && method == 'destroy') {
						queue_destroy(params?.ubus_rpc_session);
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
						params: [ '-c', 'exec >/dev/null 2>&1 </dev/null; command -v timeout && exec timeout 15 /etc/init.d/dropbear reload; exec /etc/init.d/dropbear reload' ]
					}, (rc, res) => {
						done(rc == 0 && res?.code === 0);
					});
					if (!started)
						done(false);
					return !!started;
				},
				ssh_reload_timeout: (ms, cb) => {
					try {
						let uloop = require('uloop');
						return uloop.timer(ms, cb);
					} catch (e) {
						return null;
					}
				},
				after_revoke: (target) => { relist = target; },
				defer_audit: (fn) => { pending_audit = fn; }
			};

			let i = 0;
			let destroyed_ok = 0;
			let destroyed_failed = 0;

			function finish() {
				if (reply_done || !result_ready)
					return;
				reply_done = true;
				if (type(result) == 'object' && result != null) {
					if (second_list_failed) {
						result.ok = false;
						result.error = 'session_list_failed';
						if ('revoked_sessions' in result)
							result.revoked_sessions = destroyed_ok;
						if ('revoked' in result)
							result.revoked = destroyed_ok;
						if ('revoked_sessions' in result)
							result.saved = true;
					} else if (destroyed_failed) {
						result.ok = false;
						result.error = 'session_destroy_failed';
						if ('revoked_sessions' in result)
							result.revoked_sessions = destroyed_ok;
						if ('revoked' in result)
							result.revoked = destroyed_ok;
						if ('revoked_sessions' in result)
							result.saved = true;
					} else if (extra_ok) {
						if ('revoked_sessions' in result)
							result.revoked_sessions = (result.revoked_sessions ?? 0) + extra_ok;
						if ('revoked' in result)
							result.revoked = (result.revoked ?? 0) + extra_ok;
					}
				}
				if (type(pending_audit) == 'function')
					pending_audit(!second_list_failed && !destroyed_failed, destroyed_ok);
				req.reply(result);
				if (need_reload)
					system('(sleep 0; /etc/init.d/rpcd reload) >/dev/null 2>&1 </dev/null &');
			}

			let start_second_list;

			function drain() {
				if (i >= length(destroys)) {
					if (!second_started && !destroyed_failed && relist &&
					    type(result) == 'object' && result != null && result.ok === true)
						return start_second_list();
					return finish();
				}
				let target = destroys[i++];
				return u.defer('session', 'destroy', { ubus_rpc_session: target }, (rc_destroy) => {
					// Not found: the session expired or logged out meanwhile.
					if (rc_destroy == 0 || rc_destroy == UBUS_NOT_FOUND) {
						done_ids[target] = true;
						destroyed_ok++;
						if (second_pass)
							extra_ok++;
					} else {
						destroyed_failed++;
						delete queued[target];
					}
					return drain();
				});
			}

			start_second_list = () => {
				second_started = true;
				let second_map = {};
				return u.defer('session', 'list', {}, (rc_second) => {
					if (rc_second != 0) {
						second_list_failed = true;
						return finish();
					}
					second_pass = true;
					let target = relist;
					for (let id, sess in second_map) {
						if (type(sess) != 'object' || sess == null)
							continue;
						if (target.keep_sid && id == target.keep_sid)
							continue;
						if (sess.data?.username == target.username)
							queue_destroy(id);
					}
					return drain();
				}, (reply) => {
					if (type(reply) == 'object' && type(reply.ubus_rpc_session) == 'string')
						second_map[reply.ubus_rpc_session] = reply;
				});
			};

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
