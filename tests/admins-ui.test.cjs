// NODE_PATH=.work/tests/node_modules node --test tests/admins-ui.test.cjs
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { JSDOM } = require('jsdom');

const OVERLAY = path.join(__dirname, '../overlay');
const ADMINS_VIEW_SRC = fs.readFileSync(path.join(OVERLAY, 'www/luci-static/resources/view/cortex/admins.js'), 'utf8');
const SET_SRC = fs.readFileSync(path.join(OVERLAY, 'www/luci-static/resources/cortex/set.js'), 'utf8');
const MENU_SRC = fs.readFileSync(path.join(OVERLAY, 'www/luci-static/resources/menu-easywrt.js'), 'utf8');
const HEADER_SRC = fs.readFileSync(path.join(OVERLAY, 'usr/share/ucode/luci/template/themes/easywrt/header.ut'), 'utf8');

const flush = async (n = 6) => { for (let i = 0; i < n; i++) await new Promise(setImmediate); };

function makeE(document, window) {
	return function E(tag, attrs, children = []) {
		if (attrs != null && (typeof attrs !== 'object' || Array.isArray(attrs) || attrs instanceof window.Node)) {
			children = attrs;
			attrs = {};
		}
		const el = document.createElement(tag);
		for (const [key, val] of Object.entries(attrs || {})) {
			if (typeof val === 'function') el.addEventListener(key, val);
			else if (val != null && val !== false) {
				el.setAttribute(key, val === true ? '' : val);
				if (key === 'checked' || key === 'disabled' || key === 'selected' || key === 'hidden')
					el[key] = true;
			}
		}
		const add = (item) => {
			if (item == null || item === false) return;
			if (Array.isArray(item)) return item.forEach(add);
			if (item instanceof window.Node) return el.appendChild(item);
			el.appendChild(document.createTextNode(String(item)));
		};
		add(children);
		return el;
	};
}

function makeMenuTree(routePaths, leafProps = {}) {
	const root = { children: {} };
	for (const route of routePaths) {
		const parts = Array.isArray(route) ? route : String(route).split('/');
		let cur = root;
		for (let i = 0; i < parts.length; i++) {
			const isLeaf = i === parts.length - 1;
			if (!cur.children[parts[i]]) {
				cur.children[parts[i]] = isLeaf
					? Object.assign({ satisfied: true, readonly: false }, leafProps)
					: { children: {} };
			}
			cur = cur.children[parts[i]];
		}
	}
	return root;
}

async function mountAdminsView({
	url = 'https://router.test/cgi-bin/luci/admin/admins',
	readonly = false,
	accounts,
	sessions,
	ssh,
	currentUser = 'root',
	sessionTimeout = 3600,
	handlers = {}
} = {}) {
	const { window } = new JSDOM('<!doctype html><html><head></head><body></body></html>', {
		url,
		runScripts: 'outside-only'
	});
	const { document } = window;
	window.String.prototype.format = function (...args) {
		return this.replace(/%0?(\d*)([sd])/g, (_, width, type) => {
			let v = String(args.shift());
			if (type === 'd' && width) v = v.padStart(Number(width), '0');
			return v;
		});
	};
	const E = makeE(document, window);

	const state = {
		accounts: accounts || [
			{ username: 'root', role: 'admin', role_label: 'Administrator', display_name: 'Primary', disabled: false, is_root: true, is_current: currentUser === 'root', active_sessions: 1 },
			{ username: 'alice', role: 'network_admin', role_label: 'Network Admin', display_name: 'Alice Ops', disabled: false, is_root: false, is_current: currentUser === 'alice', active_sessions: 2 },
			{ username: 'bob', role: 'viewer', role_label: 'Viewer', display_name: '', disabled: true, is_root: false, is_current: currentUser === 'bob', active_sessions: 0 }
		],
		sessions: sessions || [
			{ session_ref: 's_0123456789abcdef', username: currentUser, role: 'admin', role_label: 'Administrator', timeout: sessionTimeout, expires: 3540, is_current: true },
			{ session_ref: 's_fedcba9876543210', username: 'alice', role: 'network_admin', role_label: 'Network Admin', timeout: sessionTimeout, expires: 725, is_current: false }
		],
		ssh: ssh || {
			installed: true,
			available: true,
			keys: [],
			settings: {
				enable: true,
				password_auth: true,
				root_password_auth: true,
				lan_only: false,
				interface: '',
				port: 22
			}
		},
		currentUser,
		sessionTimeout
	};

	const rpcCalls = [];
	const notifications = [];
	let modal = null;

	const ui = {
		menu: {
			load: async () => makeMenuTree(['admin/admins'], { satisfied: true, readonly })
		},
		addNotification: (_, node, kind) => {
			notifications.push({ text: node ? node.textContent : '', kind });
		},
		showModal: (title, children) => {
			if (modal) modal.remove();
			modal = E('div', { class: 'modal', 'data-title': title }, children || []);
			document.body.appendChild(modal);
			return modal;
		},
		hideModal: () => {
			if (modal) {
				modal.remove();
				modal = null;
			}
		}
	};

	const rpc = {
		declare: ({ object, method }) => async (...args) => {
			rpcCalls.push({ object, method, args });
			if (handlers[method]) return handlers[method](args, state);
			if (method === 'list') {
				return {
					ok: true,
					current_user: state.currentUser,
					session_timeout: state.sessionTimeout,
					accounts: state.accounts
				};
			}
			if (method === 'sessions') {
				return {
					ok: true,
					session_timeout: state.sessionTimeout,
					sessions: state.sessions
				};
			}
			if (method === 'ssh_get') {
				return Object.assign({ ok: true }, state.ssh);
			}
			return { ok: true };
		}
	};

	const dom = {
		content: (el, children) => {
			el.replaceChildren();
			const add = (item) => {
				if (item == null || item === false) return;
				if (Array.isArray(item)) return item.forEach(add);
				if (item instanceof window.Node) return el.appendChild(item);
				el.appendChild(document.createTextNode(String(item)));
			};
			add(children);
		}
	};

	const L = {
		env: { cgi_base: '/cgi-bin' },
		url: (...parts) => '/' + parts.flat().filter(Boolean).join('/'),
		resolveDefault: (p, fb) => Promise.resolve(p).catch(() => fb),
		toArray: (v) => v == null ? [] : Array.isArray(v) ? v : [ v ]
	};

	const baseEnv = {
		E,
		_: (s) => s,
		view: { extend: (x) => x },
		baseclass: { extend: (x) => x },
		dom,
		ui,
		rpc,
		uci: { load: async () => {}, sections: () => [], get: () => null },
		fs: { read: async () => '' },
		data: {
			useStyles: async () => {},
			loadCss: async () => {},
			icon: () => E('span'),
			chip: (t, c) => E('span', { class: 'u-chip ' + (c || '') }, t)
		},
		cui: { drawer: () => E('div'), close: () => {} },
		L
	};

	const set = window.Function(...Object.keys(baseEnv), SET_SRC)(...Object.values(baseEnv));
	const viewEnv = Object.assign({}, baseEnv, { set });
	const mod = window.Function(...Object.keys(viewEnv), ADMINS_VIEW_SRC)(...Object.values(viewEnv));

	const loaded = await mod.load();
	const root = mod.render(loaded);
	document.body.appendChild(root);
	await flush();

	return {
		window,
		document,
		root,
		mod,
		state,
		rpcCalls,
		notifications,
		getModal: () => modal
	};
}

test('Accounts tab renders accounts, display names, roles, status, session counts, and You chip', async () => {
	const { root, mod } = await mountAdminsView();
	assert.equal(mod.handleSave, null);
	assert.equal(mod.handleSaveApply, null);
	assert.equal(mod.handleReset, null);

	const rows = [...root.querySelectorAll('tbody tr')];
	assert.equal(rows.length, 3);
	assert.match(rows[0].textContent, /root/);
	assert.match(rows[0].textContent, /Primary/);
	assert.match(rows[0].textContent, /You/);
	assert.match(rows[0].textContent, /Administrator/);
	assert.match(rows[0].textContent, /Active/);

	assert.match(rows[1].textContent, /alice/);
	assert.match(rows[1].textContent, /Alice Ops/);
	assert.match(rows[1].textContent, /Network Admin/);

	assert.match(rows[2].textContent, /bob/);
	assert.match(rows[2].textContent, /Viewer/);
	assert.match(rows[2].textContent, /Disabled/);

	// Calm UI: no KPI cards, no emojis, no raw secrets.
	assert.equal(root.querySelectorAll('.u-kpi').length, 0);
	assert.ok(root.querySelector('[data-action="add-admin"]'));
});

test('Admins view renders HTML-like display names as text without injecting markup', async () => {
	const evil = '<img src=x onerror="window.__xss=1">';
	const h = await mountAdminsView({
		accounts: [
			{ username: 'root', role: 'admin', role_label: 'Administrator', display_name: '', disabled: false, is_root: true, is_current: true, active_sessions: 1 },
			{ username: 'alice', role: 'viewer', role_label: 'Viewer', display_name: evil, disabled: false, is_root: false, is_current: false, active_sessions: 0 }
		]
	});
	assert.equal(h.root.querySelector('img'), null);
	assert.equal(h.window.__xss, undefined);
	assert.ok(h.root.textContent.includes(evil));
});

test('Anti-lockout UI guards protect root, self, non-root root-reset, and last active admin', async () => {
	// Case 1: non-root admin (admin2) viewing root, self, and alice.
	const h = await mountAdminsView({
		currentUser: 'admin2',
		accounts: [
			{ username: 'root', role: 'admin', role_label: 'Administrator', display_name: '', disabled: false, is_root: true, is_current: false, active_sessions: 0 },
			{ username: 'admin2', role: 'admin', role_label: 'Administrator', display_name: 'Ops Admin', disabled: false, is_root: false, is_current: true, active_sessions: 1 },
			{ username: 'alice', role: 'network_admin', role_label: 'Network Admin', display_name: '', disabled: false, is_root: false, is_current: false, active_sessions: 1 }
		]
	});

	// root: delete, disable, and reset-password (for non-root caller) are disabled with explanatory titles.
	const rootDel = h.root.querySelector('[data-action="delete"][data-user="root"]');
	const rootToggle = h.root.querySelector('[data-action="toggle-status"][data-user="root"]');
	const rootReset = h.root.querySelector('[data-action="reset-password"][data-user="root"]');
	assert.equal(rootDel.disabled, true);
	assert.match(rootDel.title, /root/i);
	assert.equal(rootToggle.disabled, true);
	assert.match(rootToggle.title, /root/i);
	assert.equal(rootReset.disabled, true);
	assert.match(rootReset.title, /Only root/i);

	// Edit modal for root disables role select & enabled checkbox with explanatory notes.
	h.root.querySelector('[data-action="edit"][data-user="root"]').click();
	let modal = h.getModal();
	assert.ok(modal);
	assert.equal(modal.querySelector('select[name="role"]').disabled, true);
	assert.equal(modal.querySelector('input[name="enabled"]').disabled, true);
	assert.match(modal.textContent, /root account always has the Administrator role/);
	modal.querySelector('button[type="button"]').click();

	// Self (admin2): delete & disable disabled, Edit disables role & enabled.
	assert.equal(h.root.querySelector('[data-action="delete"][data-user="admin2"]').disabled, true);
	assert.equal(h.root.querySelector('[data-action="toggle-status"][data-user="admin2"]').disabled, true);
	h.root.querySelector('[data-action="edit"][data-user="admin2"]').click();
	modal = h.getModal();
	assert.equal(modal.querySelector('select[name="role"]').disabled, true);
	assert.equal(modal.querySelector('input[name="enabled"]').disabled, true);
	assert.match(modal.textContent, /cannot change your own role/);
	modal.querySelector('button[type="button"]').click();

	// alice (non-root, non-self): delete, disable, reset-password are all enabled.
	assert.equal(h.root.querySelector('[data-action="delete"][data-user="alice"]').disabled, false);
	assert.equal(h.root.querySelector('[data-action="toggle-status"][data-user="alice"]').disabled, false);
	assert.equal(h.root.querySelector('[data-action="reset-password"][data-user="alice"]').disabled, false);

	// Case 2: sole active Administrator (even when not self) is protected against delete/disable/demote.
	const h2 = await mountAdminsView({
		currentUser: 'root',
		accounts: [
			{ username: 'soleadmin', role: 'admin', role_label: 'Administrator', display_name: '', disabled: false, is_root: false, is_current: false, active_sessions: 1 },
			{ username: 'viewer1', role: 'viewer', role_label: 'Viewer', display_name: '', disabled: false, is_root: false, is_current: false, active_sessions: 0 }
		]
	});
	const soleDel = h2.root.querySelector('[data-action="delete"][data-user="soleadmin"]');
	const soleToggle = h2.root.querySelector('[data-action="toggle-status"][data-user="soleadmin"]');
	assert.equal(soleDel.disabled, true);
	assert.match(soleDel.title, /last active Administrator/i);
	assert.equal(soleToggle.disabled, true);
	assert.match(soleToggle.title, /At least one active Administrator/i);
	h2.root.querySelector('[data-action="edit"][data-user="soleadmin"]').click();
	const soleModal = h2.getModal();
	assert.equal(soleModal.querySelector('select[name="role"]').disabled, true);
	assert.equal(soleModal.querySelector('input[name="enabled"]').disabled, true);
});

test('Account create, edit, disable, reset password, and delete require step-up password and handle errors honestly', async () => {
	const h = await mountAdminsView({
		handlers: {
			create: (args, state) => {
				if (args[4] === 'WrongPass!') return { ok: false, error: 'invalid_password' };
				if (args[4] === 'RateLimited!') return { ok: false, error: 'rate_limited' };
				if (args[0] === 'alice') return { ok: false, error: 'user_exists' };
				state.accounts.push({
					username: args[0],
					role: args[2],
					role_label: args[2] === 'viewer' ? 'Viewer' : 'Network Admin',
					display_name: args[3],
					disabled: false,
					is_root: false,
					is_current: false,
					active_sessions: 0
				});
				return { ok: true };
			},
			update: (args, state) => {
				const acc = state.accounts.find((a) => a.username === args[0]);
				if (acc) {
					acc.role = args[1];
					acc.display_name = args[2];
					acc.disabled = args[3];
				}
				return { ok: true };
			},
			reset_password: () => ({ ok: true, revoked_sessions: 1 }),
			delete: (args, state) => {
				state.accounts = state.accounts.filter((a) => a.username !== args[0]);
				return { ok: true, revoked_sessions: 0 };
			}
		}
	});

	const submit = (form) => form.dispatchEvent(new h.window.Event('submit', { cancelable: true }));

	// 1. Add administrator validation + error + success.
	h.root.querySelector('[data-action="add-admin"]').click();
	let modal = h.getModal();
	let form = modal.querySelector('form');
	let err = modal.querySelector('.u-pw-err');

	modal.querySelector('input[name="username"]').value = 'Bad User!';
	modal.querySelector('input[name="password"]').value = 'CharPass123!';
	modal.querySelector('input[name="confirm_password"]').value = 'CharPass123!';
	modal.querySelector('input[name="current_password"]').value = 'RootPass123!';
	submit(form);
	assert.equal(err.hidden, false);
	assert.match(err.textContent, /lowercase letters/i);
	assert.equal(h.rpcCalls.filter((c) => c.method === 'create').length, 0);

	// Wrong step-up password shows backend error and keeps modal open.
	modal.querySelector('input[name="username"]').value = 'charlie';
	modal.querySelector('input[name="display_name"]').value = 'Charlie';
	modal.querySelector('select[name="role"]').value = 'viewer';
	modal.querySelector('input[name="current_password"]').value = 'WrongPass!';
	submit(form);
	await flush();
	assert.ok(h.getModal());
	assert.equal(err.textContent, 'Current password is incorrect.');

	// Rate-limited step-up shows a clear wait message and keeps the modal open.
	modal.querySelector('input[name="current_password"]').value = 'RateLimited!';
	submit(form);
	await flush();
	assert.ok(h.getModal());
	assert.match(err.textContent, /Too many wrong password attempts/);

	// Valid step-up creates charlie and refreshes list.
	modal.querySelector('input[name="current_password"]').value = 'RootPass123!';
	submit(form);
	await flush();
	assert.equal(h.getModal(), null);
	assert.ok(h.root.textContent.includes('charlie'));
	const createCalls = h.rpcCalls.filter((c) => c.method === 'create');
	assert.deepEqual(createCalls[createCalls.length - 1].args, ['charlie', 'CharPass123!', 'viewer', 'Charlie', 'RootPass123!']);

	// 2. Edit alice role and display name.
	h.root.querySelector('[data-action="edit"][data-user="alice"]').click();
	modal = h.getModal();
	modal.querySelector('input[name="display_name"]').value = 'Alice Net';
	modal.querySelector('select[name="role"]').value = 'viewer';
	modal.querySelector('input[name="current_password"]').value = 'RootPass123!';
	submit(modal.querySelector('form'));
	await flush();
	assert.equal(h.getModal(), null);
	const editCall = h.rpcCalls.find((c) => c.method === 'update');
	assert.deepEqual(editCall.args, ['alice', 'viewer', 'Alice Net', false, 'RootPass123!']);

	// 3. Disable alice via row action modal.
	h.root.querySelector('[data-action="toggle-status"][data-user="alice"]').click();
	modal = h.getModal();
	modal.querySelector('input[name="current_password"]').value = 'RootPass123!';
	submit(modal.querySelector('form'));
	await flush();
	assert.equal(h.getModal(), null);
	const toggleCall = h.rpcCalls.filter((c) => c.method === 'update')[1];
	assert.equal(toggleCall.args[0], 'alice');
	assert.equal(toggleCall.args[3], true);

	// 4. Reset password for alice.
	h.root.querySelector('[data-action="reset-password"][data-user="alice"]').click();
	modal = h.getModal();
	modal.querySelector('input[name="new_password"]').value = 'short';
	modal.querySelector('input[name="confirm_password"]').value = 'short';
	modal.querySelector('input[name="current_password"]').value = 'RootPass123!';
	submit(modal.querySelector('form'));
	assert.match(modal.querySelector('.u-pw-err').textContent, /at least 8 characters/);
	assert.equal(h.rpcCalls.filter((c) => c.method === 'reset_password').length, 0);

	modal.querySelector('input[name="new_password"]').value = 'ResetPass123!';
	modal.querySelector('input[name="confirm_password"]').value = 'ResetPass123!';
	submit(modal.querySelector('form'));
	await flush();
	assert.equal(h.getModal(), null);
	assert.deepEqual(
		h.rpcCalls.find((c) => c.method === 'reset_password').args,
		['alice', 'ResetPass123!', 'RootPass123!']
	);

	// 5. Delete charlie.
	h.root.querySelector('[data-action="delete"][data-user="charlie"]').click();
	modal = h.getModal();
	modal.querySelector('input[name="current_password"]').value = 'RootPass123!';
	submit(modal.querySelector('form'));
	await flush();
	assert.equal(h.getModal(), null);
	assert.deepEqual(h.rpcCalls.find((c) => c.method === 'delete').args, ['charlie', 'RootPass123!']);
	assert.equal(h.root.textContent.includes('charlie'), false);
});

test('Sessions tab shows only truthful fields, never leaks session_ref, revokes sessions, and updates timeout', async () => {
	const h = await mountAdminsView({
		url: 'https://router.test/cgi-bin/luci/admin/admins#sessions',
		handlers: {
			revoke_session: (args, state) => {
				state.sessions = state.sessions.filter((s) => s.session_ref !== args[0]);
				return { ok: true, revoked: 1 };
			},
			revoke_other_sessions: (_, state) => {
				const before = state.sessions.length;
				state.sessions = state.sessions.filter((s) => s.is_current);
				return { ok: true, revoked: before - state.sessions.length };
			},
			set_timeout: (args, state) => {
				state.sessionTimeout = args[0];
				return { ok: true, timeout: args[0] };
			}
		}
	});

	// No opaque session_ref or raw token text anywhere in DOM!
	assert.equal(h.root.innerHTML.includes('s_0123456789abcdef'), false);
	assert.equal(h.root.innerHTML.includes('s_fedcba9876543210'), false);
	assert.match(h.root.textContent, /Current session/);
	assert.match(h.root.textContent, /59m/);
	assert.match(h.root.textContent, /12m 5s/);

	// Current session Sign out button is disabled; alice Sign out button works.
	const curBtn = h.root.querySelector('[data-action="revoke-session"][data-user="root"]');
	const aliceBtn = h.root.querySelector('[data-action="revoke-session"][data-user="alice"]');
	assert.equal(curBtn.disabled, true);
	assert.equal(aliceBtn.disabled, false);

	aliceBtn.click();
	await flush();
	assert.deepEqual(
		h.rpcCalls.find((c) => c.method === 'revoke_session').args,
		['s_fedcba9876543210', false]
	);

	// With only current session remaining, "Sign out other sessions" is disabled.
	const revokeOthersBtn = h.root.querySelector('[data-action="revoke-others"]');
	assert.equal(revokeOthersBtn.disabled, true);

	// Add another session back and test "Sign out other sessions".
	h.state.sessions.push({
		session_ref: 's_1111222233334444',
		username: 'bob',
		role: 'viewer',
		role_label: 'Viewer',
		timeout: 3600,
		expires: 400,
		is_current: false
	});
	await h.mod.refresh();
	const revokeOthersEnabled = h.root.querySelector('[data-action="revoke-others"]');
	assert.equal(revokeOthersEnabled.disabled, false);
	revokeOthersEnabled.click();
	await flush();
	assert.ok(h.rpcCalls.some((c) => c.method === 'revoke_other_sessions'));
	assert.equal(h.root.querySelector('[data-action="revoke-others"]').disabled, true);

	// Session timeout validation and valid update (45 min -> 2700 s).
	const timeoutForm = h.root.querySelector('form.ew-adm-timeout');
	const timeoutInput = timeoutForm.querySelector('input[name="timeout_minutes"]');
	const timeoutMsg = timeoutForm.querySelector('.ew-adm-timeout-msg');
	assert.equal(timeoutInput.value, '60');

	timeoutInput.value = '2';
	timeoutForm.dispatchEvent(new h.window.Event('submit', { cancelable: true }));
	assert.match(timeoutMsg.textContent, /5 and 1440/);
	assert.equal(h.rpcCalls.filter((c) => c.method === 'set_timeout').length, 0);

	timeoutInput.value = '45';
	timeoutForm.dispatchEvent(new h.window.Event('submit', { cancelable: true }));
	await flush();
	assert.deepEqual(h.rpcCalls.find((c) => c.method === 'set_timeout').args, [2700]);
	assert.equal(timeoutMsg.textContent, 'Saved.');
});

test('SSH Access tab renders unavailable notice with zero broken buttons when Dropbear is not installed', async () => {
	const h = await mountAdminsView({
		url: 'https://router.test/cgi-bin/luci/admin/admins#ssh',
		ssh: { installed: false, available: false, keys: [], settings: null }
	});
	const notice = h.root.querySelector('[data-ssh-unavailable="1"]');
	assert.ok(notice);
	assert.match(notice.textContent, /Dropbear SSH server is not installed on this router\./);
	assert.equal(h.root.querySelector('[data-action="add-ssh-key"]'), null);
	assert.equal(h.root.querySelector('[data-action="save-ssh-settings"]'), null);
	assert.equal(h.root.querySelector('[data-action="delete-ssh-key"]'), null);
});

test('SSH Access tab manages keys, enforces 0-key and last-key anti-lockout guards, and saves hardening settings with step-up', async () => {
	const fp1 = 'SHA256:0123456789abcdefghijklmnopqrstuvwxyzABCDEFG';
	const fp2 = 'SHA256:AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/ABCDE';
	const sampleKey1 = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8= work@laptop';
	const sampleKey2 = 'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA backup@host';

	const h = await mountAdminsView({
		url: 'https://router.test/cgi-bin/luci/admin/admins#ssh',
		handlers: {
			ssh_key_add: (args, state) => {
				if (args[2] !== 'RootPass123!') return { ok: false, error: 'invalid_password' };
				const isFirst = args[0].startsWith('ssh-ed25519');
				const entry = isFirst
					? { type: 'ssh-ed25519', comment: args[1] || 'work@laptop', fingerprint: fp1 }
					: { type: 'ssh-rsa', comment: args[1] || '', fingerprint: fp2 };
				state.ssh.keys.push(entry);
				return { ok: true, key: entry, count: state.ssh.keys.length };
			},
			ssh_key_delete: (args, state) => {
				if (args[1] !== 'RootPass123!') return { ok: false, error: 'invalid_password' };
				state.ssh.keys = state.ssh.keys.filter((k) => k.fingerprint !== args[0]);
				return { ok: true, deleted: args[0], count: state.ssh.keys.length };
			},
			ssh_settings_set: (args, state) => {
				if (args[4] !== 'RootPass123!') return { ok: false, error: 'invalid_password' };
				const cur = state.ssh.settings || {};
				const lanOnly = args[3] !== undefined ? args[3] : cur.lan_only;
				state.ssh.settings = {
					enable: args[0] !== undefined ? args[0] : cur.enable,
					password_auth: args[1] !== undefined ? args[1] : cur.password_auth,
					root_password_auth: args[2] !== undefined ? args[2] : cur.root_password_auth,
					lan_only: lanOnly,
					interface: lanOnly ? 'lan' : '',
					port: cur.port || 22
				};
				return { ok: true, settings: state.ssh.settings };
			}
		}
	});

	const submit = (form) => form.dispatchEvent(new h.window.Event('submit', { cancelable: true }));

	// With 0 keys: password_auth and root_password_auth cannot be unchecked and inline notice is shown.
	assert.match(h.root.textContent, /No authorized SSH keys/);
	const noKeysNote = h.root.querySelector('[data-lockout-note="no-keys"]');
	assert.ok(noKeysNote);
	assert.match(noKeysNote.textContent, /Add at least one SSH public key before disabling password authentication/);
	assert.equal(h.root.querySelector('input[name="password_auth"]').disabled, true);
	assert.equal(h.root.querySelector('input[name="root_password_auth"]').disabled, true);
	assert.equal(h.root.querySelector('input[name="enable"]').disabled, false);
	assert.equal(h.root.querySelector('input[name="lan_only"]').disabled, false);

	// Add SSH key modal: reject invalid key client-side, then wrong password, then succeed.
	h.root.querySelector('[data-action="add-ssh-key"]').click();
	let modal = h.getModal();
	assert.ok(modal);
	modal.querySelector('textarea[name="key"]').value = 'command="/bin/sh" ' + sampleKey1;
	modal.querySelector('input[name="current_password"]').value = 'RootPass123!';
	submit(modal.querySelector('form'));
	assert.equal(modal.querySelector('.u-pw-err').hidden, false);
	assert.equal(h.rpcCalls.filter((c) => c.method === 'ssh_key_add').length, 0);

	modal.querySelector('textarea[name="key"]').value = sampleKey1;
	modal.querySelector('input[name="current_password"]').value = 'WrongPass!';
	submit(modal.querySelector('form'));
	await flush();
	assert.ok(h.getModal());
	assert.equal(modal.querySelector('.u-pw-err').textContent, 'Current password is incorrect.');

	modal.querySelector('input[name="current_password"]').value = 'RootPass123!';
	submit(modal.querySelector('form'));
	await flush();
	assert.equal(h.getModal(), null);
	assert.ok(h.root.textContent.includes('ssh-ed25519'));
	assert.ok(h.root.textContent.includes('work@laptop'));
	assert.ok(h.root.textContent.includes(fp1));
	assert.equal(h.root.querySelector('[data-lockout-note="no-keys"]'), null);

	// With 1 key: password auth checkboxes are enabled -> disable both + enable LAN only and save.
	const sshForm = h.root.querySelector('form[data-form="ssh-settings"]');
	assert.equal(sshForm.querySelector('input[name="password_auth"]').disabled, false);
	assert.equal(sshForm.querySelector('input[name="root_password_auth"]').disabled, false);
	sshForm.querySelector('input[name="password_auth"]').checked = false;
	sshForm.querySelector('input[name="root_password_auth"]').checked = false;
	sshForm.querySelector('input[name="lan_only"]').checked = true;
	sshForm.querySelector('input[name="current_password"]').value = 'RootPass123!';
	submit(sshForm);
	await flush();
	const setCall = h.rpcCalls.find((c) => c.method === 'ssh_settings_set');
	assert.deepEqual(setCall.args, [undefined, false, false, true, 'RootPass123!', false]);

	// Now with 1 key + password auth off: Remove button is disabled with anti-lockout note!
	const delBtnLocked = h.root.querySelector(`[data-action="delete-ssh-key"][data-fp="${fp1}"]`);
	assert.equal(delBtnLocked.disabled, true);
	assert.ok(h.root.querySelector('[data-lockout-note="last-key"]'));

	// Add a 2nd key (with empty comment -> shows '—') -> Remove becomes enabled!
	h.root.querySelector('[data-action="add-ssh-key"]').click();
	modal = h.getModal();
	modal.querySelector('textarea[name="key"]').value = sampleKey2;
	modal.querySelector('input[name="current_password"]').value = 'RootPass123!';
	submit(modal.querySelector('form'));
	await flush();
	assert.ok(h.root.textContent.includes(fp2));
	assert.ok(h.root.textContent.includes('—'));

	const delBtn1 = h.root.querySelector(`[data-action="delete-ssh-key"][data-fp="${fp1}"]`);
	assert.equal(delBtn1.disabled, false);
	delBtn1.click();
	modal = h.getModal();
	assert.ok(modal);
	assert.ok(modal.textContent.includes(fp1));
	modal.querySelector('input[name="current_password"]').value = 'RootPass123!';
	submit(modal.querySelector('form'));
	await flush();
	assert.equal(h.getModal(), null);
	assert.deepEqual(h.rpcCalls.find((c) => c.method === 'ssh_key_delete').args, [fp1, 'RootPass123!']);
	assert.equal(h.root.textContent.includes(fp1), false);
});

test('SSH Access tab sends only changed settings and skips the backend when nothing changed', async () => {
	const fp1 = 'SHA256:0123456789abcdefghijklmnopqrstuvwxyzABCDEFG';
	const h = await mountAdminsView({
		url: 'https://router.test/cgi-bin/luci/admin/admins#ssh',
		handlers: {
			ssh_get: () => ({
				ok: true, installed: true, available: true,
				keys: [ { type: 'ssh-ed25519', comment: 'work@laptop', fingerprint: fp1 } ],
				settings: { enable: true, password_auth: true, root_password_auth: true, lan_only: false, interface: '', port: 22 }
			}),
			ssh_settings_set: (args, state) => {
				const cur = state.ssh.settings || {};
				state.ssh.settings = Object.assign({}, cur, {
					enable: args[0] !== undefined ? args[0] : cur.enable
				});
				return { ok: true, settings: state.ssh.settings };
			}
		}
	});
	const form = h.root.querySelector('form[data-form="ssh-settings"]');
	form.querySelector('input[name="current_password"]').value = 'RootPass123!';
	form.dispatchEvent(new h.window.Event('submit', { cancelable: true }));
	await flush();
	assert.equal(h.rpcCalls.filter((c) => c.method === 'ssh_settings_set').length, 0);
	assert.match(form.querySelector('.ew-adm-timeout-msg').textContent, /Nothing to save/);

	form.querySelector('input[name="enable"]').checked = false;
	form.dispatchEvent(new h.window.Event('submit', { cancelable: true }));
	await flush();
	const call = h.rpcCalls.find((c) => c.method === 'ssh_settings_set');
	assert.deepEqual(call.args, [false, undefined, undefined, undefined, 'RootPass123!', undefined]);
});

test('SSH Access tab does not send aggregate password or LAN values for mixed sections', async () => {
	const fp1 = 'SHA256:0123456789abcdefghijklmnopqrstuvwxyzABCDEFG';
	const h = await mountAdminsView({
		url: 'https://router.test/cgi-bin/luci/admin/admins#ssh',
		handlers: {
			ssh_get: () => ({
				ok: true, installed: true, available: true,
				keys: [ { type: 'ssh-ed25519', comment: 'work@laptop', fingerprint: fp1 } ],
				settings: {
					enable: true, password_auth: true, root_password_auth: true,
					lan_only: true, interface: 'lan', port: 22,
					sections: [
						{ name: 'db0', enable: true, password_auth: false, root_password_auth: false, lan_only: true, interface: 'lan', port: 22 },
						{ name: 'db1', enable: true, password_auth: true, root_password_auth: true, lan_only: false, interface: '', port: 22 }
					]
				}
			}),
			ssh_settings_set: (args) => {
				if (args[1] === true) return { ok: false, error: 'password_auth_not_allowed' };
				if (args[3] === true) return { ok: false, error: 'lan_interface_missing' };
				return { ok: true };
			}
		}
	});
	const note = h.root.querySelector('[data-ssh-sections="1"]');
	assert.ok(note.querySelector('[data-ssh-sections-combined="1"]'));
	assert.match(note.textContent, /db0/);
	assert.match(note.textContent, /db1/);
	assert.match(note.textContent, /password login off/);
	assert.match(note.textContent, /password login on/);
	const form = h.root.querySelector('form[data-form="ssh-settings"]');
	form.querySelector('input[name="enable"]').checked = false;
	form.querySelector('input[name="current_password"]').value = 'RootPass123!';
	form.dispatchEvent(new h.window.Event('submit', { cancelable: true }));
	await flush();
	const call = h.rpcCalls.find((c) => c.method === 'ssh_settings_set');
	assert.deepEqual(call.args, [false, undefined, undefined, undefined, 'RootPass123!', undefined]);
	assert.doesNotMatch(form.querySelector('.ew-adm-timeout-msg').textContent, /Could not update/);
});

test('SSH Access tab allows enabling SSH without keys when password login stays on', async () => {
	const h = await mountAdminsView({
		url: 'https://router.test/cgi-bin/luci/admin/admins#ssh',
		ssh: {
			installed: true, available: true, keys: [],
			settings: { enable: false, password_auth: true, root_password_auth: true, lan_only: false, interface: '', port: 22 }
		}
	});
	const form = h.root.querySelector('form[data-form="ssh-settings"]');
	form.querySelector('input[name="enable"]').checked = true;
	form.querySelector('input[name="current_password"]').value = 'RootPass123!';
	form.dispatchEvent(new h.window.Event('submit', { cancelable: true }));
	await flush();
	const call = h.rpcCalls.find((c) => c.method === 'ssh_settings_set');
	assert.ok(call);
	assert.deepEqual(call.args, [true, undefined, undefined, undefined, 'RootPass123!', undefined]);

	const blocked = await mountAdminsView({
		url: 'https://router.test/cgi-bin/luci/admin/admins#ssh',
		ssh: {
			installed: true, available: true, keys: [],
			settings: { enable: false, password_auth: false, root_password_auth: true, lan_only: false, interface: '', port: 22 }
		}
	});
	const blockedForm = blocked.root.querySelector('form[data-form="ssh-settings"]');
	blockedForm.querySelector('input[name="enable"]').checked = true;
	blockedForm.querySelector('input[name="current_password"]').value = 'RootPass123!';
	blockedForm.dispatchEvent(new blocked.window.Event('submit', { cancelable: true }));
	await flush();
	assert.equal(blocked.rpcCalls.filter((c) => c.method === 'ssh_settings_set').length, 0);
	assert.match(blockedForm.querySelector('.ew-adm-timeout-msg').textContent, /Add at least one SSH public key/);

	for (const field of ['password_auth', 'root_password_auth']) {
		const pwOff = await mountAdminsView({
			url: 'https://router.test/cgi-bin/luci/admin/admins#ssh',
			ssh: {
				installed: true, available: true, keys: [],
				settings: { enable: true, password_auth: true, root_password_auth: true, lan_only: false, interface: '', port: 22 }
			}
		});
		const pwForm = pwOff.root.querySelector('form[data-form="ssh-settings"]');
		pwForm.querySelector(`input[name="${field}"]`).checked = false;
		pwForm.querySelector('input[name="current_password"]').value = 'RootPass123!';
		pwForm.dispatchEvent(new pwOff.window.Event('submit', { cancelable: true }));
		await flush();
		assert.equal(pwOff.rpcCalls.filter((c) => c.method === 'ssh_settings_set').length, 0);
		assert.match(pwForm.querySelector('.ew-adm-timeout-msg').textContent, /Add at least one SSH public key/);
	}

	const mixed = await mountAdminsView({
		url: 'https://router.test/cgi-bin/luci/admin/admins#ssh',
		ssh: {
			installed: true, available: true, keys: [],
			settings: {
				enable: false, password_auth: true, root_password_auth: true,
				lan_only: false, interface: '', port: 22,
				sections: [
					{ name: 'db0', enable: false, password_auth: true, root_password_auth: false, lan_only: false, interface: '', port: 22 },
					{ name: 'db1', enable: false, password_auth: false, root_password_auth: true, lan_only: false, interface: '', port: 22 }
				]
			}
		},
		handlers: { ssh_settings_set: () => ({ ok: false, error: 'ssh_lockout_no_keys' }) }
	});
	const mixedForm = mixed.root.querySelector('form[data-form="ssh-settings"]');
	mixedForm.querySelector('input[name="enable"]').checked = true;
	mixedForm.querySelector('input[name="current_password"]').value = 'RootPass123!';
	mixedForm.dispatchEvent(new mixed.window.Event('submit', { cancelable: true }));
	await flush();
	assert.ok(mixed.rpcCalls.find((c) => c.method === 'ssh_settings_set'));
	assert.match(mixedForm.querySelector('.ew-adm-timeout-msg').textContent, /Add at least one SSH public key/);
});

test('SSH Access tab reports unsafe authorized keys and missing LAN interface errors honestly', async () => {
	const unsafe = await mountAdminsView({
		url: 'https://router.test/cgi-bin/luci/admin/admins#ssh',
		handlers: { ssh_get: () => ({ ok: false, error: 'unsafe_authorized_keys' }) }
	});
	const notice = unsafe.root.querySelector('[data-ssh-unavailable="1"]');
	assert.ok(notice);
	assert.match(notice.textContent, /not a regular file/);

	const h = await mountAdminsView({
		url: 'https://router.test/cgi-bin/luci/admin/admins#ssh',
		handlers: {
			ssh_get: () => ({
				ok: true, installed: true, available: true,
				keys: [ { type: 'ssh-ed25519', comment: 'work@laptop', fingerprint: 'SHA256:0123456789abcdefghijklmnopqrstuvwxyzABCDEFG' } ],
				settings: { enable: true, password_auth: true, root_password_auth: true, lan_only: false, interface: '', port: 22 }
			}),
			ssh_settings_set: () => ({ ok: false, error: 'lan_interface_missing' })
		}
	});
	const form = h.root.querySelector('form[data-form="ssh-settings"]');
	form.querySelector('input[name="lan_only"]').checked = true;
	form.querySelector('input[name="current_password"]').value = 'RootPass123!';
	form.dispatchEvent(new h.window.Event('submit', { cancelable: true }));
	await flush();
	assert.match(form.querySelector('.ew-adm-timeout-msg').textContent, /No LAN network interface was found/);
});

test('SSH Access tab shows custom restrictions, requires explicit replacement, and reports reload recovery states', async () => {
	const fp1 = 'SHA256:0123456789abcdefghijklmnopqrstuvwxyzABCDEFG';
	const h = await mountAdminsView({
		url: 'https://router.test/cgi-bin/luci/admin/admins#ssh',
		ssh: {
			installed: true,
			available: true,
			keys: [ { type: 'ssh-ed25519', comment: 'work@laptop', fingerprint: fp1 } ],
			settings: { enable: true, password_auth: true, root_password_auth: true, lan_only: false, interface: 'wan', port: 22 }
		},
		handlers: {
			ssh_settings_set: (args) => ({ ok: false, error: args[5] ? 'reload_failed_not_running' : 'custom_interface_conflict' })
		}
	});
	const note = h.root.querySelector('[data-custom-restriction="1"]');
	assert.ok(note);
	assert.match(note.textContent, /Custom restriction.*wan/);
	const form = h.root.querySelector('form[data-form="ssh-settings"]');
	const lanCb = form.querySelector('input[name="lan_only"]');
	const replaceWrap = form.querySelector('[data-replace-interface="1"]');
	const replaceCb = form.querySelector('input[name="replace_interface"]');
	assert.equal(lanCb.checked, false);
	assert.equal(replaceWrap.hidden, true);
	lanCb.checked = true;
	lanCb.dispatchEvent(new h.window.Event('change'));
	assert.equal(replaceWrap.hidden, false);
	form.querySelector('input[name="current_password"]').value = 'RootPass123!';
	form.dispatchEvent(new h.window.Event('submit', { cancelable: true }));
	await flush();
	assert.equal(h.rpcCalls.filter((c) => c.method === 'ssh_settings_set').length, 0);
	assert.match(form.querySelector('.ew-adm-timeout-msg').textContent, /custom interface/i);
	replaceCb.checked = true;
	form.dispatchEvent(new h.window.Event('submit', { cancelable: true }));
	await flush();
	const call = h.rpcCalls.find((c) => c.method === 'ssh_settings_set');
	assert.deepEqual(call.args, [undefined, undefined, undefined, true, 'RootPass123!', true]);
	const msg = form.querySelector('.ew-adm-timeout-msg').textContent;
	assert.match(msg, /restored on disk/);
	assert.match(msg, /still did not reload/);
	assert.doesNotMatch(msg, /reloaded successfully/);
});

test('SSH Access tab clears stale keys and settings when a refresh read fails', async () => {
	const fp1 = 'SHA256:0123456789abcdefghijklmnopqrstuvwxyzABCDEFG';
	const fp2 = 'SHA256:AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/ABCDE';
	const sampleKey2 = 'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA backup@host';
	let reads = 0;
	const h = await mountAdminsView({
		url: 'https://router.test/cgi-bin/luci/admin/admins#ssh',
		handlers: {
			ssh_get: () => {
				reads++;
				if (reads > 1) return { ok: false, error: 'unsafe_authorized_keys' };
				return {
					ok: true, installed: true, available: true,
					keys: [ { type: 'ssh-ed25519', comment: 'work@laptop', fingerprint: fp1 } ],
					settings: { enable: true, password_auth: true, root_password_auth: true, lan_only: false, interface: '', port: 22 }
				};
			},
			ssh_key_add: (args, state) => {
				const entry = { type: 'ssh-rsa', comment: args[1] || '', fingerprint: fp2 };
				state.ssh.keys.push(entry);
				return { ok: true, key: entry, count: state.ssh.keys.length };
			}
		}
	});
	const submit = (form) => form.dispatchEvent(new h.window.Event('submit', { cancelable: true }));
	assert.ok(h.root.textContent.includes(fp1));
	h.root.querySelector('[data-action="add-ssh-key"]').click();
	const modal = h.getModal();
	modal.querySelector('textarea[name="key"]').value = sampleKey2;
	modal.querySelector('input[name="current_password"]').value = 'RootPass123!';
	submit(modal.querySelector('form'));
	await flush();
	await flush();
	assert.ok(h.root.querySelector('[data-ssh-unavailable="1"]'));
	assert.equal(h.root.textContent.includes(fp1), false);
	assert.equal(h.root.querySelector('form[data-form="ssh-settings"]'), null);
});

test('SSH Access tab shows every Dropbear section and does not lock deletion of unusable keys', async () => {
	const fp1 = 'SHA256:0123456789abcdefghijklmnopqrstuvwxyzABCDEFG';
	const fp2 = 'SHA256:AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/ABCDE';
	const h = await mountAdminsView({
		url: 'https://router.test/cgi-bin/luci/admin/admins#ssh',
		handlers: {
			ssh_get: () => ({
				ok: true, installed: true, available: true,
				keys: [
					{ type: 'ecdsa-sha2-nistp256', comment: 'old@host', fingerprint: fp1, usable: false },
					{ type: 'sk-ssh-ed25519@openssh.com', comment: 'sk@host', fingerprint: fp2, usable: false },
					{ type: 'ssh-ed25519', comment: 'restricted@host', fingerprint: 'SHA256:restrictedrestrictedrestrictedrestrictedres', usable: true, restricted: true }
				],
				settings: {
					enable: true, password_auth: false, root_password_auth: false,
					lan_only: true, interface: 'lan', port: 22,
					sections: [
						{ name: 'db0', enable: true, password_auth: false, root_password_auth: false, lan_only: true, interface: 'lan', port: 22 },
						{ name: 'db1', enable: false, password_auth: true, root_password_auth: true, lan_only: false, interface: 'wan', port: 2222 }
					]
				}
			})
		}
	});
	const sectionsNote = h.root.querySelector('[data-ssh-sections="1"]');
	assert.ok(sectionsNote);
	assert.match(sectionsNote.textContent, /db0/);
	assert.match(sectionsNote.textContent, /db1/);
	assert.match(sectionsNote.textContent, /disabled/);
	assert.match(sectionsNote.textContent, /wan/);
	assert.ok(h.root.querySelector('[data-ssh-sections-combined="1"]'));
	assert.match(sectionsNote.textContent, /password login off/);
	assert.match(sectionsNote.textContent, /password login on/);
	assert.ok(h.root.querySelector('[data-custom-restriction="1"]'));
	assert.match(h.root.querySelector('[data-custom-restriction="1"]').textContent, /wan/);
	assert.ok(h.root.querySelector('[data-lockout-note="no-keys"]'));
	for (const fp of [fp1, fp2]) {
		const btn = h.root.querySelector(`[data-action="delete-ssh-key"][data-fp="${fp}"]`);
		assert.ok(btn);
		assert.equal(btn.disabled, false);
	}
	assert.match(h.root.textContent, /\(restricted\)/);
	assert.ok(h.root.querySelector('[data-ssh-key-restricted="1"]'));
	const restrictedBtn = h.root.querySelector('[data-action="delete-ssh-key"][data-fp="SHA256:restrictedrestrictedrestrictedrestrictedres"]');
	assert.ok(restrictedBtn);
	assert.equal(restrictedBtn.disabled, false);
});

test('Read-only ACL mode shows read-only notice and hides all mutators across Accounts, Sessions, and SSH Access tabs', async () => {
	const fp1 = 'SHA256:0123456789abcdefghijklmnopqrstuvwxyzABCDEFG';
	const h = await mountAdminsView({
		readonly: true,
		ssh: {
			installed: true,
			available: true,
			keys: [ { type: 'ssh-ed25519', comment: 'work@laptop', fingerprint: fp1 } ],
			settings: { enable: true, password_auth: false, root_password_auth: false, lan_only: true, interface: 'lan', port: 22 }
		}
	});
	assert.ok(h.root.querySelector('[data-readonly-note="1"]'));
	assert.equal(h.root.querySelector('[data-action="add-admin"]'), null);
	assert.equal(h.root.querySelector('[data-action="edit"]'), null);
	assert.equal(h.root.querySelector('[data-action="delete"]'), null);
	assert.equal(h.root.querySelector('[data-action="reset-password"]'), null);
	assert.equal(h.root.querySelector('[data-action="toggle-status"]'), null);

	h.root.querySelector('[data-tab="sessions"]').click();
	await flush();
	assert.equal(h.root.querySelector('[data-action="revoke-others"]'), null);
	assert.equal(h.root.querySelector('[data-action="revoke-session"]'), null);
	assert.equal(h.root.querySelector('[data-action="save-timeout"]'), null);
	assert.equal(h.root.querySelector('input[name="timeout_minutes"]').disabled, true);

	h.root.querySelector('[data-tab="ssh"]').click();
	await flush();
	assert.ok(h.root.textContent.includes(fp1));
	assert.equal(h.root.querySelector('[data-action="add-ssh-key"]'), null);
	assert.equal(h.root.querySelector('[data-action="delete-ssh-key"]'), null);
	assert.equal(h.root.querySelector('[data-action="save-ssh-settings"]'), null);
	assert.equal(h.root.querySelector('input[name="current_password"]'), null);
	for (const name of ['enable', 'password_auth', 'root_password_auth', 'lan_only', 'replace_interface'])
		assert.equal(h.root.querySelector(`input[name="${name}"]`).disabled, true);
});

async function mountMenu({ includeAdminsRoute, dispatchpath = ['admin', 'admins'] }) {
	const node = (name, title, children = [], satisfied = true) => ({ name, title, children, satisfied });
	const adminChildren = [
		node('dashboard', 'Dashboard'),
		node('settings', 'Settings', [
			node('management', 'Management')
		]),
		node('logout', 'Log out')
	];
	if (includeAdminsRoute)
		adminChildren.push(node('admins', 'Admins'));

	const tree = node('', '', [node('admin', 'Administration', adminChildren)]);
	const index = (n) => {
		for (const c of n.children) {
			n.children[c.name] = c;
			index(c);
		}
	};
	index(tree);

	const { window } = new JSDOM(HEADER_SRC.replace(/{[%#{][\s\S]*?[%#}]}/g, ''), {
		url: `https://router.test/cgi-bin/luci/${dispatchpath.join('/')}`,
		runScripts: 'outside-only'
	});
	const { document } = window;
	window.matchMedia = () => ({ matches: false, addEventListener() {} });
	const E = makeE(document, window);

	const ui = {
		menu: {
			load: async () => tree,
			getChildren: (n = tree) => n.children.filter((c) => c.satisfied && c.title)
		}
	};
	const L = {
		env: { dispatchpath, media: '/luci-static/easywrt' },
		url: (...parts) => '/cgi-bin/luci/' + parts.join('/')
	};
	const rpc = { declare: () => async () => { throw new Error('Object not found'); } };

	const mod = window.Function('baseclass', 'ui', 'L', 'E', '_', 'rpc', MENU_SRC)(
		{ extend: (o) => o }, ui, L, E, (s) => s, rpc
	);
	await mod.__init__();
	await flush();
	return { document };
}

test('menu-easywrt routes Admins rail icon directly to admin/admins when installed and falls back cleanly when absent', async () => {
	// Addon installed & ACL satisfied -> direct admin/admins route, active state on Admins, not duplicated in Settings.
	const withAddon = await mountMenu({ includeAdminsRoute: true, dispatchpath: ['admin', 'admins'] });
	const railLinks = [...withAddon.document.querySelectorAll('#u-rail a')];
	const adminsLink = railLinks.find((a) => a.getAttribute('aria-label') === 'Admins');
	const settingsLink = railLinks.find((a) => a.getAttribute('aria-label') === 'Settings');
	assert.ok(adminsLink);
	assert.equal(adminsLink.getAttribute('href'), '/cgi-bin/luci/admin/admins');
	assert.equal(adminsLink.classList.contains('active'), true);
	assert.equal(settingsLink.classList.contains('active'), false);
	const sideLinks = [...withAddon.document.querySelectorAll('#u-snav a')].map((a) => a.getAttribute('href'));
	assert.equal(sideLinks.some((h) => h && h.includes('/admin/admins')), false);

	// Addon absent -> preserves fallback to admin/settings/management#password.
	const withoutAddon = await mountMenu({ includeAdminsRoute: false, dispatchpath: ['admin', 'dashboard'] });
	const fallbackLink = [...withoutAddon.document.querySelectorAll('#u-rail a')]
		.find((a) => a.getAttribute('aria-label') === 'Admins');
	assert.ok(fallbackLink);
	assert.equal(fallbackLink.getAttribute('href'), '/cgi-bin/luci/admin/settings/management#password');
});
